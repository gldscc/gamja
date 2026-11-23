#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/bio.h>
#include <linux/blk-mq.h>
#include <linux/blkdev.h>
#include <linux/err.h>
#include <linux/highmem.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "device.h"
#include "map_slot.h"
#include "peer.h"
#include "rpc.h"
#include "trace.h"

#define GM_IO_SLOTS 2
#define GM_BUFFER_HALF (GM_BLOCK_QUEUE_BYTES / 2)

struct gm_io {
	struct work_struct work;
	struct gm_device *device;
	struct gm_rpc rpc;
	struct bio *bio;
	struct gm_connection *connection;
	struct gm_channel *leased;
	u64 trace_cookie;
	u64 dispatched_at;
	u64 lanes;
	u8 halves;
};

struct gm_device {
	struct gm_map_slot maps;
	struct gm_connection *connection[GM_BLOCK_MAP_MAX_ROUTES];
	DECLARE_BITMAP(write_uncertain, GM_BLOCK_MAP_MAX_ROUTES);
	struct gm_io io[GM_IO_SLOTS];
	struct gendisk *disk;
	struct mutex lifetime;
	struct list_head runnable;
	struct bio_list draining;
	struct bio_list pending;
	struct delayed_work keepalive;
	wait_queue_head_t lane_wait;
	u64 active_lanes;
	u64 held_lane;
	u64 bytes;
	u8 busy_halves;
	u8 stripe_shift;
	unsigned int openers;
	bool dying;
	bool paused;
	bool lane_flushed;
	bool lane_rebound;
	u32 nr_connections;
	u32 io_lanes;
	u8 *buffer;
	char token[GM_BLOCK_TOKEN_MAX + 1];
};

/* Serialize queue and credit updates only. No owner exchange takes this lock. */
static DEFINE_SPINLOCK(gm_dispatch_lock);
static LIST_HEAD(gm_runnable);
static DECLARE_WAIT_QUEUE_HEAD(gm_admission_wait);
static unsigned int gm_reserved;
static unsigned int gm_executing;
static unsigned int gm_admission_seq;
static struct workqueue_struct *gm_workers;
static atomic64_t gm_trace_sequence = ATOMIC64_INIT(0);

static u32 gm_active_lanes(const struct gm_block_map *map)
{
	return min_t(u64, map->nr_routes, ((map->bytes - 1) >> map->stripe_shift) + 1);
}

static struct gm_io *gm_free_io(struct gm_device *device)
{
	u32 index;

	for (index = 0; index < GM_IO_SLOTS; index++)
		if (!device->io[index].lanes)
			return &device->io[index];
	return NULL;
}

static void gm_release_io(struct gm_device *device, struct gm_io *io)
{
	device->active_lanes &= ~io->lanes;
	device->busy_halves &= ~io->halves;
	io->lanes = 0;
	io->halves = 0;
	io->bio = NULL;
	io->connection = NULL;
	io->leased = NULL;
	gm_executing--;
	gm_reserved--;
	WRITE_ONCE(gm_admission_seq, gm_admission_seq + 1);
	wake_up(&gm_admission_wait);
	wake_up(&device->lane_wait);
}

static u64 gm_bio_lanes(const struct gm_device *device, const struct bio *bio)
{
	u64 position = (u64)bio->bi_iter.bi_sector << SECTOR_SHIFT;
	u64 first, last, stripe, lanes = 0;

	if (bio_op(bio) == REQ_OP_FLUSH || bio->bi_opf & REQ_PREFLUSH)
		return U64_MAX;
	first = position >> device->stripe_shift;
	last = (position + bio->bi_iter.bi_size - 1) >> device->stripe_shift;
	for (stripe = first; stripe <= last; stripe++)
		lanes |= BIT_ULL(stripe & (device->nr_connections - 1));
	return lanes;
}

static void gm_unlink_bio(struct bio_list *list, struct bio *previous, struct bio *bio)
{
	if (previous)
		previous->bi_next = bio->bi_next;
	else
		list->head = bio->bi_next;
	if (list->tail == bio)
		list->tail = previous;
	bio->bi_next = NULL;
}

static void gm_dispatch_list(struct gm_device *device, struct bio_list *list, u64 *blocked)
{
	struct bio *bio = list->head, *previous = NULL;

	while (bio && gm_executing < GM_BLOCK_DEVICES) {
		struct bio *next = bio->bi_next;
		u64 lanes = gm_bio_lanes(device, bio);
		struct gm_connection *connection = NULL;
		struct gm_channel *leased = NULL;
		struct gm_io *io;
		u8 halves = 0;

		if (lanes & *blocked)
			goto next;
		io = gm_free_io(device);
		if (!io)
			break;
		if (bio->bi_iter.bi_size > GM_BUFFER_HALF) {
			if (device->busy_halves)
				break;
			halves = 3;
		} else if (bio->bi_iter.bi_size) {
			halves = (device->busy_halves & 1) ? 2 : 1;
			if (device->busy_halves & halves)
				break;
		}
		/* A single-owner BIO must have a channel before it consumes execution
		 * credit. It stays in the upper layer's BIO storage while waiting. */
		if (is_power_of_2(lanes)) {
			u32 lane = __ffs64(lanes);
			unsigned int seq;

			connection = device->connection[lane];
			if (connection->shared && !test_bit(lane, device->write_uncertain)) {
				leased = gm_channel_try(connection, false, &seq);
				if (leased == ERR_PTR(-EAGAIN))
					goto next;
				if (IS_ERR(leased))
					leased = NULL;
			}
		}
		gm_unlink_bio(list, previous, bio);
		io->bio = bio;
		io->connection = connection;
		io->leased = leased;
		io->lanes = lanes;
		io->halves = halves;
		io->trace_cookie = 0;
		if (trace_gamja_block_request_enabled() || trace_gamja_block_owner_rpc_enabled()) {
			io->trace_cookie = atomic64_inc_return(&gm_trace_sequence);
			io->dispatched_at = ktime_get_ns();
		}
		gm_executing++;
		*blocked |= lanes;
		device->active_lanes |= lanes;
		device->busy_halves |= halves;
		queue_work(gm_workers, &io->work);
		bio = next;
		continue;
next:
		*blocked |= lanes;
		if (*blocked == U64_MAX)
			break;
		previous = bio;
		bio = next;
	}
}

static void gm_dispatch(struct gm_device *device)
{
	u64 blocked = device->active_lanes;

	gm_dispatch_list(device, &device->draining, &blocked);
	blocked |= device->held_lane;
	gm_dispatch_list(device, &device->pending, &blocked);
	if (bio_list_empty(&device->draining) && bio_list_empty(&device->pending))
		list_del_init(&device->runnable);
}

static void gm_dispatch_pending(void)
{
	struct gm_device *device, *next;

	list_for_each_entry_safe(device, next, &gm_runnable, runnable) {
		gm_dispatch(device);
		if (gm_executing == GM_BLOCK_DEVICES)
			break;
	}
}

void gm_device_channel_ready(void)
{
	unsigned long flags;

	spin_lock_irqsave(&gm_dispatch_lock, flags);
	gm_dispatch_pending();
	WRITE_ONCE(gm_admission_seq, gm_admission_seq + 1);
	wake_up(&gm_admission_wait);
	spin_unlock_irqrestore(&gm_dispatch_lock, flags);
}

static void gm_keepalive(struct work_struct *work)
{
	struct gm_device *device = container_of(to_delayed_work(work), struct gm_device, keepalive);
	unsigned long deadline = jiffies + HZ;
	unsigned long flags;
	u32 lane;

	for (lane = 0; lane < device->io_lanes && time_before(jiffies, deadline); lane++) {
		const struct gm_block_map *map;
		struct gm_connection *connection = device->connection[lane];
		struct gm_io *io;

		spin_lock_irqsave(&gm_dispatch_lock, flags);
		if (READ_ONCE(device->paused) || READ_ONCE(device->dying)) {
			spin_unlock_irqrestore(&gm_dispatch_lock, flags);
			break;
		}
		io = gm_free_io(device);
		if (!io || gm_reserved == GM_BLOCK_DEVICES ||
		    (!device->held_lane && !bio_list_empty(&device->pending))) {
			spin_unlock_irqrestore(&gm_dispatch_lock, flags);
			break;
		}
		if (((device->active_lanes | device->held_lane) & BIT_ULL(lane)) ||
		    !gm_connection_idle(connection)) {
			spin_unlock_irqrestore(&gm_dispatch_lock, flags);
			continue;
		}
		gm_executing++;
		gm_reserved++;
		io->lanes = BIT_ULL(lane);
		device->active_lanes |= io->lanes;
		map = gm_map_slot_get(&device->maps);
		spin_unlock_irqrestore(&gm_dispatch_lock, flags);

		gm_rpc_keepalive(&io->rpc, connection, map, lane, device->token, deadline);
		gm_map_slot_put(map);

		spin_lock_irqsave(&gm_dispatch_lock, flags);
		gm_release_io(device, io);
		gm_dispatch_pending();
		spin_unlock_irqrestore(&gm_dispatch_lock, flags);
	}
	if (!READ_ONCE(device->paused) && !READ_ONCE(device->dying))
		schedule_delayed_work(&device->keepalive, 5 * HZ);
}

static int gm_import_lane(struct gm_device *device, struct gm_connection **target,
			  const struct gm_block_map *map, u32 lane, int fd, const char *token)
{
	const struct gm_block_route *route = &map->route[lane];
	struct gm_connection *connection = gm_connection_import(fd, route, map->writer);
	int error;

	if (IS_ERR(connection))
		return PTR_ERR(connection);
	error = gm_rpc_call(&device->io[0].rpc, connection, map, route, token,
			    GM_BLOCK_LIMIT, 0, NULL, map->max_io_bytes, jiffies + 30 * HZ, NULL, NULL);
	if (error)
		gm_connection_release(connection);
	else
		*target = connection;
	return error;
}

static int gm_buffer_copy(struct bio *bio, u8 *buffer, bool into_buffer)
{
	struct bvec_iter iter;
	struct bio_vec bvec;
	u32 remaining = bio->bi_iter.bi_size;

	bio_for_each_segment(bvec, bio, iter) {
		void *mapped;

		if (bvec.bv_len > remaining)
			return -EIO;
		mapped = bvec_kmap_local(&bvec);
		if (into_buffer)
			memcpy(buffer, mapped, bvec.bv_len);
		else
			memcpy(mapped, buffer, bvec.bv_len);
		kunmap_local(mapped);
		buffer += bvec.bv_len;
		remaining -= bvec.bv_len;
	}
	return remaining ? -EIO : 0;
}

/* Dispatch/hold serializes each lane. Only a validated successor grant can
 * replace its write state, independently of transport availability. */
static int gm_lane_rpc(struct gm_rpc *rpc, struct gm_connection *connection,
		       unsigned long *write_uncertain,
		       const struct gm_block_map *map, u32 index, const char *token,
		       enum gm_block_op op, u64 offset, void *payload, u32 length,
		       unsigned long deadline, struct gm_channel *leased)
{
	bool uncertain = false;
	int error;

	if (write_uncertain && test_bit(index, write_uncertain))
		return -EIO;
	error = gm_rpc_call(rpc, connection, map, &map->route[index], token,
			    op, offset, payload, length, deadline, write_uncertain ? &uncertain : NULL, leased);
	if (uncertain)
		set_bit(index, write_uncertain);
	return error;
}

static int gm_flush(struct gm_rpc *rpc, const struct gm_block_map *map,
		    struct gm_connection **connections, unsigned long *write_uncertain,
		    const char *token,
		    unsigned long deadline)
{
	u32 count = gm_active_lanes(map);
	int failure = 0;
	u32 i;

	for (i = 0; i < count; i++) {
		int error = gm_lane_rpc(rpc, connections[i], write_uncertain, map, i, token,
				       GM_BLOCK_FLUSH, 0, NULL, 0, deadline, NULL);
		if (!failure && error)
			failure = error;
	}
	return failure;
}

static int gm_data_io(struct gm_io *io, const struct gm_block_map *map,
		      struct bio *bio, enum gm_block_op op, unsigned long deadline)
{
	struct gm_device *device = io->device;
	u64 position = (u64)bio->bi_iter.bi_sector << SECTOR_SHIFT;
	u32 remaining = bio->bi_iter.bi_size;
	u8 *buffer = device->buffer + (io->halves == 2 ? GM_BUFFER_HALF : 0);
	u8 *payload = buffer;
	int error;

	if (!remaining || remaining > GM_BLOCK_QUEUE_BYTES)
		return -EINVAL;
	if (op != GM_BLOCK_READ) {
		error = gm_buffer_copy(bio, payload, true);
		if (error)
			return error;
	}
	while (remaining) {
		struct gm_block_span span;
		u32 index;

		error = gm_block_map_span(map, position, remaining, &span);
		if (error)
			return error;
		index = span.route - map->route;
		error = gm_lane_rpc(&io->rpc, device->connection[index], device->write_uncertain,
				    map, index, device->token,
				    op, span.owner_offset, payload, span.len, deadline, io->leased);
		if (error)
			return error;
		remaining -= span.len;
		position += span.len;
		payload += span.len;
	}
	if (op == GM_BLOCK_READ)
		return gm_buffer_copy(bio, buffer, false);
	return 0;
}

static void gm_execute(struct work_struct *work)
{
	struct gm_io *io = container_of(work, struct gm_io, work);
	struct gm_device *device = io->device;
	struct bio *bio = io->bio;
	const struct gm_block_map *map = gm_map_slot_get(&device->maps);
	unsigned long deadline = jiffies + 30 * HZ;
	unsigned long account = bio_start_io_acct(bio), flags;
	u64 started = 0, executed = 0, queued = 0;
	u64 dispatched = io->dispatched_at, cookie = io->trace_cookie, lanes = io->lanes;
	int error = 0;

	if (cookie) {
		io->rpc.trace_cookie = cookie;
		io->rpc.trace_span = 0;
		started = ktime_get_ns();
#ifdef CONFIG_BLK_CGROUP
		queued = __bio_issue_time(dispatched - bio_issue_time(&bio->bi_issue));
#endif
	}
	if (bio_op(bio) == REQ_OP_FLUSH || bio->bi_opf & REQ_PREFLUSH)
		error = gm_flush(&io->rpc, map, device->connection, device->write_uncertain,
				 device->token, deadline);
	if (!error && bio->bi_iter.bi_size) {
		enum gm_block_op op = bio_op(bio) == REQ_OP_READ ? GM_BLOCK_READ :
			bio->bi_opf & REQ_FUA ? GM_BLOCK_WRITE_FUA : GM_BLOCK_WRITE;

		error = gm_data_io(io, map, bio, op, deadline);
	}
	if (cookie) {
		executed = ktime_get_ns();
		io->rpc.trace_cookie = 0;
	}
	gm_map_slot_put(map);
	if (io->leased)
		gm_channel_put(io->connection, io->leased);
	bio_end_io_acct(bio, account);
	spin_lock_irqsave(&gm_dispatch_lock, flags);
	gm_release_io(device, io);
	gm_dispatch_pending();
	spin_unlock_irqrestore(&gm_dispatch_lock, flags);
	if (cookie)
		trace_gamja_block_request(cookie, disk_devt(device->disk),
					  (u64)bio->bi_iter.bi_sector << SECTOR_SHIFT,
					  bio->bi_iter.bi_size, bio_op(bio), lanes,
					  queued, started - dispatched, executed - started,
					  ktime_get_ns() - executed, error);
	bio->bi_status = errno_to_blk_status(error);
	bio_endio(bio);
}

static void gm_submit_bio(struct bio *bio)
{
	struct gm_device *device = bio->bi_bdev->bd_disk->private_data;
	unsigned long flags;
	u64 position;
	u32 bytes;
	bool nowait;

	bio = bio_split_to_limits(bio);
	if (!bio)
		return;
	position = (u64)bio->bi_iter.bi_sector << SECTOR_SHIFT;
	bytes = bio->bi_iter.bi_size;
	if (bio_op(bio) != REQ_OP_READ && bio_op(bio) != REQ_OP_WRITE && bio_op(bio) != REQ_OP_FLUSH)
		goto fail;
	if ((position | bytes) & 4095 || position > device->bytes ||
	    bytes > device->bytes - position || bytes > GM_BLOCK_QUEUE_BYTES)
		goto fail;
	if (!bytes && bio_op(bio) != REQ_OP_FLUSH && !(bio->bi_opf & REQ_PREFLUSH))
		goto fail;

	nowait = bio->bi_opf & REQ_NOWAIT;
	for (;;) {
		unsigned int seq;

		spin_lock_irqsave(&gm_dispatch_lock, flags);
		if (READ_ONCE(device->dying)) {
			spin_unlock_irqrestore(&gm_dispatch_lock, flags);
			goto fail;
		}
		seq = gm_admission_seq;
		if (gm_reserved < GM_BLOCK_DEVICES) {
			gm_reserved++;
			if (list_empty(&device->runnable))
				list_add_tail(&device->runnable, &gm_runnable);
			bio_list_add(&device->pending, bio);
			gm_dispatch(device);
			/* Carry the final credit only if the BIO can execute now.
			 * A queue of one owner's waiters must leave room for another. */
			if (device->pending.tail != bio || (!nowait && gm_reserved < GM_BLOCK_DEVICES)) {
				spin_unlock_irqrestore(&gm_dispatch_lock, flags);
				return;
			}
			{
				struct bio *previous = NULL, *entry;

				for (entry = device->pending.head; entry != bio; entry = entry->bi_next)
					previous = entry;
				gm_unlink_bio(&device->pending, previous, bio);
			}
			gm_reserved--;
			if (bio_list_empty(&device->pending) && bio_list_empty(&device->draining))
				list_del_init(&device->runnable);
		}
		spin_unlock_irqrestore(&gm_dispatch_lock, flags);
		if (nowait) {
			bio_wouldblock_error(bio);
			return;
		}
		wait_event(gm_admission_wait, READ_ONCE(gm_admission_seq) != seq ||
					     READ_ONCE(device->dying));
	}
fail:
	bio_io_error(bio);
}

int gm_device_system_init(void)
{
	gm_workers = alloc_workqueue("gamja-block", WQ_UNBOUND | WQ_MEM_RECLAIM, GM_BLOCK_DEVICES);
	return gm_workers ? 0 : -ENOMEM;
}

void gm_device_system_exit(void)
{
	destroy_workqueue(gm_workers);
}

static int gm_open(struct gendisk *disk, blk_mode_t mode)
{
	struct gm_device *device = disk->private_data;
	int error = 0;

	mutex_lock(&device->lifetime);
	if (device->dying)
		error = -ENXIO;
	else
		device->openers++;
	mutex_unlock(&device->lifetime);
	return error;
}

static void gm_release(struct gendisk *disk)
{
	struct gm_device *device = disk->private_data;

	mutex_lock(&device->lifetime);
	device->openers--;
	mutex_unlock(&device->lifetime);
}

static const struct block_device_operations gm_disk_ops = {
	.owner = THIS_MODULE,
	.open = gm_open,
	.release = gm_release,
	.submit_bio = gm_submit_bio,
};

static void gm_device_free(struct gm_device *device)
{
	u32 i;

	for (i = 0; i < device->nr_connections; i++)
		gm_connection_release(device->connection[i]);
	gm_map_slot_clear(&device->maps);
	kvfree(device->buffer);
	kfree_sensitive(device);
}

/* An unrelated attachment is not a match. A conflicting grant for this writer
 * must not create a second local device or detach the currently mapped volume. */
int gm_device_match_grant(struct gm_device *device, const struct gm_block_map *grant)
{
	const struct gm_block_map *map = gm_map_slot_get(&device->maps);
	int result = 0;

	if (map && !memcmp(map->volume, grant->volume, sizeof(map->volume)) &&
	    !memcmp(map->writer, grant->writer, sizeof(map->writer)))
		result = gm_block_map_equal(map, grant) ? 1 : -ESTALE;
	gm_map_slot_put(map);
	return result;
}

struct gm_device *gm_device_add(int major, u32 minor, const gm_u8 *image, size_t image_len,
				const int *fds, u32 nr_fds, const char *token)
{
	struct gm_device *device;
	const struct gm_block_map *map = NULL;
	struct gendisk *disk;
	int error;
	u32 i;

	device = kzalloc(sizeof(*device), GFP_KERNEL);
	if (!device)
		return ERR_PTR(-ENOMEM);
	gm_map_slot_init(&device->maps);
	mutex_init(&device->lifetime);
	init_waitqueue_head(&device->lane_wait);
	INIT_LIST_HEAD(&device->runnable);
	bio_list_init(&device->pending);
	bio_list_init(&device->draining);
	for (i = 0; i < GM_IO_SLOTS; i++) {
		device->io[i].device = device;
		INIT_WORK(&device->io[i].work, gm_execute);
	}
	INIT_DELAYED_WORK(&device->keepalive, gm_keepalive);
	error = gm_map_slot_publish(&device->maps, image, image_len);
	if (error)
		goto free;
	map = gm_map_slot_get(&device->maps);
	if (map->nr_routes != nr_fds) {
		error = -EINVAL;
		goto free;
	}
	device->bytes = map->bytes;
	device->stripe_shift = map->stripe_shift;
	device->io_lanes = gm_active_lanes(map);
	strscpy(device->token, token, sizeof(device->token));
	for (i = 0; i < nr_fds; i++) {
		error = gm_import_lane(device, &device->connection[i], map, i, fds[i], token);
		if (error)
			goto free;
		device->nr_connections++;
	}
	error = gm_flush(&device->io[0].rpc, map, device->connection, NULL, token, jiffies + 30 * HZ);
	if (error)
		goto free;
	device->buffer = kvmalloc(GM_BLOCK_QUEUE_BYTES, GFP_KERNEL);
	if (!device->buffer) {
		error = -ENOMEM;
		goto free;
	}
	disk = blk_alloc_disk(NUMA_NO_NODE);
	if (!disk) {
		error = -ENOMEM;
		goto free;
	}
	device->disk = disk;
	disk->major = major;
	disk->first_minor = minor;
	disk->minors = 1;
	disk->flags = GENHD_FL_NO_PART;
	disk->fops = &gm_disk_ops;
	disk->private_data = device;
	snprintf(disk->disk_name, DISK_NAME_LEN, "gamja%u", minor);
	blk_queue_logical_block_size(disk->queue, 4096);
	blk_queue_physical_block_size(disk->queue, 4096);
	blk_queue_max_hw_sectors(disk->queue, GM_BLOCK_QUEUE_BYTES >> SECTOR_SHIFT);
	blk_queue_flag_set(QUEUE_FLAG_NOWAIT, disk->queue);
	/* BlockOwner WRITE acknowledges only after the sector and its references are durable. */
	blk_queue_write_cache(disk->queue, false, false);
	set_capacity(disk, map->bytes >> SECTOR_SHIFT);
	error = add_disk(disk);
	if (error)
		goto put_disk;
	schedule_delayed_work(&device->keepalive, 5 * HZ);
	gm_map_slot_put(map);
	return device;

put_disk:
	put_disk(disk);
free:
	gm_map_slot_put(map);
	gm_device_free(device);
	return ERR_PTR(error);
}

static void gm_unhold_lane(struct gm_device *device)
{
	unsigned long flags;

	spin_lock_irqsave(&gm_dispatch_lock, flags);
	bio_list_merge(&device->draining, &device->pending);
	device->pending = device->draining;
	bio_list_init(&device->draining);
	device->held_lane = 0;
	device->lane_flushed = false;
	device->lane_rebound = false;
	gm_dispatch(device);
	spin_unlock_irqrestore(&gm_dispatch_lock, flags);
}

static bool gm_device_drained(struct gm_device *device)
{
	unsigned long flags;
	bool drained;

	spin_lock_irqsave(&gm_dispatch_lock, flags);
	drained = !device->active_lanes && bio_list_empty(&device->draining) &&
		  bio_list_empty(&device->pending);
	spin_unlock_irqrestore(&gm_dispatch_lock, flags);
	return drained;
}

int gm_device_remove(struct gm_device *device)
{
	u32 i;

	mutex_lock(&device->lifetime);
	if (device->openers) {
		mutex_unlock(&device->lifetime);
		return -EBUSY;
	}
	WRITE_ONCE(device->dying, true);
	mutex_unlock(&device->lifetime);
	wake_up_all(&gm_admission_wait);
	cancel_delayed_work_sync(&device->keepalive);
	if (device->held_lane)
		gm_unhold_lane(device);
	wait_event(device->lane_wait, gm_device_drained(device));
	if (device->paused)
		blk_mq_unfreeze_queue(device->disk->queue);
	for (i = 0; i < GM_IO_SLOTS; i++)
		cancel_work_sync(&device->io[i].work);
	del_gendisk(device->disk);
	put_disk(device->disk);
	gm_device_free(device);
	return 0;
}

/* Freeze synchronizes the submit callback; the driver drains its deferred BIOs. */
int gm_device_pause(struct gm_device *device)
{
	if (device->paused || device->held_lane)
		return -EBUSY;
	WRITE_ONCE(device->paused, true);
	cancel_delayed_work_sync(&device->keepalive);
	blk_mq_freeze_queue(device->disk->queue);
	wait_event(device->lane_wait, gm_device_drained(device));
	return 0;
}

int gm_device_hold(struct gm_device *device)
{
	const struct gm_block_map *map;
	int error;

	if (!device->paused) {
		error = gm_device_pause(device);
		if (error)
			return error;
	}
	map = gm_map_slot_get(&device->maps);
	if (!map)
		return -ENXIO;
	error = gm_flush(&device->io[0].rpc, map, device->connection, device->write_uncertain,
				 device->token, jiffies + 30 * HZ);
	gm_map_slot_put(map);
	return error;
}

int gm_device_resume(struct gm_device *device)
{
	if (device->held_lane)
		return -EBUSY;
	if (!device->paused)
		return 0;
	WRITE_ONCE(device->paused, false);
	blk_mq_unfreeze_queue(device->disk->queue);
	schedule_delayed_work(&device->keepalive, 5 * HZ);
	return 0;
}

static bool gm_lane_drained(struct gm_device *device)
{
	unsigned long flags;
	struct bio *bio;
	bool drained;

	spin_lock_irqsave(&gm_dispatch_lock, flags);
	drained = !(device->active_lanes & device->held_lane);
	if (drained) {
		bio_list_for_each(bio, &device->draining) {
			if (gm_bio_lanes(device, bio) & device->held_lane) {
				drained = false;
				break;
			}
		}
	}
	spin_unlock_irqrestore(&gm_dispatch_lock, flags);
	return drained;
}

int gm_device_hold_lane(struct gm_device *device, u32 lane)
{
	const struct gm_block_map *map;
	struct gm_rpc *rpc;
	unsigned long flags;
	unsigned long deadline = jiffies + 30 * HZ;
	u64 lane_bit;
	int error;

	if (lane >= device->io_lanes)
		return -EINVAL;
	lane_bit = BIT_ULL(lane);
	if (device->paused || (device->held_lane && device->held_lane != lane_bit))
		return -EBUSY;
	if (device->lane_flushed)
		return 0;

	spin_lock_irqsave(&gm_dispatch_lock, flags);
	if (!device->held_lane) {
		device->held_lane = lane_bit;
		device->draining = device->pending;
		bio_list_init(&device->pending);
		gm_dispatch(device);
	}
	spin_unlock_irqrestore(&gm_dispatch_lock, flags);

	if (!wait_event_timeout(device->lane_wait, gm_lane_drained(device), 30 * HZ))
		return -ETIMEDOUT;
	rpc = kzalloc(sizeof(*rpc), GFP_KERNEL);
	if (!rpc)
		return -ENOMEM;
	map = gm_map_slot_get(&device->maps);
	error = gm_lane_rpc(rpc, device->connection[lane], device->write_uncertain,
			    map, lane, device->token,
			    GM_BLOCK_FLUSH, 0, NULL, 0, deadline, NULL);
	gm_map_slot_put(map);
	kfree_sensitive(rpc);
	if (!error)
		device->lane_flushed = true;
	return error;
}

int gm_device_resume_lane(struct gm_device *device, u32 lane)
{
	if (lane >= device->io_lanes)
		return -EINVAL;
	if (!device->held_lane)
		return 0;
	if (device->held_lane != BIT_ULL(lane))
		return -EINVAL;
	gm_unhold_lane(device);
	return 0;
}

int gm_device_rebind_lane(struct gm_device *device, u32 lane, const gm_u8 *image,
			  size_t image_len, int fd, const char *token)
{
	const struct gm_block_map *active;
	struct gm_block_map *candidate;
	struct gm_connection *replacement;
	struct gm_rpc *rpc;
	unsigned long deadline = jiffies + 30 * HZ;
	int error;

	if (lane >= device->io_lanes || device->held_lane != BIT_ULL(lane) ||
	    !device->lane_flushed || device->lane_rebound || strcmp(device->token, token))
		return -EINVAL;
	candidate = kzalloc(sizeof(*candidate), GFP_KERNEL);
	if (!candidate)
		return -ENOMEM;
	error = gm_block_map_decode(image, image_len, candidate);
	if (error)
		goto free_map;
	active = gm_map_slot_get(&device->maps);
	error = gm_block_map_move_lane(active, candidate, lane);
	gm_map_slot_put(active);
	if (error)
		goto free_map;
	rpc = kzalloc(sizeof(*rpc), GFP_KERNEL);
	if (!rpc) {
		error = -ENOMEM;
		goto free_map;
	}
	replacement = gm_connection_import(fd, &candidate->route[lane], candidate->writer);
	if (IS_ERR(replacement)) {
		error = PTR_ERR(replacement);
		goto free_rpc;
	}
	error = gm_rpc_call(rpc, replacement, candidate, &candidate->route[lane], token,
			    GM_BLOCK_LIMIT, 0, NULL, candidate->max_io_bytes, deadline, NULL, NULL);
	if (!error)
		error = gm_lane_rpc(rpc, replacement, NULL, candidate, lane, token,
				    GM_BLOCK_FLUSH, 0, NULL, 0, deadline, NULL);
	if (!error)
		error = gm_map_slot_publish(&device->maps, image, image_len);
	if (!error) {
		/* The held lane owns neither a worker nor a keepalive exchange. */
		gm_connection_release(device->connection[lane]);
		device->connection[lane] = replacement;
		device->lane_rebound = true;
	} else {
		gm_connection_release(replacement);
	}
free_rpc:
	kfree_sensitive(rpc);
free_map:
	kfree(candidate);
	return error;
}

int gm_device_check_peers(struct gm_device *device, const int *fds, u32 count,
			  const char *token)
{
	u32 lane;

	if (count != device->nr_connections || strcmp(device->token, token))
		return -EACCES;
	for (lane = 0; lane < count; lane++) {
		if (!gm_connection_matches_fd(device->connection[lane], fds[lane]))
			return -EACCES;
	}
	return 0;
}

int gm_device_rebind(struct gm_device *device, const gm_u8 *image, size_t image_len,
		     const int *fds, u32 nr_fds, const char *token)
{
	struct gm_block_map *candidate;
	struct gm_connection **replacement;
	const struct gm_block_map *active;
	int error;
	u32 imported = 0, i;

	if (!device->paused || nr_fds != device->nr_connections)
		return -EINVAL;
	replacement = kcalloc(nr_fds, sizeof(*replacement), GFP_KERNEL);
	if (!replacement)
		return -ENOMEM;
	candidate = kzalloc(sizeof(*candidate), GFP_KERNEL);
	if (!candidate) {
		error = -ENOMEM;
		goto free_connections;
	}
	error = gm_block_map_decode(image, image_len, candidate);
	if (error)
		goto free_map;
	active = gm_map_slot_get(&device->maps);
	error = gm_block_map_reattach(active, candidate);
	gm_map_slot_put(active);
	if (error)
		goto free_map;
	while (imported < nr_fds) {
		error = gm_import_lane(device, &replacement[imported], candidate, imported,
				       fds[imported], token);
		if (error)
			goto release;
		imported++;
	}
	error = gm_flush(&device->io[0].rpc, candidate, replacement, NULL, token, jiffies + 30 * HZ);
	if (error)
		goto release;
	error = gm_map_slot_reattach(&device->maps, image, image_len);
	if (error)
		goto release;
	for (i = 0; i < nr_fds; i++) {
		gm_connection_release(device->connection[i]);
		device->connection[i] = replacement[i];
	}
	bitmap_zero(device->write_uncertain, GM_BLOCK_MAP_MAX_ROUTES);
	memzero_explicit(device->token, sizeof(device->token));
	strscpy(device->token, token, sizeof(device->token));
	goto free_map;
release:
	while (imported)
		gm_connection_release(replacement[--imported]);
free_map:
	kfree(candidate);
free_connections:
	kfree(replacement);
	return error;
}
