#include <linux/anon_inodes.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/nsproxy.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <net/net_namespace.h>
#include <net/sock.h>

#include "control.h"
#include "device.h"
#include "peer.h"

#define GM_PEER_LIMIT ((GM_BLOCK_DEVICES + 1) * GM_BLOCK_MAP_MAX_ROUTES)

struct gm_peer {
	struct gm_connection connection;
	struct list_head entry;
	struct gm_block_route route;
	struct net *net;
	u8 writer[16];
	u8 realm[32];
	unsigned int refs;
	bool initializing;
};

struct gm_peer_lease {
	struct gm_peer *peer;
	bool initializer;
};

static DEFINE_MUTEX(gm_peers_lock);
static LIST_HEAD(gm_peers);
static unsigned int gm_peer_count;
static const struct file_operations gm_peer_ops;

static bool gm_same_peer(const struct gm_block_route *a, const struct gm_block_route *b)
{
	return a->shard == b->shard && a->port == b->port && a->family == b->family &&
	       a->scope == b->scope && a->flow == b->flow &&
	       !memcmp(a->address, b->address, sizeof(a->address)) &&
	       !memcmp(a->pool, b->pool, sizeof(a->pool));
}

static void gm_peer_put(struct gm_peer *peer)
{
	if (peer->net) {
		mutex_lock(&gm_peers_lock);
		if (--peer->refs) {
			mutex_unlock(&gm_peers_lock);
			return;
		}
		list_del(&peer->entry);
		gm_peer_count--;
		mutex_unlock(&gm_peers_lock);
	}
	gm_socket_release(&peer->connection);
	if (peer->net)
		put_net(peer->net);
	kfree(peer);
}

void gm_connection_release(struct gm_connection *connection)
{
	if (connection)
		gm_peer_put(container_of(connection, struct gm_peer, connection));
}

struct gm_connection *gm_connection_import(int fd, const struct gm_block_route *route,
					   const u8 writer[16])
{
	struct gm_peer *peer;
	struct file *file = fget(fd);
	int error;

	if (!file)
		return ERR_PTR(-EBADF);
	if (file->f_op == &gm_peer_ops) {
		struct gm_peer_lease *lease = file->private_data;

		peer = lease->peer;
		if (peer->net != current->nsproxy->net_ns ||
		    memcmp(writer, peer->writer, sizeof(peer->writer)) ||
		    !gm_same_peer(route, &peer->route)) {
			fput(file);
			return ERR_PTR(-EACCES);
		}
		mutex_lock(&gm_peers_lock);
		peer->refs++;
		mutex_unlock(&gm_peers_lock);
		fput(file);
		return &peer->connection;
	}
	fput(file);

	/* Old helpers transfer raw sockets. They still use the same RPC implementation. */
	peer = kzalloc(sizeof(*peer), GFP_KERNEL);
	if (!peer)
		return ERR_PTR(-ENOMEM);
	error = gm_socket_import(&peer->connection, fd, route);
	if (error) {
		kfree(peer);
		return ERR_PTR(error);
	}
	return &peer->connection;
}

bool gm_connection_matches_fd(const struct gm_connection *connection, int fd)
{
	struct file *file = fget(fd);
	bool match = false;

	if (file) {
		if (file->f_op == &gm_peer_ops) {
			struct gm_peer_lease *lease = file->private_data;

			match = &lease->peer->connection == connection &&
				lease->peer->net == current->nsproxy->net_ns;
		}
		fput(file);
	}
	return match;
}

static void gm_peer_lease_put(struct gm_peer_lease *lease)
{
	struct gm_peer *peer = lease->peer;

	if (lease->initializer) {
		down(&peer->connection.exchange);
		peer->initializing = false;
		up(&peer->connection.exchange);
	}
	gm_peer_put(peer);
	kfree(lease);
}

static int gm_peer_release_file(struct inode *inode, struct file *file)
{
	gm_peer_lease_put(file->private_data);
	return 0;
}

static long gm_peer_install(struct file *file, unsigned int cmd, unsigned long argument)
{
	struct gm_peer_lease *lease = file->private_data;
	struct gm_peer *peer = lease->peer;
	struct gm_connection new = {};
	struct gm_connection *connection = &peer->connection;
	int fd, error;

	if (!capable(CAP_SYS_ADMIN) || peer->net != current->nsproxy->net_ns)
		return -EPERM;
	if (cmd != GAMJA_BLOCK_PEER_INSTALL)
		return -ENOTTY;
	if (get_user(fd, (const s32 __user *)argument))
		return -EFAULT;
	if (down_killable(&connection->exchange))
		return -EINTR;
	if (!lease->initializer) {
		error = -EINVAL;
		goto out;
	}
	error = gm_socket_import(&new, fd, &peer->route);
	if (error)
		goto out;
	if (sock_net(new.socket->sk) != peer->net) {
		gm_socket_release(&new);
		error = -EACCES;
		goto out;
	}
	gm_socket_release(connection);
	connection->socket = new.socket;
	connection->unusable = false;
	WRITE_ONCE(connection->activity, jiffies);
	lease->initializer = false;
	peer->initializing = false;
out:
	up(&connection->exchange);
	return error;
}

static const struct file_operations gm_peer_ops = {
	.owner = THIS_MODULE,
	.release = gm_peer_release_file,
	.unlocked_ioctl = gm_peer_install,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct gm_peer *gm_peer_find(const struct gm_block_map *map,
				    const struct gamja_block_peer *args)
{
	const struct gm_block_route *route = &map->route[args->route.lane];
	struct net *net = current->nsproxy->net_ns;
	struct gm_peer *peer;

	mutex_lock(&gm_peers_lock);
	list_for_each_entry(peer, &gm_peers, entry) {
		if (peer->net == net && gm_same_peer(&peer->route, route) &&
		    !memcmp(peer->writer, map->writer, sizeof(peer->writer)) &&
		    !memcmp(peer->realm, args->realm, sizeof(peer->realm))) {
			peer->refs++;
			goto out;
		}
	}
	if (gm_peer_count == GM_PEER_LIMIT) {
		peer = ERR_PTR(-ENOSPC);
		goto out;
	}
	peer = kzalloc(sizeof(*peer), GFP_KERNEL);
	if (!peer) {
		peer = ERR_PTR(-ENOMEM);
		goto out;
	}
	peer->net = get_net(net);
	peer->route = *route;
	memcpy(peer->writer, map->writer, sizeof(peer->writer));
	memcpy(peer->realm, args->realm, sizeof(peer->realm));
	peer->refs = 1;
	peer->connection.shared = true;
	sema_init(&peer->connection.exchange, 1);
	list_add_tail(&peer->entry, &gm_peers);
	gm_peer_count++;
out:
	mutex_unlock(&gm_peers_lock);
	return peer;
}

long gm_peer_get(void __user *argument)
{
	struct gamja_block_peer args;
	struct gm_block_map *map;
	struct gm_peer_lease *lease;
	struct gm_peer *peer;
	struct file *file;
	void *image;
	int error, fd;

	if (copy_from_user(&args, argument, sizeof(args)))
		return -EFAULT;
	if (args.initialize || args.reserved || !args.route.map_bytes ||
	    args.route.map_bytes > GM_BLOCK_MAP_IMAGE_MAX)
		return -EINVAL;
	image = memdup_user(u64_to_user_ptr(args.route.map), args.route.map_bytes);
	if (IS_ERR(image))
		return PTR_ERR(image);
	map = kzalloc(sizeof(*map), GFP_KERNEL);
	if (!map) {
		kfree(image);
		return -ENOMEM;
	}
	error = gm_block_map_decode(image, args.route.map_bytes, map);
	kfree(image);
	if (!error && args.route.lane >= map->nr_routes)
		error = -EINVAL;
	if (error) {
		kfree(map);
		return error;
	}
	peer = gm_peer_find(map, &args);
	kfree(map);
	if (IS_ERR(peer))
		return PTR_ERR(peer);
	lease = kzalloc(sizeof(*lease), GFP_KERNEL);
	if (!lease) {
		error = -ENOMEM;
		goto put_peer;
	}
	lease->peer = peer;
	if (down_killable(&peer->connection.exchange)) {
		error = -EINTR;
		goto free_lease;
	}
	if (!gm_socket_usable(&peer->connection)) {
		if (peer->initializing) {
			up(&peer->connection.exchange);
			error = -EAGAIN;
			goto free_lease;
		}
		peer->initializing = true;
		lease->initializer = true;
	}
	up(&peer->connection.exchange);

	file = anon_inode_getfile("gamja-peer", &gm_peer_ops, lease, O_RDWR);
	if (IS_ERR(file)) {
		error = PTR_ERR(file);
		goto free_lease;
	}
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		fput(file);
		return fd;
	}
	args.initialize = lease->initializer;
	if (copy_to_user(argument, &args, sizeof(args))) {
		put_unused_fd(fd);
		fput(file);
		return -EFAULT;
	}
	fd_install(fd, file);
	return fd;
free_lease:
	gm_peer_lease_put(lease);
	return error;
put_peer:
	gm_peer_put(peer);
	return error;
}
