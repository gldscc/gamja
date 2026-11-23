#include <linux/err.h>
#include <linux/jiffies.h>

#include "channel.h"

static bool gm_channel_due(const struct gm_channel *channel)
{
	return time_after_eq(jiffies, READ_ONCE(channel->activity) + 5 * HZ);
}

void gm_connection_init(struct gm_connection *connection)
{
	spin_lock_init(&connection->lock);
	init_waitqueue_head(&connection->wait);
	connection->shared = true;
}

void gm_connection_get_attachment(struct gm_connection *connection)
{
	unsigned long flags;
	spin_lock_irqsave(&connection->lock, flags);
	connection->attachments++;
	connection->trim = false;
	spin_unlock_irqrestore(&connection->lock, flags);
}

/* Call with the pool lock; dispose of old sockets after releasing it. */
static void gm_trim_idle(struct gm_connection *connection, struct gm_channel *removed)
{
	struct gm_channel *primary = &connection->channels[0];
	struct gm_channel *spare = &connection->channels[1];

	if (!connection->trim || connection->attachments > 1 || connection->installing ||
	    test_bit(1, &connection->busy))
		return;
	if (spare->socket) {
		if (test_bit(0, &connection->busy)) {
			/* Do not give up a healthy alternative while the first socket's
			 * final outcome is still pending. */
			return;
		}
		if (!gm_socket_usable(primary) && gm_socket_usable(spare)) {
			*removed = *primary;
			*primary = *spare;
		} else {
			*removed = *spare;
		}
		*spare = (struct gm_channel){};
	}
	connection->trim = false;
}

void gm_connection_trim(struct gm_connection *connection)
{
	unsigned long flags;
	struct gm_channel removed = {};

	spin_lock_irqsave(&connection->lock, flags);
	connection->trim = connection->attachments <= 1;
	gm_trim_idle(connection, &removed);
	spin_unlock_irqrestore(&connection->lock, flags);
	gm_socket_release(&removed);
}

void gm_connection_put_attachment(struct gm_connection *connection)
{
	unsigned long flags;
	struct gm_channel removed = {};

	spin_lock_irqsave(&connection->lock, flags);
	connection->trim = --connection->attachments <= 1;
	gm_trim_idle(connection, &removed);
	spin_unlock_irqrestore(&connection->lock, flags);
	gm_socket_release(&removed);
}

void gm_connection_destroy(struct gm_connection *connection)
{
	unsigned int bank;

	for (bank = 0; bank < GM_PEER_CHANNELS; bank++)
		gm_socket_release(&connection->channels[bank]);
}

int gm_connection_reserve(struct gm_connection *connection, bool *has_channel)
{
	unsigned long flags;
	struct gm_channel old = {};
	unsigned int bank, limit;
	int missing = 0;

	spin_lock_irqsave(&connection->lock, flags);
	limit = connection->attachments > 1 ? GM_PEER_CHANNELS : 1;
	*has_channel = false;
	for (bank = 0; bank < GM_PEER_CHANNELS; bank++) {
		/* A leased channel may be completing an RPC. Do not inspect its
		 * health until its lease returns. */
		if (test_bit(bank, &connection->busy) ||
		    gm_socket_usable(&connection->channels[bank])) {
			*has_channel = true;
		} else if (!missing && bank < limit) {
			missing = bank + 1;
		}
	}
	if (connection->installing)
		missing = *has_channel ? 0 : -EAGAIN;
	else if (missing) {
		struct gm_channel *target = &connection->channels[missing - 1];

		connection->installing = missing;
		old = *target;
		*target = (struct gm_channel){};
	}
	spin_unlock_irqrestore(&connection->lock, flags);
	gm_socket_release(&old);
	return missing;
}

void gm_connection_install(struct gm_connection *connection, int reservation,
			   struct gm_channel *channel)
{
	unsigned long flags;
	struct gm_channel old;
	struct gm_channel *target = &connection->channels[reservation - 1];

	spin_lock_irqsave(&connection->lock, flags);
	old = *target;
	*target = *channel;
	WRITE_ONCE(target->activity, jiffies);
	connection->installing = 0;
	connection->seq++;
	spin_unlock_irqrestore(&connection->lock, flags);
	wake_up(&connection->wait);
	gm_socket_release(&old);
}

void gm_connection_cancel(struct gm_connection *connection, int reservation)
{
	unsigned long flags;
	if (reservation) {
		spin_lock_irqsave(&connection->lock, flags);
		connection->installing = 0;
		spin_unlock_irqrestore(&connection->lock, flags);
	}
	gm_connection_trim(connection);
}

bool gm_connection_idle(const struct gm_connection *connection)
{
	return gm_channel_due(&connection->channels[0]) ||
	       (connection->shared && READ_ONCE(connection->channels[1].socket) &&
		gm_channel_due(&connection->channels[1]));
}

struct gm_channel *gm_channel_try(struct gm_connection *connection, bool idle, unsigned int *seq)
{
	struct gm_channel *selected = NULL;
	unsigned long flags;
	unsigned int bank;
	bool busy;

	if (!connection->shared)
		return &connection->channels[0];

	spin_lock_irqsave(&connection->lock, flags);
	for (bank = 0; bank < GM_PEER_CHANNELS; bank++) {
		struct gm_channel *candidate = &connection->channels[bank];

		if (connection->installing == bank + 1 || test_bit(bank, &connection->busy) ||
		    !gm_socket_usable(candidate) || (idle && !gm_channel_due(candidate)))
			continue;
		if (!selected || time_before(candidate->activity, selected->activity))
			selected = candidate;
	}
	if (selected)
		__set_bit(selected - connection->channels, &connection->busy);
	*seq = connection->seq;
	busy = connection->busy != 0;
	spin_unlock_irqrestore(&connection->lock, flags);
	if (selected)
		return selected;
	return ERR_PTR(idle || busy ? -EAGAIN : -ENOTCONN);
}

struct gm_channel *gm_channel_take(struct gm_connection *connection, unsigned long deadline,
				   bool idle)
{
	for (;;) {
		unsigned int seq;
		struct gm_channel *channel = gm_channel_try(connection, idle, &seq);
		long remaining;

		if (idle || channel != ERR_PTR(-EAGAIN))
			return channel;
		remaining = deadline - jiffies;
		if (remaining <= 0 ||
		    !wait_event_timeout(connection->wait, READ_ONCE(connection->seq) != seq, remaining))
			return ERR_PTR(-ETIMEDOUT);
	}
}

void gm_channel_put(struct gm_connection *connection, struct gm_channel *channel)
{
	unsigned long flags;
	struct gm_channel removed = {};

	if (!connection->shared)
		return;
	spin_lock_irqsave(&connection->lock, flags);
	__clear_bit(channel - connection->channels, &connection->busy);
	connection->seq++;
	gm_trim_idle(connection, &removed);
	spin_unlock_irqrestore(&connection->lock, flags);
	wake_up(&connection->wait);
	gm_socket_release(&removed);
}
