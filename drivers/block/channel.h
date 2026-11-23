#ifndef GAMJA_BLOCK_CHANNEL_H
#define GAMJA_BLOCK_CHANNEL_H

#include <linux/net.h>
#include <linux/spinlock.h>
#include <linux/wait.h>

#include "map.h"

#define GM_PEER_CHANNELS 2

struct gm_channel {
	struct socket *socket;
	unsigned long activity;
	bool unusable;
};

struct gm_connection {
	spinlock_t lock;
	wait_queue_head_t wait;
	struct gm_channel channels[GM_PEER_CHANNELS];
	unsigned long busy;
	unsigned int seq;
	unsigned int attachments;
	int installing;
	bool trim;
	bool shared;
};

void gm_connection_init(struct gm_connection *connection);
void gm_connection_get_attachment(struct gm_connection *connection);
void gm_connection_put_attachment(struct gm_connection *connection);
void gm_connection_trim(struct gm_connection *connection);
void gm_connection_destroy(struct gm_connection *connection);

/* Return a one-based reservation, zero for an existing channel, or an errno. */
int gm_connection_reserve(struct gm_connection *connection, bool *has_channel);
void gm_connection_install(struct gm_connection *connection, int reservation,
			   struct gm_channel *channel);
void gm_connection_cancel(struct gm_connection *connection, int reservation);
bool gm_connection_idle(const struct gm_connection *connection);
struct gm_channel *gm_channel_try(struct gm_connection *connection, bool idle, unsigned int *seq);
struct gm_channel *gm_channel_take(struct gm_connection *connection, unsigned long deadline,
				   bool idle);
void gm_channel_put(struct gm_connection *connection, struct gm_channel *channel);

int gm_socket_import(struct gm_channel *channel, int fd, const struct gm_block_route *route);
void gm_socket_release(struct gm_channel *channel);
bool gm_socket_usable(const struct gm_channel *channel);

#endif
