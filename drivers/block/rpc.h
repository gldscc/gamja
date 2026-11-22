#ifndef GAMJA_BLOCK_RPC_H
#define GAMJA_BLOCK_RPC_H

#include <linux/net.h>
#include <linux/semaphore.h>

#include "map.h"

#define GM_BLOCK_TOKEN_MAX 1024
#define GM_BLOCK_QUEUE_BYTES (128 * 1024)
#define GM_RPC_OUTCOME_UNKNOWN 6

enum gm_block_op {
	GM_BLOCK_READ = 30,
	GM_BLOCK_WRITE = 31,
	GM_BLOCK_FLUSH = 33,
	GM_BLOCK_LIMIT = 34,
	GM_BLOCK_WRITE_FUA = 35,
};

struct gm_connection {
	struct semaphore exchange;
	struct socket *socket;
	unsigned long activity;
	bool unusable;
	bool shared;
};

/* Scratch for one active exchange, with bounded incremental reads. */
struct gm_reply {
	struct socket *socket;
	unsigned long deadline;
	u32 pending;
	u16 start;
	u16 end;
	bool chunked;
	bool final;
	bool trace_owner;
	u8 error_tag;
	u64 owner_request;
	u8 buffer[1024];
};

struct gm_rpc {
	struct gm_reply reply;
	u64 trace_cookie;
	u32 trace_span;
	char request_header[GM_BLOCK_TOKEN_MAX + 256];
};

int gm_socket_import(struct gm_connection *connection, int fd,
		     const struct gm_block_route *route);
void gm_socket_release(struct gm_connection *connection);
bool gm_socket_usable(const struct gm_connection *connection);
int gm_reply_receive(struct gm_reply *reply, enum gm_block_op op, void *payload, u32 length);
int gm_rpc_call(struct gm_rpc *rpc, struct gm_connection *connection,
		const struct gm_block_map *map, const struct gm_block_route *route,
		const char *token, enum gm_block_op op, u64 offset, void *payload,
		u32 length, unsigned long deadline, bool *write_uncertain);

void gm_rpc_keepalive(struct gm_rpc *rpc, struct gm_connection *connection,
		      const struct gm_block_map *map, u32 lane, const char *token,
		      unsigned long deadline);

#endif
