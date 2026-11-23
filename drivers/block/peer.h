#ifndef GAMJA_BLOCK_PEER_H
#define GAMJA_BLOCK_PEER_H

#include "rpc.h"

struct gm_connection *gm_connection_import(int fd, const struct gm_block_route *route,
					   const u8 writer[16]);
bool gm_connection_matches_fd(const struct gm_connection *connection, int fd);
void gm_connection_release(struct gm_connection *connection);
long gm_peer_get(void __user *argument);

#endif
