// SPDX-License-Identifier: GPL-2.0
#include <asm/unaligned.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/string.h>
#include "map_slot.h"

static int __init gamja_map_check(void)
{
	unsigned char image[88 + 4 * 56] = {};
	const struct gm_block_map *old = NULL, *latest = NULL;
	struct gm_map_slot slot;
	struct gm_block_span span;
	int result = -EINVAL, i;

	memcpy(image, "GJBLKMAP", 8);
	put_unaligned_le16(1, image+8);
	put_unaligned_le16(4, image+12);
	put_unaligned_le64(10, image+16);
	put_unaligned_le64(1, image+24);
	put_unaligned_le64(8*65536, image+32);
	put_unaligned_le64(65536, image+40);
	image[48] = 0x12;
	image[64] = 0x34;
	put_unaligned_le32(16384, image+80);
	for (i = 0; i < 4; i++) {
		unsigned char *route = image+88+56*i;
		put_unaligned_le32(10-i, route);
		put_unaligned_le16(19080+i, route+4);
		route[6] = 4;
		put_unaligned_le64(i+1, route+8);
		route[16] = 127;
		route[19] = 1;
		route[32] = i+1;
	}

	gm_map_slot_init(&slot);
	if (gm_map_slot_publish(&slot, image, sizeof(image)))
		goto done;
	old = gm_map_slot_get(&slot);
	if (!old || gm_block_map_span(old, 5*65536+4096, 4*4096, &span) ||
	    span.route->shard != 9 || span.owner_offset != 69632 || span.len != 16384)
		goto done;

	put_unaligned_le64(11, image+16);
	put_unaligned_le64(3, image+88+56+8);
	image[88+56+19] = 2;
	image[88+56+32] = 11;
	if (gm_map_slot_publish(&slot, image, sizeof(image)))
		goto done;
	latest = gm_map_slot_get(&slot);
	if (!latest || latest->epoch != 11 || latest->route[1].address[3] != 2 ||
	    old->epoch != 10 || old->route[1].address[3] != 1)
		goto done;
	if (gm_block_map_move_lane(old, latest, 1) ||
	    gm_block_map_move_lane(old, latest, 0) != -EINVAL ||
	    gm_block_map_move_lane(latest, old, 1) != -ESTALE)
		goto done;

	put_unaligned_le64(2, image+24);
	if (gm_map_slot_publish(&slot, image, sizeof(image)) != -EINVAL)
		goto done;
	put_unaligned_le64(1, image+24);
	if (gm_map_slot_publish(&slot, image, sizeof(image)) != -ESTALE)
		goto done;
	gm_map_slot_clear(&slot);
	if (gm_map_slot_get(&slot) || latest->epoch != 11)
		goto done;
	result = 0;
	pr_info("gamja_map_test: four lanes, stale updates and old pin verified\n");
done:
	gm_map_slot_put(latest);
	gm_map_slot_put(old);
	gm_map_slot_clear(&slot);
	return result;
}

static void __exit gamja_map_check_exit(void) {}
module_init(gamja_map_check);
module_exit(gamja_map_check_exit);
MODULE_LICENSE("GPL");
