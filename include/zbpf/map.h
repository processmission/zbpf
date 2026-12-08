/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ZBPF_MAP_H_
#define ZBPF_MAP_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZBPF_MAP_NAME_MAX 24U

enum zbpf_map_type {
	ZBPF_MAP_TYPE_ARRAY = 1,
};

struct zbpf_map_info {
	uint32_t id;
	char name[ZBPF_MAP_NAME_MAX];
	enum zbpf_map_type type;
	uint32_t max_entries;
};

int zbpf_map_create_array(const char *name, uint32_t max_entries, uint32_t *map_id_out);
int zbpf_map_destroy(uint32_t map_id);
int zbpf_map_lookup_u64(uint32_t map_id, uint32_t key, uint64_t *val_out);
int zbpf_map_update_u64(uint32_t map_id, uint32_t key, uint64_t val);
int zbpf_map_add_u64(uint32_t map_id, uint32_t key, uint64_t delta, uint64_t *new_val_out);
int zbpf_map_get_info(uint32_t map_id, struct zbpf_map_info *info_out);
int zbpf_map_find_by_name(const char *name, uint32_t *map_id_out);
size_t zbpf_map_foreach(void (*cb)(const struct zbpf_map_info *info, void *user_data),
			void *user_data);

#ifdef __cplusplus
}
#endif

#endif /* ZBPF_MAP_H_ */
