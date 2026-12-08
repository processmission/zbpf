/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>

#include "zbpf_internal.h"

struct zbpf_array_map {
	bool in_use;
	bool published;
	char name[ZBPF_MAP_NAME_MAX];
	uint32_t max_entries;
	uint64_t *values;
};

static struct k_spinlock zbpf_map_lock;
static struct zbpf_array_map zbpf_maps[CONFIG_ZBPF_MAX_MAPS];

void zbpf_map_subsystem_init(void)
{
	k_spinlock_key_t key = k_spin_lock(&zbpf_map_lock);

	memset(zbpf_maps, 0, sizeof(zbpf_maps));
	k_spin_unlock(&zbpf_map_lock, key);
}

int zbpf_map_create_array(const char *name, uint32_t max_entries, uint32_t *map_id_out)
{
	if (name == NULL || name[0] == '\0' || strlen(name) >= ZBPF_MAP_NAME_MAX ||
	    max_entries == 0U || max_entries > CONFIG_ZBPF_MAP_MAX_ENTRIES || map_id_out == NULL) {
		return -EINVAL;
	}

	int free_idx = -1;
	k_spinlock_key_t key = k_spin_lock(&zbpf_map_lock);

	for (int i = 0; i < (int)ARRAY_SIZE(zbpf_maps); i++) {
		if (zbpf_maps[i].in_use && strcmp(zbpf_maps[i].name, name) == 0) {
			k_spin_unlock(&zbpf_map_lock, key);
			return -EEXIST;
		}
		if (!zbpf_maps[i].in_use && free_idx < 0) {
			free_idx = i;
		}
	}

	if (free_idx < 0) {
		k_spin_unlock(&zbpf_map_lock, key);
		return -ENOMEM;
	}

	memset(&zbpf_maps[free_idx], 0, sizeof(zbpf_maps[free_idx]));
	zbpf_maps[free_idx].in_use = true;
	zbpf_maps[free_idx].published = false;
	strncpy(zbpf_maps[free_idx].name, name, ZBPF_MAP_NAME_MAX - 1U);
	zbpf_maps[free_idx].max_entries = max_entries;

	k_spin_unlock(&zbpf_map_lock, key);

	/* Allocate backing array outside zbpf_map_lock */
	uint64_t *values = zbpf_mem_alloc_map_values((uint32_t)free_idx, max_entries);

	if (values == NULL) {
		key = k_spin_lock(&zbpf_map_lock);
		memset(&zbpf_maps[free_idx], 0, sizeof(zbpf_maps[free_idx]));
		k_spin_unlock(&zbpf_map_lock, key);
		return -ENOMEM;
	}

	key = k_spin_lock(&zbpf_map_lock);
	zbpf_maps[free_idx].values = values;
	zbpf_maps[free_idx].published = true;
	k_spin_unlock(&zbpf_map_lock, key);

	*map_id_out = (uint32_t)free_idx;
	return 0;
}

int zbpf_map_destroy(uint32_t map_id)
{
	if (map_id >= CONFIG_ZBPF_MAX_MAPS) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_map_lock);

	if (!zbpf_maps[map_id].in_use || !zbpf_maps[map_id].published) {
		k_spin_unlock(&zbpf_map_lock, key);
		return -ENOENT;
	}

	/* Unpublish atomically before releasing storage outside zbpf_map_lock */
	zbpf_maps[map_id].published = false;
	uint64_t *values = zbpf_maps[map_id].values;

	zbpf_maps[map_id].values = NULL;
	k_spin_unlock(&zbpf_map_lock, key);

	zbpf_mem_free_map_values(values);

	key = k_spin_lock(&zbpf_map_lock);
	memset(&zbpf_maps[map_id], 0, sizeof(zbpf_maps[map_id]));
	k_spin_unlock(&zbpf_map_lock, key);
	return 0;
}

int zbpf_map_lookup_u64(uint32_t map_id, uint32_t key_idx, uint64_t *val_out)
{
	if (map_id >= CONFIG_ZBPF_MAX_MAPS || val_out == NULL) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_map_lock);

	if (!zbpf_maps[map_id].in_use || !zbpf_maps[map_id].published) {
		k_spin_unlock(&zbpf_map_lock, key);
		return -ENOENT;
	}

	if (key_idx >= zbpf_maps[map_id].max_entries) {
		k_spin_unlock(&zbpf_map_lock, key);
		return -ERANGE;
	}

	*val_out = zbpf_maps[map_id].values[key_idx];
	k_spin_unlock(&zbpf_map_lock, key);
	return 0;
}

int zbpf_map_update_u64(uint32_t map_id, uint32_t key_idx, uint64_t val)
{
	if (map_id >= CONFIG_ZBPF_MAX_MAPS) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_map_lock);

	if (!zbpf_maps[map_id].in_use || !zbpf_maps[map_id].published) {
		k_spin_unlock(&zbpf_map_lock, key);
		return -ENOENT;
	}

	if (key_idx >= zbpf_maps[map_id].max_entries) {
		k_spin_unlock(&zbpf_map_lock, key);
		return -ERANGE;
	}

	zbpf_maps[map_id].values[key_idx] = val;
	k_spin_unlock(&zbpf_map_lock, key);
	return 0;
}

int zbpf_map_add_u64(uint32_t map_id, uint32_t key_idx, uint64_t delta, uint64_t *new_val_out)
{
	if (map_id >= CONFIG_ZBPF_MAX_MAPS) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_map_lock);

	if (!zbpf_maps[map_id].in_use || !zbpf_maps[map_id].published) {
		k_spin_unlock(&zbpf_map_lock, key);
		return -ENOENT;
	}

	if (key_idx >= zbpf_maps[map_id].max_entries) {
		k_spin_unlock(&zbpf_map_lock, key);
		return -ERANGE;
	}

	zbpf_maps[map_id].values[key_idx] += delta;
	uint64_t updated = zbpf_maps[map_id].values[key_idx];

	k_spin_unlock(&zbpf_map_lock, key);

	if (new_val_out != NULL) {
		*new_val_out = updated;
	}

	return 0;
}

int zbpf_map_get_info(uint32_t map_id, struct zbpf_map_info *info_out)
{
	if (map_id >= CONFIG_ZBPF_MAX_MAPS || info_out == NULL) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_map_lock);

	if (!zbpf_maps[map_id].in_use || !zbpf_maps[map_id].published) {
		k_spin_unlock(&zbpf_map_lock, key);
		return -ENOENT;
	}

	memset(info_out, 0, sizeof(*info_out));
	info_out->id = map_id;
	strncpy(info_out->name, zbpf_maps[map_id].name, ZBPF_MAP_NAME_MAX - 1U);
	info_out->type = ZBPF_MAP_TYPE_ARRAY;
	info_out->max_entries = zbpf_maps[map_id].max_entries;

	k_spin_unlock(&zbpf_map_lock, key);
	return 0;
}

int zbpf_map_find_by_name(const char *name, uint32_t *map_id_out)
{
	if (name == NULL || name[0] == '\0' || map_id_out == NULL) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_map_lock);

	for (uint32_t i = 0; i < CONFIG_ZBPF_MAX_MAPS; i++) {
		if (zbpf_maps[i].in_use && zbpf_maps[i].published &&
		    strcmp(zbpf_maps[i].name, name) == 0) {
			*map_id_out = i;
			k_spin_unlock(&zbpf_map_lock, key);
			return 0;
		}
	}

	k_spin_unlock(&zbpf_map_lock, key);
	return -ENOENT;
}

size_t zbpf_map_foreach(void (*cb)(const struct zbpf_map_info *info, void *user_data),
			void *user_data)
{
	struct zbpf_map_info snapshot[CONFIG_ZBPF_MAX_MAPS];
	size_t count = 0U;

	k_spinlock_key_t key = k_spin_lock(&zbpf_map_lock);

	for (uint32_t i = 0; i < CONFIG_ZBPF_MAX_MAPS; i++) {
		if (!zbpf_maps[i].in_use || !zbpf_maps[i].published) {
			continue;
		}
		memset(&snapshot[count], 0, sizeof(snapshot[count]));
		snapshot[count].id = i;
		strncpy(snapshot[count].name, zbpf_maps[i].name, ZBPF_MAP_NAME_MAX - 1U);
		snapshot[count].type = ZBPF_MAP_TYPE_ARRAY;
		snapshot[count].max_entries = zbpf_maps[i].max_entries;
		count++;
	}

	k_spin_unlock(&zbpf_map_lock, key);

	if (cb != NULL) {
		for (size_t i = 0; i < count; i++) {
			cb(&snapshot[i], user_data);
		}
	}

	return count;
}
