/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <string.h>

#include <zephyr/init.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

#include "zbpf_internal.h"

LOG_MODULE_REGISTER(zbpf, CONFIG_ZBPF_LOG_LEVEL);

static struct k_spinlock zbpf_prog_lock;
static struct k_spinlock zbpf_helper_lock;

static struct zbpf_prog zbpf_progs[CONFIG_ZBPF_MAX_PROGS];
static struct zbpf_helper_desc zbpf_helpers[CONFIG_ZBPF_MAX_HELPERS];
static bool zbpf_initialized;

/* Built-in Zephyr helpers */
static uint64_t helper_ktime_get_ns(uint64_t r1, uint64_t r2, uint64_t r3,
				    uint64_t r4, uint64_t r5)
{
	ARG_UNUSED(r1);
	ARG_UNUSED(r2);
	ARG_UNUSED(r3);
	ARG_UNUSED(r4);
	ARG_UNUSED(r5);

	return (uint64_t)k_ticks_to_ns_floor64(k_uptime_ticks());
}

static uint64_t helper_map_get(uint64_t map_id, uint64_t key, uint64_t r3,
			       uint64_t r4, uint64_t r5)
{
	uint64_t val = 0ULL;

	ARG_UNUSED(r3);
	ARG_UNUSED(r4);
	ARG_UNUSED(r5);

	if (map_id > UINT32_MAX || key > UINT32_MAX) {
		return 0ULL;
	}

	if (zbpf_map_lookup_u64((uint32_t)map_id, (uint32_t)key, &val) != 0) {
		return 0ULL;
	}

	return val;
}

static uint64_t helper_map_set(uint64_t map_id, uint64_t key, uint64_t val,
			       uint64_t r4, uint64_t r5)
{
	ARG_UNUSED(r4);
	ARG_UNUSED(r5);

	if (map_id > UINT32_MAX || key > UINT32_MAX) {
		return (uint64_t)(int64_t)(-EINVAL);
	}

	int ret = zbpf_map_update_u64((uint32_t)map_id, (uint32_t)key, val);

	return (uint64_t)(int64_t)ret;
}

static uint64_t helper_map_add(uint64_t map_id, uint64_t key, uint64_t delta,
			       uint64_t r4, uint64_t r5)
{
	uint64_t updated = 0ULL;

	ARG_UNUSED(r4);
	ARG_UNUSED(r5);

	if (map_id > UINT32_MAX || key > UINT32_MAX) {
		return 0ULL;
	}

	if (zbpf_map_add_u64((uint32_t)map_id, (uint32_t)key, delta, &updated) != 0) {
		return 0ULL;
	}

	return updated;
}

static uint64_t helper_log_u64(uint64_t tag, uint64_t v1, uint64_t v2,
			       uint64_t r4, uint64_t r5)
{
	ARG_UNUSED(r4);
	ARG_UNUSED(r5);

	LOG_INF("bpf_log tag=%llu v1=%llu v2=%llu", (unsigned long long)tag,
		(unsigned long long)v1, (unsigned long long)v2);
	return 0ULL;
}

static const struct zbpf_helper_desc builtin_helpers[] = {
	{
		.id = ZBPF_HELPER_KTIME_GET_NS,
		.name = "ktime_get_ns",
		.fn = helper_ktime_get_ns,
		.arg_count = 0U,
		.arg_types = {ZBPF_ARG_UNUSED},
		.ret_type = ZBPF_RET_SCALAR,
	},
	{
		.id = ZBPF_HELPER_MAP_GET,
		.name = "map_get",
		.fn = helper_map_get,
		.arg_count = 2U,
		.arg_types = {ZBPF_ARG_SCALAR, ZBPF_ARG_SCALAR},
		.ret_type = ZBPF_RET_SCALAR,
	},
	{
		.id = ZBPF_HELPER_MAP_SET,
		.name = "map_set",
		.fn = helper_map_set,
		.arg_count = 3U,
		.arg_types = {ZBPF_ARG_SCALAR, ZBPF_ARG_SCALAR, ZBPF_ARG_SCALAR},
		.ret_type = ZBPF_RET_SCALAR,
	},
	{
		.id = ZBPF_HELPER_MAP_ADD,
		.name = "map_add",
		.fn = helper_map_add,
		.arg_count = 3U,
		.arg_types = {ZBPF_ARG_SCALAR, ZBPF_ARG_SCALAR, ZBPF_ARG_SCALAR},
		.ret_type = ZBPF_RET_SCALAR,
	},
	{
		.id = ZBPF_HELPER_LOG_U64,
		.name = "log_u64",
		.fn = helper_log_u64,
		.arg_count = 3U,
		.arg_types = {ZBPF_ARG_SCALAR, ZBPF_ARG_SCALAR, ZBPF_ARG_SCALAR},
		.ret_type = ZBPF_RET_SCALAR,
	},
};

int zbpf_register_helper(const struct zbpf_helper_desc *desc)
{
	if (desc == NULL || desc->fn == NULL || desc->id == 0U ||
	    desc->id >= CONFIG_ZBPF_MAX_HELPERS || desc->arg_count > 5U) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_helper_lock);

	zbpf_helpers[desc->id] = *desc;
	k_spin_unlock(&zbpf_helper_lock, key);
	return 0;
}

const struct zbpf_helper_desc *zbpf_get_helper(uint32_t id)
{
	const struct zbpf_helper_desc *ret = NULL;

	if (id == 0U || id >= CONFIG_ZBPF_MAX_HELPERS) {
		return NULL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_helper_lock);

	if (zbpf_helpers[id].fn != NULL) {
		ret = &zbpf_helpers[id];
	}
	k_spin_unlock(&zbpf_helper_lock, key);
	return ret;
}

int zbpf_init(void)
{
	if (zbpf_initialized) {
		return 0;
	}

	zbpf_map_subsystem_init();
	zbpf_hook_subsystem_init();

	for (size_t i = 0; i < ARRAY_SIZE(builtin_helpers); i++) {
		int ret = zbpf_register_helper(&builtin_helpers[i]);

		if (ret != 0) {
			return ret;
		}
	}

	zbpf_initialized = true;
	return 0;
}

SYS_INIT(zbpf_init, POST_KERNEL, CONFIG_KERNEL_INIT_PRIORITY_DEFAULT);

static bool is_valid_prog_slot(const struct zbpf_prog *prog)
{
	if (prog == NULL) {
		return false;
	}

	for (size_t i = 0; i < ARRAY_SIZE(zbpf_progs); i++) {
		if (&zbpf_progs[i] == prog) {
			return true;
		}
	}

	return false;
}

int zbpf_prog_load_raw_flags(const char *name, const uint8_t *bytecode, size_t byte_len,
			     uint32_t flags, struct zbpf_prog **prog_out)
{
	if (!zbpf_initialized) {
		zbpf_init();
	}

	if ((flags & ~ZBPF_LOAD_F_CTX_RW) != 0U) {
		return -EINVAL;
	}

	if ((flags & ZBPF_LOAD_F_CTX_RW) != 0U && !IS_ENABLED(CONFIG_ZBPF_ALLOW_CTX_RW)) {
		return -ENOTSUP;
	}

	if (name == NULL || name[0] == '\0' || strlen(name) >= ZBPF_PROG_NAME_MAX ||
	    bytecode == NULL || byte_len == 0U || (byte_len % ZBPF_INSN_BYTES) != 0U) {
		return -EINVAL;
	}

	size_t insn_count = byte_len / ZBPF_INSN_BYTES;

	if (insn_count > CONFIG_ZBPF_MAX_INSNS) {
		return -E2BIG;
	}

	struct zbpf_prog *slot = NULL;
	uint32_t slot_idx = 0U;
	k_spinlock_key_t key = k_spin_lock(&zbpf_prog_lock);

	for (size_t i = 0; i < ARRAY_SIZE(zbpf_progs); i++) {
		if (zbpf_progs[i].in_use && strcmp(zbpf_progs[i].name, name) == 0) {
			k_spin_unlock(&zbpf_prog_lock, key);
			return -EEXIST;
		}
		if (!zbpf_progs[i].in_use && slot == NULL) {
			slot = &zbpf_progs[i];
			slot_idx = (uint32_t)i;
		}
	}

	if (slot == NULL) {
		k_spin_unlock(&zbpf_prog_lock, key);
		return -ENOMEM;
	}

	memset(slot, 0, sizeof(*slot));
	strncpy(slot->name, name, ZBPF_PROG_NAME_MAX - 1U);
	slot->in_use = true;
	slot->published = false;
	slot->attached_hook = -1;
	slot->load_flags = flags;
	slot->backend = zbpf_interp_backend_get();
	k_spin_unlock(&zbpf_prog_lock, key);

	/* Allocate instruction storage outside zbpf_prog_lock */
	struct zbpf_decoded_insn *insns =
		zbpf_mem_alloc_prog_insns(slot_idx, (uint32_t)insn_count);

	if (insns == NULL) {
		key = k_spin_lock(&zbpf_prog_lock);
		memset(slot, 0, sizeof(*slot));
		k_spin_unlock(&zbpf_prog_lock, key);
		return -ENOMEM;
	}

	slot->insns = insns;
	slot->insn_count = (uint32_t)insn_count;

	int ret = zbpf_verify_and_decode(bytecode, byte_len, slot);

	if (ret == 0 && slot->backend->prepare != NULL) {
		ret = slot->backend->prepare(slot);
	}

	if (ret != 0) {
		zbpf_mem_free_prog_insns(insns);
		key = k_spin_lock(&zbpf_prog_lock);
		memset(slot, 0, sizeof(*slot));
		k_spin_unlock(&zbpf_prog_lock, key);
		return ret;
	}

	key = k_spin_lock(&zbpf_prog_lock);
	slot->published = true;
	k_spin_unlock(&zbpf_prog_lock, key);

	if (prog_out != NULL) {
		*prog_out = slot;
	}

	return 0;
}

int zbpf_prog_load_raw(const char *name, const uint8_t *bytecode, size_t byte_len,
		       struct zbpf_prog **prog_out)
{
	return zbpf_prog_load_raw_flags(name, bytecode, byte_len, ZBPF_LOAD_F_NONE, prog_out);
}

int zbpf_prog_unload(struct zbpf_prog *prog)
{
	if (!is_valid_prog_slot(prog)) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_prog_lock);

	if (!prog->in_use || !prog->published) {
		k_spin_unlock(&zbpf_prog_lock, key);
		return -ENOENT;
	}

	if (prog->attached_hook >= 0 || prog->ref_count > 0) {
		k_spin_unlock(&zbpf_prog_lock, key);
		return -EBUSY;
	}

	/* Unpublish atomically before calling backend release and freeing insns */
	prog->published = false;
	const struct zbpf_backend_ops *backend = prog->backend;
	struct zbpf_decoded_insn *insns = prog->insns;

	k_spin_unlock(&zbpf_prog_lock, key);

	if (backend != NULL && backend->release != NULL) {
		backend->release(prog);
	}

	zbpf_mem_free_prog_insns(insns);

	key = k_spin_lock(&zbpf_prog_lock);
	memset(prog, 0, sizeof(*prog));
	k_spin_unlock(&zbpf_prog_lock, key);

	return 0;
}

struct zbpf_prog *zbpf_prog_find(const char *name)
{
	struct zbpf_prog *found = NULL;

	if (name == NULL || name[0] == '\0') {
		return NULL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_prog_lock);

	for (size_t i = 0; i < ARRAY_SIZE(zbpf_progs); i++) {
		if (zbpf_progs[i].in_use && zbpf_progs[i].published &&
		    strcmp(zbpf_progs[i].name, name) == 0) {
			found = &zbpf_progs[i];
			break;
		}
	}

	k_spin_unlock(&zbpf_prog_lock, key);
	return found;
}

int zbpf_prog_acquire_ref(struct zbpf_prog *prog)
{
	if (!is_valid_prog_slot(prog)) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_prog_lock);

	if (!prog->in_use || !prog->published) {
		k_spin_unlock(&zbpf_prog_lock, key);
		return -ENOENT;
	}

	prog->ref_count++;
	k_spin_unlock(&zbpf_prog_lock, key);
	return 0;
}

void zbpf_prog_release_ref(struct zbpf_prog *prog)
{
	if (!is_valid_prog_slot(prog)) {
		return;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_prog_lock);

	if (prog->ref_count > 0) {
		prog->ref_count--;
	}
	k_spin_unlock(&zbpf_prog_lock, key);
}

int zbpf_prog_set_hook_state(struct zbpf_prog *prog, int32_t hook_id, bool attach)
{
	if (!is_valid_prog_slot(prog)) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_prog_lock);

	if (attach) {
		if (!prog->in_use || !prog->published) {
			k_spin_unlock(&zbpf_prog_lock, key);
			return -ENOENT;
		}
		if ((prog->load_flags & ZBPF_LOAD_F_CTX_RW) != 0U) {
			k_spin_unlock(&zbpf_prog_lock, key);
			return -EPERM;
		}
		if (prog->attached_hook >= 0) {
			k_spin_unlock(&zbpf_prog_lock, key);
			return -EBUSY;
		}
		prog->attached_hook = hook_id;
		prog->ref_count++;
	} else {
		if (prog->attached_hook == hook_id) {
			prog->attached_hook = -1;
			if (prog->ref_count > 0) {
				prog->ref_count--;
			}
		}
	}

	k_spin_unlock(&zbpf_prog_lock, key);
	return 0;
}

int zbpf_prog_run(struct zbpf_prog *prog, struct zbpf_run_ctx *run_ctx, uint64_t *result)
{
	struct zbpf_run_ctx local_ctx = {0};
	struct zbpf_run_ctx *effective_ctx = (run_ctx != NULL) ? run_ctx : &local_ctx;

	if (!is_valid_prog_slot(prog)) {
		return -EINVAL;
	}

	int ret = zbpf_prog_acquire_ref(prog);

	if (ret != 0) {
		return ret;
	}

	effective_ctx->insns_executed = 0U;
	ret = prog->backend->run(prog, effective_ctx, result);

	k_spinlock_key_t key = k_spin_lock(&zbpf_prog_lock);

	if (ret == 0) {
		prog->run_count++;
	} else {
		prog->err_count++;
	}
	if (prog->ref_count > 0) {
		prog->ref_count--;
	}
	k_spin_unlock(&zbpf_prog_lock, key);

	return ret;
}

int zbpf_prog_get_info(const struct zbpf_prog *prog, struct zbpf_prog_info *info_out)
{
	if (!is_valid_prog_slot(prog) || info_out == NULL) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_prog_lock);

	if (!prog->in_use || !prog->published) {
		k_spin_unlock(&zbpf_prog_lock, key);
		return -ENOENT;
	}

	memset(info_out, 0, sizeof(*info_out));
	strncpy(info_out->name, prog->name, ZBPF_PROG_NAME_MAX - 1U);
	info_out->backend_name = (prog->backend != NULL) ? prog->backend->name : "unknown";
	info_out->insn_count = prog->insn_count;
	info_out->run_count = prog->run_count;
	info_out->err_count = prog->err_count;
	info_out->ref_count = prog->ref_count;
	info_out->attached_hook = prog->attached_hook;

	k_spin_unlock(&zbpf_prog_lock, key);
	return 0;
}

size_t zbpf_prog_foreach(void (*cb)(const struct zbpf_prog_info *info, void *user_data),
			 void *user_data)
{
	struct zbpf_prog_info snapshot[CONFIG_ZBPF_MAX_PROGS];
	size_t count = 0U;

	k_spinlock_key_t key = k_spin_lock(&zbpf_prog_lock);

	for (size_t i = 0; i < ARRAY_SIZE(zbpf_progs); i++) {
		if (!zbpf_progs[i].in_use || !zbpf_progs[i].published) {
			continue;
		}
		memset(&snapshot[count], 0, sizeof(snapshot[count]));
		strncpy(snapshot[count].name, zbpf_progs[i].name, ZBPF_PROG_NAME_MAX - 1U);
		snapshot[count].backend_name = zbpf_progs[i].backend->name;
		snapshot[count].insn_count = zbpf_progs[i].insn_count;
		snapshot[count].run_count = zbpf_progs[i].run_count;
		snapshot[count].err_count = zbpf_progs[i].err_count;
		snapshot[count].ref_count = zbpf_progs[i].ref_count;
		snapshot[count].attached_hook = zbpf_progs[i].attached_hook;
		count++;
	}

	k_spin_unlock(&zbpf_prog_lock, key);

	if (cb != NULL) {
		for (size_t i = 0; i < count; i++) {
			cb(&snapshot[i], user_data);
		}
	}

	return count;
}
