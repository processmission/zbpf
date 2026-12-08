/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>

#include "zbpf_internal.h"

static struct k_spinlock zbpf_hook_lock;
static struct zbpf_prog *zbpf_hook_slots[ZBPF_HOOK_COUNT];

static const char *const hook_names[ZBPF_HOOK_COUNT] = {
	[ZBPF_HOOK_THREAD_SWITCH] = "thread_switch",
	[ZBPF_HOOK_CUSTOM] = "custom",
};

void zbpf_hook_subsystem_init(void)
{
	k_spinlock_key_t key = k_spin_lock(&zbpf_hook_lock);

	memset(zbpf_hook_slots, 0, sizeof(zbpf_hook_slots));
	k_spin_unlock(&zbpf_hook_lock, key);
}

const char *zbpf_hook_name(enum zbpf_hook_id hook_id)
{
	if (hook_id < 0 || hook_id >= ZBPF_HOOK_COUNT) {
		return "unknown";
	}

	return hook_names[hook_id];
}

int zbpf_hook_from_name(const char *name, enum zbpf_hook_id *hook_id_out)
{
	if (name == NULL || hook_id_out == NULL) {
		return -EINVAL;
	}

	for (int i = 0; i < (int)ZBPF_HOOK_COUNT; i++) {
		if (strcmp(name, hook_names[i]) == 0) {
			*hook_id_out = (enum zbpf_hook_id)i;
			return 0;
		}
	}

	return -ENOENT;
}

int zbpf_hook_attach(enum zbpf_hook_id hook_id, struct zbpf_prog *prog)
{
	if (hook_id < 0 || hook_id >= ZBPF_HOOK_COUNT || prog == NULL) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_hook_lock);

	if (zbpf_hook_slots[hook_id] != NULL) {
		k_spin_unlock(&zbpf_hook_lock, key);
		return -EBUSY;
	}

	/* Also rejects ZBPF_LOAD_F_CTX_RW programs with -EPERM under zbpf_prog_lock */
	int ret = zbpf_prog_set_hook_state(prog, (int32_t)hook_id, true);

	if (ret == 0) {
		zbpf_hook_slots[hook_id] = prog;
	}

	k_spin_unlock(&zbpf_hook_lock, key);
	return ret;
}

int zbpf_hook_detach(enum zbpf_hook_id hook_id)
{
	if (hook_id < 0 || hook_id >= ZBPF_HOOK_COUNT) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_hook_lock);
	struct zbpf_prog *prog = zbpf_hook_slots[hook_id];

	if (prog == NULL) {
		k_spin_unlock(&zbpf_hook_lock, key);
		return -ENOENT;
	}

	zbpf_hook_slots[hook_id] = NULL;
	(void)zbpf_prog_set_hook_state(prog, (int32_t)hook_id, false);
	k_spin_unlock(&zbpf_hook_lock, key);
	return 0;
}

struct zbpf_prog *zbpf_hook_get_prog(enum zbpf_hook_id hook_id)
{
	if (hook_id < 0 || hook_id >= ZBPF_HOOK_COUNT) {
		return NULL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_hook_lock);
	struct zbpf_prog *prog = zbpf_hook_slots[hook_id];

	k_spin_unlock(&zbpf_hook_lock, key);
	return prog;
}

int zbpf_hook_run(enum zbpf_hook_id hook_id, const void *ctx, size_t ctx_len, uint64_t *result)
{
	if (hook_id < 0 || hook_id >= ZBPF_HOOK_COUNT) {
		return -EINVAL;
	}

	k_spinlock_key_t key = k_spin_lock(&zbpf_hook_lock);
	struct zbpf_prog *prog = zbpf_hook_slots[hook_id];

	if (prog == NULL) {
		k_spin_unlock(&zbpf_hook_lock, key);
		return -ENOENT;
	}

	/* Acquire execution ref while still holding hook lock so detach cannot race unload */
	int ret = zbpf_prog_acquire_ref(prog);

	k_spin_unlock(&zbpf_hook_lock, key);

	if (ret != 0) {
		return ret;
	}

	struct zbpf_run_ctx run_ctx = {
		.ctx = ctx,
		.ctx_len = ctx_len,
		.insn_budget = 0U,
	};

	ret = zbpf_prog_run(prog, &run_ctx, result);
	zbpf_prog_release_ref(prog);
	return ret;
}
