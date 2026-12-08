/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ZBPF_HOOK_H_
#define ZBPF_HOOK_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct zbpf_prog;

enum zbpf_hook_id {
	ZBPF_HOOK_THREAD_SWITCH = 0,
	ZBPF_HOOK_CUSTOM = 1,
	ZBPF_HOOK_COUNT,
};

const char *zbpf_hook_name(enum zbpf_hook_id hook_id);
int zbpf_hook_from_name(const char *name, enum zbpf_hook_id *hook_id_out);
int zbpf_hook_attach(enum zbpf_hook_id hook_id, struct zbpf_prog *prog);
int zbpf_hook_detach(enum zbpf_hook_id hook_id);
struct zbpf_prog *zbpf_hook_get_prog(enum zbpf_hook_id hook_id);
int zbpf_hook_run(enum zbpf_hook_id hook_id, const void *ctx, size_t ctx_len, uint64_t *result);

#ifdef __cplusplus
}
#endif

#endif /* ZBPF_HOOK_H_ */
