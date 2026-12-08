/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ZBPF_H_
#define ZBPF_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zbpf/backend.h>
#include <zbpf/hook.h>
#include <zbpf/isa.h>
#include <zbpf/map.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZBPF_PROG_NAME_MAX 24U

/* Program load flags */
#define ZBPF_LOAD_F_NONE   0U
#define ZBPF_LOAD_F_CTX_RW (1U << 0)

/* Opaque handle for a verified and loaded eBPF program */
struct zbpf_prog;

/* Per-invocation execution context */
struct zbpf_run_ctx {
	const void *ctx;
	size_t ctx_len;
	uint32_t insn_budget;
	uint32_t insns_executed;
	void *ctx_rw;
};

/* Helper argument / return ABI contract (shared by verifier, interpreter, and JIT) */
enum zbpf_arg_type {
	ZBPF_ARG_UNUSED = 0,
	ZBPF_ARG_SCALAR = 1,
};

enum zbpf_ret_type {
	ZBPF_RET_SCALAR = 0,
};

typedef uint64_t (*zbpf_helper_fn_t)(uint64_t r1, uint64_t r2, uint64_t r3,
				     uint64_t r4, uint64_t r5);

struct zbpf_helper_desc {
	uint32_t id;
	const char *name;
	zbpf_helper_fn_t fn;
	uint8_t arg_count;
	enum zbpf_arg_type arg_types[5];
	enum zbpf_ret_type ret_type;
};

/* Built-in helper IDs */
#define ZBPF_HELPER_KTIME_GET_NS 1U
#define ZBPF_HELPER_MAP_GET      2U
#define ZBPF_HELPER_MAP_SET      3U
#define ZBPF_HELPER_MAP_ADD      4U
#define ZBPF_HELPER_LOG_U64      5U

struct zbpf_prog_info {
	char name[ZBPF_PROG_NAME_MAX];
	const char *backend_name;
	uint32_t insn_count;
	uint32_t run_count;
	uint32_t err_count;
	int32_t ref_count;
	int32_t attached_hook;
};

/* Runtime initialization (also invoked automatically via SYS_INIT) */
int zbpf_init(void);

/* Helper registry */
int zbpf_register_helper(const struct zbpf_helper_desc *desc);
const struct zbpf_helper_desc *zbpf_get_helper(uint32_t id);

/* Program lifecycle */
int zbpf_prog_load_raw_flags(const char *name, const uint8_t *bytecode, size_t byte_len,
			     uint32_t flags, struct zbpf_prog **prog_out);
int zbpf_prog_load_raw(const char *name, const uint8_t *bytecode, size_t byte_len,
		       struct zbpf_prog **prog_out);
int zbpf_prog_unload(struct zbpf_prog *prog);
struct zbpf_prog *zbpf_prog_find(const char *name);
int zbpf_prog_run(struct zbpf_prog *prog, struct zbpf_run_ctx *run_ctx, uint64_t *result);
int zbpf_prog_get_info(const struct zbpf_prog *prog, struct zbpf_prog_info *info_out);
size_t zbpf_prog_foreach(void (*cb)(const struct zbpf_prog_info *info, void *user_data),
			 void *user_data);

/*
 * Standard little-endian context layout used by shell demos and tracing hooks.
 * Fixed width, explicit field layout across ILP32 and LP64 targets.
 */
struct zbpf_demo_ctx {
	uint32_t arg0;
	uint32_t arg1;
	uint64_t timestamp_ns;
};

#ifdef __cplusplus
}
#endif

#endif /* ZBPF_H_ */
