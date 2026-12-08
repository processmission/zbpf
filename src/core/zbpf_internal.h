/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ZBPF_INTERNAL_H_
#define ZBPF_INTERNAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zbpf/zbpf.h>

/*
 * Platform-independent virtual bases for offset-based pointer encoding.
 * Keeps BPF registers identical across ILP32 and LP64 without exposing
 * host addresses, isolates nested call frames with 128 KiB guard bands,
 * and ensures non-NULL ctx pointers never collide with 0 within +/-64 KiB.
 */
#define ZBPF_CTX_VBASE    0x00040000ULL
#define ZBPF_FRAME_VBASE  0x00100000ULL
#define ZBPF_FRAME_STRIDE 0x00040000ULL
#define ZBPF_FRAME_GUARD  0x00020000ULL

/* Compact abstract state per instruction (112 bytes) */
struct zbpf_vstate {
	uint64_t frame_init[ZBPF_FRAME_SIZE / 64U];
	uint32_t regs[ZBPF_NUM_REGS];
	uint8_t reachable;
};

struct zbpf_verifier_scratch {
	struct zbpf_vstate *vstates;
	uint64_t *dirty_bitmap;
	uint64_t *can_exit_bitmap;
	uint8_t *subprog_owner;
	void *backing;
};

struct zbpf_prog {
	char name[ZBPF_PROG_NAME_MAX];
	bool in_use;
	bool published;
	bool uses_frame;
	int32_t ref_count;
	int32_t attached_hook;
	uint32_t load_flags;
	uint32_t insn_count;
	uint32_t run_count;
	uint32_t err_count;
	const struct zbpf_backend_ops *backend;
	void *backend_priv;
	zbpf_helper_fn_t helpers[CONFIG_ZBPF_MAX_HELPERS];
	struct zbpf_decoded_insn *insns;
};

static inline int64_t zbpf_jmp_target_pc(uint32_t pc, const struct zbpf_decoded_insn *d)
{
	int64_t rel = (d->opcode == ZBPF_OP_JA32) ? (int64_t)d->imm : (int64_t)d->off;

	return (int64_t)pc + 1 + rel;
}

/* Unified memory management (static pools or private k_heap in zbpf_mem.c) */
struct zbpf_decoded_insn *zbpf_mem_alloc_prog_insns(uint32_t slot_idx, uint32_t insn_count);
void zbpf_mem_free_prog_insns(struct zbpf_decoded_insn *insns);

uint64_t *zbpf_mem_alloc_map_values(uint32_t map_idx, uint32_t max_entries);
void zbpf_mem_free_map_values(uint64_t *values);

int zbpf_mem_acquire_verifier_scratch(uint32_t insn_count, struct zbpf_verifier_scratch *out);
void zbpf_mem_release_verifier_scratch(struct zbpf_verifier_scratch *scratch);

uint8_t *zbpf_mem_alloc_frame(void);
void zbpf_mem_free_frame(uint8_t *frame);

uint8_t *zbpf_mem_alloc_shell_buf(size_t byte_len);
void zbpf_mem_free_shell_buf(uint8_t *buf);

int zbpf_verify_and_decode(const uint8_t *bytecode, size_t byte_len, struct zbpf_prog *prog);

int zbpf_prog_acquire_ref(struct zbpf_prog *prog);
void zbpf_prog_release_ref(struct zbpf_prog *prog);
int zbpf_prog_set_hook_state(struct zbpf_prog *prog, int32_t hook_id, bool attach);

void zbpf_map_subsystem_init(void);
void zbpf_hook_subsystem_init(void);

#endif /* ZBPF_INTERNAL_H_ */
