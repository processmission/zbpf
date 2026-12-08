/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include "zbpf_internal.h"

LOG_MODULE_DECLARE(zbpf, CONFIG_ZBPF_LOG_LEVEL);

enum zbpf_reg_kind {
	ZBPF_RK_UNINIT = 0,
	ZBPF_RK_SCALAR = 1,
	ZBPF_RK_PTR_CTX = 2,
	ZBPF_RK_PTR_FRAME = 3,
};

/*
 * Packed uint32_t register abstract state (avoids signed bitfields):
 *   bits [3:0]  = kind (enum zbpf_reg_kind)
 *   bits [7:4]  = frame_depth (0..7 for PTR_FRAME, 0 otherwise)
 *   bits [31:8] = biased 24-bit unsigned offset (bias 0x00400000);
 *                 0x00ffffffU denotes ZBPF_OFF_UNKNOWN.
 */
#define ZBPF_REG_KIND_MASK       0x0000000FU
#define ZBPF_REG_DEPTH_SHIFT     4U
#define ZBPF_REG_DEPTH_MASK      0x0000000FU
#define ZBPF_REG_OFF_SHIFT       8U
#define ZBPF_REG_OFF_MASK        0x00FFFFFFU
#define ZBPF_REG_OFF_BIAS        0x00400000
#define ZBPF_REG_OFF_UNKNOWN_ENC 0x00FFFFFFU
#define ZBPF_OFF_UNKNOWN         INT32_MIN

#define ZBPF_PTR_OFF_MIN         (-65536)
#define ZBPF_PTR_OFF_MAX         65536

/* Transient verifier flags stored in zbpf_decoded_insn.reserved during verify_dataflow */
#define INSN_F_CTX_UNKNOWN       BIT(0)
#define INSN_F_SUBPROG_ENTRY     BIT(1)
#define INSN_F_SUBPROG_PENDING   BIT(2)

struct zbpf_verify_ctx {
	struct zbpf_prog *prog;
	struct zbpf_verifier_scratch *scratch;
	struct zbpf_vstate *step_cur;
	uint32_t steps;
	uint32_t active_calls[CONFIG_ZBPF_MAX_CALL_DEPTH];
	uint64_t active_frame_init[CONFIG_ZBPF_MAX_CALL_DEPTH][ZBPF_FRAME_SIZE / 64U];
};

static K_MUTEX_DEFINE(zbpf_verifier_lock);
static struct zbpf_verify_ctx zbpf_vctx;

static inline uint32_t reg_make_uninit(void)
{
	return 0U;
}

static inline uint32_t reg_make_scalar(void)
{
	return (uint32_t)ZBPF_RK_SCALAR;
}

static inline uint32_t reg_make_ptr_ctx(int32_t off)
{
	uint32_t enc = (off == ZBPF_OFF_UNKNOWN)
			       ? ZBPF_REG_OFF_UNKNOWN_ENC
			       : ((uint32_t)(off + ZBPF_REG_OFF_BIAS) & ZBPF_REG_OFF_MASK);

	return (uint32_t)ZBPF_RK_PTR_CTX | (enc << ZBPF_REG_OFF_SHIFT);
}

static inline uint32_t reg_make_ptr_frame(uint8_t depth, int32_t off)
{
	uint32_t enc = (uint32_t)(off + ZBPF_REG_OFF_BIAS) & ZBPF_REG_OFF_MASK;

	return (uint32_t)ZBPF_RK_PTR_FRAME |
	       (((uint32_t)depth & ZBPF_REG_DEPTH_MASK) << ZBPF_REG_DEPTH_SHIFT) |
	       (enc << ZBPF_REG_OFF_SHIFT);
}

static inline uint8_t reg_kind(uint32_t reg)
{
	return (uint8_t)(reg & ZBPF_REG_KIND_MASK);
}

static inline uint8_t reg_depth(uint32_t reg)
{
	return (uint8_t)((reg >> ZBPF_REG_DEPTH_SHIFT) & ZBPF_REG_DEPTH_MASK);
}

static inline bool reg_off_is_unknown(uint32_t reg)
{
	return ((reg >> ZBPF_REG_OFF_SHIFT) & ZBPF_REG_OFF_MASK) == ZBPF_REG_OFF_UNKNOWN_ENC;
}

static inline int32_t reg_off(uint32_t reg)
{
	uint32_t enc = (reg >> ZBPF_REG_OFF_SHIFT) & ZBPF_REG_OFF_MASK;

	if (enc == ZBPF_REG_OFF_UNKNOWN_ENC) {
		return ZBPF_OFF_UNKNOWN;
	}

	return (int32_t)enc - ZBPF_REG_OFF_BIAS;
}

static inline uint32_t ctz64(uint64_t w)
{
	uint32_t lo = (uint32_t)w;

	if (lo != 0U) {
		return (uint32_t)(find_lsb_set(lo) - 1U);
	}

	return 32U + (uint32_t)(find_lsb_set((uint32_t)(w >> 32)) - 1U);
}

static inline void bitmap_set(uint64_t *bm, uint32_t idx)
{
	bm[idx / 64U] |= (1ULL << (idx % 64U));
}

static inline void bitmap_clear(uint64_t *bm, uint32_t idx)
{
	bm[idx / 64U] &= ~(1ULL << (idx % 64U));
}

static inline bool bitmap_test(const uint64_t *bm, uint32_t idx)
{
	return (bm[idx / 64U] & (1ULL << (idx % 64U))) != 0ULL;
}

static inline bool frame_bytes_initialized(const uint64_t *frame_init, uint32_t off, uint8_t width)
{
	for (uint32_t b = 0U; b < width; b++) {
		uint32_t idx = off + b;

		if ((frame_init[idx / 64U] & (1ULL << (idx % 64U))) == 0ULL) {
			return false;
		}
	}

	return true;
}

static inline void frame_bytes_mark_init(uint64_t *frame_init, uint32_t off, uint8_t width)
{
	for (uint32_t b = 0U; b < width; b++) {
		uint32_t idx = off + b;

		frame_init[idx / 64U] |= (1ULL << (idx % 64U));
	}
}

static bool is_valid_atomic_imm(int32_t imm)
{
	switch (imm) {
	case (int32_t)ZBPF_ATOMIC_ADD:
	case (int32_t)ZBPF_ATOMIC_OR:
	case (int32_t)ZBPF_ATOMIC_AND:
	case (int32_t)ZBPF_ATOMIC_XOR:
	case (int32_t)(ZBPF_ATOMIC_ADD | ZBPF_ATOMIC_FETCH):
	case (int32_t)(ZBPF_ATOMIC_OR | ZBPF_ATOMIC_FETCH):
	case (int32_t)(ZBPF_ATOMIC_AND | ZBPF_ATOMIC_FETCH):
	case (int32_t)(ZBPF_ATOMIC_XOR | ZBPF_ATOMIC_FETCH):
	case (int32_t)ZBPF_ATOMIC_XCHG:
	case (int32_t)ZBPF_ATOMIC_CMPXCHG:
		return true;
	default:
		return false;
	}
}

static bool is_valid_alu_op(uint8_t cls, uint8_t op, uint8_t src_mode, uint8_t dst, uint8_t src,
			    int16_t off, int32_t imm)
{
	if (dst >= ZBPF_REG_R10) {
		return false;
	}

	if (op == ZBPF_ALU_NEG) {
		return (src_mode == ZBPF_SRC_K) && (src == 0U) && (off == 0) && (imm == 0);
	}

	if (op == ZBPF_ALU_END) {
		if (off != 0 || src != 0U) {
			return false;
		}
		if (cls == ZBPF_CLASS_ALU64 && src_mode != ZBPF_SRC_K) {
			/* Reject 0xdf; only 0xd7 (BSWAP) is valid in ALU64 */
			return false;
		}
		return (imm == 16) || (imm == 32) || (imm == 64);
	}

	if (op == ZBPF_ALU_DIV || op == ZBPF_ALU_MOD) {
		if (off != 0 && off != 1) {
			return false;
		}
		if (src_mode == ZBPF_SRC_K) {
			return src == 0U;
		}
		return (src < ZBPF_NUM_REGS) && (imm == 0);
	}

	if (op == ZBPF_ALU_MOV) {
		if (src_mode == ZBPF_SRC_K) {
			return (src == 0U) && (off == 0);
		}
		if (src >= ZBPF_NUM_REGS || imm != 0) {
			return false;
		}
		if (cls == ZBPF_CLASS_ALU) {
			return (off == 0) || (off == 8) || (off == 16);
		}
		return (off == 0) || (off == 8) || (off == 16) || (off == 32);
	}

	if (off != 0) {
		return false;
	}

	switch (op) {
	case ZBPF_ALU_ADD:
	case ZBPF_ALU_SUB:
	case ZBPF_ALU_MUL:
	case ZBPF_ALU_OR:
	case ZBPF_ALU_AND:
	case ZBPF_ALU_LSH:
	case ZBPF_ALU_RSH:
	case ZBPF_ALU_XOR:
	case ZBPF_ALU_ARSH:
		if (src_mode == ZBPF_SRC_K) {
			return src == 0U;
		}
		return (src < ZBPF_NUM_REGS) && (imm == 0);
	default:
		return false;
	}
}

static bool is_valid_jmp_op(const struct zbpf_decoded_insn *d, uint32_t pc, uint32_t insn_count)
{
	uint8_t cls = ZBPF_CLASS(d->opcode);
	uint8_t op = ZBPF_OP(d->opcode);
	uint8_t src_mode = ZBPF_SRC(d->opcode);

	if (op == ZBPF_JMP_JA) {
		if (src_mode != ZBPF_SRC_K || d->dst_reg != 0U || d->src_reg != 0U) {
			return false;
		}
		if (cls == ZBPF_CLASS_JMP) {
			if (d->imm != 0) {
				return false;
			}
		} else {
			/* JA32 (0x06) carries signed 32-bit offset in imm */
			if (d->off != 0) {
				return false;
			}
		}
		int64_t target = zbpf_jmp_target_pc(pc, d);

		return (target >= 0) && (target < (int64_t)insn_count);
	}

	if (op == ZBPF_JMP_CALL) {
		if (cls != ZBPF_CLASS_JMP || src_mode != ZBPF_SRC_K || d->dst_reg != 0U ||
		    d->off != 0) {
			return false;
		}
		if (d->src_reg == ZBPF_CALL_HELPER) {
			if (d->imm <= 0 || (uint32_t)d->imm >= CONFIG_ZBPF_MAX_HELPERS) {
				return false;
			}
			return zbpf_get_helper((uint32_t)d->imm) != NULL;
		}
		if (d->src_reg == ZBPF_CALL_LOCAL) {
			if ((pc + 1U) >= insn_count) {
				return false;
			}
			int64_t target = (int64_t)pc + 1 + (int64_t)d->imm;

			return (target >= 0) && (target < (int64_t)insn_count);
		}
		return false;
	}

	if (op == ZBPF_JMP_EXIT) {
		return (cls == ZBPF_CLASS_JMP) && (src_mode == ZBPF_SRC_K) && (d->dst_reg == 0U) &&
		       (d->src_reg == 0U) && (d->off == 0) && (d->imm == 0);
	}

	switch (op) {
	case ZBPF_JMP_JEQ:
	case ZBPF_JMP_JGT:
	case ZBPF_JMP_JGE:
	case ZBPF_JMP_JSET:
	case ZBPF_JMP_JNE:
	case ZBPF_JMP_JSGT:
	case ZBPF_JMP_JSGE:
	case ZBPF_JMP_JLT:
	case ZBPF_JMP_JLE:
	case ZBPF_JMP_JSLT:
	case ZBPF_JMP_JSLE: {
		if (d->dst_reg >= ZBPF_NUM_REGS) {
			return false;
		}
		if (src_mode == ZBPF_SRC_K) {
			if (d->src_reg != 0U) {
				return false;
			}
		} else {
			if (d->src_reg >= ZBPF_NUM_REGS || d->imm != 0) {
				return false;
			}
		}
		int64_t target = zbpf_jmp_target_pc(pc, d);

		return (target >= 0) && (target < (int64_t)insn_count);
	}
	default:
		return false;
	}
}

static int decode_and_validate_structure(const uint8_t *bytecode, size_t byte_len,
					 struct zbpf_prog *prog)
{
	if (bytecode == NULL || byte_len == 0U || (byte_len % ZBPF_INSN_BYTES) != 0U ||
	    prog == NULL || prog->insns == NULL) {
		return -EINVAL;
	}

	size_t count = byte_len / ZBPF_INSN_BYTES;

	if (count > CONFIG_ZBPF_MAX_INSNS) {
		return -E2BIG;
	}

	uint32_t insn_count = (uint32_t)count;

	memset(prog->insns, 0, count * sizeof(prog->insns[0]));
	memset(prog->helpers, 0, sizeof(prog->helpers));
	prog->insn_count = insn_count;
	prog->uses_frame = false;

	for (uint32_t i = 0U; i < insn_count; i++) {
		const uint8_t *raw = &bytecode[(size_t)i * ZBPF_INSN_BYTES];
		struct zbpf_decoded_insn *d = &prog->insns[i];

		d->opcode = raw[0];
		d->dst_reg = raw[1] & 0x0fU;
		d->src_reg = (raw[1] >> 4) & 0x0fU;
		d->off = (int16_t)sys_get_le16(&raw[2]);
		d->imm = (int32_t)sys_get_le32(&raw[4]);
		d->mem_region = ZBPF_MEM_REGION_NONE;
		d->is_wide_hi = 0U;
		d->reserved = 0U;
	}

	/* Pass 1: strict opcode, operand, reserved field, and wide-slot validation */
	for (uint32_t i = 0U; i < insn_count; i++) {
		const struct zbpf_decoded_insn *d = &prog->insns[i];
		uint8_t cls = ZBPF_CLASS(d->opcode);
		uint8_t op = ZBPF_OP(d->opcode);
		uint8_t src_mode = ZBPF_SRC(d->opcode);

		if (d->opcode == ZBPF_OP_LD_IMM64) {
			if ((i + 1U) >= insn_count) {
				LOG_WRN("Truncated LD_IMM64 at pc=%u", i);
				return -EINVAL;
			}
			if (d->dst_reg >= ZBPF_REG_R10 || d->src_reg != 0U || d->off != 0) {
				LOG_WRN("Invalid LD_IMM64 fields at pc=%u", i);
				return -EINVAL;
			}
			struct zbpf_decoded_insn *hi = &prog->insns[i + 1U];

			if (hi->opcode != 0U || hi->dst_reg != 0U || hi->src_reg != 0U ||
			    hi->off != 0) {
				LOG_WRN("Invalid LD_IMM64 second slot at pc=%u", i + 1U);
				return -EINVAL;
			}
			hi->is_wide_hi = 1U;
			i++;
			continue;
		}

		switch (cls) {
		case ZBPF_CLASS_ALU:
		case ZBPF_CLASS_ALU64:
			if (!is_valid_alu_op(cls, op, src_mode, d->dst_reg, d->src_reg, d->off,
					     d->imm)) {
				LOG_WRN("Rejected ALU insn op=0x%02x off=%d at pc=%u", d->opcode,
					d->off, i);
				return -EINVAL;
			}
			break;

		case ZBPF_CLASS_JMP:
		case ZBPF_CLASS_JMP32:
			if (!is_valid_jmp_op(d, i, insn_count)) {
				LOG_WRN("Rejected JMP insn op=0x%02x off=%d imm=%d at pc=%u",
					d->opcode, d->off, d->imm, i);
				return -EINVAL;
			}
			break;

		case ZBPF_CLASS_LDX: {
			uint8_t mode = ZBPF_MODE(d->opcode);
			uint8_t sz = ZBPF_SIZE(d->opcode);
			bool size_ok = (mode == ZBPF_MODE_MEM)
					       ? (zbpf_size_to_bytes(sz) != 0U)
					       : ((mode == ZBPF_MODE_MEMSX) &&
						  (sz == ZBPF_SIZE_B || sz == ZBPF_SIZE_H ||
						   sz == ZBPF_SIZE_W));

			if (!size_ok || d->dst_reg >= ZBPF_REG_R10 || d->src_reg >= ZBPF_NUM_REGS ||
			    d->imm != 0) {
				LOG_WRN("Rejected LDX insn op=0x%02x at pc=%u", d->opcode, i);
				return -EINVAL;
			}
			break;
		}

		case ZBPF_CLASS_STX: {
			uint8_t mode = ZBPF_MODE(d->opcode);
			uint8_t sz = ZBPF_SIZE(d->opcode);

			if (mode == ZBPF_MODE_MEM) {
				if (zbpf_size_to_bytes(sz) == 0U || d->dst_reg >= ZBPF_NUM_REGS ||
				    d->src_reg >= ZBPF_NUM_REGS || d->imm != 0) {
					LOG_WRN("Rejected STX insn op=0x%02x at pc=%u", d->opcode,
						i);
					return -EINVAL;
				}
			} else if (mode == ZBPF_MODE_ATOMIC) {
				bool writes_src = ((d->imm & (int32_t)ZBPF_ATOMIC_FETCH) != 0) &&
						  (d->imm != (int32_t)ZBPF_ATOMIC_CMPXCHG);

				if ((sz != ZBPF_SIZE_W && sz != ZBPF_SIZE_DW) ||
				    d->dst_reg >= ZBPF_NUM_REGS || d->src_reg >= ZBPF_NUM_REGS ||
				    !is_valid_atomic_imm(d->imm) ||
				    (writes_src && d->src_reg >= ZBPF_REG_R10)) {
					LOG_WRN("Rejected ATOMIC op=0x%02x imm=0x%x src=%u at pc=%u",
						d->opcode, (unsigned int)d->imm, d->src_reg, i);
					return -EINVAL;
				}
			} else {
				LOG_WRN("Rejected STX mode op=0x%02x at pc=%u", d->opcode, i);
				return -EINVAL;
			}
			break;
		}

		case ZBPF_CLASS_ST:
			if (ZBPF_MODE(d->opcode) != ZBPF_MODE_MEM ||
			    zbpf_size_to_bytes(ZBPF_SIZE(d->opcode)) == 0U ||
			    d->dst_reg >= ZBPF_NUM_REGS || d->src_reg != 0U) {
				LOG_WRN("Rejected ST insn op=0x%02x at pc=%u", d->opcode, i);
				return -EINVAL;
			}
			break;

		default:
			LOG_WRN("Unsupported opcode 0x%02x at pc=%u", d->opcode, i);
			return -EINVAL;
		}
	}

	/* Ensure no jump or local CALL targets the high slot of an LD_IMM64 instruction */
	for (uint32_t i = 0U; i < insn_count; i++) {
		const struct zbpf_decoded_insn *d = &prog->insns[i];

		if (d->is_wide_hi) {
			continue;
		}

		uint8_t cls = ZBPF_CLASS(d->opcode);
		uint8_t op = ZBPF_OP(d->opcode);

		if (cls == ZBPF_CLASS_JMP || cls == ZBPF_CLASS_JMP32) {
			if (op == ZBPF_JMP_EXIT) {
				continue;
			}
			if (op == ZBPF_JMP_CALL) {
				if (d->src_reg == ZBPF_CALL_LOCAL) {
					int64_t target = (int64_t)i + 1 + (int64_t)d->imm;

					if (target < 0 || target >= (int64_t)insn_count ||
					    prog->insns[target].is_wide_hi) {
						LOG_WRN("Local CALL target %lld invalid at pc=%u",
							(long long)target, i);
						return -EINVAL;
					}
				}
				continue;
			}

			int64_t target = zbpf_jmp_target_pc(i, d);

			if (target < 0 || target >= (int64_t)insn_count ||
			    prog->insns[target].is_wide_hi) {
				LOG_WRN("Jump target %lld lands on invalid slot from pc=%u",
					(long long)target, i);
				return -EINVAL;
			}
		}
	}

	return 0;
}

static int claim_subprog_pc(struct zbpf_prog *prog, struct zbpf_verifier_scratch *scratch,
			    uint32_t next_pc, uint8_t owner_id)
{
	uint8_t existing = scratch->subprog_owner[next_pc];

	if (existing == 0U) {
		if ((prog->insns[next_pc].reserved & INSN_F_SUBPROG_PENDING) != 0U) {
			LOG_WRN("Control flow enters subprogram entry at pc=%u", next_pc);
			return -EACCES;
		}
		scratch->subprog_owner[next_pc] = owner_id;
		bitmap_set(scratch->dirty_bitmap, next_pc);
		return 0;
	}

	if (existing != owner_id) {
		LOG_WRN("Overlapping subprogram ownership at pc=%u (%u vs %u)", next_pc, existing,
			owner_id);
		return -EACCES;
	}

	return 0;
}

static bool pop_any_dirty(uint64_t *dirty_bitmap, uint32_t words, uint32_t *pc_out)
{
	for (uint32_t w = 0U; w < words; w++) {
		uint64_t bits = dirty_bitmap[w];

		if (bits != 0ULL) {
			uint32_t bit = ctz64(bits);

			dirty_bitmap[w] = bits & ~(1ULL << bit);
			*pc_out = (w * 64U) + bit;
			return true;
		}
	}

	return false;
}

static int build_subprog_ownership(struct zbpf_prog *prog, struct zbpf_verifier_scratch *scratch)
{
	uint32_t insn_count = prog->insn_count;
	uint32_t words = (uint32_t)DIV_ROUND_UP((size_t)insn_count, 64U);
	uint8_t owner_id = 0U;

	prog->insns[0].reserved |= INSN_F_SUBPROG_PENDING;

	for (uint32_t i = 0U; i < insn_count; i++) {
		const struct zbpf_decoded_insn *d = &prog->insns[i];

		if (!d->is_wide_hi && d->opcode == ZBPF_OP_CALL &&
		    d->src_reg == ZBPF_CALL_LOCAL) {
			uint32_t target = (uint32_t)((int64_t)i + 1 + (int64_t)d->imm);

			prog->insns[target].reserved |= INSN_F_SUBPROG_PENDING;
		}
	}

	for (uint32_t entry = 0U; entry < insn_count; entry++) {
		if ((prog->insns[entry].reserved & INSN_F_SUBPROG_PENDING) == 0U) {
			continue;
		}

		prog->insns[entry].reserved &= (uint8_t)~INSN_F_SUBPROG_PENDING;
		prog->insns[entry].reserved |= INSN_F_SUBPROG_ENTRY;

		if (scratch->subprog_owner[entry] != 0U) {
			LOG_WRN("Subprogram entry pc=%u overlaps another subprogram", entry);
			return -EACCES;
		}
		if (owner_id == UINT8_MAX) {
			LOG_WRN("Too many distinct local subprograms");
			return -E2BIG;
		}

		owner_id++;
		scratch->subprog_owner[entry] = owner_id;
		bitmap_set(scratch->dirty_bitmap, entry);

		uint32_t pc = 0U;

		while (pop_any_dirty(scratch->dirty_bitmap, words, &pc)) {
			const struct zbpf_decoded_insn *d = &prog->insns[pc];
			int ret;

			if (d->opcode == ZBPF_OP_LD_IMM64) {
				scratch->subprog_owner[pc + 1U] = owner_id;
				if ((pc + 2U) < insn_count) {
					ret = claim_subprog_pc(prog, scratch, pc + 2U, owner_id);
					if (ret != 0) {
						return ret;
					}
				}
				continue;
			}

			uint8_t cls = ZBPF_CLASS(d->opcode);
			uint8_t op = ZBPF_OP(d->opcode);

			if (cls == ZBPF_CLASS_JMP || cls == ZBPF_CLASS_JMP32) {
				if (op == ZBPF_JMP_EXIT) {
					continue;
				}
				if (op == ZBPF_JMP_JA) {
					uint32_t target = (uint32_t)zbpf_jmp_target_pc(pc, d);

					ret = claim_subprog_pc(prog, scratch, target, owner_id);
					if (ret != 0) {
						return ret;
					}
					continue;
				}
				if (op == ZBPF_JMP_CALL) {
					if ((pc + 1U) < insn_count) {
						ret = claim_subprog_pc(prog, scratch, pc + 1U,
								       owner_id);
						if (ret != 0) {
							return ret;
						}
					}
					continue;
				}

				/* Conditional branch */
				if ((pc + 1U) < insn_count) {
					ret = claim_subprog_pc(prog, scratch, pc + 1U, owner_id);
					if (ret != 0) {
						return ret;
					}
				}
				uint32_t target = (uint32_t)zbpf_jmp_target_pc(pc, d);

				ret = claim_subprog_pc(prog, scratch, target, owner_id);
				if (ret != 0) {
					return ret;
				}
				continue;
			}

			if ((pc + 1U) < insn_count) {
				ret = claim_subprog_pc(prog, scratch, pc + 1U, owner_id);
				if (ret != 0) {
					return ret;
				}
			}
		}
	}

	return 0;
}

static uint32_t join_reg(uint32_t a, uint32_t b)
{
	if (a == b) {
		return a;
	}

	uint8_t ka = reg_kind(a);
	uint8_t kb = reg_kind(b);

	if (ka == ZBPF_RK_UNINIT || kb == ZBPF_RK_UNINIT) {
		return reg_make_uninit();
	}
	if (ka == ZBPF_RK_SCALAR && kb == ZBPF_RK_SCALAR) {
		return reg_make_scalar();
	}
	if (ka == ZBPF_RK_PTR_CTX && kb == ZBPF_RK_PTR_CTX) {
		return reg_make_ptr_ctx(ZBPF_OFF_UNKNOWN);
	}

	/* PTR_FRAME requires identical (frame_depth, off); handled by a == b */
	return reg_make_uninit();
}

static bool join_state(struct zbpf_vstate *dst, const struct zbpf_vstate *src)
{
	if (dst->reachable == 0U) {
		*dst = *src;
		dst->reachable = 1U;
		return true;
	}

	bool changed = false;

	for (uint32_t r = 0U; r < ZBPF_NUM_REGS; r++) {
		uint32_t merged = join_reg(dst->regs[r], src->regs[r]);

		if (merged != dst->regs[r]) {
			dst->regs[r] = merged;
			changed = true;
		}
	}

	for (uint32_t i = 0U; i < (ZBPF_FRAME_SIZE / 64U); i++) {
		uint64_t merged = dst->frame_init[i] & src->frame_init[i];

		if (merged != dst->frame_init[i]) {
			dst->frame_init[i] = merged;
			changed = true;
		}
	}

	return changed;
}

static void propagate_edge(struct zbpf_verifier_scratch *scratch, uint32_t target,
			   const struct zbpf_vstate *cur)
{
	if (join_state(&scratch->vstates[target], cur)) {
		bitmap_set(scratch->dirty_bitmap, target);
	}
}

static int merge_mem_region(struct zbpf_decoded_insn *d, uint8_t new_region, bool is_ctx_unknown)
{
	if (new_region == ZBPF_MEM_REGION_CTX) {
		if (d->mem_region == ZBPF_MEM_REGION_NONE ||
		    d->mem_region == ZBPF_MEM_REGION_CTX) {
			d->mem_region = ZBPF_MEM_REGION_CTX;
			if (is_ctx_unknown) {
				d->reserved |= INSN_F_CTX_UNKNOWN;
			}
			return 0;
		}
		/* Prevent unbounded PTR_CTX arithmetic from wrapping into FRAME virtual space */
		if (is_ctx_unknown) {
			return -EACCES;
		}
		d->mem_region = ZBPF_MEM_REGION_ANY;
		return 0;
	}

	if (d->mem_region == ZBPF_MEM_REGION_NONE || d->mem_region == ZBPF_MEM_REGION_FRAME) {
		d->mem_region = ZBPF_MEM_REGION_FRAME;
		return 0;
	}
	if ((d->reserved & INSN_F_CTX_UNKNOWN) != 0U) {
		return -EACCES;
	}
	d->mem_region = ZBPF_MEM_REGION_ANY;
	return 0;
}

static bool pop_owner_dirty(struct zbpf_verifier_scratch *scratch, uint8_t owner_id,
			    uint32_t min_word, uint32_t max_word, uint32_t *pc_out)
{
	for (uint32_t w = min_word; w <= max_word; w++) {
		uint64_t pending = scratch->dirty_bitmap[w];

		while (pending != 0ULL) {
			uint32_t bit = ctz64(pending);
			uint32_t pc = (w * 64U) + bit;

			pending &= pending - 1ULL;
			if (scratch->subprog_owner[pc] == owner_id) {
				scratch->dirty_bitmap[w] &= ~(1ULL << bit);
				*pc_out = pc;
				return true;
			}
		}
	}

	return false;
}

static bool insn_succ_can_exit(const struct zbpf_prog *prog, const uint64_t *can_exit_bitmap,
			       uint32_t pc)
{
	const struct zbpf_decoded_insn *d = &prog->insns[pc];

	if (d->opcode == ZBPF_OP_LD_IMM64) {
		return ((pc + 2U) < prog->insn_count) && bitmap_test(can_exit_bitmap, pc + 2U);
	}

	uint8_t cls = ZBPF_CLASS(d->opcode);
	uint8_t op = ZBPF_OP(d->opcode);

	if (cls == ZBPF_CLASS_JMP || cls == ZBPF_CLASS_JMP32) {
		if (op == ZBPF_JMP_EXIT) {
			return true;
		}
		if (op == ZBPF_JMP_JA) {
			uint32_t target = (uint32_t)zbpf_jmp_target_pc(pc, d);

			return bitmap_test(can_exit_bitmap, target);
		}
		if (op == ZBPF_JMP_CALL) {
			return ((pc + 1U) < prog->insn_count) &&
			       bitmap_test(can_exit_bitmap, pc + 1U);
		}

		uint32_t target = (uint32_t)zbpf_jmp_target_pc(pc, d);

		return (((pc + 1U) < prog->insn_count) && bitmap_test(can_exit_bitmap, pc + 1U)) ||
		       bitmap_test(can_exit_bitmap, target);
	}

	return ((pc + 1U) < prog->insn_count) && bitmap_test(can_exit_bitmap, pc + 1U);
}

static int verify_subprog_can_exit(struct zbpf_verify_ctx *ctx, uint8_t owner_id, uint32_t min_pc,
				   uint32_t max_pc)
{
	const struct zbpf_prog *prog = ctx->prog;
	struct zbpf_verifier_scratch *scratch = ctx->scratch;
	bool has_exit = false;

	for (uint32_t i = min_pc; i <= max_pc; i++) {
		if (scratch->subprog_owner[i] != owner_id) {
			continue;
		}
		bitmap_clear(scratch->can_exit_bitmap, i);
		if (scratch->vstates[i].reachable != 0U && !prog->insns[i].is_wide_hi &&
		    prog->insns[i].opcode == ZBPF_OP_EXIT) {
			bitmap_set(scratch->can_exit_bitmap, i);
			has_exit = true;
		}
	}

	if (!has_exit) {
		LOG_WRN("Subprogram owner=%u has no reachable EXIT", owner_id);
		return -EACCES;
	}

	bool changed = true;
	bool descending = true;

	while (changed) {
		changed = false;
		if (descending) {
			for (uint32_t i = max_pc + 1U; i-- > min_pc;) {
				if (scratch->subprog_owner[i] != owner_id ||
				    scratch->vstates[i].reachable == 0U ||
				    prog->insns[i].is_wide_hi ||
				    bitmap_test(scratch->can_exit_bitmap, i)) {
					continue;
				}
				if (insn_succ_can_exit(prog, scratch->can_exit_bitmap, i)) {
					bitmap_set(scratch->can_exit_bitmap, i);
					changed = true;
				}
			}
		} else {
			for (uint32_t i = min_pc; i <= max_pc; i++) {
				if (scratch->subprog_owner[i] != owner_id ||
				    scratch->vstates[i].reachable == 0U ||
				    prog->insns[i].is_wide_hi ||
				    bitmap_test(scratch->can_exit_bitmap, i)) {
					continue;
				}
				if (insn_succ_can_exit(prog, scratch->can_exit_bitmap, i)) {
					bitmap_set(scratch->can_exit_bitmap, i);
					changed = true;
				}
			}
		}
		descending = !descending;
	}

	for (uint32_t i = min_pc; i <= max_pc; i++) {
		if (scratch->subprog_owner[i] == owner_id && scratch->vstates[i].reachable != 0U &&
		    !prog->insns[i].is_wide_hi && !bitmap_test(scratch->can_exit_bitmap, i)) {
			LOG_WRN("Unbounded loop detected at pc=%u (cannot reach EXIT)", i);
			return -EACCES;
		}
	}

	return 0;
}

static bool is_same_region_ptr_cmp(uint8_t op, uint32_t dst_reg, uint32_t src_reg)
{
	switch (op) {
	case ZBPF_JMP_JEQ:
	case ZBPF_JMP_JNE:
	case ZBPF_JMP_JGT:
	case ZBPF_JMP_JGE:
	case ZBPF_JMP_JLT:
	case ZBPF_JMP_JLE:
		break;
	default:
		return false;
	}

	uint8_t dk = reg_kind(dst_reg);
	uint8_t sk = reg_kind(src_reg);

	if (dk == ZBPF_RK_PTR_CTX && sk == ZBPF_RK_PTR_CTX) {
		return true;
	}
	if (dk == ZBPF_RK_PTR_FRAME && sk == ZBPF_RK_PTR_FRAME &&
	    reg_depth(dst_reg) == reg_depth(src_reg)) {
		return true;
	}

	return false;
}

static int verify_subprog(struct zbpf_verify_ctx *ctx, uint32_t entry_pc, uint8_t depth,
			  uint8_t commit_min_depth, const uint32_t entry_args[5],
			  uint32_t *ret_r0_out)
{
	struct zbpf_prog *prog = ctx->prog;
	struct zbpf_verifier_scratch *scratch = ctx->scratch;
	uint32_t insn_count = prog->insn_count;
	uint8_t owner_id = scratch->subprog_owner[entry_pc];

	if (owner_id == 0U) {
		return -EACCES;
	}

	ctx->active_calls[depth] = entry_pc;

	/* Reset only this subprogram's slots so caller vstates remain intact */
	uint32_t min_pc = entry_pc;
	uint32_t max_pc = entry_pc;

	for (uint32_t i = 0U; i < insn_count; i++) {
		if (scratch->subprog_owner[i] == owner_id) {
			if (i < min_pc) {
				min_pc = i;
			}
			if (i > max_pc) {
				max_pc = i;
			}
			memset(&scratch->vstates[i], 0, sizeof(scratch->vstates[i]));
			bitmap_clear(scratch->dirty_bitmap, i);
		}
	}

	uint32_t min_word = min_pc / 64U;
	uint32_t max_word = max_pc / 64U;

	struct zbpf_vstate *init = &scratch->vstates[entry_pc];

	init->reachable = 1U;
	for (uint32_t a = 0U; a < 5U; a++) {
		init->regs[ZBPF_REG_R1 + a] = entry_args[a];
	}
	init->regs[ZBPF_REG_R10] = reg_make_ptr_frame(depth, (int32_t)ZBPF_FRAME_SIZE);
	bitmap_set(scratch->dirty_bitmap, entry_pc);

	/*
	 * While following the unconditional entry chain (before any conditional
	 * branch or revisited node), stores to ancestor frames strictly dominate
	 * every EXIT in this subprogram and may safely update active_frame_init.
	 */
	bool in_entry_dom = true;
	uint32_t pc = 0U;

	while (pop_owner_dirty(scratch, owner_id, min_word, max_word, &pc)) {
		if (ctx->steps >= CONFIG_ZBPF_VERIFIER_MAX_STEPS) {
			LOG_WRN("Verifier step budget (%u) exceeded at pc=%u",
				CONFIG_ZBPF_VERIFIER_MAX_STEPS, pc);
			return -E2BIG;
		}
		ctx->steps++;

		struct zbpf_decoded_insn *d = &prog->insns[pc];

		if (d->is_wide_hi || scratch->vstates[pc].reachable == 0U) {
			continue;
		}

		struct zbpf_vstate *cur = ctx->step_cur;

		*cur = scratch->vstates[pc];
		uint8_t cls = ZBPF_CLASS(d->opcode);
		uint8_t op = ZBPF_OP(d->opcode);
		uint8_t src_mode = ZBPF_SRC(d->opcode);

		if (d->opcode == ZBPF_OP_LD_IMM64) {
			cur->regs[d->dst_reg] = reg_make_scalar();
			if ((pc + 2U) >= insn_count) {
				LOG_WRN("Fallthrough after LD_IMM64 at pc=%u", pc);
				return -EACCES;
			}
			if (scratch->vstates[pc + 2U].reachable != 0U) {
				in_entry_dom = false;
			}
			propagate_edge(scratch, pc + 2U, cur);
			continue;
		}

		switch (cls) {
		case ZBPF_CLASS_ALU:
		case ZBPF_CLASS_ALU64: {
			uint32_t dst_st = cur->regs[d->dst_reg];
			uint8_t dst_rk = reg_kind(dst_st);

			if (op == ZBPF_ALU_MOV) {
				if (src_mode == ZBPF_SRC_K) {
					cur->regs[d->dst_reg] = reg_make_scalar();
				} else {
					uint32_t src_st = cur->regs[d->src_reg];
					uint8_t src_rk = reg_kind(src_st);

					if (src_rk == ZBPF_RK_UNINIT) {
						LOG_WRN("Read of uninit R%u at pc=%u", d->src_reg,
							pc);
						return -EACCES;
					}
					if (d->off != 0 || cls == ZBPF_CLASS_ALU) {
						if (src_rk != ZBPF_RK_SCALAR) {
							LOG_WRN("MOV32/MOVSX of pointer at pc=%u",
								pc);
							return -EACCES;
						}
						cur->regs[d->dst_reg] = reg_make_scalar();
					} else {
						cur->regs[d->dst_reg] = src_st;
					}
				}
			} else if (cls == ZBPF_CLASS_ALU64 && src_mode == ZBPF_SRC_K &&
				   (op == ZBPF_ALU_ADD || op == ZBPF_ALU_SUB) &&
				   (dst_rk == ZBPF_RK_PTR_CTX || dst_rk == ZBPF_RK_PTR_FRAME)) {
				if (dst_rk == ZBPF_RK_PTR_CTX && reg_off_is_unknown(dst_st)) {
					cur->regs[d->dst_reg] = reg_make_ptr_ctx(ZBPF_OFF_UNKNOWN);
				} else {
					int64_t delta = (op == ZBPF_ALU_ADD) ? (int64_t)d->imm
									     : -(int64_t)d->imm;
					int64_t next_off = (int64_t)reg_off(dst_st) + delta;

					if (next_off < ZBPF_PTR_OFF_MIN ||
					    next_off > ZBPF_PTR_OFF_MAX) {
						LOG_WRN("Pointer offset out of range at pc=%u", pc);
						return -EACCES;
					}
					if (dst_rk == ZBPF_RK_PTR_CTX) {
						cur->regs[d->dst_reg] =
							reg_make_ptr_ctx((int32_t)next_off);
					} else {
						cur->regs[d->dst_reg] = reg_make_ptr_frame(
							reg_depth(dst_st), (int32_t)next_off);
					}
				}
			} else if (cls == ZBPF_CLASS_ALU64 && src_mode == ZBPF_SRC_X &&
				   op == ZBPF_ALU_ADD &&
				   ((dst_rk == ZBPF_RK_PTR_CTX &&
				     reg_kind(cur->regs[d->src_reg]) == ZBPF_RK_SCALAR) ||
				    (dst_rk == ZBPF_RK_SCALAR &&
				     reg_kind(cur->regs[d->src_reg]) == ZBPF_RK_PTR_CTX))) {
				cur->regs[d->dst_reg] = reg_make_ptr_ctx(ZBPF_OFF_UNKNOWN);
			} else if (cls == ZBPF_CLASS_ALU64 && src_mode == ZBPF_SRC_X &&
				   op == ZBPF_ALU_SUB && dst_rk == ZBPF_RK_PTR_CTX &&
				   reg_kind(cur->regs[d->src_reg]) == ZBPF_RK_SCALAR) {
				cur->regs[d->dst_reg] = reg_make_ptr_ctx(ZBPF_OFF_UNKNOWN);
			} else if (cls == ZBPF_CLASS_ALU64 && src_mode == ZBPF_SRC_X &&
				   op == ZBPF_ALU_SUB &&
				   ((dst_rk == ZBPF_RK_PTR_CTX &&
				     reg_kind(cur->regs[d->src_reg]) == ZBPF_RK_PTR_CTX) ||
				    (dst_rk == ZBPF_RK_PTR_FRAME &&
				     reg_kind(cur->regs[d->src_reg]) == ZBPF_RK_PTR_FRAME &&
				     reg_depth(dst_st) == reg_depth(cur->regs[d->src_reg])))) {
				cur->regs[d->dst_reg] = reg_make_scalar();
			} else {
				if (dst_rk != ZBPF_RK_SCALAR) {
					LOG_WRN("Non-scalar dst R%u in ALU at pc=%u", d->dst_reg,
						pc);
					return -EACCES;
				}
				if (src_mode == ZBPF_SRC_X && op != ZBPF_ALU_END &&
				    reg_kind(cur->regs[d->src_reg]) != ZBPF_RK_SCALAR) {
					LOG_WRN("Non-scalar src R%u in ALU at pc=%u", d->src_reg,
						pc);
					return -EACCES;
				}
				cur->regs[d->dst_reg] = reg_make_scalar();
			}

			if ((pc + 1U) >= insn_count) {
				LOG_WRN("Program falls through without EXIT at pc=%u", pc);
				return -EACCES;
			}
			if (scratch->vstates[pc + 1U].reachable != 0U) {
				in_entry_dom = false;
			}
			propagate_edge(scratch, pc + 1U, cur);
			break;
		}

		case ZBPF_CLASS_LDX: {
			uint8_t width = zbpf_size_to_bytes(ZBPF_SIZE(d->opcode));
			uint32_t ptr_st = cur->regs[d->src_reg];
			uint8_t rk = reg_kind(ptr_st);
			int ret;

			if (rk == ZBPF_RK_PTR_CTX) {
				bool is_unk = reg_off_is_unknown(ptr_st);

				if (!is_unk) {
					int64_t eff = (int64_t)reg_off(ptr_st) + (int64_t)d->off;

					if (eff < 0 || eff > (int64_t)(INT32_MAX - width)) {
						LOG_WRN("Invalid ctx load offset at pc=%u", pc);
						return -EACCES;
					}
				}
				ret = merge_mem_region(d, ZBPF_MEM_REGION_CTX, is_unk);
				if (ret != 0) {
					LOG_WRN("Unsafe CTX(unknown)/FRAME merge at pc=%u", pc);
					return ret;
				}
			} else if (rk == ZBPF_RK_PTR_FRAME) {
				uint8_t fd = reg_depth(ptr_st);
				int64_t eff = (int64_t)reg_off(ptr_st) + (int64_t)d->off;

				if (fd > depth || eff < 0 ||
				    (eff + width) > (int64_t)ZBPF_FRAME_SIZE) {
					LOG_WRN("Frame load OOB at pc=%u (off=%lld, w=%u)", pc,
						(long long)eff, width);
					return -EACCES;
				}
				const uint64_t *fi = (fd == depth) ? cur->frame_init
								   : ctx->active_frame_init[fd];

				if (!frame_bytes_initialized(fi, (uint32_t)eff, width)) {
					LOG_WRN("Read of uninit frame bytes at pc=%u", pc);
					return -EACCES;
				}
				ret = merge_mem_region(d, ZBPF_MEM_REGION_FRAME, false);
				if (ret != 0) {
					LOG_WRN("Unsafe CTX(unknown)/FRAME merge at pc=%u", pc);
					return ret;
				}
				prog->uses_frame = true;
			} else {
				LOG_WRN("LDX through non-pointer R%u at pc=%u", d->src_reg, pc);
				return -EACCES;
			}

			cur->regs[d->dst_reg] = reg_make_scalar();

			if ((pc + 1U) >= insn_count) {
				LOG_WRN("Program falls through without EXIT at pc=%u", pc);
				return -EACCES;
			}
			if (scratch->vstates[pc + 1U].reachable != 0U) {
				in_entry_dom = false;
			}
			propagate_edge(scratch, pc + 1U, cur);
			break;
		}

		case ZBPF_CLASS_STX:
		case ZBPF_CLASS_ST: {
			uint8_t width = zbpf_size_to_bytes(ZBPF_SIZE(d->opcode));
			bool is_atomic = (cls == ZBPF_CLASS_STX) &&
					 (ZBPF_MODE(d->opcode) == ZBPF_MODE_ATOMIC);
			uint32_t dst_st = cur->regs[d->dst_reg];
			uint8_t dst_rk = reg_kind(dst_st);
			int ret;

			if (cls == ZBPF_CLASS_STX &&
			    reg_kind(cur->regs[d->src_reg]) != ZBPF_RK_SCALAR) {
				LOG_WRN("Store of non-scalar R%u at pc=%u", d->src_reg, pc);
				return -EACCES;
			}
			if (is_atomic && d->imm == (int32_t)ZBPF_ATOMIC_CMPXCHG &&
			    reg_kind(cur->regs[ZBPF_REG_R0]) != ZBPF_RK_SCALAR) {
				LOG_WRN("CMPXCHG requires scalar R0 at pc=%u", pc);
				return -EACCES;
			}

			if (dst_rk == ZBPF_RK_PTR_CTX) {
				if ((prog->load_flags & ZBPF_LOAD_F_CTX_RW) == 0U) {
					LOG_WRN("Write to read-only ctx R%u at pc=%u", d->dst_reg,
						pc);
					return -EACCES;
				}
				bool is_unk = reg_off_is_unknown(dst_st);

				if (!is_unk) {
					int64_t eff = (int64_t)reg_off(dst_st) + (int64_t)d->off;

					if (eff < 0 || eff > (int64_t)(INT32_MAX - width)) {
						LOG_WRN("Invalid ctx store offset at pc=%u", pc);
						return -EACCES;
					}
				}
				ret = merge_mem_region(d, ZBPF_MEM_REGION_CTX, is_unk);
				if (ret != 0) {
					LOG_WRN("Unsafe CTX(unknown)/FRAME merge at pc=%u", pc);
					return ret;
				}
			} else if (dst_rk == ZBPF_RK_PTR_FRAME) {
				uint8_t fd = reg_depth(dst_st);
				int64_t eff = (int64_t)reg_off(dst_st) + (int64_t)d->off;

				if (fd > depth || eff < 0 ||
				    (eff + width) > (int64_t)ZBPF_FRAME_SIZE) {
					LOG_WRN("Frame store OOB at pc=%u (off=%lld, w=%u)", pc,
						(long long)eff, width);
					return -EACCES;
				}
				if (is_atomic) {
					const uint64_t *fi = (fd == depth)
								     ? cur->frame_init
								     : ctx->active_frame_init[fd];

					if (!frame_bytes_initialized(fi, (uint32_t)eff, width)) {
						LOG_WRN("Atomic RMW on uninit frame at pc=%u", pc);
						return -EACCES;
					}
				}
				ret = merge_mem_region(d, ZBPF_MEM_REGION_FRAME, false);
				if (ret != 0) {
					LOG_WRN("Unsafe CTX(unknown)/FRAME merge at pc=%u", pc);
					return ret;
				}
				if (fd == depth) {
					frame_bytes_mark_init(cur->frame_init, (uint32_t)eff,
							      width);
				} else if (in_entry_dom && fd >= commit_min_depth) {
					frame_bytes_mark_init(ctx->active_frame_init[fd],
							      (uint32_t)eff, width);
				}
				prog->uses_frame = true;
			} else {
				LOG_WRN("Store through non-pointer R%u at pc=%u", d->dst_reg, pc);
				return -EACCES;
			}

			if (is_atomic) {
				if (d->imm == (int32_t)ZBPF_ATOMIC_CMPXCHG) {
					cur->regs[ZBPF_REG_R0] = reg_make_scalar();
				} else if ((d->imm & (int32_t)ZBPF_ATOMIC_FETCH) != 0) {
					cur->regs[d->src_reg] = reg_make_scalar();
				}
			}

			if ((pc + 1U) >= insn_count) {
				LOG_WRN("Program falls through without EXIT at pc=%u", pc);
				return -EACCES;
			}
			if (scratch->vstates[pc + 1U].reachable != 0U) {
				in_entry_dom = false;
			}
			propagate_edge(scratch, pc + 1U, cur);
			break;
		}

		case ZBPF_CLASS_JMP:
		case ZBPF_CLASS_JMP32:
			if (op == ZBPF_JMP_JA) {
				uint32_t target = (uint32_t)zbpf_jmp_target_pc(pc, d);

				if (scratch->vstates[target].reachable != 0U) {
					in_entry_dom = false;
				}
				propagate_edge(scratch, target, cur);
			} else if (op == ZBPF_JMP_EXIT) {
				uint32_t r0 = cur->regs[ZBPF_REG_R0];

				if (depth == 0U) {
					if (reg_kind(r0) != ZBPF_RK_SCALAR) {
						LOG_WRN("EXIT with non-scalar R0 at pc=%u", pc);
						return -EACCES;
					}
				} else if (reg_kind(r0) == ZBPF_RK_PTR_FRAME &&
					   reg_depth(r0) == depth) {
					LOG_WRN("Callee EXIT leaks local frame pointer at pc=%u",
						pc);
					return -EACCES;
				}
				in_entry_dom = false;
			} else if (op == ZBPF_JMP_CALL) {
				if (d->src_reg == ZBPF_CALL_HELPER) {
					const struct zbpf_helper_desc *h =
						zbpf_get_helper((uint32_t)d->imm);

					if (h == NULL || h->fn == NULL) {
						LOG_WRN("Unknown helper id=%d at pc=%u", d->imm,
							pc);
						return -EACCES;
					}
					for (uint8_t a = 0U; a < h->arg_count; a++) {
						uint8_t rk = reg_kind(cur->regs[ZBPF_REG_R1 + a]);

						if (h->arg_types[a] == ZBPF_ARG_SCALAR &&
						    rk != ZBPF_RK_SCALAR) {
							LOG_WRN("Helper %u arg R%u must be scalar "
								"at pc=%u",
								h->id, ZBPF_REG_R1 + a, pc);
							return -EACCES;
						}
					}
					prog->helpers[h->id] = h->fn;
					cur->regs[ZBPF_REG_R0] = reg_make_scalar();
				} else {
					uint32_t target =
						(uint32_t)((int64_t)pc + 1 + (int64_t)d->imm);

					for (uint8_t k = 0U; k <= depth; k++) {
						if (ctx->active_calls[k] == target) {
							LOG_WRN("Recursive local CALL to pc=%u "
								"from pc=%u",
								target, pc);
							return -EACCES;
						}
					}
					if ((uint32_t)depth + 1U >= CONFIG_ZBPF_MAX_CALL_DEPTH) {
						LOG_WRN("Local CALL depth limit exceeded at pc=%u",
							pc);
						return -EACCES;
					}

					uint32_t call_args[5];

					for (uint32_t a = 0U; a < 5U; a++) {
						call_args[a] = cur->regs[ZBPF_REG_R1 + a];
					}
					memcpy(ctx->active_frame_init[depth], cur->frame_init,
					       sizeof(cur->frame_init));

					uint8_t child_commit_min =
						in_entry_dom ? commit_min_depth : depth;
					uint32_t callee_r0 = reg_make_uninit();
					int ret = verify_subprog(ctx, target, depth + 1U,
								 child_commit_min, call_args,
								 &callee_r0);

					if (ret != 0) {
						return ret;
					}

					/* Reload caller state (shared step_cur was reused) */
					*cur = scratch->vstates[pc];
					memcpy(cur->frame_init, ctx->active_frame_init[depth],
					       sizeof(cur->frame_init));
					cur->regs[ZBPF_REG_R0] = callee_r0;
				}

				for (uint32_t r = ZBPF_REG_R1; r <= ZBPF_REG_R5; r++) {
					cur->regs[r] = reg_make_uninit();
				}
				if ((pc + 1U) >= insn_count) {
					LOG_WRN("Program falls through after CALL at pc=%u", pc);
					return -EACCES;
				}
				if (scratch->vstates[pc + 1U].reachable != 0U) {
					in_entry_dom = false;
				}
				propagate_edge(scratch, pc + 1U, cur);
			} else {
				uint32_t dst_st = cur->regs[d->dst_reg];
				uint8_t dst_rk = reg_kind(dst_st);
				bool ptr_null_cmp = (cls == ZBPF_CLASS_JMP) &&
						    (src_mode == ZBPF_SRC_K) &&
						    (op == ZBPF_JMP_JEQ || op == ZBPF_JMP_JNE) &&
						    (d->imm == 0) &&
						    (dst_rk == ZBPF_RK_PTR_CTX);
				bool ptr_rel_cmp = (cls == ZBPF_CLASS_JMP) &&
						   (src_mode == ZBPF_SRC_X) &&
						   is_same_region_ptr_cmp(op, dst_st,
									  cur->regs[d->src_reg]);

				if (!ptr_null_cmp && !ptr_rel_cmp) {
					if (dst_rk != ZBPF_RK_SCALAR) {
						LOG_WRN("Non-scalar dst R%u in JMP at pc=%u",
							d->dst_reg, pc);
						return -EACCES;
					}
					if (src_mode == ZBPF_SRC_X &&
					    reg_kind(cur->regs[d->src_reg]) != ZBPF_RK_SCALAR) {
						LOG_WRN("Non-scalar src R%u in JMP at pc=%u",
							d->src_reg, pc);
						return -EACCES;
					}
				}

				uint32_t target = (uint32_t)zbpf_jmp_target_pc(pc, d);

				if ((pc + 1U) >= insn_count) {
					LOG_WRN("Conditional JMP falls through end at pc=%u", pc);
					return -EACCES;
				}
				in_entry_dom = false;
				propagate_edge(scratch, pc + 1U, cur);
				propagate_edge(scratch, target, cur);
			}
			break;

		default:
			return -EINVAL;
		}
	}

	int exit_ret = verify_subprog_can_exit(ctx, owner_id, min_pc, max_pc);

	if (exit_ret != 0) {
		return exit_ret;
	}

	bool first_exit = true;
	uint32_t joined_r0 = reg_make_uninit();

	for (uint32_t i = min_pc; i <= max_pc; i++) {
		if (scratch->subprog_owner[i] != owner_id || scratch->vstates[i].reachable == 0U ||
		    prog->insns[i].is_wide_hi || prog->insns[i].opcode != ZBPF_OP_EXIT) {
			continue;
		}
		uint32_t r0 = scratch->vstates[i].regs[ZBPF_REG_R0];

		if (depth == 0U) {
			if (reg_kind(r0) != ZBPF_RK_SCALAR) {
				LOG_WRN("EXIT with non-scalar R0 at pc=%u", i);
				return -EACCES;
			}
		} else if (reg_kind(r0) == ZBPF_RK_PTR_FRAME && reg_depth(r0) == depth) {
			LOG_WRN("Callee EXIT leaks local frame pointer at pc=%u", i);
			return -EACCES;
		}

		if (first_exit) {
			joined_r0 = r0;
			first_exit = false;
		} else {
			joined_r0 = join_reg(joined_r0, r0);
		}
	}

	if (ret_r0_out != NULL) {
		*ret_r0_out = joined_r0;
	}

	return 0;
}

static int verify_dataflow(struct zbpf_prog *prog)
{
	struct zbpf_verifier_scratch scratch = {0};
	struct zbpf_vstate step_cur;
	int ret = zbpf_mem_acquire_verifier_scratch(prog->insn_count, &scratch);

	if (ret != 0) {
		return ret;
	}

	ret = build_subprog_ownership(prog, &scratch);
	if (ret == 0) {
		memset(&zbpf_vctx, 0, sizeof(zbpf_vctx));
		zbpf_vctx.prog = prog;
		zbpf_vctx.scratch = &scratch;
		zbpf_vctx.step_cur = &step_cur;

		uint32_t entry_args[5] = {
			reg_make_ptr_ctx(0),
			reg_make_scalar(),
			reg_make_uninit(),
			reg_make_uninit(),
			reg_make_uninit(),
		};

		ret = verify_subprog(&zbpf_vctx, 0U, 0U, 0U, entry_args, NULL);
	}

	for (uint32_t i = 0U; i < prog->insn_count; i++) {
		prog->insns[i].reserved = 0U;
	}

	zbpf_mem_release_verifier_scratch(&scratch);
	return ret;
}

int zbpf_verify_and_decode(const uint8_t *bytecode, size_t byte_len, struct zbpf_prog *prog)
{
	int ret;

	k_mutex_lock(&zbpf_verifier_lock, K_FOREVER);

	ret = decode_and_validate_structure(bytecode, byte_len, prog);
	if (ret == 0) {
		ret = verify_dataflow(prog);
	}

	k_mutex_unlock(&zbpf_verifier_lock);
	return ret;
}
