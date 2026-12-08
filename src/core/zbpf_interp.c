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
#include <zephyr/sys/byteorder.h>

#include "zbpf_internal.h"

#define ZBPF_CALL_FRAME_SLOTS \
	((CONFIG_ZBPF_MAX_CALL_DEPTH > 1) ? (CONFIG_ZBPF_MAX_CALL_DEPTH - 1) : 1)

struct zbpf_call_frame {
	uint32_t ret_pc;
	uint64_t saved_r6_r9[4];
};

/* Serializes ATOMIC read-modify-write sequences targeting shared writable ctx */
static struct k_spinlock zbpf_atomic_lock;

static inline uint32_t arsh32(uint32_t val, uint32_t shift)
{
	uint32_t s = shift & 31U;

	if (s == 0U) {
		return val;
	}
	if ((val & 0x80000000U) != 0U) {
		return (val >> s) | (~0U << (32U - s));
	}
	return val >> s;
}

static inline uint64_t arsh64(uint64_t val, uint64_t shift)
{
	uint32_t s = (uint32_t)(shift & 63ULL);

	if (s == 0U) {
		return val;
	}
	if ((val & 0x8000000000000000ULL) != 0U) {
		return (val >> s) | (~0ULL << (64U - s));
	}
	return val >> s;
}

static inline int compute_region_offset(uint64_t reg_val, uint64_t vbase, int16_t off,
					uint8_t width, size_t region_len, size_t *offset_out)
{
	uint64_t eff;

	if (off < 0) {
		uint64_t neg = (uint64_t)(-(int64_t)off);

		if (reg_val < neg) {
			return -EFAULT;
		}
		eff = reg_val - neg;
	} else {
		uint64_t pos = (uint64_t)off;

		if ((UINT64_MAX - reg_val) < pos) {
			return -EFAULT;
		}
		eff = reg_val + pos;
	}

	if (eff < vbase) {
		return -EFAULT;
	}

	uint64_t rel = eff - vbase;

	if ((size_t)width > region_len || rel > (uint64_t)(region_len - width)) {
		return -EFAULT;
	}

	*offset_out = (size_t)rel;
	return 0;
}

static inline uint8_t resolve_mem_region(uint8_t annotated_region, uint64_t reg_val)
{
	if (annotated_region != ZBPF_MEM_REGION_ANY) {
		return annotated_region;
	}

	return (reg_val < (ZBPF_FRAME_VBASE - ZBPF_FRAME_GUARD)) ? ZBPF_MEM_REGION_CTX
								 : ZBPF_MEM_REGION_FRAME;
}

static inline int resolve_frame_ptr(uint64_t reg_val, int16_t off, uint8_t width,
				    uint32_t cur_depth, uint8_t **frames, bool alloc_if_missing,
				    uint8_t **ptr_out)
{
	const uint64_t guard_base = ZBPF_FRAME_VBASE - ZBPF_FRAME_GUARD;

	if (reg_val < guard_base) {
		return -EFAULT;
	}

	uint64_t slot = (reg_val - guard_base) / ZBPF_FRAME_STRIDE;

	if (slot > (uint64_t)cur_depth) {
		return -EFAULT;
	}

	uint64_t slot_vbase = ZBPF_FRAME_VBASE + (slot * ZBPF_FRAME_STRIDE);
	size_t rel_off = 0U;
	int ret = compute_region_offset(reg_val, slot_vbase, off, width, ZBPF_FRAME_SIZE, &rel_off);

	if (ret != 0) {
		return ret;
	}

	if (frames[slot] == NULL) {
		if (!alloc_if_missing) {
			return -EFAULT;
		}
		frames[slot] = zbpf_mem_alloc_frame();
		if (frames[slot] == NULL) {
			return -ENOMEM;
		}
	}

	*ptr_out = &frames[slot][rel_off];
	return 0;
}

static inline uint64_t read_le_unaligned(const uint8_t *ptr, uint8_t width)
{
	switch (width) {
	case 1U:
		return (uint64_t)ptr[0];
	case 2U:
		return (uint64_t)sys_get_le16(ptr);
	case 4U:
		return (uint64_t)sys_get_le32(ptr);
	case 8U:
		return sys_get_le64(ptr);
	default:
		return 0ULL;
	}
}

static inline void write_le_unaligned(uint8_t *ptr, uint8_t width, uint64_t val)
{
	switch (width) {
	case 1U:
		ptr[0] = (uint8_t)val;
		break;
	case 2U:
		sys_put_le16((uint16_t)val, ptr);
		break;
	case 4U:
		sys_put_le32((uint32_t)val, ptr);
		break;
	case 8U:
		sys_put_le64(val, ptr);
		break;
	default:
		break;
	}
}

static int exec_atomic_op(uint8_t *dst_ptr, uint8_t width, int32_t imm, uint64_t *regs,
			  uint8_t src_reg, bool lock_ctx)
{
	/* Snapshot operands before writeback so CMPXCHG handles src_reg == R0 aliasing */
	uint64_t expected = regs[ZBPF_REG_R0];
	uint64_t src_val = regs[src_reg];
	uint64_t old_val;
	uint64_t new_val = 0ULL;
	bool do_write = true;
	k_spinlock_key_t key = {0};

	if (lock_ctx) {
		key = k_spin_lock(&zbpf_atomic_lock);
	}

	old_val = read_le_unaligned(dst_ptr, width);

	switch (imm) {
	case (int32_t)ZBPF_ATOMIC_ADD:
	case (int32_t)(ZBPF_ATOMIC_ADD | ZBPF_ATOMIC_FETCH):
		new_val = (width == 4U) ? (uint64_t)((uint32_t)old_val + (uint32_t)src_val)
					: (old_val + src_val);
		break;
	case (int32_t)ZBPF_ATOMIC_OR:
	case (int32_t)(ZBPF_ATOMIC_OR | ZBPF_ATOMIC_FETCH):
		new_val = (width == 4U) ? (uint64_t)((uint32_t)old_val | (uint32_t)src_val)
					: (old_val | src_val);
		break;
	case (int32_t)ZBPF_ATOMIC_AND:
	case (int32_t)(ZBPF_ATOMIC_AND | ZBPF_ATOMIC_FETCH):
		new_val = (width == 4U) ? (uint64_t)((uint32_t)old_val & (uint32_t)src_val)
					: (old_val & src_val);
		break;
	case (int32_t)ZBPF_ATOMIC_XOR:
	case (int32_t)(ZBPF_ATOMIC_XOR | ZBPF_ATOMIC_FETCH):
		new_val = (width == 4U) ? (uint64_t)((uint32_t)old_val ^ (uint32_t)src_val)
					: (old_val ^ src_val);
		break;
	case (int32_t)ZBPF_ATOMIC_XCHG:
		new_val = (width == 4U) ? (uint64_t)(uint32_t)src_val : src_val;
		break;
	case (int32_t)ZBPF_ATOMIC_CMPXCHG:
		do_write = (width == 4U) ? ((uint32_t)expected == (uint32_t)old_val)
					 : (expected == old_val);
		new_val = (width == 4U) ? (uint64_t)(uint32_t)src_val : src_val;
		break;
	default:
		if (lock_ctx) {
			k_spin_unlock(&zbpf_atomic_lock, key);
		}
		return -EINVAL;
	}

	if (do_write) {
		write_le_unaligned(dst_ptr, width, new_val);
	}

	if (lock_ctx) {
		k_spin_unlock(&zbpf_atomic_lock, key);
	}

	if (imm == (int32_t)ZBPF_ATOMIC_CMPXCHG) {
		regs[ZBPF_REG_R0] = old_val;
	} else if ((imm & (int32_t)ZBPF_ATOMIC_FETCH) != 0) {
		regs[src_reg] = old_val;
	}

	return 0;
}

static int interp_prepare(struct zbpf_prog *prog)
{
	prog->backend_priv = NULL;
	return 0;
}

static void interp_release(struct zbpf_prog *prog)
{
	prog->backend_priv = NULL;
}

static int interp_run(const struct zbpf_prog *prog, struct zbpf_run_ctx *run_ctx, uint64_t *result)
{
	if (run_ctx->ctx != NULL && run_ctx->ctx_rw != NULL) {
		return -EINVAL;
	}

	bool allow_ctx_rw = (prog->load_flags & ZBPF_LOAD_F_CTX_RW) != 0U;

	if (allow_ctx_rw && run_ctx->ctx != NULL) {
		return -EACCES;
	}

	uint8_t *ctx_rw_bytes = allow_ctx_rw ? (uint8_t *)run_ctx->ctx_rw : NULL;
	const uint8_t *ctx_bytes = (run_ctx->ctx != NULL) ? (const uint8_t *)run_ctx->ctx
							  : (const uint8_t *)run_ctx->ctx_rw;
	size_t ctx_len = (ctx_bytes != NULL) ? run_ctx->ctx_len : 0U;

	uint64_t regs[ZBPF_NUM_REGS] = {0};
	uint8_t *frames[CONFIG_ZBPF_MAX_CALL_DEPTH] = {0};
	struct zbpf_call_frame call_frames[ZBPF_CALL_FRAME_SLOTS];
	uint32_t depth = 0U;
	uint32_t pc = 0U;
	uint32_t executed = 0U;
	uint32_t budget = (run_ctx->insn_budget > 0U) ? run_ctx->insn_budget
						      : CONFIG_ZBPF_DEFAULT_INSN_BUDGET;
	int ret = -EFAULT;

	regs[ZBPF_REG_R1] = (ctx_bytes != NULL) ? ZBPF_CTX_VBASE : 0ULL;
	regs[ZBPF_REG_R1 + 1U] = (uint64_t)ctx_len;
	regs[ZBPF_REG_R10] = ZBPF_FRAME_VBASE + ZBPF_FRAME_SIZE;

	while (pc < prog->insn_count) {
		if (executed >= budget) {
			ret = -ETIMEDOUT;
			goto out;
		}

		const struct zbpf_decoded_insn *d = &prog->insns[pc];
		uint8_t cls = ZBPF_CLASS(d->opcode);
		uint8_t op = ZBPF_OP(d->opcode);
		uint8_t src_mode = ZBPF_SRC(d->opcode);

		executed++;

		if (d->opcode == ZBPF_OP_LD_IMM64) {
			if ((pc + 1U) >= prog->insn_count) {
				ret = -EFAULT;
				goto out;
			}
			uint64_t lo = (uint32_t)d->imm;
			uint64_t hi = (uint32_t)prog->insns[pc + 1U].imm;

			regs[d->dst_reg] = (hi << 32) | lo;
			pc += 2U;
			continue;
		}

		switch (cls) {
		case ZBPF_CLASS_ALU: {
			uint32_t dst32 = (uint32_t)regs[d->dst_reg];
			uint32_t src32 = (src_mode == ZBPF_SRC_X) ? (uint32_t)regs[d->src_reg]
								  : (uint32_t)d->imm;

			switch (op) {
			case ZBPF_ALU_ADD:
				regs[d->dst_reg] = (uint32_t)(dst32 + src32);
				break;
			case ZBPF_ALU_SUB:
				regs[d->dst_reg] = (uint32_t)(dst32 - src32);
				break;
			case ZBPF_ALU_MUL:
				regs[d->dst_reg] = (uint32_t)(dst32 * src32);
				break;
			case ZBPF_ALU_DIV:
				if (d->off == 1) {
					int32_t s_dst = (int32_t)dst32;
					int32_t s_src = (int32_t)src32;

					if (s_src == 0) {
						regs[d->dst_reg] = 0ULL;
					} else if (s_dst == INT32_MIN && s_src == -1) {
						regs[d->dst_reg] = (uint64_t)(uint32_t)INT32_MIN;
					} else {
						regs[d->dst_reg] =
							(uint64_t)(uint32_t)(s_dst / s_src);
					}
				} else {
					regs[d->dst_reg] =
						(src32 == 0U) ? 0ULL : (uint64_t)(dst32 / src32);
				}
				break;
			case ZBPF_ALU_OR:
				regs[d->dst_reg] = (uint32_t)(dst32 | src32);
				break;
			case ZBPF_ALU_AND:
				regs[d->dst_reg] = (uint32_t)(dst32 & src32);
				break;
			case ZBPF_ALU_LSH:
				regs[d->dst_reg] = (uint32_t)(dst32 << (src32 & 31U));
				break;
			case ZBPF_ALU_RSH:
				regs[d->dst_reg] = (uint32_t)(dst32 >> (src32 & 31U));
				break;
			case ZBPF_ALU_NEG:
				regs[d->dst_reg] = (uint32_t)(0U - dst32);
				break;
			case ZBPF_ALU_MOD:
				if (d->off == 1) {
					int32_t s_dst = (int32_t)dst32;
					int32_t s_src = (int32_t)src32;

					if (s_src == 0) {
						regs[d->dst_reg] = (uint64_t)(uint32_t)s_dst;
					} else if (s_dst == INT32_MIN && s_src == -1) {
						regs[d->dst_reg] = 0ULL;
					} else {
						regs[d->dst_reg] =
							(uint64_t)(uint32_t)(s_dst % s_src);
					}
				} else {
					regs[d->dst_reg] = (src32 == 0U)
								   ? (uint64_t)dst32
								   : (uint64_t)(dst32 % src32);
				}
				break;
			case ZBPF_ALU_XOR:
				regs[d->dst_reg] = (uint32_t)(dst32 ^ src32);
				break;
			case ZBPF_ALU_MOV:
				if (d->off == 8) {
					regs[d->dst_reg] =
						(uint64_t)(uint32_t)(int32_t)(int8_t)(uint8_t)src32;
				} else if (d->off == 16) {
					regs[d->dst_reg] =
						(uint64_t)(uint32_t)(int32_t)(int16_t)(uint16_t)
							src32;
				} else {
					regs[d->dst_reg] = (uint64_t)src32;
				}
				break;
			case ZBPF_ALU_ARSH:
				regs[d->dst_reg] = (uint64_t)arsh32(dst32, src32);
				break;
			case ZBPF_ALU_END: {
				uint64_t v = regs[d->dst_reg];

				if (src_mode == ZBPF_SRC_K) {
					if (d->imm == 16) {
						regs[d->dst_reg] =
							(uint64_t)sys_cpu_to_le16((uint16_t)v);
					} else if (d->imm == 32) {
						regs[d->dst_reg] =
							(uint64_t)sys_cpu_to_le32((uint32_t)v);
					} else {
						regs[d->dst_reg] = sys_cpu_to_le64(v);
					}
				} else {
					if (d->imm == 16) {
						regs[d->dst_reg] =
							(uint64_t)sys_cpu_to_be16((uint16_t)v);
					} else if (d->imm == 32) {
						regs[d->dst_reg] =
							(uint64_t)sys_cpu_to_be32((uint32_t)v);
					} else {
						regs[d->dst_reg] = sys_cpu_to_be64(v);
					}
				}
				break;
			}
			default:
				ret = -EINVAL;
				goto out;
			}
			pc++;
			break;
		}

		case ZBPF_CLASS_ALU64: {
			uint64_t dst64 = regs[d->dst_reg];
			uint64_t src64 = (src_mode == ZBPF_SRC_X) ? regs[d->src_reg]
								  : (uint64_t)(int64_t)d->imm;

			switch (op) {
			case ZBPF_ALU_ADD:
				regs[d->dst_reg] = dst64 + src64;
				break;
			case ZBPF_ALU_SUB:
				regs[d->dst_reg] = dst64 - src64;
				break;
			case ZBPF_ALU_MUL:
				regs[d->dst_reg] = dst64 * src64;
				break;
			case ZBPF_ALU_DIV:
				if (d->off == 1) {
					int64_t s_dst = (int64_t)dst64;
					int64_t s_src = (int64_t)src64;

					if (s_src == 0) {
						regs[d->dst_reg] = 0ULL;
					} else if (s_dst == INT64_MIN && s_src == -1) {
						regs[d->dst_reg] = (uint64_t)INT64_MIN;
					} else {
						regs[d->dst_reg] = (uint64_t)(s_dst / s_src);
					}
				} else {
					regs[d->dst_reg] = (src64 == 0ULL) ? 0ULL : (dst64 / src64);
				}
				break;
			case ZBPF_ALU_OR:
				regs[d->dst_reg] = dst64 | src64;
				break;
			case ZBPF_ALU_AND:
				regs[d->dst_reg] = dst64 & src64;
				break;
			case ZBPF_ALU_LSH:
				regs[d->dst_reg] = dst64 << (src64 & 63U);
				break;
			case ZBPF_ALU_RSH:
				regs[d->dst_reg] = dst64 >> (src64 & 63U);
				break;
			case ZBPF_ALU_NEG:
				regs[d->dst_reg] = 0ULL - dst64;
				break;
			case ZBPF_ALU_MOD:
				if (d->off == 1) {
					int64_t s_dst = (int64_t)dst64;
					int64_t s_src = (int64_t)src64;

					if (s_src == 0) {
						regs[d->dst_reg] = (uint64_t)s_dst;
					} else if (s_dst == INT64_MIN && s_src == -1) {
						regs[d->dst_reg] = 0ULL;
					} else {
						regs[d->dst_reg] = (uint64_t)(s_dst % s_src);
					}
				} else {
					regs[d->dst_reg] =
						(src64 == 0ULL) ? dst64 : (dst64 % src64);
				}
				break;
			case ZBPF_ALU_XOR:
				regs[d->dst_reg] = dst64 ^ src64;
				break;
			case ZBPF_ALU_MOV:
				if (d->off == 8) {
					regs[d->dst_reg] = (uint64_t)(int64_t)(int8_t)(uint8_t)src64;
				} else if (d->off == 16) {
					regs[d->dst_reg] =
						(uint64_t)(int64_t)(int16_t)(uint16_t)src64;
				} else if (d->off == 32) {
					regs[d->dst_reg] =
						(uint64_t)(int64_t)(int32_t)(uint32_t)src64;
				} else {
					regs[d->dst_reg] = src64;
				}
				break;
			case ZBPF_ALU_ARSH:
				regs[d->dst_reg] = arsh64(dst64, src64);
				break;
			case ZBPF_ALU_END: {
				if (src_mode != ZBPF_SRC_K) {
					ret = -EINVAL;
					goto out;
				}
				uint64_t v = regs[d->dst_reg];

				if (d->imm == 16) {
					regs[d->dst_reg] = (uint64_t)BSWAP_16((uint16_t)v);
				} else if (d->imm == 32) {
					regs[d->dst_reg] = (uint64_t)BSWAP_32((uint32_t)v);
				} else if (d->imm == 64) {
					regs[d->dst_reg] = BSWAP_64(v);
				} else {
					ret = -EINVAL;
					goto out;
				}
				break;
			}
			default:
				ret = -EINVAL;
				goto out;
			}
			pc++;
			break;
		}

		case ZBPF_CLASS_LDX: {
			uint8_t width = zbpf_size_to_bytes(ZBPF_SIZE(d->opcode));
			uint8_t region = resolve_mem_region(d->mem_region, regs[d->src_reg]);
			const uint8_t *src_ptr = NULL;

			if (region == ZBPF_MEM_REGION_CTX) {
				size_t rel_off = 0U;

				if (ctx_bytes == NULL) {
					ret = -EFAULT;
					goto out;
				}
				ret = compute_region_offset(regs[d->src_reg], ZBPF_CTX_VBASE,
							    d->off, width, ctx_len, &rel_off);
				if (ret != 0) {
					goto out;
				}
				src_ptr = &ctx_bytes[rel_off];
			} else if (region == ZBPF_MEM_REGION_FRAME) {
				uint8_t *frame_ptr = NULL;

				ret = resolve_frame_ptr(regs[d->src_reg], d->off, width, depth,
							frames, false, &frame_ptr);
				if (ret != 0) {
					goto out;
				}
				src_ptr = frame_ptr;
			} else {
				ret = -EFAULT;
				goto out;
			}

			uint64_t raw = read_le_unaligned(src_ptr, width);

			if (ZBPF_MODE(d->opcode) == ZBPF_MODE_MEMSX) {
				if (width == 1U) {
					raw = (uint64_t)(int64_t)(int8_t)(uint8_t)raw;
				} else if (width == 2U) {
					raw = (uint64_t)(int64_t)(int16_t)(uint16_t)raw;
				} else if (width == 4U) {
					raw = (uint64_t)(int64_t)(int32_t)(uint32_t)raw;
				} else {
					ret = -EINVAL;
					goto out;
				}
			}
			regs[d->dst_reg] = raw;
			pc++;
			break;
		}

		case ZBPF_CLASS_STX:
		case ZBPF_CLASS_ST: {
			uint8_t width = zbpf_size_to_bytes(ZBPF_SIZE(d->opcode));
			bool is_atomic = (cls == ZBPF_CLASS_STX) &&
					 (ZBPF_MODE(d->opcode) == ZBPF_MODE_ATOMIC);
			uint8_t region = resolve_mem_region(d->mem_region, regs[d->dst_reg]);
			uint8_t *dst_ptr = NULL;
			bool lock_ctx = false;

			if (region == ZBPF_MEM_REGION_CTX) {
				size_t rel_off = 0U;

				if (!allow_ctx_rw) {
					ret = -EACCES;
					goto out;
				}
				if (ctx_rw_bytes == NULL) {
					ret = -EFAULT;
					goto out;
				}
				ret = compute_region_offset(regs[d->dst_reg], ZBPF_CTX_VBASE,
							    d->off, width, ctx_len, &rel_off);
				if (ret != 0) {
					goto out;
				}
				dst_ptr = &ctx_rw_bytes[rel_off];
				lock_ctx = true;
			} else if (region == ZBPF_MEM_REGION_FRAME) {
				ret = resolve_frame_ptr(regs[d->dst_reg], d->off, width, depth,
							frames, !is_atomic, &dst_ptr);
				if (ret != 0) {
					goto out;
				}
			} else {
				ret = -EFAULT;
				goto out;
			}

			if (is_atomic) {
				ret = exec_atomic_op(dst_ptr, width, d->imm, regs, d->src_reg,
						     lock_ctx);
				if (ret != 0) {
					goto out;
				}
			} else {
				uint64_t val = (cls == ZBPF_CLASS_STX)
						       ? regs[d->src_reg]
						       : (uint64_t)(int64_t)d->imm;

				write_le_unaligned(dst_ptr, width, val);
			}
			pc++;
			break;
		}

		case ZBPF_CLASS_JMP: {
			if (op == ZBPF_JMP_JA) {
				int64_t target = zbpf_jmp_target_pc(pc, d);

				if (target < 0 || target >= (int64_t)prog->insn_count) {
					ret = -EFAULT;
					goto out;
				}
				pc = (uint32_t)target;
				break;
			}
			if (op == ZBPF_JMP_EXIT) {
				if (depth == 0U) {
					if (result != NULL) {
						*result = regs[ZBPF_REG_R0];
					}
					ret = 0;
					goto out;
				}
				depth--;
				regs[ZBPF_REG_R6] = call_frames[depth].saved_r6_r9[0];
				regs[ZBPF_REG_R6 + 1U] = call_frames[depth].saved_r6_r9[1];
				regs[ZBPF_REG_R6 + 2U] = call_frames[depth].saved_r6_r9[2];
				regs[ZBPF_REG_R9] = call_frames[depth].saved_r6_r9[3];
				regs[ZBPF_REG_R10] = ZBPF_FRAME_VBASE +
						     ((uint64_t)depth * ZBPF_FRAME_STRIDE) +
						     ZBPF_FRAME_SIZE;
				pc = call_frames[depth].ret_pc;
				break;
			}
			if (op == ZBPF_JMP_CALL) {
				if (d->src_reg == ZBPF_CALL_LOCAL) {
					if ((depth + 1U) >= CONFIG_ZBPF_MAX_CALL_DEPTH) {
						ret = -EOVERFLOW;
						goto out;
					}
					int64_t target = (int64_t)pc + 1 + (int64_t)d->imm;

					if (target < 0 || target >= (int64_t)prog->insn_count) {
						ret = -EFAULT;
						goto out;
					}
					call_frames[depth].ret_pc = pc + 1U;
					call_frames[depth].saved_r6_r9[0] = regs[ZBPF_REG_R6];
					call_frames[depth].saved_r6_r9[1] = regs[ZBPF_REG_R6 + 1U];
					call_frames[depth].saved_r6_r9[2] = regs[ZBPF_REG_R6 + 2U];
					call_frames[depth].saved_r6_r9[3] = regs[ZBPF_REG_R9];
					depth++;
					regs[ZBPF_REG_R0] = 0ULL;
					regs[ZBPF_REG_R6] = 0ULL;
					regs[ZBPF_REG_R6 + 1U] = 0ULL;
					regs[ZBPF_REG_R6 + 2U] = 0ULL;
					regs[ZBPF_REG_R9] = 0ULL;
					regs[ZBPF_REG_R10] = ZBPF_FRAME_VBASE +
							     ((uint64_t)depth * ZBPF_FRAME_STRIDE) +
							     ZBPF_FRAME_SIZE;
					pc = (uint32_t)target;
					break;
				}
				if (d->src_reg != ZBPF_CALL_HELPER) {
					ret = -EINVAL;
					goto out;
				}
				uint32_t id = (uint32_t)d->imm;

				if (id >= CONFIG_ZBPF_MAX_HELPERS || prog->helpers[id] == NULL) {
					ret = -ENOSYS;
					goto out;
				}
				regs[ZBPF_REG_R0] = prog->helpers[id](regs[1], regs[2], regs[3],
								      regs[4], regs[5]);
				pc++;
				break;
			}

			uint64_t dst64 = regs[d->dst_reg];
			uint64_t src64 = (src_mode == ZBPF_SRC_X) ? regs[d->src_reg]
								  : (uint64_t)(int64_t)d->imm;
			bool cond = false;

			switch (op) {
			case ZBPF_JMP_JEQ:
				cond = (dst64 == src64);
				break;
			case ZBPF_JMP_JGT:
				cond = (dst64 > src64);
				break;
			case ZBPF_JMP_JGE:
				cond = (dst64 >= src64);
				break;
			case ZBPF_JMP_JSET:
				cond = ((dst64 & src64) != 0ULL);
				break;
			case ZBPF_JMP_JNE:
				cond = (dst64 != src64);
				break;
			case ZBPF_JMP_JSGT:
				cond = ((int64_t)dst64 > (int64_t)src64);
				break;
			case ZBPF_JMP_JSGE:
				cond = ((int64_t)dst64 >= (int64_t)src64);
				break;
			case ZBPF_JMP_JLT:
				cond = (dst64 < src64);
				break;
			case ZBPF_JMP_JLE:
				cond = (dst64 <= src64);
				break;
			case ZBPF_JMP_JSLT:
				cond = ((int64_t)dst64 < (int64_t)src64);
				break;
			case ZBPF_JMP_JSLE:
				cond = ((int64_t)dst64 <= (int64_t)src64);
				break;
			default:
				ret = -EINVAL;
				goto out;
			}

			if (cond) {
				int64_t target = zbpf_jmp_target_pc(pc, d);

				if (target < 0 || target >= (int64_t)prog->insn_count) {
					ret = -EFAULT;
					goto out;
				}
				pc = (uint32_t)target;
			} else {
				pc++;
			}
			break;
		}

		case ZBPF_CLASS_JMP32: {
			if (op == ZBPF_JMP_JA) {
				if (src_mode != ZBPF_SRC_K) {
					ret = -EINVAL;
					goto out;
				}
				int64_t target = zbpf_jmp_target_pc(pc, d);

				if (target < 0 || target >= (int64_t)prog->insn_count) {
					ret = -EFAULT;
					goto out;
				}
				pc = (uint32_t)target;
				break;
			}

			uint32_t dst32 = (uint32_t)regs[d->dst_reg];
			uint32_t src32 = (src_mode == ZBPF_SRC_X) ? (uint32_t)regs[d->src_reg]
								  : (uint32_t)d->imm;
			bool cond = false;

			switch (op) {
			case ZBPF_JMP_JEQ:
				cond = (dst32 == src32);
				break;
			case ZBPF_JMP_JGT:
				cond = (dst32 > src32);
				break;
			case ZBPF_JMP_JGE:
				cond = (dst32 >= src32);
				break;
			case ZBPF_JMP_JSET:
				cond = ((dst32 & src32) != 0U);
				break;
			case ZBPF_JMP_JNE:
				cond = (dst32 != src32);
				break;
			case ZBPF_JMP_JSGT:
				cond = ((int32_t)dst32 > (int32_t)src32);
				break;
			case ZBPF_JMP_JSGE:
				cond = ((int32_t)dst32 >= (int32_t)src32);
				break;
			case ZBPF_JMP_JLT:
				cond = (dst32 < src32);
				break;
			case ZBPF_JMP_JLE:
				cond = (dst32 <= src32);
				break;
			case ZBPF_JMP_JSLT:
				cond = ((int32_t)dst32 < (int32_t)src32);
				break;
			case ZBPF_JMP_JSLE:
				cond = ((int32_t)dst32 <= (int32_t)src32);
				break;
			default:
				ret = -EINVAL;
				goto out;
			}

			if (cond) {
				int64_t target = zbpf_jmp_target_pc(pc, d);

				if (target < 0 || target >= (int64_t)prog->insn_count) {
					ret = -EFAULT;
					goto out;
				}
				pc = (uint32_t)target;
			} else {
				pc++;
			}
			break;
		}

		default:
			ret = -EINVAL;
			goto out;
		}
	}

	ret = -EFAULT;

out:
	for (uint32_t i = 0U; i < CONFIG_ZBPF_MAX_CALL_DEPTH; i++) {
		if (frames[i] != NULL) {
			zbpf_mem_free_frame(frames[i]);
		}
	}
	run_ctx->insns_executed = executed;
	return ret;
}

static const struct zbpf_backend_ops zbpf_interp_ops = {
	.name = "interpreter",
	.prepare = interp_prepare,
	.run = interp_run,
	.release = interp_release,
};

const struct zbpf_backend_ops *zbpf_interp_backend_get(void)
{
	return &zbpf_interp_ops;
}
