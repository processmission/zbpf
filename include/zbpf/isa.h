/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ZBPF_ISA_H_
#define ZBPF_ISA_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 9669 register and frame constants */
#define ZBPF_NUM_REGS          11U
#define ZBPF_REG_R0            0U
#define ZBPF_REG_R1            1U
#define ZBPF_REG_R5            5U
#define ZBPF_REG_R6            6U
#define ZBPF_REG_R9            9U
#define ZBPF_REG_R10           10U
#define ZBPF_FRAME_SIZE        512U
#define ZBPF_INSN_BYTES        8U

/* Instruction classes (bits 2..0) */
#define ZBPF_CLASS(op)         ((uint8_t)((op) & 0x07U))
#define ZBPF_CLASS_LD          0x00U
#define ZBPF_CLASS_LDX         0x01U
#define ZBPF_CLASS_ST          0x02U
#define ZBPF_CLASS_STX         0x03U
#define ZBPF_CLASS_ALU         0x04U
#define ZBPF_CLASS_JMP         0x05U
#define ZBPF_CLASS_JMP32       0x06U
#define ZBPF_CLASS_ALU64       0x07U

/* Source operand modifier (bit 3) */
#define ZBPF_SRC(op)           ((uint8_t)((op) & 0x08U))
#define ZBPF_SRC_K             0x00U
#define ZBPF_SRC_X             0x08U

/* ALU / JMP operation codes (bits 7..4) */
#define ZBPF_OP(op)            ((uint8_t)((op) & 0xf0U))

#define ZBPF_ALU_ADD           0x00U
#define ZBPF_ALU_SUB           0x10U
#define ZBPF_ALU_MUL           0x20U
#define ZBPF_ALU_DIV           0x30U
#define ZBPF_ALU_OR            0x40U
#define ZBPF_ALU_AND           0x50U
#define ZBPF_ALU_LSH           0x60U
#define ZBPF_ALU_RSH           0x70U
#define ZBPF_ALU_NEG           0x80U
#define ZBPF_ALU_MOD           0x90U
#define ZBPF_ALU_XOR           0xa0U
#define ZBPF_ALU_MOV           0xb0U
#define ZBPF_ALU_ARSH          0xc0U
#define ZBPF_ALU_END           0xd0U

#define ZBPF_JMP_JA            0x00U
#define ZBPF_JMP_JEQ           0x10U
#define ZBPF_JMP_JGT           0x20U
#define ZBPF_JMP_JGE           0x30U
#define ZBPF_JMP_JSET          0x40U
#define ZBPF_JMP_JNE           0x50U
#define ZBPF_JMP_JSGT          0x60U
#define ZBPF_JMP_JSGE          0x70U
#define ZBPF_JMP_CALL          0x80U
#define ZBPF_JMP_EXIT          0x90U
#define ZBPF_JMP_JLT           0xa0U
#define ZBPF_JMP_JLE           0xb0U
#define ZBPF_JMP_JSLT          0xc0U
#define ZBPF_JMP_JSLE          0xd0U

/* Load/store size (bits 4..3) and mode (bits 7..5) */
#define ZBPF_SIZE(op)          ((uint8_t)((op) & 0x18U))
#define ZBPF_SIZE_W            0x00U
#define ZBPF_SIZE_H            0x08U
#define ZBPF_SIZE_B            0x10U
#define ZBPF_SIZE_DW           0x18U

#define ZBPF_MODE(op)          ((uint8_t)((op) & 0xe0U))
#define ZBPF_MODE_IMM          0x00U
#define ZBPF_MODE_MEM          0x60U
#define ZBPF_MODE_MEMSX        0x80U
#define ZBPF_MODE_ATOMIC       0xc0U

/* CALL src_reg discriminators */
#define ZBPF_CALL_HELPER       0U
#define ZBPF_CALL_LOCAL        1U

/* ATOMIC operation encodings (carried in imm) */
#define ZBPF_ATOMIC_ADD        ZBPF_ALU_ADD
#define ZBPF_ATOMIC_OR         ZBPF_ALU_OR
#define ZBPF_ATOMIC_AND        ZBPF_ALU_AND
#define ZBPF_ATOMIC_XOR        ZBPF_ALU_XOR
#define ZBPF_ATOMIC_FETCH      0x01U
#define ZBPF_ATOMIC_XCHG       0xe1U
#define ZBPF_ATOMIC_CMPXCHG    0xf1U

/* Full opcodes for common instructions */
#define ZBPF_OP_LD_IMM64       (ZBPF_CLASS_LD | ZBPF_SIZE_DW | ZBPF_MODE_IMM)
#define ZBPF_OP_JA32           (ZBPF_CLASS_JMP32 | ZBPF_SRC_K | ZBPF_JMP_JA)
#define ZBPF_OP_BSWAP          (ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_END)
#define ZBPF_OP_CALL           (ZBPF_CLASS_JMP | ZBPF_SRC_K | ZBPF_JMP_CALL)
#define ZBPF_OP_EXIT           (ZBPF_CLASS_JMP | ZBPF_SRC_K | ZBPF_JMP_EXIT)

/* Memory region annotation assigned by verifier for interpreter and JIT */
enum zbpf_mem_region {
	ZBPF_MEM_REGION_NONE = 0,
	ZBPF_MEM_REGION_CTX = 1,
	ZBPF_MEM_REGION_FRAME = 2,
	ZBPF_MEM_REGION_ANY = 3,
};

/* Host-endian decoded instruction (never overlaid onto raw wire bytes) */
struct zbpf_decoded_insn {
	uint8_t opcode;
	uint8_t dst_reg;
	uint8_t src_reg;
	uint8_t mem_region;
	int16_t off;
	uint8_t is_wide_hi;
	uint8_t reserved;
	int32_t imm;
};

static inline uint8_t zbpf_size_to_bytes(uint8_t size_field)
{
	switch (size_field) {
	case ZBPF_SIZE_B:
		return 1U;
	case ZBPF_SIZE_H:
		return 2U;
	case ZBPF_SIZE_W:
		return 4U;
	case ZBPF_SIZE_DW:
		return 8U;
	default:
		return 0U;
	}
}

#ifdef __cplusplus
}
#endif

#endif /* ZBPF_ISA_H_ */
