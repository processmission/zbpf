/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/ztest.h>

#include <zbpf/zbpf.h>

#include "unit_progs_bpf.h"

#define TEST_HELPER_BLOCK_ID 20U

static K_SEM_DEFINE(block_entered_sem, 0, 1);
static K_SEM_DEFINE(block_release_sem, 0, 1);

static K_THREAD_STACK_DEFINE(runner_thread_stack, 4096);
static struct k_thread runner_thread_data;

struct raw_insn_builder {
	uint8_t buf[64 * ZBPF_INSN_BYTES];
	size_t count;
};

static void emit(struct raw_insn_builder *b, uint8_t opcode, uint8_t dst, uint8_t src, int16_t off,
		 int32_t imm)
{
	zassert_true(b->count < 64U, "builder overflow");
	uint8_t *p = &b->buf[b->count * ZBPF_INSN_BYTES];

	p[0] = opcode;
	p[1] = (uint8_t)((dst & 0x0fU) | ((src & 0x0fU) << 4));
	sys_put_le16((uint16_t)off, &p[2]);
	sys_put_le32((uint32_t)imm, &p[4]);
	b->count++;
}

static size_t builder_len(const struct raw_insn_builder *b)
{
	return b->count * ZBPF_INSN_BYTES;
}

static uint64_t blocking_test_helper(uint64_t r1, uint64_t r2, uint64_t r3,
				     uint64_t r4, uint64_t r5)
{
	ARG_UNUSED(r2);
	ARG_UNUSED(r3);
	ARG_UNUSED(r4);
	ARG_UNUSED(r5);

	k_sem_give(&block_entered_sem);
	(void)k_sem_take(&block_release_sem, K_SECONDS(5));
	return r1 + 1ULL;
}

static void *zbpf_suite_setup(void)
{
	zassert_equal(zbpf_init(), 0, "zbpf_init failed");

	struct zbpf_helper_desc h = {
		.id = TEST_HELPER_BLOCK_ID,
		.name = "test_block",
		.fn = blocking_test_helper,
		.arg_count = 1U,
		.arg_types = {ZBPF_ARG_SCALAR},
		.ret_type = ZBPF_RET_SCALAR,
	};

	zassert_equal(zbpf_register_helper(&h), 0, "register test helper failed");
	return NULL;
}

ZTEST_SUITE(zbpf_unit, NULL, zbpf_suite_setup, NULL, NULL, NULL);

ZTEST(zbpf_unit, test_clang_compiled_ctx_and_map)
{
	uint32_t map_id = 0U;
	struct zbpf_prog *prog_math = NULL;
	struct zbpf_prog *prog_map = NULL;

	zassert_equal(zbpf_map_create_array("unit_map", 8U, &map_id), 0);
	zassert_equal(map_id, 0U);

	zassert_equal(zbpf_prog_load_raw("clang_math", zbpf_unit_ctx_math,
					 sizeof(zbpf_unit_ctx_math), &prog_math),
		      0);
	zassert_equal(zbpf_prog_load_raw("clang_map", zbpf_unit_map_ops, sizeof(zbpf_unit_map_ops),
					 &prog_map),
		      0);

	uint8_t ctx_buf[16];
	uint64_t res = 0ULL;
	struct zbpf_run_ctx rctx = {
		.ctx = ctx_buf,
		.ctx_len = sizeof(ctx_buf),
	};

	/* Branch 1: arg0 >= arg1 => (20 - 7) + (0x1234 & 0xff) = 13 + 0x34 = 65 */
	sys_put_le32(20U, &ctx_buf[0]);
	sys_put_le32(7U, &ctx_buf[4]);
	sys_put_le64(0x1234ULL, &ctx_buf[8]);
	zassert_equal(zbpf_prog_run(prog_math, &rctx, &res), 0);
	zassert_equal(res, 65ULL);

	/* Branch 2: arg0 < arg1 => (15 - 3) * 10 = 120 */
	sys_put_le32(3U, &ctx_buf[0]);
	sys_put_le32(15U, &ctx_buf[4]);
	sys_put_le64(0ULL, &ctx_buf[8]);
	zassert_equal(zbpf_prog_run(prog_math, &rctx, &res), 0);
	zassert_equal(res, 120ULL);

	/* Map add + get via Clang-compiled program */
	sys_put_le32(2U, &ctx_buf[0]);
	sys_put_le32(5U, &ctx_buf[4]);
	zassert_equal(zbpf_prog_run(prog_map, &rctx, &res), 0);
	zassert_equal(res, 10ULL);

	sys_put_le32(2U, &ctx_buf[0]);
	sys_put_le32(7U, &ctx_buf[4]);
	zassert_equal(zbpf_prog_run(prog_map, &rctx, &res), 0);
	zassert_equal(res, 24ULL);

	uint64_t stored = 0ULL;

	zassert_equal(zbpf_map_lookup_u64(map_id, 2U, &stored), 0);
	zassert_equal(stored, 12ULL);

	zassert_equal(zbpf_prog_unload(prog_math), 0);
	zassert_equal(zbpf_prog_unload(prog_map), 0);
	zassert_equal(zbpf_map_destroy(map_id), 0);
}

ZTEST(zbpf_unit, test_alu32_zero_ext_div_mod_zero_and_shift_mask)
{
	struct raw_insn_builder b = {0};
	struct zbpf_prog *prog = NULL;
	uint64_t res = 0ULL;

	/* Load 0x11223344_55667788 into R0, then ALU32 MOD by 0 => preserves low 32 bits, zeroes high 32 bits */
	emit(&b, ZBPF_OP_LD_IMM64, 0, 0, 0, (int32_t)0x55667788U);
	emit(&b, 0, 0, 0, 0, (int32_t)0x11223344U);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_MOD, 0, 0, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);

	zassert_equal(zbpf_prog_load_raw("alu32_mod0", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0x0000000055667788ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* ALU64 DIV by 0 => 0; ALU64 MOD by 0 => original 64-bit value */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_LD_IMM64, 0, 0, 0, (int32_t)0xdeadbeefU);
	emit(&b, 0, 0, 0, 0, (int32_t)0x01020304U);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOD, 0, 0, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 2, 0, 0, 99);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_DIV, 2, 0, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 2, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);

	zassert_equal(zbpf_prog_load_raw("alu64_divmod0", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0x01020304deadbeefULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* Shift mask: ALU32 LSH by 33 behaves as LSH by 1; TO_BE 16 swaps bytes */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 0x0012);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_LSH, 0, 0, 0, 33);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_X | ZBPF_ALU_END, 0, 0, 0, 16);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);

	zassert_equal(zbpf_prog_load_raw("shift_end", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0x2400ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);
}

ZTEST(zbpf_unit, test_verifier_rejections)
{
	struct raw_insn_builder b = {0};
	struct zbpf_prog *prog = NULL;

	/* 1. Truncated bytecode (not multiple of 8) */
	uint8_t short_buf[5] = {0x95, 0, 0, 0, 0};

	zassert_not_equal(zbpf_prog_load_raw("bad_trunc", short_buf, sizeof(short_buf), &prog), 0);

	/* 2. Backward jump rejected */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 1);
	emit(&b, ZBPF_CLASS_JMP | ZBPF_SRC_K | ZBPF_JMP_JA, 0, 0, -2, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_not_equal(zbpf_prog_load_raw("bad_back", b.buf, builder_len(&b), &prog), 0);

	/* 3. Jump landing on second slot of LD_IMM64 */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_JMP | ZBPF_SRC_K | ZBPF_JMP_JA, 0, 0, 1, 0);
	emit(&b, ZBPF_OP_LD_IMM64, 0, 0, 0, 1);
	emit(&b, 0, 0, 0, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_not_equal(zbpf_prog_load_raw("bad_wide_tgt", b.buf, builder_len(&b), &prog), 0);

	/* 4. Uninitialized R0 at EXIT */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_not_equal(zbpf_prog_load_raw("bad_uninit_r0", b.buf, builder_len(&b), &prog), 0);

	/* 5. Uninitialized frame read after partial branch join */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 2, 0, 0, 1);
	emit(&b, ZBPF_CLASS_JMP | ZBPF_SRC_K | ZBPF_JMP_JEQ, 2, 0, 1, 1);
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_W | ZBPF_MODE_MEM, 10, 0, -4, 42);
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_W | ZBPF_MODE_MEM, 0, 10, -4, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_not_equal(zbpf_prog_load_raw("bad_frame_join", b.buf, builder_len(&b), &prog), 0);

	/* 6. Write to read-only ctx pointer R1 */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_W | ZBPF_MODE_MEM, 1, 0, 0, 7);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_not_equal(zbpf_prog_load_raw("bad_ctx_wr", b.buf, builder_len(&b), &prog), 0);

	/* 7. Out-of-bounds frame store (R10 + 0 is past frame end) */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_W | ZBPF_MODE_MEM, 10, 0, 0, 1);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_not_equal(zbpf_prog_load_raw("bad_frame_oob", b.buf, builder_len(&b), &prog), 0);

	/* 8. Caller-saved R1 read after CALL */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_CALL, 0, 0, 0, ZBPF_HELPER_KTIME_GET_NS);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 0, 1, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_not_equal(zbpf_prog_load_raw("bad_clobber", b.buf, builder_len(&b), &prog), 0);
}

ZTEST(zbpf_unit, test_runtime_ctx_oob_and_budget)
{
	struct raw_insn_builder b = {0};
	struct zbpf_prog *prog = NULL;
	uint64_t res = 0ULL;

	/* Reads u64 at ctx + 8 */
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_DW | ZBPF_MODE_MEM, 0, 1, 8, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_ADD, 0, 0, 0, 1);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_ADD, 0, 0, 0, 1);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);

	zassert_equal(zbpf_prog_load_raw("ctx_guard", b.buf, builder_len(&b), &prog), 0);

	/* Short ctx buffer (only 12 bytes, reading 8 bytes at offset 8 => OOB) */
	uint8_t small_ctx[12] = {0};
	struct zbpf_run_ctx rctx = {
		.ctx = small_ctx,
		.ctx_len = sizeof(small_ctx),
	};
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), -EFAULT);

	/* Valid 16-byte ctx, but budget of 2 instructions is too small */
	uint8_t ok_ctx[16] = {0};

	sys_put_le64(40ULL, &ok_ctx[8]);
	rctx.ctx = ok_ctx;
	rctx.ctx_len = sizeof(ok_ctx);
	rctx.insn_budget = 2U;
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), -ETIMEDOUT);

	/* Sufficient budget succeeds */
	rctx.insn_budget = 16U;
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), 0);
	zassert_equal(res, 42ULL);

	zassert_equal(zbpf_prog_unload(prog), 0);
}

static void runner_thread_entry(void *p1, void *p2, void *p3)
{
	struct zbpf_prog *prog = p1;
	uint64_t *res_out = p2;
	int *err_out = p3;

	*err_out = zbpf_prog_run(prog, NULL, res_out);
}

ZTEST(zbpf_unit, test_unload_busy_while_attached_or_running)
{
	struct raw_insn_builder b = {0};
	struct zbpf_prog *prog = NULL;

	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 1, 0, 0, 41);
	emit(&b, ZBPF_OP_CALL, 0, 0, 0, TEST_HELPER_BLOCK_ID);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);

	zassert_equal(zbpf_prog_load_raw("busy_prog", b.buf, builder_len(&b), &prog), 0);

	/* Attached to hook => unload must return -EBUSY */
	zassert_equal(zbpf_hook_attach(ZBPF_HOOK_CUSTOM, prog), 0);
	zassert_equal(zbpf_prog_unload(prog), -EBUSY);
	zassert_equal(zbpf_hook_detach(ZBPF_HOOK_CUSTOM), 0);

	/* Actively executing in another thread => unload must return -EBUSY */
	uint64_t runner_res = 0ULL;
	int runner_err = -1;

	k_sem_reset(&block_entered_sem);
	k_sem_reset(&block_release_sem);

	k_tid_t tid = k_thread_create(&runner_thread_data, runner_thread_stack,
				      K_THREAD_STACK_SIZEOF(runner_thread_stack),
				      runner_thread_entry, prog, &runner_res, &runner_err, 5, 0,
				      K_NO_WAIT);

	zassert_equal(k_sem_take(&block_entered_sem, K_SECONDS(2)), 0);
	zassert_equal(zbpf_prog_unload(prog), -EBUSY);

	k_sem_give(&block_release_sem);
	zassert_equal(k_thread_join(tid, K_SECONDS(2)), 0);
	zassert_equal(runner_err, 0);
	zassert_equal(runner_res, 42ULL);

	/* Now quiescent => unload succeeds */
	zassert_equal(zbpf_prog_unload(prog), 0);
}

ZTEST(zbpf_unit, test_sdiv_smod_and_arsh)
{
	struct raw_insn_builder b = {0};
	struct zbpf_prog *prog = NULL;
	uint64_t res = 0ULL;

	/* ALU32 SDIV: -7 / 2 == -3 (zero-extended to 64 bits) */
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, -7);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_DIV, 0, 0, 1, 2);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("sdiv32", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, (uint64_t)(uint32_t)(-3));
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* ALU32 SDIV edge: INT32_MIN / -1 == 0x0000000080000000; SMOD == 0 */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, INT32_MIN);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_MOV, 3, 0, 0, -1);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_X | ZBPF_ALU_DIV, 0, 3, 1, 0);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_MOV, 4, 0, 0, INT32_MIN);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_X | ZBPF_ALU_MOD, 4, 3, 1, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 4, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("sdiv32_min", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0x0000000080000000ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* ALU32 SMOD by 0 preserves low 32 bits zero-extended; SDIV by 0 yields 0 */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_LD_IMM64, 0, 0, 0, (int32_t)0xfffffff9U);
	emit(&b, 0, 0, 0, 0, (int32_t)0x12345678U);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_MOD, 0, 0, 1, 0);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_MOV, 3, 0, 0, -9);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_DIV, 3, 0, 1, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 3, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("smod32_0", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0x00000000fffffff9ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* ALU64 SDIV/SMOD: INT64_MIN / -1 == INT64_MIN, INT64_MIN % -1 == 0, -7 % 2 == -1 */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_LD_IMM64, 0, 0, 0, 0);
	emit(&b, 0, 0, 0, 0, (int32_t)0x80000000U);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_DIV, 0, 0, 1, -1);
	emit(&b, ZBPF_OP_LD_IMM64, 3, 0, 0, 0);
	emit(&b, 0, 0, 0, 0, (int32_t)0x80000000U);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOD, 3, 0, 1, -1);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_OR, 0, 3, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("sdiv64_min", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0x8000000000000000ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, -7);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOD, 0, 0, 1, 2);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("smod64_neg", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, (uint64_t)(int64_t)(-1));
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* Reject DIV with off == 2 */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 10);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_DIV, 0, 0, 2, 2);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_div_off", b.buf, builder_len(&b), &prog), -EINVAL);

	/* Portable unsigned ARSH32 (shift by 0 and 4) and ARSH64 (shift by 64==0 and 60) */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_MOV, 3, 0, 0, (int32_t)0x80000000U);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_ARSH, 3, 0, 0, 32);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_ARSH, 3, 0, 0, 4);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, -16);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_ARSH, 0, 0, 0, 64);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_ARSH, 0, 0, 0, 2);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_XOR, 0, 3, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("arsh_edge", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, ((uint64_t)(int64_t)(-4)) ^ 0x00000000f8000000ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);
}

ZTEST(zbpf_unit, test_movsx_and_bswap)
{
	struct raw_insn_builder b = {0};
	struct zbpf_prog *prog = NULL;
	uint64_t res = 0ULL;

	/* MOVSX32 off=8 and off=16 (zero-extended upper 32 bits) */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 3, 0, 0, 0x1280);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_X | ZBPF_ALU_MOV, 0, 3, 8, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("movsx32_8", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0x00000000ffffff80ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 3, 0, 0, 0x8001);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_X | ZBPF_ALU_MOV, 0, 3, 16, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("movsx32_16", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0x00000000ffff8001ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* MOVSX64 off=8, 16, 32 */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_LD_IMM64, 3, 0, 0, (int32_t)0x80008080U);
	emit(&b, 0, 0, 0, 0, 0x00000001);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 4, 3, 8, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 5, 3, 16, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 0, 3, 32, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_XOR, 0, 4, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_XOR, 0, 5, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("movsx64", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res,
		      0xffffffff80008080ULL ^ 0xffffffffffffff80ULL ^ 0xffffffffffff8080ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* Reject MOVSX32 with off=32, MOV K with off=8, and MOVSX64 of pointer R1 */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_K | ZBPF_ALU_MOV, 3, 0, 0, 1);
	emit(&b, ZBPF_CLASS_ALU | ZBPF_SRC_X | ZBPF_ALU_MOV, 0, 3, 32, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_movsx32", b.buf, builder_len(&b), &prog), -EINVAL);

	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 8, 1);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_movk_sx", b.buf, builder_len(&b), &prog), -EINVAL);

	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 0, 1, 32, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_movsx_ptr", b.buf, builder_len(&b), &prog), -EACCES);

	/* BSWAP (0xd7) 16/32/64 unconditional swap */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_LD_IMM64, 0, 0, 0, (int32_t)0x55667788U);
	emit(&b, 0, 0, 0, 0, (int32_t)0x11223344U);
	emit(&b, ZBPF_OP_BSWAP, 0, 0, 0, 64);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bswap64", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0x8877665544332211ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_LD_IMM64, 3, 0, 0, (int32_t)0xdead1234U);
	emit(&b, 0, 0, 0, 0, (int32_t)0xaaaaaaaaU);
	emit(&b, ZBPF_OP_BSWAP, 3, 0, 0, 16);
	emit(&b, ZBPF_OP_LD_IMM64, 0, 0, 0, (int32_t)0x12345678U);
	emit(&b, 0, 0, 0, 0, (int32_t)0xbbbbbbbbU);
	emit(&b, ZBPF_OP_BSWAP, 0, 0, 0, 32);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 3, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bswap16_32", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0x78563412ULL + 0x3412ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* Reject 0xdf (ALU64 | SRC_X | END) */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 1);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_END, 0, 0, 0, 32);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_0xdf", b.buf, builder_len(&b), &prog), -EINVAL);
}

ZTEST(zbpf_unit, test_ja32_memsx_and_neg_ptr_off)
{
	struct raw_insn_builder b = {0};
	struct zbpf_prog *prog = NULL;
	uint64_t res = 0ULL;

	/* JA32 (0x06) forward and backward jump in a single program */
	emit(&b, ZBPF_OP_JA32, 0, 0, 0, 2);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_ADD, 0, 0, 0, 2);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 40);
	emit(&b, ZBPF_OP_JA32, 0, 0, 0, -4);
	zassert_equal(zbpf_prog_load_raw("ja32_ok", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 42ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* Reject 0x0e and JA32 with non-zero off */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_JMP32 | ZBPF_SRC_X | ZBPF_JMP_JA, 0, 0, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_0x0e", b.buf, builder_len(&b), &prog), -EINVAL);

	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_JA32, 0, 0, 1, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_ja32_off", b.buf, builder_len(&b), &prog), -EINVAL);

	/* MEMSX B/H/W and r1 -= 4; ldx [r1 + 4] below-vbase offset handling */
	uint8_t ctx_buf[8];

	ctx_buf[0] = 0xfeU; /* -2 */
	ctx_buf[1] = 0x00U;
	sys_put_le16((uint16_t)(-300), &ctx_buf[2]);
	sys_put_le32((uint32_t)(-70000), &ctx_buf[4]);

	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_SUB, 1, 0, 0, 4);
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_B | ZBPF_MODE_MEMSX, 0, 1, 4, 0);
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_H | ZBPF_MODE_MEMSX, 3, 1, 6, 0);
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_W | ZBPF_MODE_MEMSX, 4, 1, 8, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 3, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 4, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);

	struct zbpf_run_ctx rctx = {
		.ctx = ctx_buf,
		.ctx_len = sizeof(ctx_buf),
	};

	zassert_equal(zbpf_prog_load_raw("memsx_ok", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), 0);
	zassert_equal(res, (uint64_t)(int64_t)(-70302));
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* Reject MEMSX DW (0x99) */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_DW | ZBPF_MODE_MEMSX, 0, 1, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_memsx_dw", b.buf, builder_len(&b), &prog), -EINVAL);
}

ZTEST(zbpf_unit, test_atomic_frame_ops)
{
	struct raw_insn_builder b = {0};
	struct zbpf_prog *prog = NULL;
	uint64_t res = 0ULL;

	/* 64-bit ADD, FETCH|OR, XCHG, CMPXCHG (hit + miss) */
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_DW | ZBPF_MODE_MEM, 10, 0, -8, 10);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 3, 0, 0, 5);
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_DW | ZBPF_MODE_ATOMIC, 10, 3, -8, ZBPF_ATOMIC_ADD);
	/* [r10-8] == 15, r3 unchanged (5) */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 4, 0, 0, 0x10);
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_DW | ZBPF_MODE_ATOMIC, 10, 4, -8,
	     ZBPF_ATOMIC_OR | ZBPF_ATOMIC_FETCH);
	/* [r10-8] == 0x1f (31), r4 == 15 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 5, 0, 0, 100);
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_DW | ZBPF_MODE_ATOMIC, 10, 5, -8, ZBPF_ATOMIC_XCHG);
	/* [r10-8] == 100, r5 == 31 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 99);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 6, 0, 0, 200);
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_DW | ZBPF_MODE_ATOMIC, 10, 6, -8, ZBPF_ATOMIC_CMPXCHG);
	/* Miss: [r10-8] stays 100, r0 == 100; next CMPXCHG matches r0==100 with src==r0 alias */
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_DW | ZBPF_MODE_ATOMIC, 10, 6, -8, ZBPF_ATOMIC_CMPXCHG);
	/* Hit: [r10-8] == 200, r0 == 100 */
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_DW | ZBPF_MODE_MEM, 7, 10, -8, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 3, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 4, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 5, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 7, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);

	zassert_equal(zbpf_prog_load_raw("atomic64", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 100ULL + 5ULL + 15ULL + 31ULL + 200ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* 32-bit ATOMIC FETCH zero-extends upper 32 bits; CMPXCHG with src==R0 alias */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_W | ZBPF_MODE_MEM, 10, 0, -4, (int32_t)0x80000001U);
	emit(&b, ZBPF_OP_LD_IMM64, 3, 0, 0, 1);
	emit(&b, 0, 0, 0, 0, (int32_t)0xffffffffU);
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_W | ZBPF_MODE_ATOMIC, 10, 3, -4,
	     ZBPF_ATOMIC_XOR | ZBPF_ATOMIC_FETCH);
	/* [r10-4] == 0x80000000, r3 == 0x0000000080000001 */
	emit(&b, ZBPF_OP_LD_IMM64, 0, 0, 0, (int32_t)0x80000000U);
	emit(&b, 0, 0, 0, 0, (int32_t)0x55555555U);
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_W | ZBPF_MODE_ATOMIC, 10, 0, -4, ZBPF_ATOMIC_CMPXCHG);
	/* Hit: r0 zero-extended to 0x0000000080000000 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 3, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);

	zassert_equal(zbpf_prog_load_raw("atomic32", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0x80000000ULL + 0x80000001ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* Reject invalid imm 0xe0, 0xf0, fetch into R10, and XCHG on uninitialized frame */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_DW | ZBPF_MODE_MEM, 10, 0, -8, 1);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 3, 0, 0, 2);
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_DW | ZBPF_MODE_ATOMIC, 10, 3, -8, 0xe0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_atom_e0", b.buf, builder_len(&b), &prog), -EINVAL);

	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_DW | ZBPF_MODE_MEM, 10, 0, -8, 1);
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_DW | ZBPF_MODE_ATOMIC, 10, 10, -8,
	     ZBPF_ATOMIC_ADD | ZBPF_ATOMIC_FETCH);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_atom_r10", b.buf, builder_len(&b), &prog), -EINVAL);

	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 3, 0, 0, 2);
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_DW | ZBPF_MODE_ATOMIC, 10, 3, -8, ZBPF_ATOMIC_XCHG);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_atom_uninit", b.buf, builder_len(&b), &prog),
		      -EACCES);
}

ZTEST(zbpf_unit, test_local_calls_and_mem_region_any)
{
	struct raw_insn_builder b = {0};
	struct zbpf_prog *prog = NULL;
	uint64_t res = 0ULL;
	uint8_t ctx_buf[8];

	sys_put_le32(100U, &ctx_buf[0]);
	sys_put_le32(23U, &ctx_buf[4]);

	/*
	 * main (pc 0..15):
	 *   r6 = r1 (ctx ptr), st [r10-8] = 7 (u32), call init_out(r10-4, 5)
	 *   call read_u32(ctx) -> r7, call read_u32(r10-4) -> r0
	 *   return r7 + r0 + [r10-8] = 100 + 5 + 7 = 112
	 * Exercises callee-saved R6/R7, frame isolation, ancestor out-param init,
	 * and ZBPF_MEM_REGION_ANY on read_u32.
	 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 6, 1, 0, 0);         /* 0 */
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_W | ZBPF_MODE_MEM, 10, 0, -8, 7);        /* 1 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 1, 10, 0, 0);        /* 2 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_ADD, 1, 0, 0, -4);        /* 3 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 2, 0, 0, 5);         /* 4 */
	emit(&b, ZBPF_OP_CALL, 0, ZBPF_CALL_LOCAL, 0, 10);                          /* 5 -> 16 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 1, 6, 0, 0);         /* 6 */
	emit(&b, ZBPF_OP_CALL, 0, ZBPF_CALL_LOCAL, 0, 12);                          /* 7 -> 20 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 7, 0, 0, 0);         /* 8 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 1, 10, 0, 0);        /* 9 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_ADD, 1, 0, 0, -4);        /* 10 */
	emit(&b, ZBPF_OP_CALL, 0, ZBPF_CALL_LOCAL, 0, 8);                           /* 11 -> 20 */
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_W | ZBPF_MODE_MEM, 3, 10, -8, 0);       /* 12 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 7, 0, 0);         /* 13 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 3, 0, 0);         /* 14 */
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);                                         /* 15 */
	/* init_out (pc 16..19): writes r2 to *r1, clobbers own [r10-8]=99 and r6, void return */
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_W | ZBPF_MODE_MEM, 10, 0, -8, 99);       /* 16 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 6, 0, 0, 999);       /* 17 */
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_W | ZBPF_MODE_MEM, 1, 2, 0, 0);         /* 18 */
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);                                         /* 19 */
	/* read_u32 (pc 20..21): loads *(u32 *)r1 -> r0 (MEM_REGION_ANY) */
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_W | ZBPF_MODE_MEM, 0, 1, 0, 0);         /* 20 */
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);                                         /* 21 */

	struct zbpf_run_ctx rctx = {
		.ctx = ctx_buf,
		.ctx_len = sizeof(ctx_buf),
	};

	zassert_equal(zbpf_prog_load_raw("local_calls", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), 0);
	zassert_equal(res, 112ULL);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* Reject direct recursion */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_CALL, 0, ZBPF_CALL_LOCAL, 0, -1);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_rec", b.buf, builder_len(&b), &prog), -EACCES);

	/* Reject overlapping subprograms (jump from main into callee body) */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_JMP | ZBPF_SRC_K | ZBPF_JMP_JEQ, 2, 0, 2, 0);
	emit(&b, ZBPF_OP_CALL, 0, ZBPF_CALL_LOCAL, 0, 1);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 1);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_overlap", b.buf, builder_len(&b), &prog), -EACCES);

	/* Reject leaking callee local frame pointer in R0 */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_CALL, 0, ZBPF_CALL_LOCAL, 0, 2);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 0, 10, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_leak_fp", b.buf, builder_len(&b), &prog), -EACCES);

	/* Reject merging PTR_CTX(UNKNOWN) with PTR_FRAME in same callee LDX */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_B | ZBPF_MODE_MEM, 10, 0, -1, 1);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 1, 2, 0, 0);
	emit(&b, ZBPF_OP_CALL, 0, ZBPF_CALL_LOCAL, 0, 4);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 1, 10, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_ADD, 1, 0, 0, -1);
	emit(&b, ZBPF_OP_CALL, 0, ZBPF_CALL_LOCAL, 0, 1);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_B | ZBPF_MODE_MEM, 0, 1, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_any_unk", b.buf, builder_len(&b), &prog), -EACCES);

	/* Reject CALL with src_reg == 2 */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_OP_CALL, 0, 2, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_call_src", b.buf, builder_len(&b), &prog), -EINVAL);

	/* Reject reading caller frame slot written only conditionally by callee */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 1, 10, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_ADD, 1, 0, 0, -4);
	emit(&b, ZBPF_OP_CALL, 0, ZBPF_CALL_LOCAL, 0, 2);
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_W | ZBPF_MODE_MEM, 0, 10, -4, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	emit(&b, ZBPF_CLASS_JMP | ZBPF_SRC_K | ZBPF_JMP_JEQ, 2, 0, 1, 0);
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_W | ZBPF_MODE_MEM, 1, 0, 0, 42);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_cond_out", b.buf, builder_len(&b), &prog), -EACCES);
}

ZTEST(zbpf_unit, test_bounded_loops_r2_and_ptr_cmp)
{
	struct raw_insn_builder b = {0};
	struct zbpf_prog *prog = NULL;
	uint64_t res = 0ULL;

	/* Sum bytes of ctx using R1, R2=ctx_len, PTR_CTX+SCALAR, ptr JGE, and ptr SUB */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 0);  /* 0: sum = 0 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 3, 1, 0, 0);  /* 1: end = r1 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 3, 2, 0, 0);  /* 2: end += r2 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 5, 1, 0, 0);  /* 3: base = r1 */
	emit(&b, ZBPF_CLASS_JMP | ZBPF_SRC_X | ZBPF_JMP_JGE, 1, 3, 4, 0);    /* 4: if r1>=end -> 9 */
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_B | ZBPF_MODE_MEM, 4, 1, 0, 0);  /* 5: b = *r1 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 4, 0, 0);  /* 6: sum += b */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_ADD, 1, 0, 0, 1);  /* 7: r1 += 1 */
	emit(&b, ZBPF_CLASS_JMP | ZBPF_SRC_K | ZBPF_JMP_JA, 0, 0, -5, 0);    /* 8: goto 4 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_SUB, 3, 5, 0, 0);  /* 9: len = end-base */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_LSH, 3, 0, 0, 16); /* 10 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_OR, 0, 3, 0, 0);   /* 11 */
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);                                  /* 12 */

	const uint8_t payload[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
	struct zbpf_run_ctx rctx = {
		.ctx = payload,
		.ctx_len = sizeof(payload),
	};

	zassert_equal(zbpf_prog_load_raw("ctx_sum_loop", b.buf, builder_len(&b), &prog), 0);
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), 0);
	zassert_equal(res, (10ULL << 16) | 55ULL);

	/* NULL ctx sets R2 = 0 so loop exits immediately with 0 */
	zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
	zassert_equal(res, 0ULL);

	/* Small budget terminates bounded loop cleanly with -ETIMEDOUT */
	rctx.insn_budget = 12U;
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), -ETIMEDOUT);
	zassert_equal(zbpf_prog_unload(prog), 0);

	/* Reject conditional branch entering inescapable infinite loop */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_JMP | ZBPF_SRC_K | ZBPF_JMP_JEQ, 2, 0, 1, 0);
	emit(&b, ZBPF_CLASS_JMP | ZBPF_SRC_K | ZBPF_JMP_JA, 0, 0, -1, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 0, 0, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_inf_branch", b.buf, builder_len(&b), &prog), -EACCES);

	/* Reject cross-region pointer subtraction (PTR_CTX - PTR_FRAME) */
	memset(&b, 0, sizeof(b));
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_SUB, 1, 10, 0, 0);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 0, 1, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);
	zassert_equal(zbpf_prog_load_raw("bad_ptr_sub", b.buf, builder_len(&b), &prog), -EACCES);
}

ZTEST(zbpf_unit, test_ctx_rw_gating)
{
	struct raw_insn_builder b = {0};
	struct zbpf_prog *prog = NULL;

	/* Writes *(u32 *)ctx = 10, atomically adds 32, returns old value (10) */
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_W | ZBPF_MODE_MEM, 1, 0, 0, 10);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_K | ZBPF_ALU_MOV, 3, 0, 0, 32);
	emit(&b, ZBPF_CLASS_STX | ZBPF_SIZE_W | ZBPF_MODE_ATOMIC, 1, 3, 0,
	     ZBPF_ATOMIC_ADD | ZBPF_ATOMIC_FETCH);
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_MOV, 0, 3, 0, 0);
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);

	/* Unknown load flag rejected regardless of CONFIG_ZBPF_ALLOW_CTX_RW */
	zassert_equal(zbpf_prog_load_raw_flags("bad_flag", b.buf, builder_len(&b), BIT(7), &prog),
		      -EINVAL);

	if (!IS_ENABLED(CONFIG_ZBPF_ALLOW_CTX_RW)) {
		zassert_equal(zbpf_prog_load_raw_flags("rw_notsup", b.buf, builder_len(&b),
						       ZBPF_LOAD_F_CTX_RW, &prog),
			      -ENOTSUP);
		return;
	}

	zassert_equal(zbpf_prog_load_raw_flags("rw_prog", b.buf, builder_len(&b),
					       ZBPF_LOAD_F_CTX_RW, &prog),
		      0);

	/* Hooks reject writable-context programs with -EPERM */
	zassert_equal(zbpf_hook_attach(ZBPF_HOOK_CUSTOM, prog), -EPERM);

	uint8_t buf[8] = {0};
	uint64_t res = 0ULL;
	struct zbpf_run_ctx rctx = {
		.ctx = buf,
		.ctx_rw = buf,
		.ctx_len = sizeof(buf),
	};

	/* Setting both ctx and ctx_rw returns -EINVAL */
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), -EINVAL);

	/* Read-only ctx on CTX_RW program returns -EACCES */
	rctx.ctx_rw = NULL;
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), -EACCES);

	/* Both NULL yields R1=0 and faults on write with -EFAULT */
	rctx.ctx = NULL;
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), -EFAULT);

	/* Valid writable ctx_rw succeeds and updates memory */
	rctx.ctx_rw = buf;
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), 0);
	zassert_equal(res, 10ULL);
	zassert_equal(sys_get_le32(&buf[0]), 42U);

	/* Short buffer returns -EFAULT */
	rctx.ctx_len = 2U;
	zassert_equal(zbpf_prog_run(prog, &rctx, &res), -EFAULT);

	zassert_equal(zbpf_prog_unload(prog), 0);
}

ZTEST(zbpf_unit, test_alloc_churn_and_reuse)
{
	struct raw_insn_builder b = {0};

	/* Program that uses 2 frame depths to exercise slab / k_heap frame allocation */
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_DW | ZBPF_MODE_MEM, 10, 0, -8, 11);      /* 0 */
	emit(&b, ZBPF_OP_CALL, 0, ZBPF_CALL_LOCAL, 0, 3);                           /* 1 -> 5 */
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_DW | ZBPF_MODE_MEM, 3, 10, -8, 0);      /* 2 */
	emit(&b, ZBPF_CLASS_ALU64 | ZBPF_SRC_X | ZBPF_ALU_ADD, 0, 3, 0, 0);         /* 3 */
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);                                         /* 4 */
	emit(&b, ZBPF_CLASS_ST | ZBPF_SIZE_DW | ZBPF_MODE_MEM, 10, 0, -8, 31);      /* 5 */
	emit(&b, ZBPF_CLASS_LDX | ZBPF_SIZE_DW | ZBPF_MODE_MEM, 0, 10, -8, 0);      /* 6 */
	emit(&b, ZBPF_OP_EXIT, 0, 0, 0, 0);                                         /* 7 */

	for (uint32_t iter = 0U; iter < 32U; iter++) {
		struct zbpf_prog *prog = NULL;
		uint32_t map_id = 0U;
		uint64_t res = 0ULL;
		uint64_t val = 0ULL;

		zassert_equal(zbpf_map_create_array("churn_map", 16U, &map_id), 0);
		zassert_equal(zbpf_map_update_u64(map_id, 3U, iter), 0);
		zassert_equal(zbpf_map_lookup_u64(map_id, 3U, &val), 0);
		zassert_equal(val, (uint64_t)iter);

		zassert_equal(zbpf_prog_load_raw("churn_prog", b.buf, builder_len(&b), &prog), 0);
		zassert_equal(zbpf_prog_run(prog, NULL, &res), 0);
		zassert_equal(res, 42ULL);

		zassert_equal(zbpf_prog_unload(prog), 0);
		zassert_equal(zbpf_map_destroy(map_id), 0);
	}
}
