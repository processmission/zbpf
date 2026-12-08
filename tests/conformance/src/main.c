/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/ztest.h>

#include <zbpf/zbpf.h>

#include "conformance_cases.h"

#define CONFORMANCE_INSN_BUDGET 65536U

static uint32_t stat_pos_passed;
static uint32_t stat_neg_rejected;
static uint32_t stat_var_frame_rejected;

static uint64_t conformance_helper_5(uint64_t r1, uint64_t r2, uint64_t r3,
				     uint64_t r4, uint64_t r5)
{
	ARG_UNUSED(r2);
	ARG_UNUSED(r3);
	ARG_UNUSED(r4);
	ARG_UNUSED(r5);

	return r1 + 1ULL;
}

static void *conformance_suite_setup(void)
{
	zassert_equal(zbpf_init(), 0, "zbpf_init failed");

	/*
	 * call_unwind_fail.data initializes only R1 before calling helper ID 5.
	 * Register a 1-arg scalar stub on slot 5 for conformance execution.
	 */
	struct zbpf_helper_desc h5 = {
		.id = ZBPF_HELPER_LOG_U64,
		.name = "conf_helper_5",
		.fn = conformance_helper_5,
		.arg_count = 1U,
		.arg_types = {ZBPF_ARG_SCALAR},
		.ret_type = ZBPF_RET_SCALAR,
	};

	zassert_equal(zbpf_register_helper(&h5), 0, "register helper 5 failed");
	stat_pos_passed = 0U;
	stat_neg_rejected = 0U;
	stat_var_frame_rejected = 0U;
	return NULL;
}

static void conformance_suite_teardown(void *fixture)
{
	ARG_UNUSED(fixture);

	printk("zbpf_conformance summary: parsed=%u assembled=%u included=%u "
	       "(pos=%u neg=%u) skipped=%u meta_neg=%u\n",
	       ZBPF_CONF_PARSED_TOTAL, ZBPF_CONF_ASSEMBLED_TOTAL,
	       ZBPF_CONF_CASE_COUNT, ZBPF_CONF_INCLUDED_POSITIVE,
	       ZBPF_CONF_INCLUDED_NEGATIVE, ZBPF_CONF_SKIPPED_COUNT,
	       ZBPF_CONF_META_NEGATIVE_COUNT);
	printk("zbpf_conformance runtime: pos_passed=%u neg_rejected=%u "
	       "var_frame_rejected=%u\n",
	       stat_pos_passed, stat_neg_rejected, stat_var_frame_rejected);

	for (uint32_t i = 0U; i < ZBPF_CONF_SKIPPED_COUNT; i++) {
		const struct zbpf_conformance_skip *sk = &zbpf_conf_skipped[i];
		const char *tag = (sk->is_negative != 0U) ? "negative" : "tests";

		printk("zbpf_conformance SKIP [%s] %s.data -> %s\n", tag,
		       &zbpf_conf_str_pool[sk->name_off],
		       &zbpf_conf_str_pool[sk->reason_off]);
	}
}

static void run_single_case(uint32_t idx, const struct zbpf_conformance_case *tc)
{
	const char *name = &zbpf_conf_str_pool[tc->name_off];
	const uint8_t *bc = &zbpf_conf_bytecode_pool[tc->bytecode_off];
	char slot_name[ZBPF_PROG_NAME_MAX];
	uint8_t mem_scratch[ZBPF_CONF_MAX_MEM_LEN] __aligned(8);
	struct zbpf_run_ctx rctx = {
		.insn_budget = CONFORMANCE_INSN_BUDGET,
	};
	uint32_t load_flags = ZBPF_LOAD_F_NONE;
	struct zbpf_prog *prog = NULL;
	uint64_t actual_r0 = 0ULL;
	int load_rc;

	snprintk(slot_name, sizeof(slot_name), "conf_%03u", idx);

	if (tc->mem_len > 0U) {
		zassert_true(tc->mem_len <= sizeof(mem_scratch),
			     "%s: mem_len %u exceeds scratch", name, tc->mem_len);
		memcpy(mem_scratch, &zbpf_conf_mem_pool[tc->mem_off], tc->mem_len);
		load_flags = ZBPF_LOAD_F_CTX_RW;
		rctx.ctx_rw = mem_scratch;
		rctx.ctx_len = tc->mem_len;
	}

	load_rc = zbpf_prog_load_raw_flags(slot_name, bc, tc->bytecode_len, load_flags, &prog);

	if (tc->expect_error != 0U) {
		if (load_rc == 0) {
			int run_rc = zbpf_prog_run(prog, &rctx, &actual_r0);

			zassert_equal(zbpf_prog_unload(prog), 0, "%s: unload failed", name);
			zassert_not_equal(run_rc, 0,
					  "%s: expected error, got r0=0x%" PRIx64,
					  name, actual_r0);
		}
		stat_neg_rejected++;
		return;
	}

	if ((tc->feature_flags & ZBPF_CONF_FEAT_VAR_FRAME_PTR) != 0U && load_rc != 0) {
		zassert_equal(load_rc, -EACCES,
			      "%s: unexpected load error %d for var frame ptr", name, load_rc);
		stat_var_frame_rejected++;
		printk("zbpf_conformance SKIP [runtime] %s.data -> "
		       "verifier_rejects_var_frame_ptr (%d)\n",
		       name, load_rc);
		return;
	}

	zassert_equal(load_rc, 0, "%s: load failed (%d)", name, load_rc);
	int run_rc = zbpf_prog_run(prog, &rctx, &actual_r0);

	zassert_equal(zbpf_prog_unload(prog), 0, "%s: unload failed", name);
	zassert_equal(run_rc, 0, "%s: run failed (%d)", name, run_rc);
	zassert_equal(actual_r0, tc->expected_result,
		      "%s: r0=0x%" PRIx64 " expected=0x%" PRIx64,
		      name, actual_r0, tc->expected_result);
	stat_pos_passed++;
}

static void run_category(enum zbpf_conf_category cat)
{
	uint32_t ran = 0U;

	for (uint32_t i = 0U; i < ZBPF_CONF_CASE_COUNT; i++) {
		const struct zbpf_conformance_case *tc = &zbpf_conf_cases[i];

		if (tc->category != (uint8_t)cat) {
			continue;
		}
		run_single_case(i, tc);
		ran++;
	}

	zassert_true(ran > 0U, "no conformance cases executed for category %d", (int)cat);
}

ZTEST_SUITE(zbpf_conformance, NULL, conformance_suite_setup, NULL, NULL,
	    conformance_suite_teardown);

ZTEST(zbpf_conformance, test_alu32)
{
	run_category(ZBPF_CONF_CAT_ALU32);
}

ZTEST(zbpf_conformance, test_alu64)
{
	run_category(ZBPF_CONF_CAT_ALU64);
}

ZTEST(zbpf_conformance, test_mem_and_endian)
{
	run_category(ZBPF_CONF_CAT_MEM_ENDIAN);
}

ZTEST(zbpf_conformance, test_jmp_and_call)
{
	run_category(ZBPF_CONF_CAT_JMP_CALL);
}

ZTEST(zbpf_conformance, test_cpuv4_and_atomic)
{
	run_category(ZBPF_CONF_CAT_CPUV4_ATOMIC);
}

ZTEST(zbpf_conformance, test_negative_rejections)
{
	run_category(ZBPF_CONF_CAT_NEGATIVE);
}
