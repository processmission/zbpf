/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/shell/shell.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>
#include <zbpf/zbpf.h>

#include "bench_kernels.h"
#include "bench_progs_bpf.h"

#if defined(CONFIG_ZBPF_BENCH_EXIT_ON_DONE)
#include "posix_board_if.h"
#endif

#define BENCH_BATCH          256U
#define BENCH_EBPF_MAP_ID    0U
#define BENCH_NATIVE_MAP_ID  1U
#define BENCH_MAP_SLOTS      BENCH_MAP_ENTRIES
#define BENCH_MAX_ITERS      1000000U

typedef uint64_t (*bench_native_fn_t)(const struct bench_ctx *ctx);

struct bench_case {
	const char *name;
	const uint8_t *bytecode;
	size_t bytecode_len;
	void (*fill)(struct bench_ctx *ctx);
	bench_native_fn_t native;
	bool stateful;
	struct zbpf_prog *prog;
	uint32_t static_insns;
};

struct bench_stats {
	uint64_t total_ns;
	uint64_t total_insns;
	uint64_t checksum;
	uint64_t last;
	bool ok;
};

/* Native baseline entry points live in src/bench_native.c. */
uint64_t bench_native_fletcher32(const struct bench_ctx *ctx);
uint64_t bench_native_fletcher16(const struct bench_ctx *ctx);
uint64_t bench_native_pkt_filter(const struct bench_ctx *ctx);
uint64_t bench_native_sensor_ewma(const struct bench_ctx *ctx);
uint64_t bench_native_fnv1a64(const struct bench_ctx *ctx);
uint64_t bench_native_map_stats(const struct bench_ctx *ctx);

static struct bench_case bench_cases[] = {
	{
		.name = "fletcher32",
		.bytecode = zbpf_bench_prog_fletcher32,
		.bytecode_len = sizeof(zbpf_bench_prog_fletcher32),
		.fill = bench_fill_fletcher32,
		.native = bench_native_fletcher32,
		.stateful = false,
	},
	{
		.name = "fletcher16",
		.bytecode = zbpf_bench_prog_fletcher16,
		.bytecode_len = sizeof(zbpf_bench_prog_fletcher16),
		.fill = bench_fill_fletcher16,
		.native = bench_native_fletcher16,
		.stateful = false,
	},
	{
		.name = "pkt_filter",
		.bytecode = zbpf_bench_prog_pkt_filter,
		.bytecode_len = sizeof(zbpf_bench_prog_pkt_filter),
		.fill = bench_fill_pkt_filter,
		.native = bench_native_pkt_filter,
		.stateful = false,
	},
	{
		.name = "sensor_ewma",
		.bytecode = zbpf_bench_prog_sensor_ewma,
		.bytecode_len = sizeof(zbpf_bench_prog_sensor_ewma),
		.fill = bench_fill_sensor_ewma,
		.native = bench_native_sensor_ewma,
		.stateful = false,
	},
	{
		.name = "fnv1a64",
		.bytecode = zbpf_bench_prog_fnv1a64,
		.bytecode_len = sizeof(zbpf_bench_prog_fnv1a64),
		.fill = bench_fill_fnv1a64,
		.native = bench_native_fnv1a64,
		.stateful = false,
	},
	{
		.name = "map_stats",
		.bytecode = zbpf_bench_prog_map_stats,
		.bytecode_len = sizeof(zbpf_bench_prog_map_stats),
		.fill = bench_fill_map_stats,
		.native = bench_native_map_stats,
		.stateful = true,
	},
};

static uint32_t bench_ebpf_map_id;
static uint32_t bench_native_map_id;
static volatile bench_native_fn_t bench_native_call;
static bool bench_ready;

static void bench_out(const struct shell *sh, const char *fmt, ...)
{
	char line[192];
	va_list ap;

	va_start(ap, fmt);
	(void)vsnprintk(line, sizeof(line), fmt, ap);
	va_end(ap);

	if (sh != NULL) {
		shell_fprintf(sh, SHELL_NORMAL, "%s", line);
	} else {
		printk("%s", line);
	}
}

static void bench_map_clear(uint32_t map_id)
{
	uint32_t key;

	for (key = 0U; key < BENCH_MAP_SLOTS; key++) {
		(void)zbpf_map_update_u64(map_id, key, 0ULL);
	}
}

static void bench_maps_clear(void)
{
	bench_map_clear(bench_ebpf_map_id);
	bench_map_clear(bench_native_map_id);
}

static int bench_ebpf_once(struct bench_case *tc, const struct bench_ctx *ctx,
			   uint64_t *result, uint32_t *executed)
{
	struct zbpf_run_ctx run_ctx = {
		.ctx = ctx,
		.ctx_len = sizeof(*ctx),
		.insn_budget = 0U,
	};
	int ret;

	if (tc->prog == NULL) {
		return -ENODEV;
	}

	ret = zbpf_prog_run(tc->prog, &run_ctx, result);
	if (executed != NULL) {
		*executed = run_ctx.insns_executed;
	}

	return ret;
}

static bool bench_verify_sequence(const struct shell *sh, struct bench_case *tc,
				  const struct bench_ctx *ctx, uint32_t warmup,
				  uint32_t iters, uint64_t *expected_last,
				  uint64_t *expected_checksum)
{
	uint64_t checksum = 0ULL;
	uint32_t i;

	bench_maps_clear();

	for (i = 0U; i < warmup; i++) {
		uint64_t ebpf_result = 0ULL;
		uint64_t native_result;
		int ret = bench_ebpf_once(tc, ctx, &ebpf_result, NULL);

		native_result = bench_native_call(ctx);
		if (ret != 0 || ebpf_result != native_result) {
			bench_out(sh, "%s: warmup mismatch ret=%d ebpf=0x%llx native=0x%llx\n",
				  tc->name, ret, (unsigned long long)ebpf_result,
				  (unsigned long long)native_result);
			return false;
		}
	}

	bench_maps_clear();

	for (i = 0U; i < iters; i++) {
		uint64_t ebpf_result = 0ULL;
		uint64_t native_result;
		int ret = bench_ebpf_once(tc, ctx, &ebpf_result, NULL);

		native_result = bench_native_call(ctx);
		if (ret != 0 || ebpf_result != native_result) {
			bench_out(sh, "%s: output mismatch at iter %u ret=%d ebpf=0x%llx "
				  "native=0x%llx\n", tc->name, i, ret,
				  (unsigned long long)ebpf_result,
				  (unsigned long long)native_result);
			return false;
		}

		*expected_last = ebpf_result;
		checksum = (checksum * 33ULL) + ebpf_result;
	}

	*expected_checksum = checksum;
	return true;
}

static void bench_measure_ebpf(struct bench_case *tc, const struct bench_ctx *ctx,
			       uint32_t iters, struct bench_stats *stats)
{
	uint32_t done = 0U;

	stats->total_ns = 0ULL;
	stats->total_insns = 0ULL;
	stats->checksum = 0ULL;
	stats->last = 0ULL;
	stats->ok = true;

	timing_start();

	while (done < iters) {
		uint32_t batch = MIN(iters - done, BENCH_BATCH);
		timing_t start;
		timing_t end;
		uint32_t i;

		start = timing_counter_get();
		for (i = 0U; i < batch; i++) {
			uint64_t result = 0ULL;
			uint32_t executed = 0U;
			int ret = bench_ebpf_once(tc, ctx, &result, &executed);

			if (ret != 0) {
				stats->ok = false;
			}
			stats->total_insns += (uint64_t)executed;
			stats->checksum = (stats->checksum * 33ULL) + result;
			stats->last = result;
		}
		end = timing_counter_get();
		stats->total_ns += timing_cycles_to_ns(timing_cycles_get(&start, &end));

		done += batch;
	}

	timing_stop();
}

static void bench_measure_native(struct bench_case *tc, const struct bench_ctx *ctx,
				 uint32_t iters, struct bench_stats *stats)
{
	uint32_t done = 0U;

	stats->total_ns = 0ULL;
	stats->total_insns = 0ULL;
	stats->checksum = 0ULL;
	stats->last = 0ULL;
	stats->ok = true;

	bench_native_call = tc->native;

	timing_start();

	while (done < iters) {
		uint32_t batch = MIN(iters - done, BENCH_BATCH);
		timing_t start;
		timing_t end;
		uint32_t i;

		start = timing_counter_get();
		for (i = 0U; i < batch; i++) {
			uint64_t result = bench_native_call(ctx);

			stats->checksum = (stats->checksum * 33ULL) + result;
			stats->last = result;
		}
		end = timing_counter_get();
		stats->total_ns += timing_cycles_to_ns(timing_cycles_get(&start, &end));

		done += batch;
	}

	timing_stop();
}

static bool bench_run_case(const struct shell *sh, struct bench_case *tc, uint32_t iters,
			   bool print_row)
{
	struct bench_ctx ctx;
	struct bench_stats ebpf;
	struct bench_stats native;
	uint64_t expected_last = 0ULL;
	uint64_t expected_checksum = 0ULL;
	uint64_t ebpf_slot = 0ULL;
	uint64_t native_slot = 0ULL;
	uint64_t zbpf_ns_x10;
	uint64_t native_ns_x10;
	uint64_t ratio_x100;
	uint64_t total_insns;
	uint64_t ns_per_insn_x100;
	uint32_t insns;
	bool verified;
	bool pass;

	if (tc->prog == NULL) {
		if (print_row) {
			bench_out(sh, "%-14s | %5u | %10s | %10s | %9s | %11s | FAIL\n",
				  tc->name, tc->static_insns, "-", "-", "-", "-");
		}
		return false;
	}

	tc->fill(&ctx);

	bench_native_call = tc->native;
	verified = bench_verify_sequence(sh, tc, &ctx,
					 (uint32_t)CONFIG_ZBPF_BENCH_WARMUP_ITERS, iters,
					 &expected_last, &expected_checksum);

	bench_maps_clear();
	bench_measure_ebpf(tc, &ctx, iters, &ebpf);

	if (tc->stateful) {
		(void)zbpf_map_lookup_u64(bench_ebpf_map_id, ctx.key & BENCH_MAP_KEY_MASK,
					  &ebpf_slot);
	}

	bench_maps_clear();
	bench_measure_native(tc, &ctx, iters, &native);

	if (tc->stateful) {
		(void)zbpf_map_lookup_u64(bench_native_map_id, ctx.key & BENCH_MAP_KEY_MASK,
					  &native_slot);
	}

	pass = verified && ebpf.ok && native.ok && (ebpf.last == expected_last) &&
	       (native.last == expected_last) && (ebpf.last == native.last) &&
	       (ebpf.checksum == expected_checksum) &&
	       (native.checksum == expected_checksum) &&
	       (!tc->stateful || (ebpf_slot == native_slot));

	if (!pass) {
		bench_out(sh, "%s: FAIL expected=0x%llx ebpf=0x%llx native=0x%llx "
			  "slots=0x%llx/0x%llx\n", tc->name,
			  (unsigned long long)expected_last, (unsigned long long)ebpf.last,
			  (unsigned long long)native.last, (unsigned long long)ebpf_slot,
			  (unsigned long long)native_slot);
	}

	zbpf_ns_x10 = (ebpf.total_ns * 10ULL + iters / 2ULL) / iters;
	native_ns_x10 = (native.total_ns * 10ULL + iters / 2ULL) / iters;

	if (native.total_ns > 0ULL) {
		ratio_x100 = (ebpf.total_ns * 100ULL + native.total_ns / 2ULL) /
			     native.total_ns;
	} else {
		ratio_x100 = 0ULL;
	}

	total_insns = ebpf.total_insns;
	if (total_insns == 0ULL) {
		total_insns = (uint64_t)iters * (uint64_t)tc->static_insns;
	}
	insns = (uint32_t)((total_insns + iters - 1ULL) / iters);

	if (total_insns > 0ULL) {
		ns_per_insn_x100 = (ebpf.total_ns * 100ULL + total_insns / 2ULL) / total_insns;
	} else {
		ns_per_insn_x100 = 0ULL;
	}

	if (print_row) {
		bench_out(sh, "%-14s | %5u | %7llu.%01llu | %7llu.%01llu | %6llu.%02llux | "
			  "%7llu.%02llu | %s\n", tc->name, insns,
			  (unsigned long long)(zbpf_ns_x10 / 10ULL),
			  (unsigned long long)(zbpf_ns_x10 % 10ULL),
			  (unsigned long long)(native_ns_x10 / 10ULL),
			  (unsigned long long)(native_ns_x10 % 10ULL),
			  (unsigned long long)(ratio_x100 / 100ULL),
			  (unsigned long long)(ratio_x100 % 100ULL),
			  (unsigned long long)(ns_per_insn_x100 / 100ULL),
			  (unsigned long long)(ns_per_insn_x100 % 100ULL),
			  pass ? "PASS" : "FAIL");
	}

	return pass;
}

static void bench_print_header(const struct shell *sh, uint32_t iters)
{
	bench_out(sh, "zbpf benchmark suite (backend=interpreter, timer=%u MHz, "
		  "warmup=%u, iters=%u)\n", timing_freq_get_mhz(),
		  (uint32_t)CONFIG_ZBPF_BENCH_WARMUP_ITERS, iters);
	bench_out(sh, "BENCHMARK      | INSNS |    ZBPF_NS |  NATIVE_NS |     RATIO | "
		  "NS_PER_INSN | PASS\n");
	bench_out(sh, "---------------+-------+------------+------------+-----------+"
		  "-------------+-----\n");
}

static int bench_run_all(const struct shell *sh, uint32_t iters)
{
	uint32_t passed = 0U;
	size_t i;

	bench_print_header(sh, iters);

	for (i = 0U; i < ARRAY_SIZE(bench_cases); i++) {
		if (bench_run_case(sh, &bench_cases[i], iters, true)) {
			passed++;
		}
	}

	bench_out(sh, "---------------+-------+------------+------------+-----------+"
		  "-------------+-----\n");
	bench_out(sh, "ZBPF BENCHMARK SUMMARY: %u/%u PASSED (%u FAILED)\n", passed,
		  (uint32_t)ARRAY_SIZE(bench_cases),
		  (uint32_t)ARRAY_SIZE(bench_cases) - passed);

	return (int)(ARRAY_SIZE(bench_cases) - passed);
}

static struct bench_case *bench_find_case(const char *name)
{
	size_t i;

	for (i = 0U; i < ARRAY_SIZE(bench_cases); i++) {
		if (strcmp(bench_cases[i].name, name) == 0) {
			return &bench_cases[i];
		}
	}

	return NULL;
}

static int bench_suite_init(void)
{
	uint32_t map_id = 0U;
	int ret;

	if (bench_ready) {
		return 0;
	}

	ret = zbpf_init();
	if (ret != 0) {
		printk("zbpf_bench: zbpf_init failed (%d)\n", ret);
		return ret;
	}

	ret = zbpf_map_create_array("bench_ebpf", BENCH_MAP_SLOTS, &map_id);
	if (ret == -EEXIST) {
		ret = zbpf_map_find_by_name("bench_ebpf", &map_id);
	}
	if (ret != 0) {
		printk("zbpf_bench: eBPF map creation failed (%d)\n", ret);
		return ret;
	}
	bench_ebpf_map_id = map_id;

	ret = zbpf_map_create_array("bench_native", BENCH_MAP_SLOTS, &map_id);
	if (ret == -EEXIST) {
		ret = zbpf_map_find_by_name("bench_native", &map_id);
	}
	if (ret != 0) {
		printk("zbpf_bench: native map creation failed (%d)\n", ret);
		return ret;
	}
	bench_native_map_id = map_id;

	if (bench_ebpf_map_id != BENCH_EBPF_MAP_ID ||
	    bench_native_map_id != BENCH_NATIVE_MAP_ID) {
		printk("zbpf_bench: unexpected map ids %u/%u\n", bench_ebpf_map_id,
		       bench_native_map_id);
		return -EINVAL;
	}

	for (size_t i = 0U; i < ARRAY_SIZE(bench_cases); i++) {
		struct bench_case *tc = &bench_cases[i];
		struct zbpf_prog_info info;

		ret = zbpf_prog_load_raw(tc->name, tc->bytecode, tc->bytecode_len,
					 &tc->prog);
		if (ret == -EEXIST) {
			tc->prog = zbpf_prog_find(tc->name);
			ret = (tc->prog != NULL) ? 0 : -ENOENT;
		}
		if (ret != 0) {
			printk("zbpf_bench: failed to load %s (%d)\n", tc->name, ret);
			tc->prog = NULL;
			continue;
		}

		ret = zbpf_prog_get_info(tc->prog, &info);
		if (ret != 0) {
			printk("zbpf_bench: failed to query %s (%d)\n", tc->name, ret);
			tc->prog = NULL;
			continue;
		}
		tc->static_insns = info.insn_count;
	}

	bench_ready = true;
	return 0;
}

#if defined(CONFIG_ZBPF_BENCH_SHELL)
static bool bench_parse_u32(const char *text, uint32_t *value)
{
	uint32_t parsed = 0U;

	if (text == NULL || text[0] == '\0') {
		return false;
	}

	for (size_t i = 0U; text[i] != '\0'; i++) {
		if (text[i] < '0' || text[i] > '9') {
			return false;
		}
		if (parsed > (BENCH_MAX_ITERS / 10U)) {
			return false;
		}
		parsed = (parsed * 10U) + (uint32_t)(text[i] - '0');
		if (parsed > BENCH_MAX_ITERS) {
			return false;
		}
	}

	if (parsed == 0U) {
		return false;
	}

	*value = parsed;
	return true;
}

static int bench_cmd_run(const struct shell *sh, size_t argc, char **argv)
{
	struct bench_case *tc;
	uint32_t iters = (uint32_t)CONFIG_ZBPF_BENCH_ITERATIONS;
	const char *name = "all";
	int ret;

	if (argc > 1) {
		name = argv[1];
	}
	if (argc > 2) {
		if (!bench_parse_u32(argv[2], &iters)) {
			shell_error(sh, "invalid iteration count: %s", argv[2]);
			return -EINVAL;
		}
	}

	if (strcmp(name, "all") == 0) {
		return (bench_run_all(sh, iters) == 0) ? 0 : -EIO;
	}

	tc = bench_find_case(name);
	if (tc == NULL) {
		shell_error(sh, "unknown benchmark: %s", name);
		return -EINVAL;
	}

	ret = bench_run_case(sh, tc, iters, true);
	return (ret) ? 0 : -EIO;
}

static int bench_cmd_verify(const struct shell *sh, size_t argc, char **argv)
{
	size_t i;
	uint32_t failed = 0U;

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);

	for (i = 0U; i < ARRAY_SIZE(bench_cases); i++) {
		struct bench_case *tc = &bench_cases[i];
		struct bench_ctx ctx;
		uint64_t ebpf_result = 0ULL;
		uint64_t native_result;
		bool pass;
		int ret;

		tc->fill(&ctx);
		bench_maps_clear();
		bench_native_call = tc->native;

		ret = bench_ebpf_once(tc, &ctx, &ebpf_result, NULL);
		native_result = bench_native_call(&ctx);

		pass = (ret == 0) && (ebpf_result == native_result);

		shell_print(sh, "%-14s ebpf=0x%016llx native=0x%016llx %s", tc->name,
			    (unsigned long long)ebpf_result,
			    (unsigned long long)native_result, pass ? "PASS" : "FAIL");
		if (!pass) {
			failed++;
		}
	}

	return (failed == 0U) ? 0 : -EIO;
}

SHELL_STATIC_SUBCMD_SET_CREATE(
	bench_subcmds,
	SHELL_CMD_ARG(run, NULL, "Run all or one benchmark: run [all|<name>] [iters]",
		      bench_cmd_run, 1, 2),
	SHELL_CMD_ARG(verify, NULL, "Compare one eBPF run against the native baseline",
		      bench_cmd_verify, 1, 0),
	SHELL_SUBCMD_SET_END);

SHELL_CMD_REGISTER(zbpf_bench, &bench_subcmds, "zbpf benchmark suite", NULL);
#endif /* CONFIG_ZBPF_BENCH_SHELL */

int main(void)
{
	int ret;

	timing_init();

	ret = bench_suite_init();
	if (ret != 0) {
		printk("zbpf_bench: suite initialization failed (%d)\n", ret);
	}

	if (IS_ENABLED(CONFIG_ZBPF_BENCH_AUTORUN)) {
		int failed = bench_run_all(NULL, (uint32_t)CONFIG_ZBPF_BENCH_ITERATIONS);

#if defined(CONFIG_ZBPF_BENCH_EXIT_ON_DONE)
		posix_exit((failed == 0) ? 0 : 1);
#endif
		ARG_UNUSED(failed);
	}

	return 0;
}
