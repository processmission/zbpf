/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Benchmark eBPF programs.  All input data is supplied through the read-only
 * context buffer; no global data or relocations are emitted.  Loops keep the
 * static instruction count small while remaining fully deterministic.
 */

#define BENCH_BPF 1

#include <zbpf/bpf_helpers.h>

#include "bench_kernels.h"

ZBPF_SEC("zbpf/bench_fletcher32")
__u64 bench_fletcher32_prog(const struct bench_ctx *ctx)
{
	return bench_fletcher32(ctx->data, BENCH_FLETCHER32_LEN);
}

ZBPF_SEC("zbpf/bench_fletcher16")
__u64 bench_fletcher16_prog(const struct bench_ctx *ctx)
{
	return bench_fletcher16(ctx->data, BENCH_FLETCHER16_LEN);
}

ZBPF_SEC("zbpf/bench_pkt_filter")
__u64 bench_pkt_filter_prog(const struct bench_ctx *ctx)
{
	return bench_pkt_filter(ctx->data, ctx->data_len);
}

ZBPF_SEC("zbpf/bench_sensor_ewma")
__u64 bench_sensor_ewma_prog(const struct bench_ctx *ctx)
{
	return bench_sensor_ewma(ctx->data, BENCH_EWMA_LEN);
}

ZBPF_SEC("zbpf/bench_fnv1a64")
__u64 bench_fnv1a64_prog(const struct bench_ctx *ctx)
{
	return bench_fnv1a64(ctx->data, BENCH_FNV1A_LEN);
}

ZBPF_SEC("zbpf/bench_map_stats")
__u64 bench_map_stats_prog(const struct bench_ctx *ctx)
{
	return bench_map_stats(ctx, 0U);
}
