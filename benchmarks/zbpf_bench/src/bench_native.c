/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Native C reference implementations.  Each entry point lives in its own
 * translation unit and is marked noinline so the compiler cannot fold the
 * benchmark input into a constant and delete the work.
 */

#include <stdint.h>

#include "bench_kernels.h"

#define BENCH_NATIVE_MAP_ID 1U

__attribute__((noinline)) uint64_t bench_native_fletcher32(const struct bench_ctx *ctx)
{
	return bench_fletcher32(ctx->data, BENCH_FLETCHER32_LEN);
}

__attribute__((noinline)) uint64_t bench_native_fletcher16(const struct bench_ctx *ctx)
{
	return bench_fletcher16(ctx->data, BENCH_FLETCHER16_LEN);
}

__attribute__((noinline)) uint64_t bench_native_pkt_filter(const struct bench_ctx *ctx)
{
	return bench_pkt_filter(ctx->data, ctx->data_len);
}

__attribute__((noinline)) uint64_t bench_native_sensor_ewma(const struct bench_ctx *ctx)
{
	return bench_sensor_ewma(ctx->data, BENCH_EWMA_LEN);
}

__attribute__((noinline)) uint64_t bench_native_fnv1a64(const struct bench_ctx *ctx)
{
	return bench_fnv1a64(ctx->data, BENCH_FNV1A_LEN);
}

__attribute__((noinline)) uint64_t bench_native_map_stats(const struct bench_ctx *ctx)
{
	return bench_map_stats(ctx, BENCH_NATIVE_MAP_ID);
}
