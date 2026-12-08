/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zbpf/bpf_helpers.h>

ZBPF_INLINE __u64 mix_values(__u32 a, __u32 b)
{
	__u64 acc = ((__u64)a * 3ULL) + (__u64)b;

	if (a > b) {
		acc += (__u64)(a - b);
	} else {
		acc ^= ((__u64)b << 2);
	}

	return acc;
}

ZBPF_SEC("zbpf/arith")
__u64 prog_arith(const struct zbpf_demo_ctx *ctx)
{
	volatile __u32 local_a = ctx->arg0;
	volatile __u32 local_b = ctx->arg1;
	__u64 res = mix_values(local_a, local_b);

	return res;
}

ZBPF_SEC("zbpf/map_counter")
__u64 prog_map_counter(const struct zbpf_demo_ctx *ctx)
{
	__u32 key = ctx->arg0 & 0x7U;
	__u64 count = zbpf_map_add(0ULL, (__u64)key, 1ULL);
	__u64 now = zbpf_ktime_get_ns();

	(void)zbpf_map_set(0ULL, (__u64)(key + 8U), now);
	return count;
}

ZBPF_SEC("zbpf/trace_switch")
__u64 prog_trace_switch(const struct zbpf_demo_ctx *ctx)
{
	__u64 delta = (__u64)ctx->arg0;
	__u64 total = zbpf_map_add(0ULL, 0ULL, delta);

	(void)zbpf_map_set(0ULL, 1ULL, ctx->timestamp_ns);
	return total;
}
