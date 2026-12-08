/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zbpf/bpf_helpers.h>

ZBPF_SEC("zbpf/test_ctx_math")
__u64 test_ctx_math(const struct zbpf_demo_ctx *ctx)
{
	volatile __u32 a = ctx->arg0;
	volatile __u32 b = ctx->arg1;
	__u64 ts = ctx->timestamp_ns;
	__u64 out = 0ULL;

	if (a >= b) {
		out = (__u64)(a - b) + (ts & 0xffULL);
	} else {
		out = (__u64)(b - a) * 10ULL;
	}

	return out;
}

ZBPF_SEC("zbpf/test_map_ops")
__u64 test_map_ops(const struct zbpf_demo_ctx *ctx)
{
	__u32 key = ctx->arg0;
	__u64 delta = (__u64)ctx->arg1;
	__u64 updated = zbpf_map_add(0ULL, (__u64)key, delta);
	__u64 fetched = zbpf_map_get(0ULL, (__u64)key);

	return updated + fetched;
}
