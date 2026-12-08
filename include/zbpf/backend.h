/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ZBPF_BACKEND_H_
#define ZBPF_BACKEND_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct zbpf_prog;
struct zbpf_run_ctx;

/*
 * Execution backend contract shared by the Phase 1 interpreter and future
 * ARM64 / RISC-V JIT backends.
 */
struct zbpf_backend_ops {
	const char *name;
	int (*prepare)(struct zbpf_prog *prog);
	int (*run)(const struct zbpf_prog *prog, struct zbpf_run_ctx *run_ctx, uint64_t *result);
	void (*release)(struct zbpf_prog *prog);
};

const struct zbpf_backend_ops *zbpf_interp_backend_get(void);

#ifdef __cplusplus
}
#endif

#endif /* ZBPF_BACKEND_H_ */
