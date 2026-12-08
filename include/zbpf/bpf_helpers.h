/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Standalone header for eBPF C programs compiled with:
 *   clang --target=bpfel -O2 -mcpu=v3 -ffreestanding -fno-jump-tables -c
 */

#ifndef ZBPF_BPF_HELPERS_H_
#define ZBPF_BPF_HELPERS_H_

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed char __s8;
typedef signed short __s16;
typedef signed int __s32;
typedef signed long long __s64;

#define ZBPF_SEC(name) __attribute__((section(name), used))
#define ZBPF_INLINE    static inline __attribute__((always_inline))

/* Fixed little-endian context matching struct zbpf_demo_ctx */
struct zbpf_demo_ctx {
	__u32 arg0;
	__u32 arg1;
	__u64 timestamp_ns;
};

/* Helper declarations bound by fixed RFC 9669 CALL imm IDs */
static __u64 (*const zbpf_ktime_get_ns)(void) = (void *)1;
static __u64 (*const zbpf_map_get)(__u64 map_id, __u64 key) = (void *)2;
static __s64 (*const zbpf_map_set)(__u64 map_id, __u64 key, __u64 val) = (void *)3;
static __u64 (*const zbpf_map_add)(__u64 map_id, __u64 key, __u64 delta) = (void *)4;
static __s64 (*const zbpf_log_u64)(__u64 tag, __u64 v1, __u64 v2) = (void *)5;

#endif /* ZBPF_BPF_HELPERS_H_ */
