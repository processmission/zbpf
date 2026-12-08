/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Deterministic benchmark kernels shared by the eBPF programs and the native
 * C reference implementations.  Every access to the input context uses
 * explicit little-endian byte loads so that ILP32, LP64, ARM64 and RISC-V
 * builds produce bit-identical results.
 */

#ifndef ZBPF_BENCH_KERNELS_H_
#define ZBPF_BENCH_KERNELS_H_

#include <stddef.h>
#include <stdint.h>

#define BENCH_CTX_DATA_CAP   256U
#define BENCH_FLETCHER32_LEN 256U
#define BENCH_FLETCHER16_LEN 256U
#define BENCH_PKT_LEN        64U
#define BENCH_EWMA_SAMPLES   16U
#define BENCH_EWMA_LEN       (BENCH_EWMA_SAMPLES * 4U)
#define BENCH_FNV1A_LEN      64U
#define BENCH_MAP_ENTRIES    32U
#define BENCH_MAP_KEY_MASK   15U
#define BENCH_MAP_TS_OFFSET  16U

#define BENCH_EWMA_ALPHA     8
#define BENCH_EWMA_SHIFT     6
#define BENCH_EWMA_THRESHOLD 700

struct bench_ctx {
	uint32_t data_len;
	uint32_t key;
	uint32_t delta;
	uint32_t reserved;
	uint8_t data[BENCH_CTX_DATA_CAP];
};

_Static_assert(offsetof(struct bench_ctx, data) == 16U, "bench_ctx data offset");
_Static_assert(sizeof(struct bench_ctx) == (16U + BENCH_CTX_DATA_CAP), "bench_ctx size");

#if defined(__clang__)
#define BENCH_NO_UNROLL _Pragma("clang loop unroll(disable)")
#else
#define BENCH_NO_UNROLL
#endif

static inline uint16_t bench_get_le16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t bench_get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static inline uint64_t bench_get_le64(const uint8_t *p)
{
	return (uint64_t)bench_get_le32(p) | ((uint64_t)bench_get_le32(p + 4) << 32);
}

static inline uint16_t bench_get_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t bench_get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
	       (uint32_t)p[3];
}

static inline void bench_put_le32(uint8_t *p, uint32_t value)
{
	p[0] = (uint8_t)value;
	p[1] = (uint8_t)(value >> 8);
	p[2] = (uint8_t)(value >> 16);
	p[3] = (uint8_t)(value >> 24);
}

/* Fletcher-32 over little-endian 16-bit words, folded modulo 65535. */
static inline uint64_t bench_fletcher32(const uint8_t *data, uint32_t len)
{
	uint32_t sum1 = 0U;
	uint32_t sum2 = 0U;
	uint32_t i = 0U;
	const uint8_t *p = data;

	BENCH_NO_UNROLL
	for (i = 0U; (i + 1U) < len; i += 2U) {
		sum1 += (uint32_t)bench_get_le16(p);
		sum2 += sum1;
		p += 2;
	}

	if ((len & 1U) != 0U) {
		sum1 += (uint32_t)data[len - 1U];
		sum2 += sum1;
	}

	sum1 %= 65535U;
	sum2 %= 65535U;

	return ((uint64_t)sum2 << 16) | (uint64_t)sum1;
}

/* Fletcher-16 over bytes, folded modulo 255. */
static inline uint64_t bench_fletcher16(const uint8_t *data, uint32_t len)
{
	uint32_t sum1 = 0U;
	uint32_t sum2 = 0U;
	uint32_t i = 0U;
	const uint8_t *p = data;

	BENCH_NO_UNROLL
	for (i = 0U; i < len; i++) {
		sum1 += (uint32_t)(*p);
		sum2 += sum1;
		p++;
	}

	sum1 %= 255U;
	sum2 %= 255U;

	return ((uint64_t)sum2 << 8) | (uint64_t)sum1;
}

/*
 * Ethernet/IPv4/UDP classifier: accept UDP or TCP destined to a management
 * port from the 10.0.0.0/8 management subnet.  The return value packs the
 * verdict, IPv4 header length, protocol, destination port, source port and
 * the low half of the source address.
 */
static inline uint64_t bench_pkt_filter(const uint8_t *pkt, uint32_t len)
{
	uint16_t ethertype;
	uint32_t ihl;
	uint8_t version_ihl;
	uint8_t proto;
	uint32_t src_ip;
	uint16_t sport;
	uint16_t dport;
	uint32_t verdict;

	if (len < 42U) {
		return 0ULL;
	}

	ethertype = bench_get_be16(pkt + 12U);
	version_ihl = pkt[14U];
	ihl = (uint32_t)(version_ihl & 0x0fU) * 4U;
	proto = pkt[23U];
	src_ip = bench_get_be32(pkt + 26U);
	sport = bench_get_be16(pkt + 34U);
	dport = bench_get_be16(pkt + 36U);

	verdict = (ethertype == 0x0800U) && ((version_ihl >> 4) == 4U) && (ihl >= 20U) &&
		  (len >= (14U + ihl + 8U)) && ((src_ip >> 24) == 10U) &&
		  ((proto == 17U) || (proto == 6U)) &&
		  ((dport == 53U) || (dport == 123U) || (dport == 8080U));

	return ((uint64_t)verdict << 63) | ((uint64_t)ihl << 56) |
	       ((uint64_t)proto << 48) | ((uint64_t)dport << 32) |
	       ((uint64_t)sport << 16) | (uint64_t)(src_ip & 0xffffU);
}

/*
 * Fixed-point exponential moving average over little-endian int32 samples.
 * The low 32 bits of the result hold the final average, the high 32 bits hold
 * the number of samples that exceeded the absolute deviation threshold.
 */
static inline uint64_t bench_sensor_ewma(const uint8_t *data, uint32_t len)
{
	uint32_t samples = len / 4U;
	int32_t average = 0;
	uint32_t spikes = 0U;
	uint32_t i = 0U;
	const uint8_t *p = data;

	BENCH_NO_UNROLL
	for (i = 0U; i < samples; i++) {
		int32_t sample = (int32_t)bench_get_le32(p);
		int32_t diff;
		uint32_t magnitude;

		if (i == 0U) {
			average = sample;
		} else {
			average += ((sample - average) * BENCH_EWMA_ALPHA) >> BENCH_EWMA_SHIFT;
		}

		diff = sample - average;
		magnitude = (diff < 0) ? (0U - (uint32_t)diff) : (uint32_t)diff;
		if (magnitude > (uint32_t)BENCH_EWMA_THRESHOLD) {
			spikes++;
		}
		p += 4;
	}

	return ((uint64_t)spikes << 32) | (uint64_t)(uint32_t)average;
}

/* 64-bit FNV-1a hash. */
static inline uint64_t bench_fnv1a64(const uint8_t *data, uint32_t len)
{
	uint64_t hash = 14695981039346656037ULL;
	uint32_t i = 0U;
	const uint8_t *p = data;

	BENCH_NO_UNROLL
	for (i = 0U; i < len; i++) {
		hash ^= (uint64_t)(*p);
		hash *= 1099511628211ULL;
		p++;
	}

	return hash;
}

#if defined(BENCH_BPF)

#define BENCH_MAP_ADD(map_id, key, delta) zbpf_map_add((map_id), (key), (delta))
#define BENCH_MAP_GET(map_id, key)        zbpf_map_get((map_id), (key))
#define BENCH_MAP_SET(map_id, key, value) zbpf_map_set((map_id), (key), (value))
#define BENCH_KTIME_GET_NS()              zbpf_ktime_get_ns()

#else

#include <zephyr/kernel.h>
#include <zbpf/zbpf.h>

static inline uint64_t bench_native_map_add(uint64_t map_id, uint64_t key, uint64_t delta)
{
	uint64_t updated = 0ULL;

	(void)zbpf_map_add_u64((uint32_t)map_id, (uint32_t)key, delta, &updated);
	return updated;
}

static inline uint64_t bench_native_map_get(uint64_t map_id, uint64_t key)
{
	uint64_t value = 0ULL;

	(void)zbpf_map_lookup_u64((uint32_t)map_id, (uint32_t)key, &value);
	return value;
}

static inline uint64_t bench_native_map_set(uint64_t map_id, uint64_t key, uint64_t value)
{
	return (uint64_t)(int64_t)zbpf_map_update_u64((uint32_t)map_id, (uint32_t)key, value);
}

static inline uint64_t bench_native_ktime_get_ns(void)
{
	return (uint64_t)k_ticks_to_ns_floor64(k_uptime_ticks());
}

#define BENCH_MAP_ADD(map_id, key, delta) bench_native_map_add((map_id), (key), (delta))
#define BENCH_MAP_GET(map_id, key)        bench_native_map_get((map_id), (key))
#define BENCH_MAP_SET(map_id, key, value) bench_native_map_set((map_id), (key), (value))
#define BENCH_KTIME_GET_NS()              bench_native_ktime_get_ns()

#endif /* BENCH_BPF */

/*
 * Array-map helper overhead workload: add a delta, fetch the updated slot,
 * read the monotonic clock and record it in a second slot.  The paired
 * baseline uses its own array map so both sequences observe identical state.
 */
static inline uint64_t bench_map_stats(const struct bench_ctx *ctx, uint32_t map_id)
{
	uint64_t key = (uint64_t)(ctx->key & BENCH_MAP_KEY_MASK);
	uint64_t delta = (uint64_t)ctx->delta;
	uint64_t updated = BENCH_MAP_ADD((uint64_t)map_id, key, delta);
	uint64_t fetched = BENCH_MAP_GET((uint64_t)map_id, key);
	uint64_t now = BENCH_KTIME_GET_NS();

	(void)BENCH_MAP_SET((uint64_t)map_id, key + (uint64_t)BENCH_MAP_TS_OFFSET, now);
	return updated + fetched;
}

static inline uint32_t bench_lcg_next(uint32_t *state)
{
	*state = (*state * 1664525U) + 1013904223U;
	return *state;
}

static inline void bench_fill_fletcher32(struct bench_ctx *ctx)
{
	uint32_t state = 0x12345678U;
	uint32_t i;

	ctx->data_len = BENCH_FLETCHER32_LEN;
	ctx->key = 0U;
	ctx->delta = 0U;
	ctx->reserved = 0U;
	for (i = 0U; i < BENCH_FLETCHER32_LEN; i++) {
		ctx->data[i] = (uint8_t)(bench_lcg_next(&state) >> 24);
	}
}

static inline void bench_fill_fletcher16(struct bench_ctx *ctx)
{
	uint32_t state = 0x9e3779b9U;
	uint32_t i;

	ctx->data_len = BENCH_FLETCHER16_LEN;
	ctx->key = 0U;
	ctx->delta = 0U;
	ctx->reserved = 0U;
	for (i = 0U; i < BENCH_FLETCHER16_LEN; i++) {
		ctx->data[i] = (uint8_t)(bench_lcg_next(&state) >> 24);
	}
}

static inline void bench_fill_pkt_filter(struct bench_ctx *ctx)
{
	uint8_t *pkt = ctx->data;
	uint32_t i;

	ctx->data_len = BENCH_PKT_LEN;
	ctx->key = 0U;
	ctx->delta = 0U;
	ctx->reserved = 0U;
	for (i = 0U; i < BENCH_PKT_LEN; i++) {
		pkt[i] = 0U;
	}

	/* Ethernet II: broadcast destination, locally administered source. */
	pkt[0] = 0xffU;
	pkt[1] = 0xffU;
	pkt[2] = 0xffU;
	pkt[3] = 0xffU;
	pkt[4] = 0xffU;
	pkt[5] = 0xffU;
	pkt[6] = 0x02U;
	pkt[7] = 0x00U;
	pkt[8] = 0x00U;
	pkt[9] = 0x00U;
	pkt[10] = 0x00U;
	pkt[11] = 0x02U;
	pkt[12] = 0x08U;
	pkt[13] = 0x00U;

	/* IPv4: version 4, IHL 5, 54-byte datagram, UDP, TTL 64. */
	pkt[14] = 0x45U;
	pkt[15] = 0x00U;
	pkt[16] = 0x00U;
	pkt[17] = 0x36U;
	pkt[18] = 0x12U;
	pkt[19] = 0x34U;
	pkt[20] = 0x40U;
	pkt[21] = 0x00U;
	pkt[22] = 0x40U;
	pkt[23] = 0x11U;
	pkt[24] = 0x00U;
	pkt[25] = 0x00U;
	pkt[26] = 10U;
	pkt[27] = 1U;
	pkt[28] = 2U;
	pkt[29] = 3U;
	pkt[30] = 192U;
	pkt[31] = 168U;
	pkt[32] = 1U;
	pkt[33] = 10U;

	/* UDP: source 40000, destination 53, 34-byte segment. */
	pkt[34] = 0x9cU;
	pkt[35] = 0x40U;
	pkt[36] = 0x00U;
	pkt[37] = 0x35U;
	pkt[38] = 0x00U;
	pkt[39] = 0x22U;
	pkt[40] = 0x00U;
	pkt[41] = 0x00U;

	for (i = 42U; i < BENCH_PKT_LEN; i++) {
		pkt[i] = (uint8_t)(i * 17U + 3U);
	}
}

static inline void bench_fill_sensor_ewma(struct bench_ctx *ctx)
{
	uint32_t i;

	ctx->data_len = BENCH_EWMA_LEN;
	ctx->key = 0U;
	ctx->delta = 0U;
	ctx->reserved = 0U;
	for (i = 0U; i < BENCH_EWMA_SAMPLES; i++) {
		int32_t sample = (int32_t)(i * 97U) - 800;

		if ((i % 5U) == 0U) {
			sample += 2500;
		}
		bench_put_le32(ctx->data + (i * 4U), (uint32_t)sample);
	}
}

static inline void bench_fill_fnv1a64(struct bench_ctx *ctx)
{
	uint32_t state = 0xdeadbeefU;
	uint32_t i;

	ctx->data_len = BENCH_FNV1A_LEN;
	ctx->key = 0U;
	ctx->delta = 0U;
	ctx->reserved = 0U;
	for (i = 0U; i < BENCH_FNV1A_LEN; i++) {
		ctx->data[i] = (uint8_t)(bench_lcg_next(&state) >> 24);
	}
}

static inline void bench_fill_map_stats(struct bench_ctx *ctx)
{
	ctx->data_len = 0U;
	ctx->key = 7U;
	ctx->delta = 5U;
	ctx->reserved = 0U;
}

#endif /* ZBPF_BENCH_KERNELS_H_ */
