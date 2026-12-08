/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/math_extras.h>
#include <zephyr/sys/util.h>

#include "zbpf_internal.h"

BUILD_ASSERT(sizeof(struct zbpf_decoded_insn) == 12U, "decoded insn must stay 12 bytes");
BUILD_ASSERT(sizeof(struct zbpf_vstate) == 112U, "vstate must stay compact (112 bytes)");

#ifdef CONFIG_ZBPF_ALLOC_DYNAMIC

/* K_HEAP_DEFINE emits top-level iterable section symbols and must not be static */
K_HEAP_DEFINE(zbpf_heap, CONFIG_ZBPF_HEAP_SIZE);

struct zbpf_decoded_insn *zbpf_mem_alloc_prog_insns(uint32_t slot_idx, uint32_t insn_count)
{
	ARG_UNUSED(slot_idx);

	if (insn_count == 0U || insn_count > CONFIG_ZBPF_MAX_INSNS) {
		return NULL;
	}

	return k_heap_calloc(&zbpf_heap, insn_count, sizeof(struct zbpf_decoded_insn), K_NO_WAIT);
}

void zbpf_mem_free_prog_insns(struct zbpf_decoded_insn *insns)
{
	if (insns != NULL) {
		k_heap_free(&zbpf_heap, insns);
	}
}

uint64_t *zbpf_mem_alloc_map_values(uint32_t map_idx, uint32_t max_entries)
{
	size_t bytes = 0U;

	ARG_UNUSED(map_idx);

	if (max_entries == 0U || max_entries > CONFIG_ZBPF_MAP_MAX_ENTRIES) {
		return NULL;
	}

	if (size_mul_overflow((size_t)max_entries, sizeof(uint64_t), &bytes)) {
		return NULL;
	}

	uint64_t *values = k_heap_aligned_alloc(&zbpf_heap, __alignof__(uint64_t), bytes,
						K_NO_WAIT);

	if (values != NULL) {
		memset(values, 0, bytes);
	}

	return values;
}

void zbpf_mem_free_map_values(uint64_t *values)
{
	if (values != NULL) {
		k_heap_free(&zbpf_heap, values);
	}
}

int zbpf_mem_acquire_verifier_scratch(uint32_t insn_count, struct zbpf_verifier_scratch *out)
{
	if (out == NULL || insn_count == 0U || insn_count > CONFIG_ZBPF_MAX_INSNS) {
		return -EINVAL;
	}

	memset(out, 0, sizeof(*out));

	size_t bitmap_words = DIV_ROUND_UP((size_t)insn_count, 64U);
	size_t vstates_bytes = 0U;
	size_t bitmap_bytes = 0U;
	size_t owner_bytes = 0U;
	size_t total = 0U;

	if (size_mul_overflow((size_t)insn_count, sizeof(struct zbpf_vstate), &vstates_bytes) ||
	    size_mul_overflow(bitmap_words, sizeof(uint64_t), &bitmap_bytes) ||
	    size_add_overflow((size_t)insn_count, 7U, &owner_bytes)) {
		return -EOVERFLOW;
	}

	owner_bytes &= ~(size_t)7U;

	if (size_add_overflow(vstates_bytes, bitmap_bytes, &total) ||
	    size_add_overflow(total, bitmap_bytes, &total) ||
	    size_add_overflow(total, owner_bytes, &total)) {
		return -EOVERFLOW;
	}

	uint8_t *raw = k_heap_aligned_alloc(&zbpf_heap, 8U, total, K_NO_WAIT);

	if (raw == NULL) {
		return -ENOMEM;
	}

	memset(raw, 0, total);

	out->backing = raw;
	out->vstates = (struct zbpf_vstate *)raw;
	raw += vstates_bytes;
	out->dirty_bitmap = (uint64_t *)raw;
	raw += bitmap_bytes;
	out->can_exit_bitmap = (uint64_t *)raw;
	raw += bitmap_bytes;
	out->subprog_owner = raw;

	return 0;
}

void zbpf_mem_release_verifier_scratch(struct zbpf_verifier_scratch *scratch)
{
	if (scratch == NULL) {
		return;
	}

	if (scratch->backing != NULL) {
		k_heap_free(&zbpf_heap, scratch->backing);
	}

	memset(scratch, 0, sizeof(*scratch));
}

uint8_t *zbpf_mem_alloc_frame(void)
{
	return k_heap_aligned_alloc(&zbpf_heap, 8U, ZBPF_FRAME_SIZE, K_NO_WAIT);
}

void zbpf_mem_free_frame(uint8_t *frame)
{
	if (frame != NULL) {
		k_heap_free(&zbpf_heap, frame);
	}
}

uint8_t *zbpf_mem_alloc_shell_buf(size_t byte_len)
{
	size_t max_bytes = (size_t)CONFIG_ZBPF_MAX_INSNS * ZBPF_INSN_BYTES;

	if (byte_len == 0U || byte_len > max_bytes) {
		return NULL;
	}

	return k_heap_alloc(&zbpf_heap, byte_len, K_NO_WAIT);
}

void zbpf_mem_free_shell_buf(uint8_t *buf)
{
	if (buf != NULL) {
		k_heap_free(&zbpf_heap, buf);
	}
}

#else /* CONFIG_ZBPF_ALLOC_STATIC */

#define ZBPF_STATIC_BITMAP_WORDS DIV_ROUND_UP(CONFIG_ZBPF_MAX_INSNS, 64U)

static struct zbpf_decoded_insn zbpf_prog_insns_pool[CONFIG_ZBPF_MAX_PROGS][CONFIG_ZBPF_MAX_INSNS];
static uint64_t zbpf_map_values_pool[CONFIG_ZBPF_MAX_MAPS][CONFIG_ZBPF_MAP_MAX_ENTRIES];

static struct zbpf_vstate zbpf_static_vstates[CONFIG_ZBPF_MAX_INSNS];
static uint64_t zbpf_static_dirty_bitmap[ZBPF_STATIC_BITMAP_WORDS];
static uint64_t zbpf_static_can_exit_bitmap[ZBPF_STATIC_BITMAP_WORDS];
static uint8_t zbpf_static_subprog_owner[CONFIG_ZBPF_MAX_INSNS];

K_MEM_SLAB_DEFINE_STATIC(zbpf_frame_slab, ZBPF_FRAME_SIZE, CONFIG_ZBPF_STATIC_FRAME_SLOTS, 8);

#ifdef CONFIG_ZBPF_SHELL
static uint8_t zbpf_static_shell_buf[CONFIG_ZBPF_MAX_INSNS * ZBPF_INSN_BYTES];
static atomic_t zbpf_static_shell_buf_busy = ATOMIC_INIT(0);
#endif

struct zbpf_decoded_insn *zbpf_mem_alloc_prog_insns(uint32_t slot_idx, uint32_t insn_count)
{
	if (slot_idx >= CONFIG_ZBPF_MAX_PROGS || insn_count == 0U ||
	    insn_count > CONFIG_ZBPF_MAX_INSNS) {
		return NULL;
	}

	struct zbpf_decoded_insn *insns = zbpf_prog_insns_pool[slot_idx];

	memset(insns, 0, (size_t)insn_count * sizeof(insns[0]));
	return insns;
}

void zbpf_mem_free_prog_insns(struct zbpf_decoded_insn *insns)
{
	ARG_UNUSED(insns);
}

uint64_t *zbpf_mem_alloc_map_values(uint32_t map_idx, uint32_t max_entries)
{
	if (map_idx >= CONFIG_ZBPF_MAX_MAPS || max_entries == 0U ||
	    max_entries > CONFIG_ZBPF_MAP_MAX_ENTRIES) {
		return NULL;
	}

	uint64_t *values = zbpf_map_values_pool[map_idx];

	memset(values, 0, (size_t)max_entries * sizeof(values[0]));
	return values;
}

void zbpf_mem_free_map_values(uint64_t *values)
{
	ARG_UNUSED(values);
}

int zbpf_mem_acquire_verifier_scratch(uint32_t insn_count, struct zbpf_verifier_scratch *out)
{
	if (out == NULL || insn_count == 0U || insn_count > CONFIG_ZBPF_MAX_INSNS) {
		return -EINVAL;
	}

	size_t bitmap_words = DIV_ROUND_UP((size_t)insn_count, 64U);

	memset(zbpf_static_vstates, 0, (size_t)insn_count * sizeof(zbpf_static_vstates[0]));
	memset(zbpf_static_dirty_bitmap, 0, bitmap_words * sizeof(uint64_t));
	memset(zbpf_static_can_exit_bitmap, 0, bitmap_words * sizeof(uint64_t));
	memset(zbpf_static_subprog_owner, 0, (size_t)insn_count * sizeof(uint8_t));

	out->vstates = zbpf_static_vstates;
	out->dirty_bitmap = zbpf_static_dirty_bitmap;
	out->can_exit_bitmap = zbpf_static_can_exit_bitmap;
	out->subprog_owner = zbpf_static_subprog_owner;
	out->backing = NULL;

	return 0;
}

void zbpf_mem_release_verifier_scratch(struct zbpf_verifier_scratch *scratch)
{
	if (scratch != NULL) {
		memset(scratch, 0, sizeof(*scratch));
	}
}

uint8_t *zbpf_mem_alloc_frame(void)
{
	void *block = NULL;

	if (k_mem_slab_alloc(&zbpf_frame_slab, &block, K_NO_WAIT) != 0) {
		return NULL;
	}

	return (uint8_t *)block;
}

void zbpf_mem_free_frame(uint8_t *frame)
{
	if (frame != NULL) {
		k_mem_slab_free(&zbpf_frame_slab, (void *)frame);
	}
}

uint8_t *zbpf_mem_alloc_shell_buf(size_t byte_len)
{
#ifdef CONFIG_ZBPF_SHELL
	if (byte_len == 0U || byte_len > sizeof(zbpf_static_shell_buf)) {
		return NULL;
	}

	if (!atomic_cas(&zbpf_static_shell_buf_busy, 0, 1)) {
		return NULL;
	}

	return zbpf_static_shell_buf;
#else
	ARG_UNUSED(byte_len);
	return NULL;
#endif
}

void zbpf_mem_free_shell_buf(uint8_t *buf)
{
#ifdef CONFIG_ZBPF_SHELL
	if (buf == zbpf_static_shell_buf) {
		atomic_clear(&zbpf_static_shell_buf_busy);
	}
#else
	ARG_UNUSED(buf);
#endif
}

#endif /* CONFIG_ZBPF_ALLOC_DYNAMIC */
