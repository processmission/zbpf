/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * native_sim timing adapter backed by the host monotonic clock exposed by the
 * native simulator RTC.  The generic native_sim timing counter tracks simulated
 * time, which does not advance during a tight CPU loop, so the benchmark needs
 * a real host clock to report useful numbers.
 */

#include <stdint.h>

#include <zephyr/timing/timing.h>

#include "native_rtc.h"

void board_timing_init(void)
{
}

void board_timing_start(void)
{
}

void board_timing_stop(void)
{
}

timing_t board_timing_counter_get(void)
{
	uint32_t nsec = 0U;
	uint64_t sec = 0ULL;

	native_rtc_gettime(RTC_CLOCK_PSEUDOHOSTREALTIME, &nsec, &sec);
	return (timing_t)((sec * 1000000000ULL) + (uint64_t)nsec);
}

uint64_t board_timing_cycles_get(volatile timing_t *const start,
				 volatile timing_t *const end)
{
	return (uint64_t)(*end - *start);
}

uint64_t board_timing_freq_get(void)
{
	return 1000000000ULL;
}

uint64_t board_timing_cycles_to_ns(uint64_t cycles)
{
	return cycles;
}

uint64_t board_timing_cycles_to_ns_avg(uint64_t cycles, uint32_t count)
{
	return (count > 0U) ? (cycles / count) : 0ULL;
}

uint32_t board_timing_freq_get_mhz(void)
{
	return 1000U;
}
