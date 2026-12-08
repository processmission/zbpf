/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/printk.h>

#include <zbpf/zbpf.h>

#include "demo_progs_bpf.h"

#define DEMO_WORKER_STACK_SIZE   2048
#define DEMO_CONSUMER_STACK_SIZE 4096

static K_THREAD_STACK_DEFINE(demo_worker_stack, DEMO_WORKER_STACK_SIZE);
static K_THREAD_STACK_DEFINE(demo_consumer_stack, DEMO_CONSUMER_STACK_SIZE);

static struct k_thread demo_worker_thread;
static struct k_thread demo_consumer_thread;

static k_tid_t tracked_worker_tid;
static atomic_t worker_switch_events = ATOMIC_INIT(0);

/*
 * Strong override of Zephyr's weak CONFIG_TRACING_USER callback.
 * Only increments an atomic counter for the dedicated demo worker thread,
 * avoiding scheduler re-entrancy and consumer self-tracing.
 */
void sys_trace_thread_switched_in_user(void)
{
	if (tracked_worker_tid != NULL && k_current_get() == tracked_worker_tid) {
		atomic_inc(&worker_switch_events);
	}
}

static void demo_worker_entry(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	while (true) {
		k_sleep(K_MSEC(100));
	}
}

static void demo_consumer_entry(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	bool was_attached = false;
	atomic_val_t last_seen = 0;

	while (true) {
		struct zbpf_prog *attached = zbpf_hook_get_prog(ZBPF_HOOK_THREAD_SWITCH);

		if (attached == NULL) {
			was_attached = false;
			k_sleep(K_MSEC(50));
			continue;
		}

		atomic_val_t now_count = atomic_get(&worker_switch_events);

		if (!was_attached) {
			/* Record baseline on attach so only subsequent events are dispatched */
			last_seen = now_count;
			was_attached = true;
			k_sleep(K_MSEC(50));
			continue;
		}

		if (now_count > last_seen) {
			uint32_t delta = (uint32_t)(now_count - last_seen);
			uint8_t ctx_buf[16];
			uint64_t ts = (uint64_t)k_ticks_to_ns_floor64(k_uptime_ticks());
			uint64_t result = 0ULL;

			last_seen = now_count;
			sys_put_le32(delta, &ctx_buf[0]);
			sys_put_le32(0U, &ctx_buf[4]);
			sys_put_le64(ts, &ctx_buf[8]);

			(void)zbpf_hook_run(ZBPF_HOOK_THREAD_SWITCH, ctx_buf, sizeof(ctx_buf),
					    &result);
		}

		k_sleep(K_MSEC(50));
	}
}

int main(void)
{
	uint32_t map_id = 0U;
	int ret;

	ret = zbpf_map_create_array("stats", 16U, &map_id);
	if (ret != 0) {
		printk("zbpf: failed to create stats map (%d)\n", ret);
		return ret;
	}

	ret = zbpf_prog_load_raw("arith", zbpf_prog_arith, sizeof(zbpf_prog_arith), NULL);
	if (ret != 0) {
		printk("zbpf: failed to load 'arith' (%d)\n", ret);
		return ret;
	}

	ret = zbpf_prog_load_raw("map_counter", zbpf_prog_map_counter,
				 sizeof(zbpf_prog_map_counter), NULL);
	if (ret != 0) {
		printk("zbpf: failed to load 'map_counter' (%d)\n", ret);
		return ret;
	}

	ret = zbpf_prog_load_raw("trace_switch", zbpf_prog_trace_switch,
				 sizeof(zbpf_prog_trace_switch), NULL);
	if (ret != 0) {
		printk("zbpf: failed to load 'trace_switch' (%d)\n", ret);
		return ret;
	}

	tracked_worker_tid = k_thread_create(&demo_worker_thread, demo_worker_stack,
					     K_THREAD_STACK_SIZEOF(demo_worker_stack),
					     demo_worker_entry, NULL, NULL, NULL, 7, 0, K_NO_WAIT);
	k_thread_name_set(tracked_worker_tid, "zbpf_worker");

	k_tid_t consumer_tid =
		k_thread_create(&demo_consumer_thread, demo_consumer_stack,
				K_THREAD_STACK_SIZEOF(demo_consumer_stack), demo_consumer_entry,
				NULL, NULL, NULL, 8, 0, K_NO_WAIT);
	k_thread_name_set(consumer_tid, "zbpf_trace");

	printk("zbpf shell_demo ready (map stats id=%u, loaded: arith, map_counter, trace_switch)\n",
	       map_id);
	printk("Try: zbpf list | zbpf run arith 10 4 | zbpf attach trace_switch thread_switch | zbpf map dump stats 4\n");

	return 0;
}
