/*
 * Copyright (c) 2026 Process Mission
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/shell/shell.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include <zbpf/zbpf.h>

#include "zbpf_internal.h"

static int parse_hex_nibble(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}

static int decode_hex_bytecode(const char *hex, uint8_t *out, size_t out_cap, size_t *out_len)
{
	size_t len = strlen(hex);

	if (len == 0U || (len % 2U) != 0U) {
		return -EINVAL;
	}

	size_t byte_len = len / 2U;

	if (byte_len > out_cap || (byte_len % ZBPF_INSN_BYTES) != 0U) {
		return -EINVAL;
	}

	for (size_t i = 0; i < byte_len; i++) {
		int hi = parse_hex_nibble(hex[2U * i]);
		int lo = parse_hex_nibble(hex[2U * i + 1U]);

		if (hi < 0 || lo < 0) {
			return -EINVAL;
		}
		out[i] = (uint8_t)((hi << 4) | lo);
	}

	*out_len = byte_len;
	return 0;
}

static void list_prog_cb(const struct zbpf_prog_info *info, void *user_data)
{
	const struct shell *sh = user_data;
	const char *hook = (info->attached_hook >= 0)
				   ? zbpf_hook_name((enum zbpf_hook_id)info->attached_hook)
				   : "-";

	shell_print(sh, "%-16s %-11s %5u %6u %5u %4d %s", info->name, info->backend_name,
		    info->insn_count, info->run_count, info->err_count, info->ref_count, hook);
}

static int cmd_zbpf_list(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);
	ARG_UNUSED(argv);

	shell_print(sh, "%-16s %-11s %5s %6s %5s %4s %s", "NAME", "BACKEND", "INSNS", "RUNS",
		    "ERRS", "REFS", "HOOK");
	size_t count = zbpf_prog_foreach(list_prog_cb, (void *)sh);

	if (count == 0U) {
		shell_print(sh, "(no programs loaded)");
	}

	return 0;
}

static int cmd_zbpf_run(const struct shell *sh, size_t argc, char **argv)
{
	if (argc < 2 || argc > 4) {
		shell_error(sh, "Usage: zbpf run <name> [arg0] [arg1]");
		return -EINVAL;
	}

	struct zbpf_prog *prog = zbpf_prog_find(argv[1]);

	if (prog == NULL) {
		shell_error(sh, "Program '%s' not found", argv[1]);
		return -ENOENT;
	}

	uint32_t arg0 = 0U;
	uint32_t arg1 = 0U;
	int err = 0;

	if (argc >= 3) {
		arg0 = (uint32_t)shell_strtoul(argv[2], 0, &err);
		if (err != 0) {
			shell_error(sh, "Invalid arg0 '%s'", argv[2]);
			return -EINVAL;
		}
	}
	if (argc >= 4) {
		arg1 = (uint32_t)shell_strtoul(argv[3], 0, &err);
		if (err != 0) {
			shell_error(sh, "Invalid arg1 '%s'", argv[3]);
			return -EINVAL;
		}
	}

	uint8_t ctx_buf[16];
	uint64_t ts = (uint64_t)k_ticks_to_ns_floor64(k_uptime_ticks());

	sys_put_le32(arg0, &ctx_buf[0]);
	sys_put_le32(arg1, &ctx_buf[4]);
	sys_put_le64(ts, &ctx_buf[8]);

	struct zbpf_run_ctx run_ctx = {
		.ctx = ctx_buf,
		.ctx_len = sizeof(ctx_buf),
		.insn_budget = 0U,
	};
	uint64_t result = 0ULL;
	int ret = zbpf_prog_run(prog, &run_ctx, &result);

	if (ret != 0) {
		shell_error(sh, "Execution failed: err=%d insns=%u", ret, run_ctx.insns_executed);
		return ret;
	}

	shell_print(sh, "R0=%llu (0x%llx) insns=%u", (unsigned long long)result,
		    (unsigned long long)result, run_ctx.insns_executed);
	return 0;
}

static int cmd_zbpf_load(const struct shell *sh, size_t argc, char **argv)
{
	if (argc != 3) {
		shell_error(sh, "Usage: zbpf load <name> <hex_bytecode>");
		return -EINVAL;
	}

	size_t hex_len = strlen(argv[2]);

	if (hex_len == 0U || (hex_len % 2U) != 0U) {
		shell_error(sh, "Invalid hex bytecode (must be non-empty multiple of 16 hex chars)");
		return -EINVAL;
	}

	size_t req_bytes = hex_len / 2U;

	if ((req_bytes % ZBPF_INSN_BYTES) != 0U ||
	    (req_bytes / ZBPF_INSN_BYTES) > CONFIG_ZBPF_MAX_INSNS) {
		shell_error(sh, "Invalid hex bytecode (must be non-empty multiple of 16 hex chars)");
		return -EINVAL;
	}

	uint8_t *load_buf = zbpf_mem_alloc_shell_buf(req_bytes);

	if (load_buf == NULL) {
		shell_error(sh, "Out of memory allocating %zu-byte load buffer", req_bytes);
		return -ENOMEM;
	}

	size_t byte_len = 0U;
	int ret = decode_hex_bytecode(argv[2], load_buf, req_bytes, &byte_len);

	if (ret != 0) {
		zbpf_mem_free_shell_buf(load_buf);
		shell_error(sh, "Invalid hex bytecode (must be non-empty multiple of 16 hex chars)");
		return ret;
	}

	struct zbpf_prog *prog = NULL;

	ret = zbpf_prog_load_raw(argv[1], load_buf, byte_len, &prog);
	zbpf_mem_free_shell_buf(load_buf);
	if (ret != 0) {
		shell_error(sh, "Load/verify failed for '%s': err=%d", argv[1], ret);
		return ret;
	}

	shell_print(sh, "Loaded '%s' (%zu bytes, %zu insns)", argv[1], byte_len,
		    byte_len / ZBPF_INSN_BYTES);
	return 0;
}

static int cmd_zbpf_unload(const struct shell *sh, size_t argc, char **argv)
{
	if (argc != 2) {
		shell_error(sh, "Usage: zbpf unload <name>");
		return -EINVAL;
	}

	struct zbpf_prog *prog = zbpf_prog_find(argv[1]);

	if (prog == NULL) {
		shell_error(sh, "Program '%s' not found", argv[1]);
		return -ENOENT;
	}

	int ret = zbpf_prog_unload(prog);

	if (ret != 0) {
		shell_error(sh, "Unload '%s' failed: err=%d", argv[1], ret);
		return ret;
	}

	shell_print(sh, "Unloaded '%s'", argv[1]);
	return 0;
}

static int cmd_zbpf_attach(const struct shell *sh, size_t argc, char **argv)
{
	if (argc != 3) {
		shell_error(sh, "Usage: zbpf attach <name> <hook>");
		return -EINVAL;
	}

	struct zbpf_prog *prog = zbpf_prog_find(argv[1]);

	if (prog == NULL) {
		shell_error(sh, "Program '%s' not found", argv[1]);
		return -ENOENT;
	}

	enum zbpf_hook_id hook_id;
	int ret = zbpf_hook_from_name(argv[2], &hook_id);

	if (ret != 0) {
		shell_error(sh, "Unknown hook '%s' (supported: thread_switch, custom)", argv[2]);
		return ret;
	}

	ret = zbpf_hook_attach(hook_id, prog);
	if (ret != 0) {
		shell_error(sh, "Attach failed: err=%d", ret);
		return ret;
	}

	shell_print(sh, "Attached '%s' to hook '%s'", argv[1], argv[2]);
	return 0;
}

static int cmd_zbpf_detach(const struct shell *sh, size_t argc, char **argv)
{
	if (argc != 2) {
		shell_error(sh, "Usage: zbpf detach <hook>");
		return -EINVAL;
	}

	enum zbpf_hook_id hook_id;
	int ret = zbpf_hook_from_name(argv[1], &hook_id);

	if (ret != 0) {
		shell_error(sh, "Unknown hook '%s'", argv[1]);
		return ret;
	}

	ret = zbpf_hook_detach(hook_id);
	if (ret != 0) {
		shell_error(sh, "Detach failed: err=%d", ret);
		return ret;
	}

	shell_print(sh, "Detached hook '%s'", argv[1]);
	return 0;
}

static int resolve_map_arg(const char *arg, uint32_t *map_id_out)
{
	int err = 0;
	unsigned long id = shell_strtoul(arg, 0, &err);

	if (err == 0 && id < CONFIG_ZBPF_MAX_MAPS) {
		struct zbpf_map_info info;

		if (zbpf_map_get_info((uint32_t)id, &info) == 0) {
			*map_id_out = (uint32_t)id;
			return 0;
		}
	}

	return zbpf_map_find_by_name(arg, map_id_out);
}

static void list_map_cb(const struct zbpf_map_info *info, void *user_data)
{
	const struct shell *sh = user_data;

	shell_print(sh, "%3u  %-16s %-8s %u", info->id, info->name, "array", info->max_entries);
}

static int cmd_zbpf_map_list(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);
	ARG_UNUSED(argv);

	shell_print(sh, "%3s  %-16s %-8s %s", "ID", "NAME", "TYPE", "ENTRIES");
	size_t count = zbpf_map_foreach(list_map_cb, (void *)sh);

	if (count == 0U) {
		shell_print(sh, "(no maps created)");
	}

	return 0;
}

static int cmd_zbpf_map_dump(const struct shell *sh, size_t argc, char **argv)
{
	if (argc < 2 || argc > 3) {
		shell_error(sh, "Usage: zbpf map dump <id|name> [count]");
		return -EINVAL;
	}

	uint32_t map_id = 0U;
	int ret = resolve_map_arg(argv[1], &map_id);

	if (ret != 0) {
		shell_error(sh, "Map '%s' not found", argv[1]);
		return ret;
	}

	struct zbpf_map_info info;

	ret = zbpf_map_get_info(map_id, &info);
	if (ret != 0) {
		return ret;
	}

	uint32_t limit = info.max_entries;

	if (argc == 3) {
		int err = 0;
		unsigned long req = shell_strtoul(argv[2], 0, &err);

		if (err != 0) {
			shell_error(sh, "Invalid count '%s'", argv[2]);
			return -EINVAL;
		}
		if (req < limit) {
			limit = (uint32_t)req;
		}
	}

	shell_print(sh, "Map %u (%s, entries=%u):", info.id, info.name, info.max_entries);
	for (uint32_t k = 0; k < limit; k++) {
		uint64_t val = 0ULL;

		if (zbpf_map_lookup_u64(map_id, k, &val) == 0) {
			shell_print(sh, "  [%u] = %llu (0x%llx)", k, (unsigned long long)val,
				    (unsigned long long)val);
		}
	}

	return 0;
}

static int cmd_zbpf_map_update(const struct shell *sh, size_t argc, char **argv)
{
	if (argc != 4) {
		shell_error(sh, "Usage: zbpf map update <id|name> <key> <value>");
		return -EINVAL;
	}

	uint32_t map_id = 0U;
	int ret = resolve_map_arg(argv[1], &map_id);

	if (ret != 0) {
		shell_error(sh, "Map '%s' not found", argv[1]);
		return ret;
	}

	int err = 0;
	uint32_t key = (uint32_t)shell_strtoul(argv[2], 0, &err);

	if (err != 0) {
		shell_error(sh, "Invalid key '%s'", argv[2]);
		return -EINVAL;
	}

	uint64_t val = (uint64_t)shell_strtoull(argv[3], 0, &err);

	if (err != 0) {
		shell_error(sh, "Invalid value '%s'", argv[3]);
		return -EINVAL;
	}

	ret = zbpf_map_update_u64(map_id, key, val);
	if (ret != 0) {
		shell_error(sh, "Map update failed: err=%d", ret);
		return ret;
	}

	shell_print(sh, "Updated map %u[%u] = %llu", map_id, key, (unsigned long long)val);
	return 0;
}

SHELL_STATIC_SUBCMD_SET_CREATE(
	sub_zbpf_map,
	SHELL_CMD(list, NULL, "List zbpf maps", cmd_zbpf_map_list),
	SHELL_CMD_ARG(dump, NULL, "Dump map entries: dump <id|name> [count]",
		      cmd_zbpf_map_dump, 2, 1),
	SHELL_CMD_ARG(update, NULL, "Update map entry: update <id|name> <key> <val>",
		      cmd_zbpf_map_update, 4, 0),
	SHELL_SUBCMD_SET_END
);

SHELL_STATIC_SUBCMD_SET_CREATE(
	sub_zbpf,
	SHELL_CMD(list, NULL, "List loaded zbpf programs", cmd_zbpf_list),
	SHELL_CMD_ARG(run, NULL, "Run program: run <name> [arg0] [arg1]", cmd_zbpf_run, 2, 2),
	SHELL_CMD_ARG(load, NULL, "Load hex bytecode: load <name> <hex>", cmd_zbpf_load, 3, 0),
	SHELL_CMD_ARG(unload, NULL, "Unload program: unload <name>", cmd_zbpf_unload, 2, 0),
	SHELL_CMD_ARG(attach, NULL, "Attach program: attach <name> <hook>", cmd_zbpf_attach, 3, 0),
	SHELL_CMD_ARG(detach, NULL, "Detach hook: detach <hook>", cmd_zbpf_detach, 2, 0),
	SHELL_CMD(map, &sub_zbpf_map, "Inspect and update zbpf maps", NULL),
	SHELL_SUBCMD_SET_END
);

SHELL_CMD_REGISTER(zbpf, &sub_zbpf, "zbpf eBPF runtime commands", NULL);
