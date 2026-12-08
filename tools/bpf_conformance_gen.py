# Copyright (c) 2026 Process Mission
# SPDX-License-Identifier: Apache-2.0

import argparse
import dataclasses
import pathlib
import struct
import sys

from zbpf_asm import AssemblerError, assemble_bpf

CAT_ALU32 = 0
CAT_ALU64 = 1
CAT_MEM_ENDIAN = 2
CAT_JMP_CALL = 3
CAT_CPUV4_ATOMIC = 4
CAT_NEGATIVE = 5

CAT_NAMES = {
    CAT_ALU32: "ALU32",
    CAT_ALU64: "ALU64",
    CAT_MEM_ENDIAN: "MEM_ENDIAN",
    CAT_JMP_CALL: "JMP_CALL",
    CAT_CPUV4_ATOMIC: "CPUV4_ATOMIC",
    CAT_NEGATIVE: "NEGATIVE",
}

FEAT_NONE = 0x0000
FEAT_CPUV4 = 0x0001
FEAT_ATOMIC = 0x0002
FEAT_CALL_LOCAL = 0x0004
FEAT_CALLX = 0x0008
FEAT_BACK_JMP = 0x0010
FEAT_CTX_WRITE = 0x0020
FEAT_R2_MEM_LEN = 0x0040
FEAT_VAR_CTX_PTR = 0x0080
FEAT_VAR_FRAME_PTR = 0x0100
FEAT_HELPER_5 = 0x0200

RUNNER_META_NEGATIVE_FILES = {
    "empty.data": "meta_negative:empty_file",
    "empty_instructions.data": "meta_negative:empty_instructions",
    "incorrect_return_value_high_bits.data": "meta_negative:runner_return_check",
    "invalid_imm32_dec_range.data": "meta_negative:invalid_syntax_rejected",
    "invalid_imm32_hex_range.data": "meta_negative:invalid_syntax_rejected",
    "invalid_label.data": "meta_negative:invalid_syntax_rejected",
    "invalid_lock.data": "meta_negative:invalid_syntax_rejected",
    "invalid_lock2.data": "meta_negative:invalid_syntax_rejected",
    "invalid_mnemonic.data": "meta_negative:invalid_syntax_rejected",
    "invalid_offset.data": "meta_negative:invalid_syntax_rejected",
    "invalid_offset_range.data": "meta_negative:invalid_syntax_rejected",
    "invalid_operand_count.data": "meta_negative:invalid_syntax_rejected",
    "invalid_register.data": "meta_negative:invalid_syntax_rejected",
    "invalid_unknown_directive.data": "meta_negative:invalid_syntax_rejected",
}

META_EXPECT_PARSE_ERROR = {
    "invalid_imm32_dec_range.data",
    "invalid_imm32_hex_range.data",
    "invalid_label.data",
    "invalid_lock.data",
    "invalid_lock2.data",
    "invalid_mnemonic.data",
    "invalid_offset.data",
    "invalid_offset_range.data",
    "invalid_operand_count.data",
    "invalid_register.data",
    "invalid_unknown_directive.data",
}


class ParseSkipError(ValueError):
    """Raised when a .data file contains an unsupported directive or empty body."""


@dataclasses.dataclass
class ParsedDataFile:
    """Parsed fields from a bpf_conformance .data test file."""

    name: str
    bytecode: bytes
    mem: bytes
    expected_result: int
    expect_error: bool
    has_asm: bool
    has_raw: bool


@dataclasses.dataclass
class ConformanceCase:
    """Classified test case ready for C table emission."""

    name: str
    bytecode: bytes
    mem: bytes
    expected_result: int
    feature_flags: int
    category: int
    expect_error: bool


@dataclasses.dataclass
class SkippedCase:
    """Record of a .data file excluded from the device conformance table."""

    name: str
    reason: str
    is_negative: bool


def _decode_raw_tokens(tokens: list[str]) -> bytes:
    is_byte_stream = (
        len(tokens) > 0
        and (len(tokens) % 8) == 0
        and all(len(t) == 2 and not t.lower().startswith("0x") for t in tokens)
    )
    if is_byte_stream:
        return bytes(int(t, 16) for t in tokens)

    chunks = []
    for tok in tokens:
        val = int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)
        chunks.append(struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))
    return b"".join(chunks)


def parse_data_file(path: pathlib.Path, allow_empty_error_body: bool = False) -> ParsedDataFile:
    """Parse a .data file following bpf_test_parser.cc directive rules."""
    state = "ignore"
    asm_lines: list[str] = []
    raw_tokens: list[str] = []
    mem_tokens: list[str] = []
    result_str = ""
    error_str = ""
    saw_error_directive = False

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].rstrip("\r")
        if "--" in line:
            if "asm" in line:
                state = "asm"
            elif "result" in line:
                state = "result"
            elif "mem" in line:
                state = "mem"
            elif "raw" in line:
                state = "raw"
            elif "no register offset" in line:
                state = "ignore"
            elif " c" in line:
                state = "ignore"
            elif "error" in line:
                state = "error"
                saw_error_directive = True
            else:
                raise ParseSkipError(f"Unknown directive: {line.strip()}")
            continue

        stripped = line.strip()
        if not stripped:
            continue

        if state == "asm":
            asm_lines.append(line)
        elif state == "result":
            result_str = stripped
        elif state == "mem":
            mem_tokens.extend(stripped.split())
        elif state == "error":
            error_str = stripped
        elif state == "raw":
            raw_tokens.extend(stripped.split())

    has_error = bool(error_str) or (allow_empty_error_body and saw_error_directive)
    if not has_error and not result_str:
        raise ParseSkipError("No result or error in test file")

    expected_result = 0
    if result_str:
        expected_result = int(result_str, 16) if "0x" in result_str else int(result_str, 10)

    asm_bytecode = assemble_bpf("\n".join(asm_lines)) if asm_lines else b""
    raw_bytecode = _decode_raw_tokens(raw_tokens) if raw_tokens else b""

    if asm_bytecode and raw_bytecode and asm_bytecode != raw_bytecode:
        raise ValueError(
            f"{path.name}: -- asm and -- raw disagree "
            f"(asm={asm_bytecode.hex()} raw={raw_bytecode.hex()})"
        )

    bytecode = raw_bytecode if raw_bytecode else asm_bytecode
    if not bytecode:
        raise ParseSkipError("No instructions in test file")

    mem_bytes = bytes(int(tok, 16) & 0xFF for tok in mem_tokens)
    return ParsedDataFile(
        name=path.stem,
        bytecode=bytecode,
        mem=mem_bytes,
        expected_result=expected_result & 0xFFFFFFFFFFFFFFFF,
        expect_error=has_error,
        has_asm=bool(asm_lines),
        has_raw=bool(raw_tokens),
    )


def analyze_bytecode(parsed: ParsedDataFile, max_insns: int) -> tuple[int, int, str | None]:
    """Classify bytecode into category, feature flags, and optional skip reason."""
    bc = parsed.bytecode
    insn_count = len(bc) // 8
    if insn_count > max_insns:
        return CAT_JMP_CALL, FEAT_NONE, f"exceeds_max_insns:{insn_count}>{max_insns}"

    features = FEAT_NONE
    has_alu32 = False
    has_mem_endian = False
    has_jmp_call = False
    reg_kind = {i: "scalar" for i in range(16)}
    reg_kind[1] = "ctx"
    reg_kind[2] = "r2_len"
    reg_kind[10] = "frame"
    r2_written = False

    offset = 0
    while offset < len(bc):
        op, regs, off, imm_u32 = struct.unpack_from("<BBhI", bc, offset)
        dst = regs & 0x0F
        src = (regs >> 4) & 0x0F
        imm_s32 = imm_u32 - 0x100000000 if (imm_u32 & 0x80000000) else imm_u32
        cls = op & 0x07
        op_code = op & 0xF0
        src_mode = op & 0x08
        is_last = (offset + 8) == len(bc)

        if op == 0x8D:
            return CAT_JMP_CALL, features | FEAT_CALLX, "excluded_group:callx"

        if cls in (0x00, 0x01) and (op & 0xE0) in (0x20, 0x40):
            return CAT_MEM_ENDIAN, features, "excluded_group:packet"

        if op == 0x18 and src != 0:
            return CAT_MEM_ENDIAN, features, "excluded_group:ld_imm64_src"

        if op == 0x85 and src == 2:
            return CAT_JMP_CALL, features, "excluded_group:call_src2"

        if op in (0x81, 0x89, 0x91, 0xD7, 0x06):
            features |= FEAT_CPUV4
        if cls in (0x04, 0x07) and op_code in (0x30, 0x90) and off == 1:
            features |= FEAT_CPUV4
        if cls in (0x04, 0x07) and op_code == 0xB0 and src_mode == 0x08 and off in (8, 16, 32):
            features |= FEAT_CPUV4
        if op in (0xC3, 0xDB):
            features |= FEAT_ATOMIC

        if op == 0x85 and src == 1:
            features |= FEAT_CALL_LOCAL
        if op == 0x85 and src == 0 and imm_u32 == 5:
            features |= FEAT_HELPER_5

        if cls in (0x05, 0x06) and op_code not in (0x80, 0x90):
            if (op == 0x06 and imm_s32 < 0) or (op != 0x06 and off < 0):
                features |= FEAT_BACK_JMP

        if not r2_written and reg_kind.get(2) == "r2_len":
            reads_r2 = False
            if cls in (0x04, 0x07):
                if op_code == 0xB0:
                    reads_r2 = (src_mode == 0x08 and src == 2)
                else:
                    reads_r2 = (dst == 2) or (src_mode == 0x08 and src == 2)
            elif cls in (0x05, 0x06) and op_code not in (0x00, 0x80, 0x90):
                reads_r2 = (dst == 2) or (src_mode == 0x08 and src == 2)
            elif cls == 0x01:
                reads_r2 = (src == 2)
            elif cls in (0x02, 0x03):
                reads_r2 = (dst == 2) or (cls == 0x03 and src == 2)
            if reads_r2:
                features |= FEAT_R2_MEM_LEN

        if cls in (0x02, 0x03) and reg_kind.get(dst) == "ctx":
            features |= FEAT_CTX_WRITE

        if op in (0x0F, 0x1F):
            if reg_kind.get(dst) == "ctx":
                features |= FEAT_VAR_CTX_PTR
            elif reg_kind.get(dst) == "frame":
                features |= FEAT_VAR_FRAME_PTR

        if cls in (0x01, 0x02, 0x03) or op in (0xD4, 0xDC):
            has_mem_endian = True
        elif cls in (0x05, 0x06):
            if not (op == 0x95 and is_last):
                has_jmp_call = True
        elif cls == 0x04:
            has_alu32 = True

        if cls in (0x04, 0x07):
            if dst == 2:
                r2_written = True
            if op == 0xBF and off == 0:
                reg_kind[dst] = reg_kind.get(src, "scalar")
            elif op_code in (0x00, 0x10) and cls == 0x07 and reg_kind.get(dst) in ("ctx", "frame"):
                pass
            else:
                reg_kind[dst] = "scalar"
        elif cls == 0x01 or op == 0x18:
            if dst == 2:
                r2_written = True
            reg_kind[dst] = "scalar"
        elif op == 0x85:
            for caller_saved in range(6):
                reg_kind[caller_saved] = "scalar"
            r2_written = True

        offset += 16 if op == 0x18 else 8

    if parsed.expect_error:
        category = CAT_NEGATIVE
    elif features & (FEAT_CPUV4 | FEAT_ATOMIC):
        category = CAT_CPUV4_ATOMIC
    elif has_mem_endian:
        category = CAT_MEM_ENDIAN
    elif has_jmp_call:
        category = CAT_JMP_CALL
    elif has_alu32:
        category = CAT_ALU32
    else:
        category = CAT_ALU64

    return category, features, None


def _verify_meta_negative_file(path: pathlib.Path, reason: str) -> None:
    if path.name in META_EXPECT_PARSE_ERROR:
        try:
            parse_data_file(path, allow_empty_error_body=True)
        except (AssemblerError, ParseSkipError):
            return
        raise AssertionError(f"Meta-negative test {path.name} was unexpectedly accepted")

    if path.name in ("empty.data", "empty_instructions.data"):
        try:
            parse_data_file(path, allow_empty_error_body=True)
        except ParseSkipError:
            return
        raise AssertionError(f"Empty meta-negative test {path.name} unexpectedly yielded instructions")

    if path.name == "incorrect_return_value_high_bits.data":
        parsed = parse_data_file(path, allow_empty_error_body=False)
        if not parsed.bytecode:
            raise AssertionError(f"Meta-negative test {path.name} failed to assemble")
        return

    raise AssertionError(f"Unhandled meta-negative test: {path.name} ({reason})")


def _escape_c_string(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def emit_c_header(
    output_path: pathlib.Path,
    cases: list[ConformanceCase],
    skipped: list[SkippedCase],
    parsed_total: int,
    assembled_total: int,
    meta_verified: int,
    max_insns_limit: int,
) -> None:
    """Write packed .rodata conformance tables and manifest into a C header."""
    bytecode_pool = bytearray()
    mem_pool = bytearray()
    name_pool = bytearray()
    name_offsets: dict[str, int] = {}

    def intern_str(text: str) -> int:
        if text not in name_offsets:
            name_offsets[text] = len(name_pool)
            name_pool.extend(text.encode("utf-8") + b"\x00")
        return name_offsets[text]

    case_rows: list[str] = []
    max_case_insns = 0
    max_mem_len = 0
    pos_count = 0
    neg_count = 0

    for tc in cases:
        bc_off = len(bytecode_pool)
        bc_len = len(tc.bytecode)
        bytecode_pool.extend(tc.bytecode)
        max_case_insns = max(max_case_insns, bc_len // 8)

        mem_off = len(mem_pool)
        mem_len = len(tc.mem)
        mem_pool.extend(tc.mem)
        max_mem_len = max(max_mem_len, mem_len)

        name_off = intern_str(tc.name)
        for field_name, field_val in (
            ("bytecode_len", bc_len),
            ("mem_off", mem_off),
            ("mem_len", mem_len),
            ("name_off", name_off),
        ):
            if field_val > 0xFFFF:
                raise ValueError(f"{tc.name}: {field_name}={field_val} exceeds uint16_t range")
        if tc.expect_error:
            neg_count += 1
        else:
            pos_count += 1

        case_rows.append(
            f"\t{{ 0x{tc.expected_result:016x}ULL, {bc_off}U, {bc_len}U, "
            f"{mem_off}U, {mem_len}U, {name_off}U, 0x{tc.feature_flags:04x}U, "
            f"{tc.category}U, {1 if tc.expect_error else 0}U }},"
        )

    skip_rows: list[str] = []
    for sk in skipped:
        s_name_off = intern_str(sk.name)
        s_reason_off = intern_str(sk.reason)
        if s_name_off > 0xFFFF or s_reason_off > 0xFFFF:
            raise ValueError(f"{sk.name}: skip string offset exceeds uint16_t range")
        skip_rows.append(
            f"\t{{ {s_name_off}U, {s_reason_off}U, {1 if sk.is_negative else 0}U }},"
        )

    lines = [
        "/* Auto-generated by zbpf/tools/bpf_conformance_gen.py - DO NOT EDIT */",
        "#ifndef ZBPF_GENERATED_CONFORMANCE_CASES_H_",
        "#define ZBPF_GENERATED_CONFORMANCE_CASES_H_",
        "",
        "#include <stdint.h>",
        "#include <zephyr/toolchain.h>",
        "",
        "enum zbpf_conf_category {",
        "\tZBPF_CONF_CAT_ALU32 = 0,",
        "\tZBPF_CONF_CAT_ALU64 = 1,",
        "\tZBPF_CONF_CAT_MEM_ENDIAN = 2,",
        "\tZBPF_CONF_CAT_JMP_CALL = 3,",
        "\tZBPF_CONF_CAT_CPUV4_ATOMIC = 4,",
        "\tZBPF_CONF_CAT_NEGATIVE = 5,",
        "};",
        "",
        "#define ZBPF_CONF_FEAT_NONE          0x0000U",
        "#define ZBPF_CONF_FEAT_CPUV4         0x0001U",
        "#define ZBPF_CONF_FEAT_ATOMIC        0x0002U",
        "#define ZBPF_CONF_FEAT_CALL_LOCAL    0x0004U",
        "#define ZBPF_CONF_FEAT_CALLX         0x0008U",
        "#define ZBPF_CONF_FEAT_BACK_JMP      0x0010U",
        "#define ZBPF_CONF_FEAT_CTX_WRITE     0x0020U",
        "#define ZBPF_CONF_FEAT_R2_MEM_LEN    0x0040U",
        "#define ZBPF_CONF_FEAT_VAR_CTX_PTR   0x0080U",
        "#define ZBPF_CONF_FEAT_VAR_FRAME_PTR 0x0100U",
        "#define ZBPF_CONF_FEAT_HELPER_5      0x0200U",
        "",
        "struct zbpf_conformance_case {",
        "\tuint64_t expected_result;",
        "\tuint32_t bytecode_off;",
        "\tuint16_t bytecode_len;",
        "\tuint16_t mem_off;",
        "\tuint16_t mem_len;",
        "\tuint16_t name_off;",
        "\tuint16_t feature_flags;",
        "\tuint8_t category;",
        "\tuint8_t expect_error;",
        "};",
        "",
        "struct zbpf_conformance_skip {",
        "\tuint16_t name_off;",
        "\tuint16_t reason_off;",
        "\tuint8_t is_negative;",
        "};",
        "",
        f"static const uint8_t __aligned(8) zbpf_conf_bytecode_pool[{max(len(bytecode_pool), 1)}] = {{",
    ]

    if bytecode_pool:
        for i in range(0, len(bytecode_pool), 8):
            chunk = ", ".join(f"0x{b:02x}U" for b in bytecode_pool[i : i + 8])
            lines.append(f"\t{chunk},")
    else:
        lines.append("\t0x00U,")
    lines.append("};")
    lines.append("")

    lines.append(f"static const uint8_t zbpf_conf_mem_pool[{max(len(mem_pool), 1)}] = {{")
    if mem_pool:
        for i in range(0, len(mem_pool), 12):
            chunk = ", ".join(f"0x{b:02x}U" for b in mem_pool[i : i + 12])
            lines.append(f"\t{chunk},")
    else:
        lines.append("\t0x00U,")
    lines.append("};")
    lines.append("")

    lines.append("static const char zbpf_conf_str_pool[] =")
    if name_offsets:
        for text in name_offsets:
            lines.append(f'\t"{_escape_c_string(text)}\\0"')
        lines[-1] = lines[-1] + ";"
    else:
        lines.append('\t"";')
    lines.append("")

    lines.append(f"static const struct zbpf_conformance_case zbpf_conf_cases[{max(len(cases), 1)}] = {{")
    if case_rows:
        lines.extend(case_rows)
    else:
        lines.append("\t{ 0ULL, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U },")
    lines.append("};")
    lines.append("")

    lines.append(
        f"static const struct zbpf_conformance_skip zbpf_conf_skipped[{max(len(skipped), 1)}] = {{"
    )
    if skip_rows:
        lines.extend(skip_rows)
    else:
        lines.append("\t{ 0U, 0U, 0U },")
    lines.append("};")
    lines.append("")

    lines.extend([
        f"#define ZBPF_CONF_PARSED_TOTAL          {parsed_total}U",
        f"#define ZBPF_CONF_ASSEMBLED_TOTAL       {assembled_total}U",
        f"#define ZBPF_CONF_INCLUDED_POSITIVE     {pos_count}U",
        f"#define ZBPF_CONF_INCLUDED_NEGATIVE     {neg_count}U",
        f"#define ZBPF_CONF_CASE_COUNT            {len(cases)}U",
        f"#define ZBPF_CONF_SKIPPED_COUNT         {len(skipped)}U",
        f"#define ZBPF_CONF_META_NEGATIVE_COUNT   {meta_verified}U",
        f"#define ZBPF_CONF_MAX_INSNS_LIMIT       {max_insns_limit}U",
        f"#define ZBPF_CONF_MAX_CASE_INSNS        {max_case_insns}U",
        f"#define ZBPF_CONF_MAX_MEM_LEN           {max(max_mem_len, 1)}U",
        "",
        "#endif /* ZBPF_GENERATED_CONFORMANCE_CASES_H_ */",
        "",
    ])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")


def generate(
    tests_dir: pathlib.Path,
    negative_dir: pathlib.Path | None,
    output_path: pathlib.Path,
    max_insns: int,
    quiet: bool,
) -> int:
    """Parse conformance corpus, assemble tests, emit header, and print manifest."""
    cases: list[ConformanceCase] = []
    skipped: list[SkippedCase] = []
    parsed_total = 0
    assembled_total = 0
    meta_verified = 0

    test_files = sorted(tests_dir.glob("*.data"))
    if not test_files:
        raise RuntimeError(f"No .data files found in {tests_dir}")

    for path in test_files:
        parsed_total += 1
        parsed = parse_data_file(path, allow_empty_error_body=False)
        assembled_total += 1
        category, features, skip_reason = analyze_bytecode(parsed, max_insns)
        if skip_reason is not None:
            skipped.append(SkippedCase(name=parsed.name, reason=skip_reason, is_negative=False))
            continue
        cases.append(
            ConformanceCase(
                name=parsed.name,
                bytecode=parsed.bytecode,
                mem=parsed.mem,
                expected_result=parsed.expected_result,
                feature_flags=features,
                category=category,
                expect_error=parsed.expect_error,
            )
        )

    if negative_dir is not None and negative_dir.is_dir():
        for path in sorted(negative_dir.glob("*.data")):
            parsed_total += 1
            meta_reason = RUNNER_META_NEGATIVE_FILES.get(path.name)
            if meta_reason is not None:
                _verify_meta_negative_file(path, meta_reason)
                meta_verified += 1
                if path.name == "incorrect_return_value_high_bits.data":
                    assembled_total += 1
                skipped.append(SkippedCase(name=path.stem, reason=meta_reason, is_negative=True))
                continue

            parsed = parse_data_file(path, allow_empty_error_body=True)
            assembled_total += 1
            category, features, skip_reason = analyze_bytecode(parsed, max_insns)
            if skip_reason is not None:
                skipped.append(SkippedCase(name=parsed.name, reason=skip_reason, is_negative=True))
                continue
            cases.append(
                ConformanceCase(
                    name=parsed.name,
                    bytecode=parsed.bytecode,
                    mem=parsed.mem,
                    expected_result=parsed.expected_result,
                    feature_flags=features,
                    category=CAT_NEGATIVE,
                    expect_error=True,
                )
            )

    emit_c_header(
        output_path=output_path,
        cases=cases,
        skipped=skipped,
        parsed_total=parsed_total,
        assembled_total=assembled_total,
        meta_verified=meta_verified,
        max_insns_limit=max_insns,
    )

    if not quiet:
        pos_inc = sum(1 for c in cases if not c.expect_error)
        neg_inc = sum(1 for c in cases if c.expect_error)
        cat_counts = {name: 0 for name in CAT_NAMES.values()}
        for c in cases:
            cat_counts[CAT_NAMES[c.category]] += 1
        print(
            f"bpf_conformance_gen: parsed={parsed_total}, assembled={assembled_total}, "
            f"included={len(cases)} (positive={pos_inc}, negative={neg_inc}), "
            f"skipped={len(skipped)} (meta_negative_verified={meta_verified})"
        )
        print("  categories:", ", ".join(f"{k}={v}" for k, v in cat_counts.items()))
        for sk in skipped:
            tag = "negative" if sk.is_negative else "tests"
            print(f"  SKIP [{tag}] {sk.name}.data -> {sk.reason}")

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate compact .rodata RFC 9669 conformance table")
    parser.add_argument("--tests-dir", required=True, type=pathlib.Path, help="Path to tests/*.data")
    parser.add_argument("--negative-dir", required=False, type=pathlib.Path, help="Path to negative/*.data")
    parser.add_argument("--output", required=True, type=pathlib.Path, help="Output C header path")
    parser.add_argument("--max-insns", type=int, default=256, help="Maximum instructions per case")
    parser.add_argument("--quiet", action="store_true", help="Suppress manifest output")
    args = parser.parse_args()
    return generate(args.tests_dir, args.negative_dir, args.output, args.max_insns, args.quiet)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"bpf_conformance_gen.py error: {exc}", file=sys.stderr)
        sys.exit(1)
