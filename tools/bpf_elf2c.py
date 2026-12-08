# Copyright (c) 2026 Process Mission
# SPDX-License-Identifier: Apache-2.0

import argparse
import pathlib
import sys

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

EM_BPF = 247


def extract_sections(elf_path: pathlib.Path, requested_sections: list[tuple[str, str]]) -> dict[str, bytes]:
    extracted: dict[str, bytes] = {}

    with elf_path.open("rb") as fp:
        elf = ELFFile(fp)

        if elf.elfclass != 64:
            raise ValueError(f"{elf_path}: expected ELF64, got ELF{elf.elfclass}")
        if not elf.little_endian:
            raise ValueError(f"{elf_path}: expected little-endian bpfel object")
        if elf.header["e_machine"] not in (EM_BPF, "EM_BPF"):
            raise ValueError(f"{elf_path}: expected EM_BPF (247), got {elf.header['e_machine']}")

        reloc_targets: dict[int, list[str]] = {}
        for sec in elf.iter_sections():
            if isinstance(sec, RelocationSection) and sec.num_relocations() > 0:
                target_idx = sec["sh_info"]
                reloc_targets.setdefault(target_idx, []).append(sec.name)

        for sec_name, sym_name in requested_sections:
            sec = elf.get_section_by_name(sec_name)
            if sec is None:
                raise ValueError(f"{elf_path}: section '{sec_name}' not found")

            sec_idx = elf.get_section_index(sec_name)
            if sec_idx in reloc_targets:
                rels = ", ".join(reloc_targets[sec_idx])
                raise ValueError(
                    f"{elf_path}: section '{sec_name}' has unsupported relocations ({rels})"
                )

            data = sec.data()
            if len(data) == 0 or (len(data) % 8) != 0:
                raise ValueError(
                    f"{elf_path}: section '{sec_name}' size {len(data)} is not a positive multiple of 8"
                )

            extracted[sym_name] = data

    return extracted


def emit_header(out_path: pathlib.Path, source_label: str, blobs: dict[str, bytes]) -> None:
    guard = "ZBPF_GENERATED_" + "".join(
        ch.upper() if ch.isalnum() else "_" for ch in out_path.name
    )
    lines = [
        "/* Auto-generated from " + source_label + " by zbpf/tools/bpf_elf2c.py */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
    ]

    for sym_name, data in blobs.items():
        lines.append(f"static const uint8_t {sym_name}[{len(data)}] = {{")
        for off in range(0, len(data), 8):
            chunk = ", ".join(f"0x{b:02x}U" for b in data[off : off + 8])
            lines.append(f"\t{chunk},")
        lines.append("};")
        lines.append("")

    lines.append(f"#endif /* {guard} */")
    lines.append("")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract verified EM_BPF sections into a C header")
    parser.add_argument("--input", required=True, type=pathlib.Path, help="Input BPF ELF object")
    parser.add_argument("--output", required=True, type=pathlib.Path, help="Output C header path")
    parser.add_argument(
        "--section",
        action="append",
        required=True,
        help="Mapping <elf_section>=<c_symbol_name> (repeatable)",
    )
    args = parser.parse_args()

    mappings: list[tuple[str, str]] = []
    for item in args.section:
        if "=" not in item:
            raise ValueError(f"Invalid --section '{item}', expected <section>=<symbol>")
        sec_name, sym_name = item.split("=", 1)
        mappings.append((sec_name, sym_name))

    blobs = extract_sections(args.input, mappings)
    emit_header(args.output, args.input.name, blobs)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"bpf_elf2c.py error: {exc}", file=sys.stderr)
        sys.exit(1)
