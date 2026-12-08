# Copyright (c) 2026 Process Mission
# SPDX-License-Identifier: Apache-2.0

import struct
from dataclasses import dataclass


class AssemblerError(ValueError):
    """Raised when an assembly line or operand cannot be encoded."""


REGISTER_MAP = {f"%r{i}": i for i in range(16)}

ALU_BASE_OPS = {
    "add": 0x00,
    "sub": 0x10,
    "mul": 0x20,
    "div": 0x30,
    "sdiv": 0x30,
    "or": 0x40,
    "and": 0x50,
    "lsh": 0x60,
    "rsh": 0x70,
    "neg": 0x80,
    "mod": 0x90,
    "smod": 0x90,
    "xor": 0xA0,
    "mov": 0xB0,
    "arsh": 0xC0,
}

MOVSX_MAP = {
    "movsx832": (0x04, 8),
    "movsx1632": (0x04, 16),
    "movsx864": (0x07, 8),
    "movsx1664": (0x07, 16),
    "movsx3264": (0x07, 32),
}

END_MAP = {
    "le16": (0xD4, 16),
    "le32": (0xD4, 32),
    "le64": (0xD4, 64),
    "be16": (0xDC, 16),
    "be32": (0xDC, 32),
    "be64": (0xDC, 64),
    "swap16": (0xD7, 16),
    "swap32": (0xD7, 32),
    "swap64": (0xD7, 64),
    "bswap16": (0xD7, 16),
    "bswap32": (0xD7, 32),
    "bswap64": (0xD7, 64),
}

LDX_MAP = {
    "ldxw": 0x61,
    "ldxh": 0x69,
    "ldxb": 0x71,
    "ldxdw": 0x79,
    "ldxsw": 0x81,
    "ldxsh": 0x89,
    "ldxsb": 0x91,
}

ST_MAP = {
    "stw": 0x62,
    "sth": 0x6A,
    "stb": 0x72,
    "stdw": 0x7A,
}

STX_MAP = {
    "stxw": 0x63,
    "stxh": 0x6B,
    "stxb": 0x73,
    "stxdw": 0x7B,
}

JMP_BASE_OPS = {
    "jeq": 0x10,
    "jgt": 0x20,
    "jge": 0x30,
    "jset": 0x40,
    "jne": 0x50,
    "jsgt": 0x60,
    "jsge": 0x70,
    "jlt": 0xA0,
    "jle": 0xB0,
    "jslt": 0xC0,
    "jsle": 0xD0,
}

ATOMIC_BASE_IMM = {
    "add": 0x00,
    "or": 0x40,
    "and": 0x50,
    "xor": 0xA0,
    "xchg": 0xE1,
    "cmpxchg": 0xF1,
}


@dataclass
class BpfInsn:
    """Mutable single 64-bit eBPF instruction slot."""

    opcode: int
    dst: int = 0
    src: int = 0
    off: int = 0
    imm: int = 0

    def pack(self) -> bytes:
        """Encode instruction into 8 little-endian bytes."""
        regs = ((self.src & 0x0F) << 4) | (self.dst & 0x0F)
        return struct.pack("<BBhI", self.opcode & 0xFF, regs, self.off, self.imm & 0xFFFFFFFF)


def _decode_register(token: str) -> int:
    reg = REGISTER_MAP.get(token)
    if reg is None:
        raise AssemblerError(f"Invalid register: {token}")
    return reg


def _decode_imm64(token: str) -> int:
    try:
        if "0x" in token.lower():
            if token.startswith("-"):
                raise AssemblerError(f"Invalid hex immediate: {token}")
            val = int(token, 16)
        elif token.startswith("-"):
            val = int(token, 10)
            if val < -(1 << 63) or val >= (1 << 63):
                raise AssemblerError(f"Immediate out of 64-bit signed range: {token}")
            return val & 0xFFFFFFFFFFFFFFFF
        else:
            val = int(token, 10)
    except ValueError as exc:
        raise AssemblerError(f"Invalid 64-bit immediate: {token}") from exc

    if val < 0 or val > 0xFFFFFFFFFFFFFFFF:
        raise AssemblerError(f"Immediate out of 64-bit range: {token}")
    return val


def _decode_imm32(token: str) -> int:
    try:
        if "0x" in token.lower():
            if token.startswith("-"):
                raise AssemblerError(f"Immediate out of 32-bit range: {token}")
            val = int(token, 16)
            if val < 0 or val > 0xFFFFFFFF:
                raise AssemblerError(f"Immediate out of 32-bit range: {token}")
            return val
        val = int(token, 10)
    except ValueError as exc:
        raise AssemblerError(f"Invalid 32-bit immediate: {token}") from exc

    if val < -0x80000000 or val > 0x7FFFFFFF:
        raise AssemblerError(f"Immediate out of 32-bit range: {token}")
    return val & 0xFFFFFFFF


def _decode_offset(token: str) -> int:
    try:
        if "0x" in token.lower():
            if token.startswith("-"):
                raise AssemblerError(f"Offset out of 16-bit range: {token}")
            val = int(token, 16)
            if val < 0 or val > 0xFFFF:
                raise AssemblerError(f"Offset out of 16-bit range: {token}")
            return val - 0x10000 if val >= 0x8000 else val
        val = int(token, 10)
    except ValueError as exc:
        raise AssemblerError(f"Invalid 16-bit offset: {token}") from exc

    if val < -32768 or val > 32767:
        raise AssemblerError(f"Offset out of 16-bit range: {token}")
    return val


def _decode_offset32(token: str) -> int:
    try:
        if "0x" in token.lower():
            if token.startswith("-"):
                raise AssemblerError(f"Offset out of 32-bit range: {token}")
            val = int(token, 16)
            if val < 0 or val > 0xFFFFFFFF:
                raise AssemblerError(f"Offset out of 32-bit range: {token}")
            return val
        val = int(token, 10)
    except ValueError as exc:
        raise AssemblerError(f"Invalid 32-bit offset: {token}") from exc

    if val < -0x80000000 or val > 0x7FFFFFFF:
        raise AssemblerError(f"Offset out of 32-bit range: {token}")
    return val & 0xFFFFFFFF


def _decode_reg_and_offset(operand: str) -> tuple[int, int]:
    if not operand.startswith("[") or not operand.endswith("]"):
        raise AssemblerError(f"Failed to decode register and offset: {operand}")

    inner = operand[1:-1]
    split_idx = inner.find("+")
    if split_idx == -1:
        split_idx = inner.find("-")

    if split_idx == -1:
        return _decode_register(inner), 0

    reg = _decode_register(inner[:split_idx])
    off = _decode_offset(inner[split_idx:])
    return reg, off


def _expect_operands(mnemonic: str, operands: list[str], count: int) -> None:
    if len(operands) != count:
        raise AssemblerError(f"Invalid number of operands for mnemonic: {mnemonic}")


def _encode_alu_like(mnemonic: str, operands: list[str]) -> BpfInsn:
    if mnemonic in END_MAP:
        _expect_operands(mnemonic, operands, 1)
        opcode, width = END_MAP[mnemonic]
        return BpfInsn(opcode=opcode, dst=_decode_register(operands[0]), imm=width)

    if mnemonic in MOVSX_MAP:
        _expect_operands(mnemonic, operands, 2)
        if not operands[1].startswith("%"):
            raise AssemblerError(f"movsx requires register source: {operands[1]}")
        cls_bits, off = MOVSX_MAP[mnemonic]
        return BpfInsn(
            opcode=cls_bits | 0xB0 | 0x08,
            dst=_decode_register(operands[0]),
            src=_decode_register(operands[1]),
            off=off,
        )

    off = 1 if mnemonic.startswith(("sdiv", "smod")) else 0
    if mnemonic.endswith("32"):
        cls_bits = 0x04
        base = mnemonic[:-2]
    elif mnemonic.endswith("64"):
        cls_bits = 0x07
        base = mnemonic[:-2]
    else:
        cls_bits = 0x07
        base = mnemonic

    op_bits = ALU_BASE_OPS.get(base)
    if op_bits is None:
        raise AssemblerError(f"Invalid mnemonic: {mnemonic}")

    if base == "neg":
        _expect_operands(mnemonic, operands, 1)
        return BpfInsn(opcode=cls_bits | op_bits, dst=_decode_register(operands[0]))

    _expect_operands(mnemonic, operands, 2)
    dst = _decode_register(operands[0])
    if operands[1].startswith("%"):
        return BpfInsn(
            opcode=cls_bits | op_bits | 0x08,
            dst=dst,
            src=_decode_register(operands[1]),
            off=off,
        )
    return BpfInsn(
        opcode=cls_bits | op_bits,
        dst=dst,
        off=off,
        imm=_decode_imm32(operands[1]),
    )


def _encode_lock(operands: list[str]) -> BpfInsn:
    if not operands:
        raise AssemblerError("Invalid number of operands for lock")

    norm = list(operands)
    if len(norm) > 1 and norm[0] != "fetch":
        norm.insert(0, "no_fetch")
    if len(norm) < 2:
        raise AssemblerError("Invalid number of operands for lock")

    norm[0], norm[1] = norm[1], norm[0]
    mnemonic = norm[0]
    rest = norm[1:]
    if len(rest) != 3:
        raise AssemblerError(f"Invalid number of operands for lock {mnemonic}")

    is_32 = mnemonic.endswith("32")
    base = mnemonic[:-2] if is_32 else mnemonic
    base_imm = ATOMIC_BASE_IMM.get(base)
    if base_imm is None:
        raise AssemblerError(f"Invalid atomic mnemonic: {mnemonic}")

    fetch_mode, dst_mem, src_tok = rest
    dst, off = _decode_reg_and_offset(dst_mem)
    src = _decode_register(src_tok)
    imm = base_imm | (0x01 if fetch_mode == "fetch" else 0x00)
    opcode = 0xC3 if is_32 else 0xDB
    return BpfInsn(opcode=opcode, dst=dst, src=src, off=off, imm=imm)


def _encode_call(operands: list[str], pc: int, jump_fixups: list[tuple[int, str, bool]]) -> BpfInsn:
    norm = list(operands)
    if len(norm) == 1:
        norm.insert(0, "helper")
    _expect_operands("call", norm, 2)

    mode, target = norm
    if mode == "helper":
        if target.startswith("%"):
            return BpfInsn(opcode=0x8D, dst=_decode_register(target))
        return BpfInsn(opcode=0x85, imm=_decode_imm32(target))

    if mode == "local":
        if target.startswith(("+", "-")):
            return BpfInsn(opcode=0x85, src=1, imm=_decode_offset32(target))
        jump_fixups.append((pc, target, True))
        return BpfInsn(opcode=0x85, src=1)

    if mode == "runtime":
        return BpfInsn(opcode=0x85, src=2, imm=_decode_imm32(target))

    raise AssemblerError(f"Invalid call mode: {mode}")


def _encode_jmp(
    mnemonic: str,
    operands: list[str],
    pc: int,
    jump_fixups: list[tuple[int, str, bool]],
) -> BpfInsn:
    if mnemonic == "ja":
        _expect_operands(mnemonic, operands, 1)
        target = operands[0]
        if target.startswith(("+", "-")):
            return BpfInsn(opcode=0x05, off=_decode_offset(target))
        jump_fixups.append((pc, target, False))
        return BpfInsn(opcode=0x05)

    if mnemonic == "ja32":
        _expect_operands(mnemonic, operands, 1)
        target = operands[0]
        if target.startswith(("+", "-")):
            return BpfInsn(opcode=0x06, imm=_decode_offset32(target))
        jump_fixups.append((pc, target, True))
        return BpfInsn(opcode=0x06)

    if mnemonic == "exit":
        _expect_operands(mnemonic, operands, 0)
        return BpfInsn(opcode=0x95)

    if mnemonic == "call":
        return _encode_call(operands, pc, jump_fixups)

    is_32 = mnemonic.endswith("32")
    cls_bits = 0x06 if is_32 else 0x05
    base = mnemonic[:-2] if is_32 else mnemonic
    op_bits = JMP_BASE_OPS.get(base)
    if op_bits is None:
        raise AssemblerError(f"Invalid mnemonic: {mnemonic}")

    _expect_operands(mnemonic, operands, 3)
    dst = _decode_register(operands[0])
    target = operands[2]

    if operands[1].startswith("%"):
        src = _decode_register(operands[1])
        imm = 0
        opcode = cls_bits | op_bits | 0x08
    else:
        src = 0
        imm = _decode_imm32(operands[1])
        opcode = cls_bits | op_bits

    if target.startswith(("+", "-")):
        off = _decode_offset(target)
    else:
        off = 0
        jump_fixups.append((pc, target, False))

    return BpfInsn(opcode=opcode, dst=dst, src=src, off=off, imm=imm)


def assemble_bpf(asm_text: str) -> bytes:
    """Assemble bpf_conformance -- asm text into little-endian RFC 9669 bytecode."""
    insns: list[BpfInsn] = []
    labels: dict[str, int] = {}
    jump_fixups: list[tuple[int, str, bool]] = []
    exit_count = 0

    for raw_line in asm_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        tokens = line.split()
        mnemonic = tokens[0]
        operands = [tok[:-1] if tok.endswith(",") else tok for tok in tokens[1:]]

        if mnemonic.endswith(":"):
            if operands:
                raise AssemblerError(f"Unexpected operands after label: {raw_line}")
            label = mnemonic[:-1]
            if label in labels:
                raise AssemblerError(f"Duplicate label: {label}")
            labels[label] = len(insns)
            continue

        if mnemonic == "exit" and exit_count == 0:
            labels["exit"] = len(insns)
            exit_count += 1

        pc = len(insns)

        if mnemonic == "lock":
            insns.append(_encode_lock(operands))
        elif mnemonic == "lddw":
            _expect_operands(mnemonic, operands, 2)
            dst = _decode_register(operands[0])
            imm64 = _decode_imm64(operands[1])
            insns.append(BpfInsn(opcode=0x18, dst=dst, imm=imm64 & 0xFFFFFFFF))
            insns.append(BpfInsn(opcode=0x00, imm=(imm64 >> 32) & 0xFFFFFFFF))
        elif mnemonic in LDX_MAP:
            _expect_operands(mnemonic, operands, 2)
            dst = _decode_register(operands[0])
            src, off = _decode_reg_and_offset(operands[1])
            insns.append(BpfInsn(opcode=LDX_MAP[mnemonic], dst=dst, src=src, off=off))
        elif mnemonic in ST_MAP:
            _expect_operands(mnemonic, operands, 2)
            dst, off = _decode_reg_and_offset(operands[0])
            imm = _decode_imm32(operands[1])
            insns.append(BpfInsn(opcode=ST_MAP[mnemonic], dst=dst, off=off, imm=imm))
        elif mnemonic in STX_MAP:
            _expect_operands(mnemonic, operands, 2)
            dst, off = _decode_reg_and_offset(operands[0])
            src = _decode_register(operands[1])
            insns.append(BpfInsn(opcode=STX_MAP[mnemonic], dst=dst, src=src, off=off))
        elif (
            mnemonic in ("ja", "ja32", "exit", "call")
            or (mnemonic[:-2] if mnemonic.endswith("32") else mnemonic) in JMP_BASE_OPS
        ):
            insns.append(_encode_jmp(mnemonic, operands, pc, jump_fixups))
        else:
            insns.append(_encode_alu_like(mnemonic, operands))

    for pc, label, is_imm32 in jump_fixups:
        target_pc = labels.get(label)
        if target_pc is None:
            raise AssemblerError(f"Invalid label: {label}")
        delta = target_pc - pc - 1
        if is_imm32:
            if delta < -0x80000000 or delta > 0x7FFFFFFF:
                raise AssemblerError(f"32-bit jump offset out of range for label: {label}")
            insns[pc].imm = delta & 0xFFFFFFFF
        else:
            if delta < -32768 or delta > 32767:
                raise AssemblerError(f"16-bit jump offset out of range for label: {label}")
            insns[pc].off = delta

    return b"".join(insn.pack() for insn in insns)
