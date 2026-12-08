<div align="center">

<p><sub>PROCESS MISSION · OPEN SOURCE</sub></p>

<h1>zbpf</h1>

<p>
  <strong>Clean-room RFC 9669 eBPF runtime for Zephyr RTOS.</strong><br/>
  External Zephyr Module · Static-by-Default · ARM64 · RISC-V · Native Sim
</p>

<p>
  <img src="https://img.shields.io/badge/Zephyr_RTOS-v4.5%2B-7829D2?style=flat-square&logo=zephyr&logoColor=white" alt="Zephyr RTOS v4.5+" />
  <img src="https://img.shields.io/badge/BPF_ISA-RFC_9669_v1--v4-315879?style=flat-square" alt="RFC 9669 v1-v4" />
  <img src="https://img.shields.io/badge/bpf__conformance-311%2F313_PASS-22C55E?style=flat-square" alt="bpf_conformance 311/313 PASS" />
  <img src="https://img.shields.io/badge/Targets-ARM64_%C2%B7_RISC--V_%C2%B7_Native_Sim-0091BD?style=flat-square" alt="ARM64, RISC-V, Native Sim" />
  <img src="https://img.shields.io/badge/Memory-Static_Default_%C2%B7_Optional_k__heap-168681?style=flat-square" alt="Static Default, Optional k_heap" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-2563EB?style=flat-square" alt="License: Apache-2.0" /></a>
</p>

<p>
  <a href="#overview">Overview</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#conformance">Conformance</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#repository-layout">Layout</a> ·
  <a href="#roadmap">Roadmap</a>
</p>

</div>

---

**zbpf** brings verifiable, event-driven eBPF execution to Zephyr RTOS as a standalone, Apache-2.0 external module (`zephyr/module.yml`) with zero modifications required in the upstream Zephyr tree.

> [!NOTE]
> Design specification and phased tracking live in [RFC #1](https://github.com/processmission/zbpf/issues/1).

## Overview

- **RFC 9669 (`v1`–`v4`) Clean-Room Engine** — Byte-by-byte `bpfel` decoder and pure C interpreter covering `ALU`/`ALU64`, `SDIV`/`SMOD`, `MOVSX`, `END`/`BSWAP`, `JMP`/`JMP32`/`JA32`, `LDX`/`MEMSX`, `ST`/`STX`, 32/64-bit `ATOMIC`, `LD_IMM64`, BPF-to-BPF local `CALL`, and helper `CALL`.
- **Device-Side Static Verifier** — Enforces an explicit opcode whitelist, bounded-loop convergence with reverse exit reachability, per-depth local frame isolation, read-only `ctx`/`R10`, dual-gated writable context (`CONFIG_ZBPF_ALLOW_CTX_RW`), and a runtime instruction budget.
- **Static by Default, Optional Dynamic Allocation** — Defaults to `CONFIG_ZBPF_ALLOC_STATIC=y` (compile-time pools and `k_mem_slab` local frames for deterministic RAM); optionally switches to `CONFIG_ZBPF_ALLOC_DYNAMIC=y` backed by a private `k_heap`.
- **JIT-Ready Execution Contract** — Opaque `struct zbpf_prog` and shared `prepare` → `run` → `release` backend operations designed so ARM64 and RISC-V JIT backends plug in without API churn.
- **End-to-End Clang & Shell Workflow** — Compiles `.bpf.c` programs via `clang --target=bpfel` at build time, validates `EM_BPF` ELF objects with `pyelftools`, and exposes interactive `zbpf` Zephyr Shell commands alongside `CONFIG_TRACING_USER` hooks.

## Architecture

```mermaid
flowchart LR
    subgraph Host["Host Build Pipeline"]
        SRC[".bpf.c Source"] --> CLANG["clang --target=bpfel"]
        CLANG --> ELF["ELF64 EM_BPF"]
        ELF --> GEN["bpf_elf2c.py (pyelftools)"]
    end

    subgraph Module["zbpf External Zephyr Module"]
        LOADER["Program Registry & Lifecycle"] --> VER["Static Verifier"]
        VER --> BACKEND["Backend Ops (Interpreter / Future JIT)"]
        BACKEND <--> MEM["zbpf_mem (Static Pool / k_heap)"]
        BACKEND <--> MAPS["Array Maps & Built-in Helpers"]
        SHELL["Zephyr Shell (zbpf ...)"] --> LOADER
        SHELL --> MAPS
    end

    subgraph Zephyr["Zephyr RTOS"]
        TRACE["CONFIG_TRACING_USER Hooks"] --> BACKEND
        APP["Application & ztest Suites"] --> LOADER
    end

    GEN --> LOADER
```

## Conformance

Evaluated against upstream [`Alan-Jowett/bpf_conformance`](https://github.com/Alan-Jowett/bpf_conformance) (`698e3795`, MIT / Apache-2.0) running directly inside Zephyr via `twister`:

| Suite | Scope | `qemu_cortex_a53` | `qemu_riscv64` | `qemu_riscv32` | `native_sim` / `native_sim/64` |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `tests/conformance` | Upstream positive corpus (313 `.data`) | **311 / 313** PASS | **311 / 313** PASS | **311 / 313** PASS | Configured (Linux host) |
| `tests/conformance` | Upstream negative corpus (60 `.data`) | **60 / 60** PASS | **60 / 60** PASS | **60 / 60** PASS | Configured (Linux host) |
| `tests/unit` | Verifier, ISA v4, lifecycle, static/dynamic | **13 / 13** PASS | **13 / 13** PASS | **13 / 13** PASS | Configured (Linux host) |
| `samples/shell_demo` | Clang eBPF, Shell load/run, tracing hook | **PASS** | **PASS** | **PASS** | Configured (Linux host) |
| `benchmarks/zbpf_bench` | 6 workloads vs native C baseline | **6 / 6** PASS | **6 / 6** PASS | **6 / 6** PASS | Configured (Linux host) |

<sub>Excluded positive conformance cases: `callx.data` (optional `0x8d` indirect register call) and `stack.data` (variable frame-pointer offset rejected with `-EACCES` by strict frame initialization tracking).</sub>

## Benchmarks

Measured with `benchmarks/zbpf_bench` (`clang --target=bpfel -O2 -mcpu=v4`, `warmup=64`, `iters=5000`, interpreter backend vs `-O2` native C baseline; every eBPF output verified bit-identical to its native C twin):

| Workload | Dynamic Insns | `qemu_cortex_a53` (ZBPF / Native / Ratio) | `qemu_riscv64` (ZBPF / Native / Ratio) | `qemu_riscv32` (ZBPF / Native / Ratio) |
| :--- | ---: | ---: | ---: | ---: |
| `fletcher32` | 1,936 | 1,761.8 µs / 10.6 µs (`165.58x`) | 7,640.6 µs / 67.3 µs (`113.59x`) | 7,699.6 µs / 67.7 µs (`113.70x`) |
| `fletcher16` | 2,322 | 2,076.9 µs / 20.9 µs (`99.46x`) | 9,024.0 µs / 83.4 µs (`108.21x`) | 9,148.6 µs / 84.0 µs (`108.86x`) |
| `pkt_filter` | 52 | 69.1 µs / 1.0 µs (`70.76x`) | 283.5 µs / 5.6 µs (`50.90x`) | 290.2 µs / 5.9 µs (`49.25x`) |
| `sensor_ewma` | 485 | 448.5 µs / 3.3 µs (`136.72x`) | 1,956.3 µs / 24.6 µs (`79.38x`) | 1,948.8 µs / 25.7 µs (`75.92x`) |
| `fnv1a64` | 453 | 424.6 µs / 5.5 µs (`77.37x`) | 1,811.3 µs / 22.1 µs (`82.03x`) | 1,897.7 µs / 42.9 µs (`44.25x`) |
| `map_stats` | 20 | 36.0 µs / 2.5 µs (`14.26x`) | 140.1 µs / 10.7 µs (`13.11x`) | 141.3 µs / 17.5 µs (`8.08x`) |

## Quick Start

From a Zephyr workspace containing `zephyr/` and `zbpf/`:

### 1. Boot the Interactive Shell Demo

```bash
export ZEPHYR_BASE=$PWD/zephyr

# ARM64 QEMU
west build -p always -b qemu_cortex_a53 -d zbpf/build-demo-arm64 zbpf/samples/shell_demo
west build -t run -d zbpf/build-demo-arm64

# RISC-V 64 QEMU
west build -p always -b qemu_riscv64/qemu_virt_riscv64 -d zbpf/build-demo-rv64 zbpf/samples/shell_demo
west build -t run -d zbpf/build-demo-rv64
```

Inside the `uart:~$` prompt:

```text
zbpf list
zbpf run arith 10 4
zbpf run map_counter 2
zbpf load add1 b70000002900000007000000010000009500000000000000
zbpf run add1
zbpf unload add1
zbpf attach trace_switch thread_switch
zbpf map dump stats 4
zbpf detach thread_switch
```

### 2. Run Full Verification via Twister

```bash
west twister -T zbpf \
  -p qemu_cortex_a53 \
  -p qemu_riscv64/qemu_virt_riscv64 \
  -p qemu_riscv32/qemu_virt_riscv32
```

On a Linux host, add `-p native_sim -p native_sim/native/64` to validate ILP32 and LP64 POSIX targets.

### 3. Integrate Into a Zephyr Application

Pass `-DZEPHYR_EXTRA_MODULES=/path/to/zbpf` (or register it in `west.yml`), then enable in `prj.conf`:

```ini
CONFIG_ZBPF=y
# Default: static pools (CONFIG_ZBPF_ALLOC_STATIC=y)
# Optional dynamic private heap:
# CONFIG_ZBPF_ALLOC_DYNAMIC=y
# CONFIG_ZBPF_HEAP_SIZE=32768
```

## Repository Layout

| Path | Description |
| :--- | :--- |
| `zephyr/` | External module descriptor (`module.yml`), `Kconfig`, and library `CMakeLists.txt` |
| `include/zbpf/` | Public runtime API (`zbpf.h`, `isa.h`, `backend.h`, `map.h`, `hook.h`) and freestanding `bpf_helpers.h` |
| `src/core/` | RFC 9669 verifier, interpreter, VM lifecycle, and static/dynamic memory layer (`zbpf_mem.c`) |
| `src/maps/`, `src/hooks/`, `src/shell/` | Spinlock Array maps, hook dispatcher, and `zbpf` Zephyr Shell command tree |
| `cmake/`, `tools/` | `zbpf_bpf.cmake`, `bpf_elf2c.py` (`pyelftools`), `zbpf_asm.py`, and `bpf_conformance_gen.py` |
| `samples/shell_demo/` | Interactive Shell and `CONFIG_TRACING_USER` thread-switch tracing sample |
| `tests/unit/` | `ztest` suite for ISA v4 semantics, verifier rejections, lifecycle, and memory modes |
| `tests/conformance/` | Vendored upstream `Alan-Jowett/bpf_conformance` corpus and Zephyr runner |
| `benchmarks/zbpf_bench/` | 6 embedded eBPF vs native C benchmarks using Zephyr `timing` APIs |

## Roadmap

- ▪ **Phase 1 — RFC 9669 Interpreter & Evaluation** — Complete (`v1`–`v4` interpreter, verifier, static/dynamic allocator, Array maps, Shell, `bpf_conformance`, benchmarks).
- ◦ **Phase 2 — Minimal ARM64 & RISC-V JIT Backends** — Plug native JIT compilers into `struct zbpf_backend_ops` and validate against the same conformance and benchmark suites.
- ◦ **Phase 3 — Extended Maps & Kernel Hooks** — Hash/RingBuf maps, `net_pkt_filter` packet filtering integration, and broader Zephyr subsystem hooks.

## License

`zbpf` is licensed under the [Apache License 2.0](LICENSE). Vendored upstream conformance tests under `tests/conformance/third_party/bpf_conformance/` retain their original MIT / Apache-2.0 licenses (see [NOTICE](tests/conformance/third_party/bpf_conformance/NOTICE)).
