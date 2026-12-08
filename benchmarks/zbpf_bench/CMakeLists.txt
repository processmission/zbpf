# Copyright (c) 2026 Process Mission
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

get_filename_component(ZBPF_MODULE_DIR "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
list(APPEND ZEPHYR_EXTRA_MODULES "${ZBPF_MODULE_DIR}")

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(zbpf_bench)

include("${ZBPF_MODULE_DIR}/cmake/zbpf_bpf.cmake")

set(BENCH_BPF_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated/bench_progs_bpf.h")

zbpf_compile_bpf_c(
  TARGET bench_progs_bpf
  MCPU v4
  SRC "${CMAKE_CURRENT_LIST_DIR}/bpf/bench_progs.bpf.c"
  OUT_HEADER "${BENCH_BPF_HEADER}"
  INCLUDES "${CMAKE_CURRENT_LIST_DIR}/include"
  DEPENDS "${CMAKE_CURRENT_LIST_DIR}/include/bench_kernels.h"
  SECTIONS
    "zbpf/bench_fletcher32=zbpf_bench_prog_fletcher32"
    "zbpf/bench_fletcher16=zbpf_bench_prog_fletcher16"
    "zbpf/bench_pkt_filter=zbpf_bench_prog_pkt_filter"
    "zbpf/bench_sensor_ewma=zbpf_bench_prog_sensor_ewma"
    "zbpf/bench_fnv1a64=zbpf_bench_prog_fnv1a64"
    "zbpf/bench_map_stats=zbpf_bench_prog_map_stats"
)

add_dependencies(app bench_progs_bpf)

target_include_directories(app PRIVATE
  "${CMAKE_CURRENT_LIST_DIR}/include"
  "${CMAKE_CURRENT_BINARY_DIR}/generated"
)

target_sources(app PRIVATE
  src/main.c
  src/bench_native.c
)

target_sources_ifdef(CONFIG_ZBPF_BENCH_NATIVE_SIM_HOST_TIMING app PRIVATE
  src/native_sim_timing.c
)
