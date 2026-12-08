# Copyright (c) 2026 Process Mission
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

get_filename_component(ZBPF_MODULE_DIR "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
list(APPEND ZEPHYR_EXTRA_MODULES "${ZBPF_MODULE_DIR}")

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(zbpf_shell_demo)

include("${ZBPF_MODULE_DIR}/cmake/zbpf_bpf.cmake")

set(DEMO_BPF_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated/demo_progs_bpf.h")

zbpf_compile_bpf_c(
  TARGET demo_progs_bpf
  SRC "${CMAKE_CURRENT_LIST_DIR}/bpf/demo_progs.bpf.c"
  OUT_HEADER "${DEMO_BPF_HEADER}"
  SECTIONS
    "zbpf/arith=zbpf_prog_arith"
    "zbpf/map_counter=zbpf_prog_map_counter"
    "zbpf/trace_switch=zbpf_prog_trace_switch"
)

add_dependencies(app demo_progs_bpf)
target_include_directories(app PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_sources(app PRIVATE src/main.c)
