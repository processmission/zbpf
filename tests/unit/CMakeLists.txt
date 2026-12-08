# Copyright (c) 2026 Process Mission
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

get_filename_component(ZBPF_MODULE_DIR "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
list(APPEND ZEPHYR_EXTRA_MODULES "${ZBPF_MODULE_DIR}")

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(zbpf_unit_tests)

include("${ZBPF_MODULE_DIR}/cmake/zbpf_bpf.cmake")

set(UNIT_BPF_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated/unit_progs_bpf.h")

zbpf_compile_bpf_c(
  TARGET unit_progs_bpf
  SRC "${CMAKE_CURRENT_LIST_DIR}/bpf/unit_progs.bpf.c"
  OUT_HEADER "${UNIT_BPF_HEADER}"
  SECTIONS
    "zbpf/test_ctx_math=zbpf_unit_ctx_math"
    "zbpf/test_map_ops=zbpf_unit_map_ops"
)

add_dependencies(app unit_progs_bpf)
target_include_directories(app PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_sources(app PRIVATE src/main.c)
