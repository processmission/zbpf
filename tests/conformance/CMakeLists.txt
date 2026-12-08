# Copyright (c) 2026 Process Mission
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

get_filename_component(ZBPF_MODULE_DIR "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
list(APPEND ZEPHYR_EXTRA_MODULES "${ZBPF_MODULE_DIR}")

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(zbpf_conformance_tests)

set(CONF_ROOT "${CMAKE_CURRENT_LIST_DIR}/third_party/bpf_conformance")
set(CONF_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated/conformance_cases.h")

if(DEFINED CONFIG_ZBPF_MAX_INSNS)
  set(CONF_MAX_INSNS "${CONFIG_ZBPF_MAX_INSNS}")
else()
  set(CONF_MAX_INSNS "256")
endif()

file(GLOB CONF_POS_DATA CONFIGURE_DEPENDS "${CONF_ROOT}/tests/*.data")
file(GLOB CONF_NEG_DATA CONFIGURE_DEPENDS "${CONF_ROOT}/negative/*.data")

add_custom_command(
  OUTPUT "${CONF_HEADER}"
  COMMAND "${PYTHON_EXECUTABLE}"
    "${ZBPF_MODULE_DIR}/tools/bpf_conformance_gen.py"
    --tests-dir "${CONF_ROOT}/tests"
    --negative-dir "${CONF_ROOT}/negative"
    --max-insns "${CONF_MAX_INSNS}"
    --output "${CONF_HEADER}"
  DEPENDS
    "${ZBPF_MODULE_DIR}/tools/bpf_conformance_gen.py"
    "${ZBPF_MODULE_DIR}/tools/zbpf_asm.py"
    ${CONF_POS_DATA}
    ${CONF_NEG_DATA}
  COMMENT "Generating .rodata RFC 9669 conformance table into ${CONF_HEADER}"
  VERBATIM
)

add_custom_target(zbpf_conformance_table DEPENDS "${CONF_HEADER}")
add_dependencies(app zbpf_conformance_table)
target_include_directories(app PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_sources(app PRIVATE src/main.c)
