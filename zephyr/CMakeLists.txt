# Copyright (c) 2026 Process Mission
# SPDX-License-Identifier: Apache-2.0

if(CONFIG_ZBPF)
  zephyr_library_named(zbpf)

  zephyr_include_directories(
    ${CMAKE_CURRENT_LIST_DIR}/../include
  )

  zephyr_library_include_directories(
    ${CMAKE_CURRENT_LIST_DIR}/../src/core
  )

  zephyr_library_sources(
    ${CMAKE_CURRENT_LIST_DIR}/../src/core/zbpf_mem.c
    ${CMAKE_CURRENT_LIST_DIR}/../src/core/zbpf_verifier.c
    ${CMAKE_CURRENT_LIST_DIR}/../src/core/zbpf_interp.c
    ${CMAKE_CURRENT_LIST_DIR}/../src/core/zbpf_vm.c
    ${CMAKE_CURRENT_LIST_DIR}/../src/maps/zbpf_map.c
    ${CMAKE_CURRENT_LIST_DIR}/../src/hooks/zbpf_hook.c
  )

  zephyr_library_sources_ifdef(
    CONFIG_ZBPF_SHELL
    ${CMAKE_CURRENT_LIST_DIR}/../src/shell/zbpf_shell.c
  )
endif()
