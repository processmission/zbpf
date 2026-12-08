# Copyright (c) 2026 Process Mission
# SPDX-License-Identifier: Apache-2.0

function(zbpf_find_bpf_clang OUT_VAR)
  if(DEFINED ZBPF_BPF_CLANG AND EXISTS "${ZBPF_BPF_CLANG}")
    set(${OUT_VAR} "${ZBPF_BPF_CLANG}" PARENT_SCOPE)
    return()
  endif()

  set(_candidates
    "/opt/homebrew/opt/llvm/bin/clang"
    "/usr/local/opt/llvm/bin/clang"
  )
  foreach(_name IN ITEMS clang clang-22 clang-21 clang-20 clang-19 clang-18 clang-17)
    find_program(_path_clang NAMES "${_name}" NO_CACHE)
    if(_path_clang)
      list(APPEND _candidates "${_path_clang}")
    endif()
  endforeach()

  foreach(_cand IN LISTS _candidates)
    if(EXISTS "${_cand}")
      execute_process(
        COMMAND "${_cand}" --print-targets
        OUTPUT_VARIABLE _targets
        ERROR_QUIET
        RESULT_VARIABLE _rc
      )
      if(_rc EQUAL 0 AND _targets MATCHES "bpfel")
        set(${OUT_VAR} "${_cand}" PARENT_SCOPE)
        return()
      endif()
    endif()
  endforeach()

  message(FATAL_ERROR
    "No clang binary with 'bpfel' target found. Set -DZBPF_BPF_CLANG=/path/to/clang."
  )
endfunction()

function(zbpf_compile_bpf_c)
  cmake_parse_arguments(ARG "" "TARGET;SRC;OUT_HEADER;MCPU"
    "SECTIONS;INCLUDES;DEPENDS" ${ARGN})

  if(NOT ARG_MCPU)
    set(ARG_MCPU "v3")
  endif()

  get_filename_component(_zbpf_root "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/.." ABSOLUTE)
  zbpf_find_bpf_clang(_bpf_clang)

  set(_obj_file "${CMAKE_CURRENT_BINARY_DIR}/${ARG_TARGET}.bpf.o")
  set(_section_args "")
  foreach(_sec IN LISTS ARG_SECTIONS)
    list(APPEND _section_args "--section" "${_sec}")
  endforeach()

  set(_include_args "-I${_zbpf_root}/include")
  foreach(_inc IN LISTS ARG_INCLUDES)
    list(APPEND _include_args "-I${_inc}")
  endforeach()

  add_custom_command(
    OUTPUT "${_obj_file}"
    COMMAND "${_bpf_clang}"
      --target=bpfel
      -O2
      -mcpu=${ARG_MCPU}
      -ffreestanding
      -fno-jump-tables
      -Wall
      -Wextra
      ${_include_args}
      -c "${ARG_SRC}"
      -o "${_obj_file}"
    DEPENDS
      "${ARG_SRC}"
      "${_zbpf_root}/include/zbpf/bpf_helpers.h"
      ${ARG_DEPENDS}
    COMMENT "Compiling eBPF C source ${ARG_SRC} with ${_bpf_clang} (-mcpu=${ARG_MCPU})"
    VERBATIM
  )

  add_custom_command(
    OUTPUT "${ARG_OUT_HEADER}"
    COMMAND "${PYTHON_EXECUTABLE}"
      "${_zbpf_root}/tools/bpf_elf2c.py"
      --input "${_obj_file}"
      --output "${ARG_OUT_HEADER}"
      ${_section_args}
    DEPENDS "${_obj_file}" "${_zbpf_root}/tools/bpf_elf2c.py"
    COMMENT "Extracting verified EM_BPF bytecode into ${ARG_OUT_HEADER}"
    VERBATIM
  )

  add_custom_target("${ARG_TARGET}" DEPENDS "${ARG_OUT_HEADER}")
endfunction()
