# Coverage-guided libFuzzer + AddressSanitizer harnesses (PG_FUZZ=ON, `fuzz` preset).
# Automatically included by CMakeLists.txt; no-op when PG_FUZZ is OFF.
option(PG_FUZZ "Build with AddressSanitizer + libFuzzer harnesses" OFF)
if(NOT PG_FUZZ)
    return()
endif()

get_filename_component(PG_FUZZ_LLVM_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
file(GLOB PG_FUZZ_RT_DIRS "${PG_FUZZ_LLVM_BIN}/../lib/clang/*/lib/windows")
if(NOT PG_FUZZ_RT_DIRS)
    message(FATAL_ERROR "PG_FUZZ: could not locate clang sanitizer runtime dir under ${PG_FUZZ_LLVM_BIN}/../lib/clang/*/lib/windows")
endif()
list(GET PG_FUZZ_RT_DIRS 0 PG_FUZZ_RT_DIR)

set(PG_ASAN_DLL       "${PG_FUZZ_RT_DIR}/clang_rt.asan_dynamic-x86_64.dll")
set(PG_ASAN_LIB       "${PG_FUZZ_RT_DIR}/clang_rt.asan_dynamic-x86_64.lib")
set(PG_ASAN_THUNK_LIB "${PG_FUZZ_RT_DIR}/clang_rt.asan_static_runtime_thunk-x86_64.lib")
set(PG_FUZZER_LIB     "${PG_FUZZ_RT_DIR}/clang_rt.fuzzer-x86_64.lib")

foreach(_rt "${PG_ASAN_DLL}" "${PG_ASAN_LIB}" "${PG_ASAN_THUNK_LIB}" "${PG_FUZZER_LIB}")
    if(NOT EXISTS "${_rt}")
        message(FATAL_ERROR "PG_FUZZ: missing sanitizer runtime file: ${_rt}")
    endif()
endforeach()

# Copy the dynamic ASan runtime DLL next to executables once (avoids parallel POST_BUILD races).
add_custom_command(OUTPUT "${CMAKE_BINARY_DIR}/clang_rt.asan_dynamic-x86_64.dll"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${PG_ASAN_DLL}" "${CMAKE_BINARY_DIR}/clang_rt.asan_dynamic-x86_64.dll"
    DEPENDS "${PG_ASAN_DLL}"
    COMMENT "Copy clang_rt.asan_dynamic-x86_64.dll" VERBATIM)
add_custom_target(pg_fuzz_asan_dll DEPENDS "${CMAKE_BINARY_DIR}/clang_rt.asan_dynamic-x86_64.dll")

# Deferred so lzma and zstd (defined in later cmake/*.cmake files) already exist.
function(pg_fuzz_configure_sanitizers asan_lib asan_thunk_lib)
    # Instrument peregrine_core with 8-bit libFuzzer edge coverage + ASan + CodeView debug info.
    target_compile_options(peregrine_core PRIVATE -fsanitize=fuzzer-no-link,address /Z7)
    target_link_libraries(peregrine_core INTERFACE "${asan_lib}")
    target_link_options(peregrine_core INTERFACE
        "/INCLUDE:__asan_seh_interceptor"
        "/WHOLEARCHIVE:${asan_thunk_lib}"
        /DEBUG /INCREMENTAL:NO)
    add_dependencies(peregrine_core pg_fuzz_asan_dll)

    # ASan-instrument vendored decoders too (without fuzzer coverage overhead).
    foreach(_dep zydis lzma zstd)
        if(TARGET ${_dep})
            target_compile_options(${_dep} PRIVATE -fsanitize=address /Z7)
        endif()
    endforeach()
endfunction()
cmake_language(DEFER CALL pg_fuzz_configure_sanitizers "${PG_ASAN_LIB}" "${PG_ASAN_THUNK_LIB}")

file(GLOB PG_FUZZ_SRCS CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/fuzz/fuzz_*.cpp")
set(PG_FUZZ_TARGETS "")
foreach(_src ${PG_FUZZ_SRCS})
    get_filename_component(_tgt "${_src}" NAME_WE)
    add_executable(${_tgt} "${_src}")
    target_link_libraries(${_tgt} PRIVATE peregrine_core pg_flags pg_warnings)
    target_compile_options(${_tgt} PRIVATE -fsanitize=fuzzer,address /Z7)
    target_link_options(${_tgt} PRIVATE "/WHOLEARCHIVE:${PG_FUZZER_LIB}" /MANIFEST:NO /STACK:8388608)
    add_dependencies(${_tgt} pg_fuzz_asan_dll)
    list(APPEND PG_FUZZ_TARGETS ${_tgt})
endforeach()

# Umbrella target: `cmake --build --preset fuzz --target fuzzers -- -j 6`
add_custom_target(fuzzers DEPENDS pg_fuzz_asan_dll ${PG_FUZZ_TARGETS})
