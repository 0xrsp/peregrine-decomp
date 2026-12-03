# Compress bundled data/sigs/* and data/typelibs/* with Zstd (level 19) into OUT_DIR for RT_RCDATA embedding.
# Skips files whose .zst is already newer than the source so incremental builds take only a few milliseconds
# without pulling the offline `typelibs` generator target into normal builds.
file(MAKE_DIRECTORY "${OUT_DIR}")

set(_entries
    "PGDATA_SIG_MSVC_X64|data/sigs/msvc_x64.pgsig"
    "PGDATA_SIG_MSVC_X86|data/sigs/msvc_x86.pgsig"
    "PGDATA_SIG_NATIVEAOT_X64|data/sigs/runtime/nativeaot_x64.pgsig"
    "PGDATA_TL_WIN32_X64|data/typelibs/win32-x64.pgtypes"
    "PGDATA_TL_WIN32_X86|data/typelibs/win32-x86.pgtypes"
    "PGDATA_TL_UCRT_X64|data/typelibs/ucrt-x64.pgtypes"
    "PGDATA_TL_UCRT_X86|data/typelibs/ucrt-x86.pgtypes"
    "PGDATA_TL_POSIX_X64|data/typelibs/posix-x64.pgtypes"
    "PGDATA_TL_POSIX_X86|data/typelibs/posix-x86.pgtypes"
    "PGDATA_TL_UEFI_X64|data/typelibs/uefi-x64.pgtypes"
    "PGDATA_TL_DARWIN_X64|data/typelibs/darwin-x64.pgtypes"
)

foreach(_entry ${_entries})
    string(REPLACE "|" ";" _parts "${_entry}")
    list(GET _parts 0 _res)
    list(GET _parts 1 _rel)
    set(_src "${ROOT}/${_rel}")
    set(_out "${OUT_DIR}/${_res}.zst")
    set(_need FALSE)
    if(NOT EXISTS "${_out}")
        set(_need TRUE)
    elseif("${_src}" IS_NEWER_THAN "${_out}")
        set(_need TRUE)
    endif()
    if(_need)
        message(STATUS "Packing ${_rel} -> ${_res}.zst")
        set(_tmp "${_out}.tmp")
        file(ARCHIVE_CREATE
            OUTPUT "${_tmp}"
            PATHS "${_src}"
            FORMAT raw
            COMPRESSION Zstd
            COMPRESSION_LEVEL 19)
        file(RENAME "${_tmp}" "${_out}")
    endif()
endforeach()
