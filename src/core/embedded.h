#pragma once
// Zstd-compressed bundled data (data/sigs/*, data/typelibs/*, GUI fonts) embedded into RT_RCDATA resources at build
// time (cmake/embedded_data.cmake) so peregrine.exe and peregrine-cli.exe run standalone.
#include "core/decompress.h"

// Decompress the named RT_RCDATA resource (e.g. "PGDATA_SIG_MSVC_X64") into `out` (caller frees with dec_free).
// Returns false when the resource is not embedded in this executable or fails to decompress.
bool embedded_data_load(const char* res_name, DecBuf* out);
