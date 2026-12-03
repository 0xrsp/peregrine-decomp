#pragma once
// Dynamic loader and driver for vendored TinyCC (libtcc) DLLs used as the zero-dependency C compiler fallback.
// Four target DLLs live next to the executable: pg_tcc_x64_pe.dll, pg_tcc_x86_pe.dll, pg_tcc_x64_elf.dll,
// pg_tcc_x86_elf.dll. Each compiles a C source string into a relocatable COFF .obj or ELF .o buffer.
#include "core/vec.h"
#include "fmt/image.h"

// True when the matching TinyCC DLL for (arch, format) can be located / loaded.
bool tcc_available(Arch arch, Format format);

// Compiles C `source` for (arch, format) into a relocatable object file (COFF .obj for PE, ELF .o for ELF).
// `out_obj` receives the object file bytes. On error returns false and writes diagnostics to `err`.
bool tcc_compile_to_obj(Arch arch, Format format, const char* source, Vec<u8>* out_obj, char* err, u32 err_cap);
