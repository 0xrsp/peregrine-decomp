#pragma once
// Python bytecode (.pyc) — public API (docs/MANAGED.md §3.8 T3). The format row (FMT_PYC, flat file / bundle
// members), the ISA row (ISA_PYC, dis-style) and the providers register themselves; this header is what other code
// needs: pyc headers and magic numbers (PyInstaller / PYZ / py2exe containers rebuild the header of their header-less
// marshal members with py_pyc_header_build), the dis text of a code object, and the per-file data behind a loaded
// module (pyc_internal.h).
//
// Python versions are u32 0xMMmm (0x030C = 3.12). Supported layouts: 2.7 and 3.0 - 3.14 (the magic table also knows
// 1.5 - 2.6 and pre-releases: those decode with the nearest supported table and a warning).
#include "core/types.h"

struct Image;
struct VmModule;

// Version of a magic number (the u16 before "\r\n"); 0 = unknown. *exact = false for an alpha / beta / rc magic or one
// of an unsupported version decoded with the nearest table.
u32 py_version_for_magic(u16 magic, bool* exact);
u16 py_magic_for_version(u32 ver);          // final-release magic of a version, 0 if unknown
u32 py_pyc_header_size(u32 ver);            // 8 (< 3.3), 12 (3.3 - 3.6), 16 (3.7+); 0 unknown
// Parses "3.12" / "312" / "python312.dll" / "libpython3.12.so" style names into 0x030C (0 when none).
u32 py_version_parse(const char* s);
// Header of a pyc written by Python `ver` with zero flags / mtime / source size; returns its size (0: unknown version or
// cap too small). Prepend it to a header-less marshal blob (PYZ / CArchive members) to get a loadable .pyc.
u32 py_pyc_header_build(u32 ver, u8* out, u32 cap);
// Same from the 4-byte magic a container stored (PYZ header, CArchive cookie): returns the header size or 0.
u32 py_pyc_header_from_magic(const u8 magic[4], u8* out, u32 cap);
// Strict check of a pyc header + the first marshal byte (a code object): accepts a prefix (>= 17 bytes).
bool py_pyc_detect(const u8* d, u64 n);

// Exact CPython `dis.Bytecode(code).dis()` text (3.13+: show_offsets=True) of code object `code` (0 = the module) of
// the pyc whose module method `method` belongs to. Returns the length written (NUL-terminated, truncated to cap).
u32 py_dis_text(const VmModule* mod, u32 method, char* out, u32 cap);
