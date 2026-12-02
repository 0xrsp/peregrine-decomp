#pragma once
// Python wrappers (docs/MANAGED.md §3.8 T1 + T2): PyInstaller CArchive + PYZ, py2exe, cx_Freeze, Nuitka onefile,
// PyOxidizer and zipapp. Each format is a container row (CT_REGISTER) in its own fmt/python/wrap_*.cpp; this header
// holds what they share: Python versions and pyc headers, a bounded `marshal` reader (TOCs, code-object constants),
// and the per-container state the manifest provider (wrap_manifest.cpp) reads back from ContainerList.user.
//
// Code members (PyInstaller 'm' / 's' entries, PYZ modules, py2exe scripts, PyOxidizer bytecode) are stored without a
// pyc header; extraction rebuilds one (16 / 12 / 8 bytes by version) so the bytes are a real .pyc that the pyc loader
// (fmt/vm, FMT_PYC) opens and that tools on disk accept.
#include "fmt/ct.h"

struct Arena;

// ---- Python versions and pyc headers ----

struct PyiVer {
    u8 major, minor;            // 0.0 = unknown
};

// Magic number (the u16 before "\r\n") of a version's final release, 0 when unknown.
u16 pyi_magic_of(PyiVer v);
// Version of a magic number (ranges of CPython's importlib table, pre-releases included). False when unknown.
bool pyi_ver_of_magic(u16 magic, PyiVer* v);
// The 4 magic bytes as they appear in a .pyc ("\x6f\x0d\x0d\x0a" for 3.10).
void pyi_magic_bytes(u16 magic, u8 out[4]);
// pyc header size: 16 (3.7+: magic, flags, mtime / hash, size), 12 (3.3-3.6), 8 (older).
u32 pyi_pyc_header_size(PyiVer v);
// Header + marshal data in the arena (mtime / size / flags zero). `magic4` = the 4 file bytes.
bool pyi_make_pyc(Arena* arena, const u8 magic4[4], PyiVer v, const u8* code, u64 n, const u8** out, u64* out_size);
// "python312.dll", "python27.dll", "libpython3.12.so", "python3.12" ... -> version (false if `s` isn't one).
bool pyi_ver_of_libname(const char* s, u32 len, PyiVer* v);
// The most frequent pythonXY.dll / libpythonX.Y name in a byte range (stub strings, import names).
bool pyi_scan_libname(const u8* d, u64 n, PyiVer* v);
// pythonXY.dll in a PE image's imports.
bool pyi_ver_of_imports(const Image* img, PyiVer* v);
// "3.12" (or "?" when unknown) into buf.
const char* pyi_ver_text(PyiVer v, char* buf, u32 cap);

// ---- marshal (CPython's serialization; read only, bounded) ----

enum PyoKind : u8 {
    PYO_NULL,                   // '0' (dict terminator, never returned as a value)
    PYO_NONE, PYO_BOOL, PYO_INT, PYO_FLOAT, PYO_COMPLEX,
    PYO_STR,                    // unicode / ascii / interned
    PYO_BYTES,                  // bytes (Python 2: str)
    PYO_TUPLE, PYO_LIST, PYO_DICT /* items = k0, v0, k1, v1 ... */, PYO_SET, PYO_FROZENSET,
    PYO_CODE,
    PYO_OTHER,                  // StopIteration, Ellipsis, slice, big ints
};

struct PyiCode;

struct PyiObj {
    u8 kind;                    // PyoKind
    u32 count;                  // items (dict: 2 * pairs)
    i64 i;                      // int / bool value (big ints: PYO_OTHER)
    const char* s; u32 len;     // str / bytes: points into the input (not NUL-terminated)
    PyiObj** items;
    PyiCode* code;
};

struct PyiCode {
    u32 argcount, flags, firstlineno;
    PyiObj* code;               // bytecode (bytes)
    PyiObj* consts;             // tuple
    PyiObj* names;              // tuple
    PyiObj* filename;
    PyiObj* name;
    PyiObj* qualname;           // 3.11+, else null
};

// Reads one object. `ver` selects the code-object layout (2.7, 3.0-3.7, 3.8-3.10, 3.11+); null on malformed input
// (depth, object count and sizes are capped). `consumed` (may be null) = bytes read.
PyiObj* pyi_marshal_read(const u8* p, u64 n, PyiVer ver, Arena* arena, u64* consumed);
// Text of a str / bytes object (false for other kinds).
bool pyi_obj_text(const PyiObj* o, const char** s, u32* len);
// NUL-terminated copy of a str / bytes object in the arena (null for other kinds).
const char* pyi_obj_cstr(const PyiObj* o, Arena* arena);

// A marshal'd list / tuple (py2exe's PYTHONSCRIPT: one code object per script) split into standalone streams: item
// `index` re-serialized with every back-reference ('r', Python 2 'R') into the rest of the stream inlined and
// renumbered, so it loads on its own. Item count via pyi_marshal_count. False on malformed input.
bool pyi_marshal_count(const u8* p, u64 n, u32* count);
bool pyi_marshal_split(const u8* p, u64 n, PyiVer ver, u32 index, Arena* arena, const u8** out, u64* out_size);

// ---- shared helpers ----

// Bytes of a zlib stream into the arena (at most cap); false on corrupt data.
bool pyi_zlib(const u8* p, u64 n, u64 cap, Arena* arena, const u8** out, u64* out_size);
// First bytes of a zlib stream (up to `cap`, for classification); returns the count (0 on failure).
u32 pyi_zlib_peek(const u8* p, u64 n, u8* out, u32 cap);
// ContainerEntryFlags for a member from its first bytes (program image, bytecode module, nested container).
u8 pyi_classify(const u8* p, u64 n);
// Package name + version from a "*.dist-info" / "*.egg-info" path component ("requests-2.31.0.dist-info/METADATA").
// False when the path has no such component.
bool pyi_dist_info(const char* path, char* name, u32 name_cap, char* version, u32 version_cap);

// ---- PYZ (PyInstaller's zlib archive of modules; wrap_pyz.cpp) ----

enum PyzTypecode : u8 { PYZ_MODULE = 0, PYZ_PKG = 1, PYZ_DATA = 2, PYZ_NSPKG = 3 };

struct PyzEntry {
    const char* name;           // dotted module name as in the TOC
    u32 offset, length;         // relative to the PYZ start
    u8 typecode;                // PyzTypecode (older archives: 0 / 1 = is-package)
};

struct PyzToc {
    u8 magic4[4];               // pyc magic of the archive's Python
    PyiVer py;                  // from the magic (0.0 unknown / modified magic)
    PyzEntry* entries; u32 count;
    bool encrypted;             // entries are IV + AES ciphertext (PyInstaller < 6 --key)
    char warnings[160];
};

// "PYZ\0" + pyc magic + TOC offset: strict header check (used on whole buffers and members).
bool pyz_detect(const u8* d, u64 n);
// Header + marshal'd TOC. False when the TOC can't be read.
bool pyz_parse(const u8* d, u64 n, Arena* arena, PyzToc* out);

// AES key of an encrypted PYZ (from the CArchive member pyimod00_crypto_key).
struct PyiKey {
    u8 key[16];
    u8 mode;                    // BcrAesMode: CTR (PyInstaller 4.0-5.x, tinyaes) or CFB8 (3.x, PyCrypto)
    char text[40];              // the key string as written by the user (display)
    bool set;
};
// Tries every string constant of the key module (header-less marshal'd code object) on the archive's first
// encrypted entry; true when one decrypts to a zlib stream.
bool pyi_find_key(const u8* code, u64 n, PyiVer ver, const u8* pyz, u64 pyz_n, const PyzToc* toc, Arena* arena, PyiKey* key);
// A PYZ with every entry decrypted (still zlib'd), same TOC: what the CArchive hands out for an encrypted PYZ.
bool pyz_repack_decrypted(const u8* pyz, u64 n, const PyzToc* toc, const PyiKey* key, Arena* arena, const u8** out,
                          u64* out_size);

// ---- state the containers keep for the manifest (ContainerList.user) ----

enum PyiWrapKind : u8 { PYW_PYINSTALLER, PYW_PYZ, PYW_PY2EXE, PYW_CX_FREEZE, PYW_NUITKA, PYW_PYOXIDIZER, PYW_ZIPAPP };

struct PyiWrapInfo {
    u8 wrap;                    // PyiWrapKind (first field of every format's user state)
    PyiVer py;                  // Python version (0.0 unknown)
    const char* py_source;      // where the version came from ("cookie", "PYZ magic", "pythonXY.dll" ...)
    char tool_version[32];      // "6.x", "5.x" ... ("" unknown)
};
