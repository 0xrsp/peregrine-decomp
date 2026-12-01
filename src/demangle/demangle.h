#pragma once
// Symbol demanglers: MSVC C++ (`?...`, `.?AV...` type descriptor names), x86 C decorations (`_f@8`, `@f@8`, `f@@8`),
// Itanium C++ (`_Z...`, Mach-O `__Z...`, blocks, clone suffixes, `__imp_` prefix), Rust legacy (`_ZN...17h<hash>E`)
// and Rust v0 (`_R...`). Output follows llvm-undname / llvm-cxxfilt (the test ground truth, tests/test_demangle.cpp).
//
// Every input is untrusted: parsing is bounded (recursion depth, node count, output size, work steps) and never
// crashes or hangs. Scratch memory is a per-thread arena that is reset on every call (no heap churn); call
// demangle_thread_release() before a worker thread exits to give it back.
#include "core/types.h"

enum DemangleKind : u8 {
    DEM_NONE,           // not a mangled name we know
    DEM_MSVC,           // ?name@@... and .?AV... (RTTI type descriptor names)
    DEM_MSVC_C,         // x86 C decorations: _name@N (stdcall), @name@N (fastcall), name@@N (vectorcall)
    DEM_ITANIUM,        // _Z / __Z / ___Z (blocks)
    DEM_RUST_LEGACY,    // _ZN...17h<16 hex>E
    DEM_RUST_V0,        // _R...
};

enum : u32 {
    DEM_NAME_ONLY = 1u << 0,    // just the qualified name: no parameters, return / variable type, calling convention,
                                // access or storage class, Rust hash (for listing labels and name indexes)
    DEM_TRUNCATE  = 1u << 1,    // when the output doesn't fit, return the start of it ending in "..." instead of failing
};

// Which scheme `name` uses (cheap prefix / shape check; doesn't validate the whole name).
DemangleKind demangle_kind(const char* name);
const char* demangle_kind_name(DemangleKind k);

// Demangles `mangled` into `out` (always NUL-terminated when cap > 0). Returns false if the name isn't mangled, is
// malformed, or the result doesn't fit `cap` (unless DEM_TRUNCATE); `out` then holds an empty string.
bool demangle(const char* mangled, char* out, u32 cap, u32 flags = 0);

// Same with an explicit length (the name need not be NUL-terminated).
bool demangle_n(const char* mangled, u32 len, char* out, u32 cap, u32 flags = 0);

// Frees the calling thread's scratch arena (it is re-created on the next call).
void demangle_thread_release();
