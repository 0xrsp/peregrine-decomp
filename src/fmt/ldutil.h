#pragma once
// Small helpers shared by the ELF / COFF / archive loaders: warnings, bounds-checked little-endian reads from
// untrusted bytes, and byte views.
#include "fmt/image.h"
#include <string.h>

// Appends a "; "-separated warning to img->warnings (truncated when full).
void img_warn(Image* img, const char* fmt, ...);

// A bounds-checked window over untrusted bytes (a file range or a range of the laid-out image).
struct View {
    const u8* p;
    u64 n;
};

inline View view_sub(View v, u64 off, u64 len) {
    if (off > v.n || len > v.n - off) return View{ nullptr, 0 };
    return View{ v.p + off, len };
}
inline View view_from(View v, u64 off) { return off > v.n ? View{ nullptr, 0 } : View{ v.p + off, v.n - off }; }
inline bool view_ok(View v, u64 off, u64 len) { return v.p && off <= v.n && len <= v.n - off; }

template <class T> inline T view_rd(View v, u64 off) {      // 0 when out of range
    T x = 0;
    if (view_ok(v, off, sizeof(T))) memcpy(&x, v.p + off, sizeof(T));
    return x;
}
inline u8 rd_u8(View v, u64 off) { return view_rd<u8>(v, off); }
inline u16 rd_u16(View v, u64 off) { return view_rd<u16>(v, off); }
inline u32 rd_u32(View v, u64 off) { return view_rd<u32>(v, off); }
inline u64 rd_u64(View v, u64 off) { return view_rd<u64>(v, off); }

// NUL-terminated string starting at `off` inside v (at most `max` bytes), or null.
inline const char* view_str(View v, u64 off, u64 max = 65536) {
    if (!v.p || off >= v.n) return nullptr;
    const u64 avail = v.n - off < max ? v.n - off : max;
    const char* s = (const char*)v.p + off;
    return memchr(s, 0, avail) ? s : nullptr;
}

// The laid-out image as a view, and a sub-range of it.
inline View img_view(const Image* img) { return View{ img->mem, img->mem_size }; }

inline u32 ld_align_up(u32 v, u32 a) {
    if (a <= 1) return v;
    const u64 r = ((u64)v + a - 1) / a * a;
    return r > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)r;
}

// Segment name: copies up to 11 characters.
inline void seg_set_name(Segment* s, const char* name) {
    memset(s->name, 0, sizeof(s->name));
    if (!name) return;
    for (u32 i = 0; i + 1 < sizeof(s->name) && name[i]; ++i) s->name[i] = name[i];
}

// Largest address span laid out for a file of `file_size` bytes: 16x the file (zero-filled .bss included), at least
// 64 MiB, at most 2 GiB. Larger zero-filled tails are clipped with a warning: the image is allocated (and the
// analysis keeps a byte map) for the whole span, so a corrupt size must not cost gigabytes.
inline u64 ld_span_limit(u64 file_size) {
    const u64 l = file_size > (2 * GiB) / 16 ? 2 * GiB : file_size * 16;
    return l < 64 * MiB ? 64 * MiB : l;
}

// Function starts from an .eh_frame mapped at `eh_frame` (relocated objects included): the start of every live FDE
// in an executable segment is appended to *out. Returns the count. Uses the dbg/dwarf CFI parser (ld_cfi.cpp).
template <class T> struct Vec;
u32 ld_eh_frame_starts(Image* img, Rva eh_frame, u64 size, Vec<Rva>* out);

// Sorts and de-duplicates an RVA array in place; returns the new count.
u32 ld_sort_unique(Rva* v, u32 n);

// Sorts the collected object fixups by site and stores them in img->fixups (arena copy); frees the vector.
void ld_set_fixups(Image* img, Arena* arena, Vec<ObjFixup>* fixups);
