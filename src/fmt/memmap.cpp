// Memory map editing (fmt/memmap.h). Segments are kept sorted by rva; the image memory is reallocated when a block
// extends the mapped span, and all Rva tables move when the base moves down.
#include "fmt/memmap.h"
#include "zc/arena.h"
#include "zc/file.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static constexpr u64 MAX_SPAN = 0xFFFFF000ull;

static void shift(Rva* r, u32 delta) {
    if (*r != RVA_NONE) *r += delta;
}

static void shift_all(Rva* v, u32 n, u32 delta) {
    for (u32 i = 0; i < n; ++i) shift(&v[i], delta);
}

// Every Rva the Image holds moves up by `delta` (the base moved down by the same amount).
static void shift_image(Image* img, u32 delta) {
    shift(&img->entry, delta);
    shift(&img->security_cookie, delta);
    if (img->guard_check_slot) img->guard_check_slot += delta;
    if (img->guard_dispatch_slot) img->guard_dispatch_slot += delta;
    if (img->guard_xfg_check_slot) img->guard_xfg_check_slot += delta;
    if (img->guard_xfg_dispatch_slot) img->guard_xfg_dispatch_slot += delta;
    for (u32 i = 0; i < img->seg_count; ++i) img->segs[i].rva += delta;
    for (u32 i = 0; i < img->import_count; ++i) shift(&img->imports[i].iat, delta);
    for (u32 i = 0; i < img->export_count; ++i) shift(&img->exports[i].rva, delta);
    for (u32 i = 0; i < img->rtfunc_count; ++i) {
        RtFunc* f = &img->rtfuncs[i];
        shift(&f->begin, delta);
        shift(&f->end, delta);
        shift(&f->unwind, delta);
        shift(&f->root, delta);
    }
    shift_all(img->relocs, img->reloc_count, delta);
    shift_all(img->tls_callbacks, img->tls_count, delta);
    shift_all(img->guard_funcs, img->guard_count, delta);
    shift_all(img->seh_handlers, img->seh_count, delta);
    for (u32 i = 0; i < img->sym_count; ++i) shift(&img->syms[i].rva, delta);
    shift_all(img->func_starts, img->func_start_count, delta);
}

static bool insert_segment(Image* img, Arena* arena, const Segment& s) {
    Segment* segs = arena_push_array<Segment>(arena, (u64)img->seg_count + 1);
    if (!segs) return false;
    u32 at = 0;
    while (at < img->seg_count && img->segs[at].rva < s.rva) ++at;
    if (at) memcpy(segs, img->segs, (size_t)at * sizeof(Segment));
    segs[at] = s;
    if (img->seg_count > at) memcpy(segs + at + 1, img->segs + at, (size_t)(img->seg_count - at) * sizeof(Segment));
    img->segs = segs;
    img->seg_count++;
    return true;
}

bool memmap_add_block(Image* img, Arena* arena, u64 va, u32 size, const u8* data, u32 data_size, u32 flags,
                      const char* name, char* err, u32 err_cap) {
    if (!size) { snprintf(err, err_cap, "empty block"); return false; }
    if (va + size < va) { snprintf(err, err_cap, "block wraps the address space"); return false; }
    if (data_size > size) data_size = size;
    for (u32 i = 0; i < img->seg_count; ++i) {
        const u64 lo = img->base + img->segs[i].rva, hi = lo + img->segs[i].vsize;
        if (va < hi && va + size > lo) {
            snprintf(err, err_cap, "0x%llX..0x%llX overlaps segment %s", (unsigned long long)va,
                     (unsigned long long)(va + size), img->segs[i].name);
            return false;
        }
    }
    const bool empty = !img->mem;
    const u64 lo = empty || va < img->base ? va : img->base;
    const u64 old_hi = empty ? va : img->base + img->mem_size;
    const u64 hi = va + size > old_hi ? va + size : old_hi;
    const u64 span = (hi - lo + 0xFFF) & ~0xFFFull;
    if (span > MAX_SPAN) { snprintf(err, err_cap, "the mapped span would exceed 4 GiB"); return false; }
    const u32 delta = empty ? 0 : (u32)(img->base - lo);
    if (span != img->mem_size || delta) {
        u8* mem = (u8*)VirtualAlloc(nullptr, span, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!mem) { snprintf(err, err_cap, "out of memory for a 0x%llX byte image", (unsigned long long)span); return false; }
        if (img->mem) {
            memcpy(mem + delta, img->mem, img->mem_size);
            VirtualFree(img->mem, 0, MEM_RELEASE);
        }
        img->mem = mem;
        img->mem_size = (u32)span;
    }
    if (delta) shift_image(img, delta);
    img->base = lo;
    Segment s = {};
    s.rva = (Rva)(va - lo);
    s.vsize = size;
    s.file_size = data_size;
    s.flags = flags;
    strncpy_s(s.name, name ? name : "block", _TRUNCATE);
    if (data && data_size) memcpy(img->mem + s.rva, data, data_size);
    else data_size = 0;
    // A block inside the old span (e.g. over unmapped header bytes) would otherwise show what was there.
    memset(img->mem + s.rva + data_size, 0, size - data_size);
    if (!insert_segment(img, arena, s)) { snprintf(err, err_cap, "out of memory"); return false; }
    return true;
}

bool memmap_add_file(Image* img, Arena* arena, u64 va, const wchar_t* path, u64 file_off, u32 size, u32 flags,
                     const char* name, char* err, u32 err_cap) {
    MappedFile f = {};
    if (!file_map(&f, path)) { snprintf(err, err_cap, "can't open the file (error %lu)", GetLastError()); return false; }
    bool ok = false;
    if (file_off > f.size) {
        snprintf(err, err_cap, "offset 0x%llX is past the end of the file", (unsigned long long)file_off);
    } else {
        u64 n = size ? size : f.size - file_off;
        if (n > f.size - file_off) n = f.size - file_off;
        if (n > MAX_SPAN) snprintf(err, err_cap, "block too large");
        else if (!n) snprintf(err, err_cap, "nothing to map");
        else ok = memmap_add_block(img, arena, va, size ? size : (u32)n, f.data + file_off, (u32)n, flags, name, err, err_cap);
    }
    file_unmap(&f);
    return ok;
}

bool memmap_split(Image* img, Arena* arena, u64 va, const char* name, char* err, u32 err_cap) {
    if (va < img->base || va - img->base >= img->mem_size) { snprintf(err, err_cap, "address outside the image"); return false; }
    const Rva cut = (Rva)(va - img->base);
    for (u32 i = 0; i < img->seg_count; ++i) {
        Segment* s = &img->segs[i];
        if (cut <= s->rva || cut - s->rva >= s->vsize) continue;
        const u32 first = cut - s->rva;
        Segment hi = *s;
        hi.rva = cut;
        hi.vsize = s->vsize - first;
        hi.file_off = s->file_off + (s->file_size > first ? first : s->file_size);
        hi.file_size = s->file_size > first ? s->file_size - first : 0;
        if (name) strncpy_s(hi.name, name, _TRUNCATE);
        s->vsize = first;
        if (s->file_size > first) s->file_size = first;
        if (!insert_segment(img, arena, hi)) { snprintf(err, err_cap, "out of memory"); return false; }
        return true;
    }
    snprintf(err, err_cap, "no segment to split at 0x%llX", (unsigned long long)va);
    return false;
}

bool memmap_rebase(Image* img, u64 new_base, char* err, u32 err_cap) {
    if (new_base + img->mem_size < new_base) { snprintf(err, err_cap, "base + image size wraps the address space"); return false; }
    img->base = new_base;
    return true;
}

bool memmap_set_flags(Image* img, u32 seg, u32 flags) {
    if (seg >= img->seg_count) return false;
    img->segs[seg].flags = flags;
    return true;
}

bool memmap_rename(Image* img, u32 seg, const char* name) {
    if (seg >= img->seg_count || !name) return false;
    strncpy_s(img->segs[seg].name, name, _TRUNCATE);
    return true;
}

bool memmap_remove(Image* img, u32 seg) {
    if (seg >= img->seg_count) return false;
    const Segment s = img->segs[seg];
    if ((u64)s.rva + s.vsize <= img->mem_size) memset(img->mem + s.rva, 0, s.vsize);
    memmove(img->segs + seg, img->segs + seg + 1, (size_t)(img->seg_count - seg - 1) * sizeof(Segment));
    img->seg_count--;
    if (img->entry != RVA_NONE && img->entry >= s.rva && img->entry - s.rva < s.vsize) img->entry = RVA_NONE;
    return true;
}
