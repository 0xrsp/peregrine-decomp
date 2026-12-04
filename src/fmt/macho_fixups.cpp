// Mach-O fixups (DESIGN.md §6.10): dyld info rebase / bind opcode streams, LC_DYLD_CHAINED_FIXUPS chains, the
// indirect symbol table (stubs, lazy / non-lazy pointers), classic LC_DYSYMTAB relocations and MH_OBJECT section
// relocations. Rebases become Image.relocs pointer sites, binds become Import records (slot + dylib + name).
#include "fmt/macho_internal.h"
#include "fmt/ldutil.h"
#include <stdio.h>
#include <stdlib.h>

// Per stream: bounds the work (and the tables) on hostile opcode loops; far above real binaries.
static constexpr u64 MAX_REBASES = 1u << 22;
static constexpr u64 MAX_BINDS = 1u << 20;
static constexpr u32 MAX_CHAINED_SEGS = 1024;

// Rva of `seg_index` (in load-command order, __PAGEZERO included) + offset, or RVA_NONE.
static Rva seg_offset_rva(const MachoLoader* L, u64 seg_index, u64 offset) {
    if (seg_index >= L->mi->seg_count) return RVA_NONE;
    const MachoSegment* s = &L->mi->segs[seg_index];
    if (!s->mapped || offset >= s->vmsize) return RVA_NONE;
    return va_rva(L, s->vmaddr + offset);
}

// ---- dyld info opcodes ----

static void rebase_stream(MachoLoader* L, const u8* p, const u8* end) {
    u64 seg = 0, off = 0, done = 0;
    bool ok = true, bad = false;
    const u64 ptr = L->ptr;
    auto emit = [&](void) {
        const Rva r = seg_offset_rva(L, seg, off);
        if (r == RVA_NONE || !in_mem(L->img, r, ptr)) bad = true;
        else vec_push(&L->relocs, r);
        off += ptr;
        ++done;
    };
    while (p < end && ok && done < MAX_REBASES) {
        const u8 b = *p++;
        const u8 op = b & 0xF0, imm = b & 0x0F;
        switch (op) {
            case 0x00: p = end; break;                                       // DONE
            case 0x10: break;                                                // SET_TYPE_IMM
            case 0x20: seg = imm; off = read_uleb(&p, end, &ok); break;      // SET_SEGMENT_AND_OFFSET_ULEB
            case 0x30: off += read_uleb(&p, end, &ok); break;                // ADD_ADDR_ULEB
            case 0x40: off += imm * ptr; break;                              // ADD_ADDR_IMM_SCALED
            case 0x50: for (u32 i = 0; i < imm; ++i) emit(); break;          // DO_REBASE_IMM_TIMES
            case 0x60: {                                                     // DO_REBASE_ULEB_TIMES
                const u64 n = read_uleb(&p, end, &ok);
                for (u64 i = 0; i < n && done < MAX_REBASES && !bad; ++i) emit();
                break;
            }
            case 0x70: emit(); off += read_uleb(&p, end, &ok); break;        // DO_REBASE_ADD_ADDR_ULEB
            case 0x80: {                                                     // DO_REBASE_ULEB_TIMES_SKIPPING_ULEB
                const u64 n = read_uleb(&p, end, &ok), skip = read_uleb(&p, end, &ok);
                for (u64 i = 0; i < n && done < MAX_REBASES && !bad; ++i) { emit(); off += skip; }
                break;
            }
            default: ok = false; break;
        }
        if (bad) break;
    }
    if (!ok || bad) mwarn(L->img, "bad rebase opcodes");
}

namespace {
struct ThreadedBind {
    const char* name;
    i32 ord;
    u8 type;
};
}  // namespace

// `lazy`: entries are separated by DONE opcodes and the stream continues.
static void bind_stream(MachoLoader* L, const u8* p, const u8* end, bool lazy, bool weak) {
    u64 seg = 0, off = 0, done = 0;
    i64 ord = 0;
    const char* name = nullptr;
    bool ok = true, bad = false, threaded_mode = false;
    Vec<ThreadedBind> threaded = {};
    const u64 ptr = L->ptr;
    u8 type = 1;
    auto emit = [&](void) {
        if (threaded_mode) {
            if (threaded.count < MAX_BINDS) vec_push(&threaded, ThreadedBind{ name, (i32)ord, type });
            ++done;
            return;
        }
        const Rva r = seg_offset_rva(L, seg, off);
        if (r == RVA_NONE) bad = true;
        else if (name && type == 1) {
            bool exists = false;
            if (weak) {
                for (u32 k = 0; k < L->imports.count; ++k)
                    if (L->imports.data[k].iat == r) { exists = true; break; }
            }
            if (!exists) add_import(L, r, name, weak && !ord ? "" : dylib_name(L, (i32)ord));
        }
        off += ptr;
        ++done;
    };
    while (p < end && ok && done < MAX_BINDS) {
        const u8 b = *p++;
        const u8 op = b & 0xF0, imm = b & 0x0F;
        switch (op) {
            case 0x00: if (!lazy) p = end; break;                            // DONE
            case 0x10: ord = imm; break;                                     // SET_DYLIB_ORDINAL_IMM
            case 0x20: ord = (i64)read_uleb(&p, end, &ok); break;            // SET_DYLIB_ORDINAL_ULEB
            case 0x30: ord = imm ? (i64)(i8)(0xF0 | imm) : 0; break;         // SET_DYLIB_SPECIAL_IMM
            case 0x40: {                                                     // SET_SYMBOL_TRAILING_FLAGS_IMM
                const u8* nul = (const u8*)memchr(p, 0, (size_t)(end - p));
                if (!nul) { ok = false; break; }
                name = (const char*)p;
                p = nul + 1;
                break;
            }
            case 0x50: type = imm; break;                                    // SET_TYPE_IMM
            case 0x60: read_sleb(&p, end, &ok); break;                       // SET_ADDEND_SLEB
            case 0x70: seg = imm; off = read_uleb(&p, end, &ok); break;      // SET_SEGMENT_AND_OFFSET_ULEB
            case 0x80: off += read_uleb(&p, end, &ok); break;                // ADD_ADDR_ULEB
            case 0x90: emit(); break;                                        // DO_BIND
            case 0xA0: emit(); off += read_uleb(&p, end, &ok); break;        // DO_BIND_ADD_ADDR_ULEB
            case 0xB0: emit(); off += imm * ptr; break;                      // DO_BIND_ADD_ADDR_IMM_SCALED
            case 0xC0: {                                                     // DO_BIND_ULEB_TIMES_SKIPPING_ULEB
                const u64 n = read_uleb(&p, end, &ok), skip = read_uleb(&p, end, &ok);
                for (u64 i = 0; i < n && done < MAX_BINDS && !bad; ++i) { emit(); off += skip; }
                break;
            }
            case 0xD0: {                                                     // BIND_OPCODE_THREADED (arm64e)
                if (imm == 0x00) {                                           // SET_BIND_ORDINAL_TABLE_SIZE_ULEB
                    (void)read_uleb(&p, end, &ok);
                    threaded.count = 0;
                    threaded_mode = true;
                } else if (imm == 0x01) {                                    // APPLY
                    u64 cur_off = off;
                    for (u64 step = 0; step < MAX_REBASES && done < MAX_BINDS; ++step, ++done) {
                        const Rva r = seg_offset_rva(L, seg, cur_off);
                        if (r == RVA_NONE || !in_mem(L->img, r, 8)) { bad = true; break; }
                        const u64 v = rd64(L->img->mem + r);
                        const bool auth = (v >> 63) != 0;
                        const bool is_bind = ((v >> 62) & 1u) != 0;
                        const u32 next = (u32)(v >> 51) & 0x7FFu;
                        if (is_bind) {
                            const u32 idx = (u32)(v & 0xFFFFu);
                            if (idx < threaded.count && threaded.data[idx].name) {
                                const ThreadedBind& tb = threaded.data[idx];
                                if (tb.type == 1) add_import(L, r, tb.name, weak && !tb.ord ? "" : dylib_name(L, tb.ord));
                            } else {
                                bad = true;
                            }
                            put_ptr(L, r, 0);
                        } else {
                            const u64 val = auth ? (L->mi->header_vmaddr + (v & 0xFFFFFFFFull))
                                                 : ((((v >> 43) & 0xFFull) << 56) | (v & 0x7FFFFFFFFFFull));
                            put_ptr(L, r, val);
                            vec_push(&L->relocs, r);
                        }
                        if (!next) break;
                        cur_off += (u64)next * 8;
                    }
                } else {
                    ok = false;
                }
                break;
            }
            default: ok = false; break;
        }
        if (bad) break;
    }
    vec_free(&threaded);
    if (!ok || bad) mwarn(L->img, "bad %sbind opcodes", lazy ? "lazy " : weak ? "weak " : "");
}

void macho_dyld_info(MachoLoader* L) {
    const u32* di = L->dyld_info;
    if (di[1]) rebase_stream(L, L->d + di[0], L->d + di[0] + di[1]);
    if (di[3]) bind_stream(L, L->d + di[2], L->d + di[2] + di[3], false, false);
    if (di[5]) bind_stream(L, L->d + di[4], L->d + di[4] + di[5], false, true);
    if (di[7]) bind_stream(L, L->d + di[6], L->d + di[6] + di[7], true, false);
}

// ---- chained fixups ----

enum : u16 {
    PTR_ARM64E = 1, PTR_64 = 2, PTR_32 = 3, PTR_32_CACHE = 4, PTR_32_FIRMWARE = 5, PTR_64_OFFSET = 6,
    PTR_ARM64E_USERLAND = 7, PTR_64_KERNEL_CACHE = 8, PTR_ARM64E_USERLAND24 = 9, PTR_ARM64E_SHARED_CACHE = 10,
    PTR_X86_64_KERNEL_CACHE = 11, PTR_ARM64E_FIRMWARE = 12,
};

namespace {
struct ChainedImport {
    const char* name;
    i32 ordinal;
};
}  // namespace

// Decodes the fixup at `r`; writes the rebased pointer (or 0 for binds) and returns the stride count to the
// next fixup (0 = end of chain).
static u32 chained_one(MachoLoader* L, Rva r, u16 fmt, u32 max_valid, const ChainedImport* imps, u32 nimp, bool* bad) {
    Image* img = L->img;
    const u64 hdr = L->mi->header_vmaddr;
    if (fmt == PTR_ARM64E || fmt == PTR_ARM64E_USERLAND || fmt == PTR_ARM64E_USERLAND24 || fmt == PTR_ARM64E_FIRMWARE) {
        const u64 v = rd64(img->mem + r);
        const bool auth = (v >> 63) != 0;
        const bool is_bind = ((v >> 62) & 1u) != 0;
        const u32 next = (u32)(v >> 51) & 0x7FFu;
        if (is_bind) {
            const u32 ord = (u32)(v & (fmt == PTR_ARM64E_USERLAND24 ? 0xFFFFFFu : 0xFFFFu));
            if (ord < nimp && L->imports.count < MAX_BINDS) add_import(L, r, imps[ord].name, dylib_name(L, imps[ord].ordinal));
            else *bad = true;
            put_ptr(L, r, 0);
        } else {
            if (auth) {
                put_ptr(L, r, hdr + (v & 0xFFFFFFFFull));
            } else {
                const u64 target = v & 0x7FFFFFFFFFFull, high8 = (v >> 43) & 0xFFull;
                const bool offset_from_hdr = fmt == PTR_ARM64E_USERLAND || fmt == PTR_ARM64E_USERLAND24;
                put_ptr(L, r, (high8 << 56) | (offset_from_hdr ? (hdr + target) : target));
            }
            vec_push(&L->relocs, r);
        }
        return next;
    }
    if (fmt == PTR_ARM64E_SHARED_CACHE) {
        const u64 v = rd64(img->mem + r);
        const bool auth = (v >> 63) != 0;
        const u32 next = (u32)(v >> 52) & 0x7FFu;
        const u64 runtime_off = v & 0x3FFFFFFFFull;
        const u64 high8 = auth ? 0 : ((v >> 34) & 0xFFull);
        put_ptr(L, r, (high8 << 56) | (hdr + runtime_off));
        vec_push(&L->relocs, r);
        return next;
    }
    if (fmt == PTR_64 || fmt == PTR_64_OFFSET) {
        const u64 v = rd64(img->mem + r);
        const u32 next = (u32)(v >> 51) & 0xFFF;
        if (v >> 63) {
            const u32 ord = (u32)(v & 0xFFFFFF);
            if (ord < nimp && L->imports.count < MAX_BINDS) add_import(L, r, imps[ord].name, dylib_name(L, imps[ord].ordinal));
            else *bad = true;
            put_ptr(L, r, 0);
        } else {
            const u64 target = v & 0xFFFFFFFFFull, high8 = (v >> 36) & 0xFF;
            put_ptr(L, r, (high8 << 56) | (fmt == PTR_64 ? target : hdr + target));
            vec_push(&L->relocs, r);
        }
        return next;
    }
    if (fmt == PTR_64_KERNEL_CACHE || fmt == PTR_X86_64_KERNEL_CACHE) {
        const u64 v = rd64(img->mem + r);
        put_ptr(L, r, hdr + (v & 0x3FFFFFFF));
        vec_push(&L->relocs, r);
        return (u32)(v >> 51) & 0xFFF;
    }
    const u32 v = rd32(img->mem + r);
    if (fmt == PTR_32) {
        const u32 next = (v >> 26) & 0x1F;
        if (v >> 31) {
            const u32 ord = v & 0xFFFFF;
            if (ord < nimp && L->imports.count < MAX_BINDS) add_import(L, r, imps[ord].name, dylib_name(L, imps[ord].ordinal));
            else *bad = true;
            put_ptr(L, r, 0);
        } else {
            const u32 target = v & 0x3FFFFFF;
            if (target > max_valid) {               // not a pointer: a small value biased past max_valid_pointer
                put_ptr(L, r, target - (0x04000000u + max_valid) / 2);
            } else {
                put_ptr(L, r, target);
                vec_push(&L->relocs, r);
            }
        }
        return next;
    }
    if (fmt == PTR_32_CACHE) {
        put_ptr(L, r, v & 0x3FFFFFFF);
        vec_push(&L->relocs, r);
        return (v >> 30) & 3;
    }
    if (fmt == PTR_32_FIRMWARE) {
        put_ptr(L, r, v & 0x3FFFFFF);
        vec_push(&L->relocs, r);
        return (v >> 26) & 0x3F;
    }
    *bad = true;
    return 0;
}

static u32 chain_stride(u16 fmt) {
    if (fmt == PTR_X86_64_KERNEL_CACHE) return 1;
    if (fmt == PTR_ARM64E || fmt == PTR_ARM64E_USERLAND || fmt == PTR_ARM64E_USERLAND24 || fmt == PTR_ARM64E_SHARED_CACHE) return 8;
    return 4;
}

static bool chained_format_ok(u16 fmt, bool is64) {
    if (is64) return fmt == PTR_64 || fmt == PTR_64_OFFSET || fmt == PTR_64_KERNEL_CACHE || fmt == PTR_X86_64_KERNEL_CACHE ||
                     fmt == PTR_ARM64E || fmt == PTR_ARM64E_USERLAND || fmt == PTR_ARM64E_USERLAND24 ||
                     fmt == PTR_ARM64E_SHARED_CACHE || fmt == PTR_ARM64E_FIRMWARE;
    return fmt == PTR_32 || fmt == PTR_32_CACHE || fmt == PTR_32_FIRMWARE;
}

static void walk_chain(MachoLoader* L, u64 vmoff, u16 fmt, u32 max_valid, u32 limit, const ChainedImport* imps,
                       u32 nimp, bool* bad, u64* steps) {
    const u32 stride = chain_stride(fmt);
    const u32 psize = L->is64 && fmt != PTR_32 && fmt != PTR_32_CACHE && fmt != PTR_32_FIRMWARE ? 8 : 4;
    for (u32 n = 0; n < limit; ++n) {
        if (*steps >= MAX_REBASES) { *bad = true; return; }
        ++*steps;
        const Rva r = hdr_rva(L, vmoff);
        if (r == RVA_NONE || !in_mem(L->img, r, psize)) { *bad = true; return; }
        const u32 next = chained_one(L, r, fmt, max_valid, imps, nimp, bad);
        if (!next) return;
        vmoff += (u64)next * stride;
    }
    *bad = true;    // chain longer than its page
}

void macho_chained_fixups(MachoLoader* L) {
    const u8* f = L->d + L->chained_off;
    const u32 size = L->chained_size;
    if (size < 28) { mwarn(L->img, "chained fixups header truncated"); return; }
    const u32 starts_off = rd32(f + 4), imports_off = rd32(f + 8), symbols_off = rd32(f + 12);
    u32 imports_count = rd32(f + 16);
    const u32 imports_format = rd32(f + 20), symbols_format = rd32(f + 24);
    if (rd32(f) != 0) mwarn(L->img, "unknown chained fixups version %u", rd32(f));
    // Imports table.
    const u32 isz = imports_format == 1 ? 4 : imports_format == 2 ? 8 : imports_format == 3 ? 16 : 0;
    if (!isz) { mwarn(L->img, "unknown chained imports format %u", imports_format); imports_count = 0; }
    if (imports_off > size || (isz && imports_count > (size - imports_off) / isz)) {
        mwarn(L->img, "chained imports table outside its blob");
        imports_count = 0;
    }
    if (symbols_format != 0) { mwarn(L->img, "compressed chained import names are not supported"); imports_count = 0; }
    ChainedImport* imps = imports_count ? (ChainedImport*)calloc(imports_count, sizeof(ChainedImport)) : nullptr;
    if (!imps) imports_count = 0;
    for (u32 i = 0; i < imports_count; ++i) {
        const u8* e = f + imports_off + (u64)i * isz;
        u32 name_off;
        if (imports_format == 3) {
            const u64 v = rd64(e);
            imps[i].ordinal = (i32)(i16)(u16)(v & 0xFFFF);
            name_off = (u32)(v >> 32);
        } else {
            const u32 v = rd32(e);
            imps[i].ordinal = (i32)(i8)(u8)(v & 0xFF);
            name_off = v >> 9;
        }
        const u64 at = (u64)symbols_off + name_off;
        if (at < size && memchr(f + at, 0, size - at)) imps[i].name = (const char*)f + at;
    }
    // Starts: per segment, per page.
    bool bad = false;
    if (starts_off > size || size - starts_off < 4) { mwarn(L->img, "chained starts outside their blob"); free(imps); return; }
    const u8* si = f + starts_off;
    u32 seg_count = rd32(si);
    if (seg_count > (size - starts_off - 4) / 4) { bad = true; seg_count = (size - starts_off - 4) / 4; }
    if (seg_count > MAX_CHAINED_SEGS) { bad = true; seg_count = MAX_CHAINED_SEGS; }
    u32 seen_so[MAX_CHAINED_SEGS];
    u32 seen_count = 0;
    u64 steps = 0, page_scans = 0;
    for (u32 s = 0; s < seg_count && steps < MAX_REBASES && page_scans < MAX_REBASES; ++s) {
        const u32 so = rd32(si + 4 + s * 4);
        if (!so) continue;
        bool dup = false;
        for (u32 k = 0; k < seen_count; ++k) if (seen_so[k] == so) { dup = true; break; }
        if (dup) { bad = true; continue; }
        seen_so[seen_count++] = so;
        const u64 at = (u64)starts_off + so;
        if (at + 22 > size) { bad = true; continue; }
        const u8* ss = f + at;
        const u16 page_size = rd16(ss + 4), fmt = rd16(ss + 6);
        const u64 seg_off = rd64(ss + 8);
        const u32 max_valid = rd32(ss + 16);
        u32 page_count = rd16(ss + 20);
        if (!L->mi->chained_format) L->mi->chained_format = fmt;
        if (!chained_format_ok(fmt, L->is64)) { mwarn(L->img, "unsupported chained pointer format %u", fmt); continue; }
        if (!page_size) { bad = true; continue; }
        if (page_count > (size - at - 22) / 2) { bad = true; page_count = (u32)((size - at - 22) / 2); }
        const u32 limit = page_size / chain_stride(fmt) + 1;
        for (u32 pg = 0; pg < page_count && steps < MAX_REBASES && page_scans < MAX_REBASES; ++pg, ++page_scans) {
            const u16 start = rd16(ss + 22 + pg * 2);
            if (start == 0xFFFF) continue;                          // DYLD_CHAINED_PTR_START_NONE
            const u64 page_base = seg_off + (u64)pg * page_size;
            if (start & 0x8000) {                                    // START_MULTI (32-bit formats): list of chain starts
                u32 idx = start & 0x7FFF;
                for (u32 guard = 0; guard < 256 && steps < MAX_REBASES; ++guard, ++idx) {
                    if (at + 22 + (u64)idx * 2 + 2 > size) { bad = true; break; }
                    const u16 cs = rd16(ss + 22 + idx * 2);
                    walk_chain(L, page_base + (cs & 0x7FFF), fmt, max_valid, limit, imps, imports_count, &bad, &steps);
                    if (cs & 0x8000) break;                          // START_LAST
                }
            } else {
                walk_chain(L, page_base + start, fmt, max_valid, limit, imps, imports_count, &bad, &steps);
            }
        }
    }
    if (steps >= MAX_REBASES || page_scans >= MAX_REBASES) bad = true;
    if (bad) mwarn(L->img, "bad chained fixups");
    free(imps);
}

// ---- indirect symbol table: stubs and symbol pointers ----

static bool has_slot(const Rva* sorted, u32 n, Rva r) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (sorted[mid] < r) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && sorted[lo] == r;
}

static int cmp_rva(const void* a, const void* b) {
    const Rva x = *(const Rva*)a, y = *(const Rva*)b;
    return x < y ? -1 : x > y;
}

void macho_indirect(MachoLoader* L) {
    if (!L->nindirect) return;
    const MachoInfo* mi = L->mi;
    const bool obj = mi->filetype == MH_OBJECT;
    // Slots already named by bind info / chained fixups keep that name (it carries the dylib).
    const u32 nb = L->imports.count;
    Rva* bound = (Rva*)malloc((size_t)(nb ? nb : 1) * sizeof(Rva));
    if (!bound) return;
    for (u32 i = 0; i < nb; ++i) bound[i] = L->imports.data[i].iat;
    qsort(bound, nb, sizeof(Rva), cmp_rva);
    u64 total = 0;
    for (u32 si = 0; si < mi->sect_count && total < MAX_REBASES; ++si) {
        const MachoSection* s = &mi->sects[si];
        if (s->rva == RVA_NONE) continue;
        const u32 type = s->flags & S_TYPE_MASK;
        u32 stride;
        if (type == S_SYMBOL_STUBS) stride = s->reserved2;
        else if (type == S_NON_LAZY_SYMBOL_POINTERS || type == S_LAZY_SYMBOL_POINTERS || type == S_LAZY_DYLIB_SYMBOL_POINTERS ||
                 type == S_THREAD_LOCAL_VARIABLE_POINTERS) stride = L->ptr;
        else continue;
        if (!stride) { mwarn(L->img, "symbol stubs %s without a stub size", s->sectname); continue; }
        const u64 n = s->size / stride;
        for (u64 k = 0; k < n && total < MAX_REBASES; ++k, ++total) {
            const u64 idx = (u64)s->reserved1 + k;
            if (idx >= L->nindirect) { mwarn(L->img, "%s: indirect symbol index past the table", s->sectname); break; }
            const u32 symi = rd32(L->d + L->indirectoff + idx * 4);
            if (symi & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
            NList nl;
            if (!nlist_at(L, symi, &nl)) continue;
            const char* raw = strtab_name(L, nl.strx);
            if (!raw || !raw[0]) continue;
            const Rva at = s->rva + (Rva)(k * stride);
            if (type == S_SYMBOL_STUBS) {                // stub: a thunk function named after its target
                add_sym(L, at, raw, ISYM_FUNC, 0, true);
                continue;
            }
            const bool undef = (nl.type & N_TYPE) == N_UNDF;
            if (undef && !has_slot(bound, nb, at)) {
                add_import(L, at, raw, obj ? "" : dylib_name(L, (i32)(i8)(u8)(nl.desc >> 8)));
            } else if (!undef && obj && (nl.type & N_TYPE) == N_SECT) {
                put_ptr(L, at, nl.value);                // objects: the linker fills the pointer
                vec_push(&L->relocs, at);
            }
        }
    }
    if (total >= MAX_REBASES) mwarn(L->img, "indirect symbols truncated at %llu", (unsigned long long)MAX_REBASES);
    free(bound);
}

// ---- classic relocations (linked images without dyld info: old i386 binaries, kexts) ----

void macho_classic_relocs(MachoLoader* L) {
    const MachoInfo* mi = L->mi;
    // r_address origin: the first writable segment on x86-64, the first segment on i386 (dyld's relocBase).
    u64 base = !L->is64 && mi->seg_count ? mi->segs[0].vmaddr : 0;
    for (u32 i = 0; i < mi->seg_count && L->is64; ++i)
        if (mi->segs[i].initprot & 2) { base = mi->segs[i].vmaddr; break; }
    if (L->nlocrel && in_slice(L, L->locreloff, (u64)L->nlocrel * 8)) {
        const u32 lim = L->nlocrel < MAX_REBASES ? L->nlocrel : (u32)MAX_REBASES;
        for (u32 i = 0; i < lim; ++i) {
            const u8* r = L->d + L->locreloff + (u64)i * 8;
            u32 addr = rd32(r);
            const u32 info = rd32(r + 4);
            if (addr & 0x80000000u) {                    // scattered relocation
                const bool pcrel = ((addr >> 30) & 1) != 0;
                const u8 type = (u8)((addr >> 24) & 0xF);
                if (type == 2 || type == 4 || type == 5) { ++i; continue; }   // SECTDIFF / PB_LA_PTR / LOCAL_SECTDIFF (+ PAIR)
                if (pcrel || type == 1) continue;        // pcrel / PAIR
                addr &= 0xFFFFFF;
            } else if ((info >> 24) & 1) {
                continue;                                // pcrel
            }
            const Rva site = va_rva(L, base + addr);
            if (site != RVA_NONE && in_mem(L->img, site, L->ptr)) vec_push(&L->relocs, site);
        }
    }
    if (L->nextrel && in_slice(L, L->extreloff, (u64)L->nextrel * 8)) {
        const u32 lim = L->nextrel < MAX_BINDS ? L->nextrel : (u32)MAX_BINDS;
        for (u32 i = 0; i < lim; ++i) {
            const u8* r = L->d + L->extreloff + (u64)i * 8;
            const u32 addr = rd32(r);
            if (addr & 0x80000000u) continue;            // scattered: not a plain external symbol pointer
            const u32 info = rd32(r + 4);
            if ((info >> 24) & 1) continue;              // pcrel
            NList nl;
            if (!nlist_at(L, info & 0xFFFFFF, &nl)) continue;
            const Rva site = va_rva(L, base + addr);
            if (site != RVA_NONE)
                add_import(L, site, strtab_name(L, nl.strx), dylib_name(L, (i32)(i8)(u8)(nl.desc >> 8)));
        }
    }
}

// ---- MH_OBJECT relocations ----

namespace {
struct Reloc {
    u32 addr;                    // offset in the section (r_address)
    u32 symnum;                  // symbol index (extern) or section ordinal
    u8 pcrel, length, ext, type;
    bool scattered;
};
}  // namespace

static bool read_reloc(const MachoLoader* L, const MachoSection* s, u32 i, Reloc* out) {
    const u8* r = L->d + s->reloff + (u64)i * 8;
    const u32 a = rd32(r), info = rd32(r + 4);
    *out = {};
    if (!L->is64 && (a & 0x80000000u)) {                 // i386 scattered relocation
        out->scattered = true;
        out->addr = a & 0xFFFFFF;
        out->type = (a >> 24) & 0xF;
        out->length = (a >> 28) & 3;
        out->pcrel = (a >> 30) & 1;
        return true;
    }
    out->addr = a;
    out->symnum = info & 0xFFFFFF;
    out->pcrel = (info >> 24) & 1;
    out->length = (info >> 25) & 3;
    out->ext = (info >> 27) & 1;
    out->type = (info >> 28) & 0xF;
    return true;
}

static bool sect_relocs_ok(const MachoLoader* L, const MachoSection* s) {
    return s->nreloc && s->rva != RVA_NONE && !(s->flags & S_ATTR_DEBUG) && in_slice(L, s->reloff, (u64)s->nreloc * 8);
}

enum { X86_64_UNSIGNED = 0, X86_64_SIGNED = 1, X86_64_BRANCH = 2, X86_64_GOT_LOAD = 3, X86_64_GOT = 4,
       X86_64_SUBTRACTOR = 5, X86_64_TLV = 9 };
enum { ARM64_UNSIGNED = 0, ARM64_SUBTRACTOR = 1, ARM64_BRANCH26 = 2, ARM64_PAGE21 = 3, ARM64_PAGEOFF12 = 4,
       ARM64_GOT_LOAD_PAGE21 = 5, ARM64_GOT_LOAD_PAGEOFF12 = 6, ARM64_POINTER_TO_GOT = 7,
       ARM64_TLVP_LOAD_PAGE21 = 8, ARM64_TLVP_LOAD_PAGEOFF12 = 9, ARM64_ADDEND = 10 };
enum { ARM_VANILLA = 0, ARM_PAIR = 1, ARM_SECTDIFF = 2, ARM_LOCAL_SECTDIFF = 3, ARM_PB_LA_PTR = 4,
       ARM_BR24 = 5, THUMB_BR22 = 6, ARM_HALF = 8, ARM_HALF_SECTDIFF = 9 };
enum { GENERIC_VANILLA = 0, GENERIC_PAIR = 1, GENERIC_SECTDIFF = 2, GENERIC_LOCAL_SECTDIFF = 4 };
static constexpr u16 MACHO_ARM_THUMB_DEF = 0x0008;

u32 macho_object_slots(MachoLoader* L) {
    const MachoInfo* mi = L->mi;
    if (mi->filetype != MH_OBJECT || !L->nsyms) return 0;
    L->sym_slot = (u32*)malloc((size_t)L->nsyms * sizeof(u32));
    if (!L->sym_slot) return 0;
    memset(L->sym_slot, 0xFF, (size_t)L->nsyms * sizeof(u32));
    u32 count = 0;
    u64 scanned = 0;
    for (u32 si = 0; si < mi->sect_count && scanned < MAX_REBASES; ++si) {
        const MachoSection* s = &mi->sects[si];
        if (!s->nreloc || (s->flags & S_ATTR_DEBUG) || !in_slice(L, s->reloff, (u64)s->nreloc * 8)) continue;
        for (u32 i = 0; i < s->nreloc && scanned < MAX_REBASES; ++i, ++scanned) {
            Reloc r;
            read_reloc(L, s, i, &r);
            if (r.scattered || !r.ext || r.symnum >= L->nsyms || L->sym_slot[r.symnum] != RVA_NONE) continue;
            if (L->img->arch == ARCH_ARM64 && r.type == ARM64_ADDEND) continue;
            NList nl;
            nlist_at(L, r.symnum, &nl);
            const bool undef = (nl.type & N_TYPE) == N_UNDF;
            bool got = false;
            if (L->img->arch == ARCH_X64) got = r.type == X86_64_GOT_LOAD || r.type == X86_64_GOT;
            else if (L->img->arch == ARCH_ARM64)
                got = r.type == ARM64_GOT_LOAD_PAGE21 || r.type == ARM64_GOT_LOAD_PAGEOFF12 || r.type == ARM64_POINTER_TO_GOT;
            if (undef || got) L->sym_slot[r.symnum] = count++;
        }
    }
    return count;
}

// Address the relocation's symbol resolves to (VA), for extern relocations.
static bool extern_target(const MachoLoader* L, u32 symnum, bool via_got, u64* va) {
    if (symnum >= L->nsyms) return false;
    NList nl;
    nlist_at(L, symnum, &nl);
    const u32 slot = L->sym_slot ? L->sym_slot[symnum] : RVA_NONE;
    if (via_got || (nl.type & N_TYPE) == N_UNDF) {
        if (slot == RVA_NONE) return false;
        *va = L->img->base + slot;
        return true;
    }
    *va = nl.value;
    return true;
}

static void patch(MachoLoader* L, Rva site, u32 length, u64 value) {
    if (length == 3) { if (in_mem(L->img, site, 8)) memcpy(L->img->mem + site, &value, 8); }
    else if (length == 2) { const u32 v = (u32)value; if (in_mem(L->img, site, 4)) memcpy(L->img->mem + site, &v, 4); }
    else if (length == 1) { const u16 v = (u16)value; if (in_mem(L->img, site, 2)) memcpy(L->img->mem + site, &v, 2); }
    else if (in_mem(L->img, site, 1)) L->img->mem[site] = (u8)value;
}

static u64 field(const MachoLoader* L, Rva site, u32 length) {
    const u32 n = 1u << length;
    if (!in_mem(L->img, site, n)) return 0;
    u64 v = 0;
    memcpy(&v, L->img->mem + site, n);
    if (n < 8 && (v >> (n * 8 - 1)) & 1) v |= ~0ull << (n * 8);       // sign-extend
    return v;
}

static u32 arm64_pageoff_shift(u32 insn) {
    if ((insn & 0x1F000000u) == 0x11000000u) return 0;          // ADD/SUB immediate
    if ((insn & 0x3B000000u) == 0x39000000u) {                  // LDR/STR unsigned offset
        const u32 size = (insn >> 30) & 3u;
        const u32 is_simd = (insn >> 26) & 1u;
        const u32 opc = (insn >> 22) & 3u;
        if (is_simd && size == 0 && (opc & 2u)) return 4;       // 128-bit Q
        return size;
    }
    return 0;
}

// Objects keep the addresses their sections have in the file, so only extern relocations (whose field holds
// just the addend on x86-64, or the value relative to address 0 on i386) need patching. Non-extern absolute
// pointers become pointer sites as they are.
void macho_object_relocs(MachoLoader* L) {
    const MachoInfo* mi = L->mi;
    Image* img = L->img;
    u32 bad = 0;
    Vec<ObjFixup> fixups = {};
    auto fix = [&](Rva site, u32 length, u64 target, bool pcrel) {
        const Rva t = target >= img->base && target - img->base < img->mem_size ? (Rva)(target - img->base) : RVA_NONE;
        vec_push(&fixups, ObjFixup{ site, t, (u8)(1u << length), (u8)pcrel });
    };
    auto fill_got = [&](u32 symnum) {
        if (L->sym_slot && symnum < L->nsyms) {
            NList nl;
            nlist_at(L, symnum, &nl);
            if ((nl.type & N_TYPE) != N_UNDF) {
                const Rva slot = L->sym_slot[symnum];
                put_ptr(L, slot, nl.value);
                vec_push(&L->relocs, slot);
            }
        }
    };
    u64 total = 0;
    for (u32 si = 0; si < mi->sect_count && total < MAX_REBASES; ++si) {
        const MachoSection* s = &mi->sects[si];
        if (!sect_relocs_ok(L, s)) continue;
        i64 pending_addend = 0;
        Rva addend_site = RVA_NONE;
        for (u32 i = 0; i < s->nreloc && total < MAX_REBASES; ++i, ++total) {
            Reloc r;
            read_reloc(L, s, i, &r);
            if (r.addr >= s->size) { ++bad; continue; }
            const Rva site = s->rva + r.addr;
            const u64 P = img->base + site;
            if (img->arch == ARCH_ARM64) {
                if (r.type == ARM64_ADDEND) {
                    pending_addend = (i64)((i32)(r.symnum << 8) >> 8);
                    addend_site = site;
                    continue;
                }
                const i64 addend = addend_site == site ? pending_addend : 0;
                addend_site = RVA_NONE;
                if (r.type == ARM64_TLVP_LOAD_PAGE21 || r.type == ARM64_TLVP_LOAD_PAGEOFF12) continue;
                if (r.type == ARM64_SUBTRACTOR) {
                    if (i + 1 >= s->nreloc) { ++bad; break; }
                    Reloc a;
                    read_reloc(L, s, ++i, &a);
                    u64 sa = 0, sb = 0;
                    if (r.ext && !extern_target(L, r.symnum, false, &sb)) { ++bad; continue; }
                    if (a.ext && !extern_target(L, a.symnum, false, &sa)) { ++bad; continue; }
                    if (r.ext || a.ext) patch(L, site, r.length, field(L, site, r.length) + sa - sb);
                    fix(site, r.length, 0, false);
                    continue;
                }
                if (!r.ext) {
                    if (r.type == ARM64_UNSIGNED && r.length == 3 && in_mem(img, site, 8)) vec_push(&L->relocs, site);
                    fix(site, r.length, 0, r.pcrel);
                    continue;
                }
                const bool got = r.type == ARM64_GOT_LOAD_PAGE21 || r.type == ARM64_GOT_LOAD_PAGEOFF12 || r.type == ARM64_POINTER_TO_GOT;
                u64 S;
                if (!extern_target(L, r.symnum, got, &S)) { ++bad; continue; }
                if (got) fill_got(r.symnum);
                const u64 SA = S + (u64)addend;
                switch (r.type) {
                    case ARM64_UNSIGNED: {
                        const u64 A = field(L, site, r.length);
                        patch(L, site, r.length, S + A);
                        if (r.length == 3) vec_push(&L->relocs, site);
                        fix(site, r.length, S, false);
                        break;
                    }
                    case ARM64_BRANCH26:
                        if (in_mem(img, site, 4)) {
                            u32 insn = rd32(img->mem + site);
                            const u32 imm26 = (u32)((SA - P) >> 2) & 0x03FFFFFFu;
                            insn = (insn & ~0x03FFFFFFu) | imm26;
                            patch(L, site, 2, insn);
                        }
                        fix(site, 2, S, true);
                        break;
                    case ARM64_PAGE21:
                    case ARM64_GOT_LOAD_PAGE21:
                        if (in_mem(img, site, 4)) {
                            u32 insn = rd32(img->mem + site);
                            const u64 target = got ? S : SA;
                            const u32 imm = (u32)((i64)((target & ~0xFFFull) - (P & ~0xFFFull)) >> 12);
                            insn = (insn & ~0x60FFFFE0u) | ((imm & 3u) << 29) | (((imm >> 2) & 0x7FFFFu) << 5);
                            patch(L, site, 2, insn);
                        }
                        fix(site, 2, got ? 0 : S, true);
                        break;
                    case ARM64_PAGEOFF12:
                    case ARM64_GOT_LOAD_PAGEOFF12:
                        if (in_mem(img, site, 4)) {
                            u32 insn = rd32(img->mem + site);
                            const u64 target = got ? S : SA;
                            const u32 shift = got ? 3u : arm64_pageoff_shift(insn);
                            const u32 imm12 = (((u32)target & 0xFFFu) >> shift) & 0xFFFu;
                            insn = (insn & ~(0xFFFu << 10)) | (imm12 << 10);
                            patch(L, site, 2, insn);
                        }
                        fix(site, 2, got ? 0 : S, false);
                        break;
                    case ARM64_POINTER_TO_GOT:
                        if (r.pcrel) {
                            patch(L, site, 2, S - P);
                            fix(site, 2, 0, true);
                        } else {
                            patch(L, site, r.length, S);
                            if (r.length == 3) vec_push(&L->relocs, site);
                            fix(site, r.length, 0, false);
                        }
                        break;
                    default: break;
                }
                continue;
            }
            if (L->is64) {
                if (r.type == X86_64_SUBTRACTOR) {           // pair: SUBTRACTOR (B) + UNSIGNED (A): A - B + addend
                    if (i + 1 >= s->nreloc) { ++bad; break; }
                    Reloc a;
                    read_reloc(L, s, ++i, &a);
                    u64 sa = 0, sb = 0;
                    if (r.ext && !extern_target(L, r.symnum, false, &sb)) { ++bad; continue; }
                    if (a.ext && !extern_target(L, a.symnum, false, &sa)) { ++bad; continue; }
                    if (r.ext || a.ext) patch(L, site, r.length, field(L, site, r.length) + sa - sb);
                    fix(site, r.length, 0, false);
                    continue;
                }
                if (!r.ext) {
                    if (r.type == X86_64_UNSIGNED && r.length == 3 && in_mem(img, site, 8)) vec_push(&L->relocs, site);
                    fix(site, r.length, 0, r.pcrel);
                    continue;
                }
                const bool got = r.type == X86_64_GOT_LOAD || r.type == X86_64_GOT;
                u64 S;
                if (!extern_target(L, r.symnum, got, &S)) { ++bad; continue; }
                if (got) fill_got(r.symnum);
                const u64 A = field(L, site, r.length);
                fix(site, r.length, got ? 0 : S, r.pcrel);
                if (r.pcrel) patch(L, site, r.length, S + A - (P + (1u << r.length)));
                else {
                    patch(L, site, r.length, S + A);
                    if (r.type == X86_64_UNSIGNED && r.length == 3) vec_push(&L->relocs, site);
                }
            } else if (img->arch == ARCH_ARM32) {
                if (r.scattered) {
                    fix(site, r.length, 0, r.pcrel);
                    if (r.type == ARM_SECTDIFF || r.type == ARM_LOCAL_SECTDIFF || r.type == ARM_PB_LA_PTR ||
                        r.type == ARM_HALF || r.type == ARM_HALF_SECTDIFF) ++i;
                    else if (r.type == ARM_VANILLA && !r.pcrel && r.length == 2 && in_mem(img, site, 4)) vec_push(&L->relocs, site);
                    continue;
                }
                if (r.type == ARM_HALF || r.type == ARM_HALF_SECTDIFF) { ++i; continue; }
                if (!r.ext) {
                    if (r.type == ARM_VANILLA && !r.pcrel && r.length == 2 && in_mem(img, site, 4)) vec_push(&L->relocs, site);
                    fix(site, r.length, 0, r.pcrel);
                    continue;
                }
                u64 S;
                if (!extern_target(L, r.symnum, false, &S)) { ++bad; continue; }
                NList nl = {};
                nlist_at(L, r.symnum, &nl);
                const bool thumb_target = ((nl.desc & MACHO_ARM_THUMB_DEF) != 0) || ((S & 1u) != 0);
                const u64 S_clean = S & ~1ull;
                if (r.type == ARM_VANILLA) {
                    fix(site, r.length, S_clean, r.pcrel);
                    patch(L, site, r.length, field(L, site, r.length) + (thumb_target ? (S_clean | 1u) : S_clean));
                    if (!r.pcrel && r.length == 2) vec_push(&L->relocs, site);
                } else if (r.type == ARM_BR24 && in_mem(img, site, 4)) {
                    u32 insn = rd32(img->mem + site);
                    const i64 A = (i64)((i32)((insn & 0x00FFFFFFu) << 8) >> 6);
                    const i64 delta = (i64)(S_clean + (u64)A) - (i64)P;
                    if (thumb_target && (insn & 0x0F000000u) == 0x0B000000u) {
                        const u32 h = ((u32)delta >> 1) & 1u;
                        insn = 0xFA000000u | (h << 24) | (((u32)delta >> 2) & 0x00FFFFFFu);
                    } else {
                        insn = (insn & 0xFF000000u) | (((u32)delta >> 2) & 0x00FFFFFFu);
                    }
                    patch(L, site, 2, insn);
                    fix(site, 2, S_clean, true);
                } else if (r.type == THUMB_BR22 && in_mem(img, site, 4)) {
                    u16 hw1 = rd16(img->mem + site), hw2 = rd16(img->mem + site + 2);
                    const u32 sb = (hw1 >> 10) & 1u;
                    const u32 j1 = (hw2 >> 13) & 1u, j2 = (hw2 >> 11) & 1u;
                    const u32 i1 = (~(j1 ^ sb)) & 1u, i2 = (~(j2 ^ sb)) & 1u;
                    const u32 imm25 = (sb << 24) | (i1 << 23) | (i2 << 22) | (((u32)hw1 & 0x3FFu) << 12) | (((u32)hw2 & 0x7FFu) << 1);
                    const i64 A = (i64)((i32)(imm25 << 7) >> 7);
                    i64 delta;
                    if (!thumb_target) {
                        delta = (i64)(S_clean + (u64)A + 4) - (i64)((P + 4) & ~3ull);
                        hw2 &= ~0x1001u;
                    } else {
                        delta = (i64)(S_clean + (u64)A) - (i64)P;
                        hw2 |= 0x1000u;
                    }
                    const u32 u = (u32)delta;
                    const u32 ns = (u >> 24) & 1u, ni1 = (u >> 23) & 1u, ni2 = (u >> 22) & 1u;
                    const u32 nj1 = (~ni1 ^ ns) & 1u, nj2 = (~ni2 ^ ns) & 1u;
                    hw1 = (u16)((hw1 & 0xF800u) | (ns << 10) | ((u >> 12) & 0x3FFu));
                    hw2 = (u16)((hw2 & 0xD000u) | (nj1 << 13) | (nj2 << 11) | ((u >> 1) & 0x7FFu));
                    if (!thumb_target) hw2 &= ~1u;
                    patch(L, site, 1, hw1);
                    patch(L, site + 2, 1, hw2);
                    fix(site, 2, S_clean, true);
                }
            } else {
                if (r.scattered) {
                    fix(site, r.length, 0, r.pcrel);
                    if (r.type == GENERIC_SECTDIFF || r.type == GENERIC_LOCAL_SECTDIFF) ++i;   // skip the PAIR
                    else if (r.type == GENERIC_VANILLA && !r.pcrel && r.length == 2 && in_mem(img, site, 4)) vec_push(&L->relocs, site);
                    continue;
                }
                if (r.type != GENERIC_VANILLA) continue;
                if (!r.ext) {
                    if (!r.pcrel && r.length == 2 && in_mem(img, site, 4)) vec_push(&L->relocs, site);
                    fix(site, r.length, 0, r.pcrel);
                    continue;
                }
                u64 S;
                if (!extern_target(L, r.symnum, false, &S)) { ++bad; continue; }
                fix(site, r.length, S, r.pcrel);
                patch(L, site, r.length, field(L, site, r.length) + S);
                if (!r.pcrel && r.length == 2) vec_push(&L->relocs, site);
            }
        }
    }
    if (total >= MAX_REBASES) mwarn(img, "object relocations truncated at %llu", (unsigned long long)MAX_REBASES);
    if (bad) mwarn(img, "%u bad relocations", bad);
    ld_set_fixups(img, L->arena, &fixups);
}
