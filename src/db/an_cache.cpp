// Analysis tables <-> one self-contained blob (db/an_cache.h). Each table is described by a row below: where its
// array and count live in Analysis, the record size and the offsets of its string fields. Strings are written to a
// pool and stored as offsets; everything else is POD copied as is.
#include "db/an_cache.h"
#include "analysis/crypto.h"
#include "analysis/apihash.h"
#include "analysis/dynimport.h"
#include "analysis/lowlevel.h"
#include "analysis/objc.h"
#include "analysis_build_id.h"
#include "core/jobs.h"
#include "core/lz4.h"
#include "core/timer.h"
#include "db/db.h"
#include "db/store.h"
#include "fmt/il2cpp/il2.h"
#include "sig/sig.h"
#include "analysis/aot.h"
#include <windows.h>
#include <atomic>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Adding a table or a field to Analysis (or changing a record) must update the rows below: these asserts fail
// until it is done. Bump CACHE_VERSION when the meaning of a stored field changes without its size changing.
static_assert(sizeof(Analysis) == 800, "Analysis changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(Insn) == 16, "Insn changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(Block) == 28, "Block changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(Edge) == 12, "Edge changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(Func) == 40, "Func changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(Xref) == 12, "Xref changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(StrLit) == 12, "StrLit changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(ObjcSend) == 24, "ObjcSend changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(SigHit) == 40, "SigHit changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(SegRun) == 12, "SegRun changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(IsaRange) == 12, "IsaRange changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(CryptoHit) == 40, "CryptoHit changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(SyscallSite) == 24, "SyscallSite changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(OverlapInsn) == 16, "OverlapInsn changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(DynImport) == 64, "DynImport changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(SwitchTable) == 32, "SwitchTable changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(EhFunc) == 60, "EhFunc changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(EhScope) == 28, "EhScope changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(EhTry) == 20, "EhTry changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(EhCatch) == 20, "EhCatch changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(EhUnwind) == 8, "EhUnwind changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(EhIpState) == 8, "EhIpState changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(EhFunclet) == 12, "EhFunclet changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(EhCallSite) == 24, "EhCallSite changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(RttiClass) == 40, "RttiClass changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(RttiBase) == 24, "RttiBase changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(Vtable) == 40, "Vtable changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(Frame) == 32, "Frame changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(FrameSlot) == 8, "FrameSlot changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(MetaLabel) == 16, "MetaLabel changed: update the table rows in db/an_cache.cpp");
static_assert(sizeof(AnalysisStats) == 232, "AnalysisStats changed: update the table rows in db/an_cache.cpp");

namespace {

constexpr u32 CACHE_VERSION = 8;          // 2: Func.isa (docs/MANAGED.md); 3-6: more run-time imports / libraries; 7: chunked LZ4; 8: Analysis.isa_runs
constexpr u32 CACHE_FLAG_LZ4 = 1u << 0;
constexpr u32 CACHE_LZ4_MIN = (u32)(16 * KiB);
constexpr u32 CACHE_LZ4_CHUNK = (u32)(1 * MiB);
constexpr u32 CACHE_LZ4_MIN_CHUNK = 4096;
constexpr u32 CACHE_LZ4_MAX_CHUNK = (u32)(16 * MiB);
constexpr u64 ARENA_RESERVE = 64 * GiB;
const char CACHE_MAGIC[8] = { 'P', 'G', 'A', 'N', 'C', '\r', '\n', 0x1A };

enum CountKind : u8 {
    CNT_FIELD,          // a u32 count field owned by this table
    CNT_SHARED,         // a u32 count field owned by an earlier table (xrefs_by_from: xref_count, frames: func_count)
    CNT_MEM,            // the image size (byte map)
    CNT_INLINE,         // one struct stored inline in Analysis (stats)
};

struct TableRow {
    u32 id;
    u32 elem;
    u32 arr_off;        // offset of the array pointer (CNT_INLINE: of the struct)
    u32 count_off;
    u8 count_kind;
    u8 nstr;
    u16 str_off[3];     // string fields inside a record
};

#define ROW(id, arr, cnt, kind, T) { id, sizeof(T), (u32)offsetof(Analysis, arr), (u32)offsetof(Analysis, cnt), kind, 0, { 0, 0, 0 } }
#define ROWS1(id, arr, cnt, T, f1) { id, sizeof(T), (u32)offsetof(Analysis, arr), (u32)offsetof(Analysis, cnt), CNT_FIELD, 1, { (u16)offsetof(T, f1), 0, 0 } }
#define ROWS2(id, arr, cnt, T, f1, f2) \
    { id, sizeof(T), (u32)offsetof(Analysis, arr), (u32)offsetof(Analysis, cnt), CNT_FIELD, 2, { (u16)offsetof(T, f1), (u16)offsetof(T, f2), 0 } }

const TableRow ROWS[] = {
    ROW(1, bytes, insn_count, CNT_MEM, u8),
    ROW(2, insns, insn_count, CNT_FIELD, Insn),
    ROW(3, blocks, block_count, CNT_FIELD, Block),
    ROW(4, edges, edge_count, CNT_FIELD, Edge),
    ROWS1(5, funcs, func_count, Func, name),
    ROW(6, xrefs, xref_count, CNT_FIELD, Xref),
    ROW(7, xrefs_by_from, xref_count, CNT_SHARED, u32),
    ROW(8, strings, string_count, CNT_FIELD, StrLit),
    ROWS1(9, objc_sends, objc_send_count, ObjcSend, sel),
    { 10, sizeof(SigHit), (u32)offsetof(Analysis, sig_hits), (u32)offsetof(Analysis, sig_hit_count), CNT_FIELD, 3,
      { (u16)offsetof(SigHit, name), (u16)offsetof(SigHit, display), (u16)offsetof(SigHit, lib) } },
    ROW(11, seg_runs, seg_run_count, CNT_FIELD, SegRun),
    ROWS2(12, crypto, crypto_count, CryptoHit, name, algorithm),
    ROWS1(13, syscalls, syscall_count, SyscallSite, name),
    ROW(14, overlaps, overlap_count, CNT_FIELD, OverlapInsn),
    ROW(15, switches, switch_count, CNT_FIELD, SwitchTable),
    ROW(16, eh.funcs, eh.func_count, CNT_FIELD, EhFunc),
    ROW(17, eh.scopes, eh.scope_count, CNT_FIELD, EhScope),
    ROW(18, eh.tries, eh.try_count, CNT_FIELD, EhTry),
    ROW(19, eh.catches, eh.catch_count, CNT_FIELD, EhCatch),
    ROW(20, eh.unwinds, eh.unwind_count, CNT_FIELD, EhUnwind),
    ROW(21, eh.ips, eh.ip_count, CNT_FIELD, EhIpState),
    ROW(22, eh.funclets, eh.funclet_count, CNT_FIELD, EhFunclet),
    ROW(23, eh.sites, eh.site_count, CNT_FIELD, EhCallSite),
    ROWS2(24, rtti.classes, rtti.class_count, RttiClass, name, display),
    ROW(25, rtti.bases, rtti.base_count, CNT_FIELD, RttiBase),
    ROWS2(26, rtti.vtables, rtti.vtable_count, Vtable, name, display),
    ROW(27, frames.frames, func_count, CNT_SHARED, Frame),
    ROW(28, frames.slots, frames.slot_count, CNT_FIELD, FrameSlot),
    ROWS1(29, labels, label_count, MetaLabel, name),
    ROW(30, stats, stats, CNT_INLINE, AnalysisStats),
    ROWS2(31, dynimports, dynimport_count, DynImport, name, lib),
    ROW(32, isa_runs, isa_run_count, CNT_FIELD, IsaRange),
};

struct CacheHeader {            // 128 bytes
    char magic[8];
    u32 version;
    u32 header_size;
    u8 key[32];
    u64 schema;                 // hash of the table rows + record sizes
    u32 table_count;
    u32 flags;                  // CACHE_FLAG_*
    u64 dir_off;                // CacheTable[table_count] (offset in uncompressed layout)
    u64 str_off, str_size;      // string pool (starts with a NUL: offset 0 = empty)
    u64 total_size;             // exact stored blob size (compressed when CACHE_FLAG_LZ4)
    u64 payload_hash;           // fast_hash of stored bytes [header_size, total_size)
    u8 reserved[24];
};
static_assert(sizeof(CacheHeader) == 128, "file format");

struct Lz4PayloadHdr {          // 24 bytes, followed by u32 comp_sizes[chunk_count] and chunk bytes
    u32 chunk_size;
    u32 chunk_count;
    u64 raw_size;               // exact uncompressed payload size (bytes after CacheHeader in raw layout)
    u64 reserved;               // 0
};
static_assert(sizeof(Lz4PayloadHdr) == 24, "file format");

struct CacheTable {             // 32 bytes
    u32 id;
    u32 elem;
    u64 count;
    u64 offset;
    u8 present;                 // the array pointer was non-null
    u8 reserved[7];
};
static_assert(sizeof(CacheTable) == 32, "file format");

// Fast 64-bit hash for big buffers (image bytes, the blob): 4 multiply-rotate lanes, ~10 GB/s. Not cryptographic:
// it detects corruption; the key itself is a SHA-256 over the key material.
u64 rotl(u64 x, int r) { return (x << r) | (x >> (64 - r)); }

u64 fast_hash(const void* data, u64 len, u64 seed) {
    const u8* p = (const u8*)data;
    const u64 K1 = 0x9E3779B97F4A7C15ull, K2 = 0xC2B2AE3D27D4EB4Full;
    u64 h[4] = { seed ^ K1, seed ^ K2, seed + K1, seed - K2 };
    u64 n = len;
    while (n >= 32) {
        for (u32 i = 0; i < 4; ++i) {
            u64 w;
            memcpy(&w, p + i * 8, 8);
            h[i] = rotl(h[i] ^ (w * K2), 31) * K1;
        }
        p += 32;
        n -= 32;
    }
    for (u32 lane = 0; n >= 8; ++lane, p += 8, n -= 8) {
        u64 w;
        memcpy(&w, p, 8);
        h[lane] = rotl(h[lane] ^ (w * K2), 31) * K1;
    }
    u64 t = 0;
    for (u64 i = 0; i < n; ++i) t |= (u64)p[i] << (i * 8);
    u64 r = len * K1 ^ t * K2;
    for (u32 i = 0; i < 4; ++i) r = rotl(r ^ h[i] * K2, 27) * K1 + 0x52DCE729;
    r ^= r >> 33;
    r *= K2;
    r ^= r >> 29;
    return r;
}

u64 schema_hash() {
    Vec<u8> m = {};
    for (const TableRow& r : ROWS)
        for (u32 i = 0; i < sizeof(r); ++i) vec_push(&m, ((const u8*)&r)[i]);
    const u32 extra[] = { CACHE_VERSION, (u32)sizeof(Analysis), (u32)sizeof(AnalysisStats) };
    for (u32 i = 0; i < sizeof(extra); ++i) vec_push(&m, ((const u8*)extra)[i]);
    const u64 h = fast_hash(m.data, m.count, 7);
    vec_free(&m);
    return h;
}

template <class T> T& field(Analysis* a, u32 off) { return *(T*)((u8*)a + off); }
template <class T> const T& field(const Analysis* a, u32 off) { return *(const T*)((const u8*)a + off); }

u64 row_count(const Analysis* a, const TableRow& r) {
    switch (r.count_kind) {
        case CNT_MEM: return a->prog ? a->prog->img.mem_size : 0;
        case CNT_INLINE: return 1;
        default: return field<u32>(a, r.count_off);
    }
}

const void* row_data(const Analysis* a, const TableRow& r) {
    return r.count_kind == CNT_INLINE ? (const void*)((const u8*)a + r.arr_off) : field<const void*>(a, r.arr_off);
}

void put(Vec<u8>* out, const void* p, u64 n, bool* ok) {
    if (!*ok) return;
    if (n > 0x7FFFFFF0ull - out->count || !vec_reserve(out, out->count + (u32)n + 1)) { *ok = false; return; }
    memcpy(out->data + out->count, p, (size_t)n);
    out->count += (u32)n;
}

void align8(Vec<u8>* out, bool* ok) {
    static const u8 zero[8] = {};
    if (out->count & 7) put(out, zero, 8 - (out->count & 7), ok);
}

// ---- key material ----

struct KeyBuf {
    Vec<u8> m = {};
    void add(const void* p, u64 n) {
        if (!p || !n) return;
        if (n > 4096) {         // big arrays go in as their hash
            const u64 h = fast_hash(p, n, n);
            add(&h, 8);
            return;
        }
        if (vec_reserve(&m, m.count + (u32)n)) {
            memcpy(m.data + m.count, p, (size_t)n);
            m.count += (u32)n;
        }
    }
    template <class T> void val(const T& v) { add(&v, sizeof(T)); }
    void str(const char* s) {
        const u32 n = s ? (u32)strlen(s) : 0xFFFFFFFFu;
        val(n);
        if (s) add(s, n);
    }
};

void add_set(KeyBuf* k, const SigSet* s) {
    if (!s || !s->hdr) return;
    k->val(s->hdr->crc);
    k->val(s->hdr->total_size);
    k->val(s->hdr->func_count);
}

// Structural checks of a rebuilt analysis: every index and range stays inside its table, every address inside the
// image. Keeps readers safe even from a crafted cache whose hash was recomputed.
bool validate(const Analysis* a, u32 mem) {
    for (u32 i = 0; i < a->insn_count; ++i) {
        const Insn& in = a->insns[i];
        if (in.rva >= mem || in.len > mem - in.rva || in.block >= a->block_count) return false;
    }
    for (u32 i = 0; i < a->block_count; ++i) {
        const Block& b = a->blocks[i];
        if ((u64)b.first_insn + b.insn_count > a->insn_count || (u64)b.first_edge + b.edge_count > a->edge_count ||
            b.func >= a->func_count || b.start >= mem)
            return false;
    }
    for (u32 i = 0; i < a->edge_count; ++i)
        if (a->edges[i].from >= a->block_count || a->edges[i].to >= a->block_count) return false;
    for (u32 i = 0; i < a->func_count; ++i) {
        const Func& f = a->funcs[i];
        if ((u64)f.first_block + f.block_count > a->block_count || f.start >= mem || f.end > mem || f.isa >= ISA_COUNT) return false;
        if (f.block_count && f.entry_block >= a->block_count) return false;
    }
    if (a->xref_count && !a->xrefs_by_from) return false;
    for (u32 i = 0; i < a->xref_count; ++i)
        if (a->xrefs_by_from[i] >= a->xref_count || a->xrefs[i].from >= mem || a->xrefs[i].to >= mem) return false;
    for (u32 i = 0; i < a->string_count; ++i) {
        const StrLit& s = a->strings[i];
        if (s.rva >= mem || ((u64)s.len + 1) * (s.enc == STR_UTF16 ? 2 : 1) > mem - s.rva) return false;
    }
    const EhTables& eh = a->eh;
    for (u32 i = 0; i < eh.func_count; ++i) {
        const EhFunc& f = eh.funcs[i];
        if ((u64)f.first_scope + f.scope_count > eh.scope_count || (u64)f.first_try + f.try_count > eh.try_count ||
            (u64)f.first_unwind + f.unwind_count > eh.unwind_count || (u64)f.first_ip + f.ip_count > eh.ip_count ||
            (u64)f.first_site + f.site_count > eh.site_count)
            return false;
    }
    for (u32 i = 0; i < eh.try_count; ++i)
        if ((u64)eh.tries[i].first_catch + eh.tries[i].catch_count > eh.catch_count) return false;
    for (u32 i = 0; i < eh.site_count; ++i)
        if ((u64)eh.sites[i].first_catch + eh.sites[i].catch_count > eh.catch_count) return false;
    const RttiTables& rt = a->rtti;
    for (u32 i = 0; i < rt.class_count; ++i)
        if ((u64)rt.classes[i].first_base + rt.classes[i].base_count > rt.base_count) return false;
    for (u32 i = 0; i < rt.base_count; ++i)
        if (rt.bases[i].cls >= rt.class_count) return false;
    for (u32 i = 0; i < rt.vtable_count; ++i)
        if (rt.vtables[i].cls != NONE && rt.vtables[i].cls >= rt.class_count) return false;
    if (a->frames.frames)
        for (u32 i = 0; i < a->func_count; ++i)
            if ((u64)a->frames.frames[i].first_slot + a->frames.frames[i].slot_count > a->frames.slot_count) return false;
    for (u32 i = 0; i < a->syscall_count; ++i)
        if (a->syscalls[i].func != NONE && a->syscalls[i].func >= a->func_count) return false;
    for (u32 i = 0; i < a->crypto_count; ++i)
        if (a->crypto[i].func != NONE && a->crypto[i].func >= a->func_count) return false;
    for (u32 i = 0; i < a->dynimport_count; ++i) {
        const DynImport& d = a->dynimports[i];
        if ((d.func != NONE && d.func >= a->func_count) || d.site >= mem || (d.slot != RVA_NONE && d.slot >= mem) ||
            (d.use != RVA_NONE && d.use >= mem) || d.algo >= apihash_algo_count())
            return false;
    }
    for (u32 i = 0; i < a->isa_run_count; ++i) {
        const IsaRange& r = a->isa_runs[i];
        if (r.rva >= mem || r.size > mem - r.rva || r.isa >= ISA_COUNT) return false;
    }
    return true;
}

}  // namespace

void an_cache_key(const Program* p, const AnalysisOptions* opts, u8 out[32]) {
    KeyBuf k;
    k.add("PGANKEY1", 8);
    k.str(PG_ANALYSIS_BUILD_ID);
    k.val(schema_hash());
    const Image* img = &p->img;
    k.val(fast_hash(p->file.data, p->file.size, 1));
    k.val(fast_hash(img->mem, img->mem_size, 2));         // as analysed: patches and memory map edits included
    k.val(img->base);
    k.val(img->entry);
    k.val(img->mem_size);
    k.val(img->arch);
    k.val(img->format);
    k.val(img->abi);
    k.val(img->isa);
    k.add(img->isa_ranges, (u64)img->isa_range_count * sizeof(IsaRange));
    k.add(img->segs, (u64)img->seg_count * sizeof(Segment));
    k.add(img->relocs, (u64)img->reloc_count * sizeof(Rva));
    k.add(img->rtfuncs, (u64)img->rtfunc_count * sizeof(RtFunc));
    k.add(img->func_starts, (u64)img->func_start_count * sizeof(Rva));
    k.add(img->data_ranges, (u64)img->data_range_count * sizeof(DataRange));
    k.str(img->member);
    // Program symbols and debug-info seeds (PDB / DWARF / Go may appear or change next to the binary).
    KeyBuf syms;
    for (u32 i = 0; i < p->sym_count; ++i) {
        syms.val(p->syms[i].rva);
        syms.val(p->syms[i].kind);
        syms.str(p->syms[i].name);
    }
    k.val(fast_hash(syms.m.data, syms.m.count, 3));
    vec_free(&syms.m);
    k.val(p->pdb != nullptr);
    k.val(p->dwarf != nullptr);
    k.val(p->go != nullptr);
    k.add(p->pdb_funcs, (u64)p->pdb_func_count * sizeof(Rva));
    k.add(p->pdb_noreturn, (u64)p->pdb_noreturn_count * sizeof(Rva));
    k.add(p->dbg_funcs, (u64)p->dbg_func_count * sizeof(Rva));
    k.add(p->dbg_noreturn, (u64)p->dbg_noreturn_count * sizeof(Rva));
    // User edits that steer the analysis, and the signature sets.
    static const AnalysisOptions none = {};
    const AnalysisOptions* o = opts ? opts : &none;
    k.val(o->func_count);
    k.add(o->funcs, (u64)o->func_count * sizeof(UserFuncHint));
    k.val(o->deleted_count);
    k.add(o->deleted, (u64)o->deleted_count * sizeof(Rva));
    k.val(o->code_count);
    k.add(o->code, (u64)o->code_count * sizeof(Rva));
    k.val(o->data_count);
    k.add(o->data, (u64)o->data_count * sizeof(AnalysisRange));
    k.val(o->string_count);
    k.add(o->strings, (u64)o->string_count * sizeof(AnalysisRange));
    k.val(o->no_default_sigs);
    const u8 family = sig_family_of(img->format);
    if (family != SIGF_NONE && (img->arch == ARCH_X86 || img->arch == ARCH_X64)) {
        const SigSet* sets[64];
        const u32 n = o->no_default_sigs ? 0 : sig_default_sets(img->arch, family, sets, 64);
        for (u32 i = 0; i < n; ++i) add_set(&k, sets[i]);
        for (u32 i = 0; i < o->sig_file_count; ++i) {
            k.str(o->sig_files[i]);
            char err[300];
            add_set(&k, o->sig_files[i] ? sig_cache_open(o->sig_files[i], err, sizeof(err)) : nullptr);
        }
        if (!o->no_default_sigs) add_set(&k, aot_signature_set(p));     // NativeAOT runtime helpers (analysis/aot.h)
    }
    if (!sha256(k.m.data, k.m.count, out)) memset(out, 0, 32);
    vec_free(&k.m);
}

u32 an_cache_digest(const Analysis* a, AnDigest* out, u32 max) {
    u32 n = 0;
    for (u32 t = 0; t < ARRAY_COUNT(ROWS) && n < max; ++t) {
        const TableRow& r = ROWS[t];
        if (r.count_kind == CNT_INLINE) continue;          // stats: timings
        const u8* src = (const u8*)row_data(a, r);
        const u64 count = src ? row_count(a, r) : 0;
        u64 h = fast_hash(&count, sizeof(count), r.id);
        if (src && !r.nstr) {
            h = fast_hash(src, count * r.elem, h);
        } else if (src) {
            u8 rec[256];
            for (u64 i = 0; i < count; ++i) {      // strings by content, not by address
                memcpy(rec, src + i * r.elem, r.elem);
                for (u32 s = 0; s < r.nstr; ++s) {
                    const char* str;
                    memcpy(&str, rec + r.str_off[s], sizeof(str));
                    const u64 sh = str ? fast_hash(str, strlen(str), 1) : 0;
                    memcpy(rec + r.str_off[s], &sh, sizeof(sh));
                }
                h = fast_hash(rec, r.elem, h);
            }
        }
        out[n++] = AnDigest{ r.id, count, h };
    }
    return n;
}

bool an_cache_write(const Analysis* a, Vec<u8>* out) {
    bool ok = true;
    const u32 start = out->count;
    CacheHeader hdr = {};
    put(out, &hdr, sizeof(hdr), &ok);
    const u32 dir = out->count;
    CacheTable dirent[ARRAY_COUNT(ROWS)] = {};
    put(out, dirent, sizeof(dirent), &ok);
    // Strings: one pool; offsets stored in the copies of the records (0 = null, else offset + 1).
    Vec<char> pool = {};
    vec_push(&pool, (char)0);
    HashMap seen = {};
    auto intern = [&](const char* s) -> u64 {
        if (!s) return 0;
        const u64 h = hash64_str(s);
        u32 off;
        if (hm_get(&seen, h, &off) && !strcmp(pool.data + off, s)) return (u64)off + 1;
        off = pool.count;
        const u32 n = (u32)strlen(s);
        if (!vec_reserve(&pool, pool.count + n + 1)) { ok = false; return 0; }
        memcpy(pool.data + pool.count, s, n + 1);
        pool.count += n + 1;
        hm_put(&seen, h, off);
        return (u64)off + 1;
    };
    for (u32 t = 0; t < ARRAY_COUNT(ROWS) && ok; ++t) {
        const TableRow& r = ROWS[t];
        align8(out, &ok);
        const u64 count = row_count(a, r);
        const u8* src = (const u8*)row_data(a, r);
        CacheTable& d = dirent[t];
        d.id = r.id;
        d.elem = r.elem;
        d.present = src != nullptr;
        d.count = src ? count : 0;
        d.offset = out->count - start;
        if (!src) continue;
        if (!r.nstr) {
            put(out, src, count * r.elem, &ok);
            continue;
        }
        u8 rec[256];
        for (u64 i = 0; i < count && ok; ++i) {
            memcpy(rec, src + i * r.elem, r.elem);
            for (u32 s = 0; s < r.nstr; ++s) {
                const char* str;
                memcpy(&str, rec + r.str_off[s], sizeof(str));
                const u64 off = intern(str);
                memcpy(rec + r.str_off[s], &off, sizeof(off));
            }
            put(out, rec, r.elem, &ok);
        }
    }
    align8(out, &ok);
    hdr.str_off = out->count - start;
    hdr.str_size = pool.count;
    put(out, pool.data, pool.count, &ok);
    vec_free(&pool);
    hm_free(&seen);
    if (!ok) {
        out->count = start;
        return false;
    }
    memcpy(out->data + dir, dirent, sizeof(dirent));
    memcpy(hdr.magic, CACHE_MAGIC, 8);
    hdr.version = CACHE_VERSION;
    hdr.header_size = sizeof(hdr);
    memcpy(hdr.key, a->input_key, 32);
    hdr.schema = schema_hash();
    hdr.table_count = ARRAY_COUNT(ROWS);
    hdr.flags = 0;
    hdr.dir_off = dir - start;

    // Parallel chunked LZ4 compression when the payload is >= CACHE_LZ4_MIN and compresses smaller.
    const u64 raw_size = (u64)(out->count - start) - sizeof(hdr);
    if (raw_size >= CACHE_LZ4_MIN) {
        const u32 chunk_size = CACHE_LZ4_CHUNK;
        const u32 chunk_count = (u32)((raw_size + chunk_size - 1) / chunk_size);
        const u32 stride = chunk_count == 1 ? (u32)raw_size : chunk_size;
        const u64 comp_buf_bytes = (u64)chunk_count * stride;
        u32* comp_sizes = (u32*)malloc((size_t)chunk_count * sizeof(u32));
        u8* comp_buf = comp_sizes ? (u8*)malloc((size_t)comp_buf_bytes) : nullptr;
        if (comp_sizes && comp_buf) {
            const u8* raw_payload = out->data + start + sizeof(hdr);
            auto compress_chunk = [&](u32 i) {
                const u64 off = (u64)i * chunk_size;
                const u32 rlen = (u32)(raw_size - off < chunk_size ? raw_size - off : chunk_size);
                u8* dst = comp_buf + (u64)i * stride;
                const u32 cn = rlen > 1 ? lz4_compress(raw_payload + off, rlen, dst, rlen - 1) : 0;
                if (cn) {
                    comp_sizes[i] = cn;
                } else {
                    memcpy(dst, raw_payload + off, rlen);
                    comp_sizes[i] = rlen;
                }
            };
            if (chunk_count > 1) {
                job_for(chunk_count, 1, 16, [&](u32 lo, u32 hi) {
                    for (u32 i = lo; i < hi; ++i) compress_chunk(i);
                });
            } else {
                compress_chunk(0);
            }
            u64 comp_payload = sizeof(Lz4PayloadHdr) + (u64)chunk_count * sizeof(u32);
            for (u32 i = 0; i < chunk_count; ++i) comp_payload += comp_sizes[i];
            if (comp_payload < raw_size) {
                u8* wp = out->data + start + sizeof(hdr);
                Lz4PayloadHdr lhdr = {};
                lhdr.chunk_size = chunk_size;
                lhdr.chunk_count = chunk_count;
                lhdr.raw_size = raw_size;
                lhdr.reserved = 0;
                memcpy(wp, &lhdr, sizeof(lhdr));
                wp += sizeof(lhdr);
                memcpy(wp, comp_sizes, (size_t)chunk_count * sizeof(u32));
                wp += (size_t)chunk_count * sizeof(u32);
                for (u32 i = 0; i < chunk_count; ++i) {
                    memcpy(wp, comp_buf + (u64)i * stride, comp_sizes[i]);
                    wp += comp_sizes[i];
                }
                out->count = start + (u32)sizeof(hdr) + (u32)comp_payload;
                hdr.flags = CACHE_FLAG_LZ4;
            }
        }
        free(comp_buf);
        free(comp_sizes);
    }

    hdr.total_size = out->count - start;
    hdr.payload_hash = fast_hash(out->data + start + sizeof(hdr), hdr.total_size - sizeof(hdr), hdr.schema);
    memcpy(out->data + start, &hdr, sizeof(hdr));
    return true;
}

bool an_cache_read(const Program* p, const u8* data, u64 size, const u8 key[32], Analysis* out, char* err, u32 err_cap) {
    *out = {};
    u8* raw_buf = nullptr;
    auto fail = [&](const char* why) {
        free(raw_buf);
        raw_buf = nullptr;
        snprintf(err, err_cap, "%s", why);
        analysis_free(out);
        return false;
    };
    if (size < sizeof(CacheHeader)) return fail("no cached analysis");
    CacheHeader hdr;
    memcpy(&hdr, data, sizeof(hdr));
    if (memcmp(hdr.magic, CACHE_MAGIC, 8) || hdr.version != CACHE_VERSION || hdr.header_size != sizeof(hdr))
        return fail("cached analysis from another version");
    if (hdr.schema != schema_hash()) return fail("cached analysis has another layout");
    if (memcmp(hdr.key, key, 32)) return fail("cached analysis is for other inputs");
    if (hdr.total_size != size || hdr.table_count != ARRAY_COUNT(ROWS) || (hdr.flags & ~CACHE_FLAG_LZ4))
        return fail("corrupt cached analysis");
    if (fast_hash(data + sizeof(hdr), size - sizeof(hdr), hdr.schema) != hdr.payload_hash)
        return fail("cached analysis hash mismatch");

    const u8* raw = data;
    u64 raw_total = size;
    if (hdr.flags & CACHE_FLAG_LZ4) {
        const u8* payload = data + sizeof(hdr);
        const u64 payload_size = size - sizeof(hdr);
        if (payload_size < sizeof(Lz4PayloadHdr)) return fail("corrupt cached analysis");
        Lz4PayloadHdr lhdr;
        memcpy(&lhdr, payload, sizeof(lhdr));
        const u64 max_raw_by_img = (u64)p->img.mem_size * 64 + 64 * MiB;
        const u64 max_raw = max_raw_by_img < 4 * GiB - sizeof(hdr) ? max_raw_by_img : 4 * GiB - sizeof(hdr);
        if (lhdr.reserved != 0 || lhdr.chunk_size < CACHE_LZ4_MIN_CHUNK || lhdr.chunk_size > CACHE_LZ4_MAX_CHUNK ||
            lhdr.raw_size == 0 || lhdr.raw_size > max_raw)
            return fail("corrupt cached analysis");
        const u64 expected_chunks = (lhdr.raw_size + lhdr.chunk_size - 1) / lhdr.chunk_size;
        if (expected_chunks == 0 || expected_chunks > 0xFFFFFFFFull || lhdr.chunk_count != (u32)expected_chunks)
            return fail("corrupt cached analysis");
        const u64 meta_bytes = sizeof(Lz4PayloadHdr) + (u64)lhdr.chunk_count * sizeof(u32);
        if (meta_bytes > payload_size) return fail("corrupt cached analysis");

        raw_total = sizeof(hdr) + lhdr.raw_size;
        if (hdr.dir_off < sizeof(hdr) || hdr.dir_off > raw_total ||
            (raw_total - hdr.dir_off) / sizeof(CacheTable) < hdr.table_count ||
            hdr.str_off < sizeof(hdr) || hdr.str_off > raw_total ||
            hdr.str_size > raw_total - hdr.str_off || !hdr.str_size)
            return fail("corrupt cached analysis");

        u64 stack_off[64];
        u64* chunk_off = lhdr.chunk_count <= ARRAY_COUNT(stack_off)
                             ? stack_off
                             : (u64*)malloc((size_t)lhdr.chunk_count * sizeof(u64));
        if (!chunk_off) return fail("out of memory");

        const u8* sizes_ptr = payload + sizeof(Lz4PayloadHdr);
        u64 cur_off = meta_bytes;
        bool meta_ok = true;
        for (u32 i = 0; i < lhdr.chunk_count; ++i) {
            u32 csz;
            memcpy(&csz, sizes_ptr + (u64)i * sizeof(u32), sizeof(u32));
            const u64 raw_off = (u64)i * lhdr.chunk_size;
            const u32 rlen = (u32)(lhdr.raw_size - raw_off < lhdr.chunk_size ? lhdr.raw_size - raw_off : lhdr.chunk_size);
            if (csz == 0 || csz > rlen || csz > payload_size - cur_off) {
                meta_ok = false;
                break;
            }
            chunk_off[i] = cur_off;
            cur_off += csz;
        }
        if (!meta_ok || cur_off != payload_size) {
            if (chunk_off != stack_off) free(chunk_off);
            return fail("corrupt cached analysis");
        }

        raw_buf = (u8*)malloc((size_t)raw_total);
        if (!raw_buf) {
            if (chunk_off != stack_off) free(chunk_off);
            return fail("out of memory");
        }
        memcpy(raw_buf, &hdr, sizeof(hdr));
        u8* raw_dst = raw_buf + sizeof(hdr);

        std::atomic<bool> decomp_ok{true};
        auto decompress_chunk = [&](u32 i) {
            if (!decomp_ok.load(std::memory_order_relaxed)) return;
            u32 csz;
            memcpy(&csz, sizes_ptr + (u64)i * sizeof(u32), sizeof(u32));
            const u64 raw_off = (u64)i * lhdr.chunk_size;
            const u32 rlen = (u32)(lhdr.raw_size - raw_off < lhdr.chunk_size ? lhdr.raw_size - raw_off : lhdr.chunk_size);
            const u8* src_chunk = payload + chunk_off[i];
            u8* dst_chunk = raw_dst + raw_off;
            if (csz == rlen) {
                memcpy(dst_chunk, src_chunk, rlen);
            } else if (!lz4_decompress(src_chunk, csz, dst_chunk, rlen)) {
                decomp_ok.store(false, std::memory_order_relaxed);
            }
        };
        if (lhdr.chunk_count > 1) {
            job_for(lhdr.chunk_count, 1, 16, [&](u32 lo, u32 hi) {
                for (u32 i = lo; i < hi; ++i) decompress_chunk(i);
            });
        } else {
            decompress_chunk(0);
        }
        if (chunk_off != stack_off) free(chunk_off);
        if (!decomp_ok.load(std::memory_order_relaxed)) return fail("corrupt cached analysis");
        raw = raw_buf;
    } else {
        if (hdr.dir_off < sizeof(hdr) || hdr.dir_off > raw_total ||
            (raw_total - hdr.dir_off) / sizeof(CacheTable) < hdr.table_count ||
            hdr.str_off < sizeof(hdr) || hdr.str_off > raw_total ||
            hdr.str_size > raw_total - hdr.str_off || !hdr.str_size)
            return fail("corrupt cached analysis");
    }

    if (raw[hdr.str_off + hdr.str_size - 1] != 0) return fail("corrupt cached analysis");

    out->prog = p;
    if (!arena_init(&out->arena, ARENA_RESERVE)) return fail("out of address space");
    char* pool = (char*)arena_push(&out->arena, hdr.str_size, 8);
    if (!pool) return fail("out of memory");
    memcpy(pool, raw + hdr.str_off, (size_t)hdr.str_size);
    const u8* dir = raw + hdr.dir_off;
    for (u32 t = 0; t < ARRAY_COUNT(ROWS); ++t) {
        const TableRow& r = ROWS[t];
        CacheTable d;
        memcpy(&d, dir + (u64)t * sizeof(CacheTable), sizeof(d));
        if (d.id != r.id || d.elem != r.elem || d.offset < sizeof(hdr) || d.offset > raw_total ||
            d.count > (raw_total - d.offset) / r.elem || d.count > 0xFFFFFFFFull)
            return fail("corrupt cached analysis table");
        const u32 n = (u32)d.count;
        if (r.count_kind == CNT_INLINE) {
            if (n != 1) return fail("corrupt cached analysis table");
            memcpy((u8*)out + r.arr_off, raw + d.offset, r.elem);
            continue;
        }
        if (!d.present) {
            if (n != 0) return fail("corrupt cached analysis table");
            if (r.count_kind == CNT_SHARED && r.id == 7 && field<u32>(out, r.count_off) != 0)
                return fail("corrupt cached analysis counts");
            continue;
        }
        if (r.count_kind == CNT_MEM && n != p->img.mem_size) return fail("cached analysis is for another image size");
        if (r.count_kind == CNT_SHARED && n != field<u32>(out, r.count_off)) return fail("corrupt cached analysis counts");
        if (r.count_kind == CNT_FIELD) field<u32>(out, r.count_off) = n;
        u8* dst = (u8*)arena_push(&out->arena, (u64)(n ? n : 1) * r.elem, 16);
        if (!dst) return fail("out of memory");
        memcpy(dst, raw + d.offset, (size_t)n * r.elem);
        for (u32 s = 0; s < r.nstr; ++s)
            for (u32 i = 0; i < n; ++i) {
                u8* f = dst + (u64)i * r.elem + r.str_off[s];
                u64 off;
                memcpy(&off, f, 8);
                const char* str = off && off - 1 < hdr.str_size ? pool + (off - 1) : nullptr;
                memcpy(f, &str, sizeof(str));
            }
        field<void*>(out, r.arr_off) = dst;
    }
    free(raw_buf);
    raw_buf = nullptr;
    if (!out->bytes || !validate(out, p->img.mem_size)) return fail("cached analysis failed validation");
    an_build_lookup(out);
    memcpy(out->input_key, key, 32);
    out->from_cache = true;
    return true;
}

void an_cache_rehash(u8* data, u64 size) {
    if (size < sizeof(CacheHeader)) return;
    CacheHeader hdr;
    memcpy(&hdr, data, sizeof(hdr));
    hdr.payload_hash = fast_hash(data + sizeof(hdr), size - sizeof(hdr), hdr.schema);
    memcpy(data, &hdr, sizeof(hdr));
}

// ---- the .pgcache file ----

// Next to the database, whatever the storage option says.
static void beside_path(const char* pgdb_path, char* out, u32 cap) {
    const size_t n = strlen(pgdb_path);
    if (n > 5 && !_stricmp(pgdb_path + n - 5, ".pgdb")) snprintf(out, cap, "%.*s.pgcache", (int)(n - 5), pgdb_path);
    else snprintf(out, cap, "%s.pgcache", pgdb_path);
}

void an_cache_path(const char* pgdb_path, char* out, u32 cap) {
    if (!store_cache_path(pgdb_path, out, cap)) beside_path(pgdb_path, out, cap);
}

static bool map_cache(const char* pgdb_path, MappedFile* f) {
    char path[1100];
    an_cache_path(pgdb_path, path, sizeof(path));
    wchar_t w[1100];
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    if (file_map(f, w)) return true;
    beside_path(pgdb_path, path, sizeof(path));         // written before the option was on
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    return file_map(f, w);
}

bool an_cache_load(const char* pgdb_path, const Program* p, const u8 key[32], Analysis* out, char* err, u32 err_cap) {
    *out = {};
    MappedFile f;
    if (!map_cache(pgdb_path, &f)) {
        snprintf(err, err_cap, "no cached analysis");
        return false;
    }
    const bool ok = an_cache_read(p, f.data, f.size, key, out, err, err_cap);
    file_unmap(&f);
    return ok;
}

bool an_cache_save(const char* pgdb_path, const Analysis* a, char* err, u32 err_cap) {
    static const u8 zero[32] = {};
    if (!a || !memcmp(a->input_key, zero, 32)) return true;        // not made by analysis_run_cached: nothing to cache
    // Same inputs already cached (a CLI auto-save after a rename): nothing to write.
    MappedFile f;
    if (map_cache(pgdb_path, &f)) {
        CacheHeader hdr = {};
        if (f.size >= sizeof(hdr)) memcpy(&hdr, f.data, sizeof(hdr));
        const bool same = f.size >= sizeof(hdr) && !memcmp(hdr.magic, CACHE_MAGIC, 8) && hdr.version == CACHE_VERSION &&
                          hdr.schema == schema_hash() && hdr.total_size == f.size && !memcmp(hdr.key, a->input_key, 32);
        file_unmap(&f);
        if (same) return true;
    }
    Vec<u8> blob = {};
    if (!an_cache_write(a, &blob)) {
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    char path[1100];
    an_cache_path(pgdb_path, path, sizeof(path));
    wchar_t w[1100], wtmp[1120];
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    _snwprintf_s(wtmp, ARRAY_COUNT(wtmp), _TRUNCATE, L"%s.tmp", w);
    store_make_dir(w);
    HANDLE h = CreateFileW(wtmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD written = 0;
    bool ok = h != INVALID_HANDLE_VALUE && WriteFile(h, blob.data, blob.count, &written, nullptr) && written == blob.count;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    ok = ok && MoveFileExW(wtmp, w, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    if (!ok) {
        DeleteFileW(wtmp);
        snprintf(err, err_cap, "can't write %s (error %lu)", path, GetLastError());
    }
    vec_free(&blob);
    return ok;
}

const char* an_cache_build_id() {
    return PG_ANALYSIS_BUILD_ID;
}

void an_cache_types_key(const Program* p, const u8 input_sha256[32], u8 out[32]) {
    KeyBuf k;
    k.add("PGTYKEY1", 8);
    k.str(PG_ANALYSIS_BUILD_ID);
    k.add(input_sha256, 32);
    k.val(p->pdb != nullptr);
    k.val(p->dwarf != nullptr);
    k.val(p->go != nullptr);
    k.val(p->il2 ? il2_types_key(p->il2) : 0);     // IL2CPP classes / prototypes (fmt/il2cpp/il2_types.cpp)
    k.val(p->img.debug.present);
    k.add(p->img.debug.guid, 16);
    k.val(p->img.debug.age);
    k.str(p->debug_path);
    k.val(p->img.abi);
    k.val(p->img.arch);
    if (!sha256(k.m.data, k.m.count, out)) memset(out, 0, 32);
    vec_free(&k.m);
}

bool analysis_run_cached(const Program* p, Analysis* out, AnalysisProgress* progress, const AnalysisOptions* opts,
                         const char* pgdb_path) {
    const f64 t0 = timer_now();
    u8 key[32];
    an_cache_key(p, opts, key);
    char env[8] = {};
    const bool disabled = GetEnvironmentVariableA("PEREGRINE_NO_ANALYSIS_CACHE", env, sizeof(env)) && env[0] == '1';
    if (pgdb_path && pgdb_path[0] && !disabled) {
        char err[200];
        if (an_cache_load(pgdb_path, p, key, out, err, sizeof(err))) {
            out->stats.ms_total = (timer_now() - t0) * 1000.0;     // time to adopt (the original timings are per pass)
            if (progress) progress->phase.store(AP_DONE, std::memory_order_relaxed);
            return true;
        }
    }
    if (!analysis_run(p, out, progress, opts)) return false;
    memcpy(out->input_key, key, 32);
    return true;
}
