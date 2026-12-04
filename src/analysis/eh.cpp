// Exception-handling metadata (DESIGN.md §6.5 step 6, §8 M4).
//   x86 SEH:  `push offset scopetable` (inline registration or `push N; push scopetable; call __SEH_prolog4`):
//             EH4 (16-byte cookie header, records with enclosing level -2) or EH3 records. Filters and __except
//             bodies are code reached only through the table; __finally blocks are also entered with a local call.
//             All of them belong to the function that pushes the table (MSVC keeps them inside its PDB procedure).
//   x86 C++:  `push -1; push offset __ehhandler$f` in the prologue, the stub does `mov eax, offset FuncInfo;
//             jmp __CxxFrameHandler3`: unwind actions and catch blocks belong to the parent too.
//   x64:      UNWIND_INFO language handler data: __C_specific_handler scope tables, MSVC FuncInfo (FH3, magic
//             0x1993052x) and the compressed FuncInfo4 (FH4). Funclets are separate .pdata functions; they are
//             recorded with their parent, flagged FN_EH and named <parent>$<kind>$<n>.
// Every metadata word is bounds-checked; a table that doesn't validate is ignored.
#include "analysis/internal.h"
#include "core/sort.h"
#include <stdio.h>

static constexpr u32 MAX_RECORDS = 256;
static constexpr u32 MAX_STATES = 4096;

static bool rd32(const Image* img, u64 rva, u32* out) {
    if (rva + 4 > img->mem_size) return false;
    memcpy(out, img->mem + rva, 4);
    return true;
}

static bool exec_at(const Image* img, Rva rva) {
    return rva != RVA_NONE && rva < img->mem_size && image_is_exec(img, rva);
}

// Readable, non-executable section (where compilers put EH tables).
static bool rdata_at(const Image* img, Rva rva, u32 size) {
    const Segment* s = image_segment_at(img, rva);
    return s && !(s->flags & (SEG_EXEC | SEG_CODE)) && (u64)rva + size <= (u64)s->rva + s->vsize;
}

// An absolute pointer word at `site` (x86): relocated (when the image has relocations) and pointing into the image.
static Rva abs_ptr(const Image* img, Rva site) {
    u32 v;
    if (!rd32(img, site, &v)) return RVA_NONE;
    if (img->reloc_count && !has_reloc(img, site)) return RVA_NONE;
    return image_rva(img, v);
}

static void mark_data(Builder* b, Rva rva, u32 size) {
    if ((u64)rva + size > b->img->mem_size) return;
    for (u32 i = 0; i < size; ++i) b->bytes[rva + i] |= BF_DATA;
}

// Code reached only through metadata, owned by the function holding `anchor`.
static void seed_chunk(Builder* b, Rva code, Rva anchor) {
    if (!exec_at(b->img, code)) return;
    vec_push(&b->d.links, ChunkLink{ code, anchor });
    vec_push(&b->d.not_funcs, code);
    if (!(b->bytes[code] & (BF_CODE | BF_CODE_TAIL | BF_DATA))) push_work(b, code);
}

// ---- x86 SEH scope tables ----

// Number of valid records starting at `recs` (12 bytes each); `none` is the outermost enclosing level.
static u32 x86_scope_records(const Builder* b, Rva recs, u32 none) {
    const Image* img = b->img;
    u32 n = 0;
    for (; n < MAX_RECORDS; ++n) {
        const Rva r = recs + n * 12;
        u32 enclosing, filter;
        if (!rd32(img, r, &enclosing) || !rd32(img, r + 4, &filter)) break;
        if (enclosing != none && enclosing >= n) break;
        if (filter && !exec_at(img, abs_ptr(img, r + 4))) break;
        if (!exec_at(img, abs_ptr(img, r + 8))) break;
    }
    return n;
}

static void x86_scope_table(Builder* b, Rva table, Rva anchor) {
    const Image* img = b->img;
    if (!rdata_at(img, table, 12)) return;
    u8 kind = EHK_SEH4;
    Rva recs = table + 16;
    u32 n = x86_scope_records(b, recs, 0xFFFFFFFEu);
    if (!n) {
        kind = EHK_SEH3;
        recs = table;
        n = x86_scope_records(b, recs, 0xFFFFFFFFu);
    }
    if (!n) return;
    SehRef ref = { anchor, table, RVA_NONE, kind };
    if (anchor + 10 <= img->mem_size && img->mem[anchor + 5] == 0x68) {        // push offset _except_handler4
        const Rva h = abs_ptr(img, anchor + 6);
        if (exec_at(img, h)) ref.handler = h;
    }
    vec_push(&b->d.seh_refs, ref);
    if (kind == EHK_SEH4) mark_data(b, table, 16);
    for (u32 i = 0; i < n; ++i) {
        const Rva r = recs + i * 12;
        u32 filter;
        rd32(img, r + 4, &filter);
        const Rva handler = abs_ptr(img, r + 8);
        if (filter) seed_chunk(b, abs_ptr(img, r + 4), anchor);
        seed_chunk(b, handler, anchor);
        if (!filter && handler != RVA_NONE) {
            // __finally: the normal path calls into it a few instructions after the table's entry (which first
            // reloads saved registers), so those starts are not functions either.
            Rva at = handler;
            for (u32 k = 0; k < 4 && at < img->mem_size; ++k) {
                Insn x;
                const u32 left = img->mem_size - at;
                const u32 len = x86_decode(img->arch, img->mem + at, left < 15 ? left : 15, img->base, at, &x);
                if (!len || flow_ends_block(x.flow)) break;
                at += len;
                vec_push(&b->d.not_funcs, at);
            }
        }
        mark_data(b, r, 12);
    }
}

// ---- MSVC FuncInfo (FH3): x86 absolute pointers, x64 RVAs ----

namespace {
struct Fh3 {
    u32 magic;
    i32 max_state;
    Rva unwind_map;
    u32 try_count;
    Rva try_map;
    u32 ip_count;
    Rva ip_map;
};
}  // namespace

static bool read_fh3(const Image* img, Rva fi, Fh3* out) {
    const bool x64 = arch_is_64(img->arch);
    u32 w[7];
    for (u32 i = 0; i < 7; ++i)
        if (!rd32(img, (u64)fi + i * 4, &w[i])) return false;
    const u32 magic = w[0] & 0x1FFFFFFF;
    if (magic < 0x19930520 || magic > 0x19930522) return false;
    if ((i32)w[1] < 0 || (i32)w[1] > (i32)MAX_STATES || w[3] > MAX_RECORDS || w[5] > 65536) return false;
    out->magic = magic;
    out->max_state = (i32)w[1];
    auto ptr = [&](u32 v, u32 site) -> Rva {
        if (!v) return RVA_NONE;
        if (x64) return v < img->mem_size ? v : RVA_NONE;
        if (img->reloc_count && !has_reloc(img, site)) return RVA_NONE;
        return image_rva(img, v);
    };
    out->unwind_map = ptr(w[2], fi + 8);
    out->try_count = w[3];
    out->try_map = ptr(w[4], fi + 16);
    out->ip_count = x64 ? w[5] : 0;
    out->ip_map = x64 ? ptr(w[6], fi + 24) : RVA_NONE;
    if (out->max_state && out->unwind_map == RVA_NONE) return false;
    if (out->try_count && out->try_map == RVA_NONE) return false;
    return true;
}

// Code pointer inside FuncInfo tables: x86 absolute (relocated), x64 / ARM64 RVA.
static Rva code_ptr(const Image* img, Rva site) {
    if (arch_is_64(img->arch)) {
        u32 v;
        return rd32(img, site, &v) && v && exec_at(img, v) ? v : RVA_NONE;
    }
    const Rva r = abs_ptr(img, site);
    return exec_at(img, r) ? r : RVA_NONE;
}

static Rva data_ptr(const Image* img, Rva site) {
    if (arch_is_64(img->arch)) {
        u32 v;
        return rd32(img, site, &v) && v && v < img->mem_size ? v : RVA_NONE;
    }
    return abs_ptr(img, site);
}

struct EhSink {                     // build mode: where the records go (null = seed mode)
    Builder* b;
    EhFunc* f;
    Rva parent;
};

static void funclet(Builder* b, Rva start, Rva parent, u8 kind) {
    if (start != RVA_NONE) vec_push(&b->d.eh_funclets, EhFunclet{ start, parent, kind });
}

// Walks an FH3 FuncInfo. Seed mode (sink null): x86 handler code becomes chunks of the parent anchor, x64 funclets
// (normally .pdata functions) are seeded when nothing reached them. Build mode: appends the records.
static void walk_fh3(Builder* b, const Fh3& fh, Rva anchor, EhSink* sink) {
    const Image* img = b->img;
    const bool x64 = arch_is_64(img->arch);
    for (i32 s = 0; s < fh.max_state; ++s) {
        const Rva e = fh.unwind_map + (Rva)s * 8;
        u32 to;
        if (!rd32(img, e, &to)) break;
        const Rva action = code_ptr(img, e + 4);
        if (sink) {
            vec_push(&b->d.eh_unwinds, EhUnwind{ (i32)to, action });
            ++sink->f->unwind_count;
            funclet(b, action, sink->parent, EHF_UNWIND);
        } else {
            mark_data(b, e, 8);
            if (action != RVA_NONE) {
                if (x64) { if (!(b->bytes[action] & (BF_CODE | BF_CODE_TAIL))) { add_seed(b, action, FN_EH); push_work(b, action); } }
                else if (anchor != RVA_NONE) seed_chunk(b, action, anchor);
            }
        }
    }
    const u32 hsize = x64 ? 20 : 16;
    for (u32 t = 0; t < fh.try_count; ++t) {
        const Rva e = fh.try_map + t * 20;
        u32 w[5];
        bool ok = true;
        for (u32 i = 0; i < 5; ++i) ok &= rd32(img, (u64)e + i * 4, &w[i]);
        if (!ok || w[3] > MAX_RECORDS) break;
        const Rva handlers = data_ptr(img, e + 16);
        if (handlers == RVA_NONE) break;
        if (sink) {
            vec_push(&b->d.eh_tries, EhTry{ (i32)w[0], (i32)w[1], (i32)w[2], b->d.eh_catches.count, w[3] });
            ++sink->f->try_count;
        } else {
            mark_data(b, e, 20);
        }
        for (u32 h = 0; h < w[3]; ++h) {
            const Rva he = handlers + h * hsize;
            u32 adj, disp;
            if (!rd32(img, he, &adj) || !rd32(img, he + 8, &disp)) break;
            const Rva handler = code_ptr(img, he + 12);
            if (sink) {
                vec_push(&b->d.eh_catches, EhCatch{ adj, data_ptr(img, he + 4), (i32)disp, handler, RVA_NONE });
                funclet(b, handler, sink->parent, EHF_CATCH);
            } else {
                mark_data(b, he, hsize);
                if (handler != RVA_NONE) {
                    if (x64) { if (!(b->bytes[handler] & (BF_CODE | BF_CODE_TAIL))) { add_seed(b, handler, FN_EH); push_work(b, handler); } }
                    else if (anchor != RVA_NONE) seed_chunk(b, handler, anchor);
                }
            }
        }
    }
    if (sink && x64) {
        for (u32 i = 0; i < fh.ip_count; ++i) {
            u32 ip, st;
            if (!rd32(img, fh.ip_map + i * 8, &ip) || !rd32(img, fh.ip_map + i * 8 + 4, &st)) break;
            vec_push(&b->d.eh_ips, EhIpState{ ip, (i32)st });
            ++sink->f->ip_count;
        }
    }
}

// ---- x86: scan new instructions for registrations ----

// `mov eax, offset FuncInfo` within the first instructions at `t`: an __ehhandler$ stub.
static bool ehhandler_stub(const Image* img, Rva t) {
    for (u32 k = 0; k < 40 && (u64)t + k + 5 <= img->mem_size; ++k) {
        if (img->mem[t + k] != 0xB8) continue;
        const Rva fi = abs_ptr(img, t + k + 1);
        Fh3 fh;
        if (fi != RVA_NONE && rdata_at(img, fi, 20) && read_fh3(img, fi, &fh)) return true;
    }
    return false;
}

static u32 eh_seed_x86(Builder* b) {
    const Image* img = b->img;
    u32 added = 0;
    const u32 end = b->insns.count;
    for (u32 i = b->d.eh_scanned; i < end; ++i) {
        const Insn in = b->insns.data[i];
        if (in.len < 5 || in.rva + in.len > img->mem_size) continue;
        const u8 op = img->mem[in.rva];
        // Address immediates: push imm32, mov eax, imm32, mov r/m32, imm32 (clang stores the handler into the frame).
        Rva site;
        if ((op == 0x68 || op == 0xB8) && in.len == 5) site = in.rva + 1;
        else if (op == 0xC7 && in.len >= 6) site = in.rva + in.len - 4;
        else continue;
        const Rva t = abs_ptr(img, site);
        if (t == RVA_NONE) continue;
        if (op != 0xB8 && exec_at(img, t)) {
            vec_push(&b->d.eh_pushes, ChunkLink{ t, in.rva });
            // The C++ EH registration of this function: seed the __ehhandler$ stub to find its FuncInfo.
            if (!(b->bytes[t] & (BF_CODE | BF_CODE_TAIL)) && ehhandler_stub(img, t)) {
                add_seed(b, t, FN_EH);
                push_work(b, t);
                ++added;
            }
        } else if (op == 0x68) {                                 // push offset scopetable
            const u32 before = b->work.count;
            x86_scope_table(b, t, in.rva);
            added += b->work.count - before;
        } else if (op == 0xB8) {                                 // mov eax, offset FuncInfo (in __ehhandler$ stubs)
            Fh3 fh;
            if (!rdata_at(img, t, 20) || !read_fh3(img, t, &fh)) continue;
            vec_push(&b->d.cxx_refs, CxxRef{ in.rva, t, RVA_NONE });
        }
    }
    b->d.eh_scanned = end;
    // Parents of the stubs: the push of the stub start closest before the mov.
    for (u32 i = 0; i < b->d.cxx_refs.count; ++i) {
        CxxRef& c = b->d.cxx_refs.data[i];
        if (c.parent_anchor != RVA_NONE) continue;
        Rva best = RVA_NONE, anchor = RVA_NONE;
        for (u32 k = 0; k < b->d.eh_pushes.count; ++k) {
            const ChunkLink& p = b->d.eh_pushes.data[k];
            if (p.chunk <= c.anchor && c.anchor - p.chunk < 64 && (best == RVA_NONE || p.chunk > best)) { best = p.chunk; anchor = p.anchor; }
        }
        if (anchor == RVA_NONE) continue;
        c.parent_anchor = anchor;
        Fh3 fh;
        read_fh3(img, c.funcinfo, &fh);
        const u32 before = b->work.count;
        walk_fh3(b, fh, anchor, nullptr);
        added += b->work.count - before;
    }
    Vec<Rva>* nf = &b->d.not_funcs;
    if (nf->count > 1) {
        Rva* tmp = (Rva*)malloc((size_t)nf->count * sizeof(Rva));
        if (tmp) radix_sort_u32(nf->data, tmp, nf->count);
        free(tmp);
        vec_unique(nf);
    }
    return added;
}

// ---- x64: UNWIND_INFO language-specific data ----

// Reader for the FH4 compressed encoding (vcruntime ehdata4_export.h).
namespace {
struct Rd4 {
    const Image* img;
    u64 at;
    bool ok;
};
}  // namespace

static u32 rd4_uns(Rd4* r) {
    static const u8 len_tab[16] = { 1, 2, 1, 3, 1, 2, 1, 4, 1, 2, 1, 3, 1, 2, 1, 5 };
    static const u8 shift_tab[16] = { 25, 18, 25, 11, 25, 18, 25, 4, 25, 18, 25, 11, 25, 18, 25, 0 };
    if (!r->ok || r->at >= r->img->mem_size) { r->ok = false; return 0; }
    const u32 lb = r->img->mem[r->at] & 0x0F;
    const u64 end = r->at + len_tab[lb];
    u32 v;
    if (end < 4 || !rd32(r->img, end - 4, &v)) { r->ok = false; return 0; }
    r->at = end;
    return v >> shift_tab[lb];
}

static i32 rd4_int(Rd4* r) {
    u32 v;
    if (!r->ok || !rd32(r->img, r->at, &v)) { r->ok = false; return 0; }
    r->at += 4;
    return (i32)v;
}

static bool in_root(const Image* img, Rva rva, Rva root) {
    const RtFunc* rt = rva < img->mem_size ? image_rtfunc_at(img, rva) : nullptr;
    return rt && rt->root == root;
}

// FH4 FuncInfo4 at `fi` for the function `root`. Validates as it goes; false leaves partial records in build mode
// (the caller rolls them back).
static bool walk_fh4(Builder* b, Rva fi, Rva root, EhSink* sink) {
    const Image* img = b->img;
    if (!rdata_at(img, fi, 1)) return false;
    Rd4 r = { img, fi, true };
    const u8 hdr = img->mem[fi];
    r.at = fi + 1;
    if (hdr & 0x80) return false;
    if (hdr & 0x04) rd4_uns(&r);                                 // BBT flags
    const i32 unwind_map = (hdr & 0x08) ? rd4_int(&r) : 0;
    const i32 try_map = (hdr & 0x10) ? rd4_int(&r) : 0;
    const i32 ip_map = rd4_int(&r);
    if (hdr & 0x01) rd4_uns(&r);                                 // dispFrame (catch funclet)
    if (!r.ok) return false;
    auto valid_map = [&](i32 v) { return v > 0 && rdata_at(img, (Rva)v, 1); };
    if ((unwind_map && !valid_map(unwind_map)) || (try_map && !valid_map(try_map)) || (ip_map && !valid_map(ip_map))) return false;
    if (!unwind_map && !try_map && !ip_map) return false;

    if (unwind_map) {
        Rd4 u = { img, (u64)unwind_map, true };
        const u32 n = rd4_uns(&u);
        if (!u.ok || n > MAX_STATES) return false;
        u64 starts[64];
        for (u32 i = 0; i < n && u.ok; ++i) {
            const u64 entry = u.at;
            if (i < 64) starts[i] = entry;
            const u32 next_type = rd4_uns(&u);
            const u32 type = next_type & 3, next_off = next_type >> 2;
            Rva action = RVA_NONE;
            if (type == 1 || type == 2) { action = (Rva)rd4_int(&u); rd4_uns(&u); }
            else if (type == 3) action = (Rva)rd4_int(&u);
            if (!u.ok) return false;
            if (action != RVA_NONE && !exec_at(img, action)) return false;
            if (sink) {
                i32 to = -1;
                for (u32 k = 0; k < i && k < 64 && next_off; ++k)
                    if (starts[k] == entry - next_off) to = (i32)k;
                vec_push(&b->d.eh_unwinds, EhUnwind{ to, action });
                ++sink->f->unwind_count;
                ++sink->f->max_state;
                funclet(b, action, root, EHF_UNWIND);
            } else if (action != RVA_NONE && !(b->bytes[action] & (BF_CODE | BF_CODE_TAIL))) {
                add_seed(b, action, FN_EH);
                push_work(b, action);
            }
        }
        if (!u.ok) return false;
    }
    if (try_map) {
        Rd4 t = { img, (u64)try_map, true };
        const u32 n = rd4_uns(&t);
        if (!t.ok || n > MAX_RECORDS) return false;
        for (u32 i = 0; i < n; ++i) {
            const u32 lo = rd4_uns(&t), hi = rd4_uns(&t), catch_hi = rd4_uns(&t);
            const i32 handlers = rd4_int(&t);
            if (!t.ok || !valid_map(handlers)) return false;
            Rd4 h = { img, (u64)handlers, true };
            const u32 nh = rd4_uns(&h);
            if (!h.ok || nh > MAX_RECORDS) return false;
            if (sink) {
                vec_push(&b->d.eh_tries, EhTry{ (i32)lo, (i32)hi, (i32)catch_hi, b->d.eh_catches.count, nh });
                ++sink->f->try_count;
            }
            for (u32 k = 0; k < nh; ++k) {
                if (h.at >= img->mem_size) return false;
                const u8 hh = img->mem[h.at++];
                const u32 adj = (hh & 0x01) ? rd4_uns(&h) : 0;
                const Rva type = (hh & 0x02) ? (Rva)rd4_int(&h) : RVA_NONE;
                const u32 obj = (hh & 0x04) ? rd4_uns(&h) : 0;
                const Rva handler = (Rva)rd4_int(&h);
                Rva cont = RVA_NONE;
                for (u32 c = 0; c < ((hh >> 4) & 3u); ++c) {
                    const Rva v = (hh & 0x08) ? (Rva)rd4_int(&h) : root + rd4_uns(&h);
                    if (c == 0) cont = v;
                }
                if (!h.ok || !exec_at(img, handler)) return false;
                if (sink) {
                    vec_push(&b->d.eh_catches, EhCatch{ adj, type, (i32)obj, handler, cont });
                    funclet(b, handler, root, EHF_CATCH);
                } else {
                    if (!(b->bytes[handler] & (BF_CODE | BF_CODE_TAIL))) { add_seed(b, handler, FN_EH); push_work(b, handler); }
                    if (cont != RVA_NONE && in_root(img, cont, root) && !(b->bytes[cont] & (BF_CODE | BF_CODE_TAIL))) push_work(b, cont);
                }
            }
        }
    }
    if (ip_map && !(hdr & 0x02)) {
        Rd4 m = { img, (u64)ip_map, true };
        const u32 n = rd4_uns(&m);
        if (!m.ok || n > 65536) return false;
        Rva ip = root;
        for (u32 i = 0; i < n; ++i) {
            ip += rd4_uns(&m);
            const i32 state = (i32)rd4_uns(&m) - 1;
            if (!m.ok) return false;
            if (sink) {
                vec_push(&b->d.eh_ips, EhIpState{ ip, state });
                ++sink->f->ip_count;
            }
        }
    }
    return true;
}

// __C_specific_handler scope table at `data` for `root`; count of records, 0 if it isn't one.
static u32 c_scope_count(const Image* img, Rva data, Rva root) {
    u32 n;
    if (!rd32(img, data, &n) || n == 0 || n > MAX_RECORDS) return 0;
    for (u32 i = 0; i < n; ++i) {
        u32 w[4];
        for (u32 k = 0; k < 4; ++k)
            if (!rd32(img, (u64)data + 4 + i * 16 + k * 4, &w[k])) return 0;
        if (w[0] >= w[1] || !in_root(img, w[0], root) || !in_root(img, w[1] - 1, root)) return 0;
        if (w[2] > 0xFF && !exec_at(img, w[2])) return 0;
        if (w[3] && !in_root(img, w[3], root)) return 0;
    }
    return n;
}

static void pe64_eh_data(Builder* b, Rva root, Rva handler, Rva data, EhSink* sink) {
    const Image* img = b->img;
    EhFunc f = {};
    f.func = root;
    f.handler = handler;
    f.data = data;
    if (sink) sink->f = &f;

    if (const u32 n = c_scope_count(img, data, root)) {
        f.kind = EHK_CSPECIFIC;
        f.first_scope = b->d.eh_scopes.count;
        for (u32 i = 0; i < n; ++i) {
            u32 w[4];
            for (u32 k = 0; k < 4; ++k) rd32(img, (u64)data + 4 + i * 16 + k * 4, &w[k]);
            const bool finally_ = w[3] == 0;
            const Rva filter = w[2] > 0xFF && !finally_ ? w[2] : RVA_NONE;
            const Rva body = finally_ ? w[2] : w[3];
            if (sink) {
                vec_push(&b->d.eh_scopes, EhScope{ w[0], w[1], filter, body, 0, filter == RVA_NONE && !finally_ ? (i32)w[2] : 0,
                                                   (u8)(finally_ ? EHS_FINALLY : EHS_EXCEPT) });
                ++f.scope_count;
                funclet(b, filter, root, EHF_FILTER);
                funclet(b, body, root, finally_ ? EHF_FINALLY : EHF_EXCEPT);
            } else {
                // __except bodies sit inside the parent's .pdata range (cfg.cpp claims them for it).
                if (!finally_ && !(b->bytes[body] & (BF_CODE | BF_CODE_TAIL | BF_DATA))) push_work(b, body);
                const Rva fn = finally_ ? body : filter;
                if (fn != RVA_NONE && !in_root(img, fn, root) && !(b->bytes[fn] & (BF_CODE | BF_CODE_TAIL))) {
                    add_seed(b, fn, FN_EH);
                    push_work(b, fn);
                }
            }
        }
    } else {
        u32 fi;
        if (!rd32(img, data, &fi) || !fi || fi >= img->mem_size) return;
        Fh3 fh;
        const u32 mark_unw = b->d.eh_unwinds.count, mark_try = b->d.eh_tries.count, mark_cat = b->d.eh_catches.count;
        const u32 mark_ip = b->d.eh_ips.count, mark_fl = b->d.eh_funclets.count;
        f.first_unwind = mark_unw;
        f.first_try = mark_try;
        f.first_ip = mark_ip;
        if (rdata_at(img, fi, 40) && read_fh3(img, fi, &fh)) {
            f.kind = EHK_CXX3;
            f.data = fi;
            f.max_state = (u32)fh.max_state;
            walk_fh3(b, fh, RVA_NONE, sink);
        } else {
            f.kind = EHK_CXX4;
            f.data = fi;
            if (!walk_fh4(b, fi, root, sink)) {
                b->d.eh_unwinds.count = mark_unw;
                b->d.eh_tries.count = mark_try;
                b->d.eh_catches.count = mark_cat;
                b->d.eh_ips.count = mark_ip;
                b->d.eh_funclets.count = mark_fl;
                return;
            }
        }
    }
    if (sink) vec_push(&b->d.eh_funcs, f);
}

static void x64_func(Builder* b, const RtFunc* rt, EhSink* sink) {
    const Image* img = b->img;
    u8 h[4];
    if ((u64)rt->unwind + 4 > img->mem_size || (rt->unwind & 3)) return;
    memcpy(h, img->mem + rt->unwind, 4);
    const u8 flags = h[0] >> 3;
    if ((flags & 4) || !(flags & 3)) return;
    const Rva hrva = rt->unwind + 4 + (((u32)h[2] + 1) & ~1u) * 2;
    u32 handler;
    if (!rd32(img, hrva, &handler) || !exec_at(img, handler)) return;
    pe64_eh_data(b, rt->begin, handler, hrva + 4, sink);
}

// PE ARM64 unpacked .xdata (flag == 0) with bit 20 (X == 1, Exception Data Present).
static void arm64_func(Builder* b, const RtFunc* rt, EhSink* sink) {
    const Image* img = b->img;
    if (!rt->unwind || (rt->unwind & 3u) != 0) return;
    u32 hdr = 0;
    if (!rd32(img, rt->unwind, &hdr)) return;
    if (((hdr >> 18) & 3u) != 0) return;            // Version != 0
    if (((hdr >> 20) & 1u) == 0) return;            // X == 0 (no exception data)
    const bool epilog_in_hdr = ((hdr >> 21) & 1u) != 0;
    u32 epilog_count = (hdr >> 22) & 0x1Fu;
    u32 code_words = (hdr >> 27) & 0x1Fu;
    u64 off = (u64)rt->unwind + 4;
    if (epilog_count == 0 && code_words == 0) {
        u32 ext = 0;
        if (!rd32(img, off, &ext)) return;
        epilog_count = ext & 0xFFFFu;
        code_words = (ext >> 16) & 0xFFu;
        off += 4;
    }
    if (!epilog_in_hdr) off += (u64)epilog_count * 4;
    off += (u64)code_words * 4;                     // 4-byte aligned
    if (off + 4 > img->mem_size) return;
    const Rva hrva = (Rva)off;
    u32 handler = 0;
    if (!rd32(img, hrva, &handler) || !exec_at(img, handler)) return;
    pe64_eh_data(b, rt->begin, handler, hrva + 4, sink);
}

u32 eh_seed(Builder* b) {
    const Image* img = b->img;
    if (!image_is_pe(img)) return itanium_eh_seed(b);   // ELF / Mach-O landing pads (eh_itanium.cpp)
    if (img->arch == ARCH_X86) return eh_seed_x86(b);
    if ((img->arch != ARCH_X64 && img->arch != ARCH_ARM64) || b->d.eh_x64_seeded) return 0;
    b->d.eh_x64_seeded = true;
    const u32 before = b->work.count;
    for (u32 i = 0; i < img->rtfunc_count; ++i) {
        if (img->rtfuncs[i].root != img->rtfuncs[i].begin) continue;
        if (img->arch == ARCH_ARM64) arm64_func(b, &img->rtfuncs[i], nullptr);
        else x64_func(b, &img->rtfuncs[i], nullptr);
    }
    return b->work.count - before;
}

// ---- final tables ----

static u32 func_index(const Builder* b, Rva start) {
    u32 lo = 0, hi = b->funcs.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->funcs.data[mid].start < start) lo = mid + 1;
        else hi = mid;
    }
    return lo < b->funcs.count && b->funcs.data[lo].start == start ? lo : NONE;
}

// Function owning the instruction at `rva` (sorted insns, blocks reordered), or NONE.
static u32 owner_of(const Builder* b, Rva rva) {
    u32 lo = 0, hi = b->insns.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->insns.data[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo >= b->insns.count || b->insns.data[lo].rva != rva) return NONE;
    return b->blocks.data[b->insns.data[lo].block].func;
}

static const char* const FUNCLET_NAMES[] = { "filt", "except", "fin", "catch", "dtor" };

bool eh_build(Builder* b) {
    const Image* img = b->img;
    DepthState* d = &b->d;
    if (!image_is_pe(img)) {
        if (!itanium_eh_build(b)) return false;         // ELF / Mach-O: LSDAs (eh_itanium.cpp)
    } else if (img->arch == ARCH_X64 || img->arch == ARCH_ARM64) {
        for (u32 i = 0; i < img->rtfunc_count; ++i) {
            const RtFunc* rt = &img->rtfuncs[i];
            if (rt->root != rt->begin) continue;
            EhSink sink = { b, nullptr, rt->begin };
            if (img->arch == ARCH_ARM64) arm64_func(b, rt, &sink);
            else x64_func(b, rt, &sink);
        }
    } else if (img->arch == ARCH_X86) {
        for (u32 i = 0; i < d->seh_refs.count; ++i) {
            const SehRef& r = d->seh_refs.data[i];
            const u32 fo = owner_of(b, r.anchor);
            if (fo == NONE) continue;
            EhFunc f = {};
            f.func = b->funcs.data[fo].start;
            f.handler = r.handler;
            f.data = r.table;
            f.kind = r.kind;
            f.first_scope = d->eh_scopes.count;
            const Rva recs = r.kind == EHK_SEH4 ? r.table + 16 : r.table;
            const u32 n = x86_scope_records(b, recs, r.kind == EHK_SEH4 ? 0xFFFFFFFEu : 0xFFFFFFFFu);
            for (u32 k = 0; k < n; ++k) {
                u32 enclosing, filter;
                rd32(img, recs + k * 12, &enclosing);
                rd32(img, recs + k * 12 + 4, &filter);
                const Rva fr = filter ? abs_ptr(img, recs + k * 12 + 4) : RVA_NONE;
                const Rva body = abs_ptr(img, recs + k * 12 + 8);
                const u8 kind = filter ? EHS_EXCEPT : EHS_FINALLY;
                const u32 none = r.kind == EHK_SEH4 ? 0xFFFFFFFEu : 0xFFFFFFFFu;
                vec_push(&d->eh_scopes, EhScope{ RVA_NONE, RVA_NONE, fr, body, enclosing == none ? 0xFFFFFFFFu : enclosing, 0, kind });
                funclet(b, fr, f.func, EHF_FILTER);
                funclet(b, body, f.func, filter ? EHF_EXCEPT : EHF_FINALLY);
            }
            f.scope_count = n;
            vec_push(&d->eh_funcs, f);
        }
        for (u32 i = 0; i < d->cxx_refs.count; ++i) {
            const CxxRef& c = d->cxx_refs.data[i];
            const u32 fo = c.parent_anchor != RVA_NONE ? owner_of(b, c.parent_anchor) : NONE;
            Fh3 fh;
            if (fo == NONE || !read_fh3(img, c.funcinfo, &fh)) continue;
            EhFunc f = {};
            f.func = b->funcs.data[fo].start;
            const u32 stub = owner_of(b, c.anchor);
            f.handler = stub != NONE ? b->funcs.data[stub].start : RVA_NONE;
            f.data = c.funcinfo;
            f.kind = EHK_CXX3;
            f.max_state = (u32)fh.max_state;
            f.first_unwind = d->eh_unwinds.count;
            f.first_try = d->eh_tries.count;
            f.first_ip = d->eh_ips.count;
            EhSink sink = { b, &f, f.func };
            walk_fh3(b, fh, RVA_NONE, &sink);
            vec_push(&d->eh_funcs, f);
        }
    }

    // Funclets sorted by start (first record wins); x64 funclets that carry a copy of their parent's metadata
    // (FH3 catch funclets share the FuncInfo) are not EH functions of their own.
    Vec<EhFunclet>* fl = &d->eh_funclets;
    if (fl->count > 1) {
        EhFunclet* tmp = (EhFunclet*)malloc((size_t)fl->count * sizeof(EhFunclet));
        if (tmp) radix_sort(fl->data, tmp, fl->count, [](const EhFunclet& x) { return x.start; });
        free(tmp);
    }
    u32 n = 0;
    for (u32 i = 0; i < fl->count; ++i)
        if (!n || fl->data[n - 1].start != fl->data[i].start) fl->data[n++] = fl->data[i];
    fl->count = n;
    auto funclet_at = [&](Rva rva) {
        u32 lo = 0, hi = fl->count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (fl->data[mid].start < rva) lo = mid + 1;
            else hi = mid;
        }
        return lo < fl->count && fl->data[lo].start == rva ? &fl->data[lo] : nullptr;
    };
    u32 m = 0;
    for (u32 i = 0; i < d->eh_funcs.count; ++i) {
        const EhFunc& f = d->eh_funcs.data[i];
        const EhFunclet* x = funclet_at(f.func);
        if (x && x->parent != f.func) continue;
        d->eh_funcs.data[m++] = f;
    }
    d->eh_funcs.count = m;
    if (m > 1) {
        EhFunc* tmp = (EhFunc*)malloc((size_t)m * sizeof(EhFunc));
        if (tmp) radix_sort(d->eh_funcs.data, tmp, m, [](const EhFunc& f) { return f.func; });
        free(tmp);
    }

    // Funclets that are functions: flag and name them <parent>$<kind>$<n>.
    u32 counters[5] = {};
    Rva last_parent = RVA_NONE;
    for (u32 i = 0; i < fl->count; ++i) {
        const EhFunclet& x = fl->data[i];
        const u32 fi = func_index(b, x.start);
        if (fi == NONE || x.start == x.parent) continue;
        Func* fn = &b->funcs.data[fi];
        fn->flags |= FN_EH;
        if (fn->name) continue;
        if (x.parent != last_parent) { memset(counters, 0, sizeof(counters)); last_parent = x.parent; }
        const u32 pi = func_index(b, x.parent);
        char pname[256];
        const char* parent = nullptr;
        if (pi != NONE && b->funcs.data[pi].name) parent = b->funcs.data[pi].name;
        else if (const Symbol* s = program_symbol_at(b->prog, x.parent)) parent = s->name;
        if (!parent) {
            snprintf(pname, sizeof(pname), "sub_%llX", (unsigned long long)(img->base + x.parent));
            parent = pname;
        }
        char tmp[300];
        const int len = snprintf(tmp, sizeof(tmp), "%s$%s$%u", parent, FUNCLET_NAMES[x.kind < 5 ? x.kind : 0], counters[x.kind < 5 ? x.kind : 0]++);
        fn->name = arena_strdup(&b->a->arena, tmp, (u64)(len < (int)sizeof(tmp) ? len : (int)sizeof(tmp) - 1));
    }
    return true;
}
