// Bytecode analysis (docs/MANAGED.md §2.4): methods come from the module tables with exact extents, so there is no
// discovery — each method is decoded linearly through the ISA table, cut into blocks at branch / switch / EH targets,
// and gets a Func with its exact extent. Xrefs come from the decoders' branch / call / data operands, strings from the
// module's literal pools. The result is merged into the generation's tables after the x86 passes ran (which never see
// bytecode: IsaRanges are data to them), renumbering functions and blocks.
#include "analysis/internal.h"
#include "analysis/crypto.h"
#include "core/sort.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/module.h"
#include <stdlib.h>

namespace {

constexpr u32 MAX_SWITCH_TARGETS = 1u << 16;

struct VmBuild {
    Vec<Insn> insns;
    Vec<Block> blocks;
    Vec<Edge> edges;
    Vec<Func> funcs;
    Vec<Xref> xrefs;
    Vec<StrLit> strings;
    u32 bad;                    // methods whose decoding stopped at an undecodable byte
};

struct SwitchEdge {
    u32 insn;                   // index into the method's instructions
    Rva target;
};

struct WorkMethod {
    Rva start, end;
    u32 mid;                    // VmMethod index, or VM_NONE for FN_USER
    u32 flags;                  // FuncFlags
    u8 isa;
};

void free_build(VmBuild* v) {
    vec_free(&v->insns); vec_free(&v->blocks); vec_free(&v->edges); vec_free(&v->funcs);
    vec_free(&v->xrefs); vec_free(&v->strings);
}

bool is_deleted(const AnalysisOptions* o, Rva rva) {
    u32 lo = 0, hi = o->deleted_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (o->deleted[mid] < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < o->deleted_count && o->deleted[lo] == rva;
}

bool in_user_data(const AnalysisOptions* o, Rva rva) {
    for (u32 i = 0; i < o->data_count; ++i) {
        const AnalysisRange& r = o->data[i];
        if (rva >= r.rva && rva - r.rva < r.size) return true;
    }
    return false;
}

void mark_user_data(u8* bytes, u32 mem, const AnalysisOptions* o, Rva lo, Rva hi) {
    for (u32 i = 0; i < o->data_count; ++i) {
        const AnalysisRange& r = o->data[i];
        if (r.rva >= hi || r.rva >= mem) continue;
        const u64 rend = (u64)r.rva + r.size;
        const Rva a = r.rva > lo ? r.rva : lo;
        const Rva b = rend < hi ? (Rva)rend : hi;
        for (Rva k = a; k < b && k < mem; ++k) bytes[k] = (u8)((bytes[k] & ~(BF_CODE | BF_CODE_TAIL)) | BF_DATA);
    }
}

u8 xref_kind_of_flow(u8 flow) {
    switch (flow) {
        case FLOW_CALL: case FLOW_CALL_IND: case FLOW_CALL_NORET: return XREF_CALL;
        default: return XREF_JUMP;
    }
}

u8 xref_kind_of_access(u8 acc) { return acc == VACC_WRITE ? XREF_WRITE : acc == VACC_OFFSET ? XREF_OFFSET : XREF_READ; }

u32 block_at(const Vec<Block>& blocks, u32 first, Rva rva) {
    u32 lo = first, hi = blocks.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (blocks.data[mid].start < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < blocks.count && blocks.data[lo].start == rva ? lo : NONE;
}

void mark(u8* bytes, u32 mem, Rva rva, u64 n, u8 set, u8 clear) {
    for (u64 k = 0; k < n && rva + k < mem; ++k) bytes[rva + k] = (u8)((bytes[rva + k] & ~clear) | set);
}

// One method or user-defined bytecode range: decode, blocks, edges, function. Returns false only when out of memory.
bool build_method_range(const Analysis* a, const AnalysisOptions* o, VmBuild* v, u8 isa, Rva start, Rva end, u32 mid,
                        u32 flags, Vec<Insn>* mi, Vec<Rva>* leaders, Vec<SwitchEdge>* sw) {
    const Image* img = &a->prog->img;
    const VmModule* mod = img->vm;
    const IsaDesc* row = isa_desc(isa);
    if (!row || !row->decode || start >= img->mem_size || end <= start) return true;
    if (end > img->mem_size) end = img->mem_size;
    if (in_user_data(o, start)) return true;
    IsaCtx ctx = {};
    ctx.img = img;
    ctx.mod = mod;
    ctx.method = mid;
    ctx.func = start;
    ctx.func_size = end - start;
    ctx.cs_base = X86_CS_UNKNOWN;
    ctx.version = mod ? mod->version : 0;
    mi->count = leaders->count = sw->count = 0;
    mark(a->bytes, img->mem_size, start, end - start, 0, BF_DATA);
    mark_user_data(a->bytes, img->mem_size, o, start, end);
    if (!vec_push(leaders, start)) return false;
    Rva targets[256];
    for (Rva r = start; r < end;) {
        if (a->bytes[r] & BF_DATA) {
            while (r < end && (a->bytes[r] & BF_DATA)) ++r;
            if (r < end && !vec_push(leaders, r)) return false;
            continue;
        }
        VmInsn vi;
        if (!isa_decode(&ctx, isa, r, &vi)) {           // desynchronized: the rest of the method is data
            mark(a->bytes, img->mem_size, r, end - r, BF_DATA, 0);
            ++v->bad;
            break;
        }
        if (vi.len == 0 || vi.len > end - r) {
            mark(a->bytes, img->mem_size, r, end - r, BF_DATA, 0);
            ++v->bad;
            break;
        }
        // Stop / split if an instruction would cross into a user-marked data range.
        Rva hit_data = RVA_NONE;
        for (u32 k = 1; k < vi.len; ++k)
            if (a->bytes[r + k] & BF_DATA) { hit_data = r + k; break; }
        if (hit_data != RVA_NONE) {
            mark(a->bytes, img->mem_size, r, hit_data - r, BF_DATA, BF_CODE | BF_CODE_TAIL);
            r = hit_data;
            continue;
        }
        if (vi.flags & VMI_DATA) {
            mark(a->bytes, img->mem_size, r, vi.len, BF_DATA, 0);
            r += vi.len;
            if (r < end && !vec_push(leaders, r)) return false;
            continue;
        }
        const u8 len = (u8)(vi.len < 255 ? vi.len : 255);
        Insn in = { r, len, vi.flow, vi.op, vi.target != RVA_NONE ? vi.target : vi.ref, 0 };
        if (!vec_push(mi, in)) return false;
        mark(a->bytes, img->mem_size, r, 1, BF_CODE, 0);
        mark(a->bytes, img->mem_size, r + 1, len - 1u, BF_CODE_TAIL, 0);
        if (vi.len > 255) mark(a->bytes, img->mem_size, r + 255, vi.len - 255u, BF_DATA, 0);
        if (vi.target != RVA_NONE && vi.target < img->mem_size &&
            !vec_push(&v->xrefs, Xref{ r, vi.target, xref_kind_of_flow(vi.flow) }))
            return false;
        if (vi.ref != RVA_NONE && vi.ref < img->mem_size && !vec_push(&v->xrefs, Xref{ r, vi.ref, xref_kind_of_access(vi.ref_kind) }))
            return false;
        if ((vi.flow == FLOW_JMP || vi.flow == FLOW_JCC) && vi.target >= start && vi.target < end && !vec_push(leaders, vi.target))
            return false;
        if ((vi.flags & VMI_SWITCH) && row->targets) {
            u32 total = row->targets(&ctx, &vi, targets, ARRAY_COUNT(targets));
            if (total > MAX_SWITCH_TARGETS) total = MAX_SWITCH_TARGETS;
            Rva* all = targets;
            if (total > ARRAY_COUNT(targets)) {         // large table: ask again with room for all of it
                all = (Rva*)malloc((size_t)total * sizeof(Rva));
                if (!all) return false;
                const u32 again = row->targets(&ctx, &vi, all, total);
                if (again < total) total = again;
            }
            bool ok = true;
            for (u32 k = 0; k < total && ok; ++k) {
                const Rva t = all[k];
                if (t < start || t >= end) continue;
                ok = vec_push(leaders, t) && vec_push(sw, SwitchEdge{ mi->count - 1, t }) && vec_push(&v->xrefs, Xref{ r, t, XREF_JUMP });
            }
            if (all != targets) free(all);
            if (!ok) return false;
        } else if ((vi.flow == FLOW_CALL_IND || (isa == ISA_WASM && vi.op == 0x13)) && row->targets) {
            const u32 total = row->targets(&ctx, &vi, targets, ARRAY_COUNT(targets));
            const u32 lim = total < ARRAY_COUNT(targets) ? total : ARRAY_COUNT(targets);
            for (u32 k = 0; k < lim; ++k) {
                const Rva t = targets[k];
                if (t < img->mem_size && !vec_push(&v->xrefs, Xref{ r, t, XREF_CALL })) return false;
            }
        }
        r += vi.len;
        if (flow_ends_block(vi.flow) && r < end && !vec_push(leaders, r)) return false;
    }
    if (mod && mid != VM_NONE && mid < mod->method_count) {
        const VmMethod& m = mod->methods[mid];
        for (u32 e = m.first_eh; e < (u32)m.first_eh + m.eh_count && e < mod->eh_count; ++e) {
            const VmEh& h = mod->ehs[e];
            const Rva pts[4] = { h.try_start, h.try_end, h.handler, h.filter };
            for (Rva p : pts)
                if (p >= start && p < end && !vec_push(leaders, p)) return false;
        }
    }
    if (!mi->count) return true;
    {   // sort + unique leaders (small: insertion-free radix sort)
        Rva* tmp = (Rva*)malloc((size_t)leaders->count * sizeof(Rva));
        if (!tmp) return false;
        radix_sort_u32(leaders->data, tmp, leaders->count);
        free(tmp);
        vec_unique(leaders);
    }

    // Blocks: a new one at every leader and after every gap (data between instructions).
    const u32 func_id = v->funcs.count;
    const u32 first_block = v->blocks.count;
    const u32 first_insn = v->insns.count;
    u32 li = 0;
    for (u32 i = 0; i < mi->count; ++i) {
        Insn in = mi->data[i];
        while (li < leaders->count && leaders->data[li] < in.rva) ++li;
        const bool leader = li < leaders->count && leaders->data[li] == in.rva;
        const Insn* prev = i ? &mi->data[i - 1] : nullptr;
        const bool gap = prev && prev->rva + prev->len != in.rva;
        if (!prev || leader || gap || flow_ends_block(prev->flow)) {
            Block b = {};
            b.start = in.rva;
            b.first_insn = first_insn + i;
            b.func = func_id;
            if (!vec_push(&v->blocks, b)) return false;
            a->bytes[in.rva] |= BF_BLOCK_START;
        }
        Block& b = v->blocks.data[v->blocks.count - 1];
        ++b.insn_count;
        b.size = in.rva + in.len - b.start;
        in.block = v->blocks.count - 1;
        if (!vec_push(&v->insns, in)) return false;
    }
    // Edges.
    for (u32 bi = first_block; bi < v->blocks.count; ++bi) {
        Block& b = v->blocks.data[bi];
        b.first_edge = v->edges.count;
        const Insn& last = v->insns.data[b.first_insn + b.insn_count - 1];
        const u32 next = bi + 1 < v->blocks.count && v->blocks.data[bi + 1].start == last.rva + last.len ? bi + 1 : NONE;
        auto edge = [&](u32 to, u8 kind) { return to == NONE || vec_push(&v->edges, Edge{ bi, to, kind }); };
        bool ok = true;
        switch (last.flow) {
            case FLOW_RET: b.flags |= BLK_RET; break;
            case FLOW_TRAP: case FLOW_INVALID: b.flags |= BLK_TRAP; break;
            case FLOW_JMP_IND: b.flags |= BLK_INDIRECT; break;
            case FLOW_JMP: ok = edge(block_at(v->blocks, first_block, last.target), EDGE_JUMP); break;
            case FLOW_JCC:
                ok = edge(block_at(v->blocks, first_block, last.target), EDGE_COND_TAKEN) && edge(next, EDGE_COND_FALL);
                break;
            case FLOW_JMP_TABLE: {
                b.flags |= BLK_SWITCH;
                const u32 local = b.first_insn + b.insn_count - 1 - first_insn;
                u32 prev_to = NONE;
                for (u32 k = 0; k < sw->count && ok; ++k) {
                    if (sw->data[k].insn != local) continue;
                    const u32 to = block_at(v->blocks, first_block, sw->data[k].target);
                    if (to == prev_to) continue;
                    bool dup = false;
                    for (u32 e = b.first_edge; e < v->edges.count && !dup; ++e) dup = v->edges.data[e].to == to;
                    if (!dup) ok = edge(to, EDGE_SWITCH);
                    prev_to = to;
                }
                break;
            }
            default: ok = edge(next, EDGE_FALL); break;
        }
        if (!ok) return false;
        b.edge_count = (u16)(v->edges.count - b.first_edge);
    }

    Func f = {};
    f.start = start;
    f.end = end;
    f.first_block = first_block;
    f.block_count = v->blocks.count - first_block;
    f.entry_block = first_block;
    f.insn_count = mi->count;
    f.flags = flags;
    f.isa = isa;
    if (mod && mid != VM_NONE && mid < mod->method_count) {
        char name[512];
        const u32 n = vm_method_display(mod, mid, name, sizeof(name));
        f.name = n ? arena_strdup((Arena*)&a->arena, name, n) : nullptr;
    }
    a->bytes[start] |= BF_FUNC_START;
    return vec_push(&v->funcs, f);
}

bool build_strings(const Analysis* a, const AnalysisOptions* o, VmBuild* v) {
    const Image* img = &a->prog->img;
    const VmModule* mod = img->vm;
    // User-defined strings come first so they win at the same RVA.
    for (u32 i = 0; i < o->string_count; ++i) {
        const AnalysisRange& u = o->strings[i];
        const Rva r = u.rva;
        if (r >= img->mem_size) continue;
        const u64 lim = (u64)r + (u.size ? u.size : 4096u);
        const Rva end = (Rva)(lim < img->mem_size ? lim : img->mem_size);
        const bool wide = r + 1 < end && img->mem[r] && !img->mem[r + 1];
        const u32 cs = wide ? 2u : 1u;
        u32 n = 0;
        if (wide) while (r + (u64)n * 2 + 1 < end && n < 4096 && (img->mem[r + n * 2] | img->mem[r + n * 2 + 1])) ++n;
        else while (r + n < end && n < 4096 && img->mem[r + n]) ++n;
        while (n && ((u64)n + 1) * cs > img->mem_size - r) --n;
        if (!n) continue;
        if (!vec_push(&v->strings, StrLit{ r, n, wide ? (u8)STR_UTF16 : (u8)STR_ASCII })) return false;
        const u64 bytes = (u64)n * cs;
        mark(a->bytes, img->mem_size, r, bytes, BF_STRING, 0);
    }
    for (u32 i = 0; i < mod->string_count; ++i) {
        const VmString& s = mod->strings[i];
        const u64 bytes = (u64)s.len * (s.enc == VSE_UTF16 ? 2 : 1);
        if (s.rva >= img->mem_size || bytes > img->mem_size - s.rva) continue;
        if (!vec_push(&v->strings, StrLit{ s.rva, s.len, s.enc == VSE_UTF16 ? (u8)STR_UTF16 : (u8)STR_ASCII })) return false;
        mark(a->bytes, img->mem_size, s.rva, bytes ? bytes : 1, BF_STRING, 0);
    }
    return true;
}

Rva default_user_func_end(const Image* img, const VmModule* mod, Rva start) {
    // Inside a known method (e.g. a deleted method): stay within that method's extent.
    if (mod) {
        const u32 m = vm_method_at(mod, start);
        if (m != VM_NONE && m < mod->method_count) {
            const Rva mend = mod->methods[m].code + mod->methods[m].code_size;
            if (mend > start && mend <= img->mem_size) return mend;
        }
    }
    for (u32 i = 0; i < img->isa_range_count; ++i) {
        const IsaRange& r = img->isa_ranges[i];
        const Rva rend = r.rva + r.size;
        if (start >= r.rva && start < rend) return rend <= img->mem_size ? rend : img->mem_size;
    }
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment& s = img->segs[i];
        const Rva send = s.rva + s.vsize;
        if (start >= s.rva && start < send) return send <= img->mem_size ? send : img->mem_size;
    }
    return img->mem_size;
}

template <class T> T* arena_array(Analysis* a, u32 n) { return arena_push_array<T>(&a->arena, n ? n : 1); }

// Merges the bytecode tables into a's (x86 results first; the two never share addresses).
bool merge(Analysis* a, VmBuild* v) {
    const u32 xf = a->func_count, vf = v->funcs.count;
    const u32 xb = a->block_count, vb = v->blocks.count;
    const u32 xi = a->insn_count, vi = v->insns.count;
    const u32 nf = xf + vf, nb = xb + vb, ni = xi + vi, ne = a->edge_count + v->edges.count;
    Func* F = arena_array<Func>(a, nf);
    Block* B = arena_array<Block>(a, nb);
    Insn* I = arena_array<Insn>(a, ni);
    Edge* E = arena_array<Edge>(a, ne);
    Frame* FR = arena_array<Frame>(a, nf);
    u32* map_f = (u32*)malloc(((size_t)nf + nb + ni + 3) * sizeof(u32));   // x86 ids first, then bytecode ids
    if (!F || !B || !I || !E || !FR || !map_f) { free(map_f); return false; }
    u32* map_b = map_f + nf + 1;
    u32* map_i = map_b + nb + 1;
    // Functions by start.
    u32 p = 0, q = 0, n = 0;
    while (p < xf || q < vf) {
        const bool take_x = q == vf || (p < xf && a->funcs[p].start < v->funcs.data[q].start);
        if (take_x) { map_f[p] = n; F[n] = a->funcs[p]; FR[n] = a->frames.frames ? a->frames.frames[p] : Frame{}; ++p; }
        else { map_f[xf + q] = n; F[n] = v->funcs.data[q]; FR[n] = Frame{}; ++q; }
        ++n;
    }
    // Instructions by rva.
    p = q = n = 0;
    while (p < xi || q < vi) {
        const bool take_x = q == vi || (p < xi && a->insns[p].rva < v->insns.data[q].rva);
        if (take_x) { map_i[p] = n; I[n++] = a->insns[p++]; }
        else { map_i[xi + q] = n; I[n++] = v->insns.data[q++]; }
    }
    // Blocks grouped by function in the new function order, then any block no function lists.
    for (u32 k = 0; k < nb; ++k) map_b[k] = NONE;
    u32 nb_out = 0;
    auto take_block = [&](u32 src_id) {     // src_id: x86 id, or xb + bytecode id
        map_b[src_id] = nb_out;
        B[nb_out++] = src_id < xb ? a->blocks[src_id] : v->blocks.data[src_id - xb];
    };
    // Function sources are known from the merge order: walk the two lists again.
    p = q = 0;
    for (u32 f = 0; f < nf; ++f) {
        const bool take_x = q == vf || (p < xf && a->funcs[p].start < v->funcs.data[q].start);
        const u32 first = take_x ? a->funcs[p].first_block : xb + v->funcs.data[q].first_block;
        const u32 count = take_x ? a->funcs[p].block_count : v->funcs.data[q].block_count;
        const u32 new_first = nb_out;
        for (u32 k = 0; k < count; ++k)
            if (first + k < nb && map_b[first + k] == NONE) take_block(first + k);
        F[f].first_block = new_first;
        F[f].block_count = nb_out - new_first;
        if (take_x) ++p;
        else ++q;
    }
    for (u32 k = 0; k < nb; ++k)
        if (map_b[k] == NONE) take_block(k);
    // Remap blocks, edges, instructions, functions.
    u32 ne_out = 0;
    for (u32 src = 0; src < nb; ++src) {
        const bool x = src < xb;
        const Block& ob = x ? a->blocks[src] : v->blocks.data[src - xb];
        Block& b = B[map_b[src]];
        b.first_insn = ob.insn_count && (x ? ob.first_insn < xi : ob.first_insn < vi) ? map_i[x ? ob.first_insn : xi + ob.first_insn] : 0;
        b.func = ob.func < (x ? xf : vf) ? map_f[x ? ob.func : xf + ob.func] : NONE;
    }
    // Edges must stay grouped per block in the new block order.
    u32* src_of = (u32*)malloc(((size_t)nb + 1) * sizeof(u32));
    if (!src_of) { free(map_f); return false; }
    for (u32 src = 0; src < nb; ++src) src_of[map_b[src]] = src;
    for (u32 dst = 0; dst < nb; ++dst) {
        const u32 src = src_of[dst];
        const bool x = src < xb;
        const Block& ob = x ? a->blocks[src] : v->blocks.data[src - xb];
        const Edge* es = x ? a->edges : v->edges.data;
        const u32 es_count = x ? a->edge_count : v->edges.count;
        B[dst].first_edge = ne_out;
        for (u32 e = ob.first_edge; e < (u32)ob.first_edge + ob.edge_count && e < es_count; ++e) {
            const u32 off = x ? 0 : xb;
            if (es[e].from + off >= nb || es[e].to + off >= nb) continue;
            E[ne_out++] = Edge{ map_b[es[e].from + off], map_b[es[e].to + off], es[e].kind };
        }
        B[dst].edge_count = (u16)(ne_out - B[dst].first_edge);
    }
    free(src_of);
    for (u32 k = 0; k < ni; ++k) {
        const bool x = k < xi;
        const u32 ob = x ? a->insns[k].block : v->insns.data[k - xi].block;
        I[map_i[k]].block = ob < (x ? xb : vb) ? map_b[x ? ob : xb + ob] : NONE;
    }
    p = q = 0;
    for (u32 f = 0; f < nf; ++f) {
        const bool take_x = q == vf || (p < xf && a->funcs[p].start < v->funcs.data[q].start);
        const u32 eb = take_x ? a->funcs[p].entry_block : xb + v->funcs.data[q].entry_block;
        F[f].entry_block = eb < nb ? map_b[eb] : F[f].first_block;
        if (take_x) ++p;
        else ++q;
    }
    // Function ids stored in other tables.
    for (u32 k = 0; k < a->crypto_count; ++k)
        if (a->crypto[k].func < xf) a->crypto[k].func = map_f[a->crypto[k].func];
    for (u32 k = 0; k < a->syscall_count; ++k)
        if (a->syscalls[k].func < xf) a->syscalls[k].func = map_f[a->syscalls[k].func];
    free(map_f);
    a->funcs = F; a->func_count = nf;
    a->blocks = B; a->block_count = nb;
    a->insns = I; a->insn_count = ni;
    a->edges = E; a->edge_count = ne_out;
    a->frames.frames = FR;
    an_build_lookup(a);

    // Xrefs: both sets, sorted by (to, from), duplicates keep the lowest kind; then the by-from index.
    const u32 nx = a->xref_count + v->xrefs.count;
    Xref* X = arena_array<Xref>(a, nx);
    Xref* tmp = (Xref*)malloc((size_t)(nx ? nx : 1) * sizeof(Xref));
    if (!X || !tmp) { free(tmp); return false; }
    if (a->xref_count) memcpy(X, a->xrefs, (size_t)a->xref_count * sizeof(Xref));
    if (v->xrefs.count) memcpy(X + a->xref_count, v->xrefs.data, (size_t)v->xrefs.count * sizeof(Xref));
    radix_sort(X, tmp, nx, [](const Xref& x) { return ((u64)x.to << 32) | x.from; });
    free(tmp);
    u32 m = 0;
    for (u32 k = 0; k < nx; ++k) {
        if (m && X[m - 1].to == X[k].to && X[m - 1].from == X[k].from) {
            if (X[k].kind < X[m - 1].kind) X[m - 1].kind = X[k].kind;
            continue;
        }
        X[m++] = X[k];
        if (X[k].to < a->prog->img.mem_size) a->bytes[X[k].to] |= BF_XREF_TO;
    }
    struct Key { u64 key; u32 index; };
    Key* keys = (Key*)malloc((size_t)(m ? m : 1) * sizeof(Key) * 2);
    u32* by_from = arena_array<u32>(a, m);
    if (!keys || !by_from) { free(keys); return false; }
    for (u32 k = 0; k < m; ++k) keys[k] = { ((u64)X[k].from << 32) | X[k].to, k };
    radix_sort(keys, keys + m, m, [](const Key& k) { return k.key; });
    for (u32 k = 0; k < m; ++k) by_from[k] = keys[k].index;
    free(keys);
    a->xrefs = X;
    a->xref_count = m;
    a->xrefs_by_from = by_from;

    // Strings: merged by rva, one per address.
    const u32 ns = a->string_count + v->strings.count;
    StrLit* S = arena_array<StrLit>(a, ns);
    StrLit* stmp = (StrLit*)malloc((size_t)(ns ? ns : 1) * sizeof(StrLit));
    if (!S || !stmp) { free(stmp); return false; }
    if (v->strings.count) memcpy(S, v->strings.data, (size_t)v->strings.count * sizeof(StrLit));     // module literals win
    if (a->string_count) memcpy(S + v->strings.count, a->strings, (size_t)a->string_count * sizeof(StrLit));
    radix_sort(S, stmp, ns, [](const StrLit& s) { return (u64)s.rva; });
    free(stmp);
    u32 w = 0;
    for (u32 k = 0; k < ns; ++k)
        if (!w || S[w - 1].rva != S[k].rva) S[w++] = S[k];
    a->strings = S;
    a->string_count = w;
    return true;
}

}  // namespace

bool vm_empty_tables(Analysis* a) {
    a->insns = arena_array<Insn>(a, 0);
    a->blocks = arena_array<Block>(a, 0);
    a->edges = arena_array<Edge>(a, 0);
    a->funcs = arena_array<Func>(a, 0);
    a->xrefs = arena_array<Xref>(a, 0);
    a->xrefs_by_from = arena_array<u32>(a, 0);
    a->strings = arena_array<StrLit>(a, 0);
    a->sig_hits = arena_array<SigHit>(a, 0);
    a->seg_runs = arena_array<SegRun>(a, 0);
    a->switches = arena_array<SwitchTable>(a, 0);
    a->eh = { arena_array<EhFunc>(a, 0), 0, arena_array<EhScope>(a, 0), 0, arena_array<EhTry>(a, 0), 0,
              arena_array<EhCatch>(a, 0), 0, arena_array<EhUnwind>(a, 0), 0, arena_array<EhIpState>(a, 0), 0,
              arena_array<EhFunclet>(a, 0), 0, arena_array<EhCallSite>(a, 0), 0 };
    a->rtti = { arena_array<RttiClass>(a, 0), 0, arena_array<RttiBase>(a, 0), 0, arena_array<Vtable>(a, 0), 0 };
    a->frames = { arena_array<Frame>(a, 0), arena_array<FrameSlot>(a, 0), 0 };
    a->labels = arena_array<MetaLabel>(a, 0);
    return a->insns && a->blocks && a->edges && a->funcs && a->xrefs && a->xrefs_by_from && a->strings && a->sig_hits &&
           a->seg_runs && a->switches && a->eh.funcs && a->eh.scopes && a->eh.tries && a->eh.catches && a->eh.unwinds &&
           a->eh.ips && a->eh.funclets && a->eh.sites && a->rtti.classes && a->rtti.bases && a->rtti.vtables &&
           a->frames.frames && a->frames.slots && a->labels;
}

bool vm_analyze(Analysis* a, const AnalysisOptions* opts) {
    static const AnalysisOptions no_opts = {};
    const AnalysisOptions* o = opts ? opts : &no_opts;
    const Image* img = &a->prog->img;
    for (u32 f = 0; f < a->func_count; ++f) a->funcs[f].isa = an_isa_at(a, a->funcs[f].start);
    const VmModule* mod = img->vm;
    if (!mod || !mod->frozen) return true;
    mark_user_data(a->bytes, img->mem_size, o, 0, img->mem_size);

    Vec<WorkMethod> work = {};
    bool ok = true;
    for (u32 k = 0; k < mod->by_code_count && ok; ++k) {
        const u32 mid = mod->by_code[k];
        if (mid >= mod->method_count) continue;
        const VmMethod& m = mod->methods[mid];
        if (!m.code_size || m.code >= img->mem_size) continue;
        if (is_deleted(o, m.code) || in_user_data(o, m.code)) continue;
        const Rva end = (u64)m.code + m.code_size <= img->mem_size ? m.code + m.code_size : img->mem_size;
        const u32 flags = FN_SYMBOL | (mod->entry_method == mid ? FN_ENTRY : 0);
        ok = vec_push(&work, WorkMethod{ m.code, end, mid, flags, m.isa });
    }
    for (u32 i = 0; i < o->func_count && ok; ++i) {
        const UserFuncHint& h = o->funcs[i];
        if (h.start >= img->mem_size || is_deleted(o, h.start) || in_user_data(o, h.start)) continue;
        const u8 isa = image_isa_at(img, h.start);
        if (isa_is_native(isa)) continue;
        bool exists = false;
        for (u32 j = 0; j < work.count && !exists; ++j)
            if (work.data[j].start == h.start) { work.data[j].flags |= FN_USER; exists = true; }
        if (exists) continue;
        Rva end = (h.end != RVA_NONE && h.end > h.start) ? h.end : default_user_func_end(img, mod, h.start);
        if (end > img->mem_size) end = img->mem_size;
        if (end <= h.start) continue;
        ok = vec_push(&work, WorkMethod{ h.start, end, VM_NONE, FN_USER, isa });
    }
    if (ok && work.count > 1) {
        WorkMethod* tmp = (WorkMethod*)malloc((size_t)work.count * sizeof(WorkMethod));
        if (!tmp) { ok = false; }
        else {
            radix_sort(work.data, tmp, work.count, [](const WorkMethod& w) { return w.start; });
            free(tmp);
            u32 uniq = 0;
            for (u32 i = 0; i < work.count; ++i) {
                if (uniq && work.data[uniq - 1].start == work.data[i].start) continue;
                work.data[uniq++] = work.data[i];
            }
            work.count = uniq;
            for (u32 i = 0; i + 1 < work.count; ++i)
                if (work.data[i].end > work.data[i + 1].start) work.data[i].end = work.data[i + 1].start;
        }
    }

    VmBuild v = {};
    Vec<Insn> mi = {};
    Vec<Rva> leaders = {};
    Vec<SwitchEdge> sw = {};
    for (u32 k = 0; k < work.count && ok; ++k) {
        const WorkMethod& w = work.data[k];
        if (w.end > w.start)
            ok = build_method_range(a, o, &v, w.isa, w.start, w.end, w.mid, w.flags, &mi, &leaders, &sw);
    }
    vec_free(&work);
    vec_free(&mi);
    vec_free(&leaders);
    vec_free(&sw);
    ok = ok && build_strings(a, o, &v) && merge(a, &v);
    a->stats.bad_paths += v.bad;
    free_build(&v);
    return ok;
}

bool vm_analyze(Analysis* a) { return vm_analyze(a, nullptr); }
