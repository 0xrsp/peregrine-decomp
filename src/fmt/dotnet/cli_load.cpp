// .NET image hook (docs/MANAGED.md §3.2, mg-found §4): a PE with a CLR header gets its module tables from the
// metadata — TypeDefs -> types, MethodDefs -> methods (IL bodies with exact extents, EH clauses), TypeRefs /
// MemberRefs / P/Invoke methods -> references (import slots), #US -> literals, manifest resources, a `.meta` segment
// with one slot per TypeDef / Field / body-less MethodDef so operands and xrefs have addresses, the embedded portable
// PDB, ReadyToRun entry points and native (C++/CLI) bodies as named x86 functions.
#include "fmt/dotnet/cli_module.h"
#include "fmt/dotnet/cli_sig.h"
#include "fmt/vm/vm_format.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include "core/decompress.h"
#include "core/vec.h"
#include "core/file.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

u16 rd16(const u8* p) { return (u16)(p[0] | p[1] << 8); }
u32 rd32(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }

constexpr u32 MAX_EH_CLAUSES = 1u << 16;   // per method

bool clr_applies(const Image* img) {
    Rva rva;
    u32 size;
    return img->format == FMT_PE && cli_pe_dir(img, 14, &rva, &size);
}

// Bytes [rva, rva + n) of the image, null when outside.
const u8* at(const Image* img, Rva rva, u32 n) {
    return rva < img->mem_size && n <= img->mem_size - rva ? img->mem + rva : nullptr;
}

// ---- display names (VmModule.display) ----

void method_name(CliOut* o, const CliModule* c, u32 rid) {
    const u32 t = rid <= cli_rows(&c->meta, CLT_METHODDEF) ? c->method_type[rid - 1] : 0;
    if (t) {
        cli_type_tok(o, &c->meta, cli_tok(CLT_TYPEDEF, t), nullptr);
        cli_put(o, "::");
    }
    cli_put(o, cli_string(&c->meta, cli_cell(&c->meta, CLT_METHODDEF, rid, 3)));
}

u32 display(const VmModule* m, u8 what, u32 id, char* buf, u32 cap) {
    const CliModule* c = (const CliModule*)m->user;
    CliOut o = cli_out(buf, cap);
    if (!c) return 0;
    const CliMeta* md = &c->meta;
    if (what == 0) {
        if (id < m->method_count) method_name(&o, c, c->vm_method_rid[id]);
    } else if (what == 1) {
        if (id < m->type_count) cli_type_tok(&o, md, cli_tok(CLT_TYPEDEF, id + 1), nullptr);
    } else if (id < m->ref_count) {
        const u32 tok = c->ref_tok[id];
        switch (c->ref_origin[id]) {
            case CRO_TYPEREF: cli_type_tok(&o, md, tok, nullptr); break;
            case CRO_PINVOKE: cli_put(&o, vm_str(m, m->refs[id].name)); break;
            case CRO_MEMBERREF: {
                const u32 rid = cli_tok_rid(tok);
                const u32 parent = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(md, CLT_MEMBERREF, rid, 0));
                if (cli_tok_table(parent) == CLT_MODULEREF)
                    cli_putf(&o, "[.module %s]", cli_string(md, cli_cell(md, CLT_MODULEREF, cli_tok_rid(parent), 0)));
                else if (parent) cli_type_tok(&o, md, parent, nullptr);
                cli_put(&o, "::");
                cli_put(&o, cli_string(md, cli_cell(md, CLT_MEMBERREF, rid, 1)));
                break;
            }
        }
    }
    return o.n;
}

// Assembly / module a TypeRef chain resolves to ("System.Runtime", "user32.dll"), "" when local / unknown.
const char* scope_name(const CliMeta* m, u32 tok, u32 depth = 0) {
    if (depth > 32 || !cli_tok_valid(m, tok)) return "";
    switch (cli_tok_table(tok)) {
        case CLT_TYPEREF: {
            const u32 rs = cli_coded_token(CLC_RESOLUTIONSCOPE, cli_cell(m, CLT_TYPEREF, cli_tok_rid(tok), 0));
            return rs == tok ? "" : scope_name(m, rs, depth + 1);
        }
        case CLT_ASSEMBLYREF: return cli_string(m, cli_cell(m, CLT_ASSEMBLYREF, cli_tok_rid(tok), 6));
        case CLT_MODULEREF: return cli_string(m, cli_cell(m, CLT_MODULEREF, cli_tok_rid(tok), 0));
        case CLT_TYPESPEC: {                        // generic instantiation: the generic type's scope
            const u8* p;
            u32 n;
            if (!cli_blob(m, cli_cell(m, CLT_TYPESPEC, cli_tok_rid(tok), 0), &p, &n) || n < 3 || p[0] != 0x15) return "";
            const u8* q = p + 2;
            u32 v;
            if (!cli_uncompress(&q, p + n, &v)) return "";
            return scope_name(m, cli_coded_token(CLC_TYPEDEFORREF, v), depth + 1);
        }
        default: return "";
    }
}

bool blob_equal(const CliMeta* m, u32 a, u32 b) {
    const u8 *pa, *pb;
    u32 na, nb;
    if (a == b) return true;
    return cli_blob(m, a, &pa, &na) && cli_blob(m, b, &pb, &nb) && na == nb && !memcmp(pa, pb, na);
}

// TypeDef a MemberRef parent stands for (TypeDef, or a TypeSpec instantiating a TypeDef), 0.
u32 parent_typedef(const CliMeta* m, u32 parent) {
    if (cli_tok_table(parent) == CLT_TYPEDEF && cli_tok_valid(m, parent)) return cli_tok_rid(parent);
    if (cli_tok_table(parent) != CLT_TYPESPEC || !cli_tok_valid(m, parent)) return 0;
    const u8* p;
    u32 n;
    if (!cli_blob(m, cli_cell(m, CLT_TYPESPEC, cli_tok_rid(parent), 0), &p, &n) || n < 3 || p[0] != 0x15) return 0;
    const u8* q = p + 2;
    u32 v;
    if (!cli_uncompress(&q, p + n, &v)) return 0;
    const u32 t = cli_coded_token(CLC_TYPEDEFORREF, v);
    return cli_tok_table(t) == CLT_TYPEDEF && cli_tok_valid(m, t) ? cli_tok_rid(t) : 0;
}

// Local definition a MemberRef names (same name + signature in the TypeDef), 0.
u32 resolve_local(const CliMeta* m, u32 rid) {
    const u32 parent = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(m, CLT_MEMBERREF, rid, 0));
    if (cli_tok_table(parent) == CLT_METHODDEF && cli_tok_valid(m, parent)) return parent;      // vararg call site
    const u32 t = parent_typedef(m, parent);
    if (!t) return 0;
    const char* name = cli_string(m, cli_cell(m, CLT_MEMBERREF, rid, 1));
    const u32 sig = cli_cell(m, CLT_MEMBERREF, rid, 2);
    const u8* sp;
    u32 sn;
    const bool field = cli_blob(m, sig, &sp, &sn) && sn && sp[0] == CLI_CC_FIELD;
    u32 a, b;
    cli_list(m, CLT_TYPEDEF, t, field ? 4 : 5, field ? CLT_FIELD : CLT_METHODDEF, &a, &b);
    for (u32 i = a; i < b; ++i) {
        const u32 r = cli_list_row(m, field ? CLT_FIELD : CLT_METHODDEF, i);
        if (!r) continue;
        if (strcmp(cli_string(m, cli_cell(m, field ? CLT_FIELD : CLT_METHODDEF, r, field ? 1 : 3)), name)) continue;
        if (blob_equal(m, cli_cell(m, field ? CLT_FIELD : CLT_METHODDEF, r, field ? 2 : 4), sig))
            return cli_tok(field ? CLT_FIELD : CLT_METHODDEF, r);
    }
    return 0;
}

// ---- method bodies (II.25.4) ----

bool parse_body(VmLoadCtx* c, Rva rva, CliBody* b, Vec<CliEhClause>* clauses) {
    const Image* img = c->img;
    const u8* h = at(img, rva, 1);
    if (!h) return false;
    b->hdr = rva;
    if ((h[0] & 3) == 2) {                          // tiny
        b->code = rva + 1;
        b->code_size = h[0] >> 2;
        b->max_stack = 8;
        b->body_size = 1 + b->code_size;
        return at(img, b->code, b->code_size) != nullptr;
    }
    if ((h[0] & 3) != 3 || !(h = at(img, rva, 12))) return false;
    const u16 flags = rd16(h);
    const u32 hsize = (flags >> 12) * 4u;
    if (hsize < 12) return false;
    b->fat = 1;
    b->init_locals = (flags & 0x10) != 0;
    b->max_stack = rd16(h + 2);
    b->code_size = rd32(h + 4);
    b->locals_tok = rd32(h + 8);
    b->code = rva + hsize;
    if (!at(img, b->code, b->code_size)) return false;
    u64 end = (u64)b->code + b->code_size;
    bool more = (flags & 0x08) != 0;
    for (u32 guard = 0; more && guard < 64; ++guard) {
        const Rva s = (Rva)((end + 3) & ~3ull);
        const u8* q = at(img, s, 4);
        if (!q) { vm_warn(c, ".NET: EH section of the body at 0x%X truncated", rva); break; }
        const u8 kind = q[0];
        const bool fat = (kind & 0x40) != 0;
        const u32 size = fat ? (u32)q[1] | (u32)q[2] << 8 | (u32)q[3] << 16 : q[1];
        if (size < 4 || !at(img, s, size)) { vm_warn(c, ".NET: bad EH section at 0x%X", s); break; }
        if (kind & 1) {
            const u32 csize = fat ? 24 : 12, n = (size - 4) / csize;
            for (u32 i = 0; i < n && clauses->count < (1u << 24); ++i) {
                const u8* e = q + 4 + i * csize;
                CliEhClause x;
                if (fat) {
                    x = { rd32(e), rd32(e + 4), rd32(e + 8), rd32(e + 12), rd32(e + 16), rd32(e + 20) };
                } else {
                    x = { rd16(e), rd16(e + 2), e[4], rd16(e + 5), e[7], rd32(e + 8) };
                }
                if (b->eh_count < MAX_EH_CLAUSES - 1 && vec_push(clauses, x)) ++b->eh_count;
            }
        }
        end = (u64)s + size;
        more = (kind & 0x80) != 0;
    }
    b->body_size = (u32)(end - rva);
    return true;
}

// ---- ReadyToRun (MethodDefEntryPoints -> RUNTIME_FUNCTIONs) ----

struct NativeReader {
    const Image* img;
    bool bad;
    u8 u8_(u32 off) { const u8* p = at(img, off, 1); if (!p) { bad = true; return 0; } return *p; }
    u32 read(u32 off, u32 size) {
        const u8* p = at(img, off, size);
        if (!p) { bad = true; return 0; }
        return size == 1 ? p[0] : size == 2 ? rd16(p) : rd32(p);
    }
    // NativeFormat variable-length unsigned (1-5 bytes, low bits = length).
    u32 decode(u32 off, u32* v) {
        const u8 b = u8_(off);
        if (!(b & 1)) { *v = b >> 1; return off + 1; }
        if (!(b & 2)) { *v = b >> 2 | (u32)u8_(off + 1) << 6; return off + 2; }
        if (!(b & 4)) { *v = b >> 3 | (u32)u8_(off + 1) << 5 | (u32)u8_(off + 2) << 13; return off + 3; }
        if (!(b & 8)) { *v = b >> 4 | (u32)u8_(off + 1) << 4 | (u32)u8_(off + 2) << 12 | (u32)u8_(off + 3) << 20; return off + 4; }
        if (!(b & 16)) { *v = read(off + 1, 4); return off + 5; }
        bad = true;
        *v = 0;
        return off + 1;
    }
};

// NativeArray lookup (block size 16): offset of element `index`, false when absent.
bool native_array_get(NativeReader* r, u32 base, u32 count, u32 entry_size, u32 index, u32* out) {
    if (index >= count) return false;
    const u32 bs = 16;
    const u32 width = entry_size == 0 ? 1 : entry_size == 1 ? 2 : 4;
    const u64 slot = (u64)base + (u64)width * (index / bs);
    if (slot > r->img->mem_size) return false;
    const u64 off0 = (u64)base + r->read((u32)slot, width);
    if (r->bad || off0 > r->img->mem_size) return false;
    u32 off = (u32)off0;
    for (u32 bit = bs >> 1; bit > 0; bit >>= 1) {
        u32 val;
        const u32 off2 = r->decode(off, &val);
        if (r->bad) return false;
        if (index & bit) {
            if (val & 2) {
                const u64 next = (u64)off + (val >> 2);
                if (next > r->img->mem_size) return false;
                off = (u32)next;
                continue;
            }
        } else if (val & 1) {
            off = off2;
            continue;
        }
        if ((val & 3) == 0 && (val >> 2) == (index & (bs - 1))) { off = off2; break; }
        return false;
    }
    *out = off;
    return true;
}

// NativeFormat variable-length signed integer (1-5 bytes, low bits = length). Returns bytes read, 0 on error.
u32 nf_read_signed(const u8* p, const u8* end, i32* out) {
    if (p >= end) return 0;
    const u8 b = p[0];
    if (!(b & 1)) { *out = (i32)(i8)b >> 1; return 1; }
    if (!(b & 2)) {
        if (end - p < 2) return 0;
        const i16 v = (i16)((u16)b | (u16)p[1] << 8);
        *out = (i32)v >> 2;
        return 2;
    }
    if (!(b & 4)) {
        if (end - p < 3) return 0;
        const u32 u = (u32)b | (u32)p[1] << 8 | (u32)p[2] << 16;
        *out = (i32)(u << 8) >> 11;
        return 3;
    }
    if (!(b & 8)) {
        if (end - p < 4) return 0;
        const u32 u = (u32)b | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24;
        *out = (i32)u >> 4;
        return 4;
    }
    if (!(b & 16)) {
        if (end - p < 5) return 0;
        *out = (i32)rd32(p + 1);
        return 5;
    }
    return 0;
}

u32 r2r_tidy(char* s) {
    char* w = s;
    for (const char* r = s; *r;) {
        if (!strncmp(r, "class ", 6)) { r += 6; continue; }
        if (!strncmp(r, "valuetype ", 10)) { r += 10; continue; }
        if (*r == '[') {
            const char* e = strchr(r, ']');
            const char ch = r[1];
            const bool is_scope = e && e > r + 1 && ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_');
            if (is_scope) { r = e + 1; continue; }
        }
        *w++ = *r++;
    }
    *w = 0;
    return (u32)(w - s);
}

bool typedef_is_valuetype(const CliMeta* md, u32 type_rid) {
    if (!type_rid || type_rid > cli_rows(md, CLT_TYPEDEF)) return false;
    const u32 ext = cli_coded_token(CLC_TYPEDEFORREF, cli_cell(md, CLT_TYPEDEF, type_rid, 3));
    const u8 tt = cli_tok_table(ext);
    if ((tt != CLT_TYPEREF && tt != CLT_TYPEDEF) || !cli_tok_valid(md, ext)) return false;
    const u32 er = cli_tok_rid(ext);
    return !strcmp(cli_string(md, cli_cell(md, tt, er, 2)), "System") &&
           !strcmp(cli_string(md, cli_cell(md, tt, er, 1)), "ValueType");
}

// InstanceMethodEntryPoints (section 109): NativeHashtable mapping instantiated generic method signatures to
// MethodEntryPoints (RUNTIME_FUNCTION indices).
void load_r2r_instances(VmLoadCtx* c, CliModule* m, Rva inst_rva, u32 inst_size, Rva rf, u32 nfunc, Vec<CliR2rMethod>* out) {
    const Image* img = c->img;
    const u8* p = at(img, inst_rva, inst_size);
    if (!p || inst_size < 3) return;
    const u8* const pend = p + inst_size;
    const u32 hdr = p[0];
    const u32 shift = hdr >> 2, esize = hdr & 3;
    if (shift > 24 || esize > 2) return;
    const u32 buckets = 1u << shift, isz = 1u << esize;
    const u8* const base = p + 1;
    const u64 limit = (u64)(pend - base);
    if ((u64)(buckets + 1) * isz > limit) return;
    auto bucket = [&](u32 i) -> u32 {
        u32 v = 0;
        memcpy(&v, base + (u64)i * isz, isz);
        return v;
    };
    const CliMeta* md = &m->meta;
    const u32 nmethods = cli_rows(md, CLT_METHODDEF);
    NativeReader r = { img, false };
    u64 prev_e = 0;
    constexpr u32 MAX_INST = 1u << 18;
    for (u32 b = 0; b < buckets && out->count < MAX_INST; ++b) {
        u64 q = bucket(b);
        const u64 e = bucket(b + 1);
        if (q < prev_e || e < q || e > limit) break;
        prev_e = e;
        while (q < e && out->count < MAX_INST) {
            ++q;                                            // low byte of hash
            if (q >= e) break;
            const u8* const atp = base + q;
            i32 delta = 0;
            const u32 n = nf_read_signed(atp, base + e, &delta);
            if (!n) break;
            q += n;
            const i64 entry_off = (atp - p) + (i64)delta;
            if (entry_off <= 0 || entry_off >= (i64)inst_size) continue;
            const u8* ep = p + entry_off;
            u32 flags = 0, v = 0;
            if (!cli_uncompress(&ep, pend, &flags)) continue;
            if (flags & 0x80) {                             // SIG_UPDATE_CONTEXT: external module
                u32 mod_idx = 0;
                if (!cli_uncompress(&ep, pend, &mod_idx) || mod_idx) continue;
            }
            char owner[400];
            CliOut ow = cli_out(owner, sizeof(owner));
            bool owner_vt = false;
            if (flags & 0x40) {                             // SIG_OWNER_TYPE
                if (ep < pend && *ep == 0x3F) {
                    ++ep;
                    u32 mod_idx = 0;
                    if (!cli_uncompress(&ep, pend, &mod_idx) || mod_idx) continue;
                }
                if (ep < pend && (*ep == 0x11 || (*ep == 0x15 && ep + 1 < pend && ep[1] == 0x11))) owner_vt = true;
                if (!cli_sig_type(&ow, md, &ep, pend, nullptr)) continue;
            }
            if (!cli_uncompress(&ep, pend, &v)) continue;
            if (flags & 0x08) continue;                     // SIG_SLOT_OR_INDEX
            u32 rid = 0;
            if (flags & 0x10) {                             // SIG_MEMBERREF
                if (v && v <= cli_rows(md, CLT_MEMBERREF)) {
                    const u32 loc = m->memberref_local[v - 1];
                    if (cli_tok_table(loc) == CLT_METHODDEF && cli_tok_valid(md, loc)) rid = cli_tok_rid(loc);
                }
            } else if (v && v <= nmethods) {
                rid = v;
            }
            if (!rid) continue;
            char margs[400];
            CliOut ma = cli_out(margs, sizeof(margs));
            if (flags & 0x04) {                             // SIG_METHOD_INST
                u32 ng = 0;
                if (!cli_uncompress(&ep, pend, &ng) || ng > 32) continue;
                cli_put(&ma, "<");
                bool ok = true;
                for (u32 i = 0; i < ng && ok; ++i) {
                    if (i) cli_put(&ma, ", ");
                    if (ep < pend && *ep == 0x3F) {
                        ++ep;
                        u32 mod_idx = 0;
                        if (!cli_uncompress(&ep, pend, &mod_idx) || mod_idx) { ok = false; break; }
                    }
                    ok = cli_sig_type(&ma, md, &ep, pend, nullptr);
                }
                if (!ok) continue;
                cli_put(&ma, ">");
            }
            if (flags & 0x20) {                             // SIG_CONSTRAINED
                char cb[256];
                CliOut co = cli_out(cb, sizeof(cb));
                if (!cli_sig_type(&co, md, &ep, pend, nullptr)) continue;
            }
            if (ep >= pend) continue;
            const Rva ep_rva = inst_rva + (u32)(ep - p);
            r.bad = false;
            u32 id = 0;
            r.decode(ep_rva, &id);
            if (r.bad) continue;
            id = (id & 1) ? id >> 2 : id >> 1;
            if (id >= nfunc) continue;
            const u8* f = at(img, rf + id * 12, 12);
            if (!f) continue;
            const Rva begin = rd32(f), end = rd32(f + 4);
            bool dup = false;
            for (u32 k = 0; k < out->count && !dup; ++k) dup = out->data[k].begin == begin;
            if (dup) continue;
            char full[1024];
            CliOut fo = cli_out(full, sizeof(full));
            if (ow.n) {
                cli_put(&fo, owner);
                cli_put(&fo, "::");
                cli_put(&fo, cli_string(md, cli_cell(md, CLT_METHODDEF, rid, 3)));
            } else {
                method_name(&fo, m, rid);
            }
            if (ma.n) cli_put(&fo, margs);
            const u32 flen = r2r_tidy(full);
            const char* nm = arena_strdup(c->arena, full, flen);
            const bool shared = (ow.n && strstr(owner, "__Canon")) || (ma.n && strstr(margs, "__Canon"));
            bool needs_ctx = false;
            if (shared) {
                const u8* sp = nullptr;
                u32 sn = 0;
                CliMethodSig ms = {};
                if (cli_blob(md, cli_cell(md, CLT_METHODDEF, rid, 4), &sp, &sn) && cli_method_sig(sp, sn, &ms)) {
                    const bool hasthis = (ms.conv & CLI_CC_HASTHIS) != 0;
                    const bool is_gen_meth = (ms.conv & CLI_CC_GENERIC) != 0;
                    const bool is_vt = owner_vt || typedef_is_valuetype(md, m->method_type[rid - 1]);
                    needs_ctx = !hasthis || is_gen_meth || is_vt;
                }
            }
            CliR2rMethod x = {};
            x.method_rid = rid;
            x.begin = begin;
            x.end = end;
            x.funcs = 1;
            x.rf_index = id;
            x.name = nm;
            x.shared_generic = shared;
            x.needs_generic_ctx = needs_ctx;
            vec_push(out, x);
        }
    }
}

void load_r2r(VmLoadCtx* c, CliModule* m) {
    const Image* img = c->img;
    const u8* h = at(img, m->hdr.native_rva, 16);
    if (!h || rd32(h) != 0x00525452) return;
    m->r2r = true;
    m->r2r_major = rd16(h + 4);
    m->r2r_minor = rd16(h + 6);
    m->r2r_flags = rd32(h + 8);
    const u32 nsec = rd32(h + 12);
    Rva rf = 0, ep = 0, inst_ep = 0;
    u32 rf_size = 0, inst_ep_size = 0;
    for (u32 i = 0; i < nsec && i < 256; ++i) {
        const u8* s = at(img, m->hdr.native_rva + 16 + i * 12, 12);
        if (!s) break;
        const u32 type = rd32(s), rva = rd32(s + 4), size = rd32(s + 8);
        if (type == 102) { rf = rva; rf_size = size; }
        else if (type == 103) ep = rva;
        else if (type == 101 && at(img, rva, size)) { m->r2r_imports = rva; m->r2r_imports_size = size; }
        else if (type == 106 && at(img, rva, size)) { m->r2r_thunks = rva; m->r2r_thunks_size = size; }
        else if (type == 109 && at(img, rva, size)) { inst_ep = rva; inst_ep_size = size; }
        else if (type == 112 && size >= 16 && size < 64 * MiB) {
            const u8* mp = at(img, rva, size);
            if (mp && !memcmp(mp, "BSJB", 4)) {
                u8* copy = (u8*)arena_push(c->arena, size, 16);
                char err[128];
                if (copy) {
                    memcpy(copy, mp, size);
                    if (cli_meta_parse(copy, size, &m->r2r_manifest, err, sizeof(err))) m->has_r2r_manifest = true;
                }
            }
        } else if (type == 100 && at(img, rva, size) && size && size < 256) {
            m->r2r_compiler = arena_strdup(c->arena, (const char*)img->mem + rva, strnlen((const char*)img->mem + rva, size));
        }
    }
    if (!rf || (!ep && !inst_ep) || img->arch != ARCH_X64) {
        if (rf && (ep || inst_ep)) vm_warn(c, ".NET ReadyToRun: only x64 entry points are named");
        return;
    }
    const u32 nfunc = rf_size / 12;
    const u32 methods = cli_rows(&m->meta, CLT_METHODDEF);
    Vec<CliR2rMethod> all = {};
    if (ep) {
        NativeReader r = { img, false };
        u32 hv = 0;
        const u32 base = r.decode(ep, &hv);
        const u32 count = hv >> 2, esize = hv & 3;
        if (!r.bad) {
            for (u32 i = 0; i < methods && i < count; ++i) {
                u32 off = 0;
                r.bad = false;
                if (!native_array_get(&r, base, count, esize, i, &off)) continue;
                u32 id = 0;
                off = r.decode(off, &id);
                if (r.bad) continue;
                id = (id & 1) ? id >> 2 : id >> 1;          // bit 0: fixups follow (bit 1: delta-encoded offset)
                if (id >= nfunc) continue;
                const u8* f = at(img, rf + id * 12, 12);
                if (!f) continue;
                CliR2rMethod x = {};
                x.method_rid = i + 1;
                x.begin = rd32(f);
                x.end = rd32(f + 4);
                x.funcs = 1;
                x.rf_index = id;
                vec_push(&all, x);
            }
        }
    }
    if (inst_ep && inst_ep_size) load_r2r_instances(c, m, inst_ep, inst_ep_size, rf, nfunc, &all);
    m->r2r_methods = arena_push_array<CliR2rMethod>(c->arena, all.count ? all.count : 1);
    if (!m->r2r_methods) { vec_free(&all); return; }
    if (all.count) memcpy(m->r2r_methods, all.data, (size_t)all.count * sizeof(CliR2rMethod));
    m->r2r_count = all.count;
    vec_free(&all);
    // Funclets / cold parts: the RUNTIME_FUNCTIONs after a method's first one, below the next method's start.
    Rva* begins = arena_push_array<Rva>(c->arena, m->r2r_count ? m->r2r_count : 1);
    if (!begins) return;
    for (u32 k = 0; k < m->r2r_count; ++k) begins[k] = m->r2r_methods[k].begin;
    qsort(begins, m->r2r_count, sizeof(Rva), [](const void* a, const void* b) {
        const Rva x = *(const Rva*)a, y = *(const Rva*)b;
        return x < y ? -1 : x > y;
    });
    for (u32 k = 0; k < m->r2r_count; ++k) {
        CliR2rMethod& x = m->r2r_methods[k];
        u32 lo = 0, hi = m->r2r_count;              // first start after this method's
        while (lo < hi) { const u32 mid = (lo + hi) / 2; if (begins[mid] <= x.begin) lo = mid + 1; else hi = mid; }
        const Rva next = lo < m->r2r_count ? begins[lo] : RVA_NONE;
        for (u32 id = x.rf_index + 1; id < nfunc && x.funcs < 64; ++id) {
            const u8* f = at(img, rf + id * 12, 12);
            if (!f || rd32(f) < x.end || rd32(f) >= next) break;
            ++x.funcs;
        }
    }
    m->r2r_rf = rf;
    m->r2r_rf_count = nfunc;
}

// ---- portable PDB (debug directory: CodeView path, embedded MPDB) ----

// A portable PDB given with --pdb (LoadOptions.pdb_path): the image hook has no other way to find one next to the file.
void load_given_pdb(VmLoadCtx* c, CliModule* m) {
    if (!c->opts || !c->opts->pdb_path || !c->opts->pdb_path[0]) return;
    wchar_t w[1100];
    MappedFile f = {};
    if (!wide_from_utf8(w, 1100, c->opts->pdb_path) || !file_map(&f, w)) return;
    if (f.size >= 4 && f.size < 512 * MiB && !memcmp(f.data, "BSJB", 4)) {
        u8* copy = (u8*)arena_push(c->arena, f.size, 16);
        char err[128];
        if (copy) {
            memcpy(copy, f.data, f.size);
            if (cli_meta_parse(copy, (u32)f.size, &m->pdb, err, sizeof(err)) && m->pdb.has_pdb_stream) {
                m->has_pdb = true;
                m->pdb_external = true;
                m->pdb_data = copy;
                m->pdb_size = (u32)f.size;
                cli_pdb_intern_docs(m);
            } else {
                vm_warn(c, ".NET: --pdb is not a portable PDB");
            }
        }
    }
    file_unmap(&f);
}

void load_debug(VmLoadCtx* c, CliModule* m) {
    const Image* img = c->img;
    Rva rva;
    u32 size;
    load_given_pdb(c, m);
    if (!cli_pe_dir(img, 6, &rva, &size)) return;
    for (u32 i = 0; i < size / 28 && i < 64; ++i) {
        const u8* d = at(img, rva + i * 28, 28);
        if (!d) break;
        const u32 type = rd32(d + 12), dsize = rd32(d + 16), drva = rd32(d + 20), dfile = rd32(d + 24);
        const u8* p = drva ? at(img, drva, dsize) : nullptr;
        if (!p && dfile < img->file_size && dsize <= img->file_size - dfile) p = img->file + dfile;
        if (!p) continue;
        if (type == 2 && dsize > 24 && rd32(p) == 0x53445352) {        // RSDS
            const u32 n = (u32)strnlen((const char*)p + 24, dsize - 24);
            snprintf(m->pdb_path, sizeof(m->pdb_path), "%.*s", (int)n, (const char*)p + 24);
        } else if (type == 17 && dsize > 8 && rd32(p) == 0x4244504D && !m->has_pdb) {     // "MPDB" + size + deflate
            const u32 want = rd32(p + 4);
            if (!want || want > 256 * MiB) { vm_warn(c, ".NET: embedded PDB size %u rejected", want); continue; }
            DecBuf out = {};
            const u8 st = inflate_raw(p + 8, dsize - 8, ct_budget_cap(want), &out, nullptr);
            if (st != DEC_OK || out.size != want || !ct_budget_charge(out.size, dsize)) {
                vm_warn(c, ".NET: embedded PDB not decoded (%s)", dec_status_name(st));
                dec_free(&out);
                continue;
            }
            u8* copy = (u8*)arena_push(c->arena, out.size, 16);
            if (copy) memcpy(copy, out.data, out.size);
            dec_free(&out);
            char err[128];
            if (copy && cli_meta_parse(copy, want, &m->pdb, err, sizeof(err))) {
                m->has_pdb = true;
                m->pdb_data = copy;
                m->pdb_size = want;
                cli_pdb_intern_docs(m);
            } else if (copy) {
                vm_warn(c, ".NET: embedded PDB: %s", err);
            }
        }
    }
}

// ---- markers ----

void scan_markers(CliModule* m) {
    const CliMeta* md = &m->meta;
    static const struct { const char* name; const char* tool; } MARKS[] = {
        { "ConfusedByAttribute", "ConfuserEx" }, { "DotfuscatorAttribute", "Dotfuscator" },
        { "PoweredByAttribute", "SmartAssembly" }, { "BabelAttribute", "Babel" }, { "BabelObfuscatorAttribute", "Babel" },
        { "ObfuscatedByGoliath", "Goliath.NET" }, { "YanoAttribute", "Yano" }, { "ZYXDNGuarder", "DNGuard" },
        { "ProtectedWithCryptoObfuscatorAttribute", "Crypto Obfuscator" }, { "ProcessedByXenocode", "Xenocode" },
        { "ObfuscatedByAgileDotNetAttribute", "Agile.NET" }, { "SecureTeam.Attributes.ObfuscatedByAgileDotNetAttribute", "Agile.NET" },
        { "NETSpywareAttribute", "Spices.Net" }, { "ObfuscatedByCliSecureAttribute", "CliSecure" },
        { "EMyPID_8234_", ".NET Reactor" }, { "__DotfuscatorAttribute", "Dotfuscator" }, { "MaxtoCodeAttribute", "MaxtoCode" },
    };
    auto note = [&](const char* tool) {
        for (u32 i = 0; i < m->obfuscator_count; ++i)
            if (!strcmp(m->obfuscators[i], tool)) return;
        if (m->obfuscator_count < ARRAY_COUNT(m->obfuscators)) m->obfuscators[m->obfuscator_count++] = tool;
    };
    const u8 tabs[2] = { CLT_TYPEREF, CLT_TYPEDEF };
    u32 weird = 0, names = 0;
    for (u8 tab : tabs) {
        const u32 rows = cli_rows(md, tab);
        for (u32 r = 1; r <= rows; ++r) {
            const char* n = cli_string(md, cli_cell(md, tab, r, 1));
            for (const auto& k : MARKS)
                if (!strcmp(n, k.name)) note(k.tool);
            if (strstr(n, "Eazfuscator")) note("Eazfuscator.NET");
            if (tab == CLT_TYPEDEF && r > 1) {
                ++names;
                bool odd = !n[0];
                for (const char* q = n; *q && !odd; ++q) {
                    const u8 ch = (u8)*q;
                    odd = ch < 0x20 || (ch >= 0x7F && ch < 0xC0) || ch == 0x7F;
                }
                // invisible / private-use characters (U+200B.., U+E000..) are typical of renaming obfuscators
                if (!odd && (strstr(n, "\xE2\x80\x8B") || strstr(n, "\xE2\x80\xAE") || (u8)n[0] == 0xEE)) odd = true;
                weird += odd;
            }
        }
    }
    if (names >= 10 && weird * 5 >= names) note("unknown (renamed identifiers)");
}

void scan_framework(CliModule* m) {
    const CliMeta* md = &m->meta;
    const u32 rows = cli_rows(md, CLT_CUSTOMATTRIBUTE);
    for (u32 r = 1; r <= rows; ++r) {
        const u32 ctor = cli_coded_token(CLC_CUSTOMATTRIBUTETYPE, cli_cell(md, CLT_CUSTOMATTRIBUTE, r, 1));
        const u32 t = cli_ca_type(md, ctor);
        if (cli_tok_table(t) != CLT_TYPEREF) continue;
        if (strcmp(cli_string(md, cli_cell(md, CLT_TYPEREF, cli_tok_rid(t), 1)), "TargetFrameworkAttribute")) continue;
        const u8* p;
        u32 n;
        if (cli_blob(md, cli_cell(md, CLT_CUSTOMATTRIBUTE, r, 2), &p, &n)) cli_ca_first_string(md, p, n, m->framework, sizeof(m->framework));
        return;
    }
}

// ---- the hook ----

template <class T> T* arr(Arena* a, u32 n) { return arena_push_array<T>(a, n ? n : 1); }

// The PE loader's import / export names point into img->mem, which moves when segments are appended (.meta here,
// .extern in vm_module_finish): copy them into the arena first.
bool detach_mem_strings(Image* img, Arena* arena) {
    const u8* lo = img->mem;
    const u8* hi = img->mem + img->mem_size;
    auto fix = [&](const char** s) {
        if (!*s || (const u8*)*s < lo || (const u8*)*s >= hi) return true;
        *s = arena_strdup(arena, *s, strnlen(*s, (size_t)(hi - (const u8*)*s)));
        return *s != nullptr;
    };
    for (u32 i = 0; i < img->import_count; ++i)
        if (!fix(&img->imports[i].dll) || !fix(&img->imports[i].name) || !fix(&img->imports[i].version) || !fix(&img->imports[i].display)) return false;
    for (u32 i = 0; i < img->export_count; ++i)
        if (!fix(&img->exports[i].name) || !fix(&img->exports[i].forward) || !fix(&img->exports[i].display)) return false;
    for (u32 i = 0; i < img->sym_count; ++i)
        if (!fix(&img->syms[i].name) || !fix(&img->syms[i].display)) return false;
    return true;
}

bool clr_load(VmLoadCtx* c) {
    Image* img = c->img;
    Arena* arena = c->arena;
    VmModule* mod = c->mod;
    CliModule* m = arena_push_array<CliModule>(arena, 1);
    if (!m || !detach_mem_strings(img, arena)) return false;
    if (!cli_header(img, &m->hdr)) { vm_warn(c, ".NET: CLR header without metadata"); return false; }
    const u8* root = at(img, m->hdr.md_rva, m->hdr.md_size);
    if (!root) { vm_warn(c, ".NET: metadata outside the image"); return false; }
    // The image memory moves when segments are appended: keep the metadata in the arena.
    u8* copy = (u8*)arena_push(arena, m->hdr.md_size, 16);
    if (!copy) return false;
    memcpy(copy, root, m->hdr.md_size);
    char err[160];
    if (!cli_meta_parse(copy, m->hdr.md_size, &m->meta, err, sizeof(err))) { vm_warn(c, ".NET: %s", err); return false; }
    if (m->meta.warnings[0]) vm_warn(c, ".NET metadata: %s", m->meta.warnings);
    m->img = img;
    m->mod = mod;
    m->arena = arena;
    m->md_rva = m->hdr.md_rva;
    m->us_rva = m->meta.us.p ? m->md_rva + (u32)(m->meta.us.p - copy) : RVA_NONE;
    mod->user = m;
    mod->display = display;
    mod->version = (u32)m->hdr.major << 16 | m->hdr.minor;
    mod->producer = arena_strdup(arena, m->meta.version, strlen(m->meta.version));

    const CliMeta* md = &m->meta;
    const u32 ntypes = cli_rows(md, CLT_TYPEDEF), nmethods = cli_rows(md, CLT_METHODDEF), nfields = cli_rows(md, CLT_FIELD);
    const u32 ntyperefs = cli_rows(md, CLT_TYPEREF), nmrefs = cli_rows(md, CLT_MEMBERREF);
    m->method_vm = arr<u32>(arena, nmethods);
    m->vm_method_rid = arr<u32>(arena, nmethods);
    m->method_type = arr<u32>(arena, nmethods);
    m->field_type = arr<u32>(arena, nfields);
    m->method_addr = arr<Rva>(arena, nmethods);
    m->method_ref = arr<u32>(arena, nmethods);
    m->field_addr = arr<Rva>(arena, nfields);
    m->typedef_addr = arr<Rva>(arena, ntypes);
    m->typeref_ref = arr<u32>(arena, ntyperefs);
    m->memberref_ref = arr<u32>(arena, nmrefs);
    m->memberref_local = arr<u32>(arena, nmrefs);
    m->bodies = arr<CliBody>(arena, nmethods);
    if (!m->method_vm || !m->vm_method_rid || !m->method_type || !m->field_type || !m->method_addr || !m->method_ref ||
        !m->field_addr || !m->typedef_addr || !m->typeref_ref || !m->memberref_ref || !m->memberref_local || !m->bodies)
        return false;
    for (u32 i = 0; i < nmethods; ++i) { m->method_vm[i] = VM_NONE; m->method_ref[i] = VM_NONE; m->method_addr[i] = RVA_NONE; m->bodies[i].hdr = RVA_NONE; }
    for (u32 i = 0; i < nfields; ++i) m->field_addr[i] = RVA_NONE;
    for (u32 i = 0; i < ntypes; ++i) m->typedef_addr[i] = RVA_NONE;

    // Owners.
    for (u32 t = 1; t <= ntypes; ++t) {
        u32 a, b;
        cli_list(md, CLT_TYPEDEF, t, 5, CLT_METHODDEF, &a, &b);
        for (u32 i = a; i < b; ++i)
            if (const u32 r = cli_list_row(md, CLT_METHODDEF, i); r && r <= nmethods && !m->method_type[r - 1]) m->method_type[r - 1] = t;
        cli_list(md, CLT_TYPEDEF, t, 4, CLT_FIELD, &a, &b);
        for (u32 i = a; i < b; ++i)
            if (const u32 r = cli_list_row(md, CLT_FIELD, i); r && r <= nfields && !m->field_type[r - 1]) m->field_type[r - 1] = t;
    }

    // References: P/Invoke imports, TypeRefs, MemberRefs (those not resolving to local definitions).
    Vec<u32> ref_tok = {};
    Vec<u8> ref_origin = {};
    auto add_ref = [&](const VmRef& r, u32 tok, u8 origin) {
        const u32 id = vm_add_ref(mod, r);
        if (id == VM_NONE) return id;
        if (!vec_push(&ref_tok, tok) || !vec_push(&ref_origin, origin)) return VM_NONE;
        return id;
    };
    const u32 nimpl = cli_rows(md, CLT_IMPLMAP);
    for (u32 r = 1; r <= nimpl; ++r) {
        const u32 fwd = cli_coded_token(CLC_MEMBERFORWARDED, cli_cell(md, CLT_IMPLMAP, r, 1));
        if (cli_tok_table(fwd) != CLT_METHODDEF || !cli_tok_valid(md, fwd)) continue;
        const u32 rid = cli_tok_rid(fwd);
        const char* entry = cli_string(md, cli_cell(md, CLT_IMPLMAP, r, 2));
        if (!entry[0]) entry = cli_string(md, cli_cell(md, CLT_METHODDEF, rid, 3));
        const u32 mr = cli_cell(md, CLT_IMPLMAP, r, 3);
        VmRef x = {};
        x.scope = vm_intern(mod, cli_string(md, cli_cell(md, CLT_MODULEREF, mr, 0)));
        x.name = vm_intern(mod, entry);
        x.kind = VREF_METHOD;
        m->method_ref[rid - 1] = add_ref(x, fwd, CRO_PINVOKE);
    }
    for (u32 r = 1; r <= ntyperefs; ++r) {
        VmRef x = {};
        x.scope = vm_intern(mod, scope_name(md, cli_tok(CLT_TYPEREF, r)));
        x.name = vm_intern(mod, cli_string(md, cli_cell(md, CLT_TYPEREF, r, 1)));
        x.kind = VREF_TYPE;
        m->typeref_ref[r - 1] = add_ref(x, cli_tok(CLT_TYPEREF, r), CRO_TYPEREF);
    }
    for (u32 r = 1; r <= nmrefs; ++r) {
        m->memberref_ref[r - 1] = VM_NONE;
        m->memberref_local[r - 1] = resolve_local(md, r);
        if (m->memberref_local[r - 1]) continue;
        const u32 parent = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(md, CLT_MEMBERREF, r, 0));
        const u8* sp;
        u32 sn;
        const bool field = cli_blob(md, cli_cell(md, CLT_MEMBERREF, r, 2), &sp, &sn) && sn && sp[0] == CLI_CC_FIELD;
        VmRef x = {};
        x.scope = vm_intern(mod, scope_name(md, parent));
        x.name = vm_intern(mod, cli_string(md, cli_cell(md, CLT_MEMBERREF, r, 1)));
        x.kind = field ? VREF_FIELD : VREF_METHOD;
        CliMethodSig s;
        if (!field && cli_blob(md, cli_cell(md, CLT_MEMBERREF, r, 2), &sp, &sn) && cli_method_sig(sp, sn, &s)) {
            char pb[512];                           // parameter types, the overload: "(char)"
            CliOut o = cli_out(pb, sizeof(pb));
            const CliGenCtx g = { 0, 0 };
            cli_sig_params(&o, md, &s, &g);
            x.sig = vm_intern(mod, pb, o.n);
        }
        m->memberref_ref[r - 1] = add_ref(x, cli_tok(CLT_MEMBERREF, r), CRO_MEMBERREF);
    }

    // Bodies (before any segment is appended: they are read from the image memory).
    Vec<CliEhClause> clauses = {};
    u32 bad_bodies = 0;
    for (u32 rid = 1; rid <= nmethods; ++rid) {
        const u32 rva = cli_cell(md, CLT_METHODDEF, rid, 0);
        const u32 impl = cli_cell(md, CLT_METHODDEF, rid, 1), flags = cli_cell(md, CLT_METHODDEF, rid, 2);
        if (!rva || (flags & 0x2000) || (impl & 0x1000)) continue;     // P/Invoke, internal call
        if ((impl & 3) == 1) {                      // native body (C++/CLI): an x86 function
            ++m->native_methods;
            m->mixed = true;
            m->method_addr[rid - 1] = rva < img->mem_size ? rva : RVA_NONE;
            continue;
        }
        if ((impl & 3) != 0) continue;              // OPTIL / runtime
        CliBody& b = m->bodies[rid - 1];
        b.first_eh = clauses.count;
        if (!parse_body(c, rva, &b, &clauses)) { b = {}; b.hdr = RVA_NONE; ++bad_bodies; }
    }
    if (bad_bodies) vm_warn(c, ".NET: %u method bodies outside the image or malformed", bad_bodies);

    // Types, methods (in type order, so each type's methods / fields are contiguous), fields.
    char buf[1024];
    for (u32 t = 1; t <= ntypes; ++t) {
        VmType x = vm_type_init();
        x.name = vm_intern(mod, cli_string(md, cli_cell(md, CLT_TYPEDEF, t, 1)));
        x.ns = vm_intern(mod, cli_string(md, cli_cell(md, CLT_TYPEDEF, t, 2)));
        x.flags = cli_cell(md, CLT_TYPEDEF, t, 0);
        const u32 ext = cli_coded_token(CLC_TYPEDEFORREF, cli_cell(md, CLT_TYPEDEF, t, 3));
        if (ext) {
            CliOut o = cli_out(buf, sizeof(buf));
            cli_type_tok(&o, md, ext, nullptr);
            x.base = vm_intern(mod, buf, o.n);
        }
        const u32 outer = cli_enclosing(md, t);
        if (outer && outer <= ntypes && outer != t) x.outer = outer - 1;
        x.first_method = mod->method_count;
        u32 a, b;
        cli_list(md, CLT_TYPEDEF, t, 5, CLT_METHODDEF, &a, &b);
        for (u32 i = a; i < b; ++i) {
            const u32 rid = cli_list_row(md, CLT_METHODDEF, i);
            if (!rid || rid > nmethods || m->method_type[rid - 1] != t || m->method_vm[rid - 1] != VM_NONE) continue;
            VmMethod v = vm_method_init();
            v.type = t - 1;
            v.name = vm_intern(mod, cli_string(md, cli_cell(md, CLT_METHODDEF, rid, 3)));
            CliMethodSig s;
            const u8* sp;
            u32 sn;
            if (cli_blob(md, cli_cell(md, CLT_METHODDEF, rid, 4), &sp, &sn) && cli_method_sig(sp, sn, &s)) {
                CliOut o = cli_out(buf, sizeof(buf));
                const CliGenCtx g = { t, rid };
                cli_sig_params(&o, md, &s, &g);
                v.sig = vm_intern(mod, buf, o.n);
            }
            v.flags = cli_cell(md, CLT_METHODDEF, rid, 2);
            v.isa = ISA_CIL;
            const CliBody& bd = m->bodies[rid - 1];
            if (bd.hdr != RVA_NONE) {
                v.code = bd.code;
                v.code_size = bd.code_size;
                v.max_stack = bd.max_stack;
                if (bd.locals_tok && cli_tok_table(bd.locals_tok) == CLT_STANDALONESIG) {
                    const u8* lp;
                    u32 ln;
                    if (cli_blob(md, cli_cell(md, CLT_STANDALONESIG, cli_tok_rid(bd.locals_tok), 0), &lp, &ln) && ln > 1 && lp[0] == 7) {
                        const u8* q = lp + 1;
                        u32 cnt;
                        if (cli_uncompress(&q, lp + ln, &cnt)) v.locals = (u16)(cnt < 0xFFFF ? cnt : 0xFFFF);
                    }
                }
                v.first_eh = mod->eh_count;
                for (u32 e = 0; e < bd.eh_count; ++e) {
                    const CliEhClause& k = clauses.data[bd.first_eh + e];
                    if (k.try_off > bd.code_size || k.try_len > bd.code_size - k.try_off || k.handler_off >= bd.code_size) continue;
                    if ((k.flags & 1) && k.class_or_filter >= bd.code_size) continue;
                    VmEh h = {};
                    h.try_start = bd.code + k.try_off;
                    h.try_end = bd.code + k.try_off + k.try_len;
                    h.handler = bd.code + k.handler_off;
                    h.filter = k.flags & 1 ? bd.code + k.class_or_filter : RVA_NONE;
                    h.kind = k.flags & 1 ? VEH_FILTER : k.flags & 2 ? VEH_FINALLY : k.flags & 4 ? VEH_FAULT : VEH_CATCH;
                    if (h.kind == VEH_CATCH && k.class_or_filter) {
                        CliOut o = cli_out(buf, sizeof(buf));
                        cli_type_tok(&o, md, k.class_or_filter, nullptr);
                        h.catch_type = vm_intern(mod, buf, o.n);
                    }
                    if (vm_add_eh(mod, h) != VM_NONE) ++v.eh_count;
                }
            }
            const u32 id = vm_add_method(mod, v);
            if (id == VM_NONE) continue;
            m->method_vm[rid - 1] = id;
            m->vm_method_rid[id] = rid;
        }
        x.method_count = mod->method_count - x.first_method;
        x.first_field = mod->field_count;
        cli_list(md, CLT_TYPEDEF, t, 4, CLT_FIELD, &a, &b);
        for (u32 i = a; i < b; ++i) {
            const u32 rid = cli_list_row(md, CLT_FIELD, i);
            if (!rid || rid > nfields || m->field_type[rid - 1] != t) continue;
            VmField f = vm_field_init();
            f.type = t - 1;
            f.name = vm_intern(mod, cli_string(md, cli_cell(md, CLT_FIELD, rid, 1)));
            CliOut o = cli_out(buf, sizeof(buf));
            cli_sig_blob(&o, md, cli_cell(md, CLT_FIELD, rid, 2), nullptr, nullptr);
            f.sig = vm_intern(mod, buf, o.n);
            f.flags = cli_cell(md, CLT_FIELD, rid, 0);
            const u32 fr = cli_find_first(md, CLT_FIELDRVA, 1, rid);
            if (fr) {
                const Rva d = cli_cell(md, CLT_FIELDRVA, fr, 0);
                if (d && d < img->mem_size) { f.data = d; m->field_addr[rid - 1] = d; }
            }
            vm_add_field(mod, f);
        }
        x.field_count = mod->field_count - x.first_field;
        vm_add_type(mod, x);
    }
    m->clauses = arr<CliEhClause>(arena, clauses.count);
    if (m->clauses && clauses.count) memcpy(m->clauses, clauses.data, (size_t)clauses.count * sizeof(CliEhClause));
    m->clause_count = m->clauses ? clauses.count : 0;
    vec_free(&clauses);
    m->ref_tok = arr<u32>(arena, ref_tok.count);
    m->ref_origin = arr<u8>(arena, ref_origin.count);
    if (m->ref_tok && ref_tok.count) memcpy(m->ref_tok, ref_tok.data, (size_t)ref_tok.count * sizeof(u32));
    if (m->ref_origin && ref_origin.count) memcpy(m->ref_origin, ref_origin.data, ref_origin.count);
    vec_free(&ref_tok);
    vec_free(&ref_origin);
    if (!m->ref_tok || !m->ref_origin) return false;

    // Literals: every #US entry.
    if (m->us_rva != RVA_NONE) {
        const u8* p = m->meta.us.p;
        const u32 n = m->meta.us.size;
        u32 off = 1;
        while (off < n) {
            const u8* q = p + off;
            u32 len;
            if (!cli_uncompress(&q, p + n, &len) || len > (u64)(p + n - q)) { vm_warn(c, ".NET: #US heap malformed at 0x%X", off); break; }
            const u32 hlen = (u32)(q - (p + off));
            if (len >= 1) vm_add_string(mod, VmString{ m->us_rva + off + hlen, len / 2, VSE_UTF16 });    // "" too (ldstr "")
            off += hlen + len;
        }
    }

    // Manifest resources embedded in this file.
    const u32 nres = cli_rows(md, CLT_MANIFESTRESOURCE);
    for (u32 r = 1; r <= nres; ++r) {
        const u32 impl = cli_coded_token(CLC_IMPLEMENTATION, cli_cell(md, CLT_MANIFESTRESOURCE, r, 3));
        if (cli_tok_rid(impl)) continue;        // in another file / assembly
        const u32 off = cli_cell(md, CLT_MANIFESTRESOURCE, r, 0);
        const u8* q = m->hdr.res_size >= 4 && off <= m->hdr.res_size - 4 ? at(img, m->hdr.res_rva + off, 4) : nullptr;
        if (!q) continue;
        const u32 size = rd32(q);
        if (size > m->hdr.res_size - off - 4 || !at(img, m->hdr.res_rva + off + 4, size)) {
            vm_warn(c, ".NET: resource %u truncated", r);
            continue;
        }
        VmRes x = {};
        x.name = vm_intern(mod, cli_string(md, cli_cell(md, CLT_MANIFESTRESOURCE, r, 2)));
        x.rva = m->hdr.res_rva + off + 4;
        x.size = size;
        x.kind = 1;
        vm_add_res(mod, x);
    }

    // Entry point.
    if (!(m->hdr.flags & 0x10) && cli_tok_table(m->hdr.entry_token) == CLT_METHODDEF && cli_tok_valid(md, m->hdr.entry_token))
        mod->entry_method = m->method_vm[cli_tok_rid(m->hdr.entry_token) - 1];

    load_debug(c, m);
    load_r2r(c, m);
    scan_markers(m);
    scan_framework(m);

    // Call targets and slots: IL code, else a slot in .meta for TypeDefs, Fields without data, body-less methods.
    u32 slots = ntypes;
    for (u32 i = 0; i < nfields; ++i) slots += m->field_addr[i] == RVA_NONE;
    for (u32 i = 0; i < nmethods; ++i) {
        if (m->bodies[i].hdr != RVA_NONE) m->method_addr[i] = m->bodies[i].code;
        slots += m->method_addr[i] == RVA_NONE && m->method_ref[i] == VM_NONE;
    }
    // Symbols: slot names, native (C++/CLI) bodies, ReadyToRun bodies, import cells and delay-load thunks.
    u32 r2r_funcs = 0;
    for (u32 k = 0; k < m->r2r_count; ++k) r2r_funcs += m->r2r_methods[k].funcs;
    CliR2rCell* cells = nullptr;
    const u32 ncells = cli_r2r_cells(m, arena, &cells);       // calls through import cells read as named calls
    CliR2rThunk* thunks = nullptr;
    const u32 nthunks = cli_r2r_thunks(m, cells, ncells, arena, &thunks);
    const u64 nsyms64 = (u64)slots + r2r_funcs + m->native_methods + cli_rows(md, CLT_FIELDRVA) + ncells + nthunks;
    const u64 nstarts64 = (u64)img->func_start_count + r2r_funcs + m->native_methods;
    if ((u64)img->sym_count + nsyms64 > (1u << 26) || nstarts64 > (1u << 26)) return false;
    const u32 nsyms = (u32)nsyms64;
    ImgSym* syms = arr<ImgSym>(arena, img->sym_count + nsyms);
    Rva* starts = arr<Rva>(arena, (u32)nstarts64);
    if (!syms || !starts) return false;
    if (img->sym_count) memcpy(syms, img->syms, (size_t)img->sym_count * sizeof(ImgSym));
    if (img->func_start_count) memcpy(starts, img->func_starts, (size_t)img->func_start_count * sizeof(Rva));
    u32 ns = img->sym_count, nst = img->func_start_count;
    auto name_of = [&](u32 tok, bool with_owner) -> const char* {
        CliOut o = cli_out(buf, sizeof(buf));
        if (cli_tok_table(tok) == CLT_METHODDEF) method_name(&o, m, cli_tok_rid(tok));
        else if (cli_tok_table(tok) == CLT_FIELD) {
            const u32 t = m->field_type[cli_tok_rid(tok) - 1];
            if (t && with_owner) { cli_type_tok(&o, md, cli_tok(CLT_TYPEDEF, t), nullptr); cli_put(&o, "::"); }
            cli_put(&o, cli_string(md, cli_cell(md, CLT_FIELD, cli_tok_rid(tok), 1)));
        } else cli_type_tok(&o, md, tok, nullptr);
        return arena_strdup(arena, buf, o.n);
    };
    for (u32 i = 0; i < nmethods; ++i)
        if (m->bodies[i].hdr == RVA_NONE && m->method_addr[i] != RVA_NONE) {       // native body
            const char* n = name_of(cli_tok(CLT_METHODDEF, i + 1), true);
            syms[ns++] = ImgSym{ m->method_addr[i], 0, n, ISYM_FUNC, 1, n };
            starts[nst++] = m->method_addr[i];
        }
    for (u32 k = 0; k < m->r2r_count; ++k) {
        const CliR2rMethod& x = m->r2r_methods[k];
        if (x.begin >= img->mem_size) continue;
        const char* n = x.name && x.name[0] ? x.name : name_of(cli_tok(CLT_METHODDEF, x.method_rid), true);
        syms[ns++] = ImgSym{ x.begin, x.end > x.begin ? x.end - x.begin : 0, n, ISYM_FUNC, 1, n };
        starts[nst++] = x.begin;
        for (u32 f = 1; f < x.funcs; ++f) {             // funclets / cold parts after the main body
            const u8* rf = at(img, m->r2r_rf + (x.rf_index + f) * 12, 12);
            if (!rf || rd32(rf) >= img->mem_size) break;
            char fn[1100];
            snprintf(fn, sizeof(fn), "%s$funclet%u", n ? n : "", f);
            const char* fname = arena_strdup(arena, fn, strlen(fn));
            syms[ns++] = ImgSym{ rd32(rf), rd32(rf + 4) > rd32(rf) ? rd32(rf + 4) - rd32(rf) : 0, fname, ISYM_FUNC, 1, fname };
            starts[nst++] = rd32(rf);
        }
    }
    if (slots) {
        const Rva seg = vm_add_segment(c, ".meta", nullptr, slots * 4, SEG_READ | SEG_UDATA);
        if (seg == RVA_NONE) { vm_warn(c, ".NET: no room for definition slots"); }
        else {
            m->meta_seg = seg;
            m->meta_seg_size = slots * 4;
            Rva s = seg;
            for (u32 i = 0; i < ntypes; ++i, s += 4) {
                m->typedef_addr[i] = s;
                const char* n = name_of(cli_tok(CLT_TYPEDEF, i + 1), true);
                syms[ns++] = ImgSym{ s, 4, n, ISYM_DATA, 1, n };
            }
            for (u32 i = 0; i < nfields; ++i)
                if (m->field_addr[i] == RVA_NONE) {
                    m->field_addr[i] = s;
                    const char* n = name_of(cli_tok(CLT_FIELD, i + 1), true);
                    syms[ns++] = ImgSym{ s, 4, n, ISYM_DATA, 1, n };
                    s += 4;
                }
            for (u32 i = 0; i < nmethods; ++i)
                if (m->method_addr[i] == RVA_NONE && m->method_ref[i] == VM_NONE) {
                    m->method_addr[i] = s;
                    const char* n = name_of(cli_tok(CLT_METHODDEF, i + 1), true);
                    syms[ns++] = ImgSym{ s, 4, n, ISYM_DATA, 1, n };
                    s += 4;
                }
        }
    }
    for (u32 i = 0; i < ncells; ++i)
        syms[ns++] = ImgSym{ cells[i].rva, 8, cells[i].name, cells[i].call ? (u8)ISYM_IMPORT : (u8)ISYM_DATA, 1, cells[i].name };
    for (u32 i = 0; i < nthunks; ++i)
        syms[ns++] = ImgSym{ thunks[i].rva, thunks[i].size, thunks[i].name, ISYM_FUNC, 1, thunks[i].name };
    for (u32 i = 0; i < nfields; ++i)                // RVA-initialized statics: data symbols at their bytes
        if (m->field_addr[i] != RVA_NONE && m->field_addr[i] < (m->meta_seg ? m->meta_seg : img->mem_size) && ns < img->sym_count + nsyms) {
            const char* n = name_of(cli_tok(CLT_FIELD, i + 1), true);
            syms[ns++] = ImgSym{ m->field_addr[i], 0, n, ISYM_DATA, 1, n };
        }
    img->syms = syms;
    img->sym_count = ns;
    img->func_starts = starts;
    img->func_start_count = nst;

    // Whole IL bodies (header + code + EH sections) are bytecode / data to the x86 passes.
    u32 nranges = 0;
    for (u32 i = 0; i < nmethods; ++i) nranges += m->bodies[i].hdr != RVA_NONE;
    if (nranges) {
        IsaRange* r = arr<IsaRange>(arena, img->isa_range_count + nranges);
        if (!r) return false;
        if (img->isa_range_count) memcpy(r, img->isa_ranges, (size_t)img->isa_range_count * sizeof(IsaRange));
        u32 n = img->isa_range_count;
        for (u32 i = 0; i < nmethods; ++i)
            if (m->bodies[i].hdr != RVA_NONE) r[n++] = IsaRange{ m->bodies[i].hdr, m->bodies[i].body_size, ISA_CIL };
        img->isa_ranges = r;
        img->isa_range_count = n;              // vm_module_finish sorts and merges them with the methods' ranges
    }
    if (m->obfuscator_count) {
        char list[160] = {};
        for (u32 i = 0; i < m->obfuscator_count; ++i)
            snprintf(list + strlen(list), sizeof(list) - strlen(list), "%s%s", i ? ", " : "", m->obfuscators[i]);
        vm_warn(c, ".NET obfuscator markers: %s", list);
    }
    return true;
}

const VmImageHook s_clr_hook = { ".NET metadata", ISA_CIL, VNS_DOTNET, clr_applies, clr_load };
VM_IMAGE_HOOK_REGISTER(s_clr_hook);

}  // namespace

// ---- lookups shared by the decoder and the providers ----

const CliModule* cli_module_of(const Image* img) {
    const VmModule* m = img ? img->vm : nullptr;
    return m && m->display == display ? (const CliModule*)m->user : nullptr;
}

CliModule* cli_module_mut(Image* img) {
    VmModule* m = img ? img->vm : nullptr;
    return m && m->display == display ? (CliModule*)m->user : nullptr;
}

const char* cli_param_name(const CliMeta* m, u32 rid, u32 seq) {
    u32 a, b;
    cli_list(m, CLT_METHODDEF, rid, 5, CLT_PARAM, &a, &b);
    for (u32 i = a; i < b; ++i) {
        const u32 p = cli_list_row(m, CLT_PARAM, i);
        if (p && cli_cell(m, CLT_PARAM, p, 1) == seq) {
            const char* s = cli_string(m, cli_cell(m, CLT_PARAM, p, 2));
            return s[0] ? s : nullptr;
        }
    }
    return nullptr;
}

const char* cli_local_name(const CliModule* c, u32 rid, u32 slot, u32 off) {
    if (!c->has_pdb) return nullptr;
    const CliMeta* p = &c->pdb;
    const u32 rows = cli_rows(p, CLT_LOCALSCOPE);
    const char* best = nullptr;
    const bool sorted = ((p->sorted >> CLT_LOCALSCOPE) & 1) != 0;
    const u32 first = sorted ? cli_find_first(p, CLT_LOCALSCOPE, 0, rid) : 1;
    for (u32 r = first; r && r <= rows; ++r) {
        if (cli_cell(p, CLT_LOCALSCOPE, r, 0) != rid) {
            if (sorted) break;
            continue;
        }
        const u32 start = cli_cell(p, CLT_LOCALSCOPE, r, 4), len = cli_cell(p, CLT_LOCALSCOPE, r, 5);
        if (off != 0xFFFFFFFFu && (off < start || off - start >= len)) continue;
        u32 a, b;
        cli_list(p, CLT_LOCALSCOPE, r, 2, CLT_LOCALVARIABLE, &a, &b);
        for (u32 i = a; i < b; ++i)
            if (cli_cell(p, CLT_LOCALVARIABLE, i, 1) == slot) {
                const char* s = cli_string(p, cli_cell(p, CLT_LOCALVARIABLE, i, 2));
                if (s[0]) best = s;                 // later (inner) scopes win
            }
    }
    return best;
}

Rva cli_token_addr(const CliModule* c, u32 tok) {
    const CliMeta* m = &c->meta;
    if (!cli_tok_valid(m, tok)) return RVA_NONE;
    const u32 i = cli_tok_rid(tok) - 1;
    const VmModule* mod = c->mod;
    auto slot = [&](u32 ref) { return ref < mod->ref_count ? mod->refs[ref].slot : RVA_NONE; };
    switch (cli_tok_table(tok)) {
        case CLT_METHODDEF: return c->method_ref[i] != VM_NONE ? slot(c->method_ref[i]) : c->method_addr[i];
        case CLT_FIELD: return c->field_addr[i];
        case CLT_TYPEDEF: return c->typedef_addr[i];
        case CLT_TYPEREF: return slot(c->typeref_ref[i]);
        case CLT_MEMBERREF: return c->memberref_local[i] ? cli_token_addr(c, c->memberref_local[i]) : slot(c->memberref_ref[i]);
        case CLT_METHODSPEC: {
            const u32 meth = cli_coded_token(CLC_METHODDEFORREF, cli_cell(m, CLT_METHODSPEC, i + 1, 0));
            return cli_tok_table(meth) == CLT_METHODSPEC ? RVA_NONE : cli_token_addr(c, meth);
        }
        default: return RVA_NONE;
    }
}
