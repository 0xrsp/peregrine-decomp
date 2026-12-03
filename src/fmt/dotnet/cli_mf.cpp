// .NET providers (fmt/mf.h, docs/MANAGED.md §2.6 / §3.2 T2): the `manifest` section (assembly identity, runtime,
// target framework, entry point, references, P/Invoke modules, InternalsVisibleTo, assembly attributes, resources,
// ReadyToRun, debug info, obfuscator markers), every ECMA-335 / portable-PDB table through `metadata` with columns
// from the schema (cells decoded: strings, signatures, custom attributes, tokens with names), derived tables
// (Methods, PInvoke, CustomAttributes, SequencePoints, LocalVariables, R2RMethods), and the entries of embedded
// .resources files through `resources`.
#include "fmt/dotnet/cli_module.h"
#include "fmt/dotnet/cli_res.h"
#include "fmt/dotnet/cli_sig.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include "core/bcrypt_util.h"
#include "core/file.h"
#include "core/vec.h"
#include <stdio.h>
#include <string.h>

namespace {

bool applies(const MfSource* s) { return cli_module_of(s->img) != nullptr; }

void guid_text(const u8* g, char* buf, u32 cap) {
    if (!g) { snprintf(buf, cap, "-"); return; }
    u32 a;
    u16 b, c;
    memcpy(&a, g, 4); memcpy(&b, g + 4, 2); memcpy(&c, g + 6, 2);
    snprintf(buf, cap, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", a, b, c, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
}

// "b77a5c561934e089" from a public key (last 8 bytes of its SHA-1, reversed) or a token blob.
void key_token(const CliMeta* m, u32 blob, bool full_key, char* buf, u32 cap) {
    const u8* p;
    u32 n;
    snprintf(buf, cap, "null");
    if (!cli_blob(m, blob, &p, &n) || !n) return;
    u8 tok[8];
    if (full_key) {
        u8 d[20];
        if (!bcr_hash(BCR_SHA1, p, n, d)) return;
        for (u32 i = 0; i < 8; ++i) tok[i] = d[19 - i];
    } else if (n == 8) {
        memcpy(tok, p, 8);
    } else {
        return;
    }
    for (u32 i = 0; i < 8 && 2 * i + 2 < cap; ++i) snprintf(buf + 2 * i, cap - 2 * i, "%02x", tok[i]);
}

void identity(const CliMeta* m, u8 table, u32 rid, char* buf, u32 cap) {
    const bool ref = table == CLT_ASSEMBLYREF;
    const u32 base = ref ? 0 : 1;
    const char* name = cli_string(m, cli_cell(m, table, rid, ref ? 6 : 7));
    const char* culture = cli_string(m, cli_cell(m, table, rid, ref ? 7 : 8));
    const u32 flags = cli_cell(m, table, rid, ref ? 4 : 5);
    char tok[24];
    key_token(m, cli_cell(m, table, rid, ref ? 5 : 6), !ref || (flags & 1), tok, sizeof(tok));
    snprintf(buf, cap, "%s, Version=%u.%u.%u.%u, Culture=%s, PublicKeyToken=%s", name, cli_cell(m, table, rid, base),
             cli_cell(m, table, rid, base + 1), cli_cell(m, table, rid, base + 2), cli_cell(m, table, rid, base + 3),
             culture[0] ? culture : "neutral", tok);
}

// ---- manifest ----

bool manifest(const MfSource* src, MfDoc* doc) {
    const CliModule* c = cli_module_of(src->img);
    if (!c) return false;
    const CliMeta* m = &c->meta;
    char buf[1024];
    const u32 s = mf_section_get(doc, MF_ROOT, ".NET");
    mf_kvf(doc, s, "metadata", "%s (root %u.%u, tables %u.%u%s)", m->version, m->major, m->minor, m->tables_major, m->tables_minor,
           m->uncompressed ? ", uncompressed #-" : "");
    char fl[160] = {};
    const u32 f = c->hdr.flags;
    snprintf(fl, sizeof(fl), "0x%X%s%s%s%s%s", f, f & 1 ? " IL-only" : "", f & 2 ? " 32-bit-required" : "", f & 0x20000 ? " 32-bit-preferred" : "",
             f & 8 ? " strong-name-signed" : "", f & 0x10 ? " native-entry-point" : "");
    mf_kv(doc, s, "flags", fl);
    if (c->r2r || c->mixed) mf_kv(doc, s, "code", c->r2r ? "ReadyToRun (precompiled native code + IL)" : "mixed-mode (native + IL)");
    if (cli_rows(m, CLT_ASSEMBLY)) {
        identity(m, CLT_ASSEMBLY, 1, buf, sizeof(buf));
        mf_kv(doc, s, "assembly", buf);
    }
    if (cli_rows(m, CLT_MODULE)) {
        char g[48];
        guid_text(cli_guid(m, cli_cell(m, CLT_MODULE, 1, 2)), g, sizeof(g));
        mf_kvf(doc, s, "module", "%s (MVID %s)", cli_string(m, cli_cell(m, CLT_MODULE, 1, 1)), g);
    }
    if (c->framework[0]) mf_kv(doc, s, "target framework", c->framework);
    if (c->mod->entry_method < c->mod->method_count) {
        vm_method_display(c->mod, c->mod->entry_method, buf, sizeof(buf));
        mf_kvf(doc, s, "entry point", "%s (0x%08X)", buf, c->hdr.entry_token);
    } else if (c->hdr.entry_token) {
        mf_kvf(doc, s, "entry point", "0x%08X%s", c->hdr.entry_token, f & 0x10 ? " (native RVA)" : "");
    }
    mf_kvf(doc, s, "types", "%u", cli_rows(m, CLT_TYPEDEF));
    mf_kvf(doc, s, "methods", "%u (%u with IL bodies)", cli_rows(m, CLT_METHODDEF), c->mod->by_code_count);
    if (c->native_methods) mf_kvf(doc, s, "native methods", "%u", c->native_methods);
    if (const u32 n = cli_rows(m, CLT_ASSEMBLYREF)) {
        const u32 l = mf_list(doc, s, "references");
        for (u32 r = 1; r <= n; ++r) {
            identity(m, CLT_ASSEMBLYREF, r, buf, sizeof(buf));
            mf_item(doc, l, buf);
        }
    }
    if (const u32 n = cli_rows(m, CLT_MODULEREF)) {
        const u32 l = mf_list(doc, s, "P/Invoke modules");
        for (u32 r = 1; r <= n; ++r) {
            CliOut o = cli_out(buf, sizeof(buf));
            cli_putf(&o, "%s:", cli_string(m, cli_cell(m, CLT_MODULEREF, r, 0)));
            u32 k = 0;
            for (u32 i = 1; i <= cli_rows(m, CLT_IMPLMAP); ++i)
                if (cli_cell(m, CLT_IMPLMAP, i, 3) == r) {
                    const u32 meth = cli_coded_token(CLC_MEMBERFORWARDED, cli_cell(m, CLT_IMPLMAP, i, 1));
                    const char* e = cli_string(m, cli_cell(m, CLT_IMPLMAP, i, 2));
                    if (!e[0] && cli_tok_table(meth) == CLT_METHODDEF) e = cli_string(m, cli_cell(m, CLT_METHODDEF, cli_tok_rid(meth), 3));
                    cli_putf(&o, "%s %s", k++ ? "," : "", e);
                }
            mf_item(doc, l, buf);
        }
    }
    // Assembly-level attributes; InternalsVisibleTo separately.
    const u32 ncas = cli_rows(m, CLT_CUSTOMATTRIBUTE);
    u32 attrs = MF_NONE, ivt = MF_NONE;
    for (u32 r = 1; r <= ncas; ++r) {
        const u32 parent = cli_coded_token(CLC_HASCUSTOMATTRIBUTE, cli_cell(m, CLT_CUSTOMATTRIBUTE, r, 0));
        if (cli_tok_table(parent) != CLT_ASSEMBLY && cli_tok_table(parent) != CLT_MODULE) continue;
        const u32 ctor = cli_coded_token(CLC_CUSTOMATTRIBUTETYPE, cli_cell(m, CLT_CUSTOMATTRIBUTE, r, 1));
        const u32 type = cli_ca_type(m, ctor);
        const u8* p;
        u32 n;
        if (!cli_blob(m, cli_cell(m, CLT_CUSTOMATTRIBUTE, r, 2), &p, &n)) continue;
        const char* tname = cli_tok_table(type) == CLT_TYPEREF ? cli_string(m, cli_cell(m, CLT_TYPEREF, cli_tok_rid(type), 1))
                          : cli_tok_table(type) == CLT_TYPEDEF ? cli_string(m, cli_cell(m, CLT_TYPEDEF, cli_tok_rid(type), 1)) : "?";
        if (!strcmp(tname, "InternalsVisibleToAttribute")) {
            if (ivt == MF_NONE) ivt = mf_list(doc, s, "InternalsVisibleTo");
            if (cli_ca_first_string(m, p, n, buf, sizeof(buf))) mf_item(doc, ivt, buf);
            continue;
        }
        if (attrs == MF_NONE) attrs = mf_list(doc, s, "assembly attributes");
        CliOut o = cli_out(buf, sizeof(buf));
        cli_put(&o, tname);
        cli_ca_text(&o, m, ctor, p, n);
        mf_item(doc, attrs, buf);
    }
    if (const u32 n = cli_rows(m, CLT_MANIFESTRESOURCE)) {
        const u32 l = mf_list(doc, s, "resources");
        for (u32 r = 1; r <= n; ++r) {
            const char* name = cli_string(m, cli_cell(m, CLT_MANIFESTRESOURCE, r, 2));
            const u32 impl = cli_coded_token(CLC_IMPLEMENTATION, cli_cell(m, CLT_MANIFESTRESOURCE, r, 3));
            const bool pub = (cli_cell(m, CLT_MANIFESTRESOURCE, r, 1) & 7) == 1;
            u32 size = 0;
            for (u32 i = 0; i < c->mod->res_count; ++i)
                if (!strcmp(vm_str(c->mod, c->mod->res[i].name), name)) size = c->mod->res[i].size;
            if (cli_tok_rid(impl)) mf_itemf(doc, l, "%s (linked: %s 0x%08X, %s)", name, cli_table_name(cli_tok_table(impl)), impl, pub ? "public" : "private");
            else mf_itemf(doc, l, "%s (%u bytes, %s)", name, size, pub ? "public" : "private");
        }
    }
    if (c->obfuscator_count) {
        const u32 l = mf_list(doc, s, "obfuscator markers");
        for (u32 i = 0; i < c->obfuscator_count; ++i) mf_item(doc, l, c->obfuscators[i]);
    }
    if (c->r2r) {
        const u32 r = mf_section_get(doc, MF_ROOT, ".NET ReadyToRun");
        mf_kvf(doc, r, "version", "%u.%u", c->r2r_major, c->r2r_minor);
        mf_kvf(doc, r, "flags", "0x%X%s%s", c->r2r_flags, c->r2r_flags & 1 ? " platform-neutral" : "", c->r2r_flags & 0x10 ? " composite" : "");
        if (c->r2r_compiler) mf_kv(doc, r, "compiler", c->r2r_compiler);
        mf_kvf(doc, r, "precompiled methods", "%u of %u", c->r2r_count, cli_rows(m, CLT_METHODDEF));
    }
    if (c->pdb_path[0] || c->has_pdb) {
        const u32 d = mf_section_get(doc, MF_ROOT, ".NET debug");
        if (c->pdb_path[0]) mf_kv(doc, d, "pdb path", c->pdb_path);
        if (c->has_pdb) {
            mf_kv(doc, d, "embedded portable PDB", "yes");
            mf_kvf(doc, d, "documents", "%u", cli_rows(&c->pdb, CLT_DOCUMENT));
            mf_kvf(doc, d, "local scopes", "%u", cli_rows(&c->pdb, CLT_LOCALSCOPE));
        }
    }
    return true;
}

const MfManifestProvider s_manifest = { ".NET assembly", 100, manifest };
MF_MANIFEST_REGISTER(s_manifest);

// ---- metadata tables ----

struct SeqPoint {
    u32 method;                 // MethodDef rid
    u32 il;
    u32 doc;                    // Document rid
    u32 sl, sc, el, ec;
    bool hidden;
};

struct TabState {
    const CliModule* c;
    const CliMeta* pdb;         // embedded or next to the file, null
    CliMeta ext;                // a portable PDB read from beside the file
    SeqPoint* seq; u32 seq_count;
};

bool read_file_pdb(const MfSource* src, TabState* st) {
    if (!src->path || !src->path[0]) return false;
    char path[1100];
    snprintf(path, sizeof(path), "%s", src->path);
    char* dot = strrchr(path, '.');
    char* slash = strrchr(path, '\\');
    char* fslash = strrchr(path, '/');
    if (!dot || (slash && dot < slash) || (fslash && dot < fslash)) return false;
    snprintf(dot, sizeof(path) - (dot - path), ".pdb");
    wchar_t w[1100];
    if (!wide_from_utf8(w, 1100, path)) return false;
    MappedFile f = {};
    if (!file_map(&f, w)) return false;
    bool ok = false;
    if (f.size >= 4 && f.size < 512 * MiB && !memcmp(f.data, "BSJB", 4)) {
        u8* copy = (u8*)arena_push(src->arena, f.size, 16);
        char err[128];
        if (copy) {
            memcpy(copy, f.data, f.size);
            ok = cli_meta_parse(copy, (u32)f.size, &st->ext, err, sizeof(err)) && st->ext.has_pdb_stream;
        }
    }
    file_unmap(&f);
    if (ok) st->pdb = &st->ext;
    return ok;
}

void decode_seq(const MfSource* src, TabState* st) {
    const CliMeta* p = st->pdb;
    const u32 rows = p ? cli_rows(p, CLT_METHODDEBUGINFO) : 0;
    Vec<SeqPoint> v = {};
    for (u32 r = 1; r <= rows && v.count < (1u << 22); ++r) {
        const u8* b;
        u32 n;
        if (!cli_blob(p, cli_cell(p, CLT_METHODDEBUGINFO, r, 1), &b, &n) || !n) continue;
        const u8* q = b;
        const u8* end = b + n;
        u32 local_sig, doc = cli_cell(p, CLT_METHODDEBUGINFO, r, 0);
        if (!cli_uncompress(&q, end, &local_sig)) continue;
        if (!doc && !cli_uncompress(&q, end, &doc)) continue;
        u32 il = 0, line = 0, col = 0;
        bool first = true, first_visible = true;
        while (q < end) {
            u32 d_il;
            if (!cli_uncompress(&q, end, &d_il)) break;
            if (!first && d_il == 0) {                  // document record
                if (!cli_uncompress(&q, end, &doc)) break;
                continue;
            }
            il = first ? d_il : il + d_il;
            first = false;
            u32 dlines;
            if (!cli_uncompress(&q, end, &dlines)) break;
            i32 dcols;
            if (dlines == 0) {
                u32 u;
                if (!cli_uncompress(&q, end, &u)) break;
                dcols = (i32)u;
            } else if (!cli_uncompress_signed(&q, end, &dcols)) break;
            SeqPoint sp = { r, il, doc, 0, 0, 0, 0, false };
            if (dlines == 0 && dcols == 0) {
                sp.hidden = true;
            } else {
                if (first_visible) {
                    u32 a, c;
                    if (!cli_uncompress(&q, end, &a) || !cli_uncompress(&q, end, &c)) break;
                    line = a;
                    col = c;
                    first_visible = false;
                } else {
                    i32 a, c;
                    if (!cli_uncompress_signed(&q, end, &a) || !cli_uncompress_signed(&q, end, &c)) break;
                    line += (u32)a;
                    col += (u32)c;
                }
                sp.sl = line;
                sp.sc = col;
                sp.el = line + dlines;
                sp.ec = col + (u32)dcols;
            }
            if (!vec_push(&v, sp)) break;
        }
    }
    st->seq = arena_push_array<SeqPoint>(src->arena, v.count ? v.count : 1);
    if (st->seq && v.count) memcpy(st->seq, v.data, (size_t)v.count * sizeof(SeqPoint));
    st->seq_count = st->seq ? v.count : 0;
    vec_free(&v);
}

void* open_state(const MfSource* src) {
    TabState* st = arena_push_array<TabState>(src->arena, 1);
    if (!st) return nullptr;
    st->c = cli_module_of(src->img);
    if (st->c && st->c->has_pdb) st->pdb = &st->c->pdb;
    else read_file_pdb(src, st);
    decode_seq(src, st);
    return st;
}

const CliMeta* meta_of(const TabState* st, u8 table) {
    if (!st || !st->c) return nullptr;
    return table >= CLT_DOCUMENT ? st->pdb : &st->c->meta;
}

// Document name blob: separator byte + parts (blob indices of UTF-8 pieces).
void doc_name(const CliMeta* p, u32 blob, CliOut* o) {
    const u8* b;
    u32 n;
    if (!cli_blob(p, blob, &b, &n) || !n) return;
    const u8* q = b + 1;
    const u8* end = b + n;
    bool firstp = true;
    while (q < end) {
        u32 part;
        if (!cli_uncompress(&q, end, &part)) break;
        if (!firstp && b[0]) { const char sep = (char)b[0]; cli_put(o, &sep, 1); }
        firstp = false;
        const u8* s;
        u32 sn;
        if (part && cli_blob(p, part, &s, &sn)) cli_put(o, (const char*)s, sn);
    }
}

// Short text for a token: type / member names, else the row's name column.
void token_text(const TabState* st, u32 tok, CliOut* o, bool with_token = true) {
    const u8 t = cli_tok_table(tok);
    const CliMeta* m = meta_of(st, t);
    if (with_token) cli_putf(o, "0x%08X", tok);
    if (!m || !cli_tok_valid(m, tok)) return;
    if (with_token) cli_put(o, " ");
    switch (t) {
        case CLT_TYPEDEF: case CLT_TYPEREF: case CLT_TYPESPEC: cli_type_tok(o, m, tok, nullptr); return;
        case CLT_METHODDEF: case CLT_FIELD: {
            const CliModule* c = st->c;
            const u32 owner = t == CLT_METHODDEF ? c->method_type[cli_tok_rid(tok) - 1] : c->field_type[cli_tok_rid(tok) - 1];
            if (owner) { cli_type_tok(o, m, cli_tok(CLT_TYPEDEF, owner), nullptr); cli_put(o, "::"); }
            cli_put(o, cli_string(m, cli_cell(m, t, cli_tok_rid(tok), t == CLT_METHODDEF ? 3 : 1)));
            return;
        }
        case CLT_MEMBERREF: {
            const u32 parent = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(m, CLT_MEMBERREF, cli_tok_rid(tok), 0));
            if (cli_tok_table(parent) != CLT_METHODDEF && cli_tok_table(parent) != CLT_MODULEREF) { cli_type_tok(o, m, parent, nullptr); cli_put(o, "::"); }
            cli_put(o, cli_string(m, cli_cell(m, CLT_MEMBERREF, cli_tok_rid(tok), 1)));
            return;
        }
        case CLT_DOCUMENT: doc_name(m, cli_cell(m, CLT_DOCUMENT, cli_tok_rid(tok), 0), o); return;
        default: break;
    }
    const CliTableDesc* d = cli_table_desc(t);
    for (u32 c = 0; d && c < d->col_count; ++c)
        if (d->cols[c].kind == CK_STR && !strcmp(d->cols[c].name, "Name")) { cli_put(o, cli_string(m, cli_cell(m, t, cli_tok_rid(tok), (u8)c))); return; }
}

bool is_sig_col(u8 table, u8 col) {
    switch (table) {
        case CLT_FIELD: return col == 2;
        case CLT_METHODDEF: return col == 4;
        case CLT_MEMBERREF: return col == 2;
        case CLT_STANDALONESIG: case CLT_TYPESPEC: return col == 0;
        case CLT_PROPERTY: return col == 2;
        case CLT_METHODSPEC: return col == 1;
        case CLT_LOCALCONSTANT: return col == 1;
        default: return false;
    }
}

bool generic_cell(const TabState* st, u8 table, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const CliMeta* m = meta_of(st, table);
    if (!m) return false;
    const u32 rid = row + 1;
    if (col == 0) { out->num = cli_tok(table, rid); return true; }
    const CliTableDesc* d = cli_table_desc(table);
    const u8 c = (u8)(col - 1);
    if (!d || c >= d->col_count) return false;
    const CliColDesc& cd = d->cols[c];
    const u32 v = cli_cell(m, table, rid, c);
    CliOut o = cli_out(buf, cap);
    switch (cd.kind) {
        case CK_U8: case CK_U16: case CK_U32: out->num = v; return true;
        case CK_STR: out->str = cli_string(m, v); return true;
        case CK_GUID: guid_text(cli_guid(m, v), buf, cap); out->str = buf; return true;
        case CK_TAB: {
            if (v) token_text(st, cli_tok(cd.arg, v), &o);
            out->str = buf;
            return true;
        }
        case CK_CODED: {
            const u32 tok = cli_coded_token(cd.arg, v);
            if (tok && cli_tok_rid(tok)) token_text(st, tok, &o);
            out->str = buf;
            return true;
        }
        case CK_BLOB: {
            if (table == CLT_TYPESPEC && c == 0) cli_type_sig_blob(&o, m, v, nullptr);
            else if (table == CLT_LOCALCONSTANT && c == 1) cli_type_sig_blob(&o, m, v, nullptr);
            else if (is_sig_col(table, c)) cli_sig_blob(&o, m, v, nullptr, nullptr);
            else if (table == CLT_CUSTOMATTRIBUTE) {
                const u8* p;
                u32 n;
                const u32 ctor = cli_coded_token(CLC_CUSTOMATTRIBUTETYPE, cli_cell(m, table, rid, 1));
                if (cli_blob(m, v, &p, &n)) cli_ca_text(&o, m, ctor, p, n);
            } else if (table == CLT_DOCUMENT && c == 0) {
                doc_name(m, v, &o);
            } else {
                const u8* p;
                u32 n;
                if (cli_blob(m, v, &p, &n)) {
                    for (u32 i = 0; i < n && i < 48; ++i) cli_putf(&o, "%02X", p[i]);
                    if (n > 48) cli_putf(&o, "... (%u bytes)", n);
                }
            }
            out->str = buf;
            return true;
        }
    }
    return false;
}

template <u8 T> u32 tab_rows(const MfSource*, void* st) {
    const CliMeta* m = meta_of((const TabState*)st, T);
    return m ? cli_rows(m, T) : 0;
}
template <u8 T> bool tab_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    return generic_cell((const TabState*)st, T, row, col, out, buf, cap);
}

MfColumn g_cols[CLT_COUNT][CLI_MAX_COLS + 1];

void build_cols(u8 t, MfTableDesc* d) {
    const CliTableDesc* s = cli_table_desc(t);
    MfColumn* c = g_cols[t];
    c[0] = { "token", MFC_HEX, 10 };
    for (u32 i = 0; s && i < s->col_count; ++i) {
        const CliColDesc& cd = s->cols[i];
        const bool rva = !strcmp(cd.name, "RVA");
        c[i + 1] = { cd.name, (u8)(rva ? MFC_RVA : cd.kind <= CK_U32 ? MFC_HEX : MFC_STR),
                     (i8)(rva ? 16 : cd.kind <= CK_U32 ? 10 : i + 1 == s->col_count ? 0 : -28) };
    }
    d->name = s ? s->name : "?";
    d->help = t >= CLT_DOCUMENT ? "portable PDB table (embedded or next to the file)" : "ECMA-335 metadata table";
    d->cols = c;
    d->col_count = s ? s->col_count + 1u : 1u;
}

#define CLI_TAB(t) { nullptr, nullptr, nullptr, 0, tab_rows<t>, tab_cell<t> }

MfTableDesc g_tables[] = {
    CLI_TAB(0x00), CLI_TAB(0x01), CLI_TAB(0x02), CLI_TAB(0x03), CLI_TAB(0x04), CLI_TAB(0x05), CLI_TAB(0x06), CLI_TAB(0x07),
    CLI_TAB(0x08), CLI_TAB(0x09), CLI_TAB(0x0A), CLI_TAB(0x0B), CLI_TAB(0x0C), CLI_TAB(0x0D), CLI_TAB(0x0E), CLI_TAB(0x0F),
    CLI_TAB(0x10), CLI_TAB(0x11), CLI_TAB(0x12), CLI_TAB(0x13), CLI_TAB(0x14), CLI_TAB(0x15), CLI_TAB(0x16), CLI_TAB(0x17),
    CLI_TAB(0x18), CLI_TAB(0x19), CLI_TAB(0x1A), CLI_TAB(0x1B), CLI_TAB(0x1C), CLI_TAB(0x1D), CLI_TAB(0x1E), CLI_TAB(0x1F),
    CLI_TAB(0x20), CLI_TAB(0x21), CLI_TAB(0x22), CLI_TAB(0x23), CLI_TAB(0x24), CLI_TAB(0x25), CLI_TAB(0x26), CLI_TAB(0x27),
    CLI_TAB(0x28), CLI_TAB(0x29), CLI_TAB(0x2A), CLI_TAB(0x2B), CLI_TAB(0x2C),
    CLI_TAB(0x30), CLI_TAB(0x31), CLI_TAB(0x32), CLI_TAB(0x33), CLI_TAB(0x34), CLI_TAB(0x35), CLI_TAB(0x36), CLI_TAB(0x37),
};
const u8 g_table_ids[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
                           0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
                           0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C,
                           0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37 };
static_assert(ARRAY_COUNT(g_tables) == ARRAY_COUNT(g_table_ids), "one table row per id");

const bool g_tables_built = [] {
    for (u32 i = 0; i < ARRAY_COUNT(g_tables); ++i) build_cols(g_table_ids[i], &g_tables[i]);
    return true;
}();

const MfTableProvider s_tables = { ".NET metadata", applies, open_state, g_tables, ARRAY_COUNT(g_tables) };
MF_TABLES_REGISTER(s_tables);

// ---- derived tables ----

const MfColumn METHOD_COLS[] = { { "token", MFC_HEX, 10 }, { "code", MFC_RVA, 16 }, { "size", MFC_U64, 6 }, { "maxstack", MFC_U64, 8 },
                                 { "locals", MFC_U64, 6 }, { "eh", MFC_U64, 3 }, { "flags", MFC_HEX, 6 }, { "name", MFC_STR, -48 },
                                 { "signature", MFC_STR, 0 } };
u32 methods_rows(const MfSource*, void* st) { const TabState* s = (const TabState*)st; return s && s->c ? cli_rows(&s->c->meta, CLT_METHODDEF) : 0; }
bool methods_cell(const MfSource*, void* stp, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const TabState* st = (const TabState*)stp;
    const CliModule* c = st->c;
    const CliMeta* m = &c->meta;
    const u32 rid = row + 1;
    const CliBody& b = c->bodies[row];
    const u32 vm = c->method_vm[row];
    CliOut o = cli_out(buf, cap);
    switch (col) {
        case 0: out->num = cli_tok(CLT_METHODDEF, rid); return true;
        case 1: out->num = b.hdr != RVA_NONE ? b.code : RVA_NONE; return true;
        case 2: out->num = b.code_size; return true;
        case 3: out->num = b.max_stack; return true;
        case 4: out->num = vm < c->mod->method_count ? c->mod->methods[vm].locals : 0; return true;
        case 5: out->num = b.eh_count; return true;
        case 6: out->num = cli_cell(m, CLT_METHODDEF, rid, 2); return true;
        case 7: token_text(st, cli_tok(CLT_METHODDEF, rid), &o, false); out->str = buf; return true;
        case 8: {
            const CliGenCtx g = { c->method_type[row], rid };
            cli_sig_blob(&o, m, cli_cell(m, CLT_METHODDEF, rid, 4), cli_string(m, cli_cell(m, CLT_METHODDEF, rid, 3)), &g);
            out->str = buf;
            return true;
        }
    }
    return false;
}

const MfColumn PINVOKE_COLS[] = { { "token", MFC_HEX, 10 }, { "module", MFC_STR, -16 }, { "entry", MFC_STR, -28 }, { "flags", MFC_HEX, 6 },
                                  { "slot", MFC_RVA, 16 }, { "method", MFC_STR, 0 } };
u32 pinvoke_rows(const MfSource*, void* st) { const TabState* s = (const TabState*)st; return s && s->c ? cli_rows(&s->c->meta, CLT_IMPLMAP) : 0; }
bool pinvoke_cell(const MfSource*, void* stp, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const TabState* st = (const TabState*)stp;
    const CliMeta* m = &st->c->meta;
    const u32 r = row + 1;
    const u32 meth = cli_coded_token(CLC_MEMBERFORWARDED, cli_cell(m, CLT_IMPLMAP, r, 1));
    CliOut o = cli_out(buf, cap);
    switch (col) {
        case 0: out->num = meth; return true;
        case 1: out->str = cli_string(m, cli_cell(m, CLT_MODULEREF, cli_cell(m, CLT_IMPLMAP, r, 3), 0)); return true;
        case 2: out->str = cli_string(m, cli_cell(m, CLT_IMPLMAP, r, 2)); return true;
        case 3: out->num = cli_cell(m, CLT_IMPLMAP, r, 0); return true;
        case 4: out->num = cli_token_addr(st->c, meth); return true;
        case 5: cli_member_text(&o, m, meth, nullptr); out->str = buf; return true;
    }
    return false;
}

const MfColumn CA_COLS[] = { { "token", MFC_HEX, 10 }, { "parent", MFC_STR, -40 }, { "attribute", MFC_STR, -40 }, { "value", MFC_STR, 0 } };
u32 ca_rows(const MfSource*, void* st) { const TabState* s = (const TabState*)st; return s && s->c ? cli_rows(&s->c->meta, CLT_CUSTOMATTRIBUTE) : 0; }
bool ca_cell(const MfSource*, void* stp, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const TabState* st = (const TabState*)stp;
    const CliMeta* m = &st->c->meta;
    const u32 r = row + 1;
    const u32 ctor = cli_coded_token(CLC_CUSTOMATTRIBUTETYPE, cli_cell(m, CLT_CUSTOMATTRIBUTE, r, 1));
    CliOut o = cli_out(buf, cap);
    switch (col) {
        case 0: out->num = cli_tok(CLT_CUSTOMATTRIBUTE, r); return true;
        case 1: token_text(st, cli_coded_token(CLC_HASCUSTOMATTRIBUTE, cli_cell(m, CLT_CUSTOMATTRIBUTE, r, 0)), &o); out->str = buf; return true;
        case 2: cli_type_tok(&o, m, cli_ca_type(m, ctor), nullptr); out->str = buf; return true;
        case 3: {
            const u8* p;
            u32 n;
            if (cli_blob(m, cli_cell(m, CLT_CUSTOMATTRIBUTE, r, 2), &p, &n)) cli_ca_text(&o, m, ctor, p, n);
            out->str = buf;
            return true;
        }
    }
    return false;
}

const MfColumn SEQ_COLS[] = { { "method", MFC_HEX, 10 }, { "il", MFC_HEX, 6 }, { "address", MFC_RVA, 16 }, { "line", MFC_U64, 6 },
                              { "col", MFC_U64, 4 }, { "end_line", MFC_U64, 8 }, { "end_col", MFC_U64, 7 }, { "document", MFC_STR, 0 } };
u32 seq_rows(const MfSource*, void* st) { const TabState* s = (const TabState*)st; return s ? s->seq_count : 0; }
bool seq_cell(const MfSource*, void* stp, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const TabState* st = (const TabState*)stp;
    const SeqPoint& s = st->seq[row];
    CliOut o = cli_out(buf, cap);
    switch (col) {
        case 0: out->num = cli_tok(CLT_METHODDEF, s.method); return true;
        case 1: out->num = s.il; return true;
        case 2: {
            const CliModule* c = st->c;
            out->num = s.method && s.method <= cli_rows(&c->meta, CLT_METHODDEF) && c->bodies[s.method - 1].hdr != RVA_NONE
                           ? c->bodies[s.method - 1].code + s.il : RVA_NONE;
            return true;
        }
        case 3: out->num = s.sl; return !s.hidden;
        case 4: out->num = s.sc; return !s.hidden;
        case 5: out->num = s.el; return !s.hidden;
        case 6: out->num = s.ec; return !s.hidden;
        case 7:
            if (s.hidden) cli_put(&o, "(hidden) ");
            doc_name(st->pdb, cli_cell(st->pdb, CLT_DOCUMENT, s.doc, 0), &o);
            out->str = buf;
            return true;
    }
    return false;
}

const MfColumn LOCAL_COLS[] = { { "method", MFC_HEX, 10 }, { "slot", MFC_U64, 5 }, { "start", MFC_HEX, 7 }, { "length", MFC_HEX, 7 },
                                { "name", MFC_STR, -24 }, { "owner", MFC_STR, 0 } };
u32 local_rows(const MfSource*, void* st) { const TabState* s = (const TabState*)st; return s && s->pdb ? cli_rows(s->pdb, CLT_LOCALVARIABLE) : 0; }
bool local_cell(const MfSource*, void* stp, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const TabState* st = (const TabState*)stp;
    const CliMeta* p = st->pdb;
    const u32 v = row + 1;
    u32 scope = 0;                                  // the scope whose variable list holds v
    u32 lo = 1, hi = cli_rows(p, CLT_LOCALSCOPE) + 1;
    while (lo < hi) {
        const u32 mid = lo + (hi - lo) / 2;
        u32 a, b;
        cli_list(p, CLT_LOCALSCOPE, mid, 2, CLT_LOCALVARIABLE, &a, &b);
        if (a <= v) lo = mid + 1;
        else hi = mid;
    }
    for (u32 s = lo - 1; s >= 1 && !scope; --s) {
        u32 a, b;
        cli_list(p, CLT_LOCALSCOPE, s, 2, CLT_LOCALVARIABLE, &a, &b);
        if (v >= a && v < b) scope = s;
        if (b <= v) break;
    }
    const u32 meth = scope ? cli_cell(p, CLT_LOCALSCOPE, scope, 0) : 0;
    CliOut o = cli_out(buf, cap);
    switch (col) {
        case 0: out->num = cli_tok(CLT_METHODDEF, meth); return scope != 0;
        case 1: out->num = cli_cell(p, CLT_LOCALVARIABLE, v, 1); return true;
        case 2: out->num = cli_cell(p, CLT_LOCALSCOPE, scope, 4); return scope != 0;
        case 3: out->num = cli_cell(p, CLT_LOCALSCOPE, scope, 5); return scope != 0;
        case 4: out->str = cli_string(p, cli_cell(p, CLT_LOCALVARIABLE, v, 2)); return true;
        case 5: if (meth) token_text(st, cli_tok(CLT_METHODDEF, meth), &o, false); out->str = buf; return true;
    }
    return false;
}

const MfColumn R2R_COLS[] = { { "token", MFC_HEX, 10 }, { "native", MFC_RVA, 16 }, { "size", MFC_HEX, 8 }, { "il", MFC_RVA, 16 },
                              { "method", MFC_STR, 0 } };
u32 r2r_rows(const MfSource*, void* st) { const TabState* s = (const TabState*)st; return s && s->c ? s->c->r2r_count : 0; }
bool r2r_cell(const MfSource*, void* stp, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const TabState* st = (const TabState*)stp;
    const CliR2rMethod& x = st->c->r2r_methods[row];
    CliOut o = cli_out(buf, cap);
    switch (col) {
        case 0: out->num = cli_tok(CLT_METHODDEF, x.method_rid); return true;
        case 1: out->num = x.begin; return true;
        case 2: out->num = x.end > x.begin ? x.end - x.begin : 0; return true;
        case 3: out->num = st->c->bodies[x.method_rid - 1].hdr != RVA_NONE ? st->c->bodies[x.method_rid - 1].code : RVA_NONE; return true;
        case 4: cli_member_text(&o, &st->c->meta, cli_tok(CLT_METHODDEF, x.method_rid), nullptr); out->str = buf; return true;
    }
    return false;
}

const MfTableDesc s_derived[] = {
    { "MethodBodies", "MethodDefs with their IL bodies (code, size, max stack, locals, EH clauses) and signatures", MF_COLS(METHOD_COLS), methods_rows, methods_cell },
    { "PInvoke", "P/Invoke methods (ImplMap): module, entry point, import slot", MF_COLS(PINVOKE_COLS), pinvoke_rows, pinvoke_cell },
    { "CustomAttributes", "Custom attributes decoded (fixed + named arguments)", MF_COLS(CA_COLS), ca_rows, ca_cell },
    { "SequencePoints", "Portable PDB sequence points (IL offset -> document line / column)", MF_COLS(SEQ_COLS), seq_rows, seq_cell },
    { "LocalVariables", "Portable PDB local variable names by slot and scope", MF_COLS(LOCAL_COLS), local_rows, local_cell },
    { "R2RMethods", "ReadyToRun precompiled bodies (MethodDefEntryPoints)", MF_COLS(R2R_COLS), r2r_rows, r2r_cell },
};
const MfTableProvider s_derived_tp = { ".NET", applies, open_state, MF_COLS(s_derived) };
MF_TABLES_REGISTER(s_derived_tp);

// ---- resources: entries of embedded .resources files ----

bool res_list(const MfSource* src, MfResList* out) {
    const CliModule* c = cli_module_of(src->img);
    const VmModule* m = c->mod;
    const Image* img = src->img;
    char buf[512];
    for (u32 i = 0; i < m->res_count; ++i) {
        const VmRes& r = m->res[i];
        if (r.rva >= img->mem_size || r.size > img->mem_size - r.rva || !cli_res_is(img->mem + r.rva, r.size)) continue;
        CliResFile f;
        char err[128];
        if (!cli_res_parse(img->mem + r.rva, r.size, src->arena, &f, err, sizeof(err))) continue;
        for (u32 k = 0; k < f.count; ++k) {
            const CliResEntry& e = f.entries[k];
            MfResource x = {};
            snprintf(buf, sizeof(buf), "%s!%s", vm_str(m, r.name), e.name);
            x.name = arena_strdup(src->arena, buf, strlen(buf));
            x.type = e.type_name;
            x.data = e.data;
            x.size = e.size;
            x.rva = e.data ? r.rva + (u32)(e.data - (img->mem + r.rva)) : RVA_NONE;
            cli_res_value(&e, buf, sizeof(buf));
            x.note = arena_strdup(src->arena, buf, strlen(buf));
            if (!mf_res_add(out, x)) return false;
        }
    }
    return true;
}

const MfResProvider s_res = { ".NET .resources entries", applies, res_list };
MF_RES_REGISTER(s_res);

}  // namespace
