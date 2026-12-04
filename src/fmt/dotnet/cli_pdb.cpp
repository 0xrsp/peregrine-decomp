// Portable PDB support (ECMA-335 Portable PDB v1.1): Document name decoding, pre-interned document names in the
// program arena (read-only after load for thread-safe parallel decompilation), on-demand MethodDebugInformation (0x31)
// sequence point decoding (`cli_line_at`), and auto-loading external `<stem>.pdb` beside a PE image.
#include "fmt/dotnet/cli_module.h"
#include "fmt/dotnet/cli_sig.h"
#include "core/arena.h"
#include "core/file.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 HIDDEN_LINE = 0xFEEFEEu;
constexpr u32 MAX_SEQ_PER_METHOD = 1u << 20;

// Walks every sequence point of MethodDef `rid` (1-based) in `pdb`, invoking `fn(const CliSeqPoint&)`.
// Returning false from `fn` stops iteration early. Completely read-only and stack-only (thread-safe).
template <class Fn>
void walk_method_seq(const CliMeta* pdb, u32 rid, Fn&& fn) {
    if (!pdb || !rid || rid > cli_rows(pdb, CLT_METHODDEBUGINFO)) return;
    const u8* b = nullptr;
    u32 n = 0;
    if (!cli_blob(pdb, cli_cell(pdb, CLT_METHODDEBUGINFO, rid, 1), &b, &n) || !n) return;
    const u8* q = b;
    const u8* const end = b + n;
    u32 local_sig = 0;
    u32 doc = cli_cell(pdb, CLT_METHODDEBUGINFO, rid, 0);
    if (!cli_uncompress(&q, end, &local_sig)) return;
    if (!doc && !cli_uncompress(&q, end, &doc)) return;
    u32 il = 0, line = 0, col = 0;
    bool first = true, first_visible = true;
    u32 count = 0;
    while (q < end && count < MAX_SEQ_PER_METHOD) {
        u32 d_il = 0;
        if (!cli_uncompress(&q, end, &d_il)) break;
        if (!first && d_il == 0) {                      // document record: switches active document
            if (!cli_uncompress(&q, end, &doc)) break;
            continue;
        }
        il = first ? d_il : il + d_il;
        first = false;
        u32 dlines = 0;
        if (!cli_uncompress(&q, end, &dlines)) break;
        i32 dcols = 0;
        if (dlines == 0) {
            u32 u = 0;
            if (!cli_uncompress(&q, end, &u)) break;
            dcols = (i32)u;
        } else if (!cli_uncompress_signed(&q, end, &dcols)) {
            break;
        }
        CliSeqPoint sp = { rid, il, doc, 0, 0, 0, 0, false };
        if (dlines == 0 && dcols == 0) {
            sp.hidden = true;
        } else {
            if (first_visible) {
                u32 a = 0, c = 0;
                if (!cli_uncompress(&q, end, &a) || !cli_uncompress(&q, end, &c)) break;
                line = a;
                col = c;
                first_visible = false;
            } else {
                i32 a = 0, c = 0;
                if (!cli_uncompress_signed(&q, end, &a) || !cli_uncompress_signed(&q, end, &c)) break;
                line += (u32)a;
                col += (u32)c;
            }
            sp.sl = line;
            sp.sc = col;
            sp.el = line + dlines;
            sp.ec = col + (u32)dcols;
            if (line == HIDDEN_LINE) sp.hidden = true;
        }
        ++count;
        if (!fn(sp)) break;
    }
}

}  // namespace

void cli_pdb_doc_name(const CliMeta* pdb, u32 blob, CliOut* o) {
    if (!pdb || !o) return;
    const u8* b = nullptr;
    u32 n = 0;
    if (!cli_blob(pdb, blob, &b, &n) || !n) return;
    const u8* q = b + 1;
    const u8* const end = b + n;
    bool firstp = true;
    for (u32 guard = 0; q < end && guard < 1024; ++guard) {
        u32 part = 0;
        if (!cli_uncompress(&q, end, &part)) break;
        if (!firstp && b[0]) {
            const char sep = (char)b[0];
            cli_put(o, &sep, 1);
        }
        firstp = false;
        const u8* s = nullptr;
        u32 sn = 0;
        if (part && cli_blob(pdb, part, &s, &sn)) cli_put(o, (const char*)s, sn);
    }
}

void cli_pdb_intern_docs(CliModule* c) {
    if (!c || !c->has_pdb || !c->arena) return;
    const u32 ndocs = cli_rows(&c->pdb, CLT_DOCUMENT);
    c->pdb_docs = nullptr;
    c->pdb_doc_count = 0;
    if (!ndocs || ndocs > (1u << 22)) return;
    const char** docs = arena_push_array<const char*>(c->arena, ndocs);
    if (!docs) return;
    char buf[1024];
    for (u32 r = 1; r <= ndocs; ++r) {
        CliOut o = cli_out(buf, sizeof(buf));
        cli_pdb_doc_name(&c->pdb, cli_cell(&c->pdb, CLT_DOCUMENT, r, 0), &o);
        const char* s = o.n ? arena_strdup(c->arena, buf, o.n) : "";
        docs[r - 1] = s ? s : "";
    }
    c->pdb_docs = docs;
    c->pdb_doc_count = ndocs;
}

u32 cli_pdb_decode_method_seq(const CliMeta* pdb, u32 rid, CliSeqPoint* out, u32 max_pts) {
    if (!pdb || !out || !max_pts) return 0;
    u32 n = 0;
    walk_method_seq(pdb, rid, [&](const CliSeqPoint& sp) {
        if (n >= max_pts) return false;
        out[n++] = sp;
        return true;
    });
    return n;
}

bool cli_line_at(const CliModule* c, Rva rva, const char** file, u32* line) {
    if (file) *file = nullptr;
    if (line) *line = 0;
    if (!c || !c->has_pdb || !c->mod || !file || !line || rva == RVA_NONE) return false;
    const u32 vmm = vm_method_at(c->mod, rva);
    if (vmm == VM_NONE || vmm >= c->mod->method_count) return false;
    const u32 rid = c->vm_method_rid[vmm];
    if (!rid || rid > cli_rows(&c->meta, CLT_METHODDEF) || rid > cli_rows(&c->pdb, CLT_METHODDEBUGINFO)) return false;
    const CliBody& bd = c->bodies[rid - 1];
    if (bd.hdr == RVA_NONE || rva < bd.code || rva - bd.code >= bd.code_size) return false;
    const u32 target_il = rva - bd.code;

    bool found = false;
    u32 best_doc = 0;
    u32 best_line = 0;
    walk_method_seq(&c->pdb, rid, [&](const CliSeqPoint& sp) {
        if (sp.il > target_il) return false;            // sequence points are strictly ordered by IL offset
        if (sp.hidden || sp.sl == HIDDEN_LINE || !sp.sl) return true;
        found = true;
        best_doc = sp.doc;
        best_line = sp.sl;
        return true;
    });
    if (!found) return false;
    const char* doc_str = (best_doc >= 1 && best_doc <= c->pdb_doc_count && c->pdb_docs) ? c->pdb_docs[best_doc - 1] : "";
    *file = doc_str ? doc_str : "";
    *line = best_line;
    return true;
}

bool cli_attach_external_pdb(CliModule* c, const char* pe_path) {
    if (!c || c->has_pdb || !c->arena || !pe_path || !pe_path[0]) return false;
    char path[1100];
    const int wn = snprintf(path, sizeof(path), "%s", pe_path);
    if (wn <= 0 || (u32)wn >= sizeof(path)) return false;
    char* dot = strrchr(path, '.');
    char* bslash = strrchr(path, '\\');
    char* fslash = strrchr(path, '/');
    char* sep = bslash > fslash ? bslash : fslash;
    if (dot && (!sep || dot > sep)) {
        snprintf(dot, sizeof(path) - (size_t)(dot - path), ".pdb");
    } else if ((size_t)wn + 4 < sizeof(path)) {
        snprintf(path + wn, sizeof(path) - (size_t)wn, ".pdb");
    } else {
        return false;
    }
    wchar_t w[1100];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path)) return false;
    MappedFile f = {};
    if (!file_map(&f, w)) return false;
    bool ok = false;
    if (f.size >= 4 && f.size < 512 * MiB && !memcmp(f.data, "BSJB", 4)) {
        u8* copy = (u8*)arena_push(c->arena, (size_t)f.size, 16);
        char err[128];
        if (copy) {
            memcpy(copy, f.data, (size_t)f.size);
            CliMeta parsed = {};
            if (cli_meta_parse(copy, (u32)f.size, &parsed, err, sizeof(err)) && parsed.has_pdb_stream) {
                c->pdb = parsed;
                c->has_pdb = true;
                c->pdb_external = true;
                c->pdb_data = copy;
                c->pdb_size = (u32)f.size;
                cli_pdb_intern_docs(c);
                ok = true;
            }
        }
    }
    file_unmap(&f);
    return ok;
}
