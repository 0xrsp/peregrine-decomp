// File > Export (listing text, project JSON, BinExport2, the patched file) and File > Import symbols (a `.map`,
// `nm` output or `address name` list applied as user names in one undo step).
#include "app/ui.h"
#include "core/file.h"
#include "export/export.h"
#include "export/symmap.h"
#include <stdio.h>
#include <string.h>

static const char* comment_cb(void* user, Rva rva, u8 kind) {
    const Database* db = (const Database*)user;
    return db_comment_at(db, rva, kind == EC_EOL ? CMT_EOL : kind == EC_PRE ? CMT_PRE : CMT_FUNC);
}

// User names for the exports: the session's database over its analysis.
static const char* ex_db_name(void* user, Rva rva, char* buf, u32 cap) {
    const Session* s = (const Session*)user;
    return db_name_at(&s->db, s->an, rva, buf, cap);
}
static const char* ex_db_func(void* user, u32 f, char* buf, u32 cap) {
    const Session* s = (const Session*)user;
    return db_func_name(&s->db, s->an, f, buf, cap);
}
static u32 ex_db_insn(void* user, Rva rva, char* buf, u32 cap) {
    const Session* s = (const Session*)user;
    return db_format_insn(&s->db, s->an, rva, buf, cap);
}

static bool import_symbols(Session* s, const wchar_t* path) {
    MappedFile f;
    if (!file_map(&f, path)) { ui_status("Can't read the symbol file."); return false; }
    SymMap m = {};
    char err[200];
    const bool ok = symmap_parse(&m, (const char*)f.data, f.size, SMF_AUTO, err, sizeof(err));
    file_unmap(&f);
    if (!ok) { ui_status("Symbol map: %s", err); symmap_free(&m); return false; }
    symmap_rebase(&m, s->prog.img.base);
    Vec<Rva> rvas = {};
    Vec<const char*> names = {};
    u32 outside = 0;
    for (u32 i = 0; i < m.entries.count; ++i) {
        const Rva rva = symmap_rva(&m, i, &s->prog.img);
        if (rva == RVA_NONE) { ++outside; continue; }
        vec_push(&rvas, rva);
        vec_push(&names, symmap_name(&m, i));
    }
    const u32 set = db_set_names(&s->db, rvas.data, names.data, rvas.count, SRC_GUI);
    ui_status("Imported %u names from a %s (%u outside the image, %u skipped lines)", set, symmap_format_name(m.format), outside, m.skipped);
    vec_free(&rvas);
    vec_free(&names);
    symmap_free(&m);
    return set > 0;
}

bool export_ui_save(u8 kind, const wchar_t* path) {
    Session* s = ui_ses();
    if (!s || !s->an || session_is_preview(s)) { ui_status("Wait for the analysis to finish."); return false; }
    if (kind == FD_IMPORT_SYMBOLS) return import_symbols(s, path);
    char err[300] = {}, warn[300] = {};
    bool ok = false;
    if (kind == FD_EXPORT_PATCHED) {
        ok = session_export_patched_binary(s, path, err, sizeof(err), warn, sizeof(warn));
        if (ok) {
            u32 active = 0, inplace_bytes = 0, grow_bytes = 0;
            vcs_stats(&s->db.vcs, &active, &inplace_bytes, &grow_bytes);
            const u32 total = active + (s->db.tables[UT_PATCH].count ? 1u : 0u);
            if (grow_bytes > 0)
                ui_status("Patched file written (%u change%s, +%u bytes in the patch area)%s%s",
                          total, total == 1 ? "" : "s", grow_bytes, warn[0] ? ": " : "", warn);
            else
                ui_status("Patched file written (%u change%s)%s%s",
                          total, total == 1 ? "" : "s", warn[0] ? ": " : "", warn);
        } else {
            ui_status("Export failed: %s", err[0] ? err : "out of memory");
        }
        return ok;
    }
    OutBuf out = {};
    const ExportNames names = { ex_db_name, ex_db_func, ex_db_insn, s };
    if (kind == FD_EXPORT_LISTING) {
        ListingOpts o;
        o.comment = comment_cb;
        o.user = &s->db;
        o.names = &names;
        ok = export_listing(s->an, &o, &out);
    } else if (kind == FD_EXPORT_JSON) {
        JsonExportOpts o;
        o.comment = comment_cb;
        o.user = &s->db;
        o.names = &names;
        ok = export_json(s->an, &o, &out);
    } else if (kind == FD_EXPORT_BINEXPORT) {
        ok = export_binexport(s->an, &out, err, sizeof(err));
    }
    if (ok && !out.failed) ok = out_save(&out, path, err, sizeof(err));
    else if (!err[0]) snprintf(err, sizeof(err), "out of memory");
    char path8[1024];
    utf8_from_wide(path8, sizeof(path8), path);
    if (ok) ui_status("Exported %s (%u bytes)", path8, out.v.count);
    else ui_status("Export failed: %s", err);
    out_free(&out);
    return ok;
}
