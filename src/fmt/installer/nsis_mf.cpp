// NSIS manifest and metadata tables (fmt/mf.h) from the parsed NsisScript of a CT_NSIS payload: installer settings,
// pages, sections, install types, languages, files, registry / INI / shortcut / exec / plugin actions, and the flat
// command listing of the installer and of its uninstaller.
#include "fmt/installer/nsis.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

namespace {

enum { NB_PAGES, NB_SECTIONS, NB_ENTRIES, NB_STRINGS, NB_LANGTABLES };

u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
i32 rdi32(const u8* p) { i32 v; memcpy(&v, p, 4); return v; }
u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }

const NsisScript* script_of(const MfSource* src) {
    for (u32 i = 0; i < src->payload_count; ++i)
        if (const NsisScript* s = nsis_of_list(&src->payloads[i])) return s;
    return nullptr;
}

const char* page_kind(i32 id) {
    static const char* names[] = { "license", "components", "directory", "instfiles", "uninstConfirm", "completed", "custom" };
    return id >= 0 && id < 7 ? names[id] : "?";
}

// ---- sections / pages ----

struct NsSection {
    i32 name_ptr;
    u32 types, flags, code, code_size, size_kb;
};

bool section_at(const NsisScript* s, u32 k, NsSection* o) {
    if (k >= s->block_num[NB_SECTIONS] || s->section_size < 24) return false;
    const u64 at = s->block_off[NB_SECTIONS] + (u64)k * s->section_size;
    if (at + 24 > s->hdr_size) return false;
    const u8* p = s->hdr + at;
    o->name_ptr = rdi32(p);
    o->types = rd32(p + 4);
    o->flags = rd32(p + 8);
    o->code = rd32(p + 12);
    o->code_size = rd32(p + 16);
    o->size_kb = rd32(p + 20);
    return true;
}

void append_fmt(char* out, u32 cap, u32* n, const char* fmt, ...) {
    if (*n + 1 >= cap) return;
    va_list ap;
    va_start(ap, fmt);
    const int k = vsnprintf(out + *n, cap - *n, fmt, ap);
    va_end(ap);
    if (k > 0) *n = (u32)k < cap - *n ? *n + (u32)k : cap - 1;
}

void section_flags(u32 f, bool uninst, char* out, u32 cap) {
    static const char* names[] = { "selected", "group", "group end", "bold", "read-only", "expand", "partially selected",
                                   "toggled", "name changed" };
    u32 n = 0;
    if (cap) out[0] = 0;
    if (uninst) append_fmt(out, cap, &n, "uninstaller");
    else if (!(f & 1)) append_fmt(out, cap, &n, "unselected");
    for (u32 b = 0; b < 9 && n + 1 < cap; ++b)
        if (f & (1u << b)) append_fmt(out, cap, &n, "%s%s", n ? ", " : "", names[b]);
}

void type_names(const NsisScript* s, u32 mask, char* out, u32 cap) {
    u32 n = 0;
    if (cap) out[0] = 0;
    char buf[256];
    for (u32 b = 0; b < 32 && n + 1 < cap; ++b)
        if ((mask & (1u << b)) && s->install_types[b]) {
            nsis_string(s, s->install_types[b], buf, sizeof(buf));
            append_fmt(out, cap, &n, "%s%s", n ? ", " : "", buf);
        }
    if (!n) snprintf(out, cap, "-");
}

// Section name: "Uninstall" sections of the uninstaller have the name without the "un." prefix.
void section_name(const NsisScript* s, const NsSection& sec, char* out, u32 cap) {
    nsis_string(s, sec.name_ptr, out, cap);
}

// ---- actions ----

enum ActKind : u8 { ACT_REGISTRY, ACT_INI, ACT_SHORTCUT, ACT_EXEC, ACT_PLUGIN, ACT_COUNT };
const char* s_act_names[ACT_COUNT] = { "registry", "ini", "shortcut", "exec", "plugin" };

// Text of entry i when it is an action of `kind`, else false.
bool action_text(const NsisScript* s, u32 i, u8* kind, char* out, u32 cap) {
    const NsisEntry& e = s->entries[i];
    char a[1024], b[1024], c[1024];
    switch (e.op) {
    case NSO_WRITEREG:
    case NSO_DELREG:
        *kind = ACT_REGISTRY;
        nsis_format_entry(s, i, out, cap);
        return true;
    case NSO_WRITEINI:
        *kind = ACT_INI;
        snprintf(out, cap, "%s [%s] %s=%s", nsis_string(s, e.p[3], a, sizeof(a)), nsis_string(s, e.p[0], b, sizeof(b)),
                 nsis_string(s, e.p[1], c, sizeof(c)), e.p[2] ? "" : "<delete>");
        if (e.p[2]) {
            char v[1024];
            const u64 n = strlen(out);
            snprintf(out + n, cap - n, "%s", nsis_string(s, e.p[2], v, sizeof(v)));
        }
        return true;
    case NSO_CREATESHORTCUT:
        *kind = ACT_SHORTCUT;
        nsis_string(s, e.p[0], a, sizeof(a));
        nsis_string(s, e.p[1], b, sizeof(b));
        nsis_string(s, e.p[2], c, sizeof(c));
        snprintf(out, cap, "%s -> %s%s%s", a, b, c[0] ? " " : "", c);
        return true;
    case NSO_EXECUTE:
    case NSO_SHELLEXEC:
        *kind = ACT_EXEC;
        if (e.op == NSO_EXECUTE) {
            snprintf(out, cap, "%s %s", e.p[2] ? "ExecWait" : "Exec", nsis_string(s, e.p[0], a, sizeof(a)));
        } else {
            nsis_string(s, e.p[0], a, sizeof(a));
            nsis_string(s, e.p[1], b, sizeof(b));
            nsis_string(s, e.p[2], c, sizeof(c));
            snprintf(out, cap, "ExecShell %s %s%s%s", a, b, c[0] ? " " : "", c);
        }
        return true;
    case NSO_REGISTERDLL: {
        if (e.p[2]) return false;       // RegDLL with a status text: not a plugin call
        *kind = ACT_PLUGIN;
        nsis_string(s, e.p[0], a, sizeof(a));
        nsis_string(s, e.p[1], b, sizeof(b));
        const char* dll = strrchr(a, '\\');
        dll = dll ? dll + 1 : a;
        // Arguments: the pushes right before the call, last pushed = first argument.
        u32 first = i;
        while (first > 0 && i - first < 32 && s->entries[first - 1].op == NSO_PUSHPOP && !s->entries[first - 1].p[1] &&
               !s->entries[first - 1].p[2])
            --first;
        u32 n = 0;
        if (cap) out[0] = 0;
        append_fmt(out, cap, &n, "%s::%s", dll, b);
        for (u32 k = i; k > first && n + 1 < cap; --k) {
            nsis_string(s, s->entries[k - 1].p[0], c, sizeof(c));
            append_fmt(out, cap, &n, " %s", c);
        }
        return true;
    }
    default: break;
    }
    return false;
}

// ---- manifest ----

void add_script(MfDoc* doc, u32 sec, const NsisScript* s, bool uninst_part) {
    char buf[2048], b2[512];
    const u32 l_sec = mf_list(doc, sec, uninst_part ? "uninstall sections" : "sections");
    for (u32 k = 0; k < s->block_num[NB_SECTIONS]; ++k) {
        NsSection x;
        if (!section_at(s, k, &x)) break;
        section_name(s, x, buf, sizeof(buf));
        char fl[160], ty[256];
        section_flags(x.flags, uninst_part, fl, sizeof(fl));
        type_names(s, x.types, ty, sizeof(ty));
        mf_itemf(doc, l_sec, "%u %s [%s] types: %s, commands %u..%u", k, buf[0] ? buf : "(hidden)", fl, ty, x.code,
                 x.code + (x.code_size ? x.code_size - 1 : 0));
    }
    const u32 l_pg = mf_list(doc, sec, uninst_part ? "uninstall pages" : "pages");
    for (u32 k = 0; k < s->block_num[NB_PAGES] && s->page_size >= 8; ++k) {
        const u64 at = s->block_off[NB_PAGES] + (u64)k * s->page_size;
        if (at + 8 > s->hdr_size) break;
        const i32 wp = rdi32(s->hdr + at + 4);
        if (wp == 5) continue;          // the implicit "completed" page after instfiles
        mf_item(doc, l_pg, page_kind(wp));
    }
    u32 lists[ACT_COUNT];
    for (u32 k = 0; k < ACT_COUNT; ++k) lists[k] = MF_NONE;
    for (u32 i = 0; i < s->entry_count; ++i) {
        u8 kind;
        if (!action_text(s, i, &kind, buf, sizeof(buf))) continue;
        if (lists[kind] == MF_NONE) {
            snprintf(b2, sizeof(b2), "%s%s", uninst_part ? "uninstall " : "", s_act_names[kind]);
            lists[kind] = mf_list(doc, sec, b2);
        }
        mf_item(doc, lists[kind], buf);
    }
}

bool nsis_manifest(const MfSource* src, MfDoc* doc) {
    const NsisScript* s = script_of(src);
    if (!s) return false;
    char buf[2048], b2[1024];
    const u32 sec = mf_section_get(doc, MF_ROOT, s->fh_flags & 1 ? "NSIS uninstaller" : "NSIS installer");
    mf_kv(doc, sec, "version", s->version);
    if (s->lang_count) mf_kv(doc, sec, "name", nsis_string(s, -3, buf, sizeof(buf)));   // LANG_NAME
    if (s->std_layout && s->install_dir) mf_kv(doc, sec, "install dir", nsis_string(s, s->install_dir, buf, sizeof(buf)));
    if (s->reg_key > 0) {
        nsis_string(s, s->reg_key, buf, sizeof(buf));
        nsis_string(s, s->reg_value, b2, sizeof(b2));
        mf_kvf(doc, sec, "install dir regkey", "%s\\%s\\%s", nsis_root_key_name(s->reg_root), buf, b2);
    }
    mf_kvf(doc, sec, "commands", "%u", s->entry_count);
    mf_kvf(doc, sec, "opcode table", "%s", s->variant == NSV_NSIS ? "NSIS 2 / 3" : s->variant == NSV_LOG ? "NSIS log build"
                                         : s->variant == NSV_PARK ? "Park Unicode" : "Park Unicode, log build");
    if (s->hdr_flags) mf_kvf(doc, sec, "header flags", "0x%X", s->hdr_flags);
    if (s->std_layout) {
        const u32 l = mf_list(doc, sec, "install types");
        for (u32 i = 0; i < 32; ++i)
            if (s->install_types[i]) mf_item(doc, l, nsis_string(s, s->install_types[i], buf, sizeof(buf)));
        static const char* cb[] = { ".onInit", ".onInstSuccess", ".onInstFailed", ".onUserAbort", ".onGUIInit",
                                    ".onGUIEnd", ".onMouseOverSection", ".onVerifyInstDir", ".onSelChange",
                                    ".onRebootFailed" };
        const u32 lc = mf_list(doc, sec, "callbacks");
        for (u32 i = 0; i < 10; ++i)
            if (s->callbacks[i] >= 0) mf_itemf(doc, lc, "%s command %d", cb[i], s->callbacks[i]);
    }
    const u32 ll = mf_list(doc, sec, "languages");
    for (u32 i = 0; i < s->lang_count; ++i) {
        const u64 at = s->block_off[NB_LANGTABLES] + (u64)i * s->langtable_size;
        if (at + 2 > s->hdr_size) break;
        mf_itemf(doc, ll, "%u", rd16(s->hdr + at));
    }
    const u32 lf = mf_list(doc, sec, "files");
    for (u32 i = 0; i < s->file_count; ++i)
        mf_itemf(doc, lf, "%s%s", s->files[i].path, s->files[i].uninstaller ? " (uninstaller)" : s->files[i].plugin ? " (plugin)" : "");
    add_script(doc, sec, s, (s->fh_flags & 1) != 0);
    if (s->uninst) add_script(doc, sec, s->uninst, true);
    if (s->warnings[0]) mf_kv(doc, sec, "warnings", s->warnings);
    return true;
}

const MfManifestProvider s_nsis_mf = { "NSIS installer", 150, nsis_manifest };
MF_MANIFEST_REGISTER(s_nsis_mf);

// ---- metadata tables ----

bool applies(const MfSource* src) { return script_of(src) != nullptr; }
void* open_state(const MfSource* src) { return (void*)script_of(src); }

const NsisScript* uninst_of(void* st) {
    const NsisScript* s = (const NsisScript*)st;
    return s ? s->uninst : nullptr;
}

const MfColumn s_cmd_cols[] = { { "index", MFC_U64, 5 }, { "section", MFC_STR, 7 }, { "raw", MFC_U64, 3 },
                                { "command", MFC_STR, 0 } };

u32 cmd_rows_of(const NsisScript* s) { return s ? s->entry_count : 0; }
bool cmd_cell_of(const NsisScript* s, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    if (!s || row >= s->entry_count) return false;
    switch (col) {
    case 0: out->num = row; return true;
    case 1:
        if (s->entry_section[row] == NSIS_NONE) out->str = "-";
        else { snprintf(buf, cap, "%u", s->entry_section[row]); out->str = buf; }
        return true;
    case 2: out->num = s->entries[row].raw; return true;
    case 3: out->str = nsis_format_entry(s, row, buf, cap); return true;
    default: break;
    }
    return false;
}
u32 cmd_rows(const MfSource*, void* st) { return cmd_rows_of((const NsisScript*)st); }
bool cmd_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    return cmd_cell_of((const NsisScript*)st, row, col, out, buf, cap);
}
u32 ucmd_rows(const MfSource*, void* st) { return cmd_rows_of(uninst_of(st)); }
bool ucmd_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    return cmd_cell_of(uninst_of(st), row, col, out, buf, cap);
}

const MfColumn s_sec_cols[] = { { "index", MFC_U64, 5 }, { "name", MFC_STR, -28 }, { "flags", MFC_STR, -28 },
                                { "types", MFC_STR, -20 }, { "first", MFC_U64, 5 }, { "count", MFC_U64, 5 },
                                { "size_kb", MFC_U64, 7 } };
u32 sec_rows_of(const NsisScript* s) { return s ? s->block_num[NB_SECTIONS] : 0; }
bool sec_cell_of(const NsisScript* s, bool un, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    NsSection x;
    if (!s || !section_at(s, row, &x)) return false;
    switch (col) {
    case 0: out->num = row; return true;
    case 1: section_name(s, x, buf, cap); out->str = buf; return true;
    case 2: section_flags(x.flags, un, buf, cap); out->str = buf; return true;
    case 3: type_names(s, x.types, buf, cap); out->str = buf; return true;
    case 4: out->num = x.code; return true;
    case 5: out->num = x.code_size; return true;
    case 6: out->num = x.size_kb; return true;
    default: break;
    }
    return false;
}
u32 sec_rows(const MfSource*, void* st) {
    const NsisScript* s = (const NsisScript*)st;
    return sec_rows_of(s) + sec_rows_of(s ? s->uninst : nullptr);
}
bool sec_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const NsisScript* s = (const NsisScript*)st;
    const u32 n = sec_rows_of(s);
    if (row < n) return sec_cell_of(s, (s->fh_flags & 1) != 0, row, col, out, buf, cap);
    if (col == 0) { out->num = row; return true; }
    return sec_cell_of(s ? s->uninst : nullptr, true, row - n, col, out, buf, cap);
}

const MfColumn s_file_cols[] = { { "index", MFC_U64, 5 }, { "path", MFC_STR, -40 }, { "data", MFC_HEX, 10 },
                                 { "command", MFC_U64, 7 }, { "section", MFC_STR, 7 }, { "kind", MFC_STR, 0 } };
u32 file_rows(const MfSource*, void* st) { const NsisScript* s = (const NsisScript*)st; return s ? s->file_count : 0; }
bool file_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const NsisScript* s = (const NsisScript*)st;
    if (!s || row >= s->file_count) return false;
    const NsisFile& f = s->files[row];
    switch (col) {
    case 0: out->num = row; return true;
    case 1: out->str = f.path; return true;
    case 2: out->num = f.data_off; return true;
    case 3: out->num = f.entry; return true;
    case 4:
        if (f.section == NSIS_NONE) out->str = "-";
        else { snprintf(buf, cap, "%u", f.section); out->str = buf; }
        return true;
    case 5: out->str = f.uninstaller ? "uninstaller" : f.plugin ? "plugin" : "file"; return true;
    default: break;
    }
    return false;
}

const MfColumn s_act_cols[] = { { "part", MFC_STR, -9 }, { "command", MFC_U64, 7 }, { "kind", MFC_STR, -8 },
                                { "action", MFC_STR, 0 } };
struct ActRow {
    bool un;
    u32 entry;
    u8 kind;
};
struct ActState {
    const NsisScript* s;
    ActRow* rows;
    u32 count;
};
void* act_open(const MfSource* src) {
    const NsisScript* s = script_of(src);
    if (!s) return nullptr;
    ActState* st = arena_push_array<ActState>(src->arena, 1);
    if (!st) return nullptr;
    st->s = s;
    const u32 total = s->entry_count + (s->uninst ? s->uninst->entry_count : 0);
    st->rows = arena_push_array<ActRow>(src->arena, total ? total : 1);
    if (!st->rows) return st;
    char buf[2048];
    for (u32 part = 0; part < 2; ++part) {
        const NsisScript* x = part ? s->uninst : s;
        for (u32 i = 0; x && i < x->entry_count; ++i) {
            u8 kind;
            if (action_text(x, i, &kind, buf, sizeof(buf))) st->rows[st->count++] = { part == 1 || (x->fh_flags & 1) != 0, i, kind };
        }
    }
    return st;
}
u32 act_rows(const MfSource*, void* st) { return st ? ((ActState*)st)->count : 0; }
bool act_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const ActState* a = (const ActState*)st;
    if (!a || row >= a->count) return false;
    const ActRow& r = a->rows[row];
    const NsisScript* x = r.un && a->s->uninst ? a->s->uninst : a->s;
    switch (col) {
    case 0: out->str = r.un ? "uninstall" : "install"; return true;
    case 1: out->num = r.entry; return true;
    case 2: out->str = s_act_names[r.kind]; return true;
    case 3: {
        u8 k;
        action_text(x, r.entry, &k, buf, cap);
        out->str = buf;
        return true;
    }
    default: break;
    }
    return false;
}

const MfColumn s_page_cols[] = { { "index", MFC_U64, 5 }, { "part", MFC_STR, -9 }, { "kind", MFC_STR, -14 },
                                 { "dialog", MFC_I64, 6 }, { "flags", MFC_HEX, 6 } };
u32 page_rows_of(const NsisScript* s) { return s && s->page_size >= 24 ? s->block_num[NB_PAGES] : 0; }
u32 page_rows(const MfSource*, void* st) {
    const NsisScript* s = (const NsisScript*)st;
    return page_rows_of(s) + page_rows_of(s ? s->uninst : nullptr);
}
bool page_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char*, u32) {
    const NsisScript* s = (const NsisScript*)st;
    if (!s) return false;
    const u32 n = page_rows_of(s);
    const bool un = row >= n;
    const NsisScript* x = un ? s->uninst : s;
    const u32 k = un ? row - n : row;
    if (!x || k >= page_rows_of(x)) return false;
    const u64 at = x->block_off[NB_PAGES] + (u64)k * x->page_size;
    if (at + 24 > x->hdr_size) return false;
    const u8* p = x->hdr + at;
    switch (col) {
    case 0: out->num = row; return true;
    case 1: out->str = un || (x->fh_flags & 1) ? "uninstall" : "install"; return true;
    case 2: out->str = page_kind(rdi32(p + 4)); return true;
    case 3: out->num = (u64)(i64)rdi32(p); return true;
    case 4: out->num = rd32(p + 20); return true;
    default: break;
    }
    return false;
}

const MfTableDesc s_tables[] = {
    { "commands", "NSIS installer commands (flat listing, jumps as command indices)", MF_COLS(s_cmd_cols), cmd_rows, cmd_cell },
    { "uninstall_commands", "NSIS uninstaller commands", MF_COLS(s_cmd_cols), ucmd_rows, ucmd_cell },
    { "sections", "NSIS sections (installer, then uninstaller)", MF_COLS(s_sec_cols), sec_rows, sec_cell },
    { "pages", "NSIS pages", MF_COLS(s_page_cols), page_rows, page_cell },
    { "files", "Files extracted by the installer (ExtractFile targets, uninstaller)", MF_COLS(s_file_cols), file_rows, file_cell },
};
const MfTableProvider s_nsis_tp = { "NSIS", applies, open_state, MF_COLS(s_tables) };
MF_TABLES_REGISTER(s_nsis_tp);

const MfTableDesc s_act_tables[] = {
    { "actions", "NSIS registry / INI / shortcut / exec / plugin actions", MF_COLS(s_act_cols), act_rows, act_cell },
};
const MfTableProvider s_nsis_act_tp = { "NSIS actions", applies, act_open, MF_COLS(s_act_tables) };
MF_TABLES_REGISTER(s_nsis_act_tp);

}  // namespace
