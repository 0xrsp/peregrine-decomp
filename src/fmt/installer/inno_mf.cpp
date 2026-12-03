// Inno Setup manifest and metadata tables (fmt/mf.h) from the parsed InnoScript of a CT_INNO payload. Metadata
// tables are generated from the record layouts: one table per entry list (a column per field) plus the setup header
// as field / value rows, so a new layout version needs no change here.
#include "fmt/installer/inno.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include <stdio.h>
#include <string.h>

namespace {

const InnoScript* script_of(const MfSource* src) {
    for (u32 i = 0; i < src->payload_count; ++i)
        if (const InnoScript* s = inno_of_list(&src->payloads[i])) return s;
    return nullptr;
}

const char* priv_name(u64 v) {
    static const char* n[] = { "none", "poweruser", "admin", "lowest" };
    return v < 4 ? n[v] : "?";
}
const char* compress_name(u64 v) {
    static const char* n[] = { "stored", "zip", "bzip", "lzma", "lzma2" };
    return v < 5 ? n[v] : "?";
}
const char* reg_type_name(u64 v) {
    static const char* n[] = { "none", "string", "expandsz", "dword", "binary", "multisz", "qword" };
    return v < 7 ? n[v] : "?";
}
const char* root_name(u64 v) {
    switch ((u32)v & 0x7FFFFFFFu) {     // high bit set on HKEY constants
    case 0: return "HKCR";
    case 1: return "HKCU";
    case 2: return "HKLM";
    case 3: return "HKU";
    case 5: return "HKCC";
    default: break;
    }
    return "HK?";
}
const char* delete_type_name(u64 v) {
    static const char* n[] = { "files", "filesandordirs", "dirifempty" };
    return v < 3 ? n[v] : "?";
}

// "Run" flags as the script writes them: options + wait mode + runhidden (SW_HIDE).
void run_flags(const InnoScript* s, const InnoLayout* l, const InnoRec& r, char* out, u32 cap) {
    inno_flags_text(s, l, r, "Options", out, cap);
    const u64 wait = inno_num(s, l, r, "Wait");
    u64 n = strlen(out);
    if (wait == 1 && n + 1 < cap) {
        const int k = snprintf(out + n, cap - n, "%snowait", n ? " " : "");
        if (k > 0) n = (u64)k < cap - n ? n + (u64)k : cap - 1;
    }
    if (wait == 2 && n + 1 < cap) {
        const int k = snprintf(out + n, cap - n, "%swaituntilidle", n ? " " : "");
        if (k > 0) n = (u64)k < cap - n ? n + (u64)k : cap - 1;
    }
    if (inno_num(s, l, r, "ShowCmd") == 0 && n + 1 < cap) snprintf(out + n, cap - n, "%srunhidden", n ? " " : "");
}

bool inno_manifest(const MfSource* src, MfDoc* doc) {
    const InnoScript* s = script_of(src);
    if (!s) return false;
    const u32 sec = mf_section_get(doc, MF_ROOT, "Inno Setup");
    mf_kv(doc, sec, "setup data", s->id);
    mf_kv(doc, sec, "version", s->version_text);
    mf_kv(doc, sec, "layout", s->layouts ? s->layouts->label : "unknown (file locations only)");
    char buf[1024], b2[512];
    if (s->layouts) {
        const InnoLayout* H = s->layouts->header;
        static const char* keys[][2] = { { "app name", "AppName" }, { "app version", "AppVersion" },
                                         { "app publisher", "AppPublisher" }, { "app id", "AppId" },
                                         { "publisher url", "AppPublisherURL" }, { "default dir", "DefaultDirName" },
                                         { "default group", "DefaultGroupName" },
                                         { "uninstall display name", "UninstallDisplayName" },
                                         { "uninstallable", "Uninstallable" } };
        for (const auto& k : keys) {
            const char* v = inno_str(s, H, s->header, k[1]);
            if (v[0]) mf_kv(doc, sec, k[0], v);
        }
        mf_kv(doc, sec, "privileges", priv_name(inno_num(s, H, s->header, "PrivilegesRequired")));
        mf_kv(doc, sec, "compression", compress_name(s->compress));
        inno_flags_text(s, H, s->header, "ArchitecturesAllowed", buf, sizeof(buf));
        if (!buf[0]) snprintf(buf, sizeof(buf), "%s", inno_str(s, H, s->header, "ArchitecturesAllowed"));
        if (buf[0]) mf_kv(doc, sec, "architectures", buf);
        inno_flags_text(s, H, s->header, "ArchitecturesInstallIn64BitMode", buf, sizeof(buf));
        if (!buf[0]) snprintf(buf, sizeof(buf), "%s", inno_str(s, H, s->header, "ArchitecturesInstallIn64BitMode"));
        if (buf[0]) mf_kv(doc, sec, "64-bit mode on", buf);
        mf_kv(doc, sec, "password", s->password ? "yes" : "no");
        mf_kv(doc, sec, "encryption", s->encrypted ? "yes" : "no");
        inno_flags_text(s, H, s->header, "Options", buf, sizeof(buf));
        mf_kv(doc, sec, "options", buf);

        const InnoLayout* const* L = s->layouts->lists;
        u32 l = mf_list(doc, sec, "languages");
        for (u32 i = 0; i < s->list_count[IL_LANGUAGE]; ++i)
            mf_itemf(doc, l, "%s (%s, 0x%04llX)", inno_str(s, L[IL_LANGUAGE], s->lists[IL_LANGUAGE][i], "Name"),
                     inno_str(s, L[IL_LANGUAGE], s->lists[IL_LANGUAGE][i], "LanguageName"),
                     (unsigned long long)inno_num(s, L[IL_LANGUAGE], s->lists[IL_LANGUAGE][i], "LanguageID"));
        l = mf_list(doc, sec, "types");
        for (u32 i = 0; i < s->list_count[IL_TYPE]; ++i) {
            const InnoRec& r = s->lists[IL_TYPE][i];
            inno_flags_text(s, L[IL_TYPE], r, "Options", b2, sizeof(b2));
            mf_itemf(doc, l, "%s: %s [%s]", inno_str(s, L[IL_TYPE], r, "Name"), inno_str(s, L[IL_TYPE], r, "Description"), b2);
        }
        l = mf_list(doc, sec, "components");
        for (u32 i = 0; i < s->list_count[IL_COMPONENT]; ++i) {
            const InnoRec& r = s->lists[IL_COMPONENT][i];
            inno_flags_text(s, L[IL_COMPONENT], r, "Options", b2, sizeof(b2));
            mf_itemf(doc, l, "%s: %s (types: %s) [%s]", inno_str(s, L[IL_COMPONENT], r, "Name"),
                     inno_str(s, L[IL_COMPONENT], r, "Description"), inno_str(s, L[IL_COMPONENT], r, "Types"), b2);
        }
        l = mf_list(doc, sec, "tasks");
        for (u32 i = 0; i < s->list_count[IL_TASK]; ++i) {
            const InnoRec& r = s->lists[IL_TASK][i];
            inno_flags_text(s, L[IL_TASK], r, "Options", b2, sizeof(b2));
            mf_itemf(doc, l, "%s: %s (components: %s) [%s]", inno_str(s, L[IL_TASK], r, "Name"),
                     inno_str(s, L[IL_TASK], r, "Description"), inno_str(s, L[IL_TASK], r, "Components"), b2);
        }
        l = mf_list(doc, sec, "dirs");
        for (u32 i = 0; i < s->list_count[IL_DIR]; ++i) {
            const InnoRec& r = s->lists[IL_DIR][i];
            inno_flags_text(s, L[IL_DIR], r, "Options", b2, sizeof(b2));
            mf_itemf(doc, l, "%s [%s]", inno_str(s, L[IL_DIR], r, "DirName"), b2);
        }
        l = mf_list(doc, sec, "files");
        for (u32 i = 0; i < s->list_count[IL_FILE]; ++i) {
            const InnoRec& r = s->lists[IL_FILE][i];
            inno_flags_text(s, L[IL_FILE], r, "Options", b2, sizeof(b2));
            const u64 loc = inno_num(s, L[IL_FILE], r, "LocationEntry");
            const char* dest = inno_str(s, L[IL_FILE], r, "DestName");
            const char* source = inno_str(s, L[IL_FILE], r, "SourceFilename");
            if (inno_num(s, L[IL_FILE], r, "FileType") == 1) {      // ftUninstExe: the uninstaller, copied from setup.e32
                mf_itemf(doc, l, "uninstaller (unins*.exe, written from setup.e32) [%s]", b2);
                continue;
            }
            mf_itemf(doc, l, "%s%s%s (%llu bytes) components: %s [%s]", dest[0] ? dest : "(external)",
                     source[0] ? " <- " : "", source, (unsigned long long)(loc < s->loc_count ? s->locs[loc].size : 0),
                     inno_str(s, L[IL_FILE], r, "Components"), b2);
        }
        l = mf_list(doc, sec, "icons");
        for (u32 i = 0; i < s->list_count[IL_ICON]; ++i) {
            const InnoRec& r = s->lists[IL_ICON][i];
            const char* params = inno_str(s, L[IL_ICON], r, "Parameters");
            mf_itemf(doc, l, "%s -> %s%s%s", inno_str(s, L[IL_ICON], r, "IconName"), inno_str(s, L[IL_ICON], r, "Filename"),
                     params[0] ? " " : "", params);
        }
        l = mf_list(doc, sec, "ini");
        for (u32 i = 0; i < s->list_count[IL_INI]; ++i) {
            const InnoRec& r = s->lists[IL_INI][i];
            mf_itemf(doc, l, "%s [%s] %s=%s", inno_str(s, L[IL_INI], r, "Filename"), inno_str(s, L[IL_INI], r, "Section"),
                     inno_str(s, L[IL_INI], r, "Entry"), inno_str(s, L[IL_INI], r, "Value"));
        }
        l = mf_list(doc, sec, "registry");
        for (u32 i = 0; i < s->list_count[IL_REGISTRY]; ++i) {
            const InnoRec& r = s->lists[IL_REGISTRY][i];
            inno_flags_text(s, L[IL_REGISTRY], r, "Options", b2, sizeof(b2));
            mf_itemf(doc, l, "%s\\%s %s %s = %s [%s]", root_name(inno_num(s, L[IL_REGISTRY], r, "RootKey")),
                     inno_str(s, L[IL_REGISTRY], r, "Subkey"), reg_type_name(inno_num(s, L[IL_REGISTRY], r, "Typ")),
                     inno_str(s, L[IL_REGISTRY], r, "ValueName"), inno_str(s, L[IL_REGISTRY], r, "ValueData"), b2);
        }
        for (u32 pass = 0; pass < 2; ++pass) {
            const u8 li = pass ? IL_UNINSTALLDELETE : IL_INSTALLDELETE;
            l = mf_list(doc, sec, pass ? "uninstall delete" : "install delete");
            for (u32 i = 0; i < s->list_count[li]; ++i)
                mf_itemf(doc, l, "%s %s", delete_type_name(inno_num(s, L[li], s->lists[li][i], "DeleteType")),
                         inno_str(s, L[li], s->lists[li][i], "Name"));
        }
        for (u32 pass = 0; pass < 2; ++pass) {
            const u8 li = pass ? IL_UNINSTALLRUN : IL_RUN;
            l = mf_list(doc, sec, pass ? "uninstall run" : "run");
            for (u32 i = 0; i < s->list_count[li]; ++i) {
                const InnoRec& r = s->lists[li][i];
                run_flags(s, L[li], r, b2, sizeof(b2));
                const char* params = inno_str(s, L[li], r, "Parameters");
                mf_itemf(doc, l, "%s%s%s [%s]", inno_str(s, L[li], r, "Name"), params[0] ? " " : "", params, b2);
            }
        }
    }
    if (s->code_size) {
        mf_kvf(doc, sec, "code", "IFPS bytecode, %llu bytes (not disassembled)", (unsigned long long)s->code_size);
        const u32 l = mf_list(doc, sec, "code procedures");
        for (u32 i = 0; i < s->proc_count; ++i) mf_item(doc, l, s->procs[i]);
    }
    if (s->warnings[0]) mf_kv(doc, sec, "warnings", s->warnings);
    return true;
}

const MfManifestProvider s_inno_mf = { "Inno Setup", 150, inno_manifest };
MF_MANIFEST_REGISTER(s_inno_mf);

// ---- metadata: generated from the layouts ----

constexpr u32 MAX_COLS = 48;

struct ListTable {
    MfColumn cols[MAX_COLS];
    const char* field[MAX_COLS];        // column -> field name (col 0 = index)
    u32 count;
};
ListTable s_lt[IL_COUNT];
MfTableDesc s_tables[IL_COUNT + 1];

void format_value(const InnoScript* s, const InnoLayout* l, const InnoRec& r, u32 fi, MfCell* out, char* buf, u32 cap) {
    const InnoField& f = l->fields[fi];
    const InnoVal& v = r.v[fi];
    switch (f.kind) {
    case IF_STR: out->str = v.str ? v.str : ""; break;
    case IF_ANSI: {
        // Printable text is shown (license, permissions); binary blobs (messages, compiled code) by size.
        bool text = v.str != nullptr;
        for (u64 i = 0; text && i < v.num && i < 4096; ++i) {
            const u8 c = (u8)v.str[i];
            if (c < 9 || (c > 13 && c < 32)) text = false;
        }
        if (text && v.num <= 200) out->str = v.str;
        else { snprintf(buf, cap, "<%llu bytes>", (unsigned long long)v.num); out->str = buf; }
        break;
    }
    case IF_SET: out->str = inno_flags_text(s, l, r, f.name, buf, cap); break;
    case IF_BYTES: {
        u32 n = 0;
        for (u64 i = 0; v.str && i < v.num && i < 32 && n + 3 < cap; ++i) n += (u32)snprintf(buf + n, cap - n, "%02x", (u8)v.str[i]);
        if (!n && cap) buf[0] = 0;
        out->str = buf;
        break;
    }
    default: out->num = v.num; break;
    }
}

u8 col_type(const InnoField& f) {
    switch (f.kind) {
    case IF_STR: case IF_ANSI: case IF_SET: case IF_BYTES: return MFC_STR;
    case IF_VER: return MFC_HEX;
    default: break;
    }
    return MFC_U64;
}

template <u32 LI> u32 list_rows(const MfSource*, void* st) {
    const InnoScript* s = (const InnoScript*)st;
    return s && (s->layouts || LI == IL_LOCATION) ? s->list_count[LI] : 0;
}
template <u32 LI> bool list_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const InnoScript* s = (const InnoScript*)st;
    if (!s || row >= s->list_count[LI] || col >= s_lt[LI].count) return false;
    if (col == 0) { out->num = row; return true; }
    const InnoLayout* l = (s->layouts ? s->layouts : inno_layouts_nearest(s->version))->lists[LI];
    const u32 fi = inno_field_index(l, s_lt[LI].field[col], s->unicode);
    if (fi == 0xFFFFFFFFu) return false;
    format_value(s, l, s->lists[LI][row], fi, out, buf, cap);
    return true;
}

const MfColumn s_hdr_cols[] = { { "field", MFC_STR, -32 }, { "value", MFC_STR, 0 } };
u32 hdr_rows(const MfSource*, void* st) {
    const InnoScript* s = (const InnoScript*)st;
    return s && s->layouts ? s->layouts->header->count : 0;
}
bool hdr_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const InnoScript* s = (const InnoScript*)st;
    if (!s || !s->layouts || row >= s->layouts->header->count) return false;
    const InnoLayout* l = s->layouts->header;
    const InnoField& f = l->fields[row];
    if (col == 0) { out->str = f.name; return true; }
    if ((f.build == IFB_ANSI && s->unicode) || (f.build == IFB_UNICODE && !s->unicode)) { out->str = "-"; return true; }
    format_value(s, l, s->header, row, out, buf, cap);
    if (!out->str) {        // numbers as text in this two-column table
        snprintf(buf, cap, f.kind == IF_VER ? "0x%llX" : "%llu", (unsigned long long)out->num);
        out->str = buf;
    }
    return true;
}

// Columns: the union of the list's fields over every known version (newest first), so one static table serves all;
// a field a version lacks shows as an empty cell.
template <u32 LI> void fill_list() {
    ListTable& t = s_lt[LI];
    t.cols[0] = { "index", MFC_U64, 5 };
    t.field[0] = "";
    t.count = 1;
    for (u32 vi = inno_layouts_count(); vi-- > 0;) {
        const InnoLayout* l = inno_layouts_at(vi)->lists[LI];
        for (u32 i = 0; l && i < l->count && t.count < MAX_COLS; ++i) {
            const InnoField& f = l->fields[i];
            if (f.build == IFB_ANSI) continue;      // ANSI-only fields omitted (Unicode names)
            bool have = false;
            for (u32 k = 1; k < t.count && !have; ++k) have = !strcmp(t.field[k], f.name);
            if (have) continue;
            t.cols[t.count] = { f.name, col_type(f), 0 };
            t.field[t.count] = f.name;
            ++t.count;
        }
    }
    static char help[64];
    snprintf(help, sizeof(help), "Inno Setup %s entries", inno_list_name((u8)LI));
    s_tables[LI] = { inno_list_name((u8)LI), help, t.cols, t.count, list_rows<LI>, list_cell<LI> };
}

template <u32... I> struct FillAll;
template <> struct FillAll<> { static void run() {} };
template <u32 H, u32... T> struct FillAll<H, T...> {
    static void run() { fill_list<H>(); FillAll<T...>::run(); }
};

struct TablesInit {
    TablesInit() {
        FillAll<IL_LANGUAGE, IL_CUSTOMMSG, IL_PERMISSION, IL_TYPE, IL_COMPONENT, IL_TASK, IL_DIR, IL_ISSIGKEY, IL_FILE, IL_ICON,
                IL_INI, IL_REGISTRY, IL_INSTALLDELETE, IL_UNINSTALLDELETE, IL_RUN, IL_UNINSTALLRUN, IL_LOCATION>::run();
        s_tables[IL_COUNT] = { "setup_header", "Inno Setup TSetupHeader fields", MF_COLS(s_hdr_cols), hdr_rows, hdr_cell };
    }
};
TablesInit s_tables_init;

bool applies(const MfSource* src) { return script_of(src) != nullptr; }
void* open_state(const MfSource* src) { return (void*)script_of(src); }

const MfTableProvider s_inno_tp = { "Inno Setup", applies, open_state, s_tables, IL_COUNT + 1 };
MF_TABLES_REGISTER(s_inno_tp);

}  // namespace
