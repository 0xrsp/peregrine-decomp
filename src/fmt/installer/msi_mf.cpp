// MSI manifest, metadata tables and resources (docs/MANAGED.md §3.11, T2): summary information, product properties,
// custom actions decoded by type and joined with the sequence tables, script custom actions as text, install paths,
// registry, services, media; every database table through `metadata` (schema from _Tables / _Columns); Binary / Icon
// streams and embedded cabinets as resources.
#include "fmt/installer/msi.h"
#include "fmt/installer/cab.h"
#include "fmt/installer/installer_util.h"
#include "fmt/mf.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 NO_ROW = 0xFFFFFFFFu;
constexpr u32 SCRIPT_CAP = 64 * 1024;           // script text shown per custom action
constexpr u32 SCRIPT_LINES = 400;
constexpr u64 STREAM_CUM_CAP = 512 * MiB;       // cumulative cap on full-stream reads in Media / res_list

void appendf(char* buf, u32 cap, u32* o, const char* fmt, ...) {
    if (!cap || *o + 1 >= cap) return;
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(buf + *o, cap - *o, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    const u32 left = cap - 1 - *o;
    *o += (u32)n < left ? (u32)n : left;
}

const char* const SEQUENCE_TABLES[] = { "InstallExecuteSequence", "InstallUISequence", "AdminExecuteSequence",
                                        "AdminUISequence", "AdvtExecuteSequence", "ModuleInstallExecuteSequence",
                                        "ModuleInstallUISequence", "ModuleAdminExecuteSequence",
                                        "ModuleAdminUISequence", "ModuleAdvtExecuteSequence" };

// The MSI behind a source: the payload list of the opened compound file.
const ContainerList* msi_list(const MfSource* src) {
    for (u32 i = 0; i < src->payload_count; ++i)
        if (src->payloads[i].kind == CT_CFB && msi_db_of(&src->payloads[i])) return &src->payloads[i];
    return nullptr;
}
const MsiDb* db_of(const MfSource* src) {
    const ContainerList* l = msi_list(src);
    return l ? msi_db_of(l) : nullptr;
}

// A cell's text copied into `buf` ("" when the column is missing or the cell is null).
const char* cell(const MsiDb* db, const MsiTable* t, u32 r, const char* col, char* buf, u32 cap) {
    const i32 c = msi_col(t, col);
    if (c < 0) { buf[0] = 0; return buf; }
    const char* v = msi_cell_text(db, t, r, (u32)c, buf, cap);
    if (v != buf) snprintf(buf, cap, "%s", v);
    return buf;
}

// Control characters as escapes ("\n", "\t"), so a table row stays one line (as the Windows Installer dumps show it).
const char* escape_cell(const char* s, char* buf, u32 cap) {
    u32 o = 0;
    for (; *s && o + 3 < cap; ++s) {
        if (*s == '\r' && s[1] == '\n') continue;
        if (*s == '\n' || *s == '\r') { buf[o++] = '\\'; buf[o++] = 'n'; }
        else if (*s == '\t') { buf[o++] = '\\'; buf[o++] = 't'; }
        else buf[o++] = *s;
    }
    buf[o] = 0;
    return buf;
}

bool cell_int(const MsiDb* db, const MsiTable* t, u32 r, const char* col, i32* v) {
    const i32 c = msi_col(t, col);
    return c >= 0 && msi_int(db, t, r, (u32)c, v);
}

// "PE DLL x64", "PE EXE x86", "cabinet", "text", "data" (always written to buf).
const char* content_kind(const u8* d, u64 n, char* buf, u32 cap) {
    const char* k = "data";
    if (n >= 0x40 && d[0] == 'M' && d[1] == 'Z') {
        const u32 lfa = (u32)d[0x3C] | (u32)d[0x3D] << 8 | (u32)d[0x3E] << 16 | (u32)d[0x3F] << 24;
        if (lfa < n && n - lfa >= 24 && !memcmp(d + lfa, "PE\0\0", 4)) {
            const u16 mach = (u16)(d[lfa + 4] | d[lfa + 5] << 8), ch = (u16)(d[lfa + 22] | d[lfa + 23] << 8);
            const char* m = mach == 0x14C ? "x86" : mach == 0x8664 ? "x64" : mach == 0xAA64 ? "ARM64" : mach == 0x1C4 ? "ARM" : "?";
            snprintf(buf, cap, "PE %s %s", (ch & 0x2000) ? "DLL" : "EXE", m);
            return buf;
        }
    }
    if (n >= 4 && !memcmp(d, "MSCF", 4)) k = "cabinet";
    else if (cfb_detect(d, n)) k = "compound file";
    else if (n >= 4 && !memcmp(d, "PK\3\4", 4)) k = "zip";
    else {
        u64 bad = 0;
        const u64 lim = n < 4096 ? n : 4096;
        for (u64 i = 0; i < lim; ++i) bad += d[i] < 0x09 || (d[i] > 0x0D && d[i] < 0x20) || d[i] == 0x7F;
        if (n && bad * 50 <= lim) k = "text";
    }
    snprintf(buf, cap, "%s", k);
    return buf;
}

// Where an action is scheduled: "InstallExecuteSequence 4001 if NOT Installed; ...".
void sequences_of(const MsiDb* db, const char* action, char* buf, u32 cap) {
    if (!cap) return;
    u32 o = 0;
    buf[0] = 0;
    for (const char* name : SEQUENCE_TABLES) {
        const MsiTable* t = msi_table(db, name);
        const i32 ca = msi_col(t, "Action");
        if (!t || ca < 0) continue;
        for (u32 r = 0; r < t->rows && o + 1 < cap; ++r) {
            const char* a = msi_str(db, t, r, (u32)ca);
            if (!a || strcmp(a, action)) continue;
            char seq[24], cond[300], base[100];
            cell(db, t, r, "Sequence", seq, sizeof(seq));
            cell(db, t, r, "Condition", cond, sizeof(cond));
            cell(db, t, r, "BaseAction", base, sizeof(base));
            i32 after = 0;
            const bool has_after = cell_int(db, t, r, "After", &after);
            appendf(buf, cap, &o, "%s%s", o ? "; " : "", name);
            if (seq[0]) appendf(buf, cap, &o, " %s", seq);
            if (base[0]) appendf(buf, cap, &o, " %s %s", has_after && after ? "after" : "before", base);
            if (cond[0]) appendf(buf, cap, &o, " if %s", cond);
        }
    }
}

// One line for a custom action: what it runs, from where, flags, scheduling.
void describe_action(const MsiDb* db, const MsiTable* t, u32 r, Arena* arena, char* buf, u32 cap) {
    char src[300], tgt[700], seq[700], flags[200];
    i32 type = 0;
    cell_int(db, t, r, "Type", &type);
    cell(db, t, r, "Source", src, sizeof(src));
    cell(db, t, r, "Target", tgt, sizeof(tgt));
    MsiCaInfo ci;
    msi_ca_decode((u32)type, &ci, flags, sizeof(flags));
    const char* action = msi_str(db, t, r, 0);
    sequences_of(db, action ? action : "", seq, sizeof(seq));
    // Script text is shown in its own section; here only its size.
    char target[760];
    if (ci.script && !strcmp(ci.target, "script text")) snprintf(target, sizeof(target), "%u bytes of script", (u32)strlen(tgt));
    else snprintf(target, sizeof(target), "%s '%s'", ci.target, tgt);
    char where[400] = {};
    if (!strcmp(ci.source, "Binary") && src[0]) {
        char name[300];
        snprintf(name, sizeof(name), "Binary.%s", src);
        const u32 e = msi_find_stream(db, name);
        if (e != CFB_NONE) {
            const u8* d = nullptr;
            u64 n = 0;
            char k[40] = "?";
            if (cfb_stream(&db->cfb, e, arena, 4096, &d, &n, nullptr)) content_kind(d, n, k, sizeof(k));
            snprintf(where, sizeof(where), "Binary '%s' (%s, %llu bytes)", src, k, (unsigned long long)db->cfb.entries[e].size);
        } else {
            snprintf(where, sizeof(where), "Binary '%s' (missing)", src);
        }
    } else if (!strcmp(ci.source, "File") && src[0]) {
        const MsiTable* ft = msi_table(db, "File");
        const u32 fr = msi_find_row(db, ft, src);
        char path[600];
        snprintf(where, sizeof(where), "installed file '%s'%s%s", src, fr != NO_ROW ? " " : "",
                 fr != NO_ROW ? msi_file_path(db, fr, path, sizeof(path)) : "");
    } else if (strcmp(ci.source, "-")) {
        snprintf(where, sizeof(where), "%s '%s'", ci.source, src);
    }
    snprintf(buf, cap, "%s%s%s; %s; %s; type %d%s%s", ci.what, where[0] ? " from " : "", where, target, flags, type,
             seq[0] ? "; " : "; not sequenced", seq);
}

// Script text of a custom action (inline Target, Binary stream, or Property value).
const char* script_text(const MsiDb* db, const MsiTable* t, u32 r, Arena* arena, u64* len) {
    i32 type = 0;
    cell_int(db, t, r, "Type", &type);
    MsiCaInfo ci;
    msi_ca_decode((u32)type, &ci, nullptr, 0);
    *len = 0;
    if (!ci.script) return nullptr;
    char src[300];
    cell(db, t, r, "Source", src, sizeof(src));
    if (!strcmp(ci.target, "script text")) {
        const i32 c = msi_col(t, "Target");
        const char* s = c >= 0 ? msi_str(db, t, r, (u32)c) : nullptr;
        if (s) *len = strlen(s);
        return s;
    }
    if (!strcmp(ci.source, "Binary")) {
        char name[300];
        snprintf(name, sizeof(name), "Binary.%s", src);
        const u32 e = msi_find_stream(db, name);
        const u8* d = nullptr;
        if (e == CFB_NONE || !cfb_stream(&db->cfb, e, arena, SCRIPT_CAP, &d, len, nullptr)) return nullptr;
        return inst_to_utf8(d, (u32)*len, 1252, arena);         // scripts are ANSI / UTF-8 text
    }
    if (!strcmp(ci.source, "Property (script)")) {
        const MsiTable* p = msi_table(db, "Property");
        const u32 pr = msi_find_row(db, p, src);
        const char* s = pr != NO_ROW ? msi_str(db, p, pr, 1) : nullptr;
        if (s) *len = strlen(s);
        return s;
    }
    return nullptr;
}

// ---- manifest ----

const char* kind_of_storage(const MsiDb* db, u32 e) {
    const u8 k = msi_kind_of_clsid(db->cfb.entries[e].clsid);
    return k == MSIK_TRANSFORM ? ", transform" : k == MSIK_PACKAGE ? ", database" : k == MSIK_PATCH ? ", patch" : "";
}

void add_summary(const MsiDb* db, Arena* arena, MfDoc* doc, u32 s) {
    MsiSummary sum;
    if (!msi_summary(db, arena, &sum)) return;
    char buf[300];
    for (u32 i = 0; i < sum.count; ++i) {
        const MsiSummaryProp& p = sum.props[i];
        const char* v = msi_summary_text(&p, buf, sizeof(buf));
        // Patches and transforms reuse some properties (MSI SDK "Summary Information Stream Property Set").
        if (db->kind == MSIK_PATCH && (p.pid == 7 || p.pid == 8 || p.pid == 9)) {
            mf_kv(doc, s, p.pid == 7 ? "target products" : p.pid == 8 ? "transforms" : "patch code (+ obsoleted)", v);
            continue;
        }
        if (db->kind == MSIK_TRANSFORM && (p.pid == 7 || p.pid == 8 || p.pid == 9 || p.pid == 16)) {
            if (p.pid == 16)
                mf_kvf(doc, s, "validation", "0x%llX (errors to ignore 0x%llX, checks 0x%llX)", (unsigned long long)p.num,
                       (unsigned long long)(p.num >> 16) & 0xFFFF, (unsigned long long)p.num & 0xFFFF);
            else
                mf_kv(doc, s, p.pid == 7 ? "base platform" : p.pid == 8 ? "updated platform" : "product codes (base;updated;upgrade)", v);
            continue;
        }
        switch (p.pid) {
            case 7:
                {
                    char plat[200];
                    snprintf(plat, sizeof(plat), "%s", v);
                    char* semi = strchr(plat, ';');
                    if (semi) *semi = 0;
                    mf_kv(doc, s, "platform", plat[0] ? plat : "Intel (x86)");
                    if (semi && semi[1]) mf_kv(doc, s, "languages", semi + 1);
                }
                break;
            case 9: mf_kv(doc, s, db->kind == MSIK_PACKAGE || db->kind == MSIK_MERGE_MODULE ? "package code" : "revision", v); break;
            case 14: mf_kvf(doc, s, "min installer", "%lld.%lld", (long long)p.num / 100, (long long)p.num % 100); break;
            case 15:
                if (db->kind == MSIK_PACKAGE)
                    mf_kvf(doc, s, "source", "%s%s%s%s", (p.num & 2) ? "compressed" : "uncompressed", (p.num & 1) ? ", short names" : "",
                           (p.num & 4) ? ", admin image" : "", (p.num & 8) ? ", elevation not required" : "");
                else mf_kv(doc, s, "word count", v);
                break;
            case 19: mf_kvf(doc, s, "security", "%s (%s)", v, p.num == 0 ? "none" : p.num == 2 ? "read-only recommended" : p.num == 4 ? "read-only enforced" : "?"); break;
            case 1: break;
            default: {
                char key[40];
                snprintf(key, sizeof(key), "%s", msi_summary_name(p.pid));
                if (!strcmp(key, "AppName")) snprintf(key, sizeof(key), "created by");
                if (!strcmp(key, "?")) snprintf(key, sizeof(key), "property %u", p.pid);
                mf_kv(doc, s, key, v);
            }
        }
    }
}

bool man_msi(const MfSource* src, MfDoc* doc) {
    const MsiDb* db = db_of(src);
    if (!db) return false;
    const ContainerList* list = msi_list(src);
    Arena* arena = src->arena;
    char buf[1024], b2[600], b3[600];
    const u32 s = mf_section_get(doc, MF_ROOT, "MSI");
    mf_kv(doc, s, "kind", msi_kind_name(db->kind));
    add_summary(db, arena, doc, s);
    mf_kvf(doc, s, "codepage", "%u", db->codepage);
    mf_kvf(doc, s, "tables", "%u", db->table_count);
    // Transforms: the strings their changes use (new / changed values) and the tables they change (rows are deltas
    // against a base schema the transform does not carry). Patches / others: embedded storages (a patch's transforms).
    if (db->kind == MSIK_TRANSFORM && db->string_count > 1) {
        const u32 l = mf_list(doc, s, "strings");
        for (u32 i = 1; i < db->string_count && i <= 500; ++i)
            if (db->strings[i]) mf_item(doc, l, db->strings[i]);
    }
    u32 lt = MF_NONE, ls = MF_NONE;
    u32* kid_count = nullptr;
    for (u32 i = 0; i < db->cfb.order_count; ++i) {
        const u32 e = db->cfb.order[i];
        const CfbEntry& ce = db->cfb.entries[e];
        if (ce.parent != 0) continue;
        if (db->kind == MSIK_TRANSFORM && db->is_table[e] && strncmp(db->names[e], "_String", 7)) {
            if (lt == MF_NONE) lt = mf_list(doc, s, "changed tables");
            mf_itemf(doc, lt, "%s (%llu bytes of row changes)", db->names[e], (unsigned long long)ce.size);
        } else if (ce.type == CFB_STORAGE) {
            if (ls == MF_NONE) {
                ls = mf_list(doc, s, "storages");
                kid_count = arena_push_array<u32>(arena, (u64)db->cfb.entry_count + 1);
                if (kid_count) {
                    for (u32 k = 0; k < db->cfb.order_count; ++k) {
                        const u32 p = db->cfb.entries[db->cfb.order[k]].parent;
                        if (p < db->cfb.entry_count) ++kid_count[p];
                    }
                }
            }
            const u32 kids = kid_count ? kid_count[e] : 0;
            mf_itemf(doc, ls, "%s (%u streams%s)", db->names[e], kids, kind_of_storage(db, e));
        }
    }
    if (db->cfb.warnings[0]) mf_kv(doc, s, "warning", db->cfb.warnings);
    if (db->warnings[0]) mf_kv(doc, s, "warning", db->warnings);

    // Product properties.
    if (const MsiTable* p = msi_table(db, "Property")) {
        static const char* const keys[] = { "ProductName", "ProductVersion", "Manufacturer", "ProductCode", "UpgradeCode",
                                            "ProductLanguage", "ALLUSERS", "MSIINSTALLPERUSER", "ARPCONTACT", "ARPHELPLINK",
                                            "ARPURLINFOABOUT", "ARPCOMMENTS", "ARPSYSTEMCOMPONENT", "ARPNOREMOVE" };
        const u32 sp = mf_section_get(doc, MF_ROOT, "Product");
        for (const char* k : keys) {
            const u32 r = msi_find_row(db, p, k);
            if (r != NO_ROW) mf_kv(doc, sp, k, cell(db, p, r, "Value", buf, sizeof(buf)));
        }
        mf_kvf(doc, sp, "properties", "%u", p->rows);
    }
    if (const MsiTable* m = msi_table(db, "ModuleSignature"); m && m->rows) {
        const u32 sp = mf_section_get(doc, MF_ROOT, "Merge module");
        mf_kv(doc, sp, "id", cell(db, m, 0, "ModuleID", buf, sizeof(buf)));
        mf_kv(doc, sp, "version", cell(db, m, 0, "Version", buf, sizeof(buf)));
        mf_kv(doc, sp, "language", cell(db, m, 0, "Language", buf, sizeof(buf)));
    }
    if (const MsiTable* m = msi_table(db, "MsiPatchMetadata"); m && m->rows) {
        const u32 sp = mf_section_get(doc, MF_ROOT, "Patch");
        for (u32 r = 0; r < m->rows; ++r) {
            cell(db, m, r, "Property", b2, sizeof(b2));
            if (b2[0]) mf_kv(doc, sp, b2, cell(db, m, r, "Value", buf, sizeof(buf)));
        }
    }

    // Custom actions, then their script text.
    if (const MsiTable* t = msi_table(db, "CustomAction"); t && t->rows) {
        const u32 sc = mf_section_get(doc, MF_ROOT, "Custom actions");
        u32 system = 0, code = 0;
        for (u32 r = 0; r < t->rows; ++r) {
            const char* a = msi_str(db, t, r, 0);
            if (!a) continue;
            char line[1600];
            describe_action(db, t, r, arena, line, sizeof(line));
            mf_kv(doc, sc, a, line);
            i32 type = 0;
            cell_int(db, t, r, "Type", &type);
            MsiCaInfo ci;
            msi_ca_decode((u32)type, &ci, nullptr, 0);
            system += ci.system && ci.code;
            code += ci.code;
        }
        mf_kvf(doc, s, "custom actions", "%u (%u run code, %u as SYSTEM)", t->rows, code, system);
        u32 ss = MF_NONE;
        for (u32 r = 0; r < t->rows; ++r) {
            u64 len = 0;
            const char* text = script_text(db, t, r, arena, &len);
            if (!text) continue;
            if (ss == MF_NONE) ss = mf_section_get(doc, MF_ROOT, "Scripts");
            const char* aname = msi_str(db, t, r, 0);
            const u32 l = mf_list(doc, ss, aname ? aname : "?");
            const char* p = text;
            const char* end = text + (len < SCRIPT_CAP ? len : SCRIPT_CAP);
            for (u32 lines = 0; p < end && lines < SCRIPT_LINES; ++lines) {
                const char* nl = p;
                while (nl < end && *nl != '\n') ++nl;
                u32 ll = (u32)(nl - p);
                if (ll && p[ll - 1] == '\r') --ll;
                char line[1000];
                snprintf(line, sizeof(line), "%.*s", (int)(ll < sizeof(line) - 1 ? ll : sizeof(line) - 1), p);
                mf_item(doc, l, line);
                p = nl < end ? nl + 1 : end;
            }
        }
    }

    // Installed files and where they come from.
    if (const MsiTable* f = msi_table(db, "File"); f && f->rows) {
        const u32 sf = mf_section_get(doc, MF_ROOT, "Files");
        const u32 l = mf_list(doc, sf, "install");
        for (u32 r = 0; r < f->rows && r < 5000; ++r) {
            cell(db, f, r, "FileSize", b2, sizeof(b2));
            cell(db, f, r, "Version", b3, sizeof(b3));
            char path[800];
            mf_itemf(doc, l, "%s (%s bytes%s%s)", msi_file_path(db, r, path, sizeof(path)), b2, b3[0] ? ", version " : "", b3);
        }
        if (f->rows > 5000) mf_itemf(doc, l, "... %u more", f->rows - 5000);
    }
    if (const MsiTable* m = msi_table(db, "Media"); m && m->rows) {
        struct MediaCabCache {
            u32 stream;         // CFB entry + 1 (0 = empty)
            u64 size;
            u32 file_count;
            char meth[24];
            bool ok;
        };
        const u32 sm = mf_section_get(doc, MF_ROOT, "Media");
        const u32 max_rows = m->rows < 5000 ? m->rows : 5000;
        const u32 want_cap = max_rows < db->stream_count ? max_rows : db->stream_count;
        u32 cache_cap = 16;
        while (cache_cap < want_cap * 2 && cache_cap < (1u << 16)) cache_cap <<= 1;
        MediaCabCache* cache = arena_push_array<MediaCabCache>(arena, cache_cap);
        const u32 cache_mask = cache_cap - 1;
        u64 media_used = 0;
        const u64 media_cap = ct_budget_cap(STREAM_CUM_CAP);
        for (u32 r = 0; r < max_rows; ++r) {
            cell(db, m, r, "Cabinet", b2, sizeof(b2));
            cell(db, m, r, "LastSequence", b3, sizeof(b3));
            char key[40];
            snprintf(key, sizeof(key), "disk %s", cell(db, m, r, "DiskId", buf, sizeof(buf)));
            if (b2[0] == '#') {
                const u32 e = msi_find_stream(db, b2 + 1);
                MediaCabCache local = {};
                MediaCabCache* entry = &local;
                bool cached = false;
                if (e != CFB_NONE && cache) {
                    u32 h = (e * 2654435761u) & cache_mask;
                    for (u32 p = 0; p <= cache_mask; ++p, h = (h + 1) & cache_mask) {
                        if (cache[h].stream == e + 1) { entry = &cache[h]; cached = true; break; }
                        if (!cache[h].stream) { entry = &cache[h]; break; }
                    }
                }
                if (e != CFB_NONE && !cached) {
                    entry->stream = e + 1;
                    snprintf(entry->meth, sizeof(entry->meth), "?");
                    const u64 rem = media_used < media_cap ? media_cap - media_used : 0;
                    const u8* d = nullptr;
                    u64 n = 0;
                    CabInfo ci;
                    char err[80];
                    if (db->cfb.entries[e].size <= rem &&
                        cfb_stream(&db->cfb, e, arena, rem, &d, &n, nullptr)) {
                        media_used += n;
                        if (cab_parse(d, n, arena, &ci, err, sizeof(err))) {
                            if (ci.folder_count) cab_method_text(ci.folders[0].type, entry->meth, sizeof(entry->meth));
                            entry->size = n;
                            entry->file_count = ci.file_count;
                            entry->ok = true;
                        }
                    }
                }
                if (e != CFB_NONE && entry->ok) {
                    mf_kvf(doc, sm, key, "embedded cabinet %s (%llu bytes, %s, %u files), last sequence %s", b2 + 1,
                           (unsigned long long)entry->size, entry->meth, entry->file_count, b3);
                } else {
                    mf_kvf(doc, sm, key, "embedded cabinet %s (%s), last sequence %s", b2 + 1, e == CFB_NONE ? "missing" : "unreadable", b3);
                }
            } else if (b2[0]) {
                mf_kvf(doc, sm, key, "external cabinet %s, last sequence %s", b2, b3);
            } else {
                mf_kvf(doc, sm, key, "uncompressed source, last sequence %s", b3);
            }
        }
        if (m->rows > max_rows) mf_kvf(doc, sm, "...", "%u more", m->rows - max_rows);
    }
    if (const MsiTable* g = msi_table(db, "Registry"); g && g->rows) {
        const u32 sr = mf_section_get(doc, MF_ROOT, "Registry");
        const u32 l = mf_list(doc, sr, "values");
        for (u32 r = 0; r < g->rows && r < 5000; ++r) {
            i32 root = 0;
            cell_int(db, g, r, "Root", &root);
            char key[600], name[300], val[600];
            cell(db, g, r, "Key", key, sizeof(key));
            cell(db, g, r, "Name", name, sizeof(name));
            cell(db, g, r, "Value", val, sizeof(val));
            mf_itemf(doc, l, "%s\\%s : %s = %s", msi_reg_root(root), key, name[0] ? name : "(default)", val);
        }
    }
    if (const MsiTable* v = msi_table(db, "ServiceInstall"); v && v->rows) {
        const u32 sv = mf_section_get(doc, MF_ROOT, "Services");
        for (u32 r = 0; r < v->rows; ++r) {
            i32 type = 0, start = 0;
            cell_int(db, v, r, "ServiceType", &type);
            cell_int(db, v, r, "StartType", &start);
            char name[300], disp[300], acct[300], args[600], comp[300];
            cell(db, v, r, "Name", name, sizeof(name));
            cell(db, v, r, "DisplayName", disp, sizeof(disp));
            cell(db, v, r, "StartName", acct, sizeof(acct));
            cell(db, v, r, "Arguments", args, sizeof(args));
            cell(db, v, r, "Component_", comp, sizeof(comp));
            static const char* const starts[] = { "boot", "system", "auto", "demand", "disabled" };
            const char* kind = (type & 0x1) ? "kernel driver" : (type & 0x2) ? "file system driver" : (type & 0x20) ? "shared process" : "own process";
            // The executable: the key file of the service's component.
            char exe[800] = "";
            const MsiTable* c = msi_table(db, "Component");
            const u32 cr = msi_find_row(db, c, comp);
            if (cr != NO_ROW) {
                char kp[300];
                cell(db, c, cr, "KeyPath", kp, sizeof(kp));
                const u32 fr = msi_find_row(db, msi_table(db, "File"), kp);
                if (fr != NO_ROW) msi_file_path(db, fr, exe, sizeof(exe));
            }
            mf_kvf(doc, sv, name, "%s; %s%s, %s start, account %s%s%s%s%s", disp, kind, (type & 0x100) ? " (interactive)" : "",
                   start >= 0 && start <= 4 ? starts[start] : "?", acct[0] ? acct : "LocalSystem", exe[0] ? "; " : "", exe,
                   args[0] ? " " : "", args);
        }
    }
    if (const MsiTable* lc = msi_table(db, "LaunchCondition"); lc && lc->rows) {
        const u32 l = mf_list(doc, mf_section_get(doc, MF_ROOT, "MSI"), "launch conditions");
        for (u32 r = 0; r < lc->rows; ++r) mf_item(doc, l, cell(db, lc, r, "Condition", buf, sizeof(buf)));
    }
    // Streams that carry code / payloads.
    if (list) {
        u32 sb = MF_NONE;
        for (u32 i = 0; i < db->cfb.order_count; ++i) {
            const u32 e = db->cfb.order[i];
            const CfbEntry& ce = db->cfb.entries[e];
            if (ce.parent != 0 || ce.type != CFB_STREAM || db->is_table[e]) continue;
            const char* name = db->names[e];
            const bool bin = !strncmp(name, "Binary.", 7) || !strncmp(name, "Icon.", 5);
            const u8* d = nullptr;
            u64 n = 0;
            char k[40] = "?";
            if (cfb_stream(&db->cfb, e, arena, 4096, &d, &n, nullptr)) content_kind(d, n, k, sizeof(k));
            if (!bin && strcmp(k, "cabinet") && strncmp(k, "PE", 2) && strcmp(k, "compound file")) continue;
            if (sb == MF_NONE) sb = mf_list(doc, mf_section_get(doc, MF_ROOT, "MSI"), "streams");
            mf_itemf(doc, sb, "%s (%llu bytes, %s)", name, (unsigned long long)ce.size, k);
        }
    }
    return true;
}

// ---- metadata: summary, streams, decoded custom actions, install files, the table list; every table ----

struct MsiMf {
    const MsiDb* db;
    MsiSummary sum;
    u32* streams; u32 stream_count;             // reachable CFB entries
    MfDynTable* dyn; u32 dyn_count;
};

struct MsiDynState {
    const MsiDb* db;
    const MsiTable* t;
};

bool applies(const MfSource* src) { return db_of(src) != nullptr; }

u32 dyn_rows(const MfSource*, void* st) { return st ? ((MsiDynState*)st)->t->rows : 0; }
bool dyn_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const MsiDynState* s = (const MsiDynState*)st;
    if (!s) return false;
    char tmp[512];
    const char* v = msi_cell_text(s->db, s->t, row, col, tmp, sizeof(tmp));
    out->str = escape_cell(v, buf, cap);
    return true;
}

void* open_state(const MfSource* src) {
    const MsiDb* db = db_of(src);
    MsiMf* m = arena_push_array<MsiMf>(src->arena, 1);
    if (!db || !m) return nullptr;
    m->db = db;
    msi_summary(db, src->arena, &m->sum);
    m->streams = db->cfb.order;
    m->stream_count = db->cfb.order_count;
    // One dynamic table per database table: string columns, widths from the data (capped).
    m->dyn = arena_push_array<MfDynTable>(src->arena, (u64)db->table_count + 1);
    if (!m->dyn) return m;
    for (u32 i = 0; i < db->table_count; ++i) {
        const MsiTable* t = &db->tables[i];
        MsiDynState* ds = arena_push_array<MsiDynState>(src->arena, 1);
        MfColumn* cols = arena_push_array<MfColumn>(src->arena, (u64)t->col_count + 1);
        if (!ds || !cols) break;
        ds->db = db;
        ds->t = t;
        for (u32 c = 0; c < t->col_count; ++c) {
            u32 w = (u32)strlen(t->cols[c].name);
            char buf[512];
            for (u32 r = 0; r < t->rows && r < 1000; ++r) {
                const u32 l = (u32)strlen(msi_cell_text(db, t, r, c, buf, sizeof(buf)));
                if (l > w) w = l;
            }
            cols[c] = { t->cols[c].name, MFC_STR, (i8)-(i32)(w < 40 ? w : 40) };
        }
        MfDynTable& d = m->dyn[m->dyn_count++];
        d.desc = { t->name, "MSI table", cols, t->col_count, dyn_rows, dyn_cell };
        d.state = ds;
    }
    return m;
}

u32 dyn_tables(const MfSource*, void* st, const MfDynTable** out) {
    const MsiMf* m = (const MsiMf*)st;
    *out = m ? m->dyn : nullptr;
    return m ? m->dyn_count : 0;
}

const MfColumn s_sum_cols[] = { { "pid", MFC_U64, 4 }, { "name", MFC_STR, -16 }, { "value", MFC_STR, 0 } };
u32 sum_rows(const MfSource*, void* st) { return st ? ((MsiMf*)st)->sum.count : 0; }
bool sum_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const MsiMf* m = (const MsiMf*)st;
    if (!m || row >= m->sum.count) return false;
    const MsiSummaryProp& p = m->sum.props[row];
    if (col == 0) out->num = p.pid;
    else if (col == 1) out->str = msi_summary_name(p.pid);
    else out->str = msi_summary_text(&p, buf, cap);
    return true;
}

const MfColumn s_stream_cols[] = { { "entry", MFC_U64, 5 }, { "size", MFC_U64, 9 }, { "type", MFC_STR, -8 },
                                   { "content", MFC_STR, -14 }, { "name", MFC_STR, 0 } };
u32 stream_rows(const MfSource*, void* st) { return st ? ((MsiMf*)st)->stream_count : 0; }
bool stream_cell(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const MsiMf* m = (const MsiMf*)st;
    if (!m || row >= m->stream_count) return false;
    const u32 e = m->streams[row];
    const CfbEntry& ce = m->db->cfb.entries[e];
    switch (col) {
        case 0: out->num = e; break;
        case 1: out->num = ce.size; break;
        case 2: out->str = ce.type == CFB_STORAGE ? "storage" : m->db->is_table[e] ? "table" : "stream"; break;
        case 3: {
            if (ce.type != CFB_STREAM) { out->str = ""; break; }
            const u8* d = nullptr;
            u64 n = 0;
            out->str = cfb_stream(&m->db->cfb, e, src->arena, 4096, &d, &n, nullptr) ? content_kind(d, n, buf, cap) : "?";
            break;
        }
        default: {
            // Full path for streams inside storages.
            const char* parts[CFB_MAX_DEPTH + 1];
            u32 np = 0;
            for (u32 x = e; x != CFB_NONE && x != 0 && np <= CFB_MAX_DEPTH; x = m->db->cfb.entries[x].parent) parts[np++] = m->db->names[x];
            u32 o = 0;
            if (!cap) { out->str = ""; break; }
            buf[0] = 0;
            while (np && o + 1 < cap) appendf(buf, cap, &o, "%s%s", o ? "/" : "", parts[--np]);
            out->str = buf;
        }
    }
    return true;
}

const MfColumn s_ca_cols[] = { { "action", MFC_STR, -24 }, { "type", MFC_U64, 5 }, { "runs", MFC_STR, -14 },
                               { "source", MFC_STR, -20 }, { "target", MFC_STR, -30 }, { "flags", MFC_STR, -30 },
                               { "sequences", MFC_STR, 0 } };
u32 ca_rows(const MfSource*, void* st) {
    const MsiMf* m = (const MsiMf*)st;
    const MsiTable* t = m ? msi_table(m->db, "CustomAction") : nullptr;
    return t ? t->rows : 0;
}
bool ca_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const MsiMf* m = (const MsiMf*)st;
    const MsiTable* t = m ? msi_table(m->db, "CustomAction") : nullptr;
    if (!t || row >= t->rows) return false;
    i32 type = 0;
    cell_int(m->db, t, row, "Type", &type);
    MsiCaInfo ci;
    char flags[200];
    msi_ca_decode((u32)type, &ci, flags, sizeof(flags));
    char tmp[300];
    switch (col) {
        case 0: out->str = msi_str(m->db, t, row, 0); break;
        case 1: out->num = (u32)type; break;
        case 2: out->str = ci.what; break;
        case 3: snprintf(buf, cap, "%s '%s'", ci.source, cell(m->db, t, row, "Source", tmp, sizeof(tmp))); out->str = buf; break;
        case 4: out->str = cell(m->db, t, row, "Target", buf, cap); break;
        case 5: snprintf(buf, cap, "%s", flags); out->str = buf; break;
        default: {
            const char* a = msi_str(m->db, t, row, 0);
            sequences_of(m->db, a ? a : "", buf, cap);
            out->str = buf;
        }
    }
    return true;
}

const MfColumn s_file_cols[] = { { "file", MFC_STR, -24 }, { "size", MFC_U64, 9 }, { "version", MFC_STR, -14 },
                                 { "cabinet", MFC_STR, -12 }, { "path", MFC_STR, 0 } };
u32 file_rows(const MfSource*, void* st) {
    const MsiMf* m = (const MsiMf*)st;
    const MsiTable* t = m ? msi_table(m->db, "File") : nullptr;
    return t ? t->rows : 0;
}
bool file_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const MsiMf* m = (const MsiMf*)st;
    const MsiTable* t = m ? msi_table(m->db, "File") : nullptr;
    if (!t || row >= t->rows) return false;
    switch (col) {
        case 0: out->str = msi_str(m->db, t, row, 0); break;
        case 1: { i32 v = 0; cell_int(m->db, t, row, "FileSize", &v); out->num = (u32)v; break; }
        case 2: out->str = cell(m->db, t, row, "Version", buf, cap); break;
        case 3: {
            // Media row covering the file's sequence.
            i32 seq = 0;
            cell_int(m->db, t, row, "Sequence", &seq);
            const MsiTable* md = msi_table(m->db, "Media");
            i32 best = 0x7FFFFFFF;
            out->str = m->db->kind == MSIK_MERGE_MODULE && !md ? "#MergeModule.CABinet" : "";
            for (u32 r = 0; md && r < md->rows; ++r) {
                i32 last = 0;
                if (cell_int(m->db, md, r, "LastSequence", &last) && last >= seq && last < best) {
                    best = last;
                    out->str = cell(m->db, md, r, "Cabinet", buf, cap);
                }
            }
            break;
        }
        default: out->str = msi_file_path(m->db, row, buf, cap);
    }
    return true;
}

const MfColumn s_tab_cols[] = { { "table", MFC_STR, -32 }, { "rows", MFC_U64, 7 }, { "columns", MFC_STR, 0 } };
u32 tab_rows(const MfSource*, void* st) { return st ? ((MsiMf*)st)->db->table_count : 0; }
bool tab_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const MsiMf* m = (const MsiMf*)st;
    if (!m || row >= m->db->table_count) return false;
    const MsiTable& t = m->db->tables[row];
    if (col == 0) out->str = t.name;
    else if (col == 1) out->num = t.rows;
    else {
        if (!cap) { out->str = ""; return true; }
        u32 o = 0;
        buf[0] = 0;
        for (u32 c = 0; c < t.col_count && o + 1 < cap; ++c) {
            char ty[16];
            appendf(buf, cap, &o, "%s%s%s %s", o ? ", " : "", (t.cols[c].type & MSICOL_KEY) ? "*" : "", t.cols[c].name,
                    msi_type_text(t.cols[c].type, ty, sizeof(ty)));
        }
        out->str = buf;
    }
    return true;
}

const MfTableDesc s_tables[] = {
    { "summary", "MSI summary information", MF_COLS(s_sum_cols), sum_rows, sum_cell },
    { "streams", "Compound-file streams and storages (decoded names)", MF_COLS(s_stream_cols), stream_rows, stream_cell },
    { "actions", "Custom actions decoded by type, with their sequences", MF_COLS(s_ca_cols), ca_rows, ca_cell },
    { "files", "Installed files with install paths and cabinets", MF_COLS(s_file_cols), file_rows, file_cell },
    { "tables", "Database tables and their columns (* = key)", MF_COLS(s_tab_cols), tab_rows, tab_cell },
};

// ---- resources: Binary / Icon streams, embedded cabinets ----

bool res_list(const MfSource* src, MfResList* out) {
    const MsiDb* db = db_of(src);
    if (!db) return false;
    struct ResSeen {
        u32 start;
        u64 size;
        u8 mini;
        u8 used;
    };
    u32 seen_cap = 16;
    while (seen_cap < db->stream_count * 2 && seen_cap < (1u << 18)) seen_cap <<= 1;
    ResSeen* seen = arena_push_array<ResSeen>(src->arena, seen_cap);
    const u32 seen_mask = seen_cap - 1;
    u64 res_used = 0;
    const u64 res_cap = ct_budget_cap(STREAM_CUM_CAP);
    for (u32 i = 0; i < db->cfb.order_count; ++i) {
        const u32 e = db->cfb.order[i];
        const CfbEntry& ce = db->cfb.entries[e];
        if (ce.parent != 0 || ce.type != CFB_STREAM || db->is_table[e]) continue;
        const char* name = db->names[e];
        const bool is_bin = !strncmp(name, "Binary.", 7);
        const bool is_icon = !strncmp(name, "Icon.", 5);
        if (!is_bin && !is_icon) {
            if (ce.size < 4) continue;
            const u8* peek = nullptr;
            u64 pn = 0;
            if (!cfb_stream(&db->cfb, e, src->arena, 4, &peek, &pn, nullptr) || pn < 4 || memcmp(peek, "MSCF", 4)) continue;
        }
        // Deduplicate aliased non-empty CFB chains so duplicate directory entries cannot amplify allocations.
        if (ce.size && seen) {
            const u8 mini = ce.size < db->cfb.mini_cutoff ? 1 : 0;
            u32 h = (ce.start * 2654435761u ^ (u32)ce.size ^ (u32)(ce.size >> 32) ^ (mini ? 0x9E3779B9u : 0u)) & seen_mask;
            bool dup = false;
            for (u32 p = 0; p <= seen_mask; ++p, h = (h + 1) & seen_mask) {
                if (!seen[h].used) { seen[h] = { ce.start, ce.size, mini, 1 }; break; }
                if (seen[h].start == ce.start && seen[h].size == ce.size && seen[h].mini == mini) { dup = true; break; }
            }
            if (dup) continue;
        }
        const u64 rem = res_used < res_cap ? res_cap - res_used : 0;
        if (ce.size > rem) continue;
        const u8* d = nullptr;
        u64 n = 0;
        if (!cfb_stream(&db->cfb, e, src->arena, rem, &d, &n, nullptr)) continue;
        res_used += n;
        char kind[40];
        content_kind(d, n, kind, sizeof(kind));
        const char* type = is_bin ? "MSI Binary" : is_icon ? "MSI Icon"
                         : !strcmp(kind, "cabinet") ? "MSI cabinet" : nullptr;
        if (!type) continue;
        MfResource r = {};
        r.name = name;
        r.type = type;
        r.data = d;
        r.size = n;
        r.rva = RVA_NONE;
        r.note = kind;
        mf_res_add(out, r);
    }
    return true;
}

}  // namespace

static const MfManifestProvider s_msi_man = { "MSI database", 100, man_msi };
MF_MANIFEST_REGISTER(s_msi_man);
static const MfTableProvider s_msi_tab = { "MSI", applies, open_state, MF_COLS(s_tables), dyn_tables };
MF_TABLES_REGISTER(s_msi_tab);
static const MfResProvider s_msi_res = { "MSI streams", applies, res_list };
MF_RES_REGISTER(s_msi_res);
