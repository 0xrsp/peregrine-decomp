// Inno Setup installers (fmt/installer/inno*): the ISCC 5.5.9 / 5.6.1 / 6.0.5 fixtures (corpus) against demo.iss
// ground truth (files with size + SHA-256, setup keys, entry lists, [Code] procedures), and synthetic installers built
// here with the record writer (Unicode 6.0 and ANSI 5.5 layouts, call-optimized chunk, unknown version, corruption),
// which also seed the fuzz target.
#include "test.h"
#include "managed_fixtures_b.h"
#include "fmt/installer/inno.h"
#include "fmt/ct.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include "core/bcrypt_util.h"
#include "core/decompress.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

u8* in_read(const char* path, u64* size) {
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    *size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(*size ? *size : 1);
    if (d && fread(d, 1, *size, f) != *size) { free(d); d = nullptr; }
    fclose(f);
    return d;
}

// ---- ground truth ----

struct InTruthRow {
    char section[32];
    char* cols[8];
    u32 count;
};
struct InTruth {
    char* text;
    InTruthRow rows[128];
    u32 count;
};

bool in_truth_load(const char* rel, InTruth* t) {
    char path[1024];
    u64 n = 0;
    t->count = 0;
    t->text = (char*)in_read(mfb_truth_path(rel, path, sizeof(path)), &n);
    if (!t->text) return false;
    t->text = (char*)realloc(t->text, n + 1);
    t->text[n] = 0;
    char section[32] = "";
    for (char* line = t->text; line && *line;) {
        char* nl = strchr(line, '\n');
        if (nl) *nl = 0;
        const u64 l = strlen(line);
        if (l && line[l - 1] == '\r') line[l - 1] = 0;
        if (line[0] == '[') {
            const char* e = strchr(line, ']');
            snprintf(section, sizeof(section), "%.*s", e ? (int)(e - line - 1) : 0, line + 1);
        } else if (line[0] && line[0] != '#' && t->count < 128) {
            InTruthRow& r = t->rows[t->count++];
            snprintf(r.section, sizeof(r.section), "%s", section);
            r.count = 0;
            char* p = line;
            while (r.count < 8) {
                r.cols[r.count++] = p;
                char* tab = strchr(p, '\t');
                if (!tab) break;
                *tab = 0;
                p = tab + 1;
            }
        }
        line = nl ? nl + 1 : nullptr;
    }
    return true;
}

// Every space-separated word of `want` ("-" = none) appears in `have` (separators: space or comma).
bool words_in(const char* want, const char* have) {
    if (!strcmp(want, "-")) return true;
    char w[256];
    snprintf(w, sizeof(w), "%s", want);
    for (char* tok = strtok(w, " "); tok; tok = strtok(nullptr, " ")) {
        const u64 n = strlen(tok);
        bool found = false;
        for (const char* p = have; *p && !found; ++p)
            if (!_strnicmp(p, tok, n) && (p == have || p[-1] == ' ' || p[-1] == ',') && (!p[n] || p[n] == ' ' || p[n] == ','))
                found = true;
        if (!found) return false;
    }
    return true;
}

const InnoRec* find_rec(const InnoScript* s, u8 list, const char* field, const char* value) {
    const InnoLayout* l = s->layouts->lists[list];
    for (u32 i = 0; i < s->list_count[list]; ++i)
        if (!strcmp(inno_str(s, l, s->lists[list][i], field), value)) return &s->lists[list][i];
    return nullptr;
}

void check_fixture(const char* name) {
    char rel[128], path[1024];
    snprintf(rel, sizeof(rel), "inno/%s.exe", name);
    if (!mfb_fixture_path(rel, path, sizeof(path))) return;
    u64 n = 0;
    u8* d = in_read(path, &n);
    if (!d) { CHECKF(false, "%s unreadable", path); return; }
    Arena arena;
    if (!arena_init(&arena, 8 * GiB)) { free(d); return; }
    ContainerList lists[4];
    const u32 nl = ct_lists_of(d, n, &arena, lists, 4);
    CHECKF(nl == 1 && lists[0].kind == CT_INNO, "%s: %u payloads", name, nl);
    const InnoScript* s = nl ? inno_of_list(&lists[0]) : nullptr;
    if (!s) { CHECKF(false, "%s: no script", name); arena_free(&arena); free(d); return; }
    CHECKF(s->layouts && s->unicode && !s->warnings[0], "%s: layouts %p warnings '%s'", name, (const void*)s->layouts, s->warnings);
    const u8 comp = strstr(name, "lzma2") ? 4 : strstr(name, "lzma") ? 3 : strstr(name, "bzip") ? 2 : 1;
    CHECKF(s->compress == comp && !s->password && !s->encrypted, "%s: compress %u", name, s->compress);
    if (!s->layouts) { arena_free(&arena); free(d); return; }
    const InnoLayout* const* L = s->layouts->lists;

    char trel[128];
    snprintf(trel, sizeof(trel), "inno/%s.files.txt", name);
    InTruth t;
    CHECKF(in_truth_load(trel, &t), "%s: no truth", trel);
    u32 files = 0;
    for (u32 r = 0; r < t.count; ++r) {
        const InTruthRow& row = t.rows[r];
        char want[512];
        if (!strcmp(row.section, "files") && row.count >= 3) {
            ++files;
            snprintf(want, sizeof(want), "%s", row.cols[0]);
            for (char* q = want; *q; ++q)
                if (*q == '\\') *q = '/';
            u32 li, ei;
            const bool found = ct_find_in(lists, nl, want, &li, &ei) && !strcmp(lists[li].entries[ei].path, want);
            CHECKF(found, "%s: member %s missing", name, want);
            if (!found) continue;
            const u8* b;
            u64 bn;
            char err[160];
            const bool ok = container_extract(&lists[li], ei, &arena, DEC_DEFAULT_CAP, &b, &bn, err, sizeof(err));
            CHECKF(ok, "%s: extract %s: %s", name, want, err);
            if (!ok) continue;
            u8 h[32];
            char hex[65];
            bcr_hash(BCR_SHA256, b, bn, h);
            bcr_hex(h, 32, hex);
            CHECKF(bn == strtoull(row.cols[1], nullptr, 10) && !strcmp(hex, row.cols[2]), "%s: %s size %llu sha %s", name,
                   want, (unsigned long long)bn, hex);
        } else if (!strcmp(row.section, "setup") && row.count >= 2) {
            static const char* map[][2] = { { "app_name", "AppName" }, { "app_version", "AppVersion" },
                                            { "app_publisher", "AppPublisher" }, { "app_id", "AppId" },
                                            { "default_dir", "DefaultDirName" }, { "default_group", "DefaultGroupName" } };
            for (const auto& m : map)
                if (!strcmp(row.cols[0], m[0]))
                    CHECKF(!strcmp(inno_str(s, s->layouts->header, s->header, m[1]), row.cols[1]), "%s: %s = '%s'", name, m[1],
                           inno_str(s, s->layouts->header, s->header, m[1]));
            if (!strcmp(row.cols[0], "privileges"))
                CHECK(!strcmp(row.cols[1], "lowest") && inno_num(s, s->layouts->header, s->header, "PrivilegesRequired") == 3);
        } else if (!strcmp(row.section, "types") && row.count >= 3) {
            const InnoRec* x = find_rec(s, IL_TYPE, "Name", row.cols[0]);
            char fl[256];
            CHECKF(x && !strcmp(inno_str(s, L[IL_TYPE], *x, "Description"), row.cols[1]) &&
                       words_in(row.cols[2], inno_flags_text(s, L[IL_TYPE], *x, "Options", fl, sizeof(fl))),
                   "%s: type %s", name, row.cols[0]);
        } else if (!strcmp(row.section, "components") && row.count >= 4) {
            const InnoRec* x = find_rec(s, IL_COMPONENT, "Name", row.cols[0]);
            char fl[256];
            CHECKF(x && !strcmp(inno_str(s, L[IL_COMPONENT], *x, "Description"), row.cols[1]) &&
                       words_in(row.cols[2], inno_str(s, L[IL_COMPONENT], *x, "Types")) &&
                       words_in(row.cols[3], inno_flags_text(s, L[IL_COMPONENT], *x, "Options", fl, sizeof(fl))),
                   "%s: component %s", name, row.cols[0]);
        } else if (!strcmp(row.section, "tasks") && row.count >= 4) {
            const InnoRec* x = find_rec(s, IL_TASK, "Name", row.cols[0]);
            char fl[256];
            CHECKF(x && !strcmp(inno_str(s, L[IL_TASK], *x, "Description"), row.cols[1]) &&
                       words_in(row.cols[2], inno_str(s, L[IL_TASK], *x, "Components")) &&
                       words_in(row.cols[3], inno_flags_text(s, L[IL_TASK], *x, "Options", fl, sizeof(fl))),
                   "%s: task %s", name, row.cols[0]);
        } else if (!strcmp(row.section, "dirs") && row.count >= 2) {
            const InnoRec* x = find_rec(s, IL_DIR, "DirName", row.cols[0]);
            char fl[256];
            CHECKF(x && words_in(row.cols[1], inno_flags_text(s, L[IL_DIR], *x, "Options", fl, sizeof(fl))), "%s: dir %s", name,
                   row.cols[0]);
        } else if (!strcmp(row.section, "icons") && row.count >= 4) {
            const InnoRec* x = find_rec(s, IL_ICON, "IconName", row.cols[0]);
            CHECKF(x && !strcmp(inno_str(s, L[IL_ICON], *x, "Filename"), row.cols[1]) &&
                       !strcmp(inno_str(s, L[IL_ICON], *x, "Parameters"), strcmp(row.cols[2], "-") ? row.cols[2] : "") &&
                       !strcmp(inno_str(s, L[IL_ICON], *x, "Tasks"), strcmp(row.cols[3], "-") ? row.cols[3] : ""),
                   "%s: icon %s", name, row.cols[0]);
        } else if (!strcmp(row.section, "ini") && row.count >= 4) {
            const InnoRec* x = find_rec(s, IL_INI, "Filename", row.cols[0]);
            CHECKF(x && !strcmp(inno_str(s, L[IL_INI], *x, "Section"), row.cols[1]) &&
                       !strcmp(inno_str(s, L[IL_INI], *x, "Entry"), row.cols[2]) &&
                       !strcmp(inno_str(s, L[IL_INI], *x, "Value"), row.cols[3]),
                   "%s: ini %s", name, row.cols[0]);
        } else if (!strcmp(row.section, "registry") && row.count >= 6) {
            const InnoRec* x = find_rec(s, IL_REGISTRY, "ValueName", row.cols[3]);
            static const char* types[] = { "none", "string", "expandsz", "dword", "binary", "multisz", "qword" };
            const u64 ty = x ? inno_num(s, L[IL_REGISTRY], *x, "Typ") : 99;
            char fl[256];
            // DWORD data: the compiler stores the value normalized ("$00010203" -> "$10203").
            const char* data = x ? inno_str(s, L[IL_REGISTRY], *x, "ValueData") : "";
            const bool data_ok = ty == 3 ? strtoul(data + 1, nullptr, 16) == strtoul(row.cols[4] + 1, nullptr, 16) : !strcmp(data, row.cols[4]);
            CHECKF(x && (inno_num(s, L[IL_REGISTRY], *x, "RootKey") & 0xFF) == 1 && !strcmp(row.cols[0], "HKCU") &&
                       !strcmp(inno_str(s, L[IL_REGISTRY], *x, "Subkey"), row.cols[1]) && ty < 7 && !strcmp(types[ty], row.cols[2]) &&
                       data_ok && words_in(row.cols[5], inno_flags_text(s, L[IL_REGISTRY], *x, "Options", fl, sizeof(fl))),
                   "%s: registry %s", name, row.cols[3]);
        } else if ((!strcmp(row.section, "run") && row.count >= 4) || (!strcmp(row.section, "uninstallrun") && row.count >= 3)) {
            const bool un = row.section[0] == 'u';
            const u8 li = un ? IL_UNINSTALLRUN : IL_RUN;
            const InnoRec* x = nullptr;
            for (u32 k = 0; k < s->list_count[li] && !x; ++k)
                if (!strcmp(inno_str(s, L[li], s->lists[li][k], "Name"), row.cols[0]) &&
                    !strcmp(inno_str(s, L[li], s->lists[li][k], "Parameters"), row.cols[1]))
                    x = &s->lists[li][k];
            const char* want_flags = un ? row.cols[2] : row.cols[3];
            char fl[256];
            u32 fn = 0;
            if (x) {
                inno_flags_text(s, L[li], *x, "Options", fl, sizeof(fl));
                fn = (u32)strlen(fl);
                const u64 wait = inno_num(s, L[li], *x, "Wait");
                if (wait == 1) fn += snprintf(fl + fn, sizeof(fl) - fn, " nowait");
                if (inno_num(s, L[li], *x, "ShowCmd") == 0) fn += snprintf(fl + fn, sizeof(fl) - fn, " runhidden");
                if (!un) CHECK(!strcmp(inno_str(s, L[li], *x, "Tasks"), strcmp(row.cols[2], "-") ? row.cols[2] : ""));
            }
            CHECKF(x && words_in(want_flags, fl), "%s: run %s", name, row.cols[0]);
        } else if ((!strcmp(row.section, "installdelete") || !strcmp(row.section, "uninstalldelete")) && row.count >= 2) {
            const u8 li = row.section[0] == 'u' ? IL_UNINSTALLDELETE : IL_INSTALLDELETE;
            const InnoRec* x = find_rec(s, li, "Name", row.cols[1]);
            static const char* dt[] = { "files", "filesandordirs", "dirifempty" };
            const u64 ty = x ? inno_num(s, L[li], *x, "DeleteType") : 9;
            CHECKF(x && ty < 3 && !strcmp(dt[ty], row.cols[0]), "%s: delete %s", name, row.cols[1]);
        } else if (!strcmp(row.section, "code") && row.count >= 1) {
            char want_procs[256];
            snprintf(want_procs, sizeof(want_procs), "%s", row.cols[0]);
            u32 expect = 0;
            for (char* tok = strtok(want_procs, ", "); tok; tok = strtok(nullptr, ", ")) {
                ++expect;
                bool found = false;
                for (u32 k = 0; k < s->proc_count; ++k) found |= !_stricmp(s->procs[k], tok);
                CHECKF(found, "%s: [Code] procedure %s missing", name, tok);
            }
            CHECKF(s->proc_count == expect && s->code_size > 100, "%s: %u procedures", name, s->proc_count);
        }
    }
    CHECKF(files == 6 && lists[0].count == files + 1, "%s: %u members", name, lists[0].count);
    // innoextract --list: every quoted file name ("app\x" = "{app}\x"; directories end with '\') is a member.
    {
        char irel[128], ipath[1024];
        snprintf(irel, sizeof(irel), "inno/%s.innoextract.txt", name);
        u64 in_n = 0;
        char* it = (char*)in_read(mfb_truth_path(irel, ipath, sizeof(ipath)), &in_n);
        CHECKF(it != nullptr, "%s missing", irel);
        u32 named = 0;
        for (u64 i = 0; it && i < in_n; ++i) {
            if (it[i] != '"' || i + 1 >= in_n || it[i + 1] == ' ') continue;
            const char* q = (const char*)memchr(it + i + 1, '"', (size_t)(in_n - i - 1));
            const char* line_start = it + i;
            while (line_start > it && line_start[-1] != '\n') --line_start;
            if (!q || !strncmp(line_start, "Listing", 7)) { if (q) i = (u64)(q - it); continue; }
            char nm[512], want[600];
            snprintf(nm, sizeof(nm), "%.*s", (int)(q - it - i - 1), it + i + 1);
            i = (u64)(q - it);
            const u64 l = strlen(nm);
            if (!l || nm[l - 1] == '\\') continue;                  // [Dirs] entry
            const char* slash = strchr(nm, '\\');
            if (!slash) continue;
            snprintf(want, sizeof(want), "{%.*s}%s", (int)(slash - nm), nm, slash);
            for (char* c = want; *c; ++c)
                if (*c == '\\') *c = '/';
            u32 li, ei;
            CHECKF(ct_find_in(lists, nl, want, &li, &ei) && !strcmp(lists[li].entries[ei].path, want), "%s: innoextract %s", name, want);
            ++named;
        }
        CHECKF(named == 6, "%s: %u innoextract names", name, named);
        free(it);
    }
    // setup.e32: decoded, CRC-checked, a PE.
    {
        const u8* b;
        u64 bn;
        char err[160];
        const bool ok = ct_open_member(d, n, "setup.e32", &arena, &b, &bn, err, sizeof(err));
        CHECKF(ok && bn == s->size_exe && b[0] == 'M' && b[1] == 'Z', "%s: setup.e32 %s", name, ok ? "" : err);
    }
    // Every metadata table renders.
    Image img = {};
    LoadOptions o = {};
    o.no_debug_info = true;
    char err[160];
    if (image_load(&img, &arena, d, n, &o, err, sizeof(err))) {
        MfSource src = { &img, lists, nl, name, &arena };
        MfDoc doc;
        mf_init(&doc, &arena);
        mf_build_manifest(&src, &doc);
        const u32 sec = mf_find(&doc, MF_ROOT, "Inno Setup");
        CHECK(sec != MF_NONE && mf_find(&doc, sec, "registry") != MF_NONE && mf_find(&doc, sec, "code procedures") != MF_NONE);
        u32 tables = 0;
        for (u32 i = 0; i < mf_tables_count(); ++i) {
            const MfTableProvider* tp = mf_tables_at(i);
            if (strcmp(tp->name, "Inno Setup") || !tp->applies(&src)) continue;
            void* st = tp->open(&src);
            for (u32 tb = 0; tb < tp->table_count; ++tb, ++tables) {
                const MfTableDesc& td = tp->tables[tb];
                const u32 rows = td.rows(&src, st);
                if (!strcmp(td.name, "files")) CHECK(rows == 7);
                if (!strcmp(td.name, "file_locations")) CHECK(rows == 5);
                if (!strcmp(td.name, "registry")) CHECK(rows == 3);
                for (u32 r = 0; r < rows; ++r)
                    for (u32 c = 0; c < td.col_count; ++c) {
                        MfCell cell = {};
                        char buf[1024];
                        td.cell(&src, st, r, c, &cell, buf, sizeof(buf));
                    }
            }
        }
        CHECK(tables == IL_COUNT + 1);
        mf_free(&doc);
        image_free(&img);
    }
    free(t.text);
    arena_free(&arena);
    free(d);
}

// ---- synthetic installers: record writer ----

struct Buf {
    u8* p;
    u64 n, cap;
};
void b_put(Buf* b, const void* d, u64 k) {
    if (b->n + k > b->cap) {
        b->cap = (b->n + k) * 2 + 256;
        b->p = (u8*)realloc(b->p, b->cap);
    }
    memcpy(b->p + b->n, d, k);
    b->n += k;
}
void b_u32(Buf* b, u32 v) { b_put(b, &v, 4); }
void b_zero(Buf* b, u64 k) {
    static const u8 z[64] = {};
    while (k) { const u64 c = k < 64 ? k : 64; b_put(b, z, c); k -= c; }
}

struct KV {
    const char* name;
    const char* str;
    u64 num;
};

// Serializes one record of layout `l` with the given values (others empty / zero).
void write_record(Buf* b, const InnoLayout* l, bool unicode, const KV* kv, u32 nkv) {
    for (u32 i = 0; i < l->count; ++i) {
        const InnoField& f = l->fields[i];
        if ((f.build == IFB_ANSI && unicode) || (f.build == IFB_UNICODE && !unicode)) continue;
        const KV* v = nullptr;
        for (u32 k = 0; k < nkv; ++k)
            if (!strcmp(kv[k].name, f.name)) v = &kv[k];
        if (f.kind == IF_STR || f.kind == IF_ANSI) {
            const char* s = v && v->str ? v->str : "";
            const u64 len = v && f.kind == IF_ANSI && v->num ? v->num : strlen(s);
            if (f.kind == IF_STR && unicode) {
                b_u32(b, (u32)(len * 2));
                for (u64 c = 0; c < len; ++c) { const u16 w = (u8)s[c]; b_put(b, &w, 2); }
            } else {
                b_u32(b, (u32)len);
                b_put(b, s, len);
            }
            continue;
        }
        u64 sz = 0;
        switch (f.kind) {
        case IF_U8: sz = 1; break;
        case IF_U16: sz = 2; break;
        case IF_U32: sz = 4; break;
        case IF_U64: sz = 8; break;
        case IF_VER: sz = 10; break;
        case IF_SET:
            sz = ((u64)f.arg + (!unicode && f.ansi_insert != 0xFF) + 7) / 8;
            if (sz == 3) sz = 4;
            break;
        case IF_BYTES: sz = f.arg; break;
        default: break;
        }
        u8 tmp[64] = {};
        const u64 num = v ? v->num : 0;
        memcpy(tmp, &num, sz < 8 ? sz : 8);
        if (v && v->str && f.kind == IF_BYTES) memcpy(tmp, v->str, sz);
        b_put(b, tmp, sz);
    }
}

void write_block(Buf* out, const u8* d, u64 n) {
    u8 hdr[9];
    const u32 stored = (u32)(n + 4 * ((n + 4095) / 4096));
    memcpy(hdr + 4, &stored, 4);
    hdr[8] = 0;
    const u32 crc = crc32_ieee(0, hdr + 4, 5);
    memcpy(hdr, &crc, 4);
    b_put(out, hdr, 9);
    for (u64 p = 0; p < n; p += 4096) {
        const u64 k = n - p < 4096 ? n - p : 4096;
        b_u32(out, crc32_ieee(0, d + p, k));
        b_put(out, d + p, k);
    }
}

// The call-instruction filter as the compiler applies it (inverse of the reader's), per 64 KiB block.
void encode_calls(u8* p, u64 n) {
    for (u64 base = 0; base < n; base += 0x10000) {
        const u64 len = n - base < 0x10000 ? n - base : 0x10000;
        if (len < 5) break;
        u8* b = p + base;
        for (u64 i = 0; i < len - 4;) {
            if (b[i] != 0xE8 && b[i] != 0xE9) { ++i; continue; }
            ++i;
            if (b[i + 3] == 0x00 || b[i + 3] == 0xFF) {
                const u32 addr = (u32)((base + i + 4) & 0xFFFFFF);
                const u32 v = (u32)b[i] | ((u32)b[i + 1] << 8) | ((u32)b[i + 2] << 16);
                const u32 r = (v + addr) & 0xFFFFFF;
                b[i] = (u8)r; b[i + 1] = (u8)(r >> 8); b[i + 2] = (u8)(r >> 16);
                if (v & 0x800000) b[i + 3] = (u8)~b[i + 3];
            }
            i += 4;
        }
    }
}

const u8 s_ldr_id[12] = { 'r', 'D', 'l', 'P', 't', 'S', 0xCD, 0xE6, 0xD7, 0x7B, 0x0B, 0x2A };

// A minimal IFPS image: one type, an exported internal proc, an external import, "!MAIN".
void write_ifps(Buf* b) {
    b_put(b, "IFPS", 4);
    const u32 hdr[6] = { 23, 1, 3, 0, 0, 0 };   // build, types, procs, vars, main, import size
    b_put(b, hdr, sizeof(hdr));
    const u8 bt = 5;                            // btU32
    b_put(b, &bt, 1);
    b_u32(b, 0);                                // attributes
    const u8 f_exp = 2;
    b_put(b, &f_exp, 1);
    b_u32(b, 0); b_u32(b, 1);                   // offset, length
    b_u32(b, 8); b_put(b, "PGANSWER", 8);
    b_u32(b, 3); b_put(b, "0 6", 3);
    const u8 f_ext = 1;
    b_put(b, &f_ext, 1);
    const u8 nl = 6;
    b_put(b, &nl, 1); b_put(b, "LOGFOO", 6);
    b_put(b, &f_exp, 1);
    b_u32(b, 1); b_u32(b, 1);
    b_u32(b, 5); b_put(b, "!MAIN", 5);
    b_u32(b, 0);
}

// Builds "loader table + setup-0 + setup-1" (no PE stub: inno_parse scans for the table).
u8* build_synthetic(const char* id, bool unicode, u64* size, u8** payload_out, u64* payload_n) {
    const InnoVersionLayouts* V = inno_layouts_for(unicode ? INNO_VER(6, 0, 0) : INNO_VER(5, 5, 7));
    // Payload: x86 code with calls, 3000 bytes, call-optimized and stored.
    const u64 pn = 3000;
    u8* payload = (u8*)malloc(pn);
    for (u64 i = 0; i < pn; ++i) payload[i] = (u8)(i * 7 + 3);
    for (u64 i = 16; i + 5 < pn; i += 37) {
        payload[i] = 0xE8;
        const i32 rel = (i32)(i * 13) - 20000;
        memcpy(payload + i + 1, &rel, 4);
    }
    u8* stored = (u8*)malloc(pn);
    memcpy(stored, payload, pn);
    encode_calls(stored, pn);
    *payload_out = payload;
    *payload_n = pn;

    Buf code = {};
    write_ifps(&code);
    Buf b0 = {};
    const KV hdr[] = { { "AppName", "Synthetic App", 0 }, { "AppVersion", "9.8.7", 0 }, { "DefaultDirName", "{pf}\\Synth", 0 },
                       { "CompiledCodeText", (const char*)code.p, code.n }, { "NumLanguageEntries", nullptr, 1 },
                       { "NumFileEntries", nullptr, 2 }, { "NumFileLocationEntries", nullptr, 1 },
                       { "NumRegistryEntries", nullptr, 1 }, { "NumRunEntries", nullptr, 1 }, { "CompressMethod", nullptr, 1 },
                       { "PrivilegesRequired", nullptr, 2 }, { "Options", nullptr, 1ull << 1 } };
    write_record(&b0, V->header, unicode, hdr, ARRAY_COUNT(hdr));
    const KV lang[] = { { "Name", "english", 0 }, { "LanguageName", "English", 0 }, { "LanguageID", nullptr, 0x409 },
                        { "LanguageCodePage", nullptr, 1252 } };
    write_record(&b0, V->lists[IL_LANGUAGE], unicode, lang, ARRAY_COUNT(lang));
    const KV f0[] = { { "DestName", "{app}\\bin\\tool.exe", 0 }, { "LocationEntry", nullptr, 0 }, { "Options", nullptr, 1u << 17 } };
    write_record(&b0, V->lists[IL_FILE], unicode, f0, ARRAY_COUNT(f0));
    const KV f1[] = { { "DestName", "{sys}\\copy.dll", 0 }, { "LocationEntry", nullptr, 0 } };
    write_record(&b0, V->lists[IL_FILE], unicode, f1, ARRAY_COUNT(f1));
    const KV reg[] = { { "Subkey", "Software\\Synth", 0 }, { "ValueName", "Path", 0 }, { "ValueData", "{app}", 0 },
                       { "RootKey", nullptr, 0x80000002u }, { "Typ", nullptr, 1 }, { "Options", nullptr, 1u << 3 } };
    write_record(&b0, V->lists[IL_REGISTRY], unicode, reg, ARRAY_COUNT(reg));
    const KV run[] = { { "Name", "{app}\\bin\\tool.exe", 0 }, { "Parameters", "--first", 0 }, { "Wait", nullptr, 1 },
                       { "Options", nullptr, 1u << 2 }, { "ShowCmd", nullptr, 1 } };
    write_record(&b0, V->lists[IL_RUN], unicode, run, ARRAY_COUNT(run));

    Buf b1 = {};
    u8 sha[20];
    bcr_hash(BCR_SHA1, payload, pn, sha);
    const KV loc[] = { { "StartOffset", nullptr, 0 }, { "OriginalSize", nullptr, pn }, { "ChunkCompressedSize", nullptr, pn },
                       { "SHA1Sum", (const char*)sha, 0 }, { "Flags", nullptr, 1u << 4 } };
    write_record(&b1, V->lists[IL_LOCATION], unicode, loc, ARRAY_COUNT(loc));

    Buf out = {};
    // [table 44][id 64][block0][block1][zlb + payload]
    b_zero(&out, 44);
    const u64 off0 = out.n;
    char idb[64] = {};
    snprintf(idb, sizeof(idb), "%s", id);
    b_put(&out, idb, 64);
    write_block(&out, b0.p, b0.n);
    write_block(&out, b1.p, b1.n);
    const u64 off1 = out.n;
    b_put(&out, "zlb\x1a", 4);
    b_put(&out, stored, pn);
    u32 t[8] = { 1, (u32)out.n, 0, 0, 0, (u32)off0, (u32)off1, 0 };
    memcpy(out.p, s_ldr_id, 12);
    memcpy(out.p + 12, t, 28);
    t[7] = crc32_ieee(0, out.p, 40);
    memcpy(out.p + 40, &t[7], 4);
    free(b0.p);
    free(b1.p);
    free(code.p);
    free(stored);
    *size = out.n;
    return out.p;
}

void check_synthetic(const char* id, bool unicode) {
    u64 n = 0, pn = 0;
    u8* payload = nullptr;
    u8* d = build_synthetic(id, unicode, &n, &payload, &pn);
    Arena a;
    if (!arena_init(&a, 1 * GiB)) { free(d); free(payload); return; }
    InnoScript s;
    char err[160];
    const bool ok = inno_parse(d, n, &a, &s, err, sizeof(err));
    CHECKF(ok, "%s: %s", id, err);
    if (ok) {
        CHECKF(s.layouts && s.unicode == unicode && !s.warnings[0], "%s: warnings '%s'", id, s.warnings);
        CHECK(s.list_count[IL_FILE] == 2 && s.list_count[IL_REGISTRY] == 1 && s.loc_count == 1 && s.file_count == 2);
        if (s.layouts) {
            const InnoLayout* H = s.layouts->header;
            CHECK(!strcmp(inno_str(&s, H, s.header, "AppName"), "Synthetic App") &&
                  inno_num(&s, H, s.header, "PrivilegesRequired") == 2 && s.compress == 1);
            char fl[256];
            CHECKF(!strcmp(inno_flags_text(&s, H, s.header, "Options", fl, sizeof(fl)), "createappdir"), "%s: options '%s'", id, fl);
            const InnoLayout* R = s.layouts->lists[IL_RUN];
            CHECK(!strcmp(inno_flags_text(&s, R, s.lists[IL_RUN][0], "Options", fl, sizeof(fl)), "postinstall"));
            const InnoLayout* G = s.layouts->lists[IL_REGISTRY];
            CHECK(!strcmp(inno_flags_text(&s, G, s.lists[IL_REGISTRY][0], "Options", fl, sizeof(fl)), "uninsdeletekey") &&
                  !strcmp(inno_str(&s, G, s.lists[IL_REGISTRY][0], "Subkey"), "Software\\Synth"));
            const InnoLayout* F = s.layouts->lists[IL_FILE];
            CHECK(!strcmp(inno_flags_text(&s, F, s.lists[IL_FILE][0], "Options", fl, sizeof(fl)), "ignoreversion"));
            CHECK(!strcmp(inno_str(&s, s.layouts->lists[IL_LANGUAGE], s.lists[IL_LANGUAGE][0], "LanguageName"), "English"));
            if (!unicode) CHECK(inno_num(&s, s.layouts->lists[IL_LANGUAGE], s.lists[IL_LANGUAGE][0], "LanguageCodePage") == 1252);
        }
        CHECKF(s.proc_count == 1 && !strcmp(s.procs[0], "PGANSWER"), "%s: %u procs", id, s.proc_count);
        // Both file entries share the location; the call filter is undone.
        for (u32 i = 0; i < s.file_count; ++i) {
            const u8* b;
            u64 bn;
            const bool x = inno_file_bytes(&s, i, &a, DEC_DEFAULT_CAP, &b, &bn, err, sizeof(err));
            CHECKF(x && bn == pn && !memcmp(b, payload, pn), "%s: file %u %s", id, i, x ? "differs" : err);
        }
        CHECK(!strcmp(s.files[0].path, "{app}\\bin\\tool.exe") && !strcmp(s.files[1].path, "{sys}\\copy.dll"));
    }
    // Unknown version: locations only, files named by location.
    {
        u8* c = (u8*)malloc(n);
        memcpy(c, d, n);
        const u64 off0 = 44;
        memcpy(c + off0, "Inno Setup Setup Data (4.2.6)", 29);
        InnoScript u;
        CHECK(inno_parse(c, n, &a, &u, err, sizeof(err)) && !u.layouts && u.file_count == 1 && strstr(u.warnings, "unknown") &&
              !strcmp(u.files[0].path, "location_0000.bin"));
        // Corrupt table CRC: rejected.
        c[20] ^= 1;
        CHECK(!inno_parse(c, n, &a, &u, err, sizeof(err)));
        c[20] ^= 1;
        // A flipped byte inside a block: the chunk CRC catches it.
        c[off0 + 64 + 9 + 4 + 10] ^= 0x40;
        CHECK(!inno_parse(c, n, &a, &u, err, sizeof(err)) && strstr(err, "CRC"));
        // Every truncation: no crash.
        for (u64 cut = 0; cut < n; cut += 97) inno_parse(c, cut, &a, &u, err, sizeof(err));
        free(c);
    }
    arena_free(&a);
    free(d);
    free(payload);
}

}  // namespace

TEST(test_inno_synthetic, "Inno Setup: synthetic installers (6.0 Unicode, 5.5 ANSI, unknown version, corruption)") {
    check_synthetic("Inno Setup Setup Data (6.0.0) (u)", true);
    check_synthetic("Inno Setup Setup Data (5.5.7)", false);
    // IFPS reader on garbage: no names, no crash.
    Arena a;
    if (arena_init(&a, 64 * MiB)) {
        u8 junk[200];
        for (u32 i = 0; i < sizeof(junk); ++i) junk[i] = (u8)(i * 31);
        memcpy(junk, "IFPS", 4);
        const char** names;
        CHECK(inno_ifps_procs(junk, sizeof(junk), &a, &names) == 0);
        arena_free(&a);
    }
}

namespace {

// Every member with a file location decodes to the SHA-1 the installer stores for it (call filter included).
void check_sha1(const char* rel) {
    char path[1024];
    if (!(strncmp(rel, "inno/real/", 10) ? mfb_fixture_path(rel, path, sizeof(path)) : corpus_path(rel, path, sizeof(path)))) {
        if (!strncmp(rel, "inno/real/", 10)) printf("  [skip] %s not in %%PEREGRINE_CORPUS%% (third-party installer, not committed)\n", rel);
        return;
    }
    u64 n = 0;
    u8* d = in_read(path, &n);
    if (!d) return;
    Arena a;
    if (arena_init(&a, 8 * GiB)) {
        InnoScript s;
        char err[160];
        const bool ok = inno_parse(d, n, &a, &s, err, sizeof(err));
        CHECKF(ok, "%s: %s", rel, err);
        u32 checked = 0, filtered = 0;
        for (u32 i = 0; ok && i < s.loc_count; ++i) filtered += (s.locs[i].flags & ILF_CALL_OPT) != 0;
        CHECKF(!strstr(rel, "callfilter") || filtered == 1, "%s: %u call-filtered locations", rel, filtered);
        for (u32 i = 0; ok && i < s.file_count; ++i) {
            if (s.files[i].location >= s.loc_count) continue;
            const u8* b;
            u64 bn;
            u8 h[32];
            const InnoLocation& lo = s.locs[s.files[i].location];
            const bool x = inno_file_bytes(&s, i, &a, DEC_DEFAULT_CAP, &b, &bn, err, sizeof(err));
            CHECKF(x && (lo.hash_len == 20 || lo.hash_len == 32) &&
                       bcr_hash(lo.hash_len == 20 ? BCR_SHA1 : BCR_SHA256, b, bn, h) && !memcmp(h, lo.hash, lo.hash_len),
                   "%s: %s hash (%s)", rel, s.files[i].path, x ? "differs" : err);
            ++checked;
        }
        CHECKF(checked > 0, "%s: no files", rel);
        arena_free(&a);
    }
    free(d);
}

}  // namespace

TEST(test_inno_fixtures, "Inno Setup: ISCC 5.5.9 / 5.6.1 / 6.0.5 fixtures vs demo.iss") {
    static const char* f[] = { "inno559_lzma2_solid", "inno559_zip", "inno561_bzip", "inno561_lzma2_solid", "inno561_zip",
                               "inno605_lzma", "inno605_lzma2_solid", "inno605_zip" };
    for (const char* x : f) {
        check_fixture(x);
        char rel[128];
        snprintf(rel, sizeof(rel), "inno/%s.exe", x);
        check_sha1(rel);
    }
    // Calls straddling 64 KiB boundaries (tools/installers/gen_inno_callfilter.ps1).
    check_sha1("inno/inno605_callfilter.exe");
    // Real installers: Inno Setup's own (copies of .toolchains/_dl/innosetup-*.exe in the corpus): ~90-120 files each,
    // solid LZMA2, many call-filtered binaries; 6.7.4 = setup data 6.7.0 (SHA-256, 64-bit block sizes, encryption header).
    check_sha1("inno/real/innosetup-5.5.9-unicode.exe");
    check_sha1("inno/real/innosetup-5.6.1-unicode.exe");
    check_sha1("inno/real/innosetup-6.0.5.exe");
    check_sha1("inno/real/innosetup-6.7.4.exe");
    char p[1024];
    if (corpus_path("inno/real/innosetup-6.7.4.exe", p, sizeof(p))) {
        u64 n = 0;
        u8* d = in_read(p, &n);
        Arena a;
        if (d && arena_init(&a, 8 * GiB)) {
            InnoScript s;
            char err[160];
            const bool ok = inno_parse(d, n, &a, &s, err, sizeof(err));
            CHECKF(ok && s.layouts && s.version == INNO_VER(6, 7, 0) && s.unicode && !s.warnings[0], "6.7.4: %s %s", err, s.warnings);
            if (ok && s.layouts) {
                const InnoLayout* H = s.layouts->header;
                CHECK(!strcmp(inno_str(&s, H, s.header, "AppName"), "Inno Setup") &&
                      !strcmp(inno_str(&s, H, s.header, "AppVersion"), "6.7.4") && s.compress == 4);
                CHECK(s.file_count == 123 && s.list_count[IL_LANGUAGE] == 30 && s.size_exe > 1000000);
                bool event = false;
                for (u32 i = 0; i < s.proc_count; ++i) event |= strstr(s.procs[i], "(event InitializeWizard)") != nullptr;
                CHECK(s.proc_count >= 5 && event);
            }
            arena_free(&a);
        }
        free(d);
    }
}

// ---- fuzz ----

namespace {

u8* seed_synth(u64* size) {
    u8* p;
    u64 pn;
    u8* d = build_synthetic("Inno Setup Setup Data (6.0.0) (u)", true, size, &p, &pn);
    free(p);
    return d;
}

// Recomputes the loader-table and block CRCs of a mutated seed, so mutations reach the record parsers.
void repair_crcs(u8* d, u64 n) {
    if (n < 44 || memcmp(d, s_ldr_id, 12)) return;
    const u32 crc = crc32_ieee(0, d, 40);
    memcpy(d + 40, &crc, 4);
    u32 off0;
    memcpy(&off0, d + 32, 4);
    u64 p = (u64)off0 + 64;
    for (u32 blk = 0; blk < 2 && p + 9 <= n; ++blk) {
        const u32 hc = crc32_ieee(0, d + p + 4, 5);
        memcpy(d + p, &hc, 4);
        u32 stored;
        memcpy(&stored, d + p + 4, 4);
        const u64 end = p + 9 + stored < n ? p + 9 + stored : n;
        for (u64 c = p + 9; c + 5 <= end;) {
            const u64 k = end - c - 4 < 4096 ? end - c - 4 : 4096;
            const u32 cc = crc32_ieee(0, d + c + 4, k);
            memcpy(d + c, &cc, 4);
            c += 4 + k;
        }
        p = end;
    }
}

void run_inno(const u8* d0, u64 n) {
    Arena a;
    if (!arena_init(&a, 4 * GiB)) return;
    u8* d = (u8*)malloc(n ? n : 1);
    if (!d) { arena_free(&a); return; }
    memcpy(d, d0, n);
    repair_crcs(d, n);
    InnoScript s;
    char err[160];
    if (inno_parse(d, n, &a, &s, err, sizeof(err))) {
        for (u32 i = 0; i < s.file_count && i < 64; ++i) {
            const u8* b;
            u64 bn;
            inno_file_bytes(&s, i, &a, 1 << 20, &b, &bn, err, sizeof(err));
        }
        if (s.layouts)
            for (u32 li = 0; li < IL_COUNT; ++li)
                for (u32 k = 0; k < s.list_count[li] && k < 64; ++k) {
                    char fl[256];
                    inno_flags_text(&s, s.layouts->lists[li], s.lists[li][k], "Options", fl, sizeof(fl));
                }
    }
    free(d);
    arena_free(&a);
}

}  // namespace

FUZZ_TARGET(s_fuzz_inno, "Inno Setup (synthetic setup-0 / setup-1)", seed_synth, run_inno);
