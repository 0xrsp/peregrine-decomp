// Finding an image's PDB from its CodeView RSDS record (GUID, age, PDB path): next to the image, the embedded path,
// then the local directories of _NT_ALT_SYMBOL_PATH / _NT_SYMBOL_PATH. Symbol-server URLs are skipped (network
// lookups are Later, DESIGN.md §1.3); their local cache directories use the symbol-store layout.
#include "dbg/pdb/pdb.h"
#include "fmt/image.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

void pdb_guid_age_string(const u8 guid[16], u32 age, char* out, u32 cap) {
    u32 d1;
    u16 d2, d3;
    memcpy(&d1, guid, 4);
    memcpy(&d2, guid + 4, 2);
    memcpy(&d3, guid + 6, 2);
    snprintf(out, cap, "%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X", d1, d2, d3, guid[8], guid[9], guid[10],
             guid[11], guid[12], guid[13], guid[14], guid[15], age);
}

namespace {
struct Search {
    const DebugInfo* dbg;
    const char* name;           // PDB file name (no directory)
    char guid_age[48];
    wchar_t* out;
    u32 out_cap;
};
}

static bool is_unsafe_path(const char* p) {
    if (!p || !p[0]) return true;
    const bool s0 = p[0] == '\\' || p[0] == '/';
    const bool s1 = p[1] == '\\' || p[1] == '/';
    if (s0 && (s1 || p[1] == '?')) return true;        // UNC (\\host\share, //host/share) and device/NT paths (\\.\, \\?\, \??\)
    for (const char* c = p; *c; ++c) {
        if (*c != ':') continue;
        if (c != p + 1) return true;                    // reject alternate data streams / embedded colons
        const bool alpha = (p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z');
        if (!alpha || (p[2] != '\\' && p[2] != '/')) return true;
    }
    return false;
}

// Candidate path (UTF-8): exists and matches GUID + age (info stream age, or the DBI age some linkers bump).
static bool try_path(Search* s, const char* path) {
    if (is_unsafe_path(path)) return false;
    wchar_t w[MAX_PATH * 4];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path)) return false;
    const DWORD attr = GetFileAttributesW(w);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) return false;
    u8 guid[16];
    u32 age = 0, dbi_age = 0;
    if (!pdb_read_identity(w, guid, &age, &dbi_age)) return false;
    if (memcmp(guid, s->dbg->guid, 16) || (age != s->dbg->age && dbi_age != s->dbg->age)) return false;
    const size_t n = wcslen(w);
    if (n + 1 > s->out_cap) return false;
    memcpy(s->out, w, (n + 1) * sizeof(wchar_t));
    return true;
}

static bool try_dir(Search* s, const char* dir, size_t dir_len, bool store_only) {
    char path[MAX_PATH * 4];
    while (dir_len && (dir[dir_len - 1] == '\\' || dir[dir_len - 1] == '/')) --dir_len;
    if (!dir_len || dir_len > MAX_PATH * 2) return false;
    if (!store_only) {
        snprintf(path, sizeof(path), "%.*s\\%s", (int)dir_len, dir, s->name);
        if (try_path(s, path)) return true;
    }
    snprintf(path, sizeof(path), "%.*s\\%s\\%s\\%s", (int)dir_len, dir, s->name, s->guid_age, s->name);
    return try_path(s, path);
}

static bool is_url(const char* p, size_t n) {
    return (n >= 7 && !_strnicmp(p, "http://", 7)) || (n >= 8 && !_strnicmp(p, "https://", 8));
}

// One _NT_SYMBOL_PATH element: "srv*cache*url", "symsrv*dll*cache*url", "cache*dir" or a plain directory.
static bool try_element(Search* s, const char* e, size_t n) {
    while (n && (*e == ' ' || *e == '"')) { ++e; --n; }
    while (n && (e[n - 1] == ' ' || e[n - 1] == '"')) --n;
    if (!n) return false;
    const char* star = (const char*)memchr(e, '*', n);
    if (!star) return try_dir(s, e, n, false);
    const size_t head = (size_t)(star - e);
    const bool srv = head == 3 && !_strnicmp(e, "srv", 3);
    const bool symsrv = head == 6 && !_strnicmp(e, "symsrv", 6);
    const bool cache = head == 5 && !_strnicmp(e, "cache", 5);
    if (!srv && !symsrv && !cache) return false;
    const char* p = star + 1;
    const char* end = e + n;
    bool first = true;
    while (p < end) {
        const char* q = (const char*)memchr(p, '*', (size_t)(end - p));
        if (!q) q = end;
        const size_t len = (size_t)(q - p);
        const bool dll = symsrv && first;        // symsrv*symsrv.dll*...: the first part names the DLL
        first = false;
        if (len && !dll && !is_url(p, len) && try_dir(s, p, len, true)) return true;
        p = q + 1;
    }
    return false;
}

bool pdb_find_in(const DebugInfo* dbg, const char* image_path, const char* symbol_path, wchar_t* out, u32 out_cap) {
    if (!dbg || !dbg->present || !dbg->pdb_path[0]) return false;
    Search s = {};
    s.dbg = dbg;
    s.out = out;
    s.out_cap = out_cap;
    const char* slash = dbg->pdb_path;
    for (const char* c = dbg->pdb_path; *c; ++c)
        if (*c == '\\' || *c == '/') slash = c + 1;
    s.name = slash;
    if (!s.name[0] || !strcmp(s.name, ".") || strstr(s.name, "..") || strchr(s.name, ':')) return false;
    pdb_guid_age_string(dbg->guid, dbg->age, s.guid_age, sizeof(s.guid_age));

    if (image_path && image_path[0]) {                   // next to the image
        const char* dir_end = nullptr;
        for (const char* c = image_path; *c; ++c)
            if (*c == '\\' || *c == '/') dir_end = c;
        if (dir_end && try_dir(&s, image_path, (size_t)(dir_end - image_path), false)) return true;
        if (!dir_end && try_dir(&s, ".", 1, false)) return true;
    }
    if (try_path(&s, dbg->pdb_path)) return true;        // embedded path
    if (symbol_path) {
        const char* p = symbol_path;
        while (*p) {
            const char* q = strchr(p, ';');
            const size_t n = q ? (size_t)(q - p) : strlen(p);
            if (try_element(&s, p, n)) return true;
            if (!q) break;
            p = q + 1;
        }
    }
    return false;
}

bool pdb_find(const DebugInfo* dbg, const char* image_path, wchar_t* out, u32 out_cap) {
    static const wchar_t* const vars[] = { L"_NT_ALT_SYMBOL_PATH", L"_NT_SYMBOL_PATH" };
    char sym[8192];
    u32 n = 0;
    sym[0] = 0;
    for (const wchar_t* v : vars) {
        wchar_t w[4096];
        const DWORD len = GetEnvironmentVariableW(v, w, ARRAY_COUNT(w));
        if (!len || len >= ARRAY_COUNT(w)) continue;
        char u[8192];
        const u32 ulen = utf8_from_wide(u, sizeof(u), w);
        if (!ulen || n + ulen + 2 >= sizeof(sym)) continue;
        if (n) sym[n++] = ';';
        memcpy(sym + n, u, ulen + 1);
        n += ulen;
    }
    return pdb_find_in(dbg, image_path, n ? sym : nullptr, out, out_cap);
}
