#include "db/project.h"
#include "core/file.h"
#include "core/json.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr u32 NOT_FOUND = 0xFFFFFFFFu;

bool project_init(Project* pr, const char* path) {
    *pr = {};
    strncpy_s(pr->path, path, _TRUNCATE);
    return strpool_init(&pr->pool);
}

void project_free(Project* pr) {
    strpool_free(&pr->pool);
    vec_free(&pr->programs);
    *pr = {};
}

bool is_project_file(const char* path) {
    const size_t n = strlen(path);
    return n > 7 && !_stricmp(path + n - 7, ".pgproj");
}

static u32 dir_len(const char* path) {
    u32 n = 0;
    for (u32 i = 0; path[i]; ++i)
        if (path[i] == '\\' || path[i] == '/') n = i + 1;
    return n;
}

static const char* base_name(const char* path) {
    return path + dir_len(path);
}

static bool is_absolute(const char* p) {
    return (p[0] && p[1] == ':') || p[0] == '\\' || p[0] == '/';
}

// Absolute form of `rel`, relative to the project directory.
static void resolve(const Project* pr, const char* rel, char* out, u32 cap) {
    if (is_absolute(rel)) {
        strncpy_s(out, cap, rel, _TRUNCATE);
        return;
    }
    snprintf(out, cap, "%.*s%s", (int)dir_len(pr->path), pr->path, rel);
}

static void full_path(const char* in, char* out, u32 cap) {
    wchar_t w[1024], full[1024];
    wide_from_utf8(w, ARRAY_COUNT(w), in);
    if (!GetFullPathNameW(w, ARRAY_COUNT(full), full, nullptr)) {
        strncpy_s(out, cap, in, _TRUNCATE);
        return;
    }
    utf8_from_wide(out, cap, full);
}

// Stored form: relative to the project directory when the file is inside it.
static void relativize(const Project* pr, const char* abs, char* out, u32 cap) {
    char proj[1024];
    full_path(pr->path, proj, sizeof(proj));
    const u32 n = dir_len(proj);
    if (n && !_strnicmp(abs, proj, n)) strncpy_s(out, cap, abs + n, _TRUNCATE);
    else strncpy_s(out, cap, abs, _TRUNCATE);
}

void project_program_path(const Project* pr, u32 index, char* out, u32 cap) {
    resolve(pr, strpool_get(&pr->pool, pr->programs.data[index].path), out, cap);
}

void project_db_path(const Project* pr, u32 index, char* out, u32 cap) {
    resolve(pr, strpool_get(&pr->pool, pr->programs.data[index].db), out, cap);
}

u32 project_find(const Project* pr, const char* key) {
    for (u32 i = 0; i < pr->programs.count; ++i) {
        const ProjectProgram& p = pr->programs.data[i];
        if (!_stricmp(strpool_get(&pr->pool, p.name), key) || !_stricmp(strpool_get(&pr->pool, p.path), key)) return i;
    }
    char* end = nullptr;
    const unsigned long idx = strtoul(key, &end, 10);
    if (end && end != key && !*end && idx < pr->programs.count) return (u32)idx;
    return NOT_FOUND;
}

u32 project_add(Project* pr, const char* program_path, u32* existing) {
    char abs[1024], rel[1024], db[1100];
    full_path(program_path, abs, sizeof(abs));
    relativize(pr, abs, rel, sizeof(rel));
    for (u32 i = 0; i < pr->programs.count; ++i) {
        char other[1024];
        project_program_path(pr, i, other, sizeof(other));
        char other_abs[1024];
        full_path(other, other_abs, sizeof(other_abs));
        if (!_stricmp(other_abs, abs)) {
            if (existing) *existing = i;
            return NOT_FOUND;
        }
    }
    snprintf(db, sizeof(db), "%s.pgdb", rel);
    ProjectProgram* p = vec_push(&pr->programs);
    if (!p) return NOT_FOUND;
    p->name = strpool_add(&pr->pool, base_name(abs));
    p->path = strpool_add(&pr->pool, rel);
    p->db = strpool_add(&pr->pool, db);
    return pr->programs.count - 1;
}

bool project_remove(Project* pr, u32 index) {
    if (index >= pr->programs.count) return false;
    memmove(pr->programs.data + index, pr->programs.data + index + 1,
            (size_t)(pr->programs.count - index - 1) * sizeof(ProjectProgram));
    --pr->programs.count;
    return true;
}

bool project_load(Project* pr, const char* path, char* err, u32 err_cap) {
    if (!project_init(pr, path)) {
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    wchar_t w[1024];
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    MappedFile f;
    if (!file_map(&f, w)) {
        snprintf(err, err_cap, "can't open %s", path);
        return false;
    }
    JsonDoc d = {};
    bool ok = f.size < (64u << 20) && json_parse(&d, (const char*)f.data, (u32)f.size);
    if (!ok) snprintf(err, err_cap, "%s: %s", path, d.err[0] ? d.err : "too large");
    file_unmap(&f);
    if (ok && strcmp(json_str(&d, json_get(&d, 0, "format")), "peregrine-project")) {
        snprintf(err, err_cap, "%s: not a peregrine project", path);
        ok = false;
    }
    const u32 progs = ok ? json_get(&d, 0, "programs") : JSON_NONE;
    if (ok && json_kind(&d, progs) != JSON_ARRAY) {
        snprintf(err, err_cap, "%s: no program list", path);
        ok = false;
    }
    for (u32 c = ok ? d.nodes.data[progs].first : JSON_NONE; c != JSON_NONE; c = d.nodes.data[c].next) {
        const char* ppath = json_str(&d, json_get(&d, c, "path"));
        if (!ppath[0]) continue;
        const char* name = json_str(&d, json_get(&d, c, "name"));
        const char* db = json_str(&d, json_get(&d, c, "db"));
        char dbbuf[1100];
        if (!db[0]) { snprintf(dbbuf, sizeof(dbbuf), "%s.pgdb", ppath); db = dbbuf; }
        ProjectProgram* p = vec_push(&pr->programs);
        if (!p) break;
        p->name = strpool_add(&pr->pool, name[0] ? name : base_name(ppath));
        p->path = strpool_add(&pr->pool, ppath);
        p->db = strpool_add(&pr->pool, db);
    }
    json_free(&d);
    if (!ok) project_free(pr);
    return ok;
}

bool project_save(const Project* pr, char* err, u32 err_cap) {
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    jw_obj_begin(&w);
    jw_key(&w, "format");
    jw_str(&w, "peregrine-project");
    jw_key(&w, "version");
    jw_u64(&w, 1);
    jw_key(&w, "programs");
    jw_arr_begin(&w);
    for (u32 i = 0; i < pr->programs.count; ++i) {
        const ProjectProgram& p = pr->programs.data[i];
        jw_obj_begin(&w);
        jw_key(&w, "name");
        jw_str(&w, strpool_get(&pr->pool, p.name));
        jw_key(&w, "path");
        jw_str(&w, strpool_get(&pr->pool, p.path));
        jw_key(&w, "db");
        jw_str(&w, strpool_get(&pr->pool, p.db));
        jw_obj_end(&w);
    }
    jw_arr_end(&w);
    jw_obj_end(&w);
    buf_append(&out, "\n", 1);

    wchar_t wpath[1024], wtmp[1040];
    wide_from_utf8(wpath, ARRAY_COUNT(wpath), pr->path);
    _snwprintf_s(wtmp, ARRAY_COUNT(wtmp), _TRUNCATE, L"%s.tmp", wpath);
    bool ok = out.data != nullptr;
    if (ok) {
        HANDLE h = CreateFileW(wtmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD written = 0;
        ok = h != INVALID_HANDLE_VALUE && WriteFile(h, out.data, out.count, &written, nullptr) && written == out.count;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        ok = ok && MoveFileExW(wtmp, wpath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        if (!ok) DeleteFileW(wtmp);
    }
    vec_free(&out);
    if (!ok) snprintf(err, err_cap, "can't write %s", pr->path);
    return ok;
}
