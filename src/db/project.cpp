#include "db/project.h"
#include "analysis/dynimport.h"
#include "core/file.h"
#include "core/json.h"
#include "db/an_cache.h"
#include "db/db.h"
#include "db/store.h"
#include "db/workspace.h"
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

static bool is_unsafe_path(const char* p) {
    if (!p) return false;
    if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/')) return true;
    if ((p[0] == '\\' || p[0] == '/') && p[1] == '?' && p[2] == '?' && (p[3] == '\\' || p[3] == '/')) return true;
    return false;
}

static bool is_pgdb_path(const char* path) {
    const size_t n = strlen(path);
    return n > 5 && !_stricmp(path + n - 5, ".pgdb");
}

static bool is_absolute(const char* p) {
    return (p[0] && p[1] == ':') || p[0] == '\\' || p[0] == '/';
}

// Absolute form of `rel`, relative to the project directory.
static void resolve(const Project* pr, const char* rel, char* out, u32 cap) {
    if (!cap) return;
    if (is_unsafe_path(rel)) {
        out[0] = 0;
        return;
    }
    if (is_absolute(rel)) {
        strncpy_s(out, cap, rel, _TRUNCATE);
        return;
    }
    snprintf(out, cap, "%.*s%s", (int)dir_len(pr->path), pr->path, rel);
}

// True when `rel` canonicalizes (via GetFullPathNameW) strictly inside the project file's directory.
static bool resolves_in_project_dir(const Project* pr, const char* rel) {
    if (!rel || !rel[0] || is_unsafe_path(rel)) return false;
    wchar_t wproj[1024], wproj_full[1024];
    if (!wide_from_utf8(wproj, ARRAY_COUNT(wproj), pr->path)) return false;
    const DWORD pn = GetFullPathNameW(wproj, ARRAY_COUNT(wproj_full), wproj_full, nullptr);
    if (!pn || pn >= ARRAY_COUNT(wproj_full)) return false;
    u32 dlen = 0;
    for (u32 i = 0; wproj_full[i]; ++i)
        if (wproj_full[i] == L'\\' || wproj_full[i] == L'/') dlen = i + 1;
    if (!dlen) return false;
    char resolved[1024];
    resolve(pr, rel, resolved, sizeof(resolved));
    if (!resolved[0]) return false;
    wchar_t wrel[1024], wrel_full[1024];
    if (!wide_from_utf8(wrel, ARRAY_COUNT(wrel), resolved)) return false;
    const DWORD rn = GetFullPathNameW(wrel, ARRAY_COUNT(wrel_full), wrel_full, nullptr);
    if (!rn || rn >= ARRAY_COUNT(wrel_full)) return false;
    if ((wrel_full[0] == L'\\' || wrel_full[0] == L'/') && (wrel_full[1] == L'\\' || wrel_full[1] == L'/')) return false;
    return rn > dlen && !_wcsnicmp(wrel_full, wproj_full, dlen);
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

// The default name ("<path>.pgdb") means wherever the storage option keeps the program's database (db/store.h); any
// other one is a file of its own.
void project_db_path(const Project* pr, u32 index, char* out, u32 cap) {
    const ProjectProgram& p = pr->programs.data[index];
    char def[1100], bin[1024];
    const char* ppath = strpool_get(&pr->pool, p.path);
    const char* pdb = strpool_get(&pr->pool, p.db);
    db_member_path(ppath, project_member(pr, index), def, sizeof(def));
    if (!_stricmp(def, pdb)) {
        project_program_path(pr, index, bin, sizeof(bin));
        if (!bin[0]) {
            if (cap) out[0] = 0;
            return;
        }
        store_db_path(bin, project_member(pr, index), out, cap);
        return;
    }
    if (is_unsafe_path(pdb) || !is_pgdb_path(pdb) || !resolves_in_project_dir(pr, pdb)) {
        if (cap) out[0] = 0;
        return;
    }
    resolve(pr, pdb, out, cap);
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

u32 project_add(Project* pr, const char* program_path, u32* existing, const char* member) {
    char abs[1024], rel[1024], db[1100];
    if (!member) member = "";
    full_path(program_path, abs, sizeof(abs));
    relativize(pr, abs, rel, sizeof(rel));
    for (u32 i = 0; i < pr->programs.count; ++i) {
        char other[1024];
        project_program_path(pr, i, other, sizeof(other));
        char other_abs[1024];
        full_path(other, other_abs, sizeof(other_abs));
        if (!_stricmp(other_abs, abs) && !strcmp(project_member(pr, i), member)) {
            if (existing) *existing = i;
            return NOT_FOUND;
        }
    }
    db_member_path(rel, member, db, sizeof(db));
    char name[1100];
    if (member[0]) snprintf(name, sizeof(name), "%s(%s)", base_name(abs), member);
    else snprintf(name, sizeof(name), "%s", base_name(abs));
    ProjectProgram* p = vec_push(&pr->programs);
    if (!p) return NOT_FOUND;
    p->name = strpool_add(&pr->pool, name);
    p->path = strpool_add(&pr->pool, rel);
    p->db = strpool_add(&pr->pool, db);
    p->member = strpool_add(&pr->pool, member);
    return pr->programs.count - 1;
}

// An executable image (PE / TE / ELF / Mach-O) by its first bytes: what folders and patterns pick up.
static bool is_program_file(const wchar_t* path) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    u8 head[64] = {};
    DWORD got = 0;
    const bool ok = ReadFile(h, head, sizeof(head), &got, nullptr) != 0;
    CloseHandle(h);
    if (!ok) return false;
    const Format f = image_detect(head, got);
    return f == FMT_PE || f == FMT_TE || f == FMT_ELF || f == FMT_MACHO;
}

u32 project_add_spec(Project* pr, const char* spec, u32* listed, char* err, u32 err_cap) {
    if (err_cap) err[0] = 0;
    if (listed) *listed = 0;
    wchar_t w[1024];
    wide_from_utf8(w, ARRAY_COUNT(w), spec);
    const DWORD attr = GetFileAttributesW(w);
    const bool pattern = wcschr(w, L'*') || wcschr(w, L'?');
    auto add_one = [&](const char* path) -> u32 {
        u32 existing = NOT_FOUND;
        const u32 k = project_add(pr, path, &existing);
        if (k != NOT_FOUND) return 1;
        if (existing != NOT_FOUND && listed) ++*listed;
        return 0;
    };
    if (!pattern && attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) return add_one(spec);
    if (!pattern && attr == INVALID_FILE_ATTRIBUTES) {
        if (err_cap) snprintf(err, err_cap, "%s: no such file or folder", spec);
        return 0;
    }
    // A folder: everything in it; a pattern: its matches. Sorted by name so projects list programs stably.
    wchar_t dir[1024], find[1040];
    wcsncpy_s(dir, w, _TRUNCATE);
    if (pattern) {
        wchar_t* slash = wcsrchr(dir, L'\\');
        wchar_t* fwd = wcsrchr(dir, L'/');
        if (fwd > slash) slash = fwd;
        if (slash) slash[1] = 0;
        else dir[0] = 0;
        wcsncpy_s(find, w, _TRUNCATE);
    } else {
        const size_t n = wcslen(dir);
        if (n && dir[n - 1] != L'\\' && dir[n - 1] != L'/') wcscat_s(dir, L"\\");
        _snwprintf_s(find, ARRAY_COUNT(find), _TRUNCATE, L"%s*", dir);
    }
    Vec<char> names = {};          // NUL-separated UTF-8 file names
    Vec<u32> offs = {};
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileExW(find, FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            wchar_t full[1300];
            _snwprintf_s(full, ARRAY_COUNT(full), _TRUNCATE, L"%s%s", dir, fd.cFileName);
            if (!is_program_file(full)) continue;
            char u8[1300];
            utf8_from_wide(u8, sizeof(u8), full);
            vec_push(&offs, names.count);
            buf_append(&names, u8, (u32)strlen(u8) + 1);
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    if (offs.count > 1)
        qsort_s(offs.data, offs.count, sizeof(u32), [](void* ctx, const void* x, const void* y) {
            const char* base = (const char*)ctx;
            return _stricmp(base + *(const u32*)x, base + *(const u32*)y);
        }, names.data);
    u32 added = 0;
    for (u32 i = 0; i < offs.count; ++i) added += add_one(names.data + offs.data[i]);
    if (!offs.count && err_cap) snprintf(err, err_cap, "%s: no PE / ELF / Mach-O binaries found", spec);
    vec_free(&names);
    vec_free(&offs);
    return added;
}

u32 project_add_dependencies(Project* pr, u32 index, u32 max, char* err, u32 err_cap) {
    if (err_cap) err[0] = 0;
    u32 added = 0;
    // Breadth first: programs[index], then everything added after it.
    Vec<u32> queue = {};
    vec_push(&queue, index);
    for (u32 q = 0; q < queue.count && added < max; ++q) {
        const u32 pi = queue.data[q];
        if (pi >= pr->programs.count) continue;
        char path[1024];
        project_program_path(pr, pi, path, sizeof(path));
        wchar_t w[1024];
        wide_from_utf8(w, ARRAY_COUNT(w), path);
        LoadOptions lo = {};
        lo.member = project_member(pr, pi)[0] ? project_member(pr, pi) : nullptr;
        lo.no_debug_info = true;
        Program p;
        char perr[256];
        if (!program_open(&p, w, perr, sizeof(perr), &lo)) {
            if (err_cap && !err[0]) snprintf(err, err_cap, "%s: %s", path, perr);
            continue;
        }
        auto try_dep = [&](const char* dep_lib, bool default_dll_ext) {
            if (!dep_lib || !dep_lib[0] || added >= max) return;
            const char* leaf = base_name(dep_lib);
            if (!leaf[0]) return;
            const bool add_dll = default_dll_ext && !strchr(leaf, '.') &&
                                 (p.img.format == FMT_PE || p.img.format == FMT_TE);
            // Next to the binary, by the library's file name (install names / paths keep only the leaf).
            char cand[1300];
            snprintf(cand, sizeof(cand), "%.*s%s%s", (int)dir_len(path), path, leaf, add_dll ? ".dll" : "");
            wchar_t wc[1300];
            wide_from_utf8(wc, ARRAY_COUNT(wc), cand);
            const DWORD attr = GetFileAttributesW(wc);
            if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) return;
            u32 existing = NOT_FOUND;
            const u32 k = project_add(pr, cand, &existing);
            if (k == NOT_FOUND) return;
            ++added;
            vec_push(&queue, k);
        };
        const char* deps[256];
        const u32 n = image_dependencies(&p.img, deps, ARRAY_COUNT(deps));
        for (u32 d = 0; d < n && added < max; ++d) try_dep(deps[d], false);
        // Also discover run-time library dependencies from Analysis.dynimports (`DI_MODULE` / `d.lib`).
        if (added < max && (p.img.arch == ARCH_X64 || p.img.arch == ARCH_X86)) {
            char dbp[1024];
            project_db_path(pr, pi, dbp, sizeof(dbp));
            Analysis an = {};
            if (analysis_run_cached(&p, &an, nullptr, nullptr, dbp[0] ? dbp : nullptr)) {
                const char* seen[256];
                u32 nseen = 0;
                for (u32 i = 0; i < an.dynimport_count && added < max; ++i) {
                    const char* dlib = an.dynimports[i].lib;
                    if (!dlib || !dlib[0]) continue;
                    bool dup = false;
                    for (u32 s = 0; s < nseen && !dup; ++s) dup = !_stricmp(seen[s], dlib);
                    if (dup) continue;
                    if (nseen < ARRAY_COUNT(seen)) seen[nseen++] = dlib;
                    for (const char* cur = dlib; *cur && added < max;) {
                        const char* sep = strstr(cur, " | ");
                        char part[300];
                        const size_t len = sep ? (size_t)(sep - cur) : strlen(cur);
                        if (len > 0 && len < sizeof(part)) {
                            memcpy(part, cur, len);
                            part[len] = 0;
                            if (strcmp(part, "(process)") != 0) try_dep(part, true);
                        }
                        if (!sep) break;
                        cur = sep + 3;
                    }
                }
                analysis_free(&an);
            }
        }
        program_close(&p);
    }
    vec_free(&queue);
    return added;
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
        if (is_unsafe_path(ppath)) {
            snprintf(err, err_cap, "%s: unsafe program path", path);
            ok = false;
            break;
        }
        const char* name = json_str(&d, json_get(&d, c, "name"));
        const char* db = json_str(&d, json_get(&d, c, "db"));
        const char* member = json_str(&d, json_get(&d, c, "member"));
        char dbbuf[1100];
        db_member_path(ppath, member, dbbuf, sizeof(dbbuf));
        if (!db[0]) {
            db = dbbuf;
        } else if (is_unsafe_path(db) || !is_pgdb_path(db) ||
                   (_stricmp(db, dbbuf) != 0 && !resolves_in_project_dir(pr, db))) {
            snprintf(err, err_cap, "%s: unsafe database path", path);
            ok = false;
            break;
        }
        ProjectProgram* p = vec_push(&pr->programs);
        if (!p) break;
        p->name = strpool_add(&pr->pool, name[0] ? name : base_name(ppath));
        p->path = strpool_add(&pr->pool, ppath);
        p->db = strpool_add(&pr->pool, db);
        p->member = strpool_add(&pr->pool, member);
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
        if (p.member) {
            jw_key(&w, "member");
            jw_str(&w, strpool_get(&pr->pool, p.member));
        }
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
