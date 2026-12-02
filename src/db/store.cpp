#include "db/store.h"
#include "core/file.h"
#include "db/db.h"
#include <windows.h>
#include <shlobj.h>
#include <atomic>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "shell32")
#pragma comment(lib, "ole32")       // CoTaskMemFree

namespace {
enum StoreDir { STORE_DB, STORE_CACHE };
constexpr u32 STORE_NAME_MAX = 80;          // characters of the file name kept before the hash
}  // namespace

static std::atomic<bool> s_ready;           // central folders are looked at
static std::atomic<bool> s_central;         // and new files go there (the analysis worker reads it)

void store_init(bool central) {
    s_central.store(central);
    s_ready.store(true);
}

void store_reset() {
    s_ready.store(false);
    s_central.store(false);
}

void store_set_central(bool on) { s_central.store(on); }

bool store_file_exists(const char* path8) {
    wchar_t w[1100];
    return wide_from_utf8(w, ARRAY_COUNT(w), path8) && GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES;
}

// The folder without a trailing backslash; `root` = its parent, which may have to be created first.
static bool store_dir(StoreDir kind, wchar_t* out, u32 cap, wchar_t* root, u32 root_cap) {
    const DWORD n = GetEnvironmentVariableW(L"PEREGRINE_DATA_DIR", root, root_cap);
    if (n && n < root_cap)
        return _snwprintf_s(out, cap, _TRUNCATE, L"%s\\%s", root, kind == STORE_DB ? L"db" : L"cache") > 0;
    if (kind == STORE_CACHE) {
        wchar_t tmp[MAX_PATH + 1];
        const DWORD t = GetTempPathW(ARRAY_COUNT(tmp), tmp);         // ends with a backslash
        if (!t || t >= ARRAY_COUNT(tmp)) return false;
        wcscpy_s(root, root_cap, tmp);
        return _snwprintf_s(out, cap, _TRUNCATE, L"%speregrine", tmp) > 0;
    }
    PWSTR local = nullptr;
    const bool ok = SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local)) &&
                    _snwprintf_s(root, root_cap, _TRUNCATE, L"%s\\peregrine", local) > 0 &&
                    _snwprintf_s(out, cap, _TRUNCATE, L"%s\\db", root) > 0;
    CoTaskMemFree(local);
    return ok;
}

// <folder>\<file name>-<hash of the full path><ext>. The hash is part of the on-disk naming: never change it.
static bool central_path(StoreDir kind, const char* path8, const wchar_t* ext, char* out, u32 cap) {
    wchar_t dir[1024], root[1024], in[1500], full[1500], low[1500];
    if (!store_dir(kind, dir, ARRAY_COUNT(dir), root, ARRAY_COUNT(root)) || !wide_from_utf8(in, ARRAY_COUNT(in), path8)) return false;
    const DWORD n = GetFullPathNameW(in, ARRAY_COUNT(full), full, nullptr);
    if (!n || n >= ARRAY_COUNT(full)) return false;
    if (!LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, full, -1, low, ARRAY_COUNT(low), nullptr, nullptr, 0)) return false;
    u64 h = 0xCBF29CE484222325ull;          // FNV-1a over the UTF-16 units
    for (const wchar_t* c = low; *c; ++c) h = (h ^ (u64)*c) * 0x100000001B3ull;
    const wchar_t* slash = wcsrchr(full, L'\\');
    wchar_t path[1300];
    if (_snwprintf_s(path, ARRAY_COUNT(path), _TRUNCATE, L"%s\\%.*s-%016llx%s", dir, (int)STORE_NAME_MAX, slash ? slash + 1 : full,
                     (unsigned long long)h, ext) < 0)
        return false;
    return utf8_from_wide(out, cap, path) != 0;
}

void store_db_path(const char* input, const char* member, char* out, u32 cap) {
    char beside[1500], central[1500];
    db_member_path(input, member, beside, sizeof(beside));
    snprintf(out, cap, "%s", beside);
    if (!s_ready.load() || store_file_exists(beside)) return;
    // Hashed without ".pgdb": the binary's path, or <binary>#<member>.
    char key[1500];
    snprintf(key, sizeof(key), "%.*s", (int)(strlen(beside) - 5), beside);
    if (central_path(STORE_DB, key, L".pgdb", central, sizeof(central)) && strlen(central) < cap &&
        (s_central.load() || store_file_exists(central)))
        snprintf(out, cap, "%s", central);
}

bool store_cache_path(const char* pgdb_path, char* out, u32 cap) {
    return s_ready.load() && s_central.load() && central_path(STORE_CACHE, pgdb_path, L".pgcache", out, cap);
}

void store_make_dir(const wchar_t* path) {
    if (!s_ready.load()) return;
    static const StoreDir kinds[] = { STORE_DB, STORE_CACHE };
    for (StoreDir kind : kinds) {
        wchar_t dir[1024], root[1024];
        if (!store_dir(kind, dir, ARRAY_COUNT(dir), root, ARRAY_COUNT(root))) continue;
        const size_t n = wcslen(dir);
        if (_wcsnicmp(path, dir, n) || path[n] != L'\\') continue;
        CreateDirectoryW(root, nullptr);
        CreateDirectoryW(dir, nullptr);
        return;
    }
}

void store_ini_path(wchar_t* out, u32 cap) {
    wchar_t path[MAX_PATH];
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    wchar_t* slash = wcsrchr(path, L'\\');
    if (slash) wcscpy_s(slash + 1, MAX_PATH - (slash + 1 - path), L"peregrine.ini");
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) {
        PWSTR appdata = nullptr;
        path[0] = 0;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &appdata)))
            _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\peregrine\\peregrine.ini", appdata);
        CoTaskMemFree(appdata);
    }
    wcsncpy_s(out, cap, path, _TRUNCATE);
}

bool store_ini_central() {
    wchar_t path[MAX_PATH];
    store_ini_path(path, ARRAY_COUNT(path));
    MappedFile f;
    if (!path[0] || !file_map(&f, path)) return true;
    static const char key[] = "\nCentralStore=";
    constexpr u64 n = sizeof(key) - 1;
    bool on = true;
    for (u64 i = 0; i + n < f.size; ++i)
        if (f.data[i] == '\n' && !memcmp(f.data + i, key, n)) {
            on = f.data[i + n] != '0';
            break;
        }
    file_unmap(&f);
    return on;
}
