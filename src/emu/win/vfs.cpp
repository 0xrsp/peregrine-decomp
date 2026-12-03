// Virtual file system of the Windows sandbox (vfs.h): an in-memory tree of nodes in one flat table, child lookup
// through a hash of (parent, upper-cased name), host-backed files / folders that are only ever read (lazily), and a
// change log of everything the guest created, wrote, renamed or deleted.
#include "emu/win/vfs.h"
#include "core/hashmap.h"
#include "core/vec.h"
#include "db/db.h"
#include "emu/win/sys.h"
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

constexpr u32 MAX_NODES = 1u << 20;
constexpr u32 MAX_NAMES = 16u << 20;            // 32 MiB of UTF-16 node names
constexpr u32 MAX_HOST_CHILDREN = 20000;
constexpr u64 MAX_FILE = 1ull << 31;            // 2 GiB per file
constexpr u32 MAX_DEPTH = 64;
constexpr u64 DEFAULT_LIMIT = 1ull << 30;

struct VfsNode {
    u32 parent, child, next;        // tree links (0 = none)
    u32 name_off, name_len;         // WinVfs.names
    u8 is_dir;
    u8 read_only;
    u8 deleted;
    u8 change;                      // WinVfsChange
    u8 host_listed;                 // host folder already listed
    u8 loaded;                      // host file contents read
    u8 in_log;
    u8 host_filter;                 // System32 exposure filter (allowlisted extensions / subdirectories)
    u32 attributes;
    u64 ctime, atime, mtime, chtime;
    u8* data;
    u64 size, cap;
    wchar_t* host;                  // host path backing this node (heap), null if none
};

wchar_t upcase(wchar_t c) { return c >= 'a' && c <= 'z' ? (wchar_t)(c - 32) : c; }

bool name_eq(const wchar_t* a, u32 alen, const wchar_t* b, u32 blen) {
    if (alen != blen) return false;
    for (u32 i = 0; i < alen; ++i)
        if (upcase(a[i]) != upcase(b[i])) return false;
    return true;
}

bool prefix_ci(const wchar_t* s, u32 len, const wchar_t* pre) {
    const u32 n = (u32)wcslen(pre);
    if (len < n) return false;
    for (u32 i = 0; i < n; ++i)
        if (upcase(s[i]) != upcase(pre[i])) return false;
    return true;
}

u64 child_key(u32 parent, const wchar_t* name, u32 len) {
    wchar_t buf[257];
    u32 n = len < 255 ? len : 255;
    buf[0] = (wchar_t)parent;
    buf[1] = (wchar_t)(parent >> 16);
    for (u32 i = 0; i < n; ++i) buf[i + 2] = upcase(name[i]);
    return hash64(buf, (u64)(n + 2) * 2);
}

}  // namespace

struct WinVfs {
    Vec<VfsNode> nodes;             // [0] unused, [1] = root
    Vec<wchar_t> names;
    HashMap kids;                   // child_key -> node
    Vec<u32> log;                   // changed nodes, in order of first change
    u64 now;
    u64 bytes, limit;
};

namespace {

VfsNode* node_at(WinVfs* v, u32 id) { return id && id < v->nodes.count ? &v->nodes.data[id] : nullptr; }
const VfsNode* node_at(const WinVfs* v, u32 id) { return id && id < v->nodes.count ? &v->nodes.data[id] : nullptr; }
const wchar_t* node_name(const WinVfs* v, const VfsNode* n) { return v->names.data + n->name_off; }

void mark(WinVfs* v, u32 id, u8 change) {
    VfsNode* n = node_at(v, id);
    if (!n) return;
    n->change |= change;
    if (!n->in_log) {
        n->in_log = 1;
        vec_push(&v->log, id);
    }
}

bool add_name(WinVfs* v, const wchar_t* name, u32 len, u32* off_out) {
    if (len > 255 || v->names.count >= MAX_NAMES || len + 1 > MAX_NAMES - v->names.count) return false;
    const u32 off = v->names.count;
    if (!vec_reserve(&v->names, off + len + 1)) return false;
    if (len) memcpy(v->names.data + off, name, len * sizeof(wchar_t));
    v->names.data[off + len] = 0;
    v->names.count = off + len + 1;
    *off_out = off;
    return true;
}

u32 new_node(WinVfs* v, u32 parent, const wchar_t* name, u32 len, bool dir) {
    if (v->nodes.count >= MAX_NODES || len > 255) return 0;
    u32 off;
    if (!add_name(v, name, len, &off)) return 0;
    VfsNode* n = vec_push(&v->nodes);
    if (!n) {
        v->names.count = off;
        return 0;
    }
    const u32 id = v->nodes.count - 1;
    n->parent = parent;
    n->name_off = off;
    n->name_len = len;
    n->is_dir = dir;
    n->attributes = dir ? WIN_FILE_ATTRIBUTE_DIRECTORY : WIN_FILE_ATTRIBUTE_ARCHIVE;
    n->ctime = n->atime = n->mtime = n->chtime = v->now;
    if (parent) {
        VfsNode* p = node_at(v, parent);
        n = node_at(v, id);
        n->next = p->child;
        p->child = id;
        hm_put(&v->kids, child_key(parent, name, len), id);
    }
    return id;
}

void unlink_node(WinVfs* v, u32 id) {
    VfsNode* n = node_at(v, id);
    if (!n || !n->parent) return;
    VfsNode* p = node_at(v, n->parent);
    if (p->child == id) {
        p->child = n->next;
    } else {
        for (u32 c = p->child; c; c = v->nodes.data[c].next)
            if (v->nodes.data[c].next == id) {
                v->nodes.data[c].next = n->next;
                break;
            }
    }
    const u64 k = child_key(n->parent, node_name(v, n), n->name_len);
    u32 cur;
    if (hm_get(&v->kids, k, &cur) && cur == id) hm_remove(&v->kids, k);
    n->next = 0;
    n->parent = 0;
}

void list_host_dir(WinVfs* v, u32 dir);

u32 find_child(WinVfs* v, u32 parent, const wchar_t* name, u32 len) {
    VfsNode* p = node_at(v, parent);
    if (!p || !p->is_dir) return 0;
    if (p->host && !p->host_listed) list_host_dir(v, parent);
    u32 id;
    if (hm_get(&v->kids, child_key(parent, name, len), &id)) {
        const VfsNode* n = node_at(v, id);
        if (n && n->parent == parent && name_eq(node_name(v, n), n->name_len, name, len)) return id;
    }
    // hash collision (or names longer than the key covers): walk the list
    for (u32 c = node_at(v, parent)->child; c; c = v->nodes.data[c].next) {
        const VfsNode* n = &v->nodes.data[c];
        if (name_eq(node_name(v, n), n->name_len, name, len)) return c;
    }
    return 0;
}

wchar_t* wdup(const wchar_t* s) {
    const size_t n = wcslen(s);
    wchar_t* d = (wchar_t*)malloc((n + 1) * sizeof(wchar_t));
    if (d) memcpy(d, s, (n + 1) * sizeof(wchar_t));
    return d;
}

bool is_ascii_alpha(wchar_t c) { return (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z'); }

bool allow_sys_dir(const wchar_t* name, u32 len) {
    static const wchar_t* const dirs[] = { L"downlevel", L"wbem", L"en" };
    for (const wchar_t* d : dirs)
        if (name_eq(name, len, d, (u32)wcslen(d))) return true;
    // Locale resource subdirectories (e.g. en-US, de-DE, ja-JP)
    if (len == 5 && is_ascii_alpha(name[0]) && is_ascii_alpha(name[1]) && name[2] == L'-' &&
        is_ascii_alpha(name[3]) && is_ascii_alpha(name[4]))
        return true;
    return false;
}

bool allow_sys_file(const wchar_t* name, u32 len) {
    u32 dot = len;
    for (u32 i = len; i-- > 0;)
        if (name[i] == L'.') {
            dot = i;
            break;
        }
    if (dot >= len) return false;
    const wchar_t* ext = name + dot;
    const u32 elen = len - dot;
    static const wchar_t* const exts[] = {
        L".dll", L".nls", L".mui", L".mun", L".drv", L".ocx", L".cpl",
        L".tlb", L".exe", L".ax",  L".tsp", L".acm", L".ime", L".msc",
    };
    for (const wchar_t* e : exts)
        if (name_eq(ext, elen, e, (u32)wcslen(e))) return true;
    return false;
}

bool paths_eq_ci(const wchar_t* a, const wchar_t* b) {
    u32 al = (u32)wcslen(a), bl = (u32)wcslen(b);
    while (al && (a[al - 1] == L'\\' || a[al - 1] == L'/')) --al;
    while (bl && (b[bl - 1] == L'\\' || b[bl - 1] == L'/')) --bl;
    if (al != bl) return false;
    for (u32 i = 0; i < al; ++i) {
        const wchar_t x = a[i] == L'/' ? L'\\' : upcase(a[i]);
        const wchar_t y = b[i] == L'/' ? L'\\' : upcase(b[i]);
        if (x != y) return false;
    }
    return true;
}

bool is_host_system_dir(const wchar_t* host_path) {
    wchar_t full[MAX_PATH * 2], sysdir[MAX_PATH];
    const wchar_t* cmp = host_path;
    const DWORD n = GetFullPathNameW(host_path, ARRAY_COUNT(full), full, nullptr);
    if (n && n < ARRAY_COUNT(full)) cmp = full;
    if (GetSystemDirectoryW(sysdir, ARRAY_COUNT(sysdir)) && paths_eq_ci(cmp, sysdir)) return true;
    if (GetSystemWow64DirectoryW(sysdir, ARRAY_COUNT(sysdir)) && paths_eq_ci(cmp, sysdir)) return true;
    return false;
}

void list_host_dir(WinVfs* v, u32 dir) {
    v->nodes.data[dir].host_listed = 1;
    const u8 filter = v->nodes.data[dir].host_filter;
    wchar_t pat[MAX_PATH + 4];
    if (_snwprintf_s(pat, ARRAY_COUNT(pat), _TRUNCATE, L"%s\\*", v->nodes.data[dir].host) < 0) return;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) return;
    u32 added = 0;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;      // junctions: stay inside the folder
        const u32 len = (u32)wcslen(fd.cFileName);
        const bool is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (filter && (is_dir ? !allow_sys_dir(fd.cFileName, len) : !allow_sys_file(fd.cFileName, len))) continue;
        wchar_t host[MAX_PATH * 2];
        if (_snwprintf_s(host, ARRAY_COUNT(host), _TRUNCATE, L"%s\\%s", v->nodes.data[dir].host, fd.cFileName) < 0)
            continue;
        // no hash lookup through find_child here (it would recurse into listing); setup names never collide
        const u32 id = new_node(v, dir, fd.cFileName, len, is_dir);
        if (!id) break;
        VfsNode* n = &v->nodes.data[id];
        n->read_only = 1;
        n->host_filter = filter;
        n->host = wdup(host);
        n->size = is_dir ? 0 : ((u64)fd.nFileSizeHigh << 32 | fd.nFileSizeLow);
        // fixed times: host timestamps would make runs differ between machines
        n->ctime = n->atime = n->mtime = n->chtime = v->now ? v->now - 864000000000ull : 0;
        if (++added >= MAX_HOST_CHILDREN) break;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

bool load_host(WinVfs* v, VfsNode* n) {
    if (n->loaded || !n->host || n->is_dir) return true;
    HANDLE h = CreateFileW(n->host, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz;
    bool ok = GetFileSizeEx(h, &sz) && (u64)sz.QuadPart <= MAX_FILE && v->bytes + (u64)sz.QuadPart <= v->limit;
    u8* data = nullptr;
    if (ok && sz.QuadPart) {
        data = (u8*)malloc((size_t)sz.QuadPart);
        u64 done = 0;
        while (data && done < (u64)sz.QuadPart) {
            DWORD got = 0;
            const DWORD want = (DWORD)((u64)sz.QuadPart - done > (1u << 24) ? (1u << 24) : (u64)sz.QuadPart - done);
            if (!ReadFile(h, data + done, want, &got, nullptr) || !got) break;
            done += got;
        }
        ok = data && done == (u64)sz.QuadPart;
    }
    CloseHandle(h);
    if (!ok) {
        free(data);
        return false;
    }
    n->data = data;
    n->size = n->cap = (u64)sz.QuadPart;
    v->bytes += n->cap;
    n->loaded = 1;
    return true;
}

bool reserve_data(WinVfs* v, VfsNode* n, u64 need) {
    if (need <= n->cap) return true;
    if (need > MAX_FILE) return false;
    u64 cap = n->cap ? n->cap : 256;
    while (cap < need) cap *= 2;
    if (cap > MAX_FILE) cap = MAX_FILE;
    if (v->bytes - n->cap + cap > v->limit) return false;
    u8* d = (u8*)realloc(n->data, (size_t)cap);
    if (!d) return false;
    memset(d + n->cap, 0, (size_t)(cap - n->cap));
    v->bytes = v->bytes - n->cap + cap;
    n->data = d;
    n->cap = cap;
    return true;
}

// Strips the NT / DOS prefixes down to the drive form ("C:\..."); returns the offset of the drive letter or ~0u.
// \Device\HarddiskVolumeN and \SystemRoot map to C: (written to `buf`).
u32 strip_prefix(const wchar_t* p, u32 len, wchar_t* buf, u32 cap, const wchar_t** out, u32* out_len) {
    static const wchar_t* const pre[] = { L"\\??\\", L"\\DosDevices\\", L"\\GLOBAL??\\", L"\\\\?\\", L"\\\\.\\" };
    for (const wchar_t* x : pre)
        if (prefix_ci(p, len, x)) {
            const u32 n = (u32)wcslen(x);
            *out = p + n;
            *out_len = len - n;
            return 0;
        }
    const wchar_t* repl = nullptr;
    u32 skip = 0;
    if (prefix_ci(p, len, L"\\Device\\HarddiskVolume")) {
        skip = 22;
        while (skip < len && p[skip] >= '0' && p[skip] <= '9') ++skip;
        repl = L"C:";
    } else if (prefix_ci(p, len, L"\\SystemRoot")) {
        skip = 11;
        repl = L"C:\\Windows";
    }
    if (repl) {
        const u32 rl = (u32)wcslen(repl);
        if (rl + (len - skip) + 1 > cap) return ~0u;
        memcpy(buf, repl, rl * 2);
        memcpy(buf + rl, p + skip, (len - skip) * 2);
        *out = buf;
        *out_len = rl + len - skip;
        return 0;
    }
    *out = p;
    *out_len = len;
    return 0;
}

// Walks `path` from `root` (or the tree root for absolute paths). On success *node is the final node (or 0 when only
// the last component is missing: *parent / *last name it).
u32 walk(WinVfs* v, u32 root, const wchar_t* path, u32 len, u32* node, u32* parent, wchar_t* last,
         u32* last_len) {
    wchar_t tmp[1100];
    const wchar_t* p;
    u32 n;
    *node = 0;
    *parent = 0;
    last[0] = 0;
    *last_len = 0;
    u32 cur = root;
    if (!root) {
        if (strip_prefix(path, len, tmp, ARRAY_COUNT(tmp), &p, &n) == ~0u) return WIN_STATUS_OBJECT_NAME_INVALID;
        cur = 1;
    } else {
        p = path;
        n = len;
    }
    u32 stack[MAX_DEPTH];
    u32 depth = 0;
    u32 i = 0;
    // components: split at '\' or '/'
    while (i < n) {
        while (i < n && (p[i] == '\\' || p[i] == '/')) ++i;
        if (i >= n) break;
        u32 j = i;
        while (j < n && p[j] != '\\' && p[j] != '/') ++j;
        const wchar_t* c = p + i;
        const u32 cl = j - i;
        u32 k = j;
        while (k < n && (p[k] == '\\' || p[k] == '/')) ++k;
        const bool final = k >= n;
        i = j;
        if (cl == 1 && c[0] == '.') continue;
        if (cl == 2 && c[0] == '.' && c[1] == '.') {
            if (depth) cur = stack[--depth];
            continue;
        }
        for (u32 q = 0; q < cl; ++q)
            if (c[q] < 32 || c[q] == '*' || c[q] == '?' || c[q] == '"' || c[q] == '<' || c[q] == '>' || c[q] == '|' ||
                (c[q] == ':' && !(cur == 1 && cl == 2 && q == 1)))
                return WIN_STATUS_OBJECT_NAME_INVALID;
        const u32 next = find_child(v, cur, c, cl);
        if (!next) {
            if (!final) return WIN_STATUS_OBJECT_PATH_NOT_FOUND;
            if (cl > 255) return WIN_STATUS_OBJECT_NAME_INVALID;
            *parent = cur;
            memcpy(last, c, cl * sizeof(wchar_t));      // `c` may point into this function's prefix buffer
            last[cl] = 0;
            *last_len = cl;
            return WIN_STATUS_SUCCESS;
        }
        if (!final && !v->nodes.data[next].is_dir) return WIN_STATUS_OBJECT_PATH_NOT_FOUND;
        if (depth >= MAX_DEPTH) return WIN_STATUS_OBJECT_NAME_INVALID;
        stack[depth++] = cur;
        cur = next;
    }
    *node = cur;
    *parent = v->nodes.data[cur].parent;
    return WIN_STATUS_SUCCESS;
}

void free_node_data(WinVfs* v, VfsNode* n) {
    v->bytes -= n->cap;
    free(n->data);
    n->data = nullptr;
    n->size = n->cap = 0;
}

}  // namespace

WinVfs* win_vfs_create() {
    WinVfs* v = (WinVfs*)calloc(1, sizeof(WinVfs));
    if (!v) return nullptr;
    v->limit = DEFAULT_LIMIT;
    vec_push(&v->nodes);                    // id 0: none
    vec_push(&v->names, (wchar_t)0);
    if (!new_node(v, 0, L"", 0, true)) {    // id 1: root
        win_vfs_destroy(v);
        return nullptr;
    }
    return v;
}

void win_vfs_destroy(WinVfs* v) {
    if (!v) return;
    for (u32 i = 0; i < v->nodes.count; ++i) {
        free(v->nodes.data[i].data);
        free(v->nodes.data[i].host);
    }
    vec_free(&v->nodes);
    vec_free(&v->names);
    vec_free(&v->log);
    hm_free(&v->kids);
    free(v);
}

void win_vfs_set_now(WinVfs* v, u64 filetime) {
    if (v) v->now = filetime;
}

void win_vfs_set_limit(WinVfs* v, u64 bytes) {
    if (v) v->limit = bytes;
}

u32 win_vfs_mkdir(WinVfs* v, const wchar_t* path) {
    if (!v || !path) return 0;
    wchar_t tmp[1100];
    const wchar_t* p;
    u32 n;
    if (strip_prefix(path, (u32)wcslen(path), tmp, ARRAY_COUNT(tmp), &p, &n) == ~0u) return 0;
    u32 cur = 1;
    u32 i = 0;
    while (i < n) {
        while (i < n && (p[i] == '\\' || p[i] == '/')) ++i;
        if (i >= n) break;
        u32 j = i;
        while (j < n && p[j] != '\\' && p[j] != '/') ++j;
        u32 next = find_child(v, cur, p + i, j - i);
        if (!next) next = new_node(v, cur, p + i, j - i, true);
        if (!next || !v->nodes.data[next].is_dir) return 0;
        cur = next;
        i = j;
    }
    return cur;
}

namespace {

u32 add_leaf(WinVfs* v, const wchar_t* path, bool dir) {
    const u32 len = (u32)wcslen(path);
    u32 cut = len;
    while (cut && path[cut - 1] != '\\' && path[cut - 1] != '/') --cut;
    if (!cut || cut == len) return 0;
    wchar_t dirpath[1100];
    if (cut >= ARRAY_COUNT(dirpath)) return 0;
    memcpy(dirpath, path, cut * 2);
    dirpath[cut] = 0;
    const u32 parent = win_vfs_mkdir(v, dirpath);
    if (!parent) return 0;
    const u32 old = find_child(v, parent, path + cut, len - cut);
    if (old) {
        if (v->nodes.data[old].is_dir != dir) return 0;
        return old;
    }
    return new_node(v, parent, path + cut, len - cut, dir);
}

}  // namespace

u32 win_vfs_add_file(WinVfs* v, const wchar_t* path, const void* data, u64 size) {
    if (!v || !path || size > MAX_FILE) return 0;
    const u32 id = add_leaf(v, path, false);
    if (!id) return 0;
    VfsNode* n = &v->nodes.data[id];
    free_node_data(v, n);
    free(n->host);
    n->host = nullptr;
    n->loaded = 1;
    if (size && (!reserve_data(v, n, size) || !data)) return 0;
    if (size) memcpy(n->data, data, (size_t)size);
    n->size = size;
    return id;
}

u32 win_vfs_add_host_file(WinVfs* v, const wchar_t* path, const wchar_t* host_path) {
    if (!v || !path || !host_path) return 0;
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExW(host_path, GetFileExInfoStandard, &fa) || (fa.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        return 0;
    const u32 id = add_leaf(v, path, false);
    if (!id) return 0;
    VfsNode* n = &v->nodes.data[id];
    free_node_data(v, n);
    free(n->host);
    n->host = wdup(host_path);
    n->loaded = 0;
    n->size = (u64)fa.nFileSizeHigh << 32 | fa.nFileSizeLow;
    return n->host ? id : 0;
}

u32 win_vfs_add_host_dir(WinVfs* v, const wchar_t* path, const wchar_t* host_path, bool system_filter) {
    if (!v || !path || !host_path) return 0;
    const DWORD a = GetFileAttributesW(host_path);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) return 0;
    const u32 id = win_vfs_mkdir(v, path);
    if (!id) return 0;
    VfsNode* n = &v->nodes.data[id];
    free(n->host);
    n->host = wdup(host_path);
    n->host_listed = 0;
    n->host_filter = (system_filter || is_host_system_dir(host_path)) ? 1 : 0;
    n->read_only = 1;
    return n->host ? id : 0;
}

void win_vfs_set_read_only(WinVfs* v, u32 node, bool ro) {
    VfsNode* n = v ? node_at(v, node) : nullptr;
    if (n) n->read_only = ro;
}

u32 win_vfs_lookup_at(WinVfs* v, u32 root, const wchar_t* path, u32 len, u32* status) {
    u32 node, parent, ll;
    wchar_t last[256];
    u32 st = v ? walk(v, root, path, len, &node, &parent, last, &ll) : WIN_STATUS_UNSUCCESSFUL;
    if (st == WIN_STATUS_SUCCESS && !node) st = WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    if (status) *status = st;
    return st == WIN_STATUS_SUCCESS ? node : 0;
}

u32 win_vfs_lookup(WinVfs* v, const wchar_t* path, u32 len) { return win_vfs_lookup_at(v, 0, path, len, nullptr); }

u32 win_vfs_open_at(WinVfs* v, u32 root, const wchar_t* path, u32 len, u32 disposition, u32 options, u32 attributes,
                    u32* node_out, u32* action) {
    *node_out = 0;
    if (action) *action = 0;
    if (!v) return WIN_STATUS_UNSUCCESSFUL;
    if (root && (!node_at(v, root) || !v->nodes.data[root].is_dir)) return WIN_STATUS_INVALID_HANDLE;
    u32 node, parent, ll;
    wchar_t last[256];
    const u32 st = walk(v, root, path, len, &node, &parent, last, &ll);
    if (st) return st;
    const bool want_dir = (options & WIN_FILE_DIRECTORY_FILE) != 0;
    const bool want_file = (options & WIN_FILE_NON_DIRECTORY_FILE) != 0;
    if (node) {
        VfsNode* n = &v->nodes.data[node];
        if (n->deleted) return WIN_STATUS_DELETE_PENDING;
        if (want_dir && !n->is_dir) return WIN_STATUS_NOT_A_DIRECTORY;
        if (want_file && n->is_dir) return WIN_STATUS_FILE_IS_A_DIRECTORY;
        switch (disposition) {
            case WIN_FILE_CREATE: return WIN_STATUS_OBJECT_NAME_COLLISION;
            case WIN_FILE_OPEN:
            case WIN_FILE_OPEN_IF:
                *node_out = node;
                if (action) *action = WIN_FILE_OPENED;
                return WIN_STATUS_SUCCESS;
            case WIN_FILE_SUPERSEDE:
            case WIN_FILE_OVERWRITE:
            case WIN_FILE_OVERWRITE_IF:
                if (n->is_dir) return WIN_STATUS_INVALID_PARAMETER;
                if (n->read_only) return WIN_STATUS_ACCESS_DENIED;
                if (n->attributes & WIN_FILE_ATTRIBUTE_READONLY) return WIN_STATUS_ACCESS_DENIED;
                free(n->host);
                n->host = nullptr;
                n->loaded = 1;
                n->size = 0;
                n->mtime = n->chtime = v->now;
                if (attributes) n->attributes = (attributes & ~(WIN_FILE_ATTRIBUTE_DIRECTORY | WIN_FILE_ATTRIBUTE_NORMAL) & 0x7FFF) | WIN_FILE_ATTRIBUTE_ARCHIVE;
                mark(v, node, WIN_VFS_WRITTEN);
                *node_out = node;
                if (action) *action = disposition == WIN_FILE_SUPERSEDE ? WIN_FILE_SUPERSEDED : WIN_FILE_OVERWRITTEN;
                return WIN_STATUS_SUCCESS;
        }
        return WIN_STATUS_INVALID_PARAMETER;
    }
    if (!ll) return WIN_STATUS_OBJECT_NAME_INVALID;            // the root itself
    if (disposition == WIN_FILE_OPEN || disposition == WIN_FILE_OVERWRITE) return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    if (disposition > WIN_FILE_OVERWRITE_IF) return WIN_STATUS_INVALID_PARAMETER;
    VfsNode* p = &v->nodes.data[parent];
    if (p->read_only || parent == 1) return WIN_STATUS_ACCESS_DENIED;       // no new drives
    const u32 id = new_node(v, parent, last, ll, want_dir);
    if (!id) return WIN_STATUS_NO_MEMORY;
    VfsNode* n = &v->nodes.data[id];
    n->loaded = 1;
    if (attributes && !want_dir) n->attributes = (attributes & ~(WIN_FILE_ATTRIBUTE_DIRECTORY | WIN_FILE_ATTRIBUTE_NORMAL) & 0x7FFF) | WIN_FILE_ATTRIBUTE_ARCHIVE;
    mark(v, id, WIN_VFS_CREATED);
    *node_out = id;
    if (action) *action = WIN_FILE_CREATED;
    return WIN_STATUS_SUCCESS;
}

u32 win_vfs_open(WinVfs* v, const wchar_t* path, u32 len, u32 disposition, u32 options, u32* node, u32* action) {
    return win_vfs_open_at(v, 0, path, len, disposition, options, 0, node, action);
}

u32 win_vfs_read(WinVfs* v, u32 node, u64 offset, void* buf, u32 size, u32* got) {
    *got = 0;
    VfsNode* n = v ? node_at(v, node) : nullptr;
    if (!n) return WIN_STATUS_INVALID_HANDLE;
    if (n->is_dir) return WIN_STATUS_INVALID_DEVICE_REQUEST;
    if (!load_host(v, n)) return WIN_STATUS_UNSUCCESSFUL;
    if (offset >= n->size) return WIN_STATUS_END_OF_FILE;
    const u64 avail = n->size - offset;
    const u32 k = (u32)(avail < size ? avail : size);
    memcpy(buf, n->data + offset, k);
    *got = k;
    n->atime = v->now;
    return WIN_STATUS_SUCCESS;
}

u32 win_vfs_write(WinVfs* v, u32 node, u64 offset, const void* buf, u32 size, u32* put) {
    *put = 0;
    VfsNode* n = v ? node_at(v, node) : nullptr;
    if (!n) return WIN_STATUS_INVALID_HANDLE;
    if (n->is_dir) return WIN_STATUS_INVALID_DEVICE_REQUEST;
    if (n->read_only) return WIN_STATUS_ACCESS_DENIED;
    if (!load_host(v, n)) return WIN_STATUS_UNSUCCESSFUL;
    if (offset > MAX_FILE || size > MAX_FILE - offset) return WIN_STATUS_DISK_FULL;
    const u64 end = offset + size;
    if (!reserve_data(v, n, end)) return WIN_STATUS_DISK_FULL;
    if (offset > n->size) memset(n->data + n->size, 0, (size_t)(offset - n->size));
    if (size) memcpy(n->data + offset, buf, size);
    if (end > n->size) n->size = end;
    free(n->host);              // contents live in memory now
    n->host = nullptr;
    n->mtime = n->chtime = n->atime = v->now;
    n->attributes |= WIN_FILE_ATTRIBUTE_ARCHIVE;
    mark(v, node, WIN_VFS_WRITTEN);
    *put = size;
    return WIN_STATUS_SUCCESS;
}

u32 win_vfs_set_size(WinVfs* v, u32 node, u64 size) {
    VfsNode* n = v ? node_at(v, node) : nullptr;
    if (!n) return WIN_STATUS_INVALID_HANDLE;
    if (n->is_dir) return WIN_STATUS_INVALID_PARAMETER;
    if (n->read_only) return WIN_STATUS_ACCESS_DENIED;
    if (!load_host(v, n)) return WIN_STATUS_UNSUCCESSFUL;
    if (size > n->size) {
        if (!reserve_data(v, n, size)) return WIN_STATUS_DISK_FULL;
        memset(n->data + n->size, 0, (size_t)(size - n->size));
    }
    n->size = size;
    free(n->host);
    n->host = nullptr;
    n->mtime = n->chtime = v->now;
    mark(v, node, WIN_VFS_WRITTEN);
    return WIN_STATUS_SUCCESS;
}

u32 win_vfs_query(WinVfs* v, u32 node, WinVfsInfo* out) {
    const VfsNode* n = v ? node_at(v, node) : nullptr;
    if (!n) return WIN_STATUS_INVALID_HANDLE;
    memset(out, 0, sizeof(*out));
    out->size = n->is_dir ? 0 : n->size;
    out->alloc_size = n->is_dir ? 0 : (n->size + 4095) & ~4095ull;
    out->ctime = n->ctime;
    out->atime = n->atime;
    out->mtime = n->mtime;
    out->chtime = n->chtime;
    out->attributes = n->attributes;
    out->node = node;
    out->is_dir = n->is_dir;
    out->read_only = n->read_only;
    out->deleted = n->deleted;
    return WIN_STATUS_SUCCESS;
}

u32 win_vfs_set_basic(WinVfs* v, u32 node, u64 ctime, u64 atime, u64 mtime, u64 chtime, u32 attributes) {
    VfsNode* n = v ? node_at(v, node) : nullptr;
    if (!n) return WIN_STATUS_INVALID_HANDLE;
    if (n->read_only) return WIN_STATUS_ACCESS_DENIED;
    if (ctime && ctime != ~0ull) n->ctime = ctime;
    if (atime && atime != ~0ull) n->atime = atime;
    if (mtime && mtime != ~0ull) n->mtime = mtime;
    if (chtime && chtime != ~0ull) n->chtime = chtime;
    if (attributes) {
        const u32 keep = n->attributes & WIN_FILE_ATTRIBUTE_DIRECTORY;
        n->attributes = ((attributes & ~WIN_FILE_ATTRIBUTE_NORMAL) & 0x7FFF & ~WIN_FILE_ATTRIBUTE_DIRECTORY) | keep;
        if (!n->attributes) n->attributes = WIN_FILE_ATTRIBUTE_NORMAL;
    }
    mark(v, node, WIN_VFS_WRITTEN);
    return WIN_STATUS_SUCCESS;
}

u32 win_vfs_delete(WinVfs* v, u32 node) {
    VfsNode* n = v ? node_at(v, node) : nullptr;
    if (!n || node == 1) return WIN_STATUS_INVALID_HANDLE;
    if (n->deleted) return WIN_STATUS_SUCCESS;
    if (n->read_only || (n->attributes & WIN_FILE_ATTRIBUTE_READONLY)) return WIN_STATUS_CANNOT_DELETE;
    if (n->is_dir) {
        if (n->host && !n->host_listed) list_host_dir(v, node);
        if (v->nodes.data[node].child) return WIN_STATUS_DIRECTORY_NOT_EMPTY;
    }
    if (!n->parent || n->parent == 1) return WIN_STATUS_CANNOT_DELETE;     // drives
    unlink_node(v, node);
    n = &v->nodes.data[node];
    n->deleted = 1;
    mark(v, node, WIN_VFS_DELETED);
    return WIN_STATUS_SUCCESS;
}

u32 win_vfs_rename(WinVfs* v, u32 node, const wchar_t* new_path, u32 len, bool replace) {
    VfsNode* n = v ? node_at(v, node) : nullptr;
    if (!n || node == 1 || n->deleted) return WIN_STATUS_INVALID_HANDLE;
    if (n->read_only) return WIN_STATUS_ACCESS_DENIED;
    u32 target, parent, ll;
    wchar_t last[256];
    const u32 st = walk(v, 0, new_path, len, &target, &parent, last, &ll);
    if (st) return st;
    if (target == node) return WIN_STATUS_SUCCESS;
    if (target) {
        if (!replace) return WIN_STATUS_OBJECT_NAME_COLLISION;
        VfsNode* t = &v->nodes.data[target];
        if (t->is_dir || n->is_dir) return WIN_STATUS_ACCESS_DENIED;
        const u32 dst = win_vfs_delete(v, target);
        if (dst) return dst;
        // the replaced node is gone: walk again to get its parent and name
        u32 dummy;
        if (const u32 st2 = walk(v, 0, new_path, len, &dummy, &parent, last, &ll)) return st2;
    }
    if (!parent || !ll || parent == 1) return WIN_STATUS_ACCESS_DENIED;
    if (v->nodes.data[parent].read_only) return WIN_STATUS_ACCESS_DENIED;
    for (u32 a = parent; a; a = v->nodes.data[a].parent)
        if (a == node) return WIN_STATUS_INVALID_PARAMETER;    // into itself
    u32 off;
    if (!add_name(v, last, ll, &off)) return WIN_STATUS_NO_MEMORY;
    unlink_node(v, node);
    n = &v->nodes.data[node];
    n->name_off = off;
    n->name_len = ll;
    n->parent = parent;
    n->next = v->nodes.data[parent].child;
    v->nodes.data[parent].child = node;
    hm_put(&v->kids, child_key(parent, v->names.data + off, ll), node);
    n->chtime = v->now;
    mark(v, node, WIN_VFS_RENAMED);
    return WIN_STATUS_SUCCESS;
}

u32 win_vfs_enum_ex(WinVfs* v, u32 dir, u32 index, wchar_t* name, u32 cap, u32* name_len, WinVfsInfo* info) {
    VfsNode* d = v ? node_at(v, dir) : nullptr;
    if (!d || !d->is_dir) return WIN_STATUS_INVALID_PARAMETER;
    if (d->host && !d->host_listed) list_host_dir(v, dir);
    // children are prepended on creation: walk to the index-th from the end so listing order is creation order
    u32 total = 0;
    for (u32 c = v->nodes.data[dir].child; c; c = v->nodes.data[c].next) ++total;
    if (index >= total) return WIN_STATUS_NO_MORE_ENTRIES;
    u32 skip = total - 1 - index, c = v->nodes.data[dir].child;
    while (skip--) c = v->nodes.data[c].next;
    const VfsNode* n = &v->nodes.data[c];
    if (name && cap) {
        const u32 k = n->name_len < cap - 1 ? n->name_len : cap - 1;
        memcpy(name, node_name(v, n), k * 2);
        name[k] = 0;
    }
    if (name_len) *name_len = n->name_len;
    if (info) win_vfs_query(v, c, info);
    return WIN_STATUS_SUCCESS;
}

u32 win_vfs_enum(WinVfs* v, u32 dir, u32 index, wchar_t* name, u32 cap, WinVfsInfo* info) {
    return win_vfs_enum_ex(v, dir, index, name, cap, nullptr, info);
}

const u8* win_vfs_data(WinVfs* v, u32 node, u64* size) {
    VfsNode* n = v ? node_at(v, node) : nullptr;
    *size = 0;
    if (!n || n->is_dir || !load_host(v, n)) return nullptr;
    *size = n->size;
    static const u8 empty[1] = {};
    return n->data ? n->data : empty;
}

u32 win_vfs_path(const WinVfs* v, u32 node, wchar_t* out, u32 cap) {
    if (!v || !cap) return 0;
    u32 chain[MAX_DEPTH + 2];
    u32 depth = 0;
    for (u32 c = node; c && c != 1; c = v->nodes.data[c].parent) {
        if (!node_at(v, c) || depth >= ARRAY_COUNT(chain)) return 0;
        chain[depth++] = c;
    }
    u32 len = 0;
    for (u32 i = depth; i-- > 0;) {
        const VfsNode* n = &v->nodes.data[chain[i]];
        if (i + 1 != depth || depth == 0) {
            if (len + 1 >= cap) return 0;
            out[len++] = '\\';
        }
        if (len + n->name_len >= cap) return 0;
        memcpy(out + len, node_name(v, n), n->name_len * 2);
        len += n->name_len;
    }
    if (depth == 1 && len + 1 < cap) out[len++] = '\\';      // "C:\"
    out[len] = 0;
    return len;
}

u32 win_vfs_parent(const WinVfs* v, u32 node) {
    const VfsNode* n = v ? node_at(v, node) : nullptr;
    return n ? n->parent : 0;
}

u32 win_vfs_node_count(const WinVfs* v) { return v ? v->nodes.count - 1 : 0; }

u32 win_vfs_changed_count(const WinVfs* v) { return v ? v->log.count : 0; }

bool win_vfs_changed_at(const WinVfs* v, u32 i, u32* node, u8* change, wchar_t* path, u32 cap) {
    if (!v || i >= v->log.count) return false;
    const u32 id = v->log.data[i];
    const VfsNode* n = &v->nodes.data[id];
    if (node) *node = id;
    if (change) *change = n->change;
    if (path && cap) {
        if (n->deleted) {
            // the node is unlinked: its last name is all that is left
            const u32 k = n->name_len < cap - 1 ? n->name_len : cap - 1;
            memcpy(path, node_name(v, n), k * 2);
            path[k] = 0;
        } else if (!win_vfs_path(v, id, path, cap)) {
            path[0] = 0;
        }
    }
    return true;
}

bool win_vfs_report_at(WinVfs* v, u32 i, WinVfsReport* out) {
    memset(out, 0, sizeof(*out));
    if (!win_vfs_changed_at(v, i, &out->node, &out->change, out->path, ARRAY_COUNT(out->path))) return false;
    VfsNode* n = &v->nodes.data[out->node];
    out->exists = !n->deleted;
    if (!n->is_dir && !n->deleted && load_host(v, n)) {
        out->size = n->size;
        static const u8 empty[1] = {};
        sha256(n->data ? n->data : empty, n->size, out->sha256);
        out->head_len = (u32)(n->size < sizeof(out->head) ? n->size : sizeof(out->head));
        if (out->head_len) memcpy(out->head, n->data, out->head_len);
    }
    return true;
}
