#pragma once
// Virtual file system of the Windows sandbox (DESIGN.md §6.18): nothing reaches the host. The guest sees an in-memory
// tree (the sample, the DLL folder, a fake user profile); host files are only READ (registered with
// win_vfs_add_host_file / win_vfs_add_host_dir, contents loaded on first access); every guest write lands in memory
// and is logged (win_vfs_changed_*).
// Paths are UTF-16, case-insensitive (ASCII folding); NT (\??\C:\x, \DosDevices\C:\x, \Device\HarddiskVolumeN\x,
// \SystemRoot\x) and DOS (C:\x, \\?\C:\x) forms map to one tree. Node ids are stable for the life of the VFS (deleted
// nodes keep their data for handles still open on them).
// Owned by the system-call / VFS part (vfs.cpp); DESIGN.md §6.18.
#include "core/types.h"

struct WinVfs;

// FILE_ATTRIBUTE_* used here
constexpr u32 WIN_FILE_ATTRIBUTE_READONLY = 0x01;
constexpr u32 WIN_FILE_ATTRIBUTE_HIDDEN = 0x02;
constexpr u32 WIN_FILE_ATTRIBUTE_SYSTEM = 0x04;
constexpr u32 WIN_FILE_ATTRIBUTE_DIRECTORY = 0x10;
constexpr u32 WIN_FILE_ATTRIBUTE_ARCHIVE = 0x20;
constexpr u32 WIN_FILE_ATTRIBUTE_NORMAL = 0x80;

// NtCreateFile dispositions / options / results
constexpr u32 WIN_FILE_SUPERSEDE = 0, WIN_FILE_OPEN = 1, WIN_FILE_CREATE = 2, WIN_FILE_OPEN_IF = 3,
              WIN_FILE_OVERWRITE = 4, WIN_FILE_OVERWRITE_IF = 5;
constexpr u32 WIN_FILE_DIRECTORY_FILE = 0x1, WIN_FILE_NON_DIRECTORY_FILE = 0x40, WIN_FILE_DELETE_ON_CLOSE = 0x1000;
constexpr u32 WIN_FILE_SUPERSEDED = 0, WIN_FILE_OPENED = 1, WIN_FILE_CREATED = 2, WIN_FILE_OVERWRITTEN = 3;

struct WinVfsInfo {
    u64 size;
    u64 alloc_size;
    u64 ctime, atime, mtime, chtime;    // FILETIME units
    u32 attributes;                     // FILE_ATTRIBUTE_*
    u32 node;
    bool is_dir;
    bool read_only;                     // backed by the host DLL folder / marked read-only by setup
    bool deleted;                       // unlinked while handles were open
};

enum WinVfsChange : u8 { WIN_VFS_CREATED = 1, WIN_VFS_WRITTEN = 2, WIN_VFS_DELETED = 4, WIN_VFS_RENAMED = 8 };

WinVfs* win_vfs_create();
void win_vfs_destroy(WinVfs* v);
// Guest time stamped on created / written nodes (the system-call layer sets it from the instruction clock).
void win_vfs_set_now(WinVfs* v, u64 filetime);
// Caps the bytes of file contents held in memory (default 1 GiB); writes past it fail with STATUS_DISK_FULL.
void win_vfs_set_limit(WinVfs* v, u64 bytes);

// Setup (host side). Return the node id, 0 on failure. Parent directories are created as needed.
u32 win_vfs_mkdir(WinVfs* v, const wchar_t* path);
u32 win_vfs_add_file(WinVfs* v, const wchar_t* path, const void* data, u64 size);
u32 win_vfs_add_host_file(WinVfs* v, const wchar_t* path, const wchar_t* host_path);    // read-only backing
// A read-only directory whose entries come from a host folder (listed on first use, subfolders likewise).
// When `system_filter` is true (or `host_path` is the host System32 directory), only safe system binaries/resources
// and non-sensitive subdirectories are exposed.
u32 win_vfs_add_host_dir(WinVfs* v, const wchar_t* path, const wchar_t* host_path, bool system_filter = false);
void win_vfs_set_read_only(WinVfs* v, u32 node, bool ro);

// Guest operations (NTSTATUS results). `disposition` / `options` as NtCreateFile (FILE_OPEN, FILE_CREATE ...,
// FILE_DIRECTORY_FILE ...); `action` receives FILE_OPENED / FILE_CREATED / FILE_OVERWRITTEN.
// `root` (0 = none) is a directory node relative paths start from.
u32 win_vfs_lookup(WinVfs* v, const wchar_t* path, u32 len);   // node or 0
u32 win_vfs_lookup_at(WinVfs* v, u32 root, const wchar_t* path, u32 len, u32* status);
u32 win_vfs_open(WinVfs* v, const wchar_t* path, u32 len, u32 disposition, u32 options, u32* node, u32* action);
u32 win_vfs_open_at(WinVfs* v, u32 root, const wchar_t* path, u32 len, u32 disposition, u32 options, u32 attributes,
                    u32* node, u32* action);
u32 win_vfs_read(WinVfs* v, u32 node, u64 offset, void* buf, u32 size, u32* got);
u32 win_vfs_write(WinVfs* v, u32 node, u64 offset, const void* buf, u32 size, u32* put);
u32 win_vfs_set_size(WinVfs* v, u32 node, u64 size);
u32 win_vfs_query(WinVfs* v, u32 node, WinVfsInfo* out);
// Times: 0 = unchanged; attributes 0 = unchanged.
u32 win_vfs_set_basic(WinVfs* v, u32 node, u64 ctime, u64 atime, u64 mtime, u64 chtime, u32 attributes);
u32 win_vfs_delete(WinVfs* v, u32 node);       // unlinks (directories must be empty)
u32 win_vfs_rename(WinVfs* v, u32 node, const wchar_t* new_path, u32 len, bool replace);
// Directory listing: entry `index` of directory `dir` (WIN_STATUS_NO_MORE_ENTRIES past the end). Name copied with a
// NUL; *name_len (optional) gets its length in chars.
u32 win_vfs_enum(WinVfs* v, u32 dir, u32 index, wchar_t* name, u32 cap, WinVfsInfo* info);
u32 win_vfs_enum_ex(WinVfs* v, u32 dir, u32 index, wchar_t* name, u32 cap, u32* name_len, WinVfsInfo* info);
// Contents for mapping (loads host-backed files); stays valid until the next write / resize of the node.
const u8* win_vfs_data(WinVfs* v, u32 node, u64* size);
// Full DOS path of a node ("C:\Windows\System32\ntdll.dll"); length in chars, 0 on failure.
u32 win_vfs_path(const WinVfs* v, u32 node, wchar_t* out, u32 cap);
u32 win_vfs_parent(const WinVfs* v, u32 node);
u32 win_vfs_node_count(const WinVfs* v);

// Run report: nodes the guest created / changed (WinVfsChange bits) and their full paths.
u32 win_vfs_changed_count(const WinVfs* v);
bool win_vfs_changed_at(const WinVfs* v, u32 i, u32* node, u8* change, wchar_t* path, u32 cap);
struct WinVfsReport {
    u32 node;
    u8 change;              // WinVfsChange bits
    bool exists;            // still present at the end (not deleted)
    u64 size;
    u8 sha256[32];          // of the final contents (zero when deleted / a directory)
    u8 head[32];            // first bytes
    u32 head_len;
    wchar_t path[260];
};
bool win_vfs_report_at(WinVfs* v, u32 i, WinVfsReport* out);
