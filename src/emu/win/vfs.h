#pragma once
// Virtual file system of the Windows sandbox (DESIGN.md §6.18): nothing reaches the host. The guest sees an in-memory
// tree (the sample, the DLL folder, a fake user profile); host files are only READ (registered with
// win_vfs_add_host_file, contents loaded on first access); every guest write lands in memory and is logged.
// Paths are UTF-16, case-insensitive; NT (\??\C:\x, \Device\HarddiskVolume1\x) and DOS (C:\x) forms map to one tree.
// Owned by the system-call / VFS part (vfs.cpp replaces vfs_stub.cpp); docs/notes/emu-core.md.
#include "core/types.h"

struct WinVfs;

struct WinVfsInfo {
    u64 size;
    u64 alloc_size;
    u64 ctime, atime, mtime, chtime;    // FILETIME units
    u32 attributes;                     // FILE_ATTRIBUTE_*
    u32 node;
    bool is_dir;
};

enum WinVfsChange : u8 { WIN_VFS_CREATED = 1, WIN_VFS_WRITTEN = 2, WIN_VFS_DELETED = 4, WIN_VFS_RENAMED = 8 };

WinVfs* win_vfs_create();
void win_vfs_destroy(WinVfs* v);

// Setup (host side). Return the node id, 0 on failure. Parent directories are created as needed.
u32 win_vfs_mkdir(WinVfs* v, const wchar_t* path);
u32 win_vfs_add_file(WinVfs* v, const wchar_t* path, const void* data, u64 size);
u32 win_vfs_add_host_file(WinVfs* v, const wchar_t* path, const wchar_t* host_path);    // read-only backing

// Guest operations (NTSTATUS results). `disposition` / `options` as NtCreateFile (FILE_OPEN, FILE_CREATE ...,
// FILE_DIRECTORY_FILE ...); `action` receives FILE_OPENED / FILE_CREATED / FILE_OVERWRITTEN.
u32 win_vfs_lookup(WinVfs* v, const wchar_t* path, u32 len);   // node or 0
u32 win_vfs_open(WinVfs* v, const wchar_t* path, u32 len, u32 disposition, u32 options, u32* node, u32* action);
u32 win_vfs_read(WinVfs* v, u32 node, u64 offset, void* buf, u32 size, u32* got);
u32 win_vfs_write(WinVfs* v, u32 node, u64 offset, const void* buf, u32 size, u32* put);
u32 win_vfs_set_size(WinVfs* v, u32 node, u64 size);
u32 win_vfs_query(WinVfs* v, u32 node, WinVfsInfo* out);
u32 win_vfs_delete(WinVfs* v, u32 node);
u32 win_vfs_rename(WinVfs* v, u32 node, const wchar_t* new_path, u32 len, bool replace);
// Directory listing: entry `index` of directory `dir` (WIN_STATUS_NO_MORE_ENTRIES past the end).
u32 win_vfs_enum(WinVfs* v, u32 dir, u32 index, wchar_t* name, u32 cap, WinVfsInfo* info);

// Run report: nodes the guest created / changed (WinVfsChange bits) and their full paths.
u32 win_vfs_changed_count(const WinVfs* v);
bool win_vfs_changed_at(const WinVfs* v, u32 i, u32* node, u8* change, wchar_t* path, u32 cap);
