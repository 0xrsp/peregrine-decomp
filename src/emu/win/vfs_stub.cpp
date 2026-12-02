// Placeholder of the virtual file system (vfs.h) so the interface links: everything fails with
// STATUS_NOT_IMPLEMENTED. The system-call / VFS part replaces this file with vfs.cpp (delete this one then).
#include "emu/win/vfs.h"
#include "emu/win/win.h"

WinVfs* win_vfs_create() { return nullptr; }
void win_vfs_destroy(WinVfs*) {}
u32 win_vfs_mkdir(WinVfs*, const wchar_t*) { return 0; }
u32 win_vfs_add_file(WinVfs*, const wchar_t*, const void*, u64) { return 0; }
u32 win_vfs_add_host_file(WinVfs*, const wchar_t*, const wchar_t*) { return 0; }
u32 win_vfs_lookup(WinVfs*, const wchar_t*, u32) { return 0; }
u32 win_vfs_open(WinVfs*, const wchar_t*, u32, u32, u32, u32*, u32*) { return WIN_STATUS_NOT_IMPLEMENTED; }
u32 win_vfs_read(WinVfs*, u32, u64, void*, u32, u32*) { return WIN_STATUS_NOT_IMPLEMENTED; }
u32 win_vfs_write(WinVfs*, u32, u64, const void*, u32, u32*) { return WIN_STATUS_NOT_IMPLEMENTED; }
u32 win_vfs_set_size(WinVfs*, u32, u64) { return WIN_STATUS_NOT_IMPLEMENTED; }
u32 win_vfs_query(WinVfs*, u32, WinVfsInfo*) { return WIN_STATUS_NOT_IMPLEMENTED; }
u32 win_vfs_delete(WinVfs*, u32) { return WIN_STATUS_NOT_IMPLEMENTED; }
u32 win_vfs_rename(WinVfs*, u32, const wchar_t*, u32, bool) { return WIN_STATUS_NOT_IMPLEMENTED; }
u32 win_vfs_enum(WinVfs*, u32, u32, wchar_t*, u32, WinVfsInfo*) { return WIN_STATUS_NOT_IMPLEMENTED; }
u32 win_vfs_changed_count(const WinVfs*) { return 0; }
bool win_vfs_changed_at(const WinVfs*, u32, u32*, u8*, wchar_t*, u32) { return false; }
