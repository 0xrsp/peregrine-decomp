#pragma once
// Virtual registry of the Windows sandbox (DESIGN.md §6.18): an in-memory hive the guest reads and writes; the host
// registry is never touched. Seeded from a text description (keys + values a console program and the loader expect:
// SOFTWARE\Microsoft\Windows NT\CurrentVersion, Session Manager, NLS code pages ...). Paths are UTF-16 NT paths
// (\Registry\Machine\..., \Registry\User\...), case-insensitive.
// Owned by the system-call / VFS part (reg.cpp replaces reg_stub.cpp); docs/notes/emu-core.md.
#include "core/types.h"

struct WinReg;

WinReg* win_reg_create();
void win_reg_destroy(WinReg* r);
// Seeds keys / values from text, one per line:  [\Registry\Machine\Key]  then  "Name"=type:value  (REG_SZ "text",
// dword:0x1, qword:..., hex:01,02 ...). Returns false on a syntax error.
bool win_reg_load_text(WinReg* r, const char* text);

// Keys are ids (0 = the \Registry root). NTSTATUS results.
u32 win_reg_open(WinReg* r, u32 parent, const wchar_t* path, u32 len, bool create, u32* key, bool* created);
u32 win_reg_query_value(WinReg* r, u32 key, const wchar_t* name, u32 len, u32* type, void* data, u32 cap, u32* size);
u32 win_reg_set_value(WinReg* r, u32 key, const wchar_t* name, u32 len, u32 type, const void* data, u32 size);
u32 win_reg_delete_value(WinReg* r, u32 key, const wchar_t* name, u32 len);
u32 win_reg_delete_key(WinReg* r, u32 key);
u32 win_reg_enum_key(WinReg* r, u32 key, u32 index, wchar_t* name, u32 cap, u32* len);
u32 win_reg_enum_value(WinReg* r, u32 key, u32 index, wchar_t* name, u32 cap, u32* len, u32* type, void* data,
                       u32 data_cap, u32* size);
