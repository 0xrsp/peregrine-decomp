#pragma once
// Virtual registry of the Windows sandbox (DESIGN.md §6.18): an in-memory hive the guest reads and writes; the host
// registry is never touched. Seeded from a text description (keys + values a console program and the loader expect:
// SOFTWARE\Microsoft\Windows NT\CurrentVersion, Session Manager, NLS code pages ...; reg_seed.cpp). Paths are UTF-16 NT
// paths (\Registry\Machine\..., \Registry\User\...), case-insensitive. Every guest change is logged (win_reg_changed_*).
// Owned by the system-call / VFS part (reg.cpp); docs/notes/emu-win-sys.md.
#include "core/types.h"

struct WinReg;

// REG_* value types
constexpr u32 WIN_REG_NONE = 0, WIN_REG_SZ = 1, WIN_REG_EXPAND_SZ = 2, WIN_REG_BINARY = 3, WIN_REG_DWORD = 4,
              WIN_REG_LINK = 6, WIN_REG_MULTI_SZ = 7, WIN_REG_QWORD = 11;

WinReg* win_reg_create();
void win_reg_destroy(WinReg* r);
// Seeds keys / values from text, one per line:  [\Registry\Machine\Key]  then  "Name"=value  with value one of
// "text" (REG_SZ), expand:"text", multi:"a","b", dword:0x1 (or decimal), qword:..., hex:01,02 ..., and @ for the
// default value; `;` starts a comment line. Returns false on a syntax error (line number in *bad_line if given).
bool win_reg_load_text(WinReg* r, const char* text, u32* bad_line = nullptr);
// The default hive (reg_seed.cpp): what ntdll / kernelbase / the CRT read at startup, CurrentVersion numbers matching
// the DLL folder's build, a user hive under \Registry\User\<sid> (and .Default).
bool win_reg_seed_default(WinReg* r, u32 major, u32 minor, u32 build, u32 ubr, const char* user_sid);
// Guest time stamped on written keys (FILETIME).
void win_reg_set_now(WinReg* r, u64 filetime);

// Keys are ids (0 as `parent` = the \Registry root; returned ids are never 0). NTSTATUS results.
u32 win_reg_open(WinReg* r, u32 parent, const wchar_t* path, u32 len, bool create, u32* key, bool* created);
u32 win_reg_query_value(WinReg* r, u32 key, const wchar_t* name, u32 len, u32* type, void* data, u32 cap, u32* size);
u32 win_reg_set_value(WinReg* r, u32 key, const wchar_t* name, u32 len, u32 type, const void* data, u32 size);
u32 win_reg_delete_value(WinReg* r, u32 key, const wchar_t* name, u32 len);
u32 win_reg_delete_key(WinReg* r, u32 key);
u32 win_reg_enum_key(WinReg* r, u32 key, u32 index, wchar_t* name, u32 cap, u32* len);
u32 win_reg_enum_value(WinReg* r, u32 key, u32 index, wchar_t* name, u32 cap, u32* len, u32* type, void* data,
                       u32 data_cap, u32* size);

struct WinRegKeyInfo {
    u64 last_write;
    u32 subkeys, values;
    u32 max_name, max_value_name, max_value_data;   // bytes, as KEY_FULL_INFORMATION reports them
    u32 name_len;           // chars of the key's own name
    bool deleted;
};
u32 win_reg_key_info(WinReg* r, u32 key, WinRegKeyInfo* out);
// Own name (last component) / full NT path (\REGISTRY\MACHINE\...) of a key; length in chars, 0 on failure.
u32 win_reg_key_name(const WinReg* r, u32 key, wchar_t* out, u32 cap);
u32 win_reg_key_path(const WinReg* r, u32 key, wchar_t* out, u32 cap);

// Run report: keys / values the guest created, set or deleted, in order.
enum WinRegOp : u8 { WIN_REG_OP_CREATE_KEY = 1, WIN_REG_OP_SET_VALUE, WIN_REG_OP_DELETE_VALUE, WIN_REG_OP_DELETE_KEY };
struct WinRegChange {
    u8 op;                  // WinRegOp
    u32 type, size;         // set value
    wchar_t key[512];       // full path
    wchar_t value[256];     // value name ("" = default / key ops)
    u8 head[32];            // first bytes of the data written
};
u32 win_reg_changed_count(const WinReg* r);
bool win_reg_changed_at(const WinReg* r, u32 i, WinRegChange* out);
