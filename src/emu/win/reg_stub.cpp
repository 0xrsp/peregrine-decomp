// Placeholder of the virtual registry (reg.h) so the interface links: everything fails with
// STATUS_NOT_IMPLEMENTED / OBJECT_NAME_NOT_FOUND. The system-call / VFS part replaces this file with reg.cpp.
#include "emu/win/reg.h"
#include "emu/win/win.h"

WinReg* win_reg_create() { return nullptr; }
void win_reg_destroy(WinReg*) {}
bool win_reg_load_text(WinReg*, const char*) { return false; }
u32 win_reg_open(WinReg*, u32, const wchar_t*, u32, bool, u32*, bool*) { return WIN_STATUS_OBJECT_NAME_NOT_FOUND; }
u32 win_reg_query_value(WinReg*, u32, const wchar_t*, u32, u32*, void*, u32, u32*) { return WIN_STATUS_OBJECT_NAME_NOT_FOUND; }
u32 win_reg_set_value(WinReg*, u32, const wchar_t*, u32, u32, const void*, u32) { return WIN_STATUS_NOT_IMPLEMENTED; }
u32 win_reg_delete_value(WinReg*, u32, const wchar_t*, u32) { return WIN_STATUS_NOT_IMPLEMENTED; }
u32 win_reg_delete_key(WinReg*, u32) { return WIN_STATUS_NOT_IMPLEMENTED; }
u32 win_reg_enum_key(WinReg*, u32, u32, wchar_t*, u32, u32*) { return WIN_STATUS_NO_MORE_ENTRIES; }
u32 win_reg_enum_value(WinReg*, u32, u32, wchar_t*, u32, u32*, u32*, void*, u32, u32*) { return WIN_STATUS_NO_MORE_ENTRIES; }
