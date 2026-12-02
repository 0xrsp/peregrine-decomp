// A minimal win32k for user32's process initialization (sys.h, docs/notes/emu-bringup.md). Console programs load
// user32 indirectly (where / whoami / findstr ... through shlwapi / advapi32 dependencies); its DllMain
// (UserClientDllInitialize, read from user32 26100) connects to csrss' server DLL 3 with a 0x248-byte USERCONNECT and
// copies USERCONNECT.siClient (SHAREDINFO, 0x240 bytes at +8) into gSharedInfo, then reads psi->dwSRVIFlags at once.
// SHAREDINFO (x64): psi (SERVERINFO*) @0x00, aheList (HANDLEENTRY*) @0x08, HeEntrySize @0x10, pDispInfo @0x18,
// ulSharedDelta @0x20, awmControl[31] (WNDMSG {maxMsgs, abMsgs}) @0x28, DefWindowMsgs @0x218, DefWindowSpecMsgs @0x228.
// The shared view is read-only guest memory (win32k's desktop heap / shared section stand-in) with an all-zero
// SERVERINFO, an empty handle table and an empty DISPLAYINFO: enough for console programs that never create windows.
#include "emu/win/sys.h"
#include <string.h>

namespace {

constexpr u64 USER_SHARED_SIZE = 0x40000;
constexpr u32 USER_PSI_OFF = 0x0000;         // SERVERINFO
constexpr u32 USER_AHE_OFF = 0x10000;        // HANDLEENTRY[]
constexpr u32 USER_DISP_OFF = 0x30000;       // DISPLAYINFO
constexpr u32 USER_HE_SIZE = 0x18;           // sizeof(HANDLEENTRY): phead, pOwner, bType, bFlags, wUniq
constexpr u32 USERCONNECT_SI = 0x08;         // USERCONNECT.siClient

bool user_shared(WinSyscall* sc, u64* base) {
    WinSys* s = sc->proc->sys;
    if (!s->user_shared) {
        u64 va;
        if (!emu_mem_find_free(&sc->e->mem, 0x10000, 0x7FF000000000ull, USER_SHARED_SIZE, 0x10000, true, &va)) return false;
        if (emu_mem_map(&sc->e->mem, va, USER_SHARED_SIZE, EMU_PROT_R, EMU_MEM_MAPPED) != EMU_MEM_OK) return false;
        s->user_shared = va;
    }
    *base = s->user_shared;
    return true;
}

}  // namespace

u32 win_user_connect(WinSyscall* sc, u64 info, u32 size) {
    WinProcess* p = sc->proc;
    if (size < USERCONNECT_SI + 0x28) return WIN_STATUS_INVALID_PARAMETER;
    u64 base;
    if (!user_shared(sc, &base)) return WIN_STATUS_NO_MEMORY;
    struct {
        u64 psi, ahe;
        u32 he_size, pad;
        u64 disp, delta;
    } si = { base + USER_PSI_OFF, base + USER_AHE_OFF, USER_HE_SIZE, 0, base + USER_DISP_OFF, 0 };
    if (!win_write(p, info + USERCONNECT_SI, &si, sizeof(si))) return WIN_STATUS_ACCESS_VIOLATION;
    win_sys_note(p, "user32 connected to a minimal win32k (no windows, empty SERVERINFO)");
    return WIN_STATUS_SUCCESS;
}
