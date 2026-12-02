// A minimal win32k for user32's process initialization (sys.h, docs/notes/emu-bringup.md). Console programs load
// user32 indirectly (where / whoami / findstr ... through shlwapi / advapi32 dependencies); its DllMain
// (UserClientDllInitialize, read from user32 26100) connects to csrss' server DLL 3 with a 0x248-byte USERCONNECT and
// copies USERCONNECT.siClient (SHAREDINFO, 0x240 bytes at +8) into gSharedInfo, then reads psi->dwSRVIFlags at once.
// SHAREDINFO (x64): psi (SERVERINFO*) @0x00, aheList (HANDLEENTRY*) @0x08, HeEntrySize @0x10, pDispInfo @0x18,
// ulSharedDelta @0x20, awmControl[31] (WNDMSG {maxMsgs, abMsgs}) @0x28, DefWindowMsgs @0x218, DefWindowSpecMsgs @0x228.
// The shared view is read-only guest memory (win32k's desktop heap / shared section stand-in) with an all-zero
// SERVERINFO, an empty handle table and an empty DISPLAYINFO: enough for console programs that never create windows.
#include "emu/win/sys.h"
#include <windows.h>
#include <string.h>

namespace {

constexpr u64 USER_SHARED_SIZE = 0x40000;
constexpr u32 USER_PSI_OFF = 0x0000;         // SERVERINFO
constexpr u32 USER_AHE_OFF = 0x10000;        // HANDLEENTRY[]
constexpr u32 USER_DISP_OFF = 0x30000;       // DISPLAYINFO
constexpr u32 USER_HE_SIZE = 0x18;           // sizeof(HANDLEENTRY): phead, pOwner, bType, bFlags, wUniq
constexpr u32 USERCONNECT_SI = 0x08;         // USERCONNECT.siClient
constexpr u32 DISP_MONITOR_OFF = 0x1000;     // the primary MONITOR, after DISPLAYINFO

// SERVERINFO fields user32 reads without a system call (offsets read from user32 26100's OemToCharA / CharToOemA).
constexpr u32 SI_OEM_TO_ANSI = 0x564, SI_ANSI_TO_OEM = 0x664;

// The character tables between the guest's ANSI (1252) and OEM (437) code pages (PEB ActiveCodePage / OemCodePage),
// as win32k builds them: each byte through Unicode, best fit, unmappable -> '?'. Standard code pages: the result is
// the same on every Windows host.
void build_char_tables(u8* oem_to_ansi, u8* ansi_to_oem) {
    for (u32 i = 0; i < 256; ++i) {
        const char c = (char)i;
        wchar_t w;
        char out;
        oem_to_ansi[i] = MultiByteToWideChar(437, 0, &c, 1, &w, 1) == 1 && WideCharToMultiByte(1252, 0, &w, 1, &out, 1, nullptr, nullptr) == 1
                             ? (u8)out : (u8)'?';
        ansi_to_oem[i] = MultiByteToWideChar(1252, 0, &c, 1, &w, 1) == 1 && WideCharToMultiByte(437, 0, &w, 1, &out, 1, nullptr, nullptr) == 1
                             ? (u8)out : (u8)'?';
    }
}

bool user_shared(WinSyscall* sc, u64* base) {
    WinSys* s = sc->proc->sys;
    if (!s->user_shared) {
        u64 va;
        if (!emu_mem_find_free(&sc->e->mem, 0x10000, 0x7FF000000000ull, USER_SHARED_SIZE, 0x10000, true, &va)) return false;
        if (emu_mem_map(&sc->e->mem, va, USER_SHARED_SIZE, EMU_PROT_R, EMU_MEM_MAPPED) != EMU_MEM_OK) return false;
        u8 o2a[256], a2o[256];
        build_char_tables(o2a, a2o);
        emu_mem_poke(&sc->e->mem, va + USER_PSI_OFF + SI_OEM_TO_ANSI, o2a, 256);
        emu_mem_poke(&sc->e->mem, va + USER_PSI_OFF + SI_ANSI_TO_OEM, a2o, 256);
        // DISPLAYINFO.pMonitorPrimary (+0x08, a desktop-heap pointer: + ulSharedDelta = 0) -> one 1920x1080 monitor at
        // 96 DPI: rcMonitor @0x1C, rcWork @0x2C, DPI words @0x3C / @0x3E (user32 26100 scales rectangles with
        // MulDiv(v, dpi, monitor dpi) and faults on a null monitor; comctl32's DllMain gets there)
        const u64 mon = va + USER_DISP_OFF + DISP_MONITOR_OFF;
        emu_mem_poke(&sc->e->mem, va + USER_DISP_OFF + 0x08, &mon, 8);
        const i32 rc[8] = { 0, 0, 1920, 1080, 0, 0, 1920, 1040 };
        emu_mem_poke(&sc->e->mem, mon + 0x1C, rc, sizeof(rc));
        const u16 dpi[2] = { 96, 96 };
        emu_mem_poke(&sc->e->mem, mon + 0x3C, dpi, sizeof(dpi));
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
