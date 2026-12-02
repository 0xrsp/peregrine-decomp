// Account-name APIs stubbed at the DLL boundary (apistub.h): the real ones ask lsass over RPC (LsaLookupSids2,
// LsaGetUserName), which the sandbox does not run. Answers come from the fake identity the token and the environment
// already use (sys.h: User / DESKTOP-PG01 / WIN_SYS_USER_SID, medium integrity) and the well-known SIDs a token
// holds. Behaviour per the API documentation: sizes in characters, ERROR_INSUFFICIENT_BUFFER with the needed size,
// ERROR_NONE_MAPPED for unknown SIDs.
#include "emu/win/apistub.h"
#include "emu/win/sys.h"
#include <stdio.h>
#include <string.h>
#include <wchar.h>

namespace {

constexpr u32 ERR_INSUFFICIENT_BUFFER = 122, ERR_INVALID_PARAMETER = 87, ERR_NONE_MAPPED = 1332,
              ERR_NOACCESS = 998;
constexpr const wchar_t* USER_NAME = L"User";
constexpr const wchar_t* COMPUTER = L"DESKTOP-PG01";

struct KnownSid {
    const char* sid;
    const wchar_t* name;
    const wchar_t* domain;
    u32 use;                // SID_NAME_USE
};

// SidTypeUser 1, Group 2, Domain 3, Alias 4, WellKnownGroup 5, Label 10, LogonSession 11
const KnownSid s_known[] = {
    { "S-1-1-0", L"Everyone", L"", 5 },
    { "S-1-2-0", L"LOCAL", L"", 5 },
    { "S-1-2-1", L"CONSOLE LOGON", L"", 5 },
    { "S-1-3-0", L"CREATOR OWNER", L"", 5 },
    { "S-1-5-2", L"NETWORK", L"NT AUTHORITY", 5 },
    { "S-1-5-4", L"INTERACTIVE", L"NT AUTHORITY", 5 },
    { "S-1-5-6", L"SERVICE", L"NT AUTHORITY", 5 },
    { "S-1-5-11", L"Authenticated Users", L"NT AUTHORITY", 5 },
    { "S-1-5-15", L"This Organization", L"NT AUTHORITY", 5 },
    { "S-1-5-18", L"SYSTEM", L"NT AUTHORITY", 5 },
    { "S-1-5-19", L"LOCAL SERVICE", L"NT AUTHORITY", 5 },
    { "S-1-5-20", L"NETWORK SERVICE", L"NT AUTHORITY", 5 },
    { "S-1-5-32-544", L"Administrators", L"BUILTIN", 4 },
    { "S-1-5-32-545", L"Users", L"BUILTIN", 4 },
    { "S-1-5-32-559", L"Performance Log Users", L"BUILTIN", 4 },
    { "S-1-5-64-10", L"NTLM Authentication", L"NT AUTHORITY", 5 },
    { "S-1-5-113", L"Local account", L"NT AUTHORITY", 5 },
    { "S-1-5-114", L"Local account and member of Administrators group", L"NT AUTHORITY", 5 },
    { "S-1-16-4096", L"Low Mandatory Level", L"Mandatory Label", 10 },
    { "S-1-16-8192", L"Medium Mandatory Level", L"Mandatory Label", 10 },
    { "S-1-16-12288", L"High Mandatory Level", L"Mandatory Label", 10 },
    { "S-1-16-16384", L"System Mandatory Level", L"Mandatory Label", 10 },
};

// A SID in guest memory as "S-1-5-21-...", false when unreadable / malformed.
bool read_sid(WinProcess* p, u64 va, char* out, u32 cap) {
    u8 h[8];
    if (!va || !win_read(p, va, h, 8) || h[0] != 1 || h[1] > 15) return false;
    u64 auth = 0;
    for (u32 i = 2; i < 8; ++i) auth = auth << 8 | h[i];
    u32 sub[15];
    if (h[1] && !win_read(p, va + 8, sub, 4u * h[1])) return false;
    u32 n = (u32)snprintf(out, cap, "S-1-%llu", (unsigned long long)auth);
    for (u32 i = 0; i < h[1] && n < cap; ++i) n += (u32)snprintf(out + n, cap - n, "-%u", sub[i]);
    return n < cap;
}

// Copies `s` to a guest buffer of *cch_ptr characters. Returns 0 on success (*cch = length without the null), else
// the error (*cch = the size needed, with the null). `with_null` = the success count includes the null (GetUserName).
u32 put_wstr(WinApiCallCtx* c, u64 buf, u64 cch_ptr, const wchar_t* s, bool with_null) {
    u32 cap = 0;
    if (!cch_ptr || !win_read(c->proc, cch_ptr, &cap, 4)) return ERR_NOACCESS;
    const u32 n = (u32)wcslen(s);
    if (!buf || cap < n + 1) {
        const u32 need = n + 1;
        win_write(c->proc, cch_ptr, &need, 4);
        return ERR_INSUFFICIENT_BUFFER;
    }
    if (!win_write(c->proc, buf, s, (n + 1) * 2)) return ERR_NOACCESS;
    const u32 got = with_null ? n + 1 : n;
    win_write(c->proc, cch_ptr, &got, 4);
    return 0;
}

u32 put_astr(WinApiCallCtx* c, u64 buf, u64 cch_ptr, const wchar_t* ws, bool with_null) {
    char s[128];
    u32 n = 0;
    for (; ws[n] && n + 1 < sizeof(s); ++n) s[n] = (char)ws[n];     // the identity strings are ASCII
    s[n] = 0;
    u32 cap = 0;
    if (!cch_ptr || !win_read(c->proc, cch_ptr, &cap, 4)) return ERR_NOACCESS;
    if (!buf || cap < n + 1) {
        const u32 need = n + 1;
        win_write(c->proc, cch_ptr, &need, 4);
        return ERR_INSUFFICIENT_BUFFER;
    }
    if (!win_write(c->proc, buf, s, n + 1)) return ERR_NOACCESS;
    const u32 got = with_null ? n + 1 : n;
    win_write(c->proc, cch_ptr, &got, 4);
    return 0;
}

bool finish(WinApiCallCtx* c, u32 err) {
    c->ret = err ? 0 : 1;
    if (err) win_api_set_last_error(c, err);
    return true;
}

// name / domain / use of a SID string; false = not mapped
bool lookup(const char* sid, const wchar_t** name, const wchar_t** domain, u32* use) {
    if (!strcmp(sid, WIN_SYS_USER_SID)) {
        *name = USER_NAME;
        *domain = COMPUTER;
        *use = 1;
        return true;
    }
    if (!strncmp(sid, "S-1-5-5-", 8)) {         // the logon session SID
        *name = L"LogonSessionId_0_131072";
        *domain = L"NT AUTHORITY";
        *use = 11;
        return true;
    }
    for (const KnownSid& k : s_known)
        if (!strcmp(sid, k.sid)) {
            *name = k.name;
            *domain = k.domain;
            *use = k.use;
            return true;
        }
    return false;
}

// LookupAccountSid(W|A)(System, Sid, Name, *cchName, Domain, *cchDomain, *peUse)
bool lookup_account_sid(WinApiCallCtx* c, bool wide) {
    char sid[200];
    if (!read_sid(c->proc, c->arg[1], sid, sizeof(sid))) return finish(c, ERR_INVALID_PARAMETER);
    const wchar_t *name, *domain;
    u32 use;
    if (!lookup(sid, &name, &domain, &use)) return finish(c, ERR_NONE_MAPPED);
    // both sizes are reported when either buffer is too small
    u32 e1 = wide ? put_wstr(c, c->arg[2], c->arg[3], name, false) : put_astr(c, c->arg[2], c->arg[3], name, false);
    u32 e2 = wide ? put_wstr(c, c->arg[4], c->arg[5], domain, false) : put_astr(c, c->arg[4], c->arg[5], domain, false);
    if (e1 || e2) return finish(c, e1 == ERR_NOACCESS || e2 == ERR_NOACCESS ? ERR_NOACCESS : ERR_INSUFFICIENT_BUFFER);
    if (c->arg[6]) win_write(c->proc, c->arg[6], &use, 4);
    return finish(c, 0);
}

}  // namespace

WIN_API_STUB(advapi32_GetUserNameW, "advapi32.dll", "GetUserNameW") {
    return finish(c, put_wstr(c, c->arg[0], c->arg[1], USER_NAME, true));
}

WIN_API_STUB(advapi32_GetUserNameA, "advapi32.dll", "GetUserNameA") {
    return finish(c, put_astr(c, c->arg[0], c->arg[1], USER_NAME, true));
}

// GetUserNameExW(Format, Buffer, *nSize): NameSamCompatible (2) and NameDisplay (3) for a local account; the
// directory formats fail like on a machine outside a domain.
WIN_API_STUB(sspicli_GetUserNameExW, "sspicli.dll", "GetUserNameExW") {
    const u32 fmt = (u32)c->arg[0] & 0xFFFF;
    if (fmt == 2) return finish(c, put_wstr(c, c->arg[1], c->arg[2], L"DESKTOP-PG01\\User", false));
    if (fmt == 3) return finish(c, put_wstr(c, c->arg[1], c->arg[2], USER_NAME, false));
    return finish(c, ERR_NONE_MAPPED);
}

WIN_API_STUB(advapi32_LookupAccountSidW, "advapi32.dll", "LookupAccountSidW") { return lookup_account_sid(c, true); }
WIN_API_STUB(advapi32_LookupAccountSidA, "advapi32.dll", "LookupAccountSidA") { return lookup_account_sid(c, false); }
WIN_API_STUB(sechost_LookupAccountSidLocalW, "sechost.dll", "LookupAccountSidLocalW") {
    // (Sid, Name, *cchName, Domain, *cchDomain, *peUse): the system-name argument dropped
    for (u32 i = 7; i > 0; --i) c->arg[i] = c->arg[i - 1];
    c->arg[0] = 0;
    return lookup_account_sid(c, true);
}

// ---- privileges (LookupPrivilegeValue / Name / DisplayName): the constant LUIDs of winnt.h, names from LSA ----

namespace {

struct Privilege {
    u32 luid;
    const char* name;
    const char* display;
};

const Privilege s_privs[] = {
    { 2, "SeCreateTokenPrivilege", "Create a token object" },
    { 3, "SeAssignPrimaryTokenPrivilege", "Replace a process level token" },
    { 4, "SeLockMemoryPrivilege", "Lock pages in memory" },
    { 5, "SeIncreaseQuotaPrivilege", "Adjust memory quotas for a process" },
    { 6, "SeMachineAccountPrivilege", "Add workstations to domain" },
    { 7, "SeTcbPrivilege", "Act as part of the operating system" },
    { 8, "SeSecurityPrivilege", "Manage auditing and security log" },
    { 9, "SeTakeOwnershipPrivilege", "Take ownership of files or other objects" },
    { 10, "SeLoadDriverPrivilege", "Load and unload device drivers" },
    { 11, "SeSystemProfilePrivilege", "Profile system performance" },
    { 12, "SeSystemtimePrivilege", "Change the system time" },
    { 13, "SeProfileSingleProcessPrivilege", "Profile single process" },
    { 14, "SeIncreaseBasePriorityPrivilege", "Increase scheduling priority" },
    { 15, "SeCreatePagefilePrivilege", "Create a pagefile" },
    { 16, "SeCreatePermanentPrivilege", "Create permanent shared objects" },
    { 17, "SeBackupPrivilege", "Back up files and directories" },
    { 18, "SeRestorePrivilege", "Restore files and directories" },
    { 19, "SeShutdownPrivilege", "Shut down the system" },
    { 20, "SeDebugPrivilege", "Debug programs" },
    { 21, "SeAuditPrivilege", "Generate security audits" },
    { 22, "SeSystemEnvironmentPrivilege", "Modify firmware environment values" },
    { 23, "SeChangeNotifyPrivilege", "Bypass traverse checking" },
    { 24, "SeRemoteShutdownPrivilege", "Force shutdown from a remote system" },
    { 25, "SeUndockPrivilege", "Remove computer from docking station" },
    { 26, "SeSyncAgentPrivilege", "Synchronize directory service data" },
    { 27, "SeEnableDelegationPrivilege", "Enable computer and user accounts to be trusted for delegation" },
    { 28, "SeManageVolumePrivilege", "Perform volume maintenance tasks" },
    { 29, "SeImpersonatePrivilege", "Impersonate a client after authentication" },
    { 30, "SeCreateGlobalPrivilege", "Create global objects" },
    { 31, "SeTrustedCredManAccessPrivilege", "Access Credential Manager as a trusted caller" },
    { 32, "SeRelabelPrivilege", "Modify an object label" },
    { 33, "SeIncreaseWorkingSetPrivilege", "Increase a process working set" },
    { 34, "SeTimeZonePrivilege", "Change the time zone" },
    { 35, "SeCreateSymbolicLinkPrivilege", "Create symbolic links" },
    { 36, "SeDelegateSessionUserImpersonatePrivilege", "Obtain an impersonation token for another user in the same session" },
};

constexpr u32 ERR_NO_SUCH_PRIVILEGE = 1313;

// A privilege name argument (UTF-16 or ANSI) -> table row.
const Privilege* priv_by_name(WinApiCallCtx* c, u64 va, bool wide) {
    char n[64];
    u32 i = 0;
    for (; i + 1 < sizeof(n); ++i) {
        u16 ch = 0;
        if (!win_read(c->proc, va + (wide ? 2ull * i : i), &ch, wide ? 2 : 1)) return nullptr;
        if (!ch) break;
        n[i] = ch < 0x80 ? (char)ch : '?';
    }
    n[i] = 0;
    for (const Privilege& p : s_privs)
        if (!_stricmp(p.name, n)) return &p;
    return nullptr;
}

bool put_str(WinApiCallCtx* c, u64 buf, u64 cch, const char* s, bool wide, u32* err) {
    wchar_t w[128];
    u32 i = 0;
    for (; s[i] && i + 1 < ARRAY_COUNT(w); ++i) w[i] = (wchar_t)s[i];
    w[i] = 0;
    *err = wide ? put_wstr(c, buf, cch, w, false) : put_astr(c, buf, cch, w, false);
    return !*err;
}

// LookupPrivilegeValue(W|A)(System, Name, *Luid)
bool priv_value(WinApiCallCtx* c, bool wide) {
    const Privilege* p = c->arg[1] ? priv_by_name(c, c->arg[1], wide) : nullptr;
    if (!p) return finish(c, ERR_NO_SUCH_PRIVILEGE);
    const u32 luid[2] = { p->luid, 0 };
    return finish(c, c->arg[2] && win_write(c->proc, c->arg[2], luid, 8) ? 0 : ERR_NOACCESS);
}

// LookupPrivilegeName(W|A)(System, *Luid, Name, *cchName)
bool priv_name(WinApiCallCtx* c, bool wide) {
    u32 luid[2];
    if (!c->arg[1] || !win_read(c->proc, c->arg[1], luid, 8)) return finish(c, ERR_NOACCESS);
    for (const Privilege& p : s_privs)
        if (p.luid == luid[0] && !luid[1]) {
            u32 err;
            put_str(c, c->arg[2], c->arg[3], p.name, wide, &err);
            return finish(c, err);
        }
    return finish(c, ERR_NO_SUCH_PRIVILEGE);
}

// LookupPrivilegeDisplayName(W|A)(System, Name, DisplayName, *cchDisplayName, *LanguageId)
bool priv_display(WinApiCallCtx* c, bool wide) {
    const Privilege* p = c->arg[1] ? priv_by_name(c, c->arg[1], wide) : nullptr;
    if (!p) return finish(c, ERR_NO_SUCH_PRIVILEGE);
    u32 err;
    if (!put_str(c, c->arg[2], c->arg[3], p->display, wide, &err)) return finish(c, err);
    const u32 lang = 0x409;
    if (c->arg[4]) win_write(c->proc, c->arg[4], &lang, 4);
    return finish(c, 0);
}

}  // namespace

WIN_API_STUB(advapi32_LookupPrivilegeValueW, "advapi32.dll", "LookupPrivilegeValueW") { return priv_value(c, true); }
WIN_API_STUB(advapi32_LookupPrivilegeValueA, "advapi32.dll", "LookupPrivilegeValueA") { return priv_value(c, false); }
WIN_API_STUB(advapi32_LookupPrivilegeNameW, "advapi32.dll", "LookupPrivilegeNameW") { return priv_name(c, true); }
WIN_API_STUB(advapi32_LookupPrivilegeNameA, "advapi32.dll", "LookupPrivilegeNameA") { return priv_name(c, false); }
WIN_API_STUB(advapi32_LookupPrivilegeDisplayNameW, "advapi32.dll", "LookupPrivilegeDisplayNameW") {
    return priv_display(c, true);
}
WIN_API_STUB(advapi32_LookupPrivilegeDisplayNameA, "advapi32.dll", "LookupPrivilegeDisplayNameA") {
    return priv_display(c, false);
}
