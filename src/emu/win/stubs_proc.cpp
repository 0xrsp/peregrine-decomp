// Processes and threads at the DLL boundary (sandbox.h): child processes are refused (the system call layer refuses
// NtCreateUserProcess too; here the command line is logged readably first), thread creation is observed for the run
// report and then runs the real code (CreateRemoteThreadEx -> NtCreateThreadEx on the deterministic scheduler).
#include "emu/win/apistub.h"
#include "emu/win/sandbox.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 ERROR_ACCESS_DENIED_ = 5;
constexpr u64 SE_ERR_ACCESSDENIED = 5;

void log_process(WinProcess* p, const char* how, u64 app, u64 cmd, bool wide) {
    WinSbEvent* ev = win_sb_event(p, WIN_SB_PROCESS);
    if (!ev) return;
    char a[300], cl[700], t[1100];
    win_sb_read_str(p, app, wide, a, sizeof(a));
    win_sb_read_str(p, cmd, wide, cl, sizeof(cl));
    if (cl[0] && a[0]) snprintf(t, sizeof(t), "%s (%s) via %s", cl, a, how);
    else snprintf(t, sizeof(t), "%s via %s", cl[0] ? cl : a, how);
    ev->text = win_sb_text(p, t);
}

// kernelbase!CreateProcessInternalW(token, application, command line, process attrs, thread attrs, inherit, flags, env,
// directory, startup info, process information, new token): every CreateProcess* / WinExec path ends here.
WIN_API_STUB(kernelbase_CreateProcessInternalW, "kernelbase.dll", "CreateProcessInternalW") {
    log_process(c->proc, "CreateProcess", c->arg[1], c->arg[2], true);
    if (WinSandbox* s = win_sandbox(c->proc))
        if (s->events.count) s->events.data[s->events.count - 1].value = c->arg[6];    // creation flags
    win_api_set_last_error(c, ERROR_ACCESS_DENIED_);
    c->ret = 0;
    return true;
}

// shell32!ShellExecuteEx(W|A)(SHELLEXECUTEINFO*: x64 lpVerb 16, lpFile 24, lpParameters 32, hInstApp 56)
bool shell_execute_ex(WinApiCallCtx* c, bool wide) {
    WinProcess* p = c->proc;
    u64 f[3] = {};
    if (!c->arg[0] || !win_read(p, c->arg[0] + 16, f, sizeof(f))) {
        win_api_set_last_error(c, 87);
        c->ret = 0;
        return true;
    }
    char verb[64], file[400], params[600], t[1100];
    win_sb_read_str(p, f[0], wide, verb, sizeof(verb));
    win_sb_read_str(p, f[1], wide, file, sizeof(file));
    win_sb_read_str(p, f[2], wide, params, sizeof(params));
    if (WinSbEvent* ev = win_sb_event(p, WIN_SB_PROCESS)) {
        snprintf(t, sizeof(t), "%s%s%s %s via ShellExecuteEx", verb, verb[0] ? " " : "", file, params);
        ev->text = win_sb_text(p, t);
    }
    win_write(p, c->arg[0] + 56, &SE_ERR_ACCESSDENIED, 8);
    win_api_set_last_error(c, ERROR_ACCESS_DENIED_);
    c->ret = 0;
    return true;
}
WIN_API_STUB(shell32_ShellExecuteExW, "shell32.dll", "ShellExecuteExW") { return shell_execute_ex(c, true); }
WIN_API_STUB(shell32_ShellExecuteExA, "shell32.dll", "ShellExecuteExA") { return shell_execute_ex(c, false); }

// ShellExecute(W|A)(hwnd, operation, file, parameters, directory, show) -> HINSTANCE <= 32 on failure
bool shell_execute(WinApiCallCtx* c, bool wide) {
    WinProcess* p = c->proc;
    char op[64], file[400], params[600], t[1100];
    win_sb_read_str(p, c->arg[1], wide, op, sizeof(op));
    win_sb_read_str(p, c->arg[2], wide, file, sizeof(file));
    win_sb_read_str(p, c->arg[3], wide, params, sizeof(params));
    if (WinSbEvent* ev = win_sb_event(p, WIN_SB_PROCESS)) {
        snprintf(t, sizeof(t), "%s%s%s %s via ShellExecute", op, op[0] ? " " : "", file, params);
        ev->text = win_sb_text(p, t);
    }
    win_api_set_last_error(c, ERROR_ACCESS_DENIED_);
    c->ret = SE_ERR_ACCESSDENIED;
    return true;
}
WIN_API_STUB(shell32_ShellExecuteW, "shell32.dll", "ShellExecuteW") { return shell_execute(c, true); }
WIN_API_STUB(shell32_ShellExecuteA, "shell32.dll", "ShellExecuteA") { return shell_execute(c, false); }

// Threads: observed, then the real code runs. CreateRemoteThreadEx(process, attrs, stack, start, parameter, flags, ...)
// (CreateThread / CreateRemoteThread end here); ntdll!RtlCreateUserThread(process, sd, suspended, zero bits, reserve,
// commit, start, parameter, ...) for code that skips kernelbase.
void log_thread(WinProcess* p, u64 process, u64 start, u64 param, const char* how) {
    WinSbEvent* ev = win_sb_event(p, WIN_SB_THREAD);
    if (!ev) return;
    ev->value = start;
    ev->value2 = param;
    ev->ip = process != ~0ull;      // another process (refused by the system call layer)
    char where[96], t[160];
    u64 base;
    if (win_image_name_at(p, start, where, sizeof(where), &base))
        snprintf(t, sizeof(t), "%s+0x%llX via %s", where, (unsigned long long)(start - base), how);
    else snprintf(t, sizeof(t), "0x%llX via %s", (unsigned long long)start, how);
    ev->text = win_sb_text(p, t);
}
WIN_API_STUB(kernelbase_CreateRemoteThreadEx, "kernelbase.dll", "CreateRemoteThreadEx") {
    log_thread(c->proc, c->arg[0], c->arg[3], c->arg[4], "CreateThread");
    return false;
}
WIN_API_STUB(ntdll_RtlCreateUserThread, "ntdll.dll", "RtlCreateUserThread") {
    log_thread(c->proc, c->arg[0], c->arg[6], c->arg[7], "RtlCreateUserThread");
    return false;
}

}  // namespace
