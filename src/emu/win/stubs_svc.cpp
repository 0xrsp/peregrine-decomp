// Service control manager at the DLL boundary (sandbox.h): the sandbox has no services.exe (its RPC endpoint is not
// found), so sechost's SCM client exports are answered here. Services the guest creates exist for the rest of the run
// (open / start / stop / delete succeed on them; every other service does not exist); creation, start, control and
// deletion are report events (persistence and driver loading show up there). advapi32's exports call into sechost, so
// the stubs sit there. A program started as a service gets ERROR_FAILED_SERVICE_CONTROLLER_CONNECT from
// StartServiceCtrlDispatcher, as outside the SCM.
#include "emu/win/apistub.h"
#include "emu/win/sandbox.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u64 SCM_HANDLE = 0xCE0004, SVC_BASE = 0xCE1000;
constexpr u32 ERROR_INVALID_HANDLE_ = 6, ERROR_SERVICE_DOES_NOT_EXIST = 1060, ERROR_SERVICE_EXISTS = 1073,
              ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063;
constexpr u32 MAX_SERVICES = 1024;

bool done(WinApiCallCtx* c, u64 ret, u32 err = 0) {
    win_api_set_last_error(c, err);
    c->ret = ret;
    return true;
}

void log_svc(WinProcess* p, const char* text) {
    if (WinSbEvent* ev = win_sb_event(p, WIN_SB_SERVICE)) ev->text = win_sb_text(p, text);
}

// Created service of a handle (index), -1 when not one of ours.
i32 svc_of(WinProcess* p, u64 h) {
    const WinSandbox* s = win_sandbox(p);
    if (!s || h < SVC_BASE || (h - SVC_BASE) % 4) return -1;
    const u64 i = (h - SVC_BASE) / 4;
    return i < s->services.count ? (i32)i : -1;
}

const char* svc_name(WinProcess* p, i32 i) {
    const WinSandbox* s = win_sandbox(p);
    return s && i >= 0 ? win_sb_str(s, s->services.data[i]) : "?";
}

// OpenSCManager(A|W)(machine, database, access)
bool open_scm(WinApiCallCtx* c, bool wide) {
    char machine[128];
    win_sb_read_str(c->proc, c->arg[0], wide, machine, sizeof(machine));
    if (machine[0]) {
        char t[200];
        snprintf(t, sizeof(t), "open SCM on \"%s\"", machine);     // a remote machine: lateral movement
        log_svc(c->proc, t);
    }
    return done(c, SCM_HANDLE);
}
WIN_API_STUB(sechost_OpenSCManagerW, "sechost.dll", "OpenSCManagerW") { return open_scm(c, true); }
WIN_API_STUB(sechost_OpenSCManagerA, "sechost.dll", "OpenSCManagerA") { return open_scm(c, false); }

// CreateService(A|W)(scm, name, display name, access, type, start type, error control, binary path, group, tag,
// dependencies, user, password)
bool create_service(WinApiCallCtx* c, bool wide) {
    WinProcess* p = c->proc;
    WinSandbox* s = win_sandbox(p);
    if (!s) return false;
    if (c->arg[0] != SCM_HANDLE) return done(c, 0, ERROR_INVALID_HANDLE_);
    char name[260], bin[600], user[128], t[1100];
    if (!win_sb_read_str(p, c->arg[1], wide, name, sizeof(name))) return done(c, 0, 123);        // ERROR_INVALID_NAME
    win_sb_read_str(p, c->arg[7], wide, bin, sizeof(bin));
    win_sb_read_str(p, c->arg[11], wide, user, sizeof(user));
    for (u32 i = 0; i < s->services.count; ++i)
        if (!_stricmp(win_sb_str(s, s->services.data[i]), name)) return done(c, 0, ERROR_SERVICE_EXISTS);
    if (s->services.count >= MAX_SERVICES) return done(c, 0, 1450);                          // ERROR_NO_SYSTEM_RESOURCES
    static const char* const starts[] = { "boot", "system", "auto", "demand", "disabled" };
    const u32 start = (u32)c->arg[5], type = (u32)c->arg[4];
    snprintf(t, sizeof(t), "create \"%s\": %s (%s start, %s%s%s)", name, bin, start < 5 ? starts[start] : "?",
             type & 3 ? "driver" : "service", user[0] ? ", user " : "", user);
    log_svc(p, t);
    const u32 text = win_sb_text(p, name);
    vec_push(&s->services, text);
    return done(c, SVC_BASE + 4ull * (s->services.count - 1));
}
WIN_API_STUB(sechost_CreateServiceW, "sechost.dll", "CreateServiceW") { return create_service(c, true); }
WIN_API_STUB(sechost_CreateServiceA, "sechost.dll", "CreateServiceA") { return create_service(c, false); }

// OpenService(A|W)(scm, name, access): only services this run created exist.
bool open_service(WinApiCallCtx* c, bool wide) {
    WinProcess* p = c->proc;
    const WinSandbox* s = win_sandbox(p);
    if (!s) return false;
    if (c->arg[0] != SCM_HANDLE) return done(c, 0, ERROR_INVALID_HANDLE_);
    char name[260];
    win_sb_read_str(p, c->arg[1], wide, name, sizeof(name));
    for (u32 i = 0; i < s->services.count; ++i)
        if (!_stricmp(win_sb_str(s, s->services.data[i]), name)) return done(c, SVC_BASE + 4ull * i);
    return done(c, 0, ERROR_SERVICE_DOES_NOT_EXIST);
}
WIN_API_STUB(sechost_OpenServiceW, "sechost.dll", "OpenServiceW") { return open_service(c, true); }
WIN_API_STUB(sechost_OpenServiceA, "sechost.dll", "OpenServiceA") { return open_service(c, false); }

bool svc_action(WinApiCallCtx* c, const char* what) {
    const i32 i = svc_of(c->proc, c->arg[0]);
    if (i < 0) return done(c, 0, ERROR_INVALID_HANDLE_);
    char t[320];
    snprintf(t, sizeof(t), "%s \"%s\"", what, svc_name(c->proc, i));
    log_svc(c->proc, t);
    return done(c, 1);
}
WIN_API_STUB(sechost_StartServiceW, "sechost.dll", "StartServiceW") { return svc_action(c, "start"); }
WIN_API_STUB(sechost_StartServiceA, "sechost.dll", "StartServiceA") { return svc_action(c, "start"); }
WIN_API_STUB(sechost_DeleteService, "sechost.dll", "DeleteService") { return svc_action(c, "delete"); }
WIN_API_STUB(sechost_ChangeServiceConfigW, "sechost.dll", "ChangeServiceConfigW") { return svc_action(c, "reconfigure"); }
WIN_API_STUB(sechost_ChangeServiceConfigA, "sechost.dll", "ChangeServiceConfigA") { return svc_action(c, "reconfigure"); }
WIN_API_STUB(sechost_ChangeServiceConfig2W, "sechost.dll", "ChangeServiceConfig2W") {
    return svc_of(c->proc, c->arg[0]) < 0 ? done(c, 0, ERROR_INVALID_HANDLE_) : done(c, 1);
}
WIN_API_STUB(sechost_ChangeServiceConfig2A, "sechost.dll", "ChangeServiceConfig2A") {
    return svc_of(c->proc, c->arg[0]) < 0 ? done(c, 0, ERROR_INVALID_HANDLE_) : done(c, 1);
}

// ControlService(service, control, SERVICE_STATUS*): the status says stopped after SERVICE_CONTROL_STOP, else running.
WIN_API_STUB(sechost_ControlService, "sechost.dll", "ControlService") {
    const i32 i = svc_of(c->proc, c->arg[0]);
    if (i < 0) return done(c, 0, ERROR_INVALID_HANDLE_);
    char t[320];
    snprintf(t, sizeof(t), "control %u \"%s\"", (u32)c->arg[1], svc_name(c->proc, i));
    log_svc(c->proc, t);
    u32 st[7] = { 0x10, (u32)c->arg[1] == 1 ? 1u : 4u, 0, 0, 0, 0, 0 };   // own process; STOPPED / RUNNING
    if (c->arg[2]) win_write(c->proc, c->arg[2], st, sizeof(st));
    return done(c, 1);
}

// QueryServiceStatus(service, SERVICE_STATUS*): created services run.
WIN_API_STUB(sechost_QueryServiceStatus, "sechost.dll", "QueryServiceStatus") {
    if (svc_of(c->proc, c->arg[0]) < 0) return done(c, 0, ERROR_INVALID_HANDLE_);
    const u32 st[7] = { 0x10, 4, 0, 0, 0, 0, 0 };
    if (!c->arg[1] || !win_write(c->proc, c->arg[1], st, sizeof(st))) return done(c, 0, 998);
    return done(c, 1);
}

WIN_API_STUB(sechost_CloseServiceHandle, "sechost.dll", "CloseServiceHandle") {
    return c->arg[0] == SCM_HANDLE || svc_of(c->proc, c->arg[0]) >= 0 ? done(c, 1) : done(c, 0, ERROR_INVALID_HANDLE_);
}

// The sample is not started by the SCM.
WIN_API_STUB(sechost_StartServiceCtrlDispatcherW, "sechost.dll", "StartServiceCtrlDispatcherW") {
    log_svc(c->proc, "StartServiceCtrlDispatcher (the program expects to run as a service)");
    return done(c, 0, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT);
}
WIN_API_STUB(sechost_StartServiceCtrlDispatcherA, "sechost.dll", "StartServiceCtrlDispatcherA") {
    log_svc(c->proc, "StartServiceCtrlDispatcher (the program expects to run as a service)");
    return done(c, 0, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT);
}

}  // namespace
