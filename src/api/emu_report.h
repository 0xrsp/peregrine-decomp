#pragma once
// Run report of a sandboxed Windows process (docs/notes/emu-sandbox.md), printed by emu_run --report (text + JSON):
// stop reason, API trace, files / registry written, network, processes / threads, COM, windows, exceptions.
#include "api/api.h"
#include "emu/win/sandbox.h"

// "module+0x1234" for an address (or the bare hex).
void emu_where(WinProcess* p, u64 va, char* buf, u32 cap);
// The calls of an API trace as text lines / a JSON list under `key`.
void emu_api_trace_out(CmdOut* o, WinProcess* p, const WinApiTrace* t, const char* key);
// The whole report as the "report" object.
void emu_report_out(CmdOut* o, WinProcess* p, u8 stop_reason);
// Parses --net-reply: entries "SPEC=TEXT" separated by ";;", SPEC = port | host | host:port | * ; TEXT with C escapes
// (\r \n \t \\ \xNN) or "@file" (bytes of a host file, read by the command, never by the guest). The replies point
// into `mem` (kept by the caller while the process is created). False + message on a malformed entry.
bool emu_parse_net_replies(const char* spec, Vec<WinNetReply>* out, Vec<char>* mem, char* err, u32 err_cap);
