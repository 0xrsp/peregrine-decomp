// emu_run: runs an x64 Windows executable in the emulator sandbox (DESIGN.md §6.18 step 3, src/emu/win/boot.h): the
// real DLLs of a DLL folder, emulated NT system calls, nothing executed on the host. Prints the captured console
// output, exit status, stop reason and (optionally) the system call trace.
#include "api/api.h"
#include "api/emu_report.h"
#include "emu/win/apitrace.h"
#include "emu/win/boot.h"
#include "emu/win/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

const ArgDesc s_emu_run_args[] = {
    { "path", ARG_STRING, ARGF_POSITIONAL, "Executable to run (default: the open program's file)" },
    { "dlls", ARG_STRING, 0, "Folder with the real system DLLs, only read (default: the host's System32)" },
    { "max_insns", ARG_STRING, 0, "Instruction limit for the whole run (default 100000000)" },
    { "time_ms", ARG_U32, 0, "Wall-clock limit in milliseconds (default 30000)" },
    { "trace", ARG_STRING, 0, "syscalls: every system call; api: also calls from the sample into DLL exports; api-all: every cross-module export call" },
    { "trace_limit", ARG_U32, 0, "Maximum trace lines (default 2000)" },
    { "args", ARG_STRING, 0, "Command-line arguments after the program name" },
    { "stop_on_unknown", ARG_BOOL, 0, "Stop at the first system call that has no implementation" },
    { "console", ARG_BOOL, 0, "Standard handles are a console (ConDrv) instead of pipes" },
    { "stdin", ARG_STRING, 0, "Text served as standard input" },
    { "itrace", ARG_STRING, 0, "Instruction trace FROM:COUNT (instruction counts): every instruction with the GPRs" },
    { "report", ARG_BOOL, 0, "Run report: API trace, files / registry written, network, processes / threads, exceptions" },
    { "sinkhole", ARG_STRING, 0, "IPv4 address every DNS name resolves to (default: one per name in 192.0.2.0/24)" },
    { "net_reply", ARG_STRING, 0, "Canned network replies: SPEC=TEXT;;... (SPEC port | host | host:port | *, TEXT with \\r\\n escapes or @file)" },
    { "quantum", ARG_U32, 0, "Instructions per thread time slice (default 100000)" },
};

struct EmuRunTraceRec {
    u32 nr, tid, status;
    u64 args[4];
    u64 caller;         // return address into the caller of the Nt* stub
    char object[120];   // object name / string argument (OBJECT_ATTRIBUTES or UNICODE_STRING), UTF-8
};

// System calls whose trace line shows a name: the argument holding OBJECT_ATTRIBUTES (oa) or a UNICODE_STRING.
struct EmuRunNamedArg {
    const char* name;
    u8 arg;
    bool oa;
};
const EmuRunNamedArg s_named[] = {
    { "NtCreateFile", 2, true }, { "NtOpenFile", 2, true }, { "NtQueryAttributesFile", 0, true },
    { "NtQueryFullAttributesFile", 0, true }, { "NtDeleteFile", 0, true }, { "NtOpenSection", 2, true },
    { "NtCreateSection", 2, true }, { "NtOpenKey", 2, true }, { "NtOpenKeyEx", 2, true }, { "NtCreateKey", 2, true },
    { "NtOpenDirectoryObject", 2, true }, { "NtOpenSymbolicLinkObject", 2, true }, { "NtCreateEvent", 2, true },
    { "NtOpenEvent", 2, true }, { "NtCreateMutant", 2, true }, { "NtOpenMutant", 2, true },
    { "NtCreateNamedPipeFile", 2, true }, { "NtQueryValueKey", 1, false }, { "NtAlpcConnectPort", 1, false },
    { "NtSecureConnectPort", 1, false }, { "NtConnectPort", 1, false },
};

void object_name(WinProcess* p, WinSyscall* sc, char* out, u32 cap) {
    out[0] = 0;
    for (const EmuRunNamedArg& n : s_named) {
        if (strcmp(n.name, sc->name)) continue;
        u64 us = win_sys_arg(sc, n.arg);
        if (us && n.oa && !win_read(p, us + 0x10, &us, 8)) return;     // OBJECT_ATTRIBUTES.ObjectName
        wchar_t w[120];
        if (us && win_read_ustr(p, us, w, ARRAY_COUNT(w), nullptr)) utf8_from_wide(out, cap, w);
        return;
    }
}

struct EmuRunTrace {
    Vec<EmuRunTraceRec> recs;
    u32 limit;
    u64 total;
};

void on_syscall(WinProcess* p, const WinSyscall* sc, u32 status) {
    EmuRunTrace* t = (EmuRunTrace*)p->trace_user;
    ++t->total;
    if (t->recs.count >= t->limit) return;
    EmuRunTraceRec* r = vec_push(&t->recs);
    if (!r) return;
    r->nr = sc->nr;
    r->tid = sc->thread ? sc->thread->tid : 0;
    r->status = sc->no_result || sc->block ? ~0u : status;
    WinSyscall copy = *sc;
    for (u32 i = 0; i < 4; ++i) r->args[i] = win_sys_arg(&copy, i);
    // The stub is `... syscall; ret`: [rsp] is the caller (unless the handler replaced the whole context).
    if (sc->no_result || !win_read(p, sc->e->cpu.gpr[EMU_RSP], &r->caller, 8)) r->caller = sc->e->cpu.gpr[EMU_RCX];
    object_name(p, &copy, r->object, sizeof(r->object));
}

// --itrace FROM:COUNT: instructions with icount in [from, from + count), recorded by a code hook over the user range.
struct EmuRunItraceRec {
    u64 icount, va;
    u64 gpr[16];
    u64 rflags;
};
struct EmuRunItrace {
    u64 from, count;
    Vec<EmuRunItraceRec> recs;
};

u32 on_itrace(Emu* e, u64 va, void* user) {
    EmuRunItrace* t = (EmuRunItrace*)user;
    if (e->icount < t->from || e->icount - t->from >= t->count || t->recs.count >= 100000) return EMU_HOOK_CONTINUE;
    EmuRunItraceRec* r = vec_push(&t->recs);
    if (!r) return EMU_HOOK_CONTINUE;
    r->icount = e->icount;
    r->va = va;
    memcpy(r->gpr, e->cpu.gpr, sizeof(r->gpr));
    r->rflags = e->cpu.rflags;
    return EMU_HOOK_CONTINUE;
}

void where(WinProcess* p, u64 va, char* buf, u32 cap) { emu_where(p, va, buf, cap); }

void out_console(CmdOut* o, const char* key, WinProcess* p, u32 stream) {
    u32 n = 0;
    const u8* data = p->sys && p->sys->con ? win_console_output(p->sys->con, stream, &n) : nullptr;
    char* s = (char*)malloc(n + 1);
    if (!s) return;
    if (n) memcpy(s, data, n);
    s[n] = 0;
    out_json_str(o, key, s);
    if (n) out_text(o, "---- %s (%u bytes) ----\n%s%s", key, n, s, s[n - 1] == '\n' ? "" : "\n");
    free(s);
}

bool cmd_emu_run(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* path = arg_str(args, "path", ctx->prog ? ctx->prog->path : nullptr);
    if (!path || !*path) return out_error(o, "no executable given");
    wchar_t wpath[1024], wdlls[520], wargs[1024], cmdline[2048], name[260];
    if (!wide_from_utf8(wpath, ARRAY_COUNT(wpath), path)) return out_error(o, "bad path");
    MappedFile f;
    if (!file_map(&f, wpath)) return out_error(o, "can't read %s", path);
    const char* dlls = arg_str(args, "dlls");
    if (dlls && !wide_from_utf8(wdlls, ARRAY_COUNT(wdlls), dlls)) return out_error(o, "bad --dlls path");
    const char* maxs = arg_str(args, "max_insns");
    const u64 max_insns = maxs ? strtoull(maxs, nullptr, 0) : 100000000ull;
    const char* trace = arg_str(args, "trace");
    const bool api_all = trace && !strcmp(trace, "api-all");
    const bool api = trace && (api_all || !strcmp(trace, "api"));
    const bool tracing = trace && (api || !strcmp(trace, "syscalls"));
    if (trace && !tracing) return out_error(o, "--trace takes syscalls, api or api-all");

    const wchar_t* slash = wcsrchr(wpath, L'\\');
    const wchar_t* fslash = wcsrchr(wpath, L'/');
    if (fslash > slash) slash = fslash;
    wcsncpy_s(name, ARRAY_COUNT(name), slash ? slash + 1 : wpath, _TRUNCATE);
    WinProcessOpts po = {};
    po.dll_dir = dlls ? wdlls : nullptr;
    po.stop_on_unknown_syscall = arg_bool(args, "stop_on_unknown");
    po.image_host = wpath;
    po.console_mode = arg_bool(args, "console");
    const char* in = arg_str(args, "stdin");
    if (in) {
        po.stdin_data = in;
        po.stdin_size = (u32)strlen(in);
    }
    const char* a = arg_str(args, "args");
    if (a) {
        if (!wide_from_utf8(wargs, ARRAY_COUNT(wargs), a)) return out_error(o, "bad --args");
        _snwprintf_s(cmdline, ARRAY_COUNT(cmdline), _TRUNCATE, L"\"C:\\Users\\User\\Desktop\\%s\" %s", name, wargs);
        po.command_line = cmdline;
    }

    // sandbox environment: API trace, fake network
    const bool report = arg_bool(args, "report");
    WinSandboxConfig sc = {};
    Vec<WinNetReply> replies = {};
    Vec<char> reply_mem = {};
    if (const char* sh = arg_str(args, "sinkhole")) {
        unsigned a0, a1, a2, a3;
        char tail;
        if (sscanf_s(sh, "%u.%u.%u.%u%c", &a0, &a1, &a2, &a3, &tail, 1) != 4 || a0 > 255 || a1 > 255 || a2 > 255 || a3 > 255) {
            file_unmap(&f);
            return out_error(o, "--sinkhole takes an IPv4 address");
        }
        sc.sinkhole_ip = a0 << 24 | a1 << 16 | a2 << 8 | a3;
    }
    if (const char* nr = arg_str(args, "net_reply")) {
        char perr[300] = "";
        if (!emu_parse_net_replies(nr, &replies, &reply_mem, perr, sizeof(perr))) {
            vec_free(&replies);
            vec_free(&reply_mem);
            file_unmap(&f);
            return out_error(o, "%s", perr);
        }
        sc.replies = replies.data;
        sc.reply_count = replies.count;
    }
    sc.api_trace = api_all ? WIN_TRACE_ALL : api || report ? WIN_TRACE_SAMPLE : WIN_TRACE_OFF;
    sc.trace_limit = arg_u32(args, "trace_limit", report && !tracing ? 5000 : 2000);
    po.sandbox = &sc;
    po.quantum = arg_u32(args, "quantum", 0);

    Emu e;
    if (!emu_init(&e, nullptr)) {
        vec_free(&replies);
        vec_free(&reply_mem);
        file_unmap(&f);
        return out_error(o, "out of memory");
    }
    WinProcess p = {};
    EmuRunTrace tr = {};
    tr.limit = arg_u32(args, "trace_limit", 2000);
    if (tracing) {
        p.on_syscall = on_syscall;
        p.trace_user = &tr;
    }
    char err[300];
    bool ok = win_process_create(&p, &e, f.data, f.size, name, &po, err, sizeof(err));
    if (!ok) {
        win_process_free(&p);
        emu_free(&e);
        vec_free(&replies);
        vec_free(&reply_mem);
        file_unmap(&f);
        return out_error(o, "%s", err);
    }
    WinBoot* b = p.boot;
    char w[160];
    out_text(o, "image    ");
    out_hex(o, "image_base", b->image_base);
    out_text(o, "  entry ");
    out_hex(o, "entry", b->image_entry);
    out_text(o, "\nntdll    ");
    out_hex(o, "ntdll_base", b->ntdll_base);
    out_text(o, "  version %u.%u.%u.%u\npeb      ", b->version[0], b->version[1], b->version[2], b->version[3]);
    out_hex(o, "peb", p.peb);
    out_text(o, "\n");
    out_json_u64(o, "os_build", b->version[2]);

    EmuRunItrace it = {};
    u32 it_hook = 0;
    if (const char* its = arg_str(args, "itrace")) {
        char* end = nullptr;
        it.from = strtoull(its, &end, 0);
        it.count = end && *end == ':' ? strtoull(end + 1, nullptr, 0) : 100;
        it_hook = emu_hook_code(&e, 0x10000, 0x800000000000ull, on_itrace, &it);
    }

    WinRunOpts ro = {};
    ro.max_insns = max_insns;
    ro.time_ms = arg_u32(args, "time_ms", 30000);
    const u8 why = win_process_run(&p, &ro);

    out_text(o, "stop     ");
    out_str(o, "stop", p.exited ? "exited" : emu_stop_name(why));
    out_text(o, ": ");
    out_str(o, "message", b->stop_msg);
    out_text(o, "\nrip      ");
    where(&p, e.cpu.rip, w, sizeof(w));
    out_str(o, "rip", w);
    out_text(o, "\ninsns    ");
    out_u64(o, "instructions", e.icount);
    out_text(o, "  threads %u  exceptions %llu\n", p.threads.count, (unsigned long long)b->exceptions);
    out_json_u64(o, "exceptions", b->exceptions);
    if (p.exited) {
        out_text(o, "exit     ");
        out_u64(o, "exit_code", p.exit_code);
        out_text(o, " (0x%X)\n", p.exit_code);
    }
    if (b->exceptions) {
        where(&p, b->last_exception_address, w, sizeof(w));
        out_text(o, "last exception 0x%08X at %s\n", b->last_exception_code, w);
    }
    out_console(o, "stdout", &p, WIN_CON_STDOUT);
    out_console(o, "stderr", &p, WIN_CON_STDERR);

    if (tracing) {
        out_text(o, "---- system calls (%llu, %u shown) ----\n", (unsigned long long)tr.total, tr.recs.count);
        out_list_begin(o, "syscalls");
        for (u32 i = 0; i < tr.recs.count; ++i) {
            const EmuRunTraceRec& r = tr.recs.data[i];
            const char* n = r.nr < p.sys_count && p.sys_name[r.nr] ? p.sys_name[r.nr] : "?";
            where(&p, r.caller, w, sizeof(w));
            out_obj_begin(o, nullptr);
            out_text(o, "%5u ", r.tid);
            out_json_u64(o, "tid", r.tid);
            out_str(o, "name", n, -28);
            out_text(o, "(%llX, %llX, %llX, %llX)", (unsigned long long)r.args[0], (unsigned long long)r.args[1],
                     (unsigned long long)r.args[2], (unsigned long long)r.args[3]);
            if (r.object[0]) out_text(o, " \"%s\"", r.object);
            out_json_str(o, "object", r.object);
            if (r.status == ~0u) out_text(o, " -> (continued)");
            else out_text(o, " -> %08X", r.status);
            out_json_u64(o, "status", r.status);
            out_text(o, "  from %s\n", w);
            out_json_str(o, "from", w);
            out_obj_end(o);
        }
        out_list_end(o);
    }
    const WinSandbox* sb = win_sandbox(&p);
    if (api && !report) {
        if (sb && sb->trace) {
            out_text(o, "---- API calls (%llu, %u shown) ----\n", (unsigned long long)sb->trace->total, sb->trace->calls.count);
            emu_api_trace_out(o, &p, sb->trace, "api");
        } else {
            out_text(o, "(API trace not available)\n");
        }
    }
    if (it_hook) {
        emu_hook_code_remove(&e, it_hook);
        out_text(o, "---- instructions (%u) ----\n", it.recs.count);
        static const char* const rn[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                            "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15" };
        for (u32 i = 0; i < it.recs.count; ++i) {
            const EmuRunItraceRec& r = it.recs.data[i];
            char dis[128] = "?";
            emu_format_insn(&e, r.va, dis, sizeof(dis));
            where(&p, r.va, w, sizeof(w));
            out_text(o, "%llu %s  %-40s fl=%llX", (unsigned long long)r.icount, w, dis, (unsigned long long)r.rflags);
            // registers that changed since the previous record (all on the first)
            for (u32 k = 0; k < 16; ++k)
                if (!i || r.gpr[k] != it.recs.data[i - 1].gpr[k]) out_text(o, " %s=%llX", rn[k], (unsigned long long)r.gpr[k]);
            out_text(o, "\n");
        }
        vec_free(&it.recs);
    }
    if (b->unimplemented.count) {
        out_text(o, "---- system calls without an implementation ----\n");
        out_list_begin(o, "unimplemented");
        for (u32 i = 0; i < b->unimplemented.count; ++i) {
            const WinSysStat& s = b->unimplemented.data[i];
            out_obj_begin(o, nullptr);
            out_str(o, "name", s.name, -40);
            out_text(o, " 0x%04X  ", s.nr);
            out_u64(o, "calls", s.calls);
            out_text(o, " calls\n");
            out_obj_end(o);
        }
        out_list_end(o);
    }
    if (p.sys && p.sys->note_count) {
        out_text(o, "---- unimplemented requests (system call notes) ----\n");
        out_list_begin(o, "notes");
        for (u32 i = 0; i < p.sys->note_count; ++i) {
            out_obj_begin(o, nullptr);
            out_str(o, "note", win_sys_note_at(&p, i));
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
    }
    if (report) emu_report_out(o, &p, why);
    vec_free(&tr.recs);
    win_process_free(&p);
    emu_free(&e);
    vec_free(&replies);
    vec_free(&reply_mem);
    file_unmap(&f);
    return true;
}

const CmdDesc s_emu_run = { "emu_run", "emu-run",
                            "Run an x64 Windows executable in the emulator sandbox (real DLLs, emulated system calls)",
                            CG_CODE, CMD_ARGS(s_emu_run_args), CMD_NO_PROGRAM | CMD_SLOW, cmd_emu_run };
CMD_REGISTER(s_emu_run);

}  // namespace
