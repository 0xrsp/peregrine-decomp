// `syscalls` / list_syscalls and `overlaps` / list_overlaps (analysis/lowlevel.h).
#include "api/api.h"
#include "analysis/lowlevel.h"
#include <stdio.h>
#include <string.h>

namespace {

const ArgDesc s_syscall_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Only syscalls whose name contains this text" },
    PAGING_ARGS,
};

void write_func(CmdCtx* ctx, CmdOut* o, u32 func) {
    char buf[256];
    const char* n = func != NONE ? an_func_name(ctx->an, func, buf, sizeof(buf)) : "";
    out_str(o, "function", n);
}

bool cmd_syscalls(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    const char* filter = arg_str(args, "filter");
    Pager pg;
    pager_init(&pg, ctx, args);
    out_text(o, "%-16s  %-12s  %-9s  %6s  %-28s  %s\n", "address", "abi", "kind", "number", "name", "function");
    out_list_begin(o, "syscalls");
    for (u32 i = 0; i < a->syscall_count; ++i) {
        const SyscallSite& s = a->syscalls[i];
        if (filter && !text_matches(s.name ? s.name : "", filter)) continue;
        if (!pager_take(&pg, o)) continue;
        out_obj_begin(o, nullptr);
        out_hex(o, "address", ctx_va(ctx, s.insn));
        out_text(o, "  ");
        out_str(o, "abi", syscall_abi_name(s.abi), -12);
        out_text(o, "  ");
        out_str(o, "kind", syscall_kind_name(s.kind), -9);
        out_text(o, "  ");
        if (s.number != NONE) out_u64(o, "number", s.number, 6);
        else out_text(o, "%6s", "?");
        out_text(o, "  ");
        out_str(o, "name", s.name ? s.name : "?", -28);
        out_text(o, "  ");
        write_func(ctx, o, s.func);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "syscall sites");
    return true;
}

const CmdDesc s_syscalls = { "list_syscalls", "syscalls",
                             "System call sites with numbers and names (Linux x86-64 / i386 tables, Windows ntdll / win32u)",
                             CG_LISTS, CMD_ARGS(s_syscall_args), CMD_PAGED, cmd_syscalls };
CMD_REGISTER(s_syscalls);

const ArgDesc s_overlap_args[] = {
    PAGING_ARGS,
};

bool cmd_overlaps(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    Pager pg;
    pager_init(&pg, ctx, args);
    out_text(o, "%-16s  %-40s  %-16s  %s\n", "address", "overlapping instruction", "shares bytes of", "function");
    out_list_begin(o, "overlaps");
    for (u32 i = 0; i < a->overlap_count; ++i) {
        const OverlapInsn& ov = a->overlaps[i];
        if (!pager_take(&pg, o)) continue;
        char text[256];
        an_format_insn(a, ov.rva, text, sizeof(text));
        out_obj_begin(o, nullptr);
        out_hex(o, "address", ctx_va(ctx, ov.rva));
        out_text(o, "  ");
        out_str(o, "text", text, -40);
        out_text(o, "  ");
        out_hex(o, "overlapped", ctx_va(ctx, ov.overlapped));
        out_text(o, "  ");
        write_func(ctx, o, an_func_containing(a, ov.overlapped));
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "overlapping instructions");
    return true;
}

const CmdDesc s_overlaps = { "list_overlaps", "overlaps",
                             "Instructions of overlapping streams (jumps into the middle of an instruction)", CG_LISTS,
                             CMD_ARGS(s_overlap_args), CMD_PAGED, cmd_overlaps };
CMD_REGISTER(s_overlaps);

}  // namespace
