#include "core/pg_runtime.h"
#include "core/ram_budget.h"
#include "zc/crash.h"
#include "zc/harden.h"
#include "zc/jobs.h"
#include <Zydis.h>
#include <stdio.h>

// Before main (and before any static that could start a job): jobs.cpp's config is constant-initialized.
static const bool s_jobs_configured = [] {
    JobsConfig jc = {};
    jc.concurrency_limit = ram_budget_analysis_threads;
#ifdef PG_CRASH_REPORT
    jc.thread_init = crash_thread_init;
#endif
    jc.disable_env_var = "PG_NO_JOBS";
    jobs_configure(&jc);
    return true;
}();

static u32 crash_disasm(const u8* bytes, u32 len, u64 addr, char* out, u32 cap) {
    ZydisDecoder dec;
    ZydisFormatter fmt;
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatterInit(&fmt, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT_VISIBLE];
    ZydisDecoderContext dctx;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, &dctx, bytes, len, &insn))) return 0;
    if (insn.operand_count_visible &&
        !ZYAN_SUCCESS(ZydisDecoderDecodeOperands(&dec, &dctx, &insn, ops, insn.operand_count_visible)))
        return 0;
    if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&fmt, &insn, ops, insn.operand_count_visible, out, cap, addr,
                                                      nullptr)))
        snprintf(out, cap, "?");
    return insn.length;
}

static void crash_ram_line(char* out, u32 cap) {
    snprintf(out, cap, "RAM budget:     limit=%u GiB%s\n", ram_budget_get_gb(),
             ram_budget_sys_low_ram() ? " (low-RAM guard active)" : "");
}

void pg_crash_config(CrashConfig* cfg) {
    (void)s_jobs_configured;
    CrashConfig& c = *cfg;
    c = {};
    c.write_minidump = true;
    c.report_title = "PEREGRINE CRASH REPORT";
    c.display_name = "Peregrine";
    c.dialog_title = "Peregrine Debug Crash Report";
    c.local_dir_name = L"peregrine";
    c.dir_env_var = L"PEREGRINE_CRASH_DIR";
    c.no_dialog_env_var = L"PEREGRINE_NO_CRASH_DIALOG";
    c.disasm = crash_disasm;
    c.header_extra = crash_ram_line;
}

void pg_crash_init(const char* app_name, bool show_dialog, const wchar_t* dir, const wchar_t* thread_name) {
    CrashConfig c;
    pg_crash_config(&c);
    c.dir = dir;
    c.app_name = app_name;
    c.show_dialog = show_dialog;
    crash_init(&c);
    if (thread_name) crash_thread_init(thread_name);
}

void pg_harden_process() {
    harden_dll_search();
    harden_process(HARDEN_NO_LOW_LABEL_IMAGES | HARDEN_PREFER_SYSTEM32 | HARDEN_NO_EXTENSION_POINTS | HARDEN_PROCESS_DACL);
}
