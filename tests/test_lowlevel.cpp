// System call naming and overlapping instruction streams (analysis/lowlevel.h), Mach-O objects in ar archives.
#include "test.h"
#include "analysis/lowlevel.h"
#include "fmt/container.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

bool open_path(Program* p, const char* path) {
    wchar_t w[1024];
    wide_from_utf8(w, 1024, path);
    char err[256];
    LoadOptions o = {};
    o.no_debug_info = true;
    const bool ok = program_open(p, w, err, sizeof(err), &o);
    CHECKF(ok, "%s: %s", path, err);
    return ok;
}

Rva sym(const Program* p, const char* name) {
    const Symbol* s = program_symbol_named(p, name);
    return s ? s->rva : RVA_NONE;
}

}  // namespace

TEST(test_syscalls_overlaps, "syscalls / overlaps") {
    struct Case { const char* file; u8 abi; u32 write_nr, getpid_nr, exit_nr; };
    const Case cases[] = { { "elf_lowlevel_x64.elf", SCABI_LINUX64, 1, 39, 60 }, { "elf_lowlevel_x86.elf", SCABI_LINUX32, 4, 20, 1 } };
    for (const Case& c : cases) {
        char path[1024];
        Program p;
        if (!open_path(&p, fixture_path(c.file, path, sizeof(path)))) continue;
        Analysis a;
        if (!analysis_run(&p, &a, nullptr)) { CHECK(false); program_close(&p); continue; }
        CHECKF(a.syscall_count == 3, "%s: %u syscall sites", c.file, a.syscall_count);
        const char* want[] = { "write", "getpid", "exit" };
        const u32 nrs[] = { c.write_nr, c.getpid_nr, c.exit_nr };
        for (u32 i = 0; i < 3 && i < a.syscall_count; ++i) {
            const SyscallSite& s = a.syscalls[i];
            CHECKF(s.abi == c.abi && s.number == nrs[i] && s.name && !strcmp(s.name, want[i]), "%s: site %u = %u %s", c.file, i,
                   s.number, s.name ? s.name : "-");
        }
        char buf[128];
        const char* ac = a.syscall_count ? an_auto_comment(&a, a.syscalls[0].insn, buf, sizeof(buf)) : nullptr;
        CHECKF(ac && strstr(ac, "sys_write"), "%s: auto comment '%s'", c.file, ac ? ac : "-");
        // EB FF C0: the jmp lands on its own second byte, `inc eax` overlaps it.
        const Rva ov = sym(&p, "fx_overlap");
        CHECKF(a.overlap_count == 1 && ov != RVA_NONE && a.overlaps[0].rva == ov + 1 && a.overlaps[0].overlapped == ov &&
                   (a.bytes[ov + 1] & BF_OVERLAP) && an_insn_at(&a, ov) != NONE,
               "%s: %u overlapping instructions", c.file, a.overlap_count);
        u32 first;
        CHECK(an_overlaps_in(&a, ov, ov + 2, &first) == 1 && an_auto_comment(&a, ov + 1, buf, sizeof(buf)));
        analysis_free(&a);
        program_close(&p);
    }

    // Windows: ntdll stubs are named after their exports; the local System32 map names numbers.
    wchar_t sys[MAX_PATH];
    char ntdll[MAX_PATH * 3];
    GetSystemDirectoryW(sys, MAX_PATH);
    utf8_from_wide(ntdll, sizeof(ntdll), sys);
    strcat_s(ntdll, "\\ntdll.dll");
    Program p;
    if (GetFileAttributesA(ntdll) != INVALID_FILE_ATTRIBUTES && open_path(&p, ntdll)) {
        Analysis a;
        if (analysis_run(&p, &a, nullptr)) {
            const Rva close = sym(&p, "NtClose");
            bool named = false;
            for (u32 i = 0; i < a.syscall_count; ++i) {
                const SyscallSite& s = a.syscalls[i];
                if (s.insn > close && s.insn < close + 32 && s.name && strstr(s.name, "Close")) {
                    named = true;
                    CHECKF(syscall_name(SCABI_NT, s.number) && !strcmp(syscall_name(SCABI_NT, s.number), "NtClose"),
                           "NtClose number %u not in the System32 map", s.number);
                }
            }
            CHECKF(named && a.syscall_count > 400, "ntdll: %u syscall sites, NtClose named %d", a.syscall_count, named);
            analysis_free(&a);
        }
        program_close(&p);
    }
}

TEST(test_macho_archive, "mach-o ar archive") {
    char path[1024];
    Program p;
    wchar_t w[1024];
    wide_from_utf8(w, 1024, fixture_path("libfxmacho.a", path, sizeof(path)));
    char err[256];
    LoadOptions o = {};
    o.member = "macho_dylib_x64.o";
    if (!program_open(&p, w, err, sizeof(err), &o)) { CHECKF(false, "libfxmacho.a: %s", err); return; }
    CHECK(p.img.format == FMT_MACHO_OBJ && p.img.member && !strcmp(p.img.member, "macho_dylib_x64.o"));
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        const Symbol* s = program_symbol_named(&p, "fx_lib_hello");
        CHECK(s && an_func_at(&a, s->rva) != NONE);
        analysis_free(&a);
    }
    program_close(&p);
    // Default member: the first object.
    if (program_open(&p, w, err, sizeof(err))) {
        CHECK(p.img.member && !strcmp(p.img.member, "macho_basic_x64_o2.o"));
        program_close(&p);
    }
}

TEST(test_overlaps_scale, "overlaps scale (O(1) lookup)") {
    // Each 5-byte gadget `EB FF C0 74 FC` jumps into its own second byte (`inc eax` overlap), then conditionally jumps
    // back to that same overlap RVA, exercising both insertion and duplicate rejection across tens of thousands of sites.
    constexpr u32 N = 20000;
    const u32 sz = N * 5 + 1;
    u8* code = (u8*)malloc(sz);
    CHECK(code != nullptr);
    if (!code) return;
    for (u32 i = 0; i < N; ++i) {
        u8* q = code + i * 5;
        q[0] = 0xEB; q[1] = 0xFF; q[2] = 0xC0; q[3] = 0x74; q[4] = 0xFC;
    }
    code[N * 5] = 0xC3;
    LoadOptions o = {};
    o.format = FMT_RAW;
    o.arch = ARCH_X64;
    o.has_base = true;
    o.base = 0x140000000ull;
    o.no_debug_info = true;
    Program p;
    char err[256];
    const bool opened = program_open_buffer(&p, code, sz, "overlaps_scale.bin", err, sizeof(err), &o);
    CHECKF(opened, "open failed: %s", err);
    if (opened) {
        Analysis a;
        const bool ok = analysis_run(&p, &a, nullptr);
        CHECK(ok);
        if (ok) {
            CHECKF(a.overlap_count == N, "got %u overlaps, want %u", a.overlap_count, N);
            bool order_ok = true;
            for (u32 i = 0; i < a.overlap_count && order_ok; ++i)
                if (a.overlaps[i].rva != i * 5 + 1 || a.overlaps[i].overlapped != i * 5) order_ok = false;
            CHECK(order_ok);
            CHECKF(a.stats.ms_discover < 2000.0, "discovery too slow: %.1f ms", a.stats.ms_discover);
            analysis_free(&a);
        }
        program_close(&p);
    }
    free(code);
}
