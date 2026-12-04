// Extended decompiler calls, pipeline, and performance tests:
// - SysV x86-64 va_start register save area detection (variadic, va_fixed)
// - FuncSummary::int_mask (gap registers, dead Win64 home-slot spills, must-def kills) and x86-32 ret_size = 8
// - Pre-lift escape scan (0 relifts on stack-escaped functions) & DF_FORCE_VOID
// - Single-function multi-threaded callee type speculation (opt.threads = 4 bit-identical to threads = 1)
// - Parallel whole-program decomp with PIR memo snapshots + callee claims (bit-identical to sequential)
#include "test.h"
#include "arch/asm.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct PerfExtImg {
    Program p;
    Analysis a;
    bool ok;
};

bool open_fixture(PerfExtImg* f, const char* name) {
    memset(f, 0, sizeof(*f));
    char path[512];
    fixture_path(name, path, sizeof(path));
    wchar_t w[1024];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 1024);
    char err[256];
    if (!program_open(&f->p, w, err, sizeof(err))) return false;
    if (!analysis_run(&f->p, &f->a, nullptr)) { program_close(&f->p); return false; }
    f->ok = true;
    return true;
}

void close_fixture(PerfExtImg* f) {
    if (!f->ok) return;
    analysis_free(&f->a);
    program_close(&f->p);
    f->ok = false;
}

bool open_synth(PerfExtImg* f, Arch arch, Format fmt, Abi abi, const char* code, const char* label,
                Rva* targets, u32 max_targets, u32* out_ntargets) {
    memset(f, 0, sizeof(*f));
    const u64 base = arch == ARCH_X64 ? 0x140000000ull : 0x00400000ull;
    constexpr Rva TEXT_RVA = 0x1000;
    constexpr u32 TEXT_SIZE = 0x1000;
    u8 img_buf[0x2000] = {};

    AsmOpts aopts = {};
    aopts.arch = arch;
    aopts.va = base + TEXT_RVA;
    AsmResult ares = {};
    CHECKF(asm_assemble(&aopts, code, img_buf + TEXT_RVA, TEXT_SIZE, &ares), "%s: asm line %u: %s", label, ares.err_line, ares.err);
    if (!ares.size) return false;

    LoadOptions lopts = {};
    lopts.format = FMT_RAW;
    lopts.arch = arch;
    lopts.has_base = true;
    lopts.base = base;
    lopts.has_entry = true;
    lopts.entry = base + TEXT_RVA;
    lopts.no_debug_info = true;
    char err[256];
    CHECKF(program_open_buffer(&f->p, img_buf, sizeof(img_buf), label, err, sizeof(err), &lopts), "%s: open: %s", label, err);
    if (!f->p.img.mem) return false;
    f->p.img.format = fmt;
    f->p.img.abi = abi;
    Segment* segs = arena_push_array<Segment>(&f->p.arena, 1);
    if (!segs) { program_close(&f->p); return false; }
    segs[0] = Segment{ TEXT_RVA, TEXT_SIZE, TEXT_RVA, TEXT_SIZE, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
    f->p.img.segs = segs;
    f->p.img.seg_count = 1;
    if (!analysis_run(&f->p, &f->a, nullptr)) { program_close(&f->p); return false; }
    f->ok = true;

    u32 nt = 0;
    const u32 entry_fi = an_func_at(&f->a, TEXT_RVA);
    if (entry_fi != NONE) {
        const Func& ef = f->a.funcs[entry_fi];
        for (u32 bi = ef.first_block; bi < ef.first_block + ef.block_count; ++bi) {
            const Block& b = f->a.blocks[bi];
            for (u32 ii = b.first_insn; ii < b.first_insn + b.insn_count; ++ii) {
                if (f->a.insns[ii].flow == FLOW_CALL && f->a.insns[ii].target != RVA_NONE && nt < max_targets)
                    targets[nt++] = f->a.insns[ii].target;
            }
        }
    }
    if (out_ntargets) *out_ntargets = nt;
    return true;
}

bool decomp_all_single_threads(const Analysis* a, u32 threads, u32 max_funcs, Vec<char>* all) {
    DecompOptions opt = {};
    opt.types = decomp_types_new(a);
    opt.threads = threads;
    Decompiler d;
    if (!opt.types || !decomp_init(&d, a, &opt)) {
        decomp_types_free(opt.types);
        return false;
    }
    DecompOut out = {};
    Vec<char> text = {};
    all->count = 0;
    const u32 lim = a->func_count < max_funcs ? a->func_count : max_funcs;
    for (u32 i = 0; i < lim; ++i) {
        decomp_out_reset(&out);
        text.count = 0;
        const bool ok = decomp_function(&d, i, 0, &out);
        if (ok) decomp_join(&out, &text);
        const char* s = ok && text.data ? text.data : "(failed)";
        const u32 n = (u32)strlen(s) + 1;
        if (vec_reserve(all, all->count + n)) {
            memcpy(all->data + all->count, s, n);
            all->count += n;
        }
    }
    vec_free(&text);
    decomp_out_free(&out);
    decomp_free(&d);
    decomp_types_free(opt.types);
    return true;
}

bool decomp_all_par(const Analysis* a, u32 threads, Vec<char>* all) {
    DecompOptions opt = {};
    opt.types = decomp_types_new(a);
    Decompiler d;
    if (!opt.types || !decomp_init(&d, a, &opt)) {
        decomp_types_free(opt.types);
        return false;
    }
    DecompPar* par = threads ? decomp_par_start(&d, threads) : nullptr;
    DecompOut out = {};
    Vec<char> text = {};
    all->count = 0;
    for (u32 i = 0; (par || !threads) && i < a->func_count; ++i) {
        decomp_out_reset(&out);
        text.count = 0;
        const bool ok = par ? decomp_par_text(par, i, &out, &text) : decomp_function(&d, i, 0, &out);
        if (ok && !par) decomp_join(&out, &text);
        const char* s = ok && text.data ? text.data : "(failed)";
        const u32 n = (u32)strlen(s) + 1;
        if (vec_reserve(all, all->count + n)) {
            memcpy(all->data + all->count, s, n);
            all->count += n;
        }
    }
    const bool ran = par || !threads;
    decomp_par_stop(par, nullptr);
    vec_free(&text);
    decomp_out_free(&out);
    decomp_free(&d);
    decomp_types_free(opt.types);
    return ran;
}
}  // namespace

TEST(test_decomp_sysv64_va_start, "decomp SysV x64 va_start detection") {
    const char* code =
        "entry:\n"
        "  sub rsp, 0x8\n"
        "  call fn_va1\n"
        "  call fn_va3\n"
        "  call fn_non_va\n"
        "  add rsp, 0x8\n"
        "  ret\n"
        // 1. SysV x64 variadic with 1 fixed arg (rdi): spills rsi..r9 contiguously + xmm0..7 + lea overflow_arg_area
        "fn_va1:\n"
        "  push rbp\n"
        "  mov rbp, rsp\n"
        "  sub rsp, 0xd0\n"
        "  mov qword ptr [rbp-0xa8], rsi\n"
        "  mov qword ptr [rbp-0xa0], rdx\n"
        "  mov qword ptr [rbp-0x98], rcx\n"
        "  mov qword ptr [rbp-0x90], r8\n"
        "  mov qword ptr [rbp-0x88], r9\n"
        "  test al, al\n"
        "  je va1_no_xmm\n"
        "  movaps xmmword ptr [rbp-0x80], xmm0\n"
        "  movaps xmmword ptr [rbp-0x70], xmm1\n"
        "  movaps xmmword ptr [rbp-0x60], xmm2\n"
        "  movaps xmmword ptr [rbp-0x50], xmm3\n"
        "  movaps xmmword ptr [rbp-0x40], xmm4\n"
        "  movaps xmmword ptr [rbp-0x30], xmm5\n"
        "  movaps xmmword ptr [rbp-0x20], xmm6\n"
        "  movaps xmmword ptr [rbp-0x10], xmm7\n"
        "va1_no_xmm:\n"
        "  mov rax, rdi\n"
        "  lea r10, [rbp+0x10]\n"
        "  mov qword ptr [rbp-0xc0], r10\n"
        "  lea r10, [rbp-0xb0]\n"
        "  mov qword ptr [rbp-0xb8], r10\n"
        "  add rsp, 0xd0\n"
        "  pop rbp\n"
        "  ret\n"
        // 2. SysV x64 variadic with 3 fixed args (rdi, rsi, rdx): spills rcx, r8, r9 contiguously + lea overflow_arg_area
        "fn_va3:\n"
        "  push rbp\n"
        "  mov rbp, rsp\n"
        "  sub rsp, 0xd0\n"
        "  mov qword ptr [rbp-0x98], rcx\n"
        "  mov qword ptr [rbp-0x90], r8\n"
        "  mov qword ptr [rbp-0x88], r9\n"
        "  mov rax, rdi\n"
        "  add rax, rsi\n"
        "  add rax, rdx\n"
        "  lea r10, [rbp+0x10]\n"
        "  mov qword ptr [rbp-0xc0], r10\n"
        "  add rsp, 0xd0\n"
        "  pop rbp\n"
        "  ret\n"
        // 3. Non-variadic SysV x64 function taking address of a stack arg without register save area spills
        "fn_non_va:\n"
        "  push rbp\n"
        "  mov rbp, rsp\n"
        "  lea rax, [rbp+0x10]\n"
        "  add rax, rdi\n"
        "  pop rbp\n"
        "  ret\n";

    PerfExtImg f = {};
    Rva targets[3] = { RVA_NONE, RVA_NONE, RVA_NONE };
    u32 nt = 0;
    if (!open_synth(&f, ARCH_X64, FMT_ELF, ABI_SYSV64, code, "synth_sysv_va.elf", targets, 3, &nt)) return;
    CHECKF(nt == 3, "expected 3 targets, got %u", nt);
    if (nt == 3) {
        Decompiler d = {};
        CHECK(decomp_init(&d, &f.a, nullptr));
        const u32 fi1 = an_func_at(&f.a, targets[0]);
        const u32 fi2 = an_func_at(&f.a, targets[1]);
        const u32 fi3 = an_func_at(&f.a, targets[2]);
        CHECK(fi1 != NONE && fi2 != NONE && fi3 != NONE);
        if (fi1 != NONE && fi2 != NONE && fi3 != NONE) {
            const FuncSummary* s1 = decomp_summary(&d, fi1);
            const FuncSummary* s2 = decomp_summary(&d, fi2);
            const FuncSummary* s3 = decomp_summary(&d, fi3);
            CHECKF(s1 && s1->variadic == 1 && s1->va_fixed == 1, "fn_va1: variadic=%u va_fixed=%u",
                   s1 ? s1->variadic : 0, s1 ? s1->va_fixed : 0);
            CHECKF(s2 && s2->variadic == 1 && s2->va_fixed == 3, "fn_va3: variadic=%u va_fixed=%u",
                   s2 ? s2->variadic : 0, s2 ? s2->va_fixed : 0);
            CHECKF(s3 && s3->variadic == 0 && s3->va_fixed == 0, "fn_non_va: variadic=%u va_fixed=%u",
                   s3 ? s3->variadic : 0, s3 ? s3->va_fixed : 0);
        }
        decomp_free(&d);
    }
    close_fixture(&f);
}

TEST(test_decomp_int_mask_and_ret64, "decomp int_mask, dead home spills, must-def kills, x86 ret_size, DF_FORCE_VOID") {
    const char* code64 =
        "entry:\n"
        "  sub rsp, 0x28\n"
        "  call fn_gap\n"
        "  call fn_dead_home\n"
        "  call fn_must_def\n"
        "  call fn_force_void\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // 1. Gap registers: reads rdx (arg 1) and r9 (arg 3), skips rcx (arg 0) and r8 (arg 2)
        "fn_gap:\n"
        "  mov rax, rdx\n"
        "  add rax, r9\n"
        "  ret\n"
        // 2. Dead Win64 home-slot spills: spills all 4, only reads [rsp+8] (rcx)
        "fn_dead_home:\n"
        "  mov qword ptr [rsp+0x8], rcx\n"
        "  mov qword ptr [rsp+0x10], rdx\n"
        "  mov qword ptr [rsp+0x18], r8\n"
        "  mov qword ptr [rsp+0x20], r9\n"
        "  mov rax, qword ptr [rsp+0x8]\n"
        "  ret\n"
        // 3. Must-def partial write in entry dominates later read of r8b: r8 must NOT leak live-in
        "fn_must_def:\n"
        "  mov r8b, 1\n"
        "  test ecx, ecx\n"
        "  je md_else\n"
        "  test r8b, 1\n"
        "  jne md_done\n"
        "md_else:\n"
        "  mov r8d, 0\n"
        "md_done:\n"
        "  movzx eax, r8b\n"
        "  ret\n"
        // 4. Returns int normally, forced RET_VOID with DF_FORCE_VOID
        "fn_force_void:\n"
        "  mov eax, 42\n"
        "  ret\n";

    PerfExtImg f64 = {};
    Rva t64[4] = { RVA_NONE, RVA_NONE, RVA_NONE, RVA_NONE };
    u32 n64 = 0;
    if (open_synth(&f64, ARCH_X64, FMT_PE, ABI_WIN64, code64, "synth_mask.exe", t64, 4, &n64)) {
        CHECKF(n64 == 4, "expected 4 Win64 targets, got %u", n64);
        if (n64 == 4) {
            Decompiler d = {};
            CHECK(decomp_init(&d, &f64.a, nullptr));
            const u32 f_gap = an_func_at(&f64.a, t64[0]);
            const u32 f_home = an_func_at(&f64.a, t64[1]);
            const u32 f_mdef = an_func_at(&f64.a, t64[2]);
            const u32 f_void = an_func_at(&f64.a, t64[3]);
            CHECK(f_gap != NONE && f_home != NONE && f_mdef != NONE && f_void != NONE);
            if (f_gap != NONE && f_home != NONE && f_mdef != NONE && f_void != NONE) {
                const FuncSummary* sg = decomp_summary(&d, f_gap);
                const FuncSummary* sh = decomp_summary(&d, f_home);
                const FuncSummary* sm = decomp_summary(&d, f_mdef);
                CHECKF(sg && sg->int_args == 4 && sg->int_mask == ((1u << 1) | (1u << 3)),
                       "fn_gap: int_args=%u int_mask=0x%X", sg ? sg->int_args : 0, sg ? sg->int_mask : 0);
                CHECKF(sh && sh->int_args == 1 && sh->int_mask == 1u,
                       "fn_dead_home: int_args=%u int_mask=0x%X", sh ? sh->int_args : 0, sh ? sh->int_mask : 0);
                CHECKF(sm && sm->int_args == 1 && sm->int_mask == 1u,
                       "fn_must_def: int_args=%u int_mask=0x%X", sm ? sm->int_args : 0, sm ? sm->int_mask : 0);

                DecompOut out_norm = {}, out_void = {};
                CHECK(decomp_function(&d, f_void, 0, &out_norm));
                CHECK(decomp_function(&d, f_void, DF_FORCE_VOID, &out_void));
                CHECKF(out_norm.ret == RET_INT, "fn_force_void normal ret=%u", out_norm.ret);
                CHECKF(out_void.ret == RET_VOID, "fn_force_void DF_FORCE_VOID ret=%u", out_void.ret);
                decomp_out_free(&out_norm);
                decomp_out_free(&out_void);
            }
            decomp_free(&d);
        }
        close_fixture(&f64);
    }

    // x86-32: edx:eax 64-bit return (cdq) vs 32-bit idiv quotient
    const char* code32 =
        "entry:\n"
        "  call fn_ret64\n"
        "  call fn_ret32_div\n"
        "  ret\n"
        "fn_ret64:\n"
        "  mov eax, dword ptr [esp+0x4]\n"
        "  cdq\n"
        "  ret\n"
        "fn_ret32_div:\n"
        "  mov eax, dword ptr [esp+0x4]\n"
        "  cdq\n"
        "  idiv dword ptr [esp+0x8]\n"
        "  ret\n";

    PerfExtImg f32 = {};
    Rva t32[2] = { RVA_NONE, RVA_NONE };
    u32 n32 = 0;
    if (open_synth(&f32, ARCH_X86, FMT_PE, ABI_WIN32, code32, "synth_ret64.exe", t32, 2, &n32)) {
        CHECKF(n32 == 2, "expected 2 x86 targets, got %u", n32);
        if (n32 == 2) {
            Decompiler d = {};
            CHECK(decomp_init(&d, &f32.a, nullptr));
            const u32 f64r = an_func_at(&f32.a, t32[0]);
            const u32 f32r = an_func_at(&f32.a, t32[1]);
            CHECK(f64r != NONE && f32r != NONE);
            if (f64r != NONE && f32r != NONE) {
                const FuncSummary* s64 = decomp_summary(&d, f64r);
                const FuncSummary* s32 = decomp_summary(&d, f32r);
                CHECKF(s64 && s64->ret == RET_INT && s64->ret_size == 8,
                       "fn_ret64: ret=%u ret_size=%u", s64 ? s64->ret : 0, s64 ? s64->ret_size : 0);
                CHECKF(s32 && s32->ret == RET_INT && s32->ret_size == 0,
                       "fn_ret32_div: ret=%u ret_size=%u", s32 ? s32->ret : 0, s32 ? s32->ret_size : 0);
            }
            decomp_free(&d);
        }
        close_fixture(&f32);
    }
}

TEST(test_decomp_pre_escape_relifts, "decomp pre-lift escape scan eliminates relifts") {
    const char* code =
        "entry:\n"
        "  sub rsp, 0x28\n"
        "  call fn_esc_caller\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        "fn_write_pair:\n"
        "  mov dword ptr [rcx], 11\n"
        "  mov dword ptr [rcx+0x4], 22\n"
        "  ret\n"
        "fn_esc_caller:\n"
        "  sub rsp, 0x48\n"
        "  lea rcx, [rsp+0x20]\n"
        "  call fn_write_pair\n"
        "  mov eax, dword ptr [rsp+0x20]\n"
        "  add eax, dword ptr [rsp+0x24]\n"
        "  add rsp, 0x48\n"
        "  ret\n";

    PerfExtImg f = {};
    Rva targets[1] = { RVA_NONE };
    u32 nt = 0;
    if (open_synth(&f, ARCH_X64, FMT_PE, ABI_WIN64, code, "synth_preesc.exe", targets, 1, &nt)) {
        CHECKF(nt == 1, "expected 1 target, got %u", nt);
        if (nt == 1) {
            Decompiler d = {};
            CHECK(decomp_init(&d, &f.a, nullptr));
            const u32 fi = an_func_at(&f.a, targets[0]);
            CHECK(fi != NONE);
            if (fi != NONE) {
                DecompOut out = {};
                CHECK(decomp_function(&d, fi, 0, &out));
                CHECKF(out.stats.relifts == 0, "fn_esc_caller: expected 0 relifts, got %u", out.stats.relifts);
                decomp_out_free(&out);
            }
            decomp_free(&d);
        }
        close_fixture(&f);
    }

    // Fixture check: stack-escaped functions in decomp_x64_o2.exe should decompile cleanly with 0 relifts.
    PerfExtImg fx = {};
    if (open_fixture(&fx, "decomp_x64_o2.exe")) {
        char map_path[512];
        fixture_path("decomp_x64_o2.map", map_path, sizeof(map_path));
        MapFile map = {};
        if (map_load(&map, map_path)) {
            Decompiler d = {};
            CHECK(decomp_init(&d, &fx.a, nullptr));
            DecompOut out = {};
            static const char* const esc_fns[] = { "dc_buffer", "dc_bigframe", "dc_use_inline" };
            for (const char* name : esc_fns) {
                const Rva rva = map_find(&map, name);
                const u32 fi = rva != RVA_NONE ? an_func_at(&fx.a, rva) : NONE;
                CHECKF(fi != NONE, "decomp_x64_o2.exe: %s not found", name);
                if (fi != NONE) {
                    CHECK(decomp_function(&d, fi, 0, &out));
                    CHECKF(out.stats.relifts == 0, "decomp_x64_o2.exe %s: expected 0 relifts, got %u", name, out.stats.relifts);
                }
            }
            decomp_out_free(&out);
            decomp_free(&d);
            map_free(&map);
        }
        close_fixture(&fx);
    }
}

TEST(test_decomp_single_func_threads, "decomp opt.threads=4 bit-identical to threads=1") {
    DecompOptions o1 = {}, o4 = {};
    o1.threads = 1;
    o4.threads = 4;
    CHECK(decomp_options_key(&o1) == decomp_options_key(&o4));

    static const char* const files[] = { "cpp_x64_o2.exe", "basic_x64_o2.exe" };
    for (const char* file : files) {
        PerfExtImg f = {};
        if (!open_fixture(&f, file)) { CHECKF(false, "cannot open %s", file); continue; }
        Vec<char> t1 = {}, t4 = {};
        CHECK(decomp_all_single_threads(&f.a, 1, 128, &t1));
        CHECK(decomp_all_single_threads(&f.a, 4, 128, &t4));
        const bool same = t1.count == t4.count && (!t1.count || !memcmp(t1.data, t4.data, t1.count));
        CHECKF(same, "%s: opt.threads=4 output differs from opt.threads=1", file);
        vec_free(&t1);
        vec_free(&t4);
        close_fixture(&f);
    }
}

TEST(test_decomp_par_memo_pir_claims, "decomp parallel with PIR memos + callee claims = sequential") {
    static const char* const files[] = { "cpp_x64_o2.exe", "basic_x64_o2.exe" };
    for (const char* file : files) {
        PerfExtImg f = {};
        if (!open_fixture(&f, file)) { CHECKF(false, "cannot open %s", file); continue; }
        Vec<char> seq = {}, par = {};
        CHECK(decomp_all_par(&f.a, 0, &seq));
        if (decomp_all_par(&f.a, 4, &par)) {
            const bool same = seq.count == par.count && (!seq.count || !memcmp(seq.data, par.data, seq.count));
            CHECKF(same, "%s: decomp_par_start(4) differs from sequential", file);
        }
        vec_free(&seq);
        vec_free(&par);
        close_fixture(&f);
    }
}
