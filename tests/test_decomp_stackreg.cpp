// Stack pointer tracking and register inputs (tests/fixtures/stackreg.c): alloca / _malloca keep the stack pointer
// (no `in_rsp`, the allocation shows as `_alloca(size)`, stack arguments below it reach the call), stack realignment
// and __chkstk frames, callee-saved xmm spills, a function returning its argument, a tail-jump wrapper.
#include "test.h"
#include "arch/asm.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct SrFile {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};

struct SrCase {
    const char* file;
    const char* func;
    const char* want;               // substring of the C text, or null
    const char* reject;             // must not occur, or null
};

bool sr_open(SrFile* d, const char* path, const char* map_path) {
    memset(d, 0, sizeof(*d));
    wchar_t w[1024];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 1024);
    char err[256];
    if (!program_open(&d->p, w, err, sizeof(err))) return false;
    if (!analysis_run(&d->p, &d->a, nullptr)) { program_close(&d->p); return false; }
    d->has_map = map_path && map_load(&d->map, map_path);
    d->ok = true;
    return true;
}

void sr_close(SrFile* d) {
    if (!d->ok) return;
    if (d->has_map) map_free(&d->map);
    analysis_free(&d->a);
    program_close(&d->p);
}

bool sr_has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

// C text of the function named `name` (map lookup).
bool sr_text(SrFile* f, Decompiler* d, const char* name, DecompOut* out, Vec<char>* text) {
    const Rva rva = map_find(&f->map, name);
    const u32 fi = rva == RVA_NONE ? NONE : an_func_at(&f->a, rva);
    CHECKF(fi != NONE, "%s: %s not found", f->p.path, name);
    if (fi == NONE || !decomp_function(d, fi, 0, out)) return false;
    decomp_join(out, text);
    if (g_verbose) printf("---- %s\n%s", name, text->data);
    return true;
}

const SrCase s_cases[] = {
    { "stackreg_x64_o2", "sr_alloca", "_alloca(", "in_" },
    { "stackreg_x64_o2", "sr_alloca", ", a + 3)", nullptr },           // stack arguments stored below the alloca
    { "stackreg_x86_o2", "sr_alloca", "_alloca(", "in_" },
    { "stackreg_x64_o2", "sr_malloca", "_alloca(", "in_" },
    { "stackreg_x64_o2", "sr_malloca", ", 1, 2, 3)", nullptr },
    { "stackreg_x64_o2", "sr_malloca", "_malloc_base(", nullptr },
    { "stackreg_x86_o2", "sr_malloca", "_alloca(", "in_" },
    { "stackreg_x64_o2", "sr_aligned", ", 2, 3, 4)", "in_" },
    { "stackreg_x86_o2", "sr_aligned", ", 2, 3, 4)", "in_" },
    { "stackreg_x64_o2", "sr_bigframe", ", 3, 4)", "in_" },
    { "stackreg_x86_o2", "sr_bigframe", ", 3, 4)", "in_" },
    { "stackreg_x64_o2", "sr_xmm", "sr_fill(", "in_" },               // xmm6 / xmm7 saves are not reads
    { "stackreg_x64_o2", "sr_init", "return n;", "void sr_init" },     // `mov rax, rcx`: returns its argument
    { "stackreg_x86_o2", "sr_init", "return n;", "void sr_init" },
    { "stackreg_x64_o2", "sr_wrap", "c, d)", "in_" },                  // jmp: r9 is the 4th argument, not a stack slot
    { "stackreg_x86_o2", "sr_wrap", "int c, int d)", "in_" },
};
}  // namespace

TEST(test_decomp_stackreg, "decomp stack pointer / register inputs") {
    const char* open_file = nullptr;
    SrFile f = {};
    Decompiler d = {};
    bool have = false;
    for (const SrCase& c : s_cases) {
        if (!open_file || strcmp(open_file, c.file)) {
            if (have) { decomp_free(&d); sr_close(&f); have = false; }
            open_file = c.file;
            char exe[512], map[512], tmp[256];
            snprintf(tmp, sizeof(tmp), "%s.exe", c.file);
            fixture_path(tmp, exe, sizeof(exe));
            snprintf(tmp, sizeof(tmp), "%s.map", c.file);
            fixture_path(tmp, map, sizeof(map));
            if (!sr_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); sr_close(&f); continue; }
            CHECK(decomp_init(&d, &f.a, nullptr));
            have = true;
        }
        if (!have) continue;
        DecompOut out = {};
        Vec<char> t = {};
        if (sr_text(&f, &d, c.func, &out, &t)) {
            if (c.want) CHECKF(sr_has(t, c.want), "%s %s: no '%s'", c.file, c.func, c.want);
            if (c.reject) CHECKF(!sr_has(t, c.reject), "%s %s: has '%s'", c.file, c.func, c.reject);
        } else {
            CHECKF(false, "%s %s: failed to decompile", c.file, c.func);
        }
        vec_free(&t);
        decomp_out_free(&out);
    }
    if (have) { decomp_free(&d); sr_close(&f); }
}

TEST(test_decomp_esc_objects, "decomp escaped stack objects and interior offsets") {
    constexpr u64 BASE = 0x140000000ull;
    constexpr Rva TEXT_RVA = 0x1000;
    constexpr u32 TEXT_SIZE = 0x1000;
    u8 img_buf[0x2000] = {};

    // Synthetic Win64 image: entry dispatches all four test functions so analysis discovers every function cleanly.
    const char* code =
        "entry:\n"
        "  sub rsp, 0x28\n"
        "  call fn_intraproc\n"
        "  call fn_caller_opt\n"
        "  call fn_two_locals\n"
        "  call fn_buf_gap\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // 1. Intraprocedural interior address-only offset (+2 inside 16B var_48, indirect call = no callee summary)
        "fn_intraproc:\n"
        "  sub rsp, 0x68\n"
        "  xorps xmm0, xmm0\n"
        "  movaps xmmword ptr [rsp+0x20], xmm0\n"
        "  lea rcx, [rsp+0x20]\n"
        "  call rdx\n"
        "  lea rax, [rsp+0x22]\n"
        "  test byte ptr [rsp+0x20], 1\n"
        "  cmovnz rax, r8\n"
        "  add rsp, 0x68\n"
        "  ret\n"
        // 2a. Dummy inner call (verifies callee-saved rbx preservation in arg_extents)
        "fn_inner:\n"
        "  xor eax, eax\n"
        "  ret\n"
        // 2b. sret callee writing 25 bytes to [rcx + 0..24] after saving rcx into rbx across a call
        "fn_expand:\n"
        "  push rbx\n"
        "  sub rsp, 0x20\n"
        "  mov rbx, rcx\n"
        "  mov rax, qword ptr [rdx]\n"
        "  mov qword ptr [rsp+0x10], rax\n"
        "  call fn_inner\n"
        "  xorps xmm0, xmm0\n"
        "  movups xmmword ptr [rbx], xmm0\n"
        "  mov rax, qword ptr [rsp+0x10]\n"
        "  mov qword ptr [rbx+0x10], rax\n"
        "  mov byte ptr [rbx+0x18], 1\n"
        "  mov rax, rbx\n"
        "  add rsp, 0x20\n"
        "  pop rbx\n"
        "  ret\n"
        // 2c. Caller matching Discord.exe sub_146211CF0 std::optional<std::wstring> SSO layout
        "fn_caller_opt:\n"
        "  sub rsp, 0x78\n"
        "  xorps xmm0, xmm0\n"
        "  movaps xmmword ptr [rsp+0x40], xmm0\n"
        "  movaps xmmword ptr [rsp+0x30], xmm0\n"
        "  mov qword ptr [rsp+0x20], 0x123456\n"
        "  mov qword ptr [rsp+0x28], 29\n"
        "  lea rcx, [rsp+0x30]\n"
        "  lea rdx, [rsp+0x20]\n"
        "  call fn_expand\n"
        "  xor eax, eax\n"
        "  cmp byte ptr [rsp+0x48], 1\n"
        "  jne opt_done\n"
        "  lea rax, [rsp+0x32]\n"
        "  test byte ptr [rsp+0x30], 1\n"
        "  cmovnz rax, qword ptr [rsp+0x40]\n"
        "opt_done:\n"
        "  add rsp, 0x78\n"
        "  ret\n"
        // 3. Guardrail: two unrelated 8B locals zeroed by one movaps, both separately address-taken
        "fn_two_locals:\n"
        "  sub rsp, 0x68\n"
        "  xorps xmm0, xmm0\n"
        "  movaps xmmword ptr [rsp+0x20], xmm0\n"
        "  lea rcx, [rsp+0x20]\n"
        "  lea rdx, [rsp+0x28]\n"
        "  call r8\n"
        "  mov rax, qword ptr [rsp+0x20]\n"
        "  add rax, qword ptr [rsp+0x28]\n"
        "  add rsp, 0x68\n"
        "  ret\n"
        // 4a. Callee reading 1 byte at [rcx + 0] (like strlen's constant-offset extent)
        "fn_read1:\n"
        "  movzx eax, byte ptr [rcx]\n"
        "  ret\n"
        // 4b. Guardrail: address-only buffer keeps its full stack gap (not shrunk to 1)
        "fn_buf_gap:\n"
        "  sub rsp, 0x68\n"
        "  lea rcx, [rsp+0x20]\n"
        "  call fn_read1\n"
        "  add rsp, 0x68\n"
        "  ret\n";

    AsmOpts aopts = {};
    aopts.arch = ARCH_X64;
    aopts.va = BASE + TEXT_RVA;
    AsmResult ares = {};
    CHECKF(asm_assemble(&aopts, code, img_buf + TEXT_RVA, TEXT_SIZE, &ares), "asm line %u: %s", ares.err_line, ares.err);
    if (!ares.size) return;

    LoadOptions lopts = {};
    lopts.format = FMT_RAW;
    lopts.arch = ARCH_X64;
    lopts.has_base = true;
    lopts.base = BASE;
    lopts.has_entry = true;
    lopts.entry = BASE + TEXT_RVA;
    lopts.no_debug_info = true;
    Program p = {};
    char err[256];
    CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_esc.exe", err, sizeof(err), &lopts), "open: %s", err);
    if (!p.img.mem) return;
    p.img.format = FMT_PE;
    p.img.abi = ABI_WIN64;
    Segment* segs = arena_push_array<Segment>(&p.arena, 1);
    CHECK(segs != nullptr);
    if (segs) {
        segs[0] = Segment{ TEXT_RVA, TEXT_SIZE, TEXT_RVA, TEXT_SIZE, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
        p.img.segs = segs;
        p.img.seg_count = 1;
    }
    Analysis a = {};
    CHECK(analysis_run(&p, &a, nullptr));

    // Locate the 4 test functions from the 4 calls in entry (in exact order).
    const u32 entry_fi = an_func_at(&a, TEXT_RVA);
    CHECK(entry_fi != NONE);
    Rva targets[4] = { RVA_NONE, RVA_NONE, RVA_NONE, RVA_NONE };
    u32 nt = 0;
    if (entry_fi != NONE) {
        const Func& ef = a.funcs[entry_fi];
        for (u32 bi = ef.first_block; bi < ef.first_block + ef.block_count; ++bi) {
            const Block& b = a.blocks[bi];
            for (u32 ii = b.first_insn; ii < b.first_insn + b.insn_count; ++ii)
                if (a.insns[ii].flow == FLOW_CALL && a.insns[ii].target != RVA_NONE && nt < 4)
                    targets[nt++] = a.insns[ii].target;
        }
    }
    CHECKF(nt == 4, "expected 4 test call targets from entry, got %u", nt);
    if (nt == 4) {
        Decompiler d = {};
        CHECK(decomp_init(&d, &a, nullptr));
        auto decomp_rva = [&](Rva rva, Vec<char>* out_text) -> bool {
            const u32 fi = an_func_at(&a, rva);
            CHECKF(fi != NONE, "func at 0x%X not found", rva);
            if (fi == NONE) return false;
            DecompOut out = {};
            const bool ok = decomp_function(&d, fi, 0, &out);
            if (ok) decomp_join(&out, out_text);
            decomp_out_free(&out);
            return ok;
        };

        // Case 1: intraprocedural interior address-only offset (+2 inside 16B var_48)
        {
            Vec<char> t = {};
            CHECK(decomp_rva(targets[0], &t));
            if (g_verbose && t.count) printf("---- fn_intraproc\n%s", t.data);
            CHECKF(sr_has(t, "var_48"), "fn_intraproc: missing var_48:\n%s", t.count ? t.data : "");
            CHECKF(!sr_has(t, "var_46"), "fn_intraproc: unexpected phantom var_46:\n%s", t.count ? t.data : "");
            CHECKF(sr_has(t, "(char *)&var_48 + 2"), "fn_intraproc: missing interior offset:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }

        // Case 2: interprocedural sret 25B object merged to 32B char var_48[32]
        {
            // Verify fn_expand's summary reports arg_extent[0] >= 25.
            const u32 cfi = an_func_at(&a, targets[1]);
            Rva expand_rva = RVA_NONE;
            if (cfi != NONE) {
                const Func& cf = a.funcs[cfi];
                for (u32 bi = cf.first_block; bi < cf.first_block + cf.block_count && expand_rva == RVA_NONE; ++bi) {
                    const Block& b = a.blocks[bi];
                    for (u32 ii = b.first_insn; ii < b.first_insn + b.insn_count; ++ii)
                        if (a.insns[ii].flow == FLOW_CALL && a.insns[ii].target != RVA_NONE) { expand_rva = a.insns[ii].target; break; }
                }
            }
            const u32 efi = expand_rva != RVA_NONE ? an_func_at(&a, expand_rva) : NONE;
            const FuncSummary* esum = efi != NONE ? decomp_summary(&d, efi) : nullptr;
            CHECKF(esum && esum->arg_extent[0] >= 25, "fn_expand arg_extent[0]=%u (want >= 25)", esum ? esum->arg_extent[0] : 0);

            Vec<char> t = {};
            CHECK(decomp_rva(targets[1], &t));
            if (g_verbose && t.count) printf("---- fn_caller_opt\n%s", t.data);
            CHECKF(sr_has(t, "char var_48[32];"), "fn_caller_opt: expected char var_48[32]:\n%s", t.count ? t.data : "");
            CHECKF(!sr_has(t, "var_46"), "fn_caller_opt: unexpected phantom var_46:\n%s", t.count ? t.data : "");
            CHECKF(!sr_has(t, "var_38"), "fn_caller_opt: unexpected split var_38:\n%s", t.count ? t.data : "");
            CHECKF(!sr_has(t, "var_30"), "fn_caller_opt: unexpected split var_30:\n%s", t.count ? t.data : "");
            CHECKF(sr_has(t, "var_48[24]"), "fn_caller_opt: expected var_48[24]:\n%s", t.count ? t.data : "");
            CHECKF(sr_has(t, "&var_48[2]"), "fn_caller_opt: expected &var_48[2]:\n%s", t.count ? t.data : "");
            CHECKF(sr_has(t, "var_48 + 16"), "fn_caller_opt: expected var_48 + 16:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }

        // Case 3: guardrail — two unrelated 8B locals zeroed by one movaps stay separate
        {
            Vec<char> t = {};
            CHECK(decomp_rva(targets[2], &t));
            if (g_verbose && t.count) printf("---- fn_two_locals\n%s", t.data);
            CHECKF(sr_has(t, "var_48"), "fn_two_locals: missing var_48:\n%s", t.count ? t.data : "");
            CHECKF(sr_has(t, "var_40"), "fn_two_locals: var_40 wrongly merged:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }

        // Case 4: guardrail — address-only buffer passed to 1-byte reader keeps full stack gap
        {
            Vec<char> t = {};
            CHECK(decomp_rva(targets[3], &t));
            if (g_verbose && t.count) printf("---- fn_buf_gap\n%s", t.data);
            CHECKF(sr_has(t, "char var_48[72];"), "fn_buf_gap: expected char var_48[72]:\n%s", t.count ? t.data : "");
            CHECKF(!sr_has(t, "char var_48[1];"), "fn_buf_gap: shrunk to [1]:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }

        decomp_free(&d);
    }
    analysis_free(&a);
    program_close(&p);
}
