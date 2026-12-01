// Assembler: round trips over every analysed instruction of the fixtures (format → assemble → compare bytes, or
// re-format and compare text), handwritten cases with bytes from llvm-mc, labels, data, errors.
#include "arch/asm.h"
#include "test.h"
#include <stdio.h>
#include <string.h>

namespace {
struct RoundTrip {
    u32 total, exact, semantic, failed;
};
}  // namespace

// Distinct failure texts (mnemonic-level) are printed with -v.
static void round_trip_fixture(const char* file, RoundTrip* rt) {
    char path[1024], err[256];
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, fixture_path(file, path, sizeof(path)));
    Program p = {};
    if (!program_open(&p, wpath, err, sizeof(err))) { CHECKF(false, "%s: %s", file, err); return; }
    Analysis a = {};
    if (!analysis_run(&p, &a, nullptr)) { CHECKF(false, "%s: analysis failed", file); program_close(&p); return; }
    const Image* img = &p.img;
    u32 shown = 0;
    for (u32 i = 0; i < a.insn_count; ++i) {
        const Insn& in = a.insns[i];
        if (in.flow == FLOW_INVALID || in.rva >= img->mem_size) continue;
        const u32 avail = img->mem_size - in.rva < 15 ? img->mem_size - in.rva : 15;
        const u8* code = img->mem + in.rva;
        const u64 va = img->base + in.rva;
        char text[256], again[256];
        if (!x86_format(img->arch, code, avail, va, text, sizeof(text), nullptr, nullptr)) continue;
        ++rt->total;
        u8 out[32];
        const u32 n = asm_one(img->arch, va, text, out, sizeof(out), err, sizeof(err));
        if (n == in.len && !memcmp(out, code, n)) { ++rt->exact; continue; }
        if (n && x86_format(img->arch, out, n, va, again, sizeof(again), nullptr, nullptr) == n && !strcmp(again, text)) {
            ++rt->semantic;
            if (g_verbose && rt->semantic % 1000 == 1) {
                printf("    same text %-44s orig", text);
                for (u32 k = 0; k < in.len; ++k) printf(" %02X", code[k]);
                printf("  ours");
                for (u32 k = 0; k < n; ++k) printf(" %02X", out[k]);
                printf("\n");
            }
            continue;
        }
        ++rt->failed;
        if (g_verbose && shown < 40) {
            ++shown;
            printf("    %s %llX: %-50s -> %s%s\n", file, (unsigned long long)va, text, n ? "different: " : err, n ? again : "");
        }
    }
    analysis_free(&a);
    program_close(&p);
}

TEST(test_asm_round_trip, "asm: fixture round trip") {
    static const char* const files[] = { "basic_x64_o2.exe", "basic_x86_o2.exe", "cpp_x64_o2.exe", "cpp_x86_o2.exe",
                                         "tls_seh_x64_o2.exe", "dll_x86_o2.dll" };
    RoundTrip all = {};
    for (u32 f = 0; f < ARRAY_COUNT(files); ++f) {
        RoundTrip rt = {};
        round_trip_fixture(files[f], &rt);
        printf("  %-20s %6u insns: %5.1f%% exact, %5.1f%% same text, %u failed\n", files[f], rt.total,
               rt.total ? 100.0 * rt.exact / rt.total : 0.0, rt.total ? 100.0 * rt.semantic / rt.total : 0.0, rt.failed);
        all.total += rt.total; all.exact += rt.exact; all.semantic += rt.semantic; all.failed += rt.failed;
    }
    const f64 ok = all.total ? 100.0 * (all.exact + all.semantic) / all.total : 0.0;
    CHECKF(ok >= 99.0, "round trip %.2f%% (want >= 99%%)", ok);
}

namespace {
struct AsmCase {
    Arch arch;
    u64 va;
    const char* text;
    u8 len;
    u8 bytes[15];
};
}  // namespace

// Expected bytes from llvm-mc (-show-encoding).
static const AsmCase s_asm_cases[] = {
    { ARCH_X64, 0, "mov rax, qword ptr [rbx+rcx*8+0x10]", 5, { 0x48, 0x8b, 0x44, 0xcb, 0x10 } },
    { ARCH_X64, 0, "lea rcx, [rsp+0x20]", 5, { 0x48, 0x8d, 0x4c, 0x24, 0x20 } },
    { ARCH_X64, 0, "add dword ptr [rbp-0x8], 0x7f", 4, { 0x83, 0x45, 0xf8, 0x7f } },
    { ARCH_X64, 0, "mov eax, 0xffffffff", 5, { 0xb8, 0xff, 0xff, 0xff, 0xff } },
    { ARCH_X64, 0, "vaddps zmm0 {k1}{z}, zmm1, dword ptr [rax]{1to16}", 6, { 0x62, 0xf1, 0x74, 0xd9, 0x58, 0x00 } },
    { ARCH_X64, 0, "vaddps zmm0, zmm1, zmm2, {rn-sae}", 6, { 0x62, 0xf1, 0x74, 0x18, 0x58, 0xc2 } },
    { ARCH_X64, 0, "vpxor ymm0, ymm1, ymmword ptr [rip+0x100]", 8, { 0xc5, 0xf5, 0xef, 0x05, 0x00, 0x01, 0x00, 0x00 } },
    { ARCH_X64, 0, "kmovw k1, eax", 4, { 0xc5, 0xf8, 0x92, 0xc8 } },
    { ARCH_X64, 0, "fld st(1)", 2, { 0xd9, 0xc1 } },
    { ARCH_X64, 0, "fld st1", 2, { 0xd9, 0xc1 } },
    { ARCH_X64, 0, "lock cmpxchg qword ptr [rdi], rsi", 5, { 0xf0, 0x48, 0x0f, 0xb1, 0x37 } },
    { ARCH_X64, 0, "movsd xmm0, qword ptr [rax]", 4, { 0xf2, 0x0f, 0x10, 0x00 } },
    { ARCH_X64, 0, "mov rax, 0x1122334455667788", 10, { 0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 } },
    { ARCH_X64, 0, "call qword ptr [rip+0x10]", 6, { 0xff, 0x15, 0x10, 0x00, 0x00, 0x00 } },
    { ARCH_X64, 0, "imul eax, ecx, 0x10", 3, { 0x6b, 0xc1, 0x10 } },
    { ARCH_X64, 0, "SHL RAX, 3", 4, { 0x48, 0xc1, 0xe0, 0x03 } },
    { ARCH_X64, 0, "mov r12b, byte ptr [r13+r14*2-0x80]", 5, { 0x47, 0x8a, 0x64, 0x75, 0x80 } },
    { ARCH_X64, 0, "vmovdqu8 zmmword ptr [rcx] {k2}, zmm1", 6, { 0x62, 0xf1, 0x7f, 0x4a, 0x7f, 0x09 } },
    { ARCH_X64, 0, "and rax, 0xfffffffffffffff0", 4, { 0x48, 0x83, 0xe0, 0xf0 } },
    { ARCH_X64, 0, "and rax, -16", 4, { 0x48, 0x83, 0xe0, 0xf0 } },
    { ARCH_X64, 0, "mov qword ptr gs:[0x30], rax", 9, { 0x65, 0x48, 0x89, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00 } },
    { ARCH_X64, 0, "inc dword ptr [rax]", 2, { 0xff, 0x00 } },
    { ARCH_X64, 0, "inc [rax]", 2, { 0xff, 0x00 } },                      // open size: dword first
    { ARCH_X64, 0, "push qword ptr [rax]", 2, { 0xff, 0x30 } },
    { ARCH_X64, 0x140001000, "call 0x140002000", 5, { 0xe8, 0xfb, 0x0f, 0x00, 0x00 } },
    { ARCH_X64, 0x140001000, "jz 0x140001010", 2, { 0x74, 0x0e } },
    { ARCH_X64, 0x140001000, "jz near 0x140001010", 6, { 0x0f, 0x84, 0x0a, 0x00, 0x00, 0x00 } },
    { ARCH_X64, 0x140001000, "je $+0x10", 2, { 0x74, 0x0e } },
    { ARCH_X64, 0x140001000, "mov rax, qword ptr [0x140003000]", 7, { 0x48, 0x8b, 0x05, 0xf9, 0x1f, 0x00, 0x00 } },
    { ARCH_X64, 0, "db 0x90, 'ab', -1", 4, { 0x90, 0x61, 0x62, 0xff } },
    { ARCH_X64, 0, "dd 0x12345678", 4, { 0x78, 0x56, 0x34, 0x12 } },
    { ARCH_X86, 0, "mov eax, dword ptr fs:[0x30]", 6, { 0x64, 0xa1, 0x30, 0x00, 0x00, 0x00 } },
    { ARCH_X86, 0, "mov eax, dword ptr fs:[0x0]", 6, { 0x64, 0xa1, 0x00, 0x00, 0x00, 0x00 } },
    { ARCH_X86, 0, "push 0xfffffffe", 2, { 0x6a, 0xfe } },
    { ARCH_X86, 0, "mov dword ptr [ebp-4], 0xfffffffe", 7, { 0xc7, 0x45, 0xfc, 0xfe, 0xff, 0xff, 0xff } },
    { ARCH_X86, 0, "lea eax, [esi+edi*4+0x12345678]", 7, { 0x8d, 0x84, 0xbe, 0x78, 0x56, 0x34, 0x12 } },
    { ARCH_X86, 0, "mov dword ptr [0x401000], eax", 5, { 0xa3, 0x00, 0x10, 0x40, 0x00 } },
    { ARCH_X86, 0, "cmp ecx, 0xbb40e64e", 6, { 0x81, 0xf9, 0x4e, 0xe6, 0x40, 0xbb } },
    { ARCH_X86, 0x401010, "call 0x401000", 5, { 0xe8, 0xeb, 0xff, 0xff, 0xff } },
    { ARCH_X86, 0, "jmp 0x10:0x1000", 7, { 0xea, 0x00, 0x10, 0x00, 0x00, 0x10, 0x00 } },
    { ARCH_X86_16, 0, "mov ax, word ptr [bx+si+4]", 3, { 0x8b, 0x40, 0x04 } },
    { ARCH_X86_16, 0, "int 0x10", 2, { 0xcd, 0x10 } },
    { ARCH_X86_16, 0, "mov eax, dword ptr [ebx]", 4, { 0x66, 0x67, 0x8b, 0x03 } },     // llvm-mc: 67 66 (same)
    { ARCH_X86_16, 0, "push cs", 1, { 0x0e } },
};

TEST(test_asm_cases, "asm: handwritten cases") {
    char err[256];
    for (u32 i = 0; i < ARRAY_COUNT(s_asm_cases); ++i) {
        const AsmCase& c = s_asm_cases[i];
        u8 out[32];
        const u32 n = asm_one(c.arch, c.va, c.text, out, sizeof(out), err, sizeof(err));
        if (n == c.len && !memcmp(out, c.bytes, n)) {
            CHECK(true);
            continue;
        }
        char got[64] = {};
        for (u32 k = 0; k < n && k < 15; ++k) snprintf(got + k * 3, 4, "%02X ", out[k]);
        CHECKF(false, "'%s': got %s%s", c.text, n ? got : "error: ", n ? "" : err);
    }
    static const char* const bad[] = { "movv eax, 1", "mov eax,", "mov eax, [rax+rbx+rcx]", "mov [rax*3], eax",
                                       "mov eax, unknown_symbol", "mov al, 0x1234", "db 256", "dw 'ab'",
                                       "add eax, ebx ecx", "mov eax, dword ptr eax", "vaddps zmm0 {k9}, zmm1, zmm2" };
    u8 out[32];
    for (u32 i = 0; i < ARRAY_COUNT(bad); ++i)
        CHECKF(!asm_one(ARCH_X64, 0, bad[i], out, sizeof(out), err, sizeof(err)), "'%s' should fail", bad[i]);
    CHECK(asm_one(ARCH_X64, 0, "nop", out, 0, err, sizeof(err)) == 0);     // no room
}

TEST(test_asm_fuzz, "asm: random input") {
    // Random token soup must fail or succeed cleanly (no crash, no hang, output within the buffer).
    static const char* const toks[] = { "mov", "eax", "rax", "[", "]", "+", "-", "*", ",", "0x10", "8", "qword", "ptr",
                                        "{k1}", "{z}", "{1to16}", "lock", "jmp", "short", "label", ":", "db", "\"x\"",
                                        "zmm1", "st(", ")", "fs", "rip", "$", ";", "\n", "vaddps", "push", "0xFFFFFFFF",
                                        "far", "(", "lea", "-0x80", "xmm2", "dq", "call", "k1" };
    u64 seed = 99;
    auto rnd = [&]() { seed = seed * 6364136223846793005ull + 1442695040888963407ull; return (u32)(seed >> 33); };
    char text[512];
    u8 out[64];
    AsmOpts o;
    AsmResult res;
    u32 ok = 0;
    for (u32 it = 0; it < 20000; ++it) {
        u32 n = 0;
        const u32 count = 1 + rnd() % 12;
        for (u32 k = 0; k < count && n + 20 < sizeof(text); ++k) n += (u32)snprintf(text + n, sizeof(text) - n, "%s ", toks[rnd() % ARRAY_COUNT(toks)]);
        o.arch = (Arch)(1 + rnd() % 3);
        o.va = 0x1000;
        if (asm_assemble(&o, text, out, sizeof(out), &res)) {
            ++ok;
            CHECK(res.size <= sizeof(out));
        }
    }
    CHECK(ok > 0);
}

static bool test_resolve(void*, const char* name, u64* va) {
    if (!strcmp(name, "ExitProcess")) { *va = 0x140002000; return true; }
    if (!strcmp(name, "__imp_ExitProcess")) { *va = 0x140003000; return true; }
    return false;
}

TEST(test_asm_program, "asm: labels, symbols, relaxation") {
    AsmOpts o;
    o.arch = ARCH_X64;
    o.va = 0x1000;
    AsmResult res;
    u8 out[512];
    const char* src =
        "start:\n"
        "  xor eax, eax   # comment\n"
        "loop: inc eax\n"
        "  cmp eax, 10 ; jnz loop\n"
        "  jmp done // to the end\n"
        "  db 0x90, \"ab\"\n"
        "done:\n"
        "  ret\n";
    static const u8 want[] = { 0x31, 0xC0, 0xFF, 0xC0, 0x83, 0xF8, 0x0A, 0x75, 0xF9, 0xEB, 0x03, 0x90, 0x61, 0x62, 0xC3 };
    CHECKF(asm_assemble(&o, src, out, sizeof(out), &res), "line %u: %s", res.err_line, res.err);
    CHECK(res.size == sizeof(want) && !memcmp(out, want, sizeof(want)) && res.statements == 7);

    // Forward jump over more than 127 bytes: relaxed to rel32; the jump back doesn't fit rel8 either.
    char big[2048];
    u32 n = (u32)snprintf(big, sizeof(big), "top: jz far_away\n db ");
    for (u32 i = 0; i < 200; ++i) n += (u32)snprintf(big + n, sizeof(big) - n, i ? ",0" : "0");
    snprintf(big + n, sizeof(big) - n, "\nfar_away: jmp top\n dq far_away, top");
    CHECKF(asm_assemble(&o, big, out, sizeof(out), &res), "line %u: %s", res.err_line, res.err);
    CHECK(res.size == 6 + 200 + 5 + 16);
    CHECK(out[0] == 0x0F && out[1] == 0x84 && out[2] == 200 && out[3] == 0);
    CHECK(out[206] == 0xE9);
    u64 q0, q1;
    memcpy(&q0, out + 211, 8);
    memcpy(&q1, out + 219, 8);
    CHECK(q0 == 0x1000 + 206 && q1 == 0x1000);

    // Symbols through the resolver: direct call and an IAT slot.
    o.va = 0x140001000;
    o.resolve = test_resolve;
    CHECKF(asm_assemble(&o, "call ExitProcess; call qword ptr [__imp_ExitProcess]", out, sizeof(out), &res), "%s", res.err);
    static const u8 want2[] = { 0xE8, 0xFB, 0x0F, 0x00, 0x00, 0xFF, 0x15, 0xF5, 0x1F, 0x00, 0x00 };
    CHECK(res.size == sizeof(want2) && !memcmp(out, want2, sizeof(want2)));

    // Errors carry the line.
    CHECK(!asm_assemble(&o, "nop\nnop\nbogus eax\n", out, sizeof(out), &res) && res.err_line == 3);
    CHECK(!asm_assemble(&o, "a: nop\na: nop", out, sizeof(out), &res));
    CHECK(!asm_assemble(&o, "nop\njmp nowhere", out, sizeof(out), &res) && res.err_line == 2);
    CHECK(!asm_assemble(&o, "nop", out, 0, &res));
    CHECK(asm_assemble(&o, "", out, sizeof(out), &res) && res.size == 0);
}
