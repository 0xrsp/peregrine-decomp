// Control flow, stack, string and system instructions of the emulator (src/emu/ops_flow.cpp, ops_string.cpp,
// ops_system.cpp, cpuid.cpp): differential forms and snippets against the host CPU, unit tests for what differs from
// the host by design (cpuid, rdtsc, int n, fs / gs, 32-bit addressing, rep interruption).
#include "emu_diff.h"
#include "test.h"
#include "arch/asm.h"
#include "emu/cpuid.h"
#include "emu/emu.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

const EdForm s_flow_forms[] = {
    // string ops, every size, with and without rep / repe / repne, both directions
    { "movsb", ED_SMALL_RCX | ED_DF }, { "movsw", ED_SMALL_RCX | ED_DF }, { "movsd", ED_SMALL_RCX | ED_DF },
    { "movsq", ED_SMALL_RCX | ED_DF },
    { "rep movsb", ED_SMALL_RCX | ED_DF }, { "rep movsw", ED_SMALL_RCX | ED_DF }, { "rep movsd", ED_SMALL_RCX | ED_DF },
    { "rep movsq", ED_SMALL_RCX | ED_DF },
    { "stosb", ED_SMALL_RCX | ED_DF }, { "stosw", ED_SMALL_RCX | ED_DF }, { "stosd", ED_SMALL_RCX | ED_DF },
    { "stosq", ED_SMALL_RCX | ED_DF },
    { "rep stosb", ED_SMALL_RCX | ED_DF }, { "rep stosw", ED_SMALL_RCX | ED_DF }, { "rep stosd", ED_SMALL_RCX | ED_DF },
    { "rep stosq", ED_SMALL_RCX | ED_DF },
    { "lodsb", ED_SMALL_RCX | ED_DF }, { "lodsw", ED_SMALL_RCX | ED_DF }, { "lodsd", ED_SMALL_RCX | ED_DF },
    { "lodsq", ED_SMALL_RCX | ED_DF }, { "rep lodsb", ED_SMALL_RCX | ED_DF }, { "rep lodsq", ED_SMALL_RCX | ED_DF },
    { "cmpsb", ED_SMALL_RCX | ED_DF }, { "cmpsw", ED_SMALL_RCX | ED_DF }, { "cmpsd", ED_SMALL_RCX | ED_DF },
    { "cmpsq", ED_SMALL_RCX | ED_DF },
    { "repe cmpsb", ED_SMALL_RCX | ED_DF }, { "repe cmpsw", ED_SMALL_RCX | ED_DF }, { "repe cmpsd", ED_SMALL_RCX | ED_DF },
    { "repe cmpsq", ED_SMALL_RCX | ED_DF }, { "repne cmpsb", ED_SMALL_RCX | ED_DF }, { "repne cmpsq", ED_SMALL_RCX | ED_DF },
    { "scasb", ED_SMALL_RCX | ED_DF }, { "scasw", ED_SMALL_RCX | ED_DF }, { "scasd", ED_SMALL_RCX | ED_DF },
    { "scasq", ED_SMALL_RCX | ED_DF },
    { "repe scasb", ED_SMALL_RCX | ED_DF }, { "repe scasd", ED_SMALL_RCX | ED_DF }, { "repne scasb", ED_SMALL_RCX | ED_DF },
    { "repne scasw", ED_SMALL_RCX | ED_DF }, { "repne scasq", ED_SMALL_RCX | ED_DF },
    { "db 0xF2, 0xA4", ED_SMALL_RCX | ED_DF },              // repne movsb: a plain rep
    { "db 0xF2, 0xAA", ED_SMALL_RCX | ED_DF },              // repne stosb
    { "db 0xD7" },
    // stack forms the core implements, the 16-bit ones included
    { "push word ptr [rbx]" }, { "pop word ptr [rbx]" }, { "push qword ptr [rbx + rcx*8 + 8]" }, { "pop qword ptr [rsp]" },
    { "push qword ptr [rsp]" }, { "push gs" }, { "push fs" }, { "pop r12w" }, { "push r9w" },
    { "db 0x66, 0x6A, 0x80" }, { "db 0x66, 0x68, 0x34, 0x12" }, { "db 0x6A, 0xFF" }, { "db 0x68, 0x00, 0x00, 0x00, 0x80" },
    { "enter 0x20, 0" }, { "enter 0, 0" }, { "enter 0xFFFF, 0" },
    // nop variants / hints / fences
    { "db 0x0F, 0x1F, 0x00" }, { "db 0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00" }, { "db 0x0F, 0x19, 0xC0" },
    { "db 0x0F, 0x1E, 0xC8" }, { "db 0xF3, 0x90" }, { "db 0xF3, 0x0F, 0x1E, 0xFA" },
    { "prefetcht0 byte ptr [rbx]" }, { "prefetcht1 byte ptr [rbx]" }, { "prefetcht2 byte ptr [rbx]" },
    { "prefetchnta byte ptr [rbx]" }, { "prefetchw byte ptr [rbx]" }, { "lfence" }, { "mfence" }, { "sfence" },
    { "clflush [rbx]" }, { "fnop" }, { "fwait" },
    // privileged at CPL 3: #GP on both sides
    { "cli" }, { "sti" }, { "in al, dx" }, { "out dx, al" }, { "in eax, 0x60" }, { "insb" }, { "outsb" },
    { "rdmsr" }, { "wrmsr" }, { "invd" }, { "wbinvd" }, { "clts" }, { "swapgs" }, { "invlpg byte ptr [rbx]" },
    { "mov rax, cr0" }, { "mov cr3, rax" }, { "mov rax, dr7" }, { "mov dr0, rcx" }, { "lgdt [rbx]" }, { "lidt [rbx]" },
    { "lldt ax" }, { "ltr ax" }, { "lmsw ax" },
};

// Snippets: branches, frames, far transfers, x87 control, faults in the middle of rep loops.
struct FlowSnippet {
    const char* text;
    u32 flags;
};

const FlowSnippet s_snippets[] = {
    // call / ret / indirect branches
    { "call f\nadd rax, 1\njmp done\nf: mov rax, rsp\nret\ndone:" },
    { "call f\njmp done\nf: ret 0x10\ndone: mov rdx, rsp" },
    { "lea rax, [f]\ncall rax\njmp done\nf: mov ecx, 7\nret\ndone:" },
    { "lea rax, [f]\nmov qword ptr [rbx], rax\ncall qword ptr [rbx]\njmp done\nf: pop rdx\npush rdx\nret\ndone:" },
    { "lea rax, [t]\nmov qword ptr [rbx + 8], rax\njmp qword ptr [rbx + 8]\nud2\nt: mov esi, 1" },
    { "lea rax, [t]\njmp rax\nud2\nt:" },
    { "call f\njmp done\nf: db 0xF3\nret\ndone:" },                          // rep ret
    // conditional loops
    { "mov ecx, 10\nxor eax, eax\nl: add eax, ecx\nloop l" },
    { "mov ecx, 16\nl: cmp byte ptr [rsi + rcx], 0x80\nloope l" },
    { "mov ecx, 16\nl: cmp byte ptr [rsi + rcx], 0x80\nloopne l" },
    { "mov ecx, 5\nxor eax, eax\nl: test eax, eax\nloope l" },
    { "jrcxz z\nmov eax, 1\nz: nop", ED_SMALL_RCX },
    { "jecxz z\nmov eax, 1\nz: nop", ED_SMALL_RCX },
    { "mov rcx, 0x100000000\njrcxz z\nmov eax, 1\nz: nop" },
    { "mov rcx, 0x100000000\njecxz z\nmov eax, 1\nz: nop" },
    { "mov rcx, 0x100000003\nxor eax, eax\nl: inc eax\ndb 0x67\nloop l" },     // loop on ecx
    // enter / leave
    { "lea rbp, [rsp + 0x40]\nenter 0x18, 0\nmov rax, rsp\nleave" },
    { "lea rbp, [rsp + 0x40]\nenter 0x20, 1\nmov rax, rsp\nmov rdx, rbp\nleave" },
    { "lea rbp, [rsp + 0x40]\nenter 0x20, 3\nmov rax, rsp\nmov rdx, rbp\nleave" },
    { "lea rbp, [rsp + 0x100]\nenter 0x8, 31" },
    { "lea rbp, [rsp + 0x100]\nenter 0x8, 33" },                            // level mod 32
    { "lea rbp, [rsp + 0x40]\ndb 0x66, 0xC8, 0x08, 0x00, 0x00" },          // enter 16-bit
    { "lea rbp, [rsp + 0x40]\ndb 0x66, 0xC8, 0x08, 0x00, 0x02" },
    { "lea rbp, [rsp + 0x20]\nleave" },
    { "lea rbp, [rsp + 0x20]\ndb 0x66, 0xC9" },                             // leave 16-bit
    { "mov rbp, rbx\nleave" },
    // far transfers to the same code segment
    { "mov rax, cs\npush rax\nlea rax, [t]\npush rax\ndb 0x48, 0xCB\nud2\nt:" },
    { "mov rax, cs\npush rax\nlea rax, [t]\npush rax\ndb 0x48, 0xCA, 0x10, 0x00\nud2\nt:" },
    { "mov rax, ss\npush rax\nlea rax, [rsp + 8]\npush rax\npush 0x2C7\nmov rax, cs\npush rax\nlea rax, [t]\npush rax\n"
      "iretq\nud2\nt:" },
    // x87 control: leave the host's control word as it was (0x27F)
    { "fninit\nfnstcw word ptr [rbx]\nfnstsw ax\nfnstsw word ptr [rbx + 2]\nfldcw word ptr [r15]\nfnstcw word ptr [rbx + 4]\n"
      "fnclex\nfnstsw word ptr [rbx + 6]\nfwait\nmov word ptr [rbx + 8], 0x27F\nfldcw word ptr [rbx + 8]\n"
      "fnstcw word ptr [rbx + 10]" },
    { "mov word ptr [r15], 0xFFFF\nfldcw word ptr [r15]\nfnstcw word ptr [r15 + 2]\nmov word ptr [r15 + 4], 0x27F\n"
      "fldcw word ptr [r15 + 4]" },
    { "mov word ptr [r15], 0\nfldcw word ptr [r15]\nfnstcw word ptr [r15 + 2]\nmov word ptr [r15 + 4], 0x27F\n"
      "fldcw word ptr [r15 + 4]" },
    { "fnstcw word ptr [rbx]" },
    // rep: overlap, page crossings, long counts, faults in the middle
    { "lea rdi, [rsi + 1]\nmov ecx, 40\nrep movsb" },
    { "lea rdi, [rsi + 3]\nmov ecx, 40\nrep movsw" },
    { "lea rdi, [rsi + 8]\nmov ecx, 40\nrep movsq" },
    { "lea rdi, [rsi - 5]\nmov ecx, 40\nrep movsb" },
    { "lea rsi, [r15 + 0x10]\nlea rdi, [r15 + 0x1001]\nmov ecx, 0xF00\nrep movsb" },
    { "lea rsi, [r15 + 0xFF8]\nlea rdi, [r15 + 0x7]\nmov ecx, 0x1F0\nrep movsq" },
    { "lea rdi, [r15 + 0x3]\nmov ecx, 0x1FF0\nmov eax, 0x5A\nrep stosb" },
    { "lea rdi, [r15 + 0x2]\nmov ecx, 0x7FF\nmov rax, -2\nrep stosd" },
    { "lea rdi, [r15 + 0x1F00]\nmov ecx, 0x200\nrep stosb" },                // faults after 0x100 bytes
    { "lea rdi, [r15 + 0x1F01]\nmov ecx, 0x100\nrep stosq" },                // faults on a straddling element
    { "lea rsi, [r15 + 0x1FF0]\nmov ecx, 64\nrep movsb" },                   // source faults
    { "lea rdi, [r15 + 0x1FF0]\nmov ecx, 64\nrep movsb" },                   // destination faults
    { "lea rsi, [r15 + 0x1FE0]\nmov ecx, 64\nrep lodsb" },
    { "lea rdi, [r15 + 0x1FE0]\nmov ecx, 64\nmov al, byte ptr [r15]\nnot al\nrepne scasb" },
    { "lea rdi, [r15 + 0x1FE0]\nlea rsi, [r15 + 0x1FE0]\nmov ecx, 64\nrepe cmpsb" },
    { "lea rdi, [r15 + 0x1080]\nmov ecx, 0x60\nrep stosb", ED_DF },
    { "lea rsi, [r15 + 0x1080]\nlea rdi, [r15 + 0x1010]\nmov ecx, 0x60\nrep movsw", ED_DF },
    { "lea rsi, [r15 + 0x1080]\nlea rdi, [r15 + 0x1084]\nmov ecx, 0x60\nrep movsd", ED_DF },
    { "mov rdi, rsi\nmov ecx, 0x100\nxor eax, eax\nrep stosb\nmov ecx, 0x100\nrepe scasb" },
    { "mov ecx, 0x200\nlea rdi, [r15 + 0x100]\nmov rsi, rdi\nrepe cmpsq" },
    { "mov ecx, 0x300\nrepne scasb" },
    { "mov ecx, 0x100\nmov ax, word ptr [rdi + 0x80]\nrepne scasw" },
    { "mov ecx, 0x100\nrepe cmpsb" },
    { "lea rsi, [r15 + 0x1000]\nmov rdi, r15\nmov ecx, 0x200\nrep movsq\nlea rsi, [r15 + 0x1000]\nmov rdi, r15\n"
      "mov ecx, 0x200\nrepe cmpsq\nmov byte ptr [r15 + 0x1FFD], 0x5A\nlea rsi, [r15 + 4]\nlea rdi, [r15 + 0x1003]\n"
      "mov ecx, 0x1000\nrepe cmpsb" },
    { "lea rdi, [r15 + 0x10]\nmov byte ptr [r15 + 0x1F00], 0xC3\nmov al, 0xC3\nmov ecx, 0x2000\nrepne scasb" },
};

}  // namespace

EMU_DIFF_REGISTER(s_flow_forms);

TEST(test_emu_flow_snippets, "emu: control flow / string snippets vs host") {
    for (u32 i = 0; i < ARRAY_COUNT(s_snippets); ++i) {
        const FlowSnippet& s = s_snippets[i];
        const u32 before = g_failures;
        const u32 fails = emu_diff_snippet(s.text, 48, s.flags);
        if (fails || g_failures != before) printf("  snippet %u: %u mismatching\n", i, fails);
    }
}

// ---- unit tests: what differs from the host by design ----

namespace {

constexpr u64 FL_CODE = 0x10000, FL_DATA = 0x20000, FL_STACK = 0x30000;

// Fresh machine: code at FL_CODE (assembled), 8 KiB data at FL_DATA, 64 KiB stack.
bool fl_setup(Emu* e, const char* text) {
    if (!emu_init(e, nullptr)) return false;
    u8 buf[4096];
    AsmOpts o;
    o.va = FL_CODE;
    AsmResult r;
    if (!asm_assemble(&o, text, buf, sizeof(buf), &r)) {
        check_failed(__FILE__, __LINE__, "asm error line %u: %s", r.err_line, r.err);
        emu_free(e);
        return false;
    }
    CHECK(emu_mem_map(&e->mem, FL_CODE, 0x1000, EMU_PROT_RX) == EMU_MEM_OK);
    CHECK(emu_mem_poke(&e->mem, FL_CODE, buf, r.size) == r.size);
    CHECK(emu_mem_map(&e->mem, FL_DATA, 0x2000, EMU_PROT_RW) == EMU_MEM_OK);
    CHECK(emu_mem_map(&e->mem, FL_STACK, 0x10000, EMU_PROT_RW) == EMU_MEM_OK);
    e->cpu.rip = FL_CODE;
    e->cpu.gpr[EMU_RSP] = FL_STACK + 0x10000 - 0x100;
    return true;
}

// Runs to the first exception (int3 ends the programs); true when it is the expected vector.
bool fl_run_to(Emu* e, u8 vector) {
    const u8 why = emu_run(e, nullptr);
    if (why == EMU_STOP_EXCEPTION && e->stop.exc.vector == vector) return true;
    check_failed(__FILE__, __LINE__, "stopped: %s (%s)", emu_stop_name(why), e->stop.msg);
    return false;
}

u64 fl_peek(Emu* e, u64 va, u32 size = 8) {
    u64 v = 0;
    emu_mem_peek(&e->mem, va, &v, size);
    return v;
}

}  // namespace

TEST(test_emu_cpuid, "emu: cpuid model") {
    u32 r[4];
    emu_cpuid(nullptr, 0, 0, r);
    char vendor[13] = {};
    memcpy(vendor, &r[1], 4);
    memcpy(vendor + 4, &r[3], 4);
    memcpy(vendor + 8, &r[2], 4);
    CHECK(!strcmp(vendor, "GenuineIntel") && r[0] == 0xD);
    emu_cpuid(nullptr, 1, 0, r);
    CHECK(((r[0] >> 8) & 15) == 6 && ((r[1] >> 8) & 0xFF) == 8 && ((r[1] >> 16) & 0xFF) == 4);
    CHECK((r[2] & (1u << 20)) && (r[2] & (1u << 23)) && (r[2] & (1u << 19)) && (r[2] & (1u << 9)) && (r[2] & 1));
    CHECK((r[2] & ((1u << 26) | (1u << 27) | (1u << 28))) == ((1u << 26) | (1u << 27) | (1u << 28)));     // XSAVE / OSXSAVE / AVX
    CHECK(!(r[2] & ((1u << 30) | (1u << 31))));     // no RDRAND / VMM
    CHECK((r[3] & (1u << 26)) && (r[3] & (1u << 25)) && (r[3] & (1u << 4)));
    emu_cpuid(nullptr, 7, 0, r);
    CHECK((r[1] & ((1u << 5) | (1u << 3) | (1u << 8) | (1u << 9) | (1u << 29))) ==
          ((1u << 5) | (1u << 3) | (1u << 8) | (1u << 9) | (1u << 29)));     // AVX2 / BMI1 / BMI2 / ERMS / SHA
    CHECK(!(r[1] & ((1u << 16) | (1u << 18))));     // no AVX-512F / RDSEED
    emu_cpuid(nullptr, 0x80000000, 0, r);
    CHECK(r[0] == 0x80000008);
    char brand[49] = {};
    for (u32 i = 0; i < 3; ++i) {
        emu_cpuid(nullptr, 0x80000002 + i, 0, r);
        memcpy(brand + i * 16, r, 16);
    }
    CHECK(!strcmp(brand, "Peregrine Emulated x86-64 CPU"));
    // caches: L1d, L1i, L2, L3, then the null type
    u32 types = 0;
    for (u32 i = 0; i < 5; ++i) {
        emu_cpuid(nullptr, 4, i, r);
        types = types * 4 + (r[0] & 31);
    }
    CHECK(types == ((((1u * 4 + 2) * 4 + 3) * 4 + 3) * 4 + 0));
    emu_cpuid(nullptr, 4, 3, r);
    CHECK(((r[1] >> 22) + 1) * ((r[1] & 0xFFF) + 1) * (r[2] + 1) == 8u * 1024 * 1024);
    // topology, out-of-range leaves (Intel: the highest basic leaf = 0xD), hypervisor range
    emu_cpuid(nullptr, 0xB, 1, r);
    CHECK(r[1] == 4 && ((r[2] >> 8) & 0xFF) == 2 && (r[2] & 0xFF) == 1);
    emu_cpuid(nullptr, 0xD, 1, r);
    u32 q[4];
    emu_cpuid(nullptr, 0x40000000, 1, q);
    CHECK(!memcmp(q, r, sizeof(q)));
    emu_cpuid(nullptr, 0x80000020, 1, q);
    CHECK(!memcmp(q, r, sizeof(q)));
    emu_cpuid(nullptr, 3, 0, r);
    CHECK(!r[0] && !r[1] && !r[2] && !r[3]);
    CHECK(emu_cpu_has(nullptr, EMU_FEAT_SSE42) && emu_cpu_has(nullptr, EMU_FEAT_POPCNT) && emu_cpu_has(nullptr, EMU_FEAT_CX16) &&
          emu_cpu_has(nullptr, EMU_FEAT_LZCNT) && emu_cpu_has(nullptr, EMU_FEAT_RDTSCP) && emu_cpu_has(nullptr, EMU_FEAT_LAHF64));
    CHECK(emu_cpu_has(nullptr, EMU_FEAT_AVX) && emu_cpu_has(nullptr, EMU_FEAT_AVX2) && emu_cpu_has(nullptr, EMU_FEAT_OSXSAVE) &&
          emu_cpu_has(nullptr, EMU_FEAT_FMA) && emu_cpu_has(nullptr, EMU_FEAT_F16C) && emu_cpu_has(nullptr, EMU_FEAT_BMI1) &&
          emu_cpu_has(nullptr, EMU_FEAT_BMI2) && emu_cpu_has(nullptr, EMU_FEAT_AES) && emu_cpu_has(nullptr, EMU_FEAT_PCLMULQDQ) &&
          emu_cpu_has(nullptr, EMU_FEAT_SHA));
    CHECK(!emu_cpu_has(nullptr, EMU_FEAT_RDRAND) && !emu_cpu_has(nullptr, EMU_FEAT_HYPERVISOR) &&
          !emu_cpu_has(nullptr, EMU_FEAT_AVX512F));

    // the instruction: 32-bit results zero-extend
    Emu e;
    if (!fl_setup(&e, "mov rax, -1\nmov rcx, -1\nmov rbx, -1\nmov rdx, -1\nxor eax, eax\ncpuid\nint3")) return;
    if (fl_run_to(&e, EMU_EXC_BP))
        CHECK(e.cpu.gpr[EMU_RAX] == 0xD && e.cpu.gpr[EMU_RBX] == 0x756E6547 && e.cpu.gpr[EMU_RCX] == 0x6C65746E &&
              e.cpu.gpr[EMU_RDX] == 0x49656E69);
    emu_free(&e);
}

TEST(test_emu_time_rand, "emu: rdtsc / rdtscp / xgetbv / rdrand") {
    Emu e;
    if (!fl_setup(&e, "rdtsc\nmov r8, rax\nmov r9, rdx\nnop\nrdtscp\nint3")) return;
    e.tsc_offset = 0x123400000000ull + 0xFFFFFFF0ull;
    e.cpu.gpr[EMU_RCX] = 77;
    if (fl_run_to(&e, EMU_EXC_BP)) {
        const u64 t0 = e.tsc_offset, t1 = e.tsc_offset + 4;
        CHECK(e.cpu.gpr[EMU_R8] == (u32)t0 && e.cpu.gpr[EMU_R9] == t0 >> 32);
        CHECK(e.cpu.gpr[EMU_RAX] == (u32)t1 && e.cpu.gpr[EMU_RDX] == t1 >> 32 && e.cpu.gpr[EMU_RCX] == 0);
    }
    emu_free(&e);

    // not reported by the default (v3) model: #UD
    const char* const ud[] = { "rdrand rax", "rdseed ecx", "db 0xF3, 0x0F, 0xC7, 0xF8", "db 0x0F, 0x01, 0xC8", "db 0xF3, 0x48, 0x0F, 0xAE, 0xC0" };
    for (u32 i = 0; i < ARRAY_COUNT(ud); ++i) {
        char prog[64];
        snprintf(prog, sizeof(prog), "mov ebx, 0x20000\n%s", ud[i]);
        if (!fl_setup(&e, prog)) continue;
        const u8 why = emu_run(&e, nullptr);
        CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_UD && e.cpu.rip == FL_CODE + 5, "%s: %s", ud[i], e.stop.msg);
        emu_free(&e);
    }
    // not reported by the sse42 model: #UD
    const char* const ud_sse42[] = { "xgetbv", "db 0x0F, 0xAE, 0x23" };
    for (u32 i = 0; i < ARRAY_COUNT(ud_sse42); ++i) {
        char prog[64];
        snprintf(prog, sizeof(prog), "mov ebx, 0x20000\n%s", ud_sse42[i]);
        if (!fl_setup(&e, prog)) continue;
        e.cpuid = emu_cpuid_sse42();
        const u8 why = emu_run(&e, nullptr);
        CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_UD && e.cpu.rip == FL_CODE + 5, "sse42 %s: %s", ud_sse42[i], e.stop.msg);
        emu_free(&e);
    }

    // a model reporting RDRAND / RDSEED / OSXSAVE: deterministic values, CF = 1, XCR0 = x87 | SSE | AVX (v3)
    const EmuCpuidModel* d = emu_cpuid_default();
    EmuCpuidLeaf leaves[64];
    if (d->count > ARRAY_COUNT(leaves)) return;
    memcpy(leaves, d->leaves, d->count * sizeof(EmuCpuidLeaf));
    for (u32 i = 0; i < d->count; ++i) {
        if (leaves[i].leaf == 1) leaves[i].ecx |= (1u << 30) | (1u << 27) | (1u << 26);
        if (leaves[i].leaf == 7 && leaves[i].subleaf == 0) leaves[i].ebx |= 1u << 18;
    }
    EmuCpuidModel m = *d;
    m.leaves = leaves;
    u64 first[3] = {};
    for (u32 run = 0; run < 2; ++run) {
        if (!fl_setup(&e, "rdrand rax\nmov r8, rax\nrdrand r10\nrdseed r9d\nxor ecx, ecx\nxgetbv\nint3")) return;
        e.cpuid = &m;
        if (fl_run_to(&e, EMU_EXC_BP)) {
            CHECK(e.cpu.gpr[EMU_R8] != e.cpu.gpr[EMU_R10] && e.cpu.gpr[EMU_R9] <= 0xFFFFFFFFull);
            CHECK(e.cpu.gpr[EMU_RAX] == 7 && e.cpu.gpr[EMU_RDX] == 0);
            if (run == 0) {
                first[0] = e.cpu.gpr[EMU_R8];
                first[1] = e.cpu.gpr[EMU_R9];
                first[2] = e.cpu.gpr[EMU_R10];
            } else {
                CHECK(first[0] == e.cpu.gpr[EMU_R8] && first[1] == e.cpu.gpr[EMU_R9] && first[2] == e.cpu.gpr[EMU_R10]);
            }
        }
        emu_free(&e);
    }
    if (!fl_setup(&e, "rdrand rax\nint3")) return;
    e.cpuid = &m;
    e.cpu.rflags |= EMU_ZF | EMU_SF | EMU_OF;
    if (fl_run_to(&e, EMU_EXC_BP)) CHECK((e.cpu.rflags & EMU_STATUS_FLAGS) == EMU_CF);
    emu_free(&e);
}

TEST(test_emu_int_priv, "emu: int n / privileged instructions") {
    Emu e;
    // user-callable vectors trap (rip past the instruction), the others raise #GP with the IDT error code
    const u8 traps[] = { 3, 4, 0x29, 0x2C, 0x2D };
    for (u32 i = 0; i < ARRAY_COUNT(traps); ++i) {
        char prog[32];
        snprintf(prog, sizeof(prog), "nop\nint 0x%X\nnop", traps[i]);
        if (!fl_setup(&e, prog)) return;
        const u8 why = emu_run(&e, nullptr);
        CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == traps[i] && (e.stop.exc.flags & EMU_EXCF_SOFT) &&
               e.stop.exc.rip == FL_CODE + 1 && e.cpu.rip == FL_CODE + 3 && e.icount == 2, "int 0x%X: %s", traps[i], e.stop.msg);
        emu_free(&e);
    }
    if (!fl_setup(&e, "nop\nint 0x80")) return;
    u8 why = emu_run(&e, nullptr);
    CHECK(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_GP && e.stop.exc.code == 0x80 * 8 + 2 &&
          e.cpu.rip == FL_CODE + 1 && e.icount == 1);
    emu_free(&e);

    // int 0x2E: the legacy system call gate goes to the syscall hook, rcx / r11 untouched
    if (!fl_setup(&e, "mov eax, 0x55\nmov ecx, 7\nint 0x2E\nint3")) return;
    u32 calls = 0;
    e.syscall_user = &calls;
    e.syscall_hook = [](Emu* em, void* u) -> u32 {
        ++*(u32*)u;
        CHECK(em->cpu.gpr[EMU_RAX] == 0x55 && em->cpu.gpr[EMU_RCX] == 7 && em->cpu.rip == FL_CODE + 12);
        em->cpu.gpr[EMU_RAX] = 0;
        return EMU_HOOK_CONTINUE;
    };
    if (fl_run_to(&e, EMU_EXC_BP)) CHECK(calls == 1 && e.cpu.gpr[EMU_RAX] == 0 && e.cpu.gpr[EMU_RCX] == 7);
    e.syscall_hook = nullptr;
    e.cpu.rip = FL_CODE + 10;
    why = emu_run(&e, nullptr);
    CHECK(why == EMU_STOP_SYSCALL && e.cpu.rip == FL_CODE + 12);
    emu_free(&e);

    // privileged / UMIP-protected instructions the host can't be compared on (or the diff harness refuses)
    const char* const gp[] = { "sgdt [rbx]", "sidt [rbx]", "sldt ax", "str ax", "smsw ax", "rdpmc", "sysenter", "sysret", "hlt",
                               "mov cr8, rax", "invpcid rax, [rbx]" };
    for (u32 i = 0; i < ARRAY_COUNT(gp); ++i) {
        char prog[64];
        snprintf(prog, sizeof(prog), "mov ebx, 0x20000\n%s", gp[i]);
        if (!fl_setup(&e, prog)) continue;
        why = emu_run(&e, nullptr);
        CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_GP && e.cpu.rip == FL_CODE + 5, "%s: %s", gp[i], e.stop.msg);
        emu_free(&e);
    }

    // far transfer to another code segment: a mode switch, reported as unimplemented at the instruction
    if (!fl_setup(&e, "push 0x23\npush 0x1000\ndb 0x48, 0xCB")) return;
    why = emu_run(&e, nullptr);
    CHECK(why == EMU_STOP_UNIMPLEMENTED && strstr(e.stop.msg, "mode switch") && e.cpu.rip == FL_CODE + 7);
    emu_free(&e);

    // far jmp / call through m16:64 (REX.W, Intel; AMD reads m16:32, so the host can't check these) to the same
    // segment, and the far return
    const char* far_prog =
        "mov ebx, 0x20000\n"
        "mov rax, cs\n"
        "mov word ptr [rbx + 8], ax\n"
        "mov word ptr [rbx + 0x18], ax\n"
        "lea rax, [t]\n"
        "mov qword ptr [rbx], rax\n"
        "lea rax, [f]\n"
        "mov qword ptr [rbx + 0x10], rax\n"
        "db 0x48, 0xFF, 0x2B\n"             // jmp far qword [rbx]
        "ud2\n"
        "t: db 0x48, 0xFF, 0x5B, 0x10\n"    // call far qword [rbx + 0x10]
        "mov r9, rsp\n"
        "int3\n"
        "f: mov r8, qword ptr [rsp + 8]\n"
        "db 0x48, 0xCB\n";                  // retfq
    if (!fl_setup(&e, far_prog)) return;
    const u64 sp0 = e.cpu.gpr[EMU_RSP];
    if (fl_run_to(&e, EMU_EXC_BP)) CHECK(e.cpu.gpr[EMU_R8] == 0x33 && e.cpu.gpr[EMU_R9] == sp0);
    emu_free(&e);
}

TEST(test_emu_segments, "emu: fs / gs overrides and 32-bit addressing") {
    Emu e;
    const char* prog =
        "db 0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00\n"     // mov rax, gs:[0x30]
        "mov ebx, 0x10\n"
        "db 0x64, 0x48, 0x89, 0x4B, 0x08\n"                             // mov fs:[rbx + 8], rcx
        "db 0x65, 0x48, 0xA1, 0x40, 0, 0, 0, 0, 0, 0, 0\n"              // mov rax, gs:[0x40] (moffs)
        "mov r8, rax\n"
        "mov esi, 0x48\n"
        "db 0x65, 0x48, 0xAD\n"                                         // lods rax, gs:[rsi]
        "mov r9, rax\n"
        "mov esi, 0x8\n"
        "mov edi, 0x20500\n"
        "db 0x64, 0xA4\n"                                               // movs es:[rdi], fs:[rsi]
        "mov edi, 0x20600\n"
        "mov al, 0x5A\n"
        "db 0x65, 0xAA\n"                                               // stos: es:[rdi], the override doesn't apply
        "mov ebx, 0x700\n"
        "mov eax, 5\n"
        "db 0x65, 0xD7\n"                                               // xlat gs:[rbx + al]
        "mov r10, rax\n"
        "lea r11, [rbx + 8]\n"
        "int3\n";
    if (!fl_setup(&e, prog)) return;
    e.cpu.gs_base = FL_DATA;
    e.cpu.fs_base = FL_DATA + 0x1000;
    e.cpu.gpr[EMU_RCX] = 0xC0FFEE;
    const u64 v40 = 0x2222, v48 = 0x3333;
    emu_mem_poke(&e.mem, FL_DATA + 0x40, &v40, 8);
    emu_mem_poke(&e.mem, FL_DATA + 0x48, &v48, 8);
    const u8 b = 0xA7, x = 0x3C;
    emu_mem_poke(&e.mem, FL_DATA + 0x1008, &b, 1);
    emu_mem_poke(&e.mem, FL_DATA + 0x705, &x, 1);
    if (fl_run_to(&e, EMU_EXC_BP)) {
        CHECK(e.cpu.gpr[EMU_R8] == v40);
        CHECK(fl_peek(&e, FL_DATA + 0x1018) == 0xC0FFEE);
        CHECK(e.cpu.gpr[EMU_R9] == v48 && e.cpu.gpr[EMU_RSI] == 0x9);
        CHECK(fl_peek(&e, FL_DATA + 0x500, 1) == 0xA7);
        CHECK(fl_peek(&e, FL_DATA + 0x600, 1) == 0x5A && fl_peek(&e, FL_DATA + 0x1600, 1) == 0);
        CHECK((e.cpu.gpr[EMU_R10] & 0xFF) == 0x3C);
        CHECK(e.cpu.gpr[EMU_R11] == 0x708);                         // lea: no segment base
    }
    emu_free(&e);

    // 0x67: esi / edi / ecx, upper halves ignored on input and zeroed on output
    if (!fl_setup(&e, "db 0x67, 0xF3, 0xA4\nmov eax, 3\ndb 0x67, 0xD7\nint3")) return;
    e.cpu.gpr[EMU_RSI] = 0xFFFFFFFF00000000ull | FL_DATA;
    e.cpu.gpr[EMU_RDI] = 0xABCD000000000000ull | (FL_DATA + 0x100);
    e.cpu.gpr[EMU_RCX] = 0x100000010ull;
    e.cpu.gpr[EMU_RBX] = 0xFFFF000000000000ull | FL_DATA;
    u8 src[16];
    for (u32 i = 0; i < 16; ++i) src[i] = (u8)(i * 7 + 1);
    emu_mem_poke(&e.mem, FL_DATA, src, 16);
    if (fl_run_to(&e, EMU_EXC_BP)) {
        u8 dst[16];
        emu_mem_peek(&e.mem, FL_DATA + 0x100, dst, 16);
        CHECK(!memcmp(src, dst, 16));
        CHECK(e.cpu.gpr[EMU_RSI] == FL_DATA + 16 && e.cpu.gpr[EMU_RDI] == FL_DATA + 0x110 && e.cpu.gpr[EMU_RCX] == 0);
        CHECK((e.cpu.gpr[EMU_RAX] & 0xFF) == src[3]);
    }
    emu_free(&e);
}

TEST(test_emu_rep_interrupt, "emu: rep string ops are interruptible") {
    Emu e;
    const char* prog = "mov ecx, 0x2000\nmov edi, 0x20000\nmov al, 0x77\nrep stosb\nnop\nint3";
    const u64 rep_va = FL_CODE + 5 + 5 + 2;
    if (!fl_setup(&e, prog)) return;
    u32 hits = 0;
    emu_hook_code(&e, rep_va, rep_va + 1, [](Emu*, u64, void* u) -> u32 { ++*(u32*)u; return EMU_HOOK_CONTINUE; }, &hits);
    EmuRunOpts o = {};
    o.max_insns = 100;
    u8 why = emu_run(&e, &o);
    CHECK(why == EMU_STOP_INSN_LIMIT && e.cpu.rip == rep_va && e.icount == 100 && e.cpu.gpr[EMU_RCX] == 0x2000 - 97 &&
          e.cpu.gpr[EMU_RDI] == FL_DATA + 97);
    o.max_insns = 1000;
    why = emu_run(&e, &o);
    CHECK(why == EMU_STOP_INSN_LIMIT && e.cpu.rip == rep_va && e.icount == 1100 && e.cpu.gpr[EMU_RCX] == 0x2000 - 1097);
    why = emu_step(&e);                                             // one iteration, like a single-step trap
    CHECK(why == EMU_STOP_INSN_LIMIT && e.cpu.rip == rep_va && e.cpu.gpr[EMU_RCX] == 0x2000 - 1098);
    if (fl_run_to(&e, EMU_EXC_BP)) {
        CHECK(e.icount == 3 + 0x2000 + 2 && e.cpu.gpr[EMU_RCX] == 0 && e.cpu.gpr[EMU_RDI] == FL_DATA + 0x2000);
        u8 all[0x2000];
        emu_mem_peek(&e.mem, FL_DATA, all, sizeof(all));
        u32 bad = 0;
        for (u32 i = 0; i < sizeof(all); ++i) bad += all[i] != 0x77;
        CHECK(bad == 0);
    }
    CHECK(hits == 1);                                               // the hook fires once per instruction, not per chunk
    emu_free(&e);

    // stopping at the rep with `until` and resuming doesn't stop again in the middle
    if (!fl_setup(&e, prog)) return;
    o = {};
    o.until = rep_va;
    why = emu_run(&e, &o);
    CHECK(why == EMU_STOP_UNTIL && e.cpu.rip == rep_va && e.icount == 3);
    o.max_insns = 50;
    why = emu_run(&e, &o);
    CHECK(why == EMU_STOP_INSN_LIMIT && e.cpu.rip == rep_va && e.icount == 53);
    o.max_insns = 0;
    why = emu_run(&e, &o);
    CHECK(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_BP);
    emu_free(&e);

    // rep with rcx = 0 retires once and touches nothing; a conditional rep stops on the flag
    if (!fl_setup(&e, "xor ecx, ecx\nmov edi, 0x20000\nrep stosq\nmov ecx, 100\nmov al, 9\nrepne scasb\nint3")) return;
    const u8 nine = 9;
    emu_mem_poke(&e.mem, FL_DATA + 40, &nine, 1);
    if (fl_run_to(&e, EMU_EXC_BP))
        CHECK(e.cpu.gpr[EMU_RCX] == 100 - 41 && e.cpu.gpr[EMU_RDI] == FL_DATA + 41 && (e.cpu.rflags & EMU_ZF) &&
              e.icount == 3 + 2 + 41 + 1);
    emu_free(&e);

    // guard pages fire once, at the first element touching them, also on the bulk paths; resuming completes the op
    const char* const guarded[] = { "mov ecx, 0x1100\nmov edi, 0x20000\nrep stosb\nint3",
                                    "mov ecx, 0x1100\nmov edi, 0x20000\nmov esi, 0x30000\nrep movsb\nint3",
                                    "mov ecx, 0x1100\nmov edi, 0x20000\nmov al, 1\nrepne scasb\nint3",
                                    "mov ecx, 0x1100\nmov edi, 0x20000\nmov esi, 0x30000\nrepe cmpsb\nint3" };
    for (u32 i = 0; i < ARRAY_COUNT(guarded); ++i) {
        if (!fl_setup(&e, guarded[i])) return;
        CHECK(emu_mem_protect(&e.mem, FL_DATA + 0x1000, 0x1000, EMU_PROT_RW | EMU_PROT_GUARD, nullptr) == EMU_MEM_OK);
        why = emu_run(&e, nullptr);
        CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_PF && e.stop.exc.fault_kind == EMU_FAULT_GUARD &&
               e.stop.exc.va == FL_DATA + 0x1000 && e.cpu.gpr[EMU_RDI] == FL_DATA + 0x1000 && e.cpu.gpr[EMU_RCX] == 0x100,
               "%s: %s rdi %llX rcx %llX", guarded[i], e.stop.msg, (unsigned long long)e.cpu.gpr[EMU_RDI],
               (unsigned long long)e.cpu.gpr[EMU_RCX]);
        CHECKF(fl_run_to(&e, EMU_EXC_BP) && e.cpu.gpr[EMU_RCX] == 0 && e.cpu.gpr[EMU_RDI] == FL_DATA + 0x1100, "%s", guarded[i]);
        emu_free(&e);
    }
}

TEST(test_emu_rep_speed, "emu: rep movs / stos / scas speed") {
    // Bulk paths (rep movsb / stosq with DF = 0) and the element loop (repne scasb, rep movsb backwards).
    struct Phase { const char* name; const char* text; u64 rcx; u64 bytes; } const phases[] = {
        { "rep movsb", "rep movsb\nint3", 32 * MiB, 32 * MiB },
        { "rep stosq", "rep stosq\nint3", 4 * MiB, 32 * MiB },
        { "repne scasb", "xor eax, eax\nnot al\nrepne scasb\nint3", 4 * MiB, 4 * MiB },
        { "std rep movsb", "add rsi, r8\nadd rdi, r8\ndb 0x48, 0x83, 0xEE, 1\ndb 0x48, 0x83, 0xEF, 1\nstd\nrep movsb\nint3", 4 * MiB, 4 * MiB },
    };
    for (u32 i = 0; i < ARRAY_COUNT(phases); ++i) {
        Emu e;
        if (!fl_setup(&e, phases[i].text)) return;
        CHECK(emu_mem_map(&e.mem, 0x10000000, 32 * MiB, EMU_PROT_RW) == EMU_MEM_OK);
        CHECK(emu_mem_map(&e.mem, 0x20000000, 32 * MiB, EMU_PROT_RW) == EMU_MEM_OK);
        e.cpu.gpr[EMU_RSI] = 0x10000000;
        e.cpu.gpr[EMU_RDI] = 0x20000000;
        e.cpu.gpr[EMU_RCX] = e.cpu.gpr[EMU_R8] = phases[i].rcx;
        LARGE_INTEGER f, t0, t1;
        QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&t0);
        const u8 why = emu_run(&e, nullptr);
        QueryPerformanceCounter(&t1);
        const f64 s = (f64)(t1.QuadPart - t0.QuadPart) / (f64)f.QuadPart + 1e-9;
        if (why == EMU_STOP_UNIMPLEMENTED) {                        // std comes from the ALU group
            emu_free(&e);
            continue;
        }
        CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_BP && e.cpu.gpr[EMU_RCX] == 0, "%s: %s", phases[i].text,
               e.stop.msg);
        if (g_verbose)
            printf("  %-12s %5.0f ms  %6.0f M iterations/s  %6.0f MiB/s\n", phases[i].name, s * 1000,
                   (f64)phases[i].rcx / s / 1e6, (f64)phases[i].bytes / MiB / s);
        emu_free(&e);
    }
}
