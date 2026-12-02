// Differential test harness: one instruction natively vs in the emulator (emu_diff.h).
#include "emu_diff.h"
#include "test.h"
#include "arch/asm.h"
#include "core/hashmap.h"
#include "emu/emu.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

namespace {

// ---- state block shared with the native stub (offsets are hard-coded in the stub text) ----

struct EdState {
    u64 gpr[16];
    u64 rflags;
    u32 mxcsr;
    u32 pad;
    u8 xmm[16][16];
};
static_assert(sizeof(EdState) == 400, "stub offsets");

constexpr u64 OFF_IN = 0x800, OFF_OUT = 0xA00, OFF_HOST_RSP = 0xC00, OFF_HOST_MXCSR = 0xC08, OFF_HOSTX = 0xC10;
constexpr u64 OFF_EXIT = 0x600;                 // restore + return (also the fault landing pad)
constexpr u64 DATA_SIZE = 0x2000;               // two RW pages, then a no-access guard page
constexpr u64 STACK_SIZE = 0x10000;
constexpr u64 WINDOW = 512;                     // compared stack bytes on each side of rsp

const char* const GPR_NAMES[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };

constexpr u64 COMPARED_FLAGS = EMU_STATUS_FLAGS | EMU_DF;

// Instructions whose native result differs from the emulator by design, or that would leave the stub.
const char* const DENY[] = { "cpuid", "rdtsc", "rdtscp", "rdrand", "rdseed", "rdpid", "rdpmc", "xgetbv", "syscall",
                             "sysenter", "int", "int1", "into", "xbegin", "xabort", "xend", "xtest", "fxsave",
                             "fxrstor", "xsave", "xrstor", "lsl", "lar", "sldt", "str", "sgdt", "sidt", "smsw" };

// ---- random ----

struct EdRng {
    u64 s;
    u64 next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s * 0x2545F4914F6CDD1Dull;
    }
    u32 below(u32 n) { return (u32)(next() % n); }
};

u64 rnd_value(EdRng* r) {
    static const u64 edge[] = { 0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000ull, 0xFFFFFFFFull,
                                0x100000000ull, 0x7FFFFFFFFFFFFFFFull, 0x8000000000000000ull, ~0ull, ~0ull - 1 };
    switch (r->below(8)) {
        case 0: return edge[r->below(ARRAY_COUNT(edge))];
        case 1: return r->below(64);
        case 2: return (u64)-(i64)r->below(64);
        case 3: return (u32)r->next();
        case 4: return (u64)(i64)(i32)r->next();
        default: return r->next();
    }
}

void rnd_xmm(EdRng* r, u8* x, bool floaty) {
    const u32 mode = floaty ? 1 + r->below(2) : r->below(4) == 0 ? 1 + r->below(2) : 0;
    if (mode == 0) {
        for (u32 i = 0; i < 16; i += 8) { const u64 v = r->next(); memcpy(x + i, &v, 8); }
        return;
    }
    if (mode == 1) {
        static const u32 sp[] = { 0, 0x80000000u, 0x3F800000u, 0xBF800000u, 0x3FC00000u, 0x7F800000u, 0xFF800000u,
                                  0x7FC00000u, 0x7FA00000u, 0x00000001u, 0x007FFFFFu, 0x7F7FFFFFu, 0x00800000u, 0x4B000000u };
        for (u32 i = 0; i < 4; ++i) {
            u32 v = r->below(3) ? sp[r->below(ARRAY_COUNT(sp))] : (u32)r->next();
            if (r->below(4) == 0) { const f32 f = (f32)(i32)r->next() / (f32)(1 + r->below(1000)); memcpy(&v, &f, 4); }
            memcpy(x + i * 4, &v, 4);
        }
        return;
    }
    static const u64 dp[] = { 0, 0x8000000000000000ull, 0x3FF0000000000000ull, 0xBFF0000000000000ull, 0x3FF8000000000000ull,
                              0x7FF0000000000000ull, 0xFFF0000000000000ull, 0x7FF8000000000000ull, 0x7FF4000000000000ull,
                              1, 0x000FFFFFFFFFFFFFull, 0x7FEFFFFFFFFFFFFFull, 0x0010000000000000ull, 0x4330000000000000ull };
    for (u32 i = 0; i < 2; ++i) {
        u64 v = r->below(3) ? dp[r->below(ARRAY_COUNT(dp))] : r->next();
        if (r->below(4) == 0) { const f64 f = (f64)(i64)r->next() / (f64)(1 + r->below(100000)); memcpy(&v, &f, 8); }
        memcpy(x + i * 8, &v, 8);
    }
}

// ---- native side ----

struct EdHost {
    u8* stub;               // RWX page: code at 0, state blocks at OFF_IN / OFF_OUT ...
    u8* data;               // DATA_SIZE RW + guard page
    u8* stack;              // STACK_SIZE RW
    void* veh;
    bool ok;
};

EdHost g_host;

struct EdFault {
    volatile u32 code;
    volatile u64 info0, info1;
    CONTEXT ctx;
};
EdFault g_fault;

LONG CALLBACK ed_veh(EXCEPTION_POINTERS* ep) {
    CONTEXT* c = ep->ContextRecord;
    const u64 s = (u64)g_host.stub;
    if (!s || c->Rip < s || c->Rip >= s + 0x1000) return EXCEPTION_CONTINUE_SEARCH;
    const EXCEPTION_RECORD* x = ep->ExceptionRecord;
    g_fault.code = x->ExceptionCode;
    g_fault.info0 = x->NumberParameters > 0 ? x->ExceptionInformation[0] : 0;
    g_fault.info1 = x->NumberParameters > 1 ? x->ExceptionInformation[1] : 0;
    g_fault.ctx = *c;
    c->Rip = s + OFF_EXIT;
    c->Rsp = *(u64*)(g_host.stub + OFF_HOST_RSP);
    c->EFlags &= ~(u32)(EMU_TF | EMU_DF);
    return EXCEPTION_CONTINUE_EXECUTION;
}

bool host_init() {
    if (g_host.ok) return true;
    g_host.stub = (u8*)VirtualAlloc(nullptr, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    g_host.data = (u8*)VirtualAlloc(nullptr, DATA_SIZE + 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_host.stack = (u8*)VirtualAlloc(nullptr, STACK_SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g_host.stub || !g_host.data || !g_host.stack) return false;
    DWORD old;
    if (!VirtualProtect(g_host.data + DATA_SIZE, 0x1000, PAGE_NOACCESS, &old)) return false;
    g_host.veh = AddVectoredExceptionHandler(1, ed_veh);
    g_host.ok = g_host.veh != nullptr;
    return g_host.ok;
}

// Assembles `text` at `va` into the stub page; returns bytes or 0.
u32 put_asm(u64 va, const char* text) {
    AsmOpts o;
    o.va = va;
    AsmResult r;
    u8* dst = g_host.stub + (va - (u64)g_host.stub);
    const u32 cap = (u32)(0x1000 - (va - (u64)g_host.stub));
    if (!asm_assemble(&o, text, dst, cap, &r)) {
        printf("  emu_diff: stub assembly failed (line %u): %s\n", r.err_line, r.err);
        return 0;
    }
    return r.size;
}

#define APPEND(...) (len += (u32)snprintf(buf + len, sizeof(buf) - len, __VA_ARGS__))

// Builds the stub around the instruction bytes; returns the instruction's address (0 on failure).
u64 build_stub(const u8* insn, u32 insn_len) {
    const u64 s = (u64)g_host.stub;
    const u64 in = s + OFF_IN, out = s + OFF_OUT;
    memset(g_host.stub, 0xCC, OFF_IN);
    static char buf[16384];
    u32 len = 0;
    // prefix: save host state, load the guest state
    APPEND("push rbx\npush rbp\npush rdi\npush rsi\npush r12\npush r13\npush r14\npush r15\n");
    APPEND("mov qword ptr [0x%llX], rsp\n", s + OFF_HOST_RSP);
    APPEND("stmxcsr dword ptr [0x%llX]\n", s + OFF_HOST_MXCSR);
    for (u32 i = 6; i < 16; ++i) APPEND("movdqu xmmword ptr [0x%llX], xmm%u\n", s + OFF_HOSTX + (i - 6) * 16, i);
    for (u32 i = 0; i < 16; ++i) APPEND("movdqu xmm%u, xmmword ptr [0x%llX]\n", i, in + 144 + i * 16);
    APPEND("ldmxcsr dword ptr [0x%llX]\n", in + 136);
    APPEND("push qword ptr [0x%llX]\npopfq\n", in + 128);
    APPEND("mov rsp, qword ptr [0x%llX]\n", in + 4 * 8);
    for (u32 i = 0; i < 16; ++i)
        if (i != 4) APPEND("mov %s, qword ptr [0x%llX]\n", GPR_NAMES[i], in + i * 8);
    const u32 p = put_asm(s, buf);
    if (!p) return 0;
    const u64 at = s + p;
    memcpy(g_host.stub + p, insn, insn_len);
    // suffix: store the guest state, back to the host stack, shared exit
    len = 0;
    for (u32 i = 0; i < 16; ++i) APPEND("mov qword ptr [0x%llX], %s\n", out + i * 8, GPR_NAMES[i]);
    APPEND("mov rsp, qword ptr [0x%llX]\n", s + OFF_HOST_RSP);
    APPEND("pushfq\npop qword ptr [0x%llX]\n", out + 128);
    APPEND("stmxcsr dword ptr [0x%llX]\n", out + 136);
    for (u32 i = 0; i < 16; ++i) APPEND("movdqu xmmword ptr [0x%llX], xmm%u\n", out + 144 + i * 16, i);
    APPEND("jmp 0x%llX\n", s + OFF_EXIT);
    const u32 q = put_asm(at + insn_len, buf);
    if (!q || at + insn_len + q > s + OFF_EXIT) return 0;
    // exit: restore the host state
    len = 0;
    APPEND("ldmxcsr dword ptr [0x%llX]\n", s + OFF_HOST_MXCSR);
    for (u32 i = 6; i < 16; ++i) APPEND("movdqu xmm%u, xmmword ptr [0x%llX]\n", i, s + OFF_HOSTX + (i - 6) * 16);
    APPEND("cld\npop r15\npop r14\npop r13\npop r12\npop rsi\npop rdi\npop rbp\npop rbx\nret\n");
    if (!put_asm(s + OFF_EXIT, buf)) return 0;
    FlushInstructionCache(GetCurrentProcess(), g_host.stub, 0x1000);
    return at;
}

// ---- outcome classification ----

enum EdKind : u8 { EK_NONE, EK_PF_READ, EK_PF_WRITE, EK_PF_EXEC, EK_GP, EK_DE, EK_UD, EK_BP, EK_DB, EK_XM, EK_OTHER };
const char* const KIND_NAMES[] = { "none", "#PF read", "#PF write", "#PF exec", "#GP", "#DE", "#UD", "#BP", "#DB", "#XM", "other" };

u8 native_kind(u32 code, u64 info0, u64 info1) {
    switch (code) {
        case 0: return EK_NONE;
        case EXCEPTION_ACCESS_VIOLATION:
            if (info1 == ~0ull) return EK_GP;
            return info0 == 1 ? EK_PF_WRITE : info0 == 8 ? EK_PF_EXEC : EK_PF_READ;
        case EXCEPTION_PRIV_INSTRUCTION: return EK_GP;
        case EXCEPTION_INT_DIVIDE_BY_ZERO: case EXCEPTION_INT_OVERFLOW: return EK_DE;
        case EXCEPTION_ILLEGAL_INSTRUCTION: return EK_UD;
        case EXCEPTION_BREAKPOINT: return EK_BP;
        case EXCEPTION_SINGLE_STEP: return EK_DB;
        case 0xC00002B4: case 0xC00002B5: return EK_XM;     // STATUS_FLOAT_MULTIPLE_FAULTS / TRAPS
        // #XM with one exception: Windows names it (DENORMAL_OPERAND .. UNDERFLOW, no x87 code runs in the stub)
        case 0xC000008D: case 0xC000008E: case 0xC000008F: case 0xC0000090: case 0xC0000091: case 0xC0000093:
            return EK_XM;
    }
    return EK_OTHER;
}

u8 emu_kind(const EmuException& x) {
    switch (x.vector) {
        case EMU_EXC_PF: return x.access == EMU_ACC_WRITE ? EK_PF_WRITE : x.access == EMU_ACC_EXEC ? EK_PF_EXEC : EK_PF_READ;
        case EMU_EXC_GP: return EK_GP;
        case EMU_EXC_DE: return EK_DE;
        case EMU_EXC_UD: return EK_UD;
        case EMU_EXC_BP: return EK_BP;
        case EMU_EXC_DB: return EK_DB;
        case EMU_EXC_XM: return EK_XM;
    }
    return EK_OTHER;
}

// ---- one form ----

struct EdRun {
    const char* text;
    u32 flags;
    u64 undef;
    u8 insn[1024];          // the instruction, or a snippet's code
    u32 len;
    bool snippet;
    u64 at;                 // instruction address (host stub == emulator)
    EmuInsnInfo info;
    Emu emu;
    u32 failures;
    u32 reported;
};

bool form_refused(EdRun* r, char* why, u32 cap) {
    const char* mn = emu_mnemonic_name(r->info.mnemonic);
    for (u32 i = 0; i < ARRAY_COUNT(DENY); ++i)
        if (!_stricmp(mn, DENY[i])) { snprintf(why, cap, "%s results differ from the host by design", mn); return true; }
    const bool traps = !_stricmp(mn, "int3") || !_stricmp(mn, "ud0") || !_stricmp(mn, "ud1") || !_stricmp(mn, "ud2") ||
                       !_stricmp(mn, "hlt");     // fault / trap inside the stub: caught like any fault
    if (r->info.writes_rip && !traps) { snprintf(why, cap, "branches are not supported"); return true; }
    for (u32 i = 0; i < r->info.mem_count; ++i) {
        const EmuMemOpInfo& m = r->info.mem[i];
        if (m.seg != EMU_NOSEG) { snprintf(why, cap, "fs / gs operands are not supported"); return true; }
        if (m.addr32) { snprintf(why, cap, "32-bit addressing is not supported"); return true; }
        if (m.riprel) { snprintf(why, cap, "rip-relative operands are not supported"); return true; }
    }
    return false;
}

bool emu_setup(EdRun* r) {
    EmuConfig cfg = {};
    cfg.mem_limit = 64 * MiB;
    if (!emu_init(&r->emu, &cfg)) return false;
    Emu* e = &r->emu;
    bool ok = emu_mem_map(&e->mem, (u64)g_host.stub, 0x1000, EMU_PROT_RWX) == EMU_MEM_OK;
    ok = ok && emu_mem_poke(&e->mem, (u64)g_host.stub, g_host.stub, OFF_IN) == OFF_IN;
    if (!(r->flags & ED_RWX)) ok = ok && emu_mem_protect(&e->mem, (u64)g_host.stub, 0x1000, EMU_PROT_RX, nullptr) == EMU_MEM_OK;
    ok = ok && emu_mem_map(&e->mem, (u64)g_host.data, DATA_SIZE, EMU_PROT_RW) == EMU_MEM_OK;
    ok = ok && emu_mem_map(&e->mem, (u64)g_host.stack, STACK_SIZE, EMU_PROT_RW) == EMU_MEM_OK;
    return ok;
}

// Points the registers of memory operand `m` at `target`.
void aim(EdState* st, const EmuMemOpInfo& m, u64 target, EdRng* rng) {
    if (m.base == EMU_RSP || (m.base == EMU_NOREG && m.index == EMU_NOREG)) return;
    const u64 rest = target - (u64)m.disp;
    if (m.base != EMU_NOREG && m.index == m.base) {
        st->gpr[m.base] = rest / (1 + m.scale);
    } else if (m.base == EMU_NOREG) {
        st->gpr[m.index] = rest / m.scale;
    } else if (m.index != EMU_NOREG) {
        const u64 iv = rng->below(64);
        st->gpr[m.index] = iv;
        st->gpr[m.base] = rest - iv * m.scale;
    } else {
        st->gpr[m.base] = rest;
    }
}

void report(EdRun* r, u32 iter, const EdState& in, const char* fmt, ...) {
    ++r->failures;
    if (r->reported >= 3) return;
    ++r->reported;
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    check_failed(__FILE__, __LINE__, "emu-diff '%s' (iteration %u): %s", r->text, iter, msg);
    if (g_verbose) {
        printf("    input:");
        for (u32 i = 0; i < 16; ++i) printf(" %s=%llX", GPR_NAMES[i], (unsigned long long)in.gpr[i]);
        printf(" rflags=%llX mxcsr=%X\n", (unsigned long long)in.rflags, in.mxcsr);
    }
}

// One random state, both sides, compare. Returns false when the form must stop (unimplemented / setup failure).
bool iterate(EdRun* r, EdRng* rng, u32 iter) {
    Emu* e = &r->emu;
    EdState in = {};
    for (u32 i = 0; i < 16; ++i) in.gpr[i] = rnd_value(rng);
    if (r->flags & ED_SMALL_RCX) in.gpr[EMU_RCX] = rng->below(33);
    const u64 rsp = (u64)g_host.stack + STACK_SIZE / 2 + (rng->below(64) * 8);
    in.gpr[EMU_RSP] = rsp;
    in.rflags = EMU_FLAGS_INIT | (rng->next() & EMU_STATUS_FLAGS) | ((r->flags & ED_DF) && rng->below(2) ? EMU_DF : 0);
    if (r->snippet) {
        in.gpr[EMU_R15] = (u64)g_host.data;
        in.gpr[EMU_RBX] = (u64)g_host.data + 0x800 + rng->below(0x400);
        in.gpr[EMU_RSI] = (u64)g_host.data + 0x800 + rng->below(0x400);
        in.gpr[EMU_RDI] = (u64)g_host.data + 0x800 + rng->below(0x400);
    }
    in.mxcsr = 0x1F80;
    if (r->flags & ED_MXCSR) in.mxcsr |= (rng->below(4) << 13) | (rng->below(2) << 15) | (rng->below(2) << 6);
    if ((r->flags & ED_MXCSR_EXC) && rng->below(2))
        for (u32 b = 7; b < 13; ++b)
            if (rng->below(3) == 0) in.mxcsr &= ~(1u << b);
    for (u32 i = 0; i < 16; ++i) rnd_xmm(rng, in.xmm[i], (r->flags & ED_FLOAT) != 0);

    // memory operands: inside the data buffer, sometimes across / into the guard page
    for (u32 i = 0; i < r->info.mem_count; ++i) {
        const EmuMemOpInfo& m = r->info.mem[i];
        const u64 size = m.size ? m.size : 1;
        u64 off;
        if ((r->flags & ED_CROSS) && size > 1 && rng->below(2)) {
            const u64 boundary = rng->below(2) ? DATA_SIZE : DATA_SIZE / 2;
            off = boundary - size + 1 + rng->below((u32)size - 1);
        } else if (!(r->flags & (ED_NO_FAULTS | ED_SMALL_RCX)) && m.access && rng->below(16) == 0) off = DATA_SIZE - size + 1 + rng->below((u32)size);
        else if (r->flags & ED_SMALL_RCX) off = 0x800 + rng->below(0x800);
        else off = rng->below((u32)(DATA_SIZE - size + 1));
        if ((r->flags & ED_ALIGN16) && rng->below(8) && off + size <= DATA_SIZE) off &= ~(u64)15;
        aim(&in, m, (u64)g_host.data + off, rng);
    }

    // buffers
    static u8 data[DATA_SIZE], window[2 * WINDOW];
    for (u64 i = 0; i < DATA_SIZE; i += 8) { const u64 v = rng->next(); memcpy(data + i, &v, 8); }
    for (u64 i = 0; i < 2 * WINDOW; i += 8) { const u64 v = rng->next(); memcpy(window + i, &v, 8); }
    memcpy(g_host.data, data, DATA_SIZE);
    memcpy(g_host.stack + (rsp - WINDOW - (u64)g_host.stack), window, 2 * WINDOW);
    emu_mem_poke(&e->mem, (u64)g_host.data, data, DATA_SIZE);
    emu_mem_poke(&e->mem, rsp - WINDOW, window, 2 * WINDOW);

    // native
    memcpy(g_host.stub + OFF_IN, &in, sizeof(in));
    memset(g_host.stub + OFF_OUT, 0, sizeof(EdState));
    g_fault.code = 0;
    ((void (*)())g_host.stub)();
    EdState nat;
    memcpy(&nat, g_host.stub + OFF_OUT, sizeof(nat));
    const u8 nk = native_kind(g_fault.code, g_fault.info0, g_fault.info1);

    // emulator
    emu_cpu_reset(&e->cpu);
    memcpy(e->cpu.gpr, in.gpr, sizeof(in.gpr));
    e->cpu.rflags = in.rflags;
    e->cpu.mxcsr = in.mxcsr;
    memcpy(e->cpu.xmm, in.xmm, sizeof(in.xmm));
    e->cpu.rip = r->at;
    // run to the end: one step for most instructions, several for a rep string op, the whole snippet
    EmuRunOpts ro = {};
    ro.max_insns = 1u << 22;
    ro.until = r->at + r->len;
    const u8 why = emu_run(e, &ro);
    if (why == EMU_STOP_UNIMPLEMENTED) {
        report(r, iter, in, "%s", e->stop.msg);
        return false;
    }
    u8 ek = EK_NONE;
    if (why == EMU_STOP_EXCEPTION) ek = emu_kind(e->stop.exc);
    else if (why != EMU_STOP_UNTIL) {
        report(r, iter, in, "emulator stopped: %s (%s)", emu_stop_name(why), e->stop.msg);
        return true;
    }

    if (nk != ek) {
        report(r, iter, in, "outcome native %s (code %X addr %llX) vs emulator %s (%s)", KIND_NAMES[nk], g_fault.code,
               (unsigned long long)g_fault.info1, KIND_NAMES[ek], e->stop.msg);
        return true;
    }
    if (nk >= EK_PF_READ && nk <= EK_PF_EXEC && g_fault.info1 != e->stop.exc.va) {
        report(r, iter, in, "fault address native %llX vs emulator %llX", (unsigned long long)g_fault.info1,
               (unsigned long long)e->stop.exc.va);
        return true;
    }
    if (nk != EK_NONE) {
        // faulted on both sides: registers as the fault left them (string ops may have made progress)
        const CONTEXT& c = g_fault.ctx;
        const u64 cg[16] = { c.Rax, c.Rcx, c.Rdx, c.Rbx, c.Rsp, c.Rbp, c.Rsi, c.Rdi, c.R8, c.R9, c.R10, c.R11, c.R12, c.R13, c.R14, c.R15 };
        for (u32 i = 0; i < 16; ++i)
            if (cg[i] != e->cpu.gpr[i]) {
                report(r, iter, in, "after %s: %s native %llX vs emulator %llX", KIND_NAMES[nk], GPR_NAMES[i],
                       (unsigned long long)cg[i], (unsigned long long)e->cpu.gpr[i]);
                return true;
            }
        if (nk == EK_XM) {
            // unmasked SIMD exception: MXCSR flags set, destination unchanged
            if (c.MxCsr != e->cpu.mxcsr) {
                report(r, iter, in, "after #XM: mxcsr native %X vs emulator %X", (u32)c.MxCsr, e->cpu.mxcsr);
                return true;
            }
            if (memcmp(&c.Xmm0, e->cpu.xmm, 256)) {
                report(r, iter, in, "after #XM: xmm registers differ");
                return true;
            }
        }
    } else {
        for (u32 i = 0; i < 16; ++i)
            if (nat.gpr[i] != e->cpu.gpr[i]) {
                report(r, iter, in, "%s native %llX vs emulator %llX (input %llX)", GPR_NAMES[i], (unsigned long long)nat.gpr[i],
                       (unsigned long long)e->cpu.gpr[i], (unsigned long long)in.gpr[i]);
                return true;
            }
        const u64 zundef = (r->flags & ED_OWN_UNDEF) ? 0 : (u64)r->info.flags_undefined;
        const u64 mask = COMPARED_FLAGS & ~zundef & ~r->undef;
        if ((nat.rflags ^ e->cpu.rflags) & mask) {
            report(r, iter, in, "rflags native %llX vs emulator %llX (compared bits %llX, input %llX)",
                   (unsigned long long)(nat.rflags & COMPARED_FLAGS), (unsigned long long)(e->cpu.rflags & COMPARED_FLAGS),
                   (unsigned long long)mask, (unsigned long long)(in.rflags & COMPARED_FLAGS));
            return true;
        }
        for (u32 i = 0; i < 16; ++i)
            if (memcmp(nat.xmm[i], &e->cpu.xmm[i], 16)) {
                u64 a[2], b[2];
                memcpy(a, nat.xmm[i], 16);
                memcpy(b, &e->cpu.xmm[i], 16);
                report(r, iter, in, "xmm%u native %016llX%016llX vs emulator %016llX%016llX", i, (unsigned long long)a[1],
                       (unsigned long long)a[0], (unsigned long long)b[1], (unsigned long long)b[0]);
                return true;
            }
        if (nat.mxcsr != e->cpu.mxcsr) {
            report(r, iter, in, "mxcsr native %X vs emulator %X", nat.mxcsr, e->cpu.mxcsr);
            return true;
        }
        if (e->cpu.rip != r->at + r->len) {
            report(r, iter, in, "rip %llX, expected %llX", (unsigned long long)e->cpu.rip, (unsigned long long)(r->at + r->len));
            return true;
        }
        u8 got[2 * WINDOW];
        emu_mem_peek(&e->mem, rsp - WINDOW, got, sizeof(got));
        const u8* host_win = g_host.stack + (rsp - WINDOW - (u64)g_host.stack);
        for (u32 i = 0; i < sizeof(got); ++i)
            if (got[i] != host_win[i]) {
                report(r, iter, in, "stack byte at rsp%+d native %02X vs emulator %02X", (int)i - (int)WINDOW, host_win[i], got[i]);
                return true;
            }
    }
    emu_mem_peek(&e->mem, (u64)g_host.data, data, DATA_SIZE);
    for (u64 i = 0; i < DATA_SIZE; ++i)
        if (data[i] != g_host.data[i]) {
            report(r, iter, in, "data byte +0x%llX native %02X vs emulator %02X", (unsigned long long)i, g_host.data[i], data[i]);
            return true;
        }
    return true;
}

u32 run_form(const char* text, u32 iterations, u32 flags, u64 undef, u64 seed, bool snippet = false) {
    ++g_checks;
    if (!host_init()) {
        check_failed(__FILE__, __LINE__, "emu-diff: host scratch setup failed");
        return 1;
    }
    static EdRun r;
    memset((void*)&r, 0, sizeof(r));
    r.text = text;
    r.flags = flags;
    r.undef = undef;
    r.snippet = snippet;
    char err[192];
    // assemble at the address the instruction will have in the stub (rip-relative / branch encodings depend on it)
    const u64 guess = (u64)g_host.stub + 0x100;
    if (snippet) {
        // position independent (labels encode relative): assembled anywhere, placed where the stub puts it
        AsmOpts ao;
        ao.va = guess;
        AsmResult ar;
        if (!asm_assemble(&ao, text, r.insn, sizeof(r.insn), &ar)) {
            check_failed(__FILE__, __LINE__, "emu-diff snippet '%s': line %u: %s", text, ar.err_line, ar.err);
            return 1;
        }
        r.len = ar.size;
    } else {
        r.len = asm_one(ARCH_X64, guess, text, r.insn, sizeof(r.insn), err, sizeof(err));
    }
    if (!r.len) {
        check_failed(__FILE__, __LINE__, "emu-diff '%s': does not assemble: %s", text, err);
        return 1;
    }
    if (!snippet && !emu_insn_info(r.insn, r.len, guess, &r.info)) {
        check_failed(__FILE__, __LINE__, "emu-diff '%s': does not decode", text);
        return 1;
    }
    if (!snippet && form_refused(&r, err, sizeof(err))) {
        check_failed(__FILE__, __LINE__, "emu-diff '%s': %s", text, err);
        return 1;
    }
    r.at = build_stub(r.insn, r.len);
    if (!r.at || !emu_setup(&r)) {
        check_failed(__FILE__, __LINE__, "emu-diff '%s': stub / emulator setup failed", text);
        if (r.at) emu_free(&r.emu);
        return 1;
    }
    EdRng rng = { seed ? seed : hash64_str(text) };
    if (!rng.s) rng.s = 1;
    for (u32 i = 0; i < iterations; ++i) {
        g_checks += 1;
        if (!iterate(&r, &rng, i)) break;
    }
    emu_free(&r.emu);
    return r.failures;
}

EdFormReg* s_forms_first;
EdFormReg* s_forms_last;

}  // namespace

void emu_diff_register(EdFormReg* r) {
    if (s_forms_last) s_forms_last->next = r;
    else s_forms_first = r;
    s_forms_last = r;
}

u32 emu_diff_check(const char* text, u32 iterations, u32 flags, u64 undef, u64 seed) {
    return run_form(text, iterations, flags, undef, seed);
}

bool emu_diff_supported(const u8* code, u32 len) {
    EdRun* r = (EdRun*)calloc(1, sizeof(EdRun));
    if (!r) return false;
    char why[128];
    const bool ok = emu_insn_info(code, len, 0x10000, &r->info) && !form_refused(r, why, sizeof(why));
    free(r);
    return ok;
}

u32 emu_diff_snippet(const char* text, u32 iterations, u32 flags, u64 undef, u64 seed) {
    return run_form(text, iterations, flags, undef, seed, true);
}

u32 emu_diff_form_count() {
    u32 n = 0;
    for (EdFormReg* r = s_forms_first; r; r = r->next) n += r->count;
    return n;
}

u32 run_emu_diff(u32 iterations, u64 seed) {
    u32 bad = 0, forms = 0;
    for (EdFormReg* reg = s_forms_first; reg; reg = reg->next)
        for (u32 i = 0; i < reg->count; ++i) {
            const EdForm& f = reg->forms[i];
            const u64 s = seed ? seed ^ hash64_str(f.text) : 0;
            const u32 before = g_failures;
            const u32 fails = run_form(f.text, iterations, f.flags, f.undef, s);
            ++forms;
            if (fails || g_failures != before) {
                ++bad;
                printf("  %-40s %u / %u mismatching\n", f.text, fails, iterations);
            } else if (g_verbose) {
                printf("  %-40s ok\n", f.text);
            }
        }
    printf("emu-diff: %u forms x %u iterations, %u failing\n", forms, iterations, bad);
    return bad;
}
