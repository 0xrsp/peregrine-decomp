// XSAVE / XRSTOR / XGETBV / XSETBV, Windows KUSER_SHARED_DATA.XState / CONTEXT_XSTATE, and lockstep XState tests
// (DESIGN.md §6.18 "Instruction set", "Windows bring-up", §11 "Emulator lockstep").
#include "test.h"
#include "emu_diff.h"
#include "emu_lockstep.h"
#include "arch/asm.h"
#include "emu/cpuid.h"
#include "emu/emu.h"
#include "emu/ops_xsave.h"
#include "emu/win/boot.h"
#include "emu/win/sys.h"
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// CPL 0 / supervisor instructions always #GP on both host and emulator under the host CPUID model.
const EdForm s_state_forms[] = {
    { "xsetbv" },
    { "db 0x0F, 0xC7, 0x2B" },              // xsaves [rbx]
    { "db 0x48, 0x0F, 0xC7, 0x2B" },        // xsaves64 [rbx]
    { "db 0x0F, 0xC7, 0x1B" },              // xrstors [rbx]
    { "db 0x48, 0x0F, 0xC7, 0x1B" },        // xrstors64 [rbx]
};

// ---- host-vs-emulator XSAVE / XRSTOR / XGETBV harness ----

struct StHostState {
    u64 rax, rcx, rdx;
    u32 mxcsr;
    u32 pad;
    u64 k[8];
    u8 zmm[32][64];
    u8 fx[512];
};

struct StHarness {
    u8* code;               // RWX page for tiny host test stubs
    u8* area;               // 2 RW pages + 1 NOACCESS guard page
    u8* ro;                 // 1 read-only page
    void* veh;
    bool ok;
    bool avx, avx512;
    u64 xcr0;
    u32 std_size;
};

StHarness g_st;
volatile u32 g_st_exc;
volatile u64 g_st_info0, g_st_info1;
u64 g_st_landing;

LONG CALLBACK st_veh(EXCEPTION_POINTERS* ep) {
    const u64 rip = ep->ContextRecord->Rip;
    const u64 base = (u64)g_st.code;
    if (!base || rip < base || rip >= base + 0x2000) return EXCEPTION_CONTINUE_SEARCH;
    g_st_exc = ep->ExceptionRecord->ExceptionCode;
    g_st_info0 = ep->ExceptionRecord->NumberParameters > 0 ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
    g_st_info1 = ep->ExceptionRecord->NumberParameters > 1 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    ep->ContextRecord->Rip = g_st_landing;
    return EXCEPTION_CONTINUE_EXECUTION;
}

bool st_init() {
    if (g_st.ok) return true;
    int r[4];
    __cpuidex(r, 1, 0);
    const bool osxsave = ((r[2] >> 27) & 1) != 0;
    g_st.xcr0 = osxsave ? _xgetbv(0) : 0;
    g_st.avx = (g_st.xcr0 & 6) == 6;
    g_st.avx512 = (g_st.xcr0 & 0xE6) == 0xE6;
    EmuXsaveLayout l;
    emu_xsave_layout(emu_test_host_model(), &l);
    g_st.std_size = l.std_size;
    g_st.code = (u8*)VirtualAlloc(nullptr, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    g_st.area = (u8*)VirtualAlloc(nullptr, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_st.ro = (u8*)VirtualAlloc(nullptr, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g_st.code || !g_st.area || !g_st.ro) return false;
    DWORD old;
    if (!VirtualProtect(g_st.area + 0x2000, 0x1000, PAGE_NOACCESS, &old)) return false;
    memset(g_st.ro, 0, 0x1000);
    if (!VirtualProtect(g_st.ro, 0x1000, PAGE_READONLY, &old)) return false;
    g_st.veh = AddVectoredExceptionHandler(1, st_veh);
    g_st.ok = g_st.veh != nullptr;
    return g_st.ok;
}

struct StRng {
    u64 s;
    u64 next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s * 0x2545F4914F6CDD1Dull;
    }
};

void st_fill_cpu(EmuCpu* c, StRng* rng, u64 active_mask, u32 mxcsr) {
    emu_cpu_reset(c);
    c->fcw = EMU_XS_X87_INIT_FCW;
    c->fsw = 0;
    c->ftw = 0;
    c->fop = 0;
    c->fip = c->fdp = 0;
    memset(c->st, 0, sizeof(c->st));
    c->mxcsr = mxcsr;
    if (active_mask & 1) {
        c->fcw = 0x027F;
        c->fsw = 0x3800;
        c->ftw = 0xA5;
        for (u32 i = 0; i < 8; ++i) {
            const u64 m = rng->next() | (1ull << 63);
            const u16 e = (u16)(0x3FF0 + i);
            memcpy(c->st[i], &m, 8);
            memcpy(c->st[i] + 8, &e, 2);
        }
    }
    if (active_mask & 2) {
        for (u32 i = 0; i < 16; ++i) {
            c->xmm[i].q[0] = rng->next();
            c->xmm[i].q[1] = rng->next();
        }
    }
    if (active_mask & 4) {
        for (u32 i = 0; i < 16; ++i) {
            c->ymmh[i].q[0] = rng->next();
            c->ymmh[i].q[1] = rng->next();
        }
    }
    if (active_mask & 0x20) {
        for (u32 i = 0; i < 8; ++i) c->k[i] = rng->next();
    }
    if (active_mask & 0x40) {
        for (u32 i = 0; i < 16; ++i)
            for (u32 j = 0; j < 4; ++j) {
                const u64 v = rng->next();
                memcpy(c->zmmh[i] + j * 8, &v, 8);
            }
    }
    if (active_mask & 0x80) {
        for (u32 i = 0; i < 16; ++i)
            for (u32 j = 0; j < 8; ++j) c->hi16[i].q[j] = rng->next();
    }
}

// Writes an xrstor image (for the host CPU's layout) that loads `c` cleanly, with XSTATE_BV = `bv` (so init components
// have their XSTATE_BV bit 0 and the host clears XINUSE for them, matching the emulator's content rule).
void st_make_load_image(const EmuCpu* c, u64 bv, u8* img) {
    EmuXsaveLayout l;
    emu_xsave_layout(emu_test_host_model(), &l);
    memset(img, 0, EMU_XS_MAX);
    memcpy(img + 0, &c->fcw, 2);
    memcpy(img + 2, &c->fsw, 2);
    img[4] = c->ftw;
    memcpy(img + 24, &c->mxcsr, 4);
    for (u32 i = 0; i < 8; ++i) memcpy(img + 32 + i * 16, c->st[i], 10);
    memcpy(img + 160, c->xmm, 256);
    memcpy(img + 512, &bv, 8);
    for (u32 i = 2; i < 63; ++i) {
        if (!((bv >> i) & 1)) continue;
        emu_xsave_get(c, i, img + l.offset[i], l.size[i]);
    }
}

void st_extract_cpu(const u8* img, EmuCpu* c) {
    EmuXsaveLayout l;
    emu_xsave_layout(emu_test_host_model(), &l);
    emu_cpu_reset(c);
    u64 bv = 0;
    memcpy(&bv, img + 512, 8);
    if (bv & 1) {
        memcpy(&c->fcw, img + 0, 2);
        memcpy(&c->fsw, img + 2, 2);
        c->ftw = img[4];
        for (u32 i = 0; i < 8; ++i) memcpy(c->st[i], img + 32 + i * 16, 10);
    } else {
        c->fcw = EMU_XS_X87_INIT_FCW;
    }
    memcpy(&c->mxcsr, img + 24, 4);
    if (bv & 2) memcpy(c->xmm, img + 160, 256);
    for (u32 i = 2; i < 63; ++i)
        if ((bv >> i) & 1) emu_xsave_put(c, i, img + l.offset[i], l.size[i]);
}

// Runs one instruction `insn_asm` (using rbx = target_va, eax:edx = rfbm, ecx = rcx_in) on the real host:
// 1. Saves host XSAVE state to a scratch buffer
// 2. Loads `in_cpu` cleanly via host `xrstor64` (so init components have XINUSE = 0!)
// 3. Runs `insn_asm` (catching any #GP / #PF in VEH and landing at the restore pad)
// 4. Saves post-state via host `xsave64` (full XCR0) into `out_cpu`, plus post rax/rdx
// 5. Restores host XSAVE state and returns.
struct StHostResult {
    u32 exc;                // 0 = none, else NTSTATUS
    u64 info0, info1;
    u64 rax, rdx;
    EmuCpu out_cpu;
};

bool st_run_host(const char* insn_asm, const EmuCpu* in_cpu, u64 target_va, u64 rfbm, u32 rcx_in, StHostResult* res) {
    memset(res, 0, sizeof(*res));
    alignas(64) static u8 host_save[EMU_XS_MAX], load_img[EMU_XS_MAX], post_img[EMU_XS_MAX];
    const u64 in_bv = emu_xinuse(in_cpu, g_st.xcr0, false);
    st_make_load_image(in_cpu, in_bv, load_img);
    memset(post_img, 0, sizeof(post_img));

    const u64 base = (u64)g_st.code;
    const u64 land_off = 0x800;
    g_st_landing = base + land_off;

    // Function signature: void fn(u64 target_va [rcx], u64 rfbm [rdx], u64 rcx_in [r8])
    char text[2048];
    snprintf(text, sizeof(text),
             "push rbx\n"
             "push r12\n"
             "push r13\n"
             "push r14\n"
             "mov r12, rcx\n"
             "mov r13, rdx\n"
             "mov r14, r8\n"
             "mov rbx, 0x%llX\n"
             "mov eax, 0x%X\n"
             "mov edx, 0x%X\n"
             "db 0x48, 0x0F, 0xAE, 0x23\n"
             "mov rbx, 0x%llX\n"
             "db 0x48, 0x0F, 0xAE, 0x2B\n"
             "mov rbx, r12\n"
             "mov eax, r13d\n"
             "mov rdx, r13\n"
             "shr rdx, 32\n"
             "mov ecx, r14d\n"
             "%s\n"
             "mov r12, rax\n"
             "mov r13, rdx\n"
             "mov rbx, 0x%llX\n"
             "mov eax, 0x%X\n"
             "mov edx, 0x%X\n"
             "db 0x48, 0x0F, 0xAE, 0x23\n"
             "mov rbx, 0x%llX\n"
             "mov qword ptr [rbx], r12\n"
             "mov rbx, 0x%llX\n"
             "mov qword ptr [rbx], r13\n"
             "jmp 0x%llX\n",
             (unsigned long long)(uintptr_t)host_save, (u32)g_st.xcr0, (u32)(g_st.xcr0 >> 32),
             (unsigned long long)(uintptr_t)load_img, insn_asm,
             (unsigned long long)(uintptr_t)post_img, (u32)g_st.xcr0, (u32)(g_st.xcr0 >> 32),
             (unsigned long long)(uintptr_t)&res->rax, (unsigned long long)(uintptr_t)&res->rdx,
             (unsigned long long)g_st_landing);

    AsmOpts ao;
    ao.va = base;
    AsmResult ar;
    memset(g_st.code, 0xCC, 0x2000);
    if (!asm_assemble(&ao, text, g_st.code, land_off, &ar)) {
        printf("  st_run_host asm fail: %s\n", ar.err);
        return false;
    }

    char land_text[512];
    snprintf(land_text, sizeof(land_text),
             "mov rbx, 0x%llX\n"
             "mov eax, 0x%X\n"
             "mov edx, 0x%X\n"
             "db 0x48, 0x0F, 0xAE, 0x2B\n"
             "pop r14\n"
             "pop r13\n"
             "pop r12\n"
             "pop rbx\n"
             "ret\n",
             (unsigned long long)(uintptr_t)host_save, (u32)g_st.xcr0, (u32)(g_st.xcr0 >> 32));
    ao.va = g_st_landing;
    if (!asm_assemble(&ao, land_text, g_st.code + land_off, 0x800, &ar)) return false;
    FlushInstructionCache(GetCurrentProcess(), g_st.code, 0x2000);

    g_st_exc = 0;
    g_st_info0 = 0;
    g_st_info1 = 0;
    ((void (*)(u64, u64, u64))g_st.code)(target_va, rfbm, rcx_in);
    res->exc = g_st_exc;
    res->info0 = g_st_info0;
    res->info1 = g_st_info1;
    if (!res->exc) st_extract_cpu(post_img, &res->out_cpu);
    return true;
}

// Runs the same single instruction in the emulator (using emu_test_host_model(), with g_st.area and g_st.ro mapped at
// the exact same addresses).
struct StEmuResult {
    u8 why;
    EmuException exc;
    EmuCpu cpu;
};

bool st_run_emu(const char* insn_asm, const EmuCpu* in_cpu, u64 target_va, u64 rfbm, u32 rcx_in,
                const u8* area_init, u8* area_out, StEmuResult* res, const EmuCpuidModel* model = nullptr) {
    memset(res, 0, sizeof(*res));
    Emu e;
    if (!emu_init(&e, nullptr)) return false;
    e.cpuid = model ? model : emu_test_host_model();
    constexpr u64 CODE_VA = 0x100000;
    u8 code[32];
    char err[128];
    const u32 len = asm_one(ARCH_X64, CODE_VA, insn_asm, code, sizeof(code), err, sizeof(err));
    bool ok = len != 0 &&
              emu_mem_map(&e.mem, CODE_VA, EMU_PAGE, EMU_PROT_RWX) == EMU_MEM_OK &&
              emu_mem_poke(&e.mem, CODE_VA, code, len) == len &&
              emu_mem_map(&e.mem, (u64)g_st.area, 0x2000, EMU_PROT_RW) == EMU_MEM_OK &&
              emu_mem_map(&e.mem, (u64)g_st.ro, 0x1000, EMU_PROT_R) == EMU_MEM_OK;
    if (ok && area_init) ok = emu_mem_poke(&e.mem, (u64)g_st.area, area_init, 0x2000) == 0x2000;
    if (ok) {
        e.cpu = *in_cpu;
        e.cpu.rip = CODE_VA;
        e.cpu.gpr[EMU_RBX] = target_va;
        e.cpu.gpr[EMU_RAX] = (u32)rfbm;
        e.cpu.gpr[EMU_RDX] = rfbm >> 32;
        e.cpu.gpr[EMU_RCX] = rcx_in;
        res->why = emu_step(&e);
        res->exc = e.stop.exc;
        res->cpu = e.cpu;
        if (area_out) emu_mem_peek(&e.mem, (u64)g_st.area, area_out, 0x2000);
    }
    emu_free(&e);
    return ok;
}

bool st_cpu_eq(const EmuCpu& a, const EmuCpu& b, u64 xcr0, char* why, u32 cap) {
    if (a.fcw != b.fcw || a.fsw != b.fsw || a.ftw != b.ftw) {
        snprintf(why, cap, "x87 fcw/fsw/ftw %x/%x/%x vs %x/%x/%x", a.fcw, a.fsw, a.ftw, b.fcw, b.fsw, b.ftw);
        return false;
    }
    for (u32 i = 0; i < 8; ++i)
        if (memcmp(a.st[i], b.st[i], 10)) { snprintf(why, cap, "st%u differs", i); return false; }
    if (a.mxcsr != b.mxcsr) { snprintf(why, cap, "mxcsr %x vs %x", a.mxcsr, b.mxcsr); return false; }
    if (memcmp(a.xmm, b.xmm, sizeof(a.xmm))) { snprintf(why, cap, "xmm differs"); return false; }
    if ((xcr0 & EMU_XCR0_AVX) && memcmp(a.ymmh, b.ymmh, sizeof(a.ymmh))) { snprintf(why, cap, "ymmh differs"); return false; }
    if ((xcr0 & EMU_XCR0_OPMASK) && memcmp(a.k, b.k, sizeof(a.k))) { snprintf(why, cap, "k differs"); return false; }
    if ((xcr0 & EMU_XCR0_ZMM_HI256) && memcmp(a.zmmh, b.zmmh, sizeof(a.zmmh))) { snprintf(why, cap, "zmmh differs"); return false; }
    if ((xcr0 & EMU_XCR0_HI16_ZMM) && memcmp(a.hi16, b.hi16, sizeof(a.hi16))) { snprintf(why, cap, "hi16 differs"); return false; }
    return true;
}

// Compare two 8 KiB areas after a save instruction, ignoring the 4-byte vendor MXCSR_MASK at target_off + 28.
bool st_area_eq(const u8* host, const u8* emu, u32 target_off, u32* diff_at) {
    for (u32 i = 0; i < 0x2000; ++i) {
        if (i >= target_off + 28 && i < target_off + 32) continue;      // AMD 0x2FFFF vs Intel 0xFFFF
        if (host[i] != emu[i]) {
            *diff_at = i;
            return false;
        }
    }
    return true;
}

// ---- Windows process test helper ----

struct StWinProc {
    Emu e;
    WinProcess p;
    MappedFile exe;
    bool open;
};

bool st_win_open(StWinProc* t, const EmuCpuidModel* model) {
    memset(t, 0, sizeof(*t));
    char path[512];
    fixture_path("emu_nocrt_x64.exe", path, sizeof(path));
    wchar_t wpath[512];
    if (!wide_from_utf8(wpath, ARRAY_COUNT(wpath), path) || !file_map(&t->exe, wpath)) {
        printf("  skipped: fixture emu_nocrt_x64.exe missing\n");
        return false;
    }
    if (!emu_init(&t->e, nullptr)) {
        file_unmap(&t->exe);
        return false;
    }
    t->e.cpuid = model;
    char err[256];
    const bool ok = win_process_create(&t->p, &t->e, t->exe.data, t->exe.size, L"emu_nocrt_x64.exe", nullptr, err, sizeof(err));
    if (!ok) {
        printf("  win_process_create failed: %s\n", err);
        emu_free(&t->e);
        file_unmap(&t->exe);
        return false;
    }
    t->open = true;
    return true;
}

void st_win_close(StWinProc* t) {
    if (!t->open) return;
    win_process_free(&t->p);
    emu_free(&t->e);
    file_unmap(&t->exe);
    t->open = false;
}

template <typename T>
T st_gv(Emu* e, u64 va) {
    T v = {};
    emu_mem_peek(&e->mem, va, &v, sizeof(v));
    return v;
}

bool st_call_guest(Emu* e, u64 fn_va, u64 rsp, u64 rcx, u64 rdx, u64 r8, u64 r9, u64 arg5 = 0) {
    constexpr u64 RET_VA = 0x50000000ull;
    const EmuPte* pte = emu_mem_pte(&e->mem, RET_VA);
    if (!pte || pte->state != EMU_PAGE_COMMITTED) {
        if (emu_mem_map(&e->mem, RET_VA, EMU_PAGE, EMU_PROT_RWX) != EMU_MEM_OK) return false;
        const u8 hlt = 0xCC;
        emu_mem_poke(&e->mem, RET_VA, &hlt, 1);
    }
    const u64 sp = (rsp - 0x40) | 8;        // x64 call ABI: rsp == 8 mod 16 at callee entry (return address at [rsp])
    emu_mem_poke(&e->mem, sp, &RET_VA, 8);
    emu_mem_poke(&e->mem, sp + 0x28, &arg5, 8);
    e->cpu.rip = fn_va;
    e->cpu.gpr[EMU_RSP] = sp;
    e->cpu.gpr[EMU_RCX] = rcx;
    e->cpu.gpr[EMU_RDX] = rdx;
    e->cpu.gpr[EMU_R8] = r8;
    e->cpu.gpr[EMU_R9] = r9;
    EmuRunOpts ro = {};
    ro.until = RET_VA;
    ro.max_insns = 500000;
    const u8 why = emu_run(e, &ro);
    if (why != EMU_STOP_UNTIL && g_verbose)
        printf("  st_call_guest fn=%llX sp=%llX stop why=%u rip=%llX exc.vec=%u exc.va=%llX msg=%s\n",
               (unsigned long long)fn_va, (unsigned long long)sp, why, (unsigned long long)e->cpu.rip,
               e->stop.exc.vector, (unsigned long long)e->stop.exc.va, e->stop.msg);
    return why == EMU_STOP_UNTIL;
}

}  // namespace

EMU_DIFF_REGISTER(s_state_forms);

// ---- 1. Host-vs-emulator differential tests for xsave / xsaveopt / xsavec / xrstor / xgetbv ----

TEST(test_emu_state_xsave_vs_host, "emu-state: xsave / xsaveopt / xsavec / xrstor / xgetbv vs host") {
    if (!st_init()) {
        CHECK(false);
        return;
    }
    if (!g_st.xcr0) {
        printf("  skipped: host lacks OSXSAVE\n");
        return;
    }

    StRng rng = { 0x58534156455F3031ull };
    static u8 init_area[0x2000], emu_area[0x2000];
    const u32 target_off = 0x100;           // 64-byte aligned inside g_st.area
    const u64 target_va = (u64)g_st.area + target_off;

    // A. All 6 save forms across RFBM masks & active/init component combinations, compared byte-for-byte vs host.
    const char* const save_forms[] = {
        "db 0x0F, 0xAE, 0x23",          // xsave [rbx]
        "db 0x48, 0x0F, 0xAE, 0x23",    // xsave64 [rbx]
        "db 0x0F, 0xAE, 0x33",          // xsaveopt [rbx]
        "db 0x48, 0x0F, 0xAE, 0x33",    // xsaveopt64 [rbx]
        "db 0x0F, 0xC7, 0x23",          // xsavec [rbx]
        "db 0x48, 0x0F, 0xC7, 0x23",    // xsavec64 [rbx]
    };
    const u64 rfbms[] = { 0, 1, 2, 3, 4, 7, 0x20, 0x40, 0x80, 0xE7, ~0ull };
    const struct { u64 active; u32 mxcsr; } states[] = {
        { 0, 0x1F80 },                      // all init
        { 0, 0x9F80 },                      // only MXCSR non-init (verifies xsave vs xsavec bit 1 difference!)
        { 1, 0x1F80 },                      // only x87
        { 2, 0x1F80 },                      // only SSE
        { 4, 0x1F80 },                      // only AVX upper halves
        { 0xE7, 0x5F80 },                   // all components active + non-default MXCSR
        { 0xA5, 0x1F80 },                   // alternating active / init
    };
    for (u32 fi = 0; fi < ARRAY_COUNT(save_forms); ++fi) {
        for (u32 si = 0; si < ARRAY_COUNT(states); ++si) {
            EmuCpu c;
            st_fill_cpu(&c, &rng, states[si].active & g_st.xcr0, states[si].mxcsr);
            for (u32 ri = 0; ri < ARRAY_COUNT(rfbms); ++ri) {
                memset(init_area, 0xA5, sizeof(init_area));
                // Put a non-zero prior XSTATE_BV to verify xsave/xsaveopt merge vs xsavec overwrite.
                const u64 prior_bv = 0x5555555555555555ull;
                memcpy(init_area + target_off + 512, &prior_bv, 8);

                // Up to 3 attempts: a context switch between the host's state load and the save resets the init /
                // modified tracking xsaveopt / xsavec skip components by (the OS reloads the state), so the host then
                // writes components it otherwise leaves out. An emulator difference repeats.
                StHostResult hr;
                StEmuResult er;
                u32 diff_at = 0;
                bool same = false;
                for (u32 attempt = 0; attempt < 3 && !same; ++attempt) {
                    memcpy(g_st.area, init_area, sizeof(init_area));
                    CHECK(st_run_host(save_forms[fi], &c, target_va, rfbms[ri], 0, &hr));
                    CHECK(st_run_emu(save_forms[fi], &c, target_va, rfbms[ri], 0, init_area, emu_area, &er));
                    same = st_area_eq(g_st.area, emu_area, target_off, &diff_at);
                }
                CHECKF(!hr.exc && er.why == EMU_STOP_INSN_LIMIT, "%s state %u rfbm 0x%llX: host exc %X emu why %u",
                       save_forms[fi], si, (unsigned long long)rfbms[ri], hr.exc, er.why);
                CHECKF(same,
                       "%s state %u rfbm 0x%llX: byte 0x%X (area+%u) host %02X vs emu %02X",
                       save_forms[fi], si, (unsigned long long)rfbms[ri], diff_at,
                       diff_at >= target_off ? diff_at - target_off : 0, g_st.area[diff_at], emu_area[diff_at]);
            }
        }
    }

    // B. xrstor / xrstor64: host-saved standard & compacted images restored by both host & emulator, across partial RFBMs
    // and init components.
    const char* const save_producers[] = { "db 0x48, 0x0F, 0xAE, 0x23", "db 0x48, 0x0F, 0xC7, 0x23" };
    const char* const rstor_forms[] = { "db 0x0F, 0xAE, 0x2B", "db 0x48, 0x0F, 0xAE, 0x2B" };
    const u64 load_rfbms[] = { 0, 1, 2, 3, 4, 7, 0x20, 0x60, 0xE7, ~0ull };
    for (u32 pi = 0; pi < ARRAY_COUNT(save_producers); ++pi) {
        for (u32 si = 0; si < ARRAY_COUNT(states); ++si) {
            EmuCpu src;
            st_fill_cpu(&src, &rng, states[si].active & g_st.xcr0, states[si].mxcsr);
            memset(g_st.area, 0, 0x2000);
            StHostResult saved;
            CHECK(st_run_host(save_producers[pi], &src, target_va, g_st.xcr0, 0, &saved) && !saved.exc);
            memcpy(init_area, g_st.area, sizeof(init_area));

            // Starting CPU state has DIFFERENT non-zero values in every component so unrequested components stay intact
            // and init components in the image must genuinely clear them.
            EmuCpu pre;
            st_fill_cpu(&pre, &rng, g_st.xcr0, 0x3F80);
            for (u32 ri = 0; ri < ARRAY_COUNT(rstor_forms); ++ri) {
                for (u32 mi = 0; mi < ARRAY_COUNT(load_rfbms); ++mi) {
                    memcpy(g_st.area, init_area, sizeof(init_area));
                    StHostResult hr;
                    StEmuResult er;
                    CHECK(st_run_host(rstor_forms[ri], &pre, target_va, load_rfbms[mi], 0, &hr));
                    CHECK(st_run_emu(rstor_forms[ri], &pre, target_va, load_rfbms[mi], 0, init_area, emu_area, &er));
                    CHECKF(!hr.exc && er.why == EMU_STOP_INSN_LIMIT, "%s <- %s state %u rfbm %llX: host %X emu %u",
                           rstor_forms[ri], save_producers[pi], si, (unsigned long long)load_rfbms[mi], hr.exc, er.why);
                    char why[128] = {};
                    CHECKF(st_cpu_eq(hr.out_cpu, er.cpu, g_st.xcr0, why, sizeof(why)),
                           "%s <- %s state %u rfbm 0x%llX: %s",
                           rstor_forms[ri], save_producers[pi], si, (unsigned long long)load_rfbms[mi], why);
                }
            }
        }
    }

    // C. xgetbv (ecx = 0, 1, 2) vs host.
    for (u32 si = 0; si < ARRAY_COUNT(states); ++si) {
        EmuCpu c;
        st_fill_cpu(&c, &rng, states[si].active & g_st.xcr0, states[si].mxcsr);
        for (u32 ecx = 0; ecx <= 2; ++ecx) {
            StHostResult hr;
            StEmuResult er;
            // ecx = 1 (XINUSE): a context switch between the state load and xgetbv can change which components the
            // host reports in use (the OS reloads them); up to 3 attempts, an emulator difference repeats.
            for (u32 attempt = 0; attempt < 3; ++attempt) {
                CHECK(st_run_host("xgetbv", &c, target_va, 0, ecx, &hr));
                CHECK(st_run_emu("xgetbv", &c, target_va, 0, ecx, init_area, emu_area, &er));
                if (ecx != 1 || (hr.rax == er.cpu.gpr[EMU_RAX] && hr.rdx == er.cpu.gpr[EMU_RDX])) break;
            }
            if (ecx == 2) {
                CHECKF(hr.exc == EXCEPTION_ACCESS_VIOLATION && hr.info1 == ~0ull, "host xgetbv 2: exc %X", hr.exc);
                CHECKF(er.why == EMU_STOP_EXCEPTION && er.exc.vector == EMU_EXC_GP, "emu xgetbv 2: why %u vec %u",
                       er.why, er.exc.vector);
            } else {
                CHECKF(!hr.exc && er.why == EMU_STOP_INSN_LIMIT, "xgetbv %u state %u failed", ecx, si);
                CHECKF(hr.rax == er.cpu.gpr[EMU_RAX] && hr.rdx == er.cpu.gpr[EMU_RDX],
                       "xgetbv %u state %u: host %llX:%llX vs emu %llX:%llX", ecx, si,
                       (unsigned long long)hr.rdx, (unsigned long long)hr.rax,
                       (unsigned long long)er.cpu.gpr[EMU_RDX], (unsigned long long)er.cpu.gpr[EMU_RAX]);
            }
        }
    }

    // D. #GP cases vs host: alignment, reserved header bits (standard & compacted), bad MXCSR.
    EmuCpu base_cpu;
    st_fill_cpu(&base_cpu, &rng, g_st.xcr0, 0x1F80);
    auto check_gp = [&](const char* label, const char* insn, u64 va, u64 rfbm, bool expect_gp) {
        memcpy(g_st.area, init_area, sizeof(init_area));
        StHostResult hr;
        StEmuResult er;
        CHECK(st_run_host(insn, &base_cpu, va, rfbm, 0, &hr));
        CHECK(st_run_emu(insn, &base_cpu, va, rfbm, 0, init_area, emu_area, &er));
        if (expect_gp) {
            CHECKF(hr.exc == EXCEPTION_ACCESS_VIOLATION && hr.info1 == ~0ull, "%s: host exc %X info1 %llX",
                   label, hr.exc, (unsigned long long)hr.info1);
            CHECKF(er.why == EMU_STOP_EXCEPTION && er.exc.vector == EMU_EXC_GP, "%s: emu why %u vec %u",
                   label, er.why, er.exc.vector);
        } else {
            CHECKF(!hr.exc && er.why == EMU_STOP_INSN_LIMIT, "%s: host exc %X emu why %u", label, hr.exc, er.why);
        }
    };

    const char* const op_xs = "db 0x0F, 0xAE, 0x23";
    const char* const op_xso = "db 0x0F, 0xAE, 0x33";
    const char* const op_xsc = "db 0x0F, 0xC7, 0x23";
    const char* const op_xr = "db 0x0F, 0xAE, 0x2B";

    memset(init_area, 0, sizeof(init_area));
    const u32 ok_mx = 0x1F80;
    memcpy(init_area + target_off + 24, &ok_mx, 4);
    check_gp("xsave unaligned", op_xs, target_va + 32, 7, true);
    check_gp("xsaveopt unaligned", op_xso, target_va + 16, 7, true);
    check_gp("xsavec unaligned", op_xsc, target_va + 8, 7, true);
    check_gp("xrstor unaligned", op_xr, target_va + 4, 7, true);

    // XSTATE_BV bit outside XCR0 -> #GP
    u64 bad_bv = 1ull << 10;
    memcpy(init_area + target_off + 512, &bad_bv, 8);
    check_gp("xrstor bv outside XCR0", op_xr, target_va, g_st.xcr0, true);

    // Standard header: XCOMP_BV != 0 -> #GP; bytes 528..535 != 0 -> #GP; bytes 536..575 != 0 -> OK!
    u64 zero = 0, one = 1;
    memcpy(init_area + target_off + 512, &zero, 8);
    memcpy(init_area + target_off + 520, &one, 8);
    check_gp("xrstor std xcomp nonzero", op_xr, target_va, g_st.xcr0, true);
    memcpy(init_area + target_off + 520, &zero, 8);
    init_area[target_off + 528] = 1;
    check_gp("xrstor std byte 528 nonzero", op_xr, target_va, g_st.xcr0, true);
    init_area[target_off + 528] = 0;
    init_area[target_off + 536] = 1;
    check_gp("xrstor std byte 536 nonzero (allowed)", op_xr, target_va, g_st.xcr0, false);
    init_area[target_off + 536] = 0;

    // Compacted header: XCOMP_BV outside XCR0, XSTATE_BV not subset of XCOMP_BV, bytes 528..575 nonzero -> all #GP
    u64 xcomp_bad = EMU_XCOMP_COMPACTED | (1ull << 10);
    memcpy(init_area + target_off + 520, &xcomp_bad, 8);
    check_gp("xrstor cmp xcomp outside XCR0", op_xr, target_va, g_st.xcr0, true);
    u64 xcomp_sub = EMU_XCOMP_COMPACTED | 3;
    u64 bv_sup = 7;
    memcpy(init_area + target_off + 512, &bv_sup, 8);
    memcpy(init_area + target_off + 520, &xcomp_sub, 8);
    check_gp("xrstor cmp bv not subset of xcomp", op_xr, target_va, g_st.xcr0, true);
    u64 xcomp_ok = EMU_XCOMP_COMPACTED | 7;
    memcpy(init_area + target_off + 512, &zero, 8);
    memcpy(init_area + target_off + 520, &xcomp_ok, 8);
    init_area[target_off + 575] = 1;
    check_gp("xrstor cmp byte 575 nonzero", op_xr, target_va, g_st.xcr0, true);
    init_area[target_off + 575] = 0;
    check_gp("xrstor cmp clean header", op_xr, target_va, g_st.xcr0, false);

    // Reserved MXCSR bit (0x80000000): standard checks whenever rfbm & 6; compacted only when rfbm & bv & 2.
    const u32 bad_mx = 0x80000000u;
    memcpy(init_area + target_off + 24, &bad_mx, 4);
    memcpy(init_area + target_off + 512, &zero, 8);
    memcpy(init_area + target_off + 520, &zero, 8);
    check_gp("xrstor std bad mxcsr rfbm=4 bv=0", op_xr, target_va, 4, true);
    check_gp("xrstor std bad mxcsr rfbm=2 bv=0", op_xr, target_va, 2, true);
    check_gp("xrstor std bad mxcsr rfbm=1 bv=0", op_xr, target_va, 1, false);
    memcpy(init_area + target_off + 520, &xcomp_ok, 8);
    check_gp("xrstor cmp bad mxcsr rfbm=4 bv=0", op_xr, target_va, 4, false);
    check_gp("xrstor cmp bad mxcsr rfbm=2 bv=0", op_xr, target_va, 2, false);
    u64 bv2 = 2;
    memcpy(init_area + target_off + 512, &bv2, 8);
    check_gp("xrstor cmp bad mxcsr rfbm=2 bv=2", op_xr, target_va, 2, true);
    check_gp("xrstor cmp bad mxcsr rfbm=4 bv=2", op_xr, target_va, 4, false);

    // E. #PF boundary & fault-address checks vs host (guard page at g_st.area + 0x2000, RO page at g_st.ro).
    auto check_pf = [&](const char* label, const char* insn, u64 va, u64 rfbm, bool expect_pf) {
        memcpy(g_st.area, init_area, sizeof(init_area));
        StHostResult hr;
        StEmuResult er;
        CHECK(st_run_host(insn, &base_cpu, va, rfbm, 0, &hr));
        CHECK(st_run_emu(insn, &base_cpu, va, rfbm, 0, init_area, emu_area, &er));
        if (expect_pf) {
            CHECKF(hr.exc == EXCEPTION_ACCESS_VIOLATION && er.why == EMU_STOP_EXCEPTION && er.exc.vector == EMU_EXC_PF,
                   "%s: host exc %X emu why %u vec %u", label, hr.exc, er.why, er.exc.vector);
            CHECKF(hr.info1 == er.exc.va, "%s: fault va host 0x%llX vs emu 0x%llX", label,
                   (unsigned long long)hr.info1, (unsigned long long)er.exc.va);
        } else {
            CHECKF(!hr.exc && er.why == EMU_STOP_INSN_LIMIT, "%s: host exc %X emu why %u", label, hr.exc, er.why);
        }
    };

    memset(init_area, 0, sizeof(init_area));
    const u32 off576 = 0x2000 - 576, off832 = 0x2000 - 832;
    memcpy(init_area + off576 + 24, &ok_mx, 4);
    memcpy(init_area + off832 + 24, &ok_mx, 4);
    check_pf("xsave rfbm=7 into guard", op_xs, (u64)g_st.area + off576, 7, true);
    check_pf("xsaveopt rfbm=7 into guard", op_xso, (u64)g_st.area + off576, 7, true);
    check_pf("xsavec rfbm=7 into guard", op_xsc, (u64)g_st.area + off576, 7, true);
    check_pf("xsave rfbm=0 RO page", op_xs, (u64)g_st.ro, 0, true);
    check_pf("xsavec rfbm=7 RO page", op_xsc, (u64)g_st.ro, 7, true);

    // Compacted vs standard xrstor memory extent at 832B room (AVX fits, AVX-512 does not).
    if (g_st.avx512) {
        u64 bv7 = 7, xcomp_e7 = EMU_XCOMP_COMPACTED | 0xE7;
        memcpy(init_area + off832 + 512, &bv7, 8);
        memcpy(init_area + off832 + 520, &zero, 8);
        check_pf("xrstor std rfbm=E7 bv=7 (832B)", op_xr, (u64)g_st.area + off832, 0xE7, true);
        memcpy(init_area + off832 + 520, &xcomp_e7, 8);
        check_pf("xrstor cmp xcomp=E7 rfbm=E7 bv=7 (832B)", op_xr, (u64)g_st.area + off832, 0xE7, false);
        u64 bv27 = 0x27;
        memcpy(init_area + off832 + 512, &bv27, 8);
        check_pf("xrstor cmp xcomp=E7 rfbm=E7 bv=27 (832B)", op_xr, (u64)g_st.area + off832, 0xE7, true);
    }
}

// ---- 2. CPUID model gating, Intel standard vs compacted layout, 32-bit vs 64-bit FIP/FDP ----

TEST(test_emu_state_models, "emu-state: CPUID model gating, Intel vs compacted layout, 32/64-bit forms") {
    // A. sse42 model: every XSAVE-family / xgetbv / xsetbv instruction #UDs.
    const char* const all_ops[] = {
        "db 0x0F, 0xAE, 0x23",          // xsave [rbx]
        "db 0x48, 0x0F, 0xAE, 0x23",    // xsave64 [rbx]
        "db 0x0F, 0xAE, 0x33",          // xsaveopt [rbx]
        "db 0x48, 0x0F, 0xAE, 0x33",    // xsaveopt64 [rbx]
        "db 0x0F, 0xC7, 0x23",          // xsavec [rbx]
        "db 0x48, 0x0F, 0xC7, 0x23",    // xsavec64 [rbx]
        "db 0x0F, 0xAE, 0x2B",          // xrstor [rbx]
        "db 0x48, 0x0F, 0xAE, 0x2B",    // xrstor64 [rbx]
        "db 0x0F, 0xC7, 0x2B",          // xsaves [rbx]
        "db 0x48, 0x0F, 0xC7, 0x2B",    // xsaves64 [rbx]
        "db 0x0F, 0xC7, 0x1B",          // xrstors [rbx]
        "db 0x48, 0x0F, 0xC7, 0x1B",    // xrstors64 [rbx]
        "xgetbv", "xsetbv"
    };
    EmuCpu c;
    emu_cpu_reset(&c);
    for (u32 i = 0; i < ARRAY_COUNT(all_ops); ++i) {
        Emu e;
        CHECK(emu_init(&e, nullptr));
        e.cpuid = emu_cpuid_sse42();
        u8 code[16];
        char err[64];
        const u32 len = asm_one(ARCH_X64, 0x10000, all_ops[i], code, sizeof(code), err, sizeof(err));
        CHECKF(len > 0, "asm %s: %s", all_ops[i], err);
        CHECK(emu_mem_map(&e.mem, 0x10000, EMU_PAGE, EMU_PROT_RWX) == EMU_MEM_OK);
        CHECK(emu_mem_map(&e.mem, 0x20000, EMU_PAGE, EMU_PROT_RW) == EMU_MEM_OK);
        emu_mem_poke(&e.mem, 0x10000, code, len);
        e.cpu.rip = 0x10000;
        e.cpu.gpr[EMU_RBX] = 0x20000;
        CHECKF(emu_step(&e) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_UD,
               "sse42 %s: why %u vec %u", all_ops[i], e.stop.reason, e.stop.exc.vector);
        emu_free(&e);
    }

    // B. v3 model (XCR0 = 7, std_size = 832) and full model (XCR0 = 0xE7, Intel std_size = 2688, compacted = 2432).
    EmuXsaveLayout lv3, lfull;
    emu_xsave_layout(emu_cpuid_v3(), &lv3);
    emu_xsave_layout(emu_cpuid_full(), &lfull);
    CHECK(lv3.xcr0 == 7 && lv3.std_size == 832 && lv3.offset[2] == 576 && lv3.size[2] == 256);
    CHECK(lfull.xcr0 == 0xE7 && lfull.std_size == 2688);
    CHECK(lfull.offset[2] == 576 && lfull.offset[5] == 1088 && lfull.offset[6] == 1152 && lfull.offset[7] == 1664);
    u32 coff[64] = {};
    CHECK(emu_xsave_compact(&lfull, 0xE7, coff) == 2432);
    CHECK(coff[2] == 576 && coff[5] == 832 && coff[6] == 896 && coff[7] == 1408);

    // Run xsave64 (Intel standard layout, gap at 832..1087) and xsavec64 (compacted, no gap) on the `full` model,
    // verify both round-trip all 6 components + 64-bit FIP/FDP, and verify 32-bit xsave/xrstor truncates FIP/FDP.
    {
        Emu e;
        CHECK(emu_init(&e, nullptr));
        e.cpuid = emu_cpuid_full();
        CHECK(emu_mem_map(&e.mem, 0x10000, EMU_PAGE, EMU_PROT_RWX) == EMU_MEM_OK);
        CHECK(emu_mem_map(&e.mem, 0x20000, 4 * EMU_PAGE, EMU_PROT_RW) == EMU_MEM_OK);
        StRng rng = { 0xCAFEBABE12345678ull };
        st_fill_cpu(&e.cpu, &rng, 0xE7, 0x3F80);
        e.cpu.fip = 0x00007FF712345678ull;
        e.cpu.fdp = 0x0000012387654321ull;
        e.cpu.fop = 0x01AB;
        const EmuCpu orig = e.cpu;

        auto step_op = [&](const char* op, u64 va, u64 rfbm, u32 rcx = 0) {
            u8 code[16];
            char err[64];
            const u32 len = asm_one(ARCH_X64, 0x10000, op, code, sizeof(code), err, sizeof(err));
            CHECK(len > 0);
            emu_mem_poke(&e.mem, 0x10000, code, len);
            e.cpu.rip = 0x10000;
            e.cpu.gpr[EMU_RBX] = va;
            e.cpu.gpr[EMU_RAX] = (u32)rfbm;
            e.cpu.gpr[EMU_RDX] = rfbm >> 32;
            e.cpu.gpr[EMU_RCX] = rcx;
            return emu_step(&e);
        };

        CHECK(step_op("db 0x48, 0x0F, 0xAE, 0x23", 0x20000, 0xE7) == EMU_STOP_INSN_LIMIT);
        CHECK(step_op("db 0x48, 0x0F, 0xC7, 0x23", 0x21000, 0xE7) == EMU_STOP_INSN_LIMIT);
        // Intel standard area has opmask at 1088; compacted area has opmask at 832!
        u64 k0_std = 0, k0_cmp = 0;
        emu_mem_peek(&e.mem, 0x20000 + 1088, &k0_std, 8);
        emu_mem_peek(&e.mem, 0x21000 + 832, &k0_cmp, 8);
        CHECK(k0_std == orig.k[0] && k0_cmp == orig.k[0]);
        // Restore from both standard and compacted and compare every register + 64-bit FIP/FDP/FOP.
        const u64 vas[2] = { 0x20000, 0x21000 };
        for (u32 vi = 0; vi < 2; ++vi) {
            const u64 va = vas[vi];
            emu_cpu_reset(&e.cpu);
            CHECK(step_op("db 0x48, 0x0F, 0xAE, 0x2B", va, 0xE7) == EMU_STOP_INSN_LIMIT);
            char why[128] = {};
            CHECKF(st_cpu_eq(orig, e.cpu, 0xE7, why, sizeof(why)), "full %llX: %s", (unsigned long long)va, why);
            CHECK(e.cpu.fip == orig.fip && e.cpu.fdp == orig.fdp && e.cpu.fop == orig.fop);
        }
        // 32-bit xsave / xrstor: low 32 bits of FIP / FDP only.
        e.cpu = orig;
        CHECK(step_op("db 0x0F, 0xAE, 0x23", 0x22000, 0xE7) == EMU_STOP_INSN_LIMIT);
        emu_cpu_reset(&e.cpu);
        CHECK(step_op("db 0x0F, 0xAE, 0x2B", 0x22000, 0xE7) == EMU_STOP_INSN_LIMIT);
        CHECK(e.cpu.fip == (u32)orig.fip && e.cpu.fdp == (u32)orig.fdp);

        // CPL0 supervisor ops #GP under `full` model.
        CHECK(step_op("db 0x0F, 0xC7, 0x2B", 0x20000, 0xE7) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_GP);
        CHECK(step_op("db 0x0F, 0xC7, 0x1B", 0x20000, 0xE7) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_GP);
        CHECK(step_op("xsetbv", 0, 0xE7, 0) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_GP);
        emu_free(&e);
    }

    // C. Custom model without XGETBV1 or XSAVEC/XSAVES, plus align64 check.
    {
        const EmuCpuidModel* base = emu_cpuid_v3();
        EmuCpuidLeaf leaves[32];
        CHECK(base->count <= ARRAY_COUNT(leaves));
        memcpy(leaves, base->leaves, base->count * sizeof(EmuCpuidLeaf));
        for (u32 i = 0; i < base->count; ++i) {
            if (leaves[i].leaf == 0xD && leaves[i].subleaf == 1) leaves[i].eax = 1;     // XSAVEOPT only (no XSAVEC/XGETBV1/XSAVES)
            if (leaves[i].leaf == 0xD && leaves[i].subleaf == 2) leaves[i].ecx = 2;     // align64 bit set
        }
        EmuCpuidModel custom = *base;
        custom.leaves = leaves;

        EmuXsaveLayout lc;
        emu_xsave_layout(&custom, &lc);
        CHECK(lc.xsaveopt && !lc.xsavec && !lc.xgetbv1 && !lc.xsaves && (lc.align64 & 4));

        Emu e;
        CHECK(emu_init(&e, nullptr));
        e.cpuid = &custom;
        CHECK(emu_mem_map(&e.mem, 0x10000, EMU_PAGE, EMU_PROT_RWX) == EMU_MEM_OK);
        CHECK(emu_mem_map(&e.mem, 0x20000, EMU_PAGE, EMU_PROT_RW) == EMU_MEM_OK);
        auto run1 = [&](const char* op, u32 rcx) {
            u8 code[16];
            char err[64];
            const u32 len = asm_one(ARCH_X64, 0x10000, op, code, sizeof(code), err, sizeof(err));
            emu_mem_poke(&e.mem, 0x10000, code, len);
            e.cpu.rip = 0x10000;
            e.cpu.gpr[EMU_RBX] = 0x20000;
            e.cpu.gpr[EMU_RCX] = rcx;
            e.cpu.gpr[EMU_RAX] = 7;
            e.cpu.gpr[EMU_RDX] = 0;
            return emu_step(&e);
        };
        CHECK(run1("xgetbv", 0) == EMU_STOP_INSN_LIMIT && e.cpu.gpr[EMU_RAX] == 7);
        CHECK(run1("xgetbv", 1) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_GP);
        CHECK(run1("db 0x0F, 0xC7, 0x23", 0) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_UD);
        // Compacted xrstor must #GP without XSAVEC / XSAVES.
        const u64 xcomp = EMU_XCOMP_COMPACTED | 7;
        emu_mem_poke(&e.mem, 0x20000 + 520, &xcomp, 8);
        CHECK(run1("db 0x0F, 0xAE, 0x2B", 0) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_GP);
        emu_free(&e);
    }
}

// ---- 3. Windows KUSER_SHARED_DATA, ProcessorFeatures, CONTEXT_XSTATE, ntdll APIs, exceptions & syscalls ----

TEST(test_emu_state_win_xstate, "emu-state: KUSER_SHARED_DATA, CONTEXT_XSTATE, ntdll & exceptions") {
    // A. KUSER_SHARED_DATA.ProcessorFeatures[] and XState across sse42, v3, full, and host models.
    {
        StWinProc t;
        if (!st_win_open(&t, emu_cpuid_v3())) return;
        const u64 k = WIN_KUSD_VA;
        CHECK(st_gv<u8>(&t.e, k + WIN_KUSD_PROCESSOR_FEATURES + 17) == 1);      // PF_XSAVE_ENABLED
        CHECK(st_gv<u8>(&t.e, k + WIN_KUSD_PROCESSOR_FEATURES + 39) == 1);      // PF_AVX_INSTRUCTIONS_AVAILABLE
        CHECK(st_gv<u8>(&t.e, k + WIN_KUSD_PROCESSOR_FEATURES + 40) == 1);      // PF_AVX2_INSTRUCTIONS_AVAILABLE
        CHECK(st_gv<u8>(&t.e, k + WIN_KUSD_PROCESSOR_FEATURES + 41) == 0);      // PF_AVX512F_INSTRUCTIONS_AVAILABLE
        CHECK(st_gv<u8>(&t.e, k + WIN_KUSD_PROCESSOR_FEATURES + 60) == 1);      // PF_BMI2_INSTRUCTIONS_AVAILABLE
        const u64 xs = k + WIN_KUSD_XSTATE;
        CHECK(st_gv<u64>(&t.e, xs + 0x000) == 0x7 && st_gv<u64>(&t.e, xs + 0x008) == 0x7);
        CHECK(st_gv<u32>(&t.e, xs + 0x010) == 832 && st_gv<u32>(&t.e, xs + 0x014) == 3);
        CHECK(st_gv<u32>(&t.e, xs + 0x018 + 8 * 2) == 576 && st_gv<u32>(&t.e, xs + 0x018 + 8 * 2 + 4) == 256);
        CHECK(st_gv<u32>(&t.e, xs + 0x228) == 832 && st_gv<u32>(&t.e, xs + 0x340) == 832);
        CHECK(st_gv<u32>(&t.e, xs + 0x22C + 4 * 2) == 256);
        st_win_close(&t);
    }

    // Compare KUSER_SHARED_DATA.XState under emu_test_host_model() directly against the host kernel's 0x7FFE03D8.
    {
        StWinProc t;
        if (!st_win_open(&t, emu_test_host_model())) return;
        const XSTATE_CONFIGURATION* hxc = (const XSTATE_CONFIGURATION*)(uintptr_t)(WIN_KUSD_VA + WIN_KUSD_XSTATE);
        XSTATE_CONFIGURATION gxc = {};
        emu_mem_peek(&t.e.mem, WIN_KUSD_VA + WIN_KUSD_XSTATE, &gxc, sizeof(gxc));
        CHECK(gxc.EnabledFeatures == hxc->EnabledFeatures);
        CHECK(gxc.EnabledVolatileFeatures == hxc->EnabledVolatileFeatures);
        CHECK(gxc.Size == hxc->Size);
        CHECK(gxc.ControlFlags == hxc->ControlFlags);
        CHECK(gxc.AlignedFeatures == hxc->AlignedFeatures);
        for (u32 i = 0; i < 8; ++i) {
            CHECKF(gxc.Features[i].Offset == hxc->Features[i].Offset && gxc.Features[i].Size == hxc->Features[i].Size,
                   "XState.Features[%u] guest (%lu,%lu) vs host (%lu,%lu)", i,
                   gxc.Features[i].Offset, gxc.Features[i].Size, hxc->Features[i].Offset, hxc->Features[i].Size);
            CHECKF(gxc.AllFeatures[i] == hxc->AllFeatures[i], "XState.AllFeatures[%u] guest %lu vs host %lu",
                   i, gxc.AllFeatures[i], hxc->AllFeatures[i]);
        }
        st_win_close(&t);
    }

    // B. Full model: KUSER_SHARED_DATA, real ntdll RtlInitializeExtendedContext2 / RtlLocateExtendedFeature /
    // RtlCopyContext / RtlCaptureContext2, NtGetContextThread / NtSetContextThread, and KiUserExceptionDispatcher +
    // NtContinue round-trip preserving ymm / zmm / k.
    StWinProc t;
    if (!st_win_open(&t, emu_cpuid_full())) return;
    Emu* e = &t.e;
    WinBoot* b = t.p.boot;
    const u64 xs = WIN_KUSD_VA + WIN_KUSD_XSTATE;
    CHECK(st_gv<u8>(e, WIN_KUSD_VA + WIN_KUSD_PROCESSOR_FEATURES + 41) == 1);   // PF_AVX512F
    CHECK(st_gv<u64>(e, xs + 0x000) == 0xE7 && st_gv<u32>(e, xs + 0x010) == 2432);
    CHECK(st_gv<u32>(e, xs + 0x018 + 8 * 5) == 1088 && st_gv<u32>(e, xs + 0x018 + 8 * 6) == 1152 &&
          st_gv<u32>(e, xs + 0x018 + 8 * 7) == 1664);

    const u64 rtl_enabled = win_export_find(&t.p, b->ntdll_base, "RtlGetEnabledExtendedFeatures");
    const u64 rtl_init2 = win_export_find(&t.p, b->ntdll_base, "RtlInitializeExtendedContext2");
    const u64 rtl_locate = win_export_find(&t.p, b->ntdll_base, "RtlLocateExtendedFeature");
    const u64 rtl_get_mask = win_export_find(&t.p, b->ntdll_base, "RtlGetExtendedFeaturesMask");
    const u64 rtl_set_mask = win_export_find(&t.p, b->ntdll_base, "RtlSetExtendedFeaturesMask");
    const u64 rtl_copy = win_export_find(&t.p, b->ntdll_base, "RtlCopyContext");
    const u64 rtl_cap2 = win_export_find(&t.p, b->ntdll_base, "RtlCaptureContext2");
    const u64 nt_get_ctx = win_export_find(&t.p, b->ntdll_base, "NtGetContextThread");
    const u64 nt_set_ctx = win_export_find(&t.p, b->ntdll_base, "NtSetContextThread");
    const u64 nt_continue = win_export_find(&t.p, b->ntdll_base, "NtContinue");
    CHECK(rtl_enabled && rtl_init2 && rtl_locate && rtl_get_mask && rtl_set_mask && rtl_copy && rtl_cap2);
    CHECK(nt_get_ctx && nt_set_ctx && nt_continue);

    // Use the committed portion of the main thread's stack (grow it a little so exception + XState frames fit).
    const u64 teb_va = t.p.threads.data[0].teb;
    const u64 rsp0 = t.p.threads.data[0].stack_base - 0x400;
    const u64 scratch = 0x50010000ull;
    CHECK(emu_mem_map(&e->mem, scratch, 4 * EMU_PAGE, EMU_PROT_RW) == EMU_MEM_OK);

    // 1. RtlGetEnabledExtendedFeatures(-1) -> 0xE7
    CHECK(st_call_guest(e, rtl_enabled, rsp0, ~0ull, 0, 0, 0));
    CHECKF(e->cpu.gpr[EMU_RAX] == 0xE7, "RtlGetEnabledExtendedFeatures = 0x%llX", (unsigned long long)e->cpu.gpr[EMU_RAX]);

    // 2. RtlInitializeExtendedContext2: query size, then initialize a CONTEXT_ALL | CONTEXT_XSTATE buffer for 0xE7.
    const u64 ctx_buf = scratch + 0x100;
    const u64 ctx_ptr_va = scratch + 0x00;
    const u64 len_va = scratch + 0x08;
    const u64 ex_ptr_va = scratch + 0x10;
    const u64 flen_va = scratch + 0x18;
    // RtlInitializeExtendedContext2(Buffer, ContextFlags, &ContextEx, CompactionMask):
    // Wait: RtlInitializeExtendedContext2 signature in ntdll is (PVOID Context, ULONG ContextFlags, PCONTEXT_EX* ContextEx, ULONG64 CompactionMask).
    // Let's also check via kernel32-compatible layout: Buffer at ctx_buf (64-byte aligned), flags = CONTEXT_ALL | CONTEXT_XSTATE.
    // Query size first via RtlGetExtendedContextLength2(ContextFlags, &ContextLength, CompactionMask).
    const u64 rtl_len2 = win_export_find(&t.p, b->ntdll_base, "RtlGetExtendedContextLength2");
    CHECK(rtl_len2);
    CHECK(st_call_guest(e, rtl_len2, rsp0, CONTEXT_ALL | CONTEXT_XSTATE, len_va, 0xE7, 0));
    CHECKF((u32)e->cpu.gpr[EMU_RAX] == 0, "RtlGetExtendedContextLength2 status 0x%X", (u32)e->cpu.gpr[EMU_RAX]);
    const u32 ctx_len = st_gv<u32>(e, len_va);
    CHECKF(ctx_len >= 0x4D0 + 0x20 + 1920 && ctx_len <= 0x1000, "ctx_len = %u", ctx_len);
    CHECK(st_call_guest(e, rtl_init2, rsp0, ctx_buf, CONTEXT_ALL | CONTEXT_XSTATE, ex_ptr_va, 0xE7));
    CHECKF((u32)e->cpu.gpr[EMU_RAX] == 0, "RtlInitializeExtendedContext2 status 0x%X", (u32)e->cpu.gpr[EMU_RAX]);
    const u64 ctx_ex_va = st_gv<u64>(e, ex_ptr_va);
    const u64 ctx_va = ctx_ex_va - WIN_CTX_SIZE;
    CHECK(ctx_va >= ctx_buf && ctx_va < ctx_buf + 64);

    // 3. NtGetContextThread / NtSetContextThread round-trip preserving xmm, ymmh, k, zmmh, hi16!
    StRng rng = { 0xABCD123456789EF0ull };
    EmuCpu want;
    st_fill_cpu(&want, &rng, 0xE7, 0x3F80);
    want.gpr[EMU_R12] = 0x1122334455667788ull;
    want.gpr[EMU_R13] = 0x99AABBCCDDEEFF00ull;
    want.gs_base = teb_va;
    e->cpu = want;
    CHECK(st_call_guest(e, nt_get_ctx, rsp0, WIN_CURRENT_THREAD, ctx_va, 0, 0));
    CHECKF((u32)e->cpu.gpr[EMU_RAX] == 0, "NtGetContextThread status 0x%X", (u32)e->cpu.gpr[EMU_RAX]);

    // Verify ntdll!RtlGetExtendedFeaturesMask and ntdll!RtlLocateExtendedFeature agree with our kernel-written context!
    CHECK(st_call_guest(e, rtl_get_mask, rsp0, ctx_ex_va, 0, 0, 0));
    CHECKF(e->cpu.gpr[EMU_RAX] == 0xE4, "RtlGetExtendedFeaturesMask = 0x%llX", (unsigned long long)e->cpu.gpr[EMU_RAX]);
    const u32 feats[4] = { 2, 5, 6, 7 };
    const u32 feat_sizes[4] = { 256, 64, 512, 1024 };
    const void* feat_ptrs[4] = { want.ymmh, want.k, want.zmmh, want.hi16 };
    for (u32 i = 0; i < 4; ++i) {
        CHECK(st_call_guest(e, rtl_locate, rsp0, ctx_ex_va, feats[i], flen_va, 0));
        const u64 p = e->cpu.gpr[EMU_RAX];
        const u32 fl = st_gv<u32>(e, flen_va);
        CHECKF(p && fl == feat_sizes[i], "RtlLocateExtendedFeature(%u): ptr %llX len %u", feats[i], (unsigned long long)p, fl);
        u8 got[1024] = {};
        emu_mem_peek(&e->mem, p, got, feat_sizes[i]);
        CHECKF(!memcmp(got, feat_ptrs[i], feat_sizes[i]), "NtGetContextThread feature %u mismatch", feats[i]);
    }

    // Copy via real ntdll!RtlCopyContext into a second initialized buffer and verify it preserves XState!
    const u64 ctx_buf2 = scratch + 0x1800;
    CHECK(st_call_guest(e, rtl_init2, rsp0, ctx_buf2, CONTEXT_ALL | CONTEXT_XSTATE, ex_ptr_va, 0xE7));
    CHECK((u32)e->cpu.gpr[EMU_RAX] == 0);
    const u64 ctx_ex2 = st_gv<u64>(e, ex_ptr_va);
    const u64 ctx_va2 = ctx_ex2 - WIN_CTX_SIZE;
    CHECK(st_call_guest(e, rtl_copy, rsp0, ctx_va2, CONTEXT_ALL | CONTEXT_XSTATE, ctx_va, 0));
    CHECKF((u32)e->cpu.gpr[EMU_RAX] == 0, "RtlCopyContext status 0x%X", (u32)e->cpu.gpr[EMU_RAX]);

    // Clobber vector/opmask state, then restore via NtSetContextThread(CURRENT_THREAD, ctx_va2) with FP | XSTATE only!
    const u32 set_flags = WIN_CONTEXT_FLOATING_POINT | WIN_CONTEXT_XSTATE;
    emu_mem_poke(&e->mem, ctx_va2 + WIN_CTX_FLAGS, &set_flags, 4);
    EmuCpu dirty;
    st_fill_cpu(&dirty, &rng, 0xE7, 0x1F80);
    dirty.gs_base = teb_va;
    e->cpu = dirty;
    CHECK(st_call_guest(e, nt_set_ctx, rsp0, WIN_CURRENT_THREAD, ctx_va2, 0, 0));
    CHECKF((u32)e->cpu.gpr[EMU_RAX] == 0, "NtSetContextThread status 0x%X", (u32)e->cpu.gpr[EMU_RAX]);
    char why[128] = {};
    CHECKF(st_cpu_eq(want, e->cpu, 0xE7, why, sizeof(why)), "NtSetContextThread round-trip: %s", why);

    // 4. RtlCaptureContext2 in guest: captures legacy state + preserves CONTEXT_XSTATE (volatile XState features like
    // AVX / AVX-512 are cleared to init / Mask = 0 by ntdll, matching real Windows 11).
    CHECK(st_call_guest(e, rtl_init2, rsp0, ctx_buf2, CONTEXT_ALL | CONTEXT_XSTATE, ex_ptr_va, 0xE7));
    const u64 cap_ex = st_gv<u64>(e, ex_ptr_va);
    const u64 cap_ctx = cap_ex - WIN_CTX_SIZE;
    st_fill_cpu(&want, &rng, 0xE7, 0x1F80);
    want.gpr[EMU_RBX] = 0xCAFE0123456789ABull;
    want.gpr[EMU_R14] = 0x0F1E2D3C4B5A6978ull;
    want.gs_base = teb_va;
    e->cpu = want;
    CHECK(st_call_guest(e, rtl_cap2, rsp0, cap_ctx, 0, 0, 0));
    CHECK(st_gv<u32>(e, cap_ctx + WIN_CTX_FLAGS) == (WIN_CONTEXT_FULL | WIN_CONTEXT_SEGMENTS | WIN_CONTEXT_XSTATE));
    CHECK(st_gv<u64>(e, cap_ctx + WIN_CTX_RAX + 8 * EMU_RBX) == want.gpr[EMU_RBX]);
    CHECK(st_gv<u64>(e, cap_ctx + WIN_CTX_RAX + 8 * EMU_R14) == want.gpr[EMU_R14]);
    u8 cap_xmm[256] = {};
    emu_mem_peek(&e->mem, cap_ctx + WIN_CTX_XMM0, cap_xmm, sizeof(cap_xmm));
    CHECK(!memcmp(cap_xmm, want.xmm, sizeof(cap_xmm)));
    CHECK(st_call_guest(e, rtl_get_mask, rsp0, cap_ex, 0, 0, 0));
    CHECKF(e->cpu.gpr[EMU_RAX] == 0, "RtlCaptureContext2 mask = 0x%llX", (unsigned long long)e->cpu.gpr[EMU_RAX]);

    // 4b. Partial XState mask (AVX-only, CompactionMask = bit63 | 4) in NtGetContextThread / NtSetContextThread:
    // AVX upper halves round-trip while AVX-512 state stays untouched.
    const u64 ctx_buf3 = scratch + 0x2800;
    CHECK(st_call_guest(e, rtl_init2, rsp0, ctx_buf3, CONTEXT_ALL | CONTEXT_XSTATE, ex_ptr_va, 0x4));
    CHECK((u32)e->cpu.gpr[EMU_RAX] == 0);
    const u64 part_ex = st_gv<u64>(e, ex_ptr_va);
    const u64 part_ctx = part_ex - WIN_CTX_SIZE;
    st_fill_cpu(&want, &rng, 0xE7, 0x1F80);
    want.gs_base = teb_va;
    e->cpu = want;
    CHECK(st_call_guest(e, nt_get_ctx, rsp0, WIN_CURRENT_THREAD, part_ctx, 0, 0) && (u32)e->cpu.gpr[EMU_RAX] == 0);
    CHECK(st_call_guest(e, rtl_get_mask, rsp0, part_ex, 0, 0, 0) && e->cpu.gpr[EMU_RAX] == 0x4);
    emu_mem_poke(&e->mem, part_ctx + WIN_CTX_FLAGS, &set_flags, 4);
    st_fill_cpu(&dirty, &rng, 0xE7, 0x1F80);
    dirty.gs_base = teb_va;
    e->cpu = dirty;
    CHECK(st_call_guest(e, nt_set_ctx, rsp0, WIN_CURRENT_THREAD, part_ctx, 0, 0) && (u32)e->cpu.gpr[EMU_RAX] == 0);
    CHECK(!memcmp(e->cpu.ymmh, want.ymmh, sizeof(want.ymmh)));         // AVX restored
    CHECK(!memcmp(e->cpu.k, dirty.k, sizeof(dirty.k)));               // AVX-512 untouched
    CHECK(!memcmp(e->cpu.zmmh, dirty.zmmh, sizeof(dirty.zmmh)));
    CHECK(!memcmp(e->cpu.hi16, dirty.hi16, sizeof(dirty.hi16)));

    // 5. Exception delivery (KiUserExceptionDispatcher) + NtContinue round-trip preserving ymm / zmm / k!
    const u64 code_va = 0x50020000ull;
    CHECK(emu_mem_map(&e->mem, code_va, EMU_PAGE, EMU_PROT_RWX) == EMU_MEM_OK);
    const u8 ud2[2] = { 0x0F, 0x0B };
    emu_mem_poke(&e->mem, code_va, ud2, 2);
    st_fill_cpu(&want, &rng, 0xE7, 0x3F80);
    want.gs_base = teb_va;
    want.rip = code_va;
    want.gpr[EMU_RSP] = rsp0;
    want.gpr[EMU_RBX] = 0xDEADBEEFCAFEBABEull;
    e->cpu = want;
    EmuRunOpts ro = {};
    ro.until = b->ki_user_exception_dispatcher;
    ro.max_insns = 100;
    CHECK(emu_run(e, &ro) == EMU_STOP_UNTIL);
    const u64 exc_ctx = e->cpu.gpr[EMU_RSP];
    const u64 exc_ex = exc_ctx + WIN_CTX_SIZE;
    CHECK((exc_ctx & 63) == 0);
    CHECK(st_gv<u32>(e, exc_ctx + WIN_CTX_FLAGS) == (WIN_CONTEXT_FULL | WIN_CONTEXT_SEGMENTS | WIN_CONTEXT_XSTATE));
    CHECK(st_gv<u32>(e, exc_ctx + 0x4F0 + WIN_ER_CODE) == WIN_EXC_ILLEGAL_INSTRUCTION);
    CHECK(st_gv<u32>(e, exc_ex + 0x10) == 240 && st_gv<u32>(e, exc_ex + 0x14) == 1920);
    // Verify real ntdll!RtlLocateExtendedFeature locates all 4 extended components in our kernel exception frame!
    for (u32 i = 0; i < 4; ++i) {
        CHECK(st_call_guest(e, rtl_locate, exc_ctx - 0x200, exc_ex, feats[i], flen_va, 0));
        const u64 p = e->cpu.gpr[EMU_RAX];
        CHECKF(p != 0, "exception CONTEXT feature %u null", feats[i]);
        if (p) {
            u8 got[1024] = {};
            emu_mem_peek(&e->mem, p, got, feat_sizes[i]);
            CHECKF(!memcmp(got, feat_ptrs[i], feat_sizes[i]), "exception CONTEXT feature %u mismatch", feats[i]);
        }
    }
    // Clobber everything, then call NtContinue(exc_ctx, FALSE) -> must restore rip, rbx, rsp, xmm, ymmh, k, zmmh, hi16!
    emu_cpu_reset(&e->cpu);
    e->cpu.gs_base = teb_va;
    e->cpu.rip = nt_continue;
    e->cpu.gpr[EMU_RSP] = exc_ctx - 0x200;
    e->cpu.gpr[EMU_RCX] = exc_ctx;
    e->cpu.gpr[EMU_RDX] = 0;
    ro.until = code_va;
    ro.max_insns = 100;
    CHECK(emu_run(e, &ro) == EMU_STOP_UNTIL);
    CHECK(e->cpu.rip == code_va && e->cpu.gpr[EMU_RSP] == rsp0 && e->cpu.gpr[EMU_RBX] == want.gpr[EMU_RBX]);
    CHECKF(st_cpu_eq(want, e->cpu, 0xE7, why, sizeof(why)), "NtContinue exception round-trip: %s", why);

    // 6. xsetbv / xsaves / xrstors in Windows exception hook produce STATUS_ACCESS_VIOLATION at -1 (not PRIV_INSN).
    const char* const gp_ops[] = { "xsetbv", "db 0x0F, 0xC7, 0x2B", "db 0x0F, 0xC7, 0x1B" };
    for (u32 i = 0; i < ARRAY_COUNT(gp_ops); ++i) {
        u8 insn[16];
        char err[64];
        const u32 len = asm_one(ARCH_X64, code_va, gp_ops[i], insn, sizeof(insn), err, sizeof(err));
        CHECK(len > 0);
        emu_mem_poke(&e->mem, code_va, insn, len);
        e->cpu.rip = code_va;
        e->cpu.gpr[EMU_RSP] = rsp0;
        e->cpu.gpr[EMU_RBX] = scratch;
        ro.until = b->ki_user_exception_dispatcher;
        ro.max_insns = 100;
        CHECK(emu_run(e, &ro) == EMU_STOP_UNTIL);
        const u64 er_va = e->cpu.gpr[EMU_RSP] + 0x4F0;
        CHECKF(st_gv<u32>(e, er_va + WIN_ER_CODE) == WIN_EXC_ACCESS_VIOLATION &&
                   st_gv<u64>(e, er_va + WIN_ER_INFO + 8) == ~0ull,
               "win %s: code 0x%X info1 0x%llX", gp_ops[i], st_gv<u32>(e, er_va + WIN_ER_CODE),
               (unsigned long long)st_gv<u64>(e, er_va + WIN_ER_INFO + 8));
    }

    (void)ctx_ptr_va;
    st_win_close(&t);
}

// ---- 4. Lockstep XState capture and comparison (planted ymm / zmm / k differences) ----

namespace {

struct StLkPlant {
    u64 xcr0;
    u64 steps[4];           // ymm3, zmm5, zmm20, k2
    u32 expected;
};

void st_lk_tamper(Emu* e, u64 step, const u8*, void* user) {
    StLkPlant* p = (StLkPlant*)user;
    if (step < 1500) return;
    if ((p->xcr0 & EMU_XCR0_AVX) && p->steps[0] == ~0ull) {
        p->steps[0] = step;
        e->cpu.ymmh[3].q[1] ^= 0x123456789ABCDEF0ull;
    } else if ((p->xcr0 & EMU_XCR0_ZMM_HI256) && p->steps[0] != ~0ull && p->steps[1] == ~0ull && step > p->steps[0] + 10) {
        p->steps[1] = step;
        e->cpu.zmmh[5][24] ^= 0x5A;
    } else if ((p->xcr0 & EMU_XCR0_HI16_ZMM) && p->steps[1] != ~0ull && p->steps[2] == ~0ull && step > p->steps[1] + 10) {
        p->steps[2] = step;
        e->cpu.hi16[4].q[6] ^= 1ull << 33;      // zmm20 (hi16[20 - 16])
    } else if ((p->xcr0 & EMU_XCR0_OPMASK) && p->steps[2] != ~0ull && p->steps[3] == ~0ull && step > p->steps[2] + 10) {
        p->steps[3] = step;
        e->cpu.k[2] ^= 0xF00D;
    }
}

}  // namespace

TEST(test_emu_state_lockstep_xstate, "emu-state: lockstep captures and compares YMM / ZMM / k XState") {
    char path[512];
    fixture_path("emu_nocrt_x64.exe", path, sizeof(path));
    if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) {
        printf("  skipped: fixture emu_nocrt_x64.exe missing\n");
        return;
    }
    const u64 xcr0 = emu_xcr0_of(emu_test_host_model());
    if (!(xcr0 & EMU_XCR0_AVX)) {
        printf("  skipped: host lacks AVX XState\n");
        return;
    }

    // 1. Planted differences in ymmh, zmmh, hi16, and k must all be caught and reported.
    StLkPlant p = {};
    p.xcr0 = xcr0;
    for (u32 i = 0; i < 4; ++i) p.steps[i] = ~0ull;
    p.expected = (xcr0 & EMU_XCR0_AVX ? 1u : 0u) + (xcr0 & EMU_XCR0_ZMM_HI256 ? 1u : 0u) +
                 (xcr0 & EMU_XCR0_HI16_ZMM ? 1u : 0u) + (xcr0 & EMU_XCR0_OPMASK ? 1u : 0u);
    LkOpts o = {};
    o.exe = "emu_nocrt_x64.exe";
    o.max_steps = 4000;
    o.max_reports = 8;
    o.tamper = st_lk_tamper;
    o.tamper_user = &p;
    LkReport* r = lk_run(&o);
    CHECK(r && !r->error);
    if (r) {
        CHECKF(r->mismatched == p.expected && r->report_count == p.expected,
               "expected %u XState mismatches, got %llu (%u reports)", p.expected,
               (unsigned long long)r->mismatched, r->report_count);
        u32 ri = 0;
        if (xcr0 & EMU_XCR0_AVX && ri < r->report_count)
            CHECKF(strstr(r->reports[ri++].diff, "ymm3: ") != nullptr, "missing ymm3 diff");
        if (xcr0 & EMU_XCR0_ZMM_HI256 && ri < r->report_count)
            CHECKF(strstr(r->reports[ri++].diff, "zmm5: ") != nullptr, "missing zmm5 diff");
        if (xcr0 & EMU_XCR0_HI16_ZMM && ri < r->report_count)
            CHECKF(strstr(r->reports[ri++].diff, "zmm20: ") != nullptr, "missing zmm20 diff");
        if (xcr0 & EMU_XCR0_OPMASK && ri < r->report_count)
            CHECKF(strstr(r->reports[ri++].diff, "k2: ") != nullptr, "missing k2 diff");
        lk_report_free(r);
    }

    // 2. Native tracer lk_native_set / lk_native_get round-trips non-zero YMM / ZMM / k on a real debuggee thread.
    wchar_t wexe[512];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wexe, ARRAY_COUNT(wexe));
    LkNativeOpts no = {};
    no.exe = wexe;
    char err[256];
    LkNative* n = lk_native_start(&no, err, sizeof(err));
    CHECKF(n, "lk_native_start: %s", err);
    if (n) {
        EmuCpu c0, c1;
        CHECK(lk_native_get(n, &c0));
        c0.ymmh[4].q[0] = 0x1122334455667788ull;
        c0.ymmh[4].q[1] = 0x99AABBCCDDEEFF01ull;
        if (xcr0 & EMU_XCR0_OPMASK) c0.k[3] = 0xCAFEBABE12345678ull;
        if (xcr0 & EMU_XCR0_ZMM_HI256) c0.zmmh[7][16] = 0xA7;
        if (xcr0 & EMU_XCR0_HI16_ZMM) c0.hi16[9].q[7] = 0xFEDCBA9876543210ull;      // zmm25
        CHECK(lk_native_set(n, &c0) && lk_native_get(n, &c1));
        CHECK(c1.ymmh[4].q[0] == c0.ymmh[4].q[0] && c1.ymmh[4].q[1] == c0.ymmh[4].q[1]);
        if (xcr0 & EMU_XCR0_OPMASK) CHECK(c1.k[3] == c0.k[3]);
        if (xcr0 & EMU_XCR0_ZMM_HI256) CHECK(c1.zmmh[7][16] == c0.zmmh[7][16]);
        if (xcr0 & EMU_XCR0_HI16_ZMM) CHECK(c1.hi16[9].q[7] == c0.hi16[9].q[7]);
        lk_native_close(n);
    }
}
