// Extended dynamic-import, API-hashing, SysWhispers 1, NT loader, ordinal, table, and emulator-assisted tests.
#include "analysis/apihash.h"
#include "analysis/dynimport.h"
#include "analysis/dynimport_internal.h"
#include "arch/asm.h"
#include "test.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct ExtSym {
    const char* name;
    u64 va;
};

struct ExtResolveCtx {
    const ExtSym* syms;
    u32 count;
};

bool ext_resolve(void* user, const char* name, u64* out) {
    const ExtResolveCtx* c = (const ExtResolveCtx*)user;
    for (u32 i = 0; i < c->count; ++i)
        if (!strcmp(c->syms[i].name, name)) { *out = c->syms[i].va; return true; }
    return false;
}

Rva ext_put_ascii(u8* buf, u32* off, const char* s) {
    const Rva r = *off;
    const u32 n = (u32)strlen(s) + 1;
    memcpy(buf + r, s, n);
    *off = (r + n + 7u) & ~7u;
    return r;
}

Rva ext_put_wide(u8* buf, u32* off, const char* s) {
    const Rva r = *off;
    u32 p = r;
    for (; *s; ++s) { buf[p++] = (u8)*s; buf[p++] = 0; }
    buf[p++] = 0;
    buf[p++] = 0;
    *off = (p + 7u) & ~7u;
    return r;
}

Rva ext_put_xor_ascii(u8* buf, u32* off, const char* s, u8 key) {
    const Rva r = *off;
    const u32 n = (u32)strlen(s) + 1;
    for (u32 i = 0; i < n; ++i) buf[r + i] = (u8)((u8)s[i] ^ key);
    *off = (r + n + 7u) & ~7u;
    return r;
}

const DynImport* ext_find_dyn(const Analysis* a, u8 kind, const char* name) {
    for (u32 i = 0; i < a->dynimport_count; ++i) {
        const DynImport& d = a->dynimports[i];
        if (d.kind != kind) continue;
        if (kind == DI_MODULE) {
            if (d.lib && !_stricmp(d.lib, name)) return &d;
        } else if (d.name && !strcmp(d.name, name)) {
            return &d;
        }
    }
    return nullptr;
}

u32 ext_custom_hash(const char* s) {
    u32 h = 0x13572468u;
    for (; *s; ++s) {
        h = h * 0x27D4EB2Du;
        h ^= (u32)(u8)*s;
        h ^= 0x5A5A5A5Au;
    }
    return h;
}

}  // namespace

// ---- 1. New HashDB rows + Donut + CRC64 + an_nt_syscall_name ---------------------------------------------

TEST(test_dynimport_ext_apihash, "dynimport ext: new HashDB rows + Donut + CRC64") {
    const char* const new_algos[] = {
        "chrysalis", "d0nut", "danabot", "single_camper",
        "murmur2_lummas", "crc64", "crc64_iso", "crc64_jones",
    };
    u8 ids[ARRAY_COUNT(new_algos)] = {};
    for (u32 i = 0; i < ARRAY_COUNT(new_algos); ++i) {
        ids[i] = apihash_algo_find(new_algos[i]);
        CHECKF(ids[i] != 0, "missing HashDB algo: %s", new_algos[i]);
    }

    // CRC-64/XZ (ECMA-182 reflected) standard check value on "123456789".
    const u8 check_vec[] = "123456789";
    const u64 c64_ecma = apihash_bytes(ids[5], check_vec, 9, apihash_algo_seed(ids[5]));
    CHECKF(c64_ecma == 0x995DC9BBDF1939FAull, "crc64(\"123456789\") = 0x%016llX", (unsigned long long)c64_ecma);
    const u64 c64_iso = apihash_bytes(ids[6], check_vec, 9, apihash_algo_seed(ids[6]));
    const u64 c64_jones = apihash_bytes(ids[7], check_vec, 9, apihash_algo_seed(ids[7]));
    CHECK(c64_iso != 0 && c64_jones != 0 && c64_iso != c64_ecma && c64_jones != c64_ecma);

    // Donut helper: maru(api, iv) ^ maru(lower(dll), iv).
    const u64 iv = 0x1122334455667788ull;
    const u64 dh1 = apihash_donut("VirtualAlloc", "kernel32.dll", iv);
    const u64 dh2 = apihash_bytes(ids[1], (const u8*)"VirtualAlloc", 12, iv) ^
                    apihash_bytes(ids[1], (const u8*)"kernel32.dll", 12, iv);
    CHECKF(dh1 != 0 && dh1 == dh2, "apihash_donut mismatch: 0x%llX vs 0x%llX",
           (unsigned long long)dh1, (unsigned long long)dh2);
    CHECK(apihash_donut("VirtualAlloc", "kernel32.dll", iv ^ 1) != dh1);

    // Crack 3 well-known Win32 APIs through apihash_crack for each new family.
    static const char* const apis[] = { "VirtualAlloc", "LoadLibraryA", "GetProcAddress" };
    struct CrackCase {
        const char* algo;
        u64 seed;
        bool seeded;
        bool wide;
        u64 imm1, imm2;
        u64 rot, shl;
    };
    const CrackCase cases[] = {
        { "chrysalis",      0x1337C0DEu, true,  false, 0x85EBCA6Bu, 0xC2B2AE35u, 0, 0 },
        { "d0nut",          iv,          true,  true,  27,          0,           (1ull << 8) | (1ull << 29), 0 },
        { "danabot",        0,           false, false, 0x20,        0,           0, 1ull << 5 },
        { "single_camper",  0x9E3779B9u, true,  false, 0x5381,      0,           1ull << 13, 0 },
        { "murmur2_lummas", 0x595462D8u, true,  false, 0x5BD1E995u, 0,           0, 0 },
        { "crc64",          0,           false, true,  0xC96C5795D7870F42ull, 0, 0, 0 },
    };
    for (const auto& tc : cases) {
        const u8 id = apihash_algo_find(tc.algo);
        CHECK(id != 0);
        if (!id) continue;
        ApiHashFeatures feat = {};
        if (tc.imm1) apihash_features_add_imm(&feat, tc.imm1);
        if (tc.imm2) apihash_features_add_imm(&feat, tc.imm2);
        feat.rot = tc.rot;
        feat.shl = tc.shl;

        ApiHashCand cands[ARRAY_COUNT(apis)] = {};
        ApiHashResult res[ARRAY_COUNT(apis)] = {};
        for (u32 k = 0; k < ARRAY_COUNT(apis); ++k) {
            const u64 s = tc.seeded ? tc.seed : apihash_algo_seed(id);
            const u64 hv = apihash_bytes(id, (const u8*)apis[k], (u32)strlen(apis[k]), s);
            cands[k] = ApiHashCand{ hv, 1, true, tc.wide };
        }
        u64 rmask[2] = {};
        apihash_row_mask(&feat, rmask);
        ApiHashSeed sd = { tc.seed, 1, false, { rmask[0], rmask[1] } };
        const u32 n = apihash_crack(&feat, tc.seeded ? &sd : nullptr, tc.seeded ? 1 : 0, cands, ARRAY_COUNT(cands), res);
        CHECKF(n == ARRAY_COUNT(apis), "crack %s: got %u/%u", tc.algo, n, (u32)ARRAY_COUNT(apis));
        for (u32 k = 0; k < ARRAY_COUNT(apis); ++k)
            CHECKF(res[k].name && !strcmp(res[k].name, apis[k]), "crack %s[%u]: got %s (want %s)",
                   tc.algo, k, res[k].name ? res[k].name : "-", apis[k]);
    }

    // Local System32 ntdll SSN lookup sanity check (SSN 0 is always present on Windows).
    const char* ssn0 = an_nt_syscall_name(0);
    CHECKF(ssn0 && ssn0[0] == 'N' && ssn0[1] == 't', "an_nt_syscall_name(0) = %s", ssn0 ? ssn0 : "null");
}

// ---- 2. SysWhispers 1 per-build SSN chain ----------------------------------------------------------------

TEST(test_dynimport_ext_syswhispers1, "dynimport ext: SysWhispers 1 per-build SSN chain") {
    constexpr u64 BASE = 0x140000000ull;
    constexpr Rva TEXT_RVA = 0x1000, TEXT_SIZE = 0x1000;
    u8 img_buf[0x2000] = {};

    const char* code =
        "entry:\n"
        "  sub rsp, 0x28\n"
        "  call sw1_stub\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        "sw1_stub:\n"
        "  mov r10, rcx\n"
        "  mov rax, qword ptr gs:[0x60]\n"
        "  movzx ecx, word ptr [rax+0x120]\n"
        "  cmp ecx, 7600\n"
        "  jz b_7600\n"
        "  cmp ecx, 10240\n"
        "  jz b_10240\n"
        "  cmp ecx, 19041\n"
        "  jz b_19041\n"
        "  cmp ecx, 22621\n"
        "  jz b_22621\n"
        "  mov eax, 0xC0000002\n"
        "  ret\n"
        "b_7600:\n"
        "  mov eax, 0xA5\n"
        "  jmp do_sys\n"
        "b_10240:\n"
        "  mov eax, 0xB3\n"
        "  jmp do_sys\n"
        "b_19041:\n"
        "  mov eax, 0xC1\n"
        "  jmp do_sys\n"
        "b_22621:\n"
        "  mov eax, 0xC7\n"
        "do_sys:\n"
        "  db 0x0F, 0x05\n"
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
    CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_sw1.exe", err, sizeof(err), &lopts), "open: %s", err);
    if (!p.img.mem) return;
    p.img.format = FMT_PE;
    p.img.abi = ABI_WIN64;
    Segment* segs = arena_push_array<Segment>(&p.arena, 1);
    if (segs) {
        segs[0] = Segment{ TEXT_RVA, TEXT_SIZE, TEXT_RVA, TEXT_SIZE, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
        p.img.segs = segs;
        p.img.seg_count = 1;
    }
    Symbol* syms = arena_push_array<Symbol>(&p.arena, 1);
    if (syms) {
        syms[0] = Symbol{ TEXT_RVA, SYM_ENTRY, "entry", "entry" };
        p.syms = syms;
        p.sym_count = 1;
    }
    Analysis a = {};
    CHECK(analysis_run(&p, &a, nullptr));

    const DynImport* d = ext_find_dyn(&a, DI_HASH, "NtCreateThreadEx");
    CHECKF(d && (d->flags & DIF_SYSCALL) && d->lib && !_stricmp(d->lib, "ntdll.dll"),
           "sw1 NtCreateThreadEx: found=%d flags=0x%x lib=%s", d != nullptr, d ? d->flags : 0, d && d->lib ? d->lib : "-");
    bool stub_named = false;
    for (u32 f = 0; f < a.func_count; ++f)
        if (a.funcs[f].name && !strcmp(a.funcs[f].name, "NtCreateThreadEx")) stub_named = true;
    CHECK(stub_named);

    analysis_free(&a);
    program_close(&p);
}

// ---- 3. LdrLoadDll / LdrGetProcedureAddress / MmGetSystemRoutineAddress + RtlInit*String -----------------

TEST(test_dynimport_ext_nt_loaders, "dynimport ext: LdrLoadDll + LdrGetProcedureAddress + MmGetSystemRoutineAddress") {
    constexpr u64 BASE = 0x140000000ull;
    constexpr Rva TEXT_RVA = 0x1000, TEXT_SIZE = 0x1000;
    constexpr Rva RDATA_RVA = 0x2000, RDATA_SIZE = 0x1000;
    constexpr Rva DATA_RVA = 0x3000, DATA_SIZE = 0x1000;
    constexpr Rva IAT_LDR_LOAD = RDATA_RVA + 0x00;
    constexpr Rva IAT_LDR_GETPROC = RDATA_RVA + 0x08;
    constexpr Rva IAT_MM_GETPROC = RDATA_RVA + 0x10;
    constexpr Rva IAT_RTL_INIT_W = RDATA_RVA + 0x18;
    constexpr Rva IAT_RTL_INIT_A = RDATA_RVA + 0x20;
    constexpr Rva G_HMOD = DATA_RVA + 0x00;
    constexpr Rva G_PROC1 = DATA_RVA + 0x08;
    constexpr Rva G_PROC2 = DATA_RVA + 0x10;

    u8 img_buf[0x4000] = {};
    u32 roff = RDATA_RVA + 0x80;
    const Rva r_w_ntdll = ext_put_wide(img_buf, &roff, "ntdll.dll");
    const Rva r_a_ntclose = ext_put_ascii(img_buf, &roff, "NtClose");
    const Rva r_w_mm_name = ext_put_wide(img_buf, &roff, "PsLookupProcessByProcessId");
    // Static UNICODE_STRING in .rdata: { Length, MaximumLength, pad, Buffer }
    const Rva r_static_ustr = roff;
    const u16 mm_len = (u16)(strlen("PsLookupProcessByProcessId") * 2);
    const u16 mm_max = (u16)(mm_len + 2);
    const u64 mm_buf_va = BASE + r_w_mm_name;
    memcpy(img_buf + r_static_ustr + 0, &mm_len, 2);
    memcpy(img_buf + r_static_ustr + 2, &mm_max, 2);
    memcpy(img_buf + r_static_ustr + 8, &mm_buf_va, 8);
    roff += 16;

    const ExtSym syms_asm[] = {
        { "__imp_LdrLoadDll", BASE + IAT_LDR_LOAD },
        { "__imp_LdrGetProcedureAddress", BASE + IAT_LDR_GETPROC },
        { "__imp_MmGetSystemRoutineAddress", BASE + IAT_MM_GETPROC },
        { "__imp_RtlInitUnicodeString", BASE + IAT_RTL_INIT_W },
        { "__imp_RtlInitAnsiString", BASE + IAT_RTL_INIT_A },
        { "w_ntdll", BASE + r_w_ntdll },
        { "a_ntclose", BASE + r_a_ntclose },
        { "ustr_mm", BASE + r_static_ustr },
        { "g_hmod", BASE + G_HMOD },
        { "g_proc1", BASE + G_PROC1 },
        { "g_proc2", BASE + G_PROC2 },
    };
    ExtResolveCtx rctx = { syms_asm, ARRAY_COUNT(syms_asm) };

    const char* code =
        "entry:\n"
        "  sub rsp, 0x68\n"
        // Stack UNICODE_STRING at [rsp+0x20] via RtlInitUnicodeString(&us, L"ntdll.dll")
        "  lea rcx, [rsp+0x20]\n"
        "  lea rdx, [w_ntdll]\n"
        "  call qword ptr [__imp_RtlInitUnicodeString]\n"
        // LdrLoadDll(NULL, NULL, &us, &g_hmod)
        "  xor ecx, ecx\n"
        "  xor edx, edx\n"
        "  lea r8, [rsp+0x20]\n"
        "  lea r9, [g_hmod]\n"
        "  call qword ptr [__imp_LdrLoadDll]\n"
        // Stack ANSI_STRING at [rsp+0x30] via RtlInitAnsiString(&as, "NtClose")
        "  lea rcx, [rsp+0x30]\n"
        "  lea rdx, [a_ntclose]\n"
        "  call qword ptr [__imp_RtlInitAnsiString]\n"
        // LdrGetProcedureAddress(g_hmod, &as, 0, &g_proc1)
        "  mov rcx, qword ptr [g_hmod]\n"
        "  lea rdx, [rsp+0x30]\n"
        "  xor r8d, r8d\n"
        "  lea r9, [g_proc1]\n"
        "  call qword ptr [__imp_LdrGetProcedureAddress]\n"
        // MmGetSystemRoutineAddress(&ustr_mm) -> g_proc2
        "  lea rcx, [ustr_mm]\n"
        "  call qword ptr [__imp_MmGetSystemRoutineAddress]\n"
        "  mov qword ptr [g_proc2], rax\n"
        "  add rsp, 0x68\n"
        "  ret\n";

    AsmOpts aopts = {};
    aopts.arch = ARCH_X64;
    aopts.va = BASE + TEXT_RVA;
    aopts.resolve = ext_resolve;
    aopts.user = &rctx;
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
    CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_ntldr.sys", err, sizeof(err), &lopts), "open: %s", err);
    if (!p.img.mem) return;
    p.img.format = FMT_PE;
    p.img.abi = ABI_WIN64;
    Segment* segs = arena_push_array<Segment>(&p.arena, 3);
    if (segs) {
        segs[0] = Segment{ TEXT_RVA, TEXT_SIZE, TEXT_RVA, TEXT_SIZE, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
        segs[1] = Segment{ RDATA_RVA, RDATA_SIZE, RDATA_RVA, RDATA_SIZE, SEG_READ | SEG_IDATA, ".rdata", nullptr };
        segs[2] = Segment{ DATA_RVA, DATA_SIZE, DATA_RVA, DATA_SIZE, SEG_READ | SEG_WRITE | SEG_IDATA, ".data", nullptr };
        p.img.segs = segs;
        p.img.seg_count = 3;
    }
    Symbol* syms = arena_push_array<Symbol>(&p.arena, 6);
    if (syms) {
        syms[0] = Symbol{ TEXT_RVA, SYM_ENTRY, "entry", "entry" };
        syms[1] = Symbol{ IAT_LDR_LOAD, SYM_IMPORT, "LdrLoadDll", "LdrLoadDll" };
        syms[2] = Symbol{ IAT_LDR_GETPROC, SYM_IMPORT, "LdrGetProcedureAddress", "LdrGetProcedureAddress" };
        syms[3] = Symbol{ IAT_MM_GETPROC, SYM_IMPORT, "MmGetSystemRoutineAddress", "MmGetSystemRoutineAddress" };
        syms[4] = Symbol{ IAT_RTL_INIT_W, SYM_IMPORT, "RtlInitUnicodeString", "RtlInitUnicodeString" };
        syms[5] = Symbol{ IAT_RTL_INIT_A, SYM_IMPORT, "RtlInitAnsiString", "RtlInitAnsiString" };
        p.syms = syms;
        p.sym_count = 6;
    }
    Analysis a = {};
    CHECK(analysis_run(&p, &a, nullptr));

    const DynImport* dm = ext_find_dyn(&a, DI_MODULE, "ntdll.dll");
    CHECKF(dm && dm->slot == G_HMOD, "LdrLoadDll: found=%d slot=0x%X", dm != nullptr, dm ? dm->slot : 0);
    const DynImport* dp1 = ext_find_dyn(&a, DI_PROC, "NtClose");
    CHECKF(dp1 && dp1->lib && !_stricmp(dp1->lib, "ntdll.dll") && dp1->slot == G_PROC1,
           "LdrGetProcedureAddress: found=%d lib=%s slot=0x%X",
           dp1 != nullptr, dp1 && dp1->lib ? dp1->lib : "-", dp1 ? dp1->slot : 0);
    const DynImport* dp2 = ext_find_dyn(&a, DI_PROC, "PsLookupProcessByProcessId");
    CHECKF(dp2 && dp2->lib && !_stricmp(dp2->lib, "ntoskrnl.exe") && dp2->slot == G_PROC2,
           "MmGetSystemRoutineAddress: found=%d lib=%s slot=0x%X",
           dp2 != nullptr, dp2 && dp2->lib ? dp2->lib : "-", dp2 ? dp2->slot : 0);

    analysis_free(&a);
    program_close(&p);
}

// ---- 4. Ordinal GetProcAddress + an_dynimport_call_name + *LoadModule handle join ------------------------

TEST(test_dynimport_ext_ordinal_and_loadmodule, "dynimport ext: ordinal naming + *LoadModule handle join") {
    constexpr u64 BASE = 0x140000000ull;
    constexpr Rva TEXT_RVA = 0x1000, TEXT_SIZE = 0x1000;
    constexpr Rva RDATA_RVA = 0x2000, RDATA_SIZE = 0x1000;
    constexpr Rva DATA_RVA = 0x3000, DATA_SIZE = 0x1000;
    constexpr Rva IAT_LOADLIB_A = RDATA_RVA + 0x00;
    constexpr Rva IAT_GETPROC = RDATA_RVA + 0x08;
    constexpr Rva IAT_FINDMOD = RDATA_RVA + 0x10;
    constexpr Rva IAT_LOADMOD = RDATA_RVA + 0x18;
    constexpr Rva G_ORD_SLOT = DATA_RVA + 0x00;

    u8 img_buf[0x4000] = {};
    u32 roff = RDATA_RVA + 0x80;
    const Rva r_ws2 = ext_put_ascii(img_buf, &roff, "ws2_32.dll");
    const Rva r_eng = ext_put_ascii(img_buf, &roff, "engine2");
    const Rva r_ci = ext_put_ascii(img_buf, &roff, "CreateInterface");

    const ExtSym syms_asm[] = {
        { "__imp_LoadLibraryA", BASE + IAT_LOADLIB_A },
        { "__imp_GetProcAddress", BASE + IAT_GETPROC },
        { "__imp_Plat_FindModuleByName", BASE + IAT_FINDMOD },
        { "__imp_Plat_LoadModule", BASE + IAT_LOADMOD },
        { "s_ws2", BASE + r_ws2 },
        { "s_eng", BASE + r_eng },
        { "s_ci", BASE + r_ci },
        { "g_ord_slot", BASE + G_ORD_SLOT },
    };
    ExtResolveCtx rctx = { syms_asm, ARRAY_COUNT(syms_asm) };

    const char* code =
        "entry:\n"
        "  sub rsp, 0x28\n"
        "  call fn_ordinal\n"
        "  call fn_loadmod_join\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        "fn_ordinal:\n"
        "  sub rsp, 0x28\n"
        "  lea rcx, [s_ws2]\n"
        "  call qword ptr [__imp_LoadLibraryA]\n"
        "  mov rcx, rax\n"
        "  mov edx, 42\n"
        "  call qword ptr [__imp_GetProcAddress]\n"
        "  mov qword ptr [g_ord_slot], rax\n"
        "  call rax\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        "fn_loadmod_join:\n"
        "  sub rsp, 0x28\n"
        "  lea rcx, [s_eng]\n"
        "  call qword ptr [__imp_Plat_FindModuleByName]\n"
        "  test rax, rax\n"
        "  jnz have_eng\n"
        "  lea rcx, [s_eng]\n"
        "  call qword ptr [__imp_Plat_LoadModule]\n"
        "have_eng:\n"
        "  mov rcx, rax\n"
        "  lea rdx, [s_ci]\n"
        "  call qword ptr [__imp_GetProcAddress]\n"
        "  add rsp, 0x28\n"
        "  ret\n";

    AsmOpts aopts = {};
    aopts.arch = ARCH_X64;
    aopts.va = BASE + TEXT_RVA;
    aopts.resolve = ext_resolve;
    aopts.user = &rctx;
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
    CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_ord.exe", err, sizeof(err), &lopts), "open: %s", err);
    if (!p.img.mem) return;
    p.img.format = FMT_PE;
    p.img.abi = ABI_WIN64;
    Segment* segs = arena_push_array<Segment>(&p.arena, 3);
    if (segs) {
        segs[0] = Segment{ TEXT_RVA, TEXT_SIZE, TEXT_RVA, TEXT_SIZE, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
        segs[1] = Segment{ RDATA_RVA, RDATA_SIZE, RDATA_RVA, RDATA_SIZE, SEG_READ | SEG_IDATA, ".rdata", nullptr };
        segs[2] = Segment{ DATA_RVA, DATA_SIZE, DATA_RVA, DATA_SIZE, SEG_READ | SEG_WRITE | SEG_IDATA, ".data", nullptr };
        p.img.segs = segs;
        p.img.seg_count = 3;
    }
    Symbol* syms = arena_push_array<Symbol>(&p.arena, 5);
    if (syms) {
        syms[0] = Symbol{ TEXT_RVA, SYM_ENTRY, "entry", "entry" };
        syms[1] = Symbol{ IAT_LOADLIB_A, SYM_IMPORT, "LoadLibraryA", "LoadLibraryA" };
        syms[2] = Symbol{ IAT_GETPROC, SYM_IMPORT, "GetProcAddress", "GetProcAddress" };
        syms[3] = Symbol{ IAT_FINDMOD, SYM_IMPORT, "Plat_FindModuleByName", "Plat_FindModuleByName" };
        syms[4] = Symbol{ IAT_LOADMOD, SYM_IMPORT, "Plat_LoadModule", "Plat_LoadModule" };
        p.syms = syms;
        p.sym_count = 5;
    }
    Analysis a = {};
    CHECK(analysis_run(&p, &a, nullptr));

    // Ordinal query via an_dynimport_slot & an_dynimport_use + an_dynimport_call_name.
    const DynImport* dslot = an_dynimport_slot(&a, G_ORD_SLOT);
    CHECKF(dslot && (dslot->flags & DIF_ORDINAL) && dslot->ordinal == 42,
           "ordinal slot: found=%d ord=%u", dslot != nullptr, dslot ? dslot->ordinal : 0);
    if (dslot) {
        CHECK(dslot->use != RVA_NONE);
        const DynImport* duse = an_dynimport_use(&a, dslot->use);
        CHECKF(duse && (duse->flags & DIF_ORDINAL) && duse->ordinal == 42, "ordinal use lookup failed");
        char cbuf[64];
        const char* cn = an_dynimport_call_name(dslot, cbuf, sizeof(cbuf));
        CHECKF(cn && !strcmp(cn, "ws2_32_ord_42"), "call_name = %s (want ws2_32_ord_42)", cn ? cn : "null");
    }
    DynImport ord_nolib = {};
    ord_nolib.flags = DIF_ORDINAL;
    ord_nolib.ordinal = 7;
    char cbuf2[64];
    CHECKF(!strcmp(an_dynimport_call_name(&ord_nolib, cbuf2, sizeof(cbuf2)), "ord_7"), "nolib call_name = %s", cbuf2);

    // *LoadModule / *FindModule handle join.
    const DynImport* dci = ext_find_dyn(&a, DI_PROC, "CreateInterface");
    CHECKF(dci && dci->lib && !_stricmp(dci->lib, "engine2"),
           "LoadModule join: found=%d lib=%s", dci != nullptr, dci && dci->lib ? dci->lib : "-");

    analysis_free(&a);
    program_close(&p);
}

// ---- 5. Loop-walked name table + Donut data-only instance ------------------------------------------------

TEST(test_dynimport_ext_tables_and_donut, "dynimport ext: loop name table + Donut data-only hashes") {
    constexpr u64 BASE = 0x140000000ull;
    constexpr Rva TEXT_RVA = 0x1000, TEXT_SIZE = 0x1000;
    constexpr Rva RDATA_RVA = 0x2000, RDATA_SIZE = 0x1000;
    constexpr Rva DATA_RVA = 0x3000, DATA_SIZE = 0x1000;
    constexpr Rva IAT_LOADLIB_A = RDATA_RVA + 0x00;
    constexpr Rva IAT_GETPROC = RDATA_RVA + 0x08;
    constexpr Rva G_FN_TBL = DATA_RVA + 0x00;

    u8 img_buf[0x4000] = {};
    u32 roff = RDATA_RVA + 0x80;
    const Rva r_k32 = ext_put_ascii(img_buf, &roff, "kernel32.dll");
    const Rva r_n0 = ext_put_ascii(img_buf, &roff, "VirtualAlloc");
    const Rva r_n1 = ext_put_ascii(img_buf, &roff, "VirtualFree");
    const Rva r_n2 = ext_put_ascii(img_buf, &roff, "VirtualProtect");

    // Name pointer table in .rdata (3 entries + NULL terminator).
    const Rva r_name_tbl = roff;
    const u64 nptrs[4] = { BASE + r_n0, BASE + r_n1, BASE + r_n2, 0 };
    memcpy(img_buf + r_name_tbl, nptrs, sizeof(nptrs));
    roff += sizeof(nptrs);

    // Donut data-only instance in .rdata: 64-bit IV followed immediately by 4 Maru API^DLL hashes.
    roff = (roff + 15u) & ~15u;
    const Rva r_donut = roff;
    const u64 donut_iv = 0x9876543210FEDCBAull;
    const u64 donut_vals[5] = {
        donut_iv,
        apihash_donut("LoadLibraryA", "kernel32.dll", donut_iv),
        apihash_donut("GetProcAddress", "kernel32.dll", donut_iv),
        apihash_donut("VirtualAlloc", "kernel32.dll", donut_iv),
        apihash_donut("NtAllocateVirtualMemory", "ntdll.dll", donut_iv),
    };
    memcpy(img_buf + r_donut, donut_vals, sizeof(donut_vals));

    const ExtSym syms_asm[] = {
        { "__imp_LoadLibraryA", BASE + IAT_LOADLIB_A },
        { "__imp_GetProcAddress", BASE + IAT_GETPROC },
        { "s_k32", BASE + r_k32 },
        { "name_tbl", BASE + r_name_tbl },
        { "fn_tbl", BASE + G_FN_TBL },
    };
    ExtResolveCtx rctx = { syms_asm, ARRAY_COUNT(syms_asm) };

    const char* code =
        "entry:\n"
        "  push rbx\n"
        "  push rsi\n"
        "  push rdi\n"
        "  push r12\n"
        "  sub rsp, 0x28\n"
        "  lea rcx, [s_k32]\n"
        "  call qword ptr [__imp_LoadLibraryA]\n"
        "  mov r12, rax\n"
        "  lea rsi, [name_tbl]\n"
        "  lea rdi, [fn_tbl]\n"
        "  xor ebx, ebx\n"
        "loop_top:\n"
        "  mov rdx, qword ptr [rsi+rbx*8]\n"
        "  test rdx, rdx\n"
        "  jz loop_done\n"
        "  mov rcx, r12\n"
        "  call qword ptr [__imp_GetProcAddress]\n"
        "  mov qword ptr [rdi+rbx*8], rax\n"
        "  inc rbx\n"
        "  cmp rbx, 3\n"
        "  jb loop_top\n"
        "loop_done:\n"
        "  add rsp, 0x28\n"
        "  pop r12\n"
        "  pop rdi\n"
        "  pop rsi\n"
        "  pop rbx\n"
        "  ret\n";

    AsmOpts aopts = {};
    aopts.arch = ARCH_X64;
    aopts.va = BASE + TEXT_RVA;
    aopts.resolve = ext_resolve;
    aopts.user = &rctx;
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
    CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_tbl_donut.exe", err, sizeof(err), &lopts), "open: %s", err);
    if (!p.img.mem) return;
    p.img.format = FMT_PE;
    p.img.abi = ABI_WIN64;
    Segment* segs = arena_push_array<Segment>(&p.arena, 3);
    if (segs) {
        segs[0] = Segment{ TEXT_RVA, TEXT_SIZE, TEXT_RVA, TEXT_SIZE, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
        segs[1] = Segment{ RDATA_RVA, RDATA_SIZE, RDATA_RVA, RDATA_SIZE, SEG_READ | SEG_IDATA, ".rdata", nullptr };
        segs[2] = Segment{ DATA_RVA, DATA_SIZE, DATA_RVA, DATA_SIZE, SEG_READ | SEG_WRITE | SEG_IDATA, ".data", nullptr };
        p.img.segs = segs;
        p.img.seg_count = 3;
    }
    Symbol* syms = arena_push_array<Symbol>(&p.arena, 3);
    if (syms) {
        syms[0] = Symbol{ TEXT_RVA, SYM_ENTRY, "entry", "entry" };
        syms[1] = Symbol{ IAT_LOADLIB_A, SYM_IMPORT, "LoadLibraryA", "LoadLibraryA" };
        syms[2] = Symbol{ IAT_GETPROC, SYM_IMPORT, "GetProcAddress", "GetProcAddress" };
        p.syms = syms;
        p.sym_count = 3;
    }
    Analysis a = {};
    CHECK(analysis_run(&p, &a, nullptr));

    // Loop-walked name table entries + parallel pointer-table slots.
    const char* const tbl_names[] = { "VirtualAlloc", "VirtualFree", "VirtualProtect" };
    for (u32 k = 0; k < ARRAY_COUNT(tbl_names); ++k) {
        const DynImport* d = an_dynimport_slot(&a, G_FN_TBL + k * 8);
        CHECKF(d && d->kind == DI_PROC && d->name && !strcmp(d->name, tbl_names[k]) && (d->flags & DIF_TABLE),
               "table[%u]: found=%d name=%s flags=0x%x", k, d != nullptr, d && d->name ? d->name : "-", d ? d->flags : 0);
    }

    // Donut data-only hashes cracked in .rdata.
    const DynImport* dh = ext_find_dyn(&a, DI_HASH, "NtAllocateVirtualMemory");
    CHECKF(dh && dh->lib && !_stricmp(dh->lib, "ntdll.dll") && dh->algo == apihash_algo_find("d0nut"),
           "donut NtAllocateVirtualMemory: found=%d algo=%u", dh != nullptr, dh ? dh->algo : 0);

    analysis_free(&a);
    program_close(&p);
}

// ---- 6. Emulator-assisted XOR-decrypted / stack-built import names ---------------------------------------

TEST(test_dynimport_ext_emu_xorstr, "dynimport ext: emu XOR-decrypted import strings") {
    constexpr u64 BASE = 0x140000000ull;
    constexpr Rva TEXT_RVA = 0x1000, TEXT_SIZE = 0x1000;
    constexpr Rva RDATA_RVA = 0x2000, RDATA_SIZE = 0x1000;
    constexpr Rva DATA_RVA = 0x3000, DATA_SIZE = 0x1000;
    constexpr Rva IAT_LOADLIB_A = RDATA_RVA + 0x00;
    constexpr Rva IAT_GETPROC = RDATA_RVA + 0x08;
    constexpr Rva G_VA_SLOT = DATA_RVA + 0x00;

    u8 img_buf[0x4000] = {};
    u32 roff = RDATA_RVA + 0x80;
    const Rva r_enc_dll = ext_put_xor_ascii(img_buf, &roff, "kernel32.dll", 0x5A);
    const Rva r_enc_api = ext_put_xor_ascii(img_buf, &roff, "VirtualAlloc", 0x37);

    const ExtSym syms_asm[] = {
        { "__imp_LoadLibraryA", BASE + IAT_LOADLIB_A },
        { "__imp_GetProcAddress", BASE + IAT_GETPROC },
        { "enc_dll", BASE + r_enc_dll },
        { "enc_api", BASE + r_enc_api },
        { "g_va_slot", BASE + G_VA_SLOT },
    };
    ExtResolveCtx rctx = { syms_asm, ARRAY_COUNT(syms_asm) };

    const char* code =
        "entry:\n"
        "  push rbx\n"
        "  push rsi\n"
        "  push rdi\n"
        "  sub rsp, 0x80\n"
        // Decrypt "kernel32.dll\0" (13 bytes) with key 0x5A into [rsp+0x30]
        "  lea rsi, [enc_dll]\n"
        "  lea rdi, [rsp+0x30]\n"
        "  xor ecx, ecx\n"
        "dec_dll:\n"
        "  mov al, byte ptr [rsi+rcx]\n"
        "  xor al, 0x5A\n"
        "  mov byte ptr [rdi+rcx], al\n"
        "  inc ecx\n"
        "  cmp ecx, 13\n"
        "  jb dec_dll\n"
        "  lea rcx, [rsp+0x30]\n"
        "  call qword ptr [__imp_LoadLibraryA]\n"
        "  mov rbx, rax\n"
        // Decrypt "VirtualAlloc\0" (13 bytes) with key 0x37 into [rsp+0x50]
        "  lea rsi, [enc_api]\n"
        "  lea rdi, [rsp+0x50]\n"
        "  xor ecx, ecx\n"
        "dec_api:\n"
        "  mov al, byte ptr [rsi+rcx]\n"
        "  xor al, 0x37\n"
        "  mov byte ptr [rdi+rcx], al\n"
        "  inc ecx\n"
        "  cmp ecx, 13\n"
        "  jb dec_api\n"
        "  mov rcx, rbx\n"
        "  lea rdx, [rsp+0x50]\n"
        "  call qword ptr [__imp_GetProcAddress]\n"
        "  mov qword ptr [g_va_slot], rax\n"
        "  add rsp, 0x80\n"
        "  pop rdi\n"
        "  pop rsi\n"
        "  pop rbx\n"
        "  ret\n";

    AsmOpts aopts = {};
    aopts.arch = ARCH_X64;
    aopts.va = BASE + TEXT_RVA;
    aopts.resolve = ext_resolve;
    aopts.user = &rctx;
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
    CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_xorstr.exe", err, sizeof(err), &lopts), "open: %s", err);
    if (!p.img.mem) return;
    p.img.format = FMT_PE;
    p.img.abi = ABI_WIN64;
    Segment* segs = arena_push_array<Segment>(&p.arena, 3);
    if (segs) {
        segs[0] = Segment{ TEXT_RVA, TEXT_SIZE, TEXT_RVA, TEXT_SIZE, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
        segs[1] = Segment{ RDATA_RVA, RDATA_SIZE, RDATA_RVA, RDATA_SIZE, SEG_READ | SEG_IDATA, ".rdata", nullptr };
        segs[2] = Segment{ DATA_RVA, DATA_SIZE, DATA_RVA, DATA_SIZE, SEG_READ | SEG_WRITE | SEG_IDATA, ".data", nullptr };
        p.img.segs = segs;
        p.img.seg_count = 3;
    }
    Import* imps = arena_push_array<Import>(&p.arena, 2);
    if (imps) {
        imps[0] = Import{ IAT_LOADLIB_A, "kernel32.dll", "LoadLibraryA", 0, 0, 0, nullptr, nullptr };
        imps[1] = Import{ IAT_GETPROC, "kernel32.dll", "GetProcAddress", 0, 0, 0, nullptr, nullptr };
        p.img.imports = imps;
        p.img.import_count = 2;
    }
    Symbol* syms = arena_push_array<Symbol>(&p.arena, 3);
    if (syms) {
        syms[0] = Symbol{ TEXT_RVA, SYM_ENTRY, "entry", "entry" };
        syms[1] = Symbol{ IAT_LOADLIB_A, SYM_IMPORT, "LoadLibraryA", "LoadLibraryA" };
        syms[2] = Symbol{ IAT_GETPROC, SYM_IMPORT, "GetProcAddress", "GetProcAddress" };
        p.syms = syms;
        p.sym_count = 3;
    }
    Analysis a = {};
    CHECK(analysis_run(&p, &a, nullptr));

    const DynImport* dm = ext_find_dyn(&a, DI_MODULE, "kernel32.dll");
    CHECKF(dm != nullptr, "emu xorstr: failed to recover LoadLibraryA(\"kernel32.dll\")");
    const DynImport* dp = ext_find_dyn(&a, DI_PROC, "VirtualAlloc");
    CHECKF(dp && dp->lib && !_stricmp(dp->lib, "kernel32.dll") && dp->slot == G_VA_SLOT,
           "emu xorstr VirtualAlloc: found=%d lib=%s slot=0x%X",
           dp != nullptr, dp && dp->lib ? dp->lib : "-", dp ? dp->slot : 0);

    analysis_free(&a);
    program_close(&p);
}

// ---- 7. Emulator-assisted unknown custom API-hash resolution ---------------------------------------------

TEST(test_dynimport_ext_emu_custom_hash, "dynimport ext: emu custom unknown API hash") {
    constexpr u64 BASE = 0x140000000ull;
    constexpr Rva TEXT_RVA = 0x1000, TEXT_SIZE = 0x1000;
    constexpr Rva DATA_RVA = 0x2000, DATA_SIZE = 0x1000;
    constexpr Rva G_HASH_SLOT = DATA_RVA + 0x00;

    u8 img_buf[0x3000] = {};
    const u32 want_hash = ext_custom_hash("LdrLoadDll");

    const ExtSym syms_asm[] = {
        { "g_hash_slot", BASE + G_HASH_SLOT },
    };
    ExtResolveCtx rctx = { syms_asm, ARRAY_COUNT(syms_asm) };

    char code[2048];
    snprintf(code, sizeof(code),
        "entry:\n"
        "  sub rsp, 0x28\n"
        "  mov ecx, 0x%08X\n"
        "  call resolve_custom\n"
        "  mov qword ptr [g_hash_slot], rax\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // Real x64 PEB + EAT walker using a custom hash NOT in HashDB:
        //   h = 0x13572468; for (c : name) h = (h * 0x27D4EB2D) ^ c ^ 0x5A5A5A5A;
        "resolve_custom:\n"
        "  push rbx\n"
        "  push rsi\n"
        "  push rdi\n"
        "  push r12\n"
        "  push r13\n"
        "  mov r12d, ecx\n"
        "  mov rax, qword ptr gs:[0x60]\n"
        "  mov rax, qword ptr [rax+0x18]\n"
        "  lea r13, [rax+0x30]\n"              // &PEB_LDR_DATA.InInitializationOrderModuleList
        "  mov rbx, qword ptr [r13]\n"         // first entry (ntdll, then kernel32, ...)
        "mod_loop:\n"
        "  cmp rbx, r13\n"
        "  jz not_found\n"
        "  mov r8, qword ptr [rbx+0x10]\n"     // DllBase (entry+0x30 - 0x20 = +0x10)
        "  test r8, r8\n"
        "  jz next_mod\n"
        "  cmp word ptr [r8], 0x5A4D\n"
        "  jnz next_mod\n"
        "  mov eax, dword ptr [r8+0x3C]\n"     // e_lfanew
        "  mov eax, dword ptr [r8+rax+0x88]\n" // ExportDirectory RVA
        "  test eax, eax\n"
        "  jz next_mod\n"
        "  lea r9, [r8+rax]\n"                 // IMAGE_EXPORT_DIRECTORY
        "  mov r10d, dword ptr [r9+0x18]\n"    // NumberOfNames
        "  mov eax, dword ptr [r9+0x20]\n"     // AddressOfNames
        "  lea r11, [r8+rax]\n"
        "  xor edi, edi\n"
        "name_loop:\n"
        "  cmp edi, r10d\n"
        "  jae next_mod\n"
        "  mov eax, dword ptr [r11+rdi*4]\n"
        "  lea rsi, [r8+rax]\n"
        "  mov eax, 0x13572468\n"
        "hash_loop:\n"
        "  movzx edx, byte ptr [rsi]\n"
        "  test dl, dl\n"
        "  jz hash_done\n"
        "  imul eax, eax, 0x27D4EB2D\n"
        "  xor eax, edx\n"
        "  xor eax, 0x5A5A5A5A\n"
        "  inc rsi\n"
        "  jmp hash_loop\n"
        "hash_done:\n"
        "  cmp eax, r12d\n"
        "  jz found_api\n"
        "  inc edi\n"
        "  jmp name_loop\n"
        "next_mod:\n"
        "  mov rbx, qword ptr [rbx]\n"
        "  jmp mod_loop\n"
        "found_api:\n"
        "  mov eax, dword ptr [r9+0x24]\n"     // AddressOfNameOrdinals
        "  lea rsi, [r8+rax]\n"
        "  movzx edi, word ptr [rsi+rdi*2]\n"
        "  mov eax, dword ptr [r9+0x1C]\n"     // AddressOfFunctions
        "  lea rsi, [r8+rax]\n"
        "  mov eax, dword ptr [rsi+rdi*4]\n"
        "  lea rax, [r8+rax]\n"
        "  jmp epilogue\n"
        "not_found:\n"
        "  xor eax, eax\n"
        "epilogue:\n"
        "  pop r13\n"
        "  pop r12\n"
        "  pop rdi\n"
        "  pop rsi\n"
        "  pop rbx\n"
        "  ret\n",
        want_hash);

    AsmOpts aopts = {};
    aopts.arch = ARCH_X64;
    aopts.va = BASE + TEXT_RVA;
    aopts.resolve = ext_resolve;
    aopts.user = &rctx;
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
    CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_custom_hash.exe", err, sizeof(err), &lopts), "open: %s", err);
    if (!p.img.mem) return;
    p.img.format = FMT_PE;
    p.img.abi = ABI_WIN64;
    Segment* segs = arena_push_array<Segment>(&p.arena, 2);
    if (segs) {
        segs[0] = Segment{ TEXT_RVA, TEXT_SIZE, TEXT_RVA, TEXT_SIZE, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
        segs[1] = Segment{ DATA_RVA, DATA_SIZE, DATA_RVA, DATA_SIZE, SEG_READ | SEG_WRITE | SEG_IDATA, ".data", nullptr };
        p.img.segs = segs;
        p.img.seg_count = 2;
    }
    Symbol* syms = arena_push_array<Symbol>(&p.arena, 1);
    if (syms) {
        syms[0] = Symbol{ TEXT_RVA, SYM_ENTRY, "entry", "entry" };
        p.syms = syms;
        p.sym_count = 1;
    }
    Analysis a = {};
    CHECK(analysis_run(&p, &a, nullptr));

    const DynImport* d = ext_find_dyn(&a, DI_HASH, "LdrLoadDll");
    CHECKF(d && d->lib && !_stricmp(d->lib, "ntdll.dll") && d->slot == G_HASH_SLOT,
           "emu custom hash LdrLoadDll: found=%d lib=%s slot=0x%X",
           d != nullptr, d && d->lib ? d->lib : "-", d ? d->slot : 0);

    analysis_free(&a);
    program_close(&p);
}
