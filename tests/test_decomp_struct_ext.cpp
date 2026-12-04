// Extended decompiler structuring, EH, type/signature, expression, ordinal dynamic-import, and role-naming tests.
#include "test.h"
#include "arch/asm.h"
#include "analysis/dynimport.h"
#include "decomp/decomp.h"
#include <stdio.h>
#include <string.h>

namespace {

bool se_has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

// Assemble `code` into a synthetic PE image in memory, run analysis, and collect the call targets in `entry` in order.
struct SynthImg {
    u8 buf[0x4000];
    Program p;
    Analysis a;
    Rva targets[16];
    u32 ntargets;
    bool ok;
};

bool synth_build(SynthImg* s, u8 arch, u64 base, Rva text_rva, const char* code) {
    memset(s, 0, sizeof(*s));
    const u32 text_size = sizeof(s->buf) - text_rva;
    AsmOpts aopts = {};
    aopts.arch = (Arch)arch;
    aopts.va = base + text_rva;
    AsmResult ares = {};
    CHECKF(asm_assemble(&aopts, code, s->buf + text_rva, text_size, &ares),
           "asm line %u: %s", ares.err_line, ares.err);
    if (!ares.size) return false;

    LoadOptions lopts = {};
    lopts.format = FMT_RAW;
    lopts.arch = (Arch)arch;
    lopts.has_base = true;
    lopts.base = base;
    lopts.has_entry = true;
    lopts.entry = base + text_rva;
    lopts.no_debug_info = true;
    char err[256];
    CHECKF(program_open_buffer(&s->p, s->buf, sizeof(s->buf), "synth_ext.exe", err, sizeof(err), &lopts),
           "open: %s", err);
    if (!s->p.img.mem) return false;
    s->p.img.format = FMT_PE;
    s->p.img.abi = arch == ARCH_X64 ? ABI_WIN64 : ABI_WIN32;
    Segment* segs = arena_push_array<Segment>(&s->p.arena, 1);
    if (!segs) { program_close(&s->p); return false; }
    segs[0] = Segment{ text_rva, text_size, text_rva, text_size, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
    s->p.img.segs = segs;
    s->p.img.seg_count = 1;
    if (!analysis_run(&s->p, &s->a, nullptr)) { program_close(&s->p); return false; }

    const u32 entry_fi = an_func_at(&s->a, text_rva);
    CHECK(entry_fi != NONE);
    if (entry_fi != NONE) {
        const Func& ef = s->a.funcs[entry_fi];
        for (u32 bi = ef.first_block; bi < ef.first_block + ef.block_count; ++bi) {
            const Block& b = s->a.blocks[bi];
            for (u32 ii = b.first_insn; ii < b.first_insn + b.insn_count; ++ii)
                if (s->a.insns[ii].flow == FLOW_CALL && s->a.insns[ii].target != RVA_NONE &&
                    s->ntargets < ARRAY_COUNT(s->targets))
                    s->targets[s->ntargets++] = s->a.insns[ii].target;
        }
    }
    s->ok = true;
    return true;
}

void synth_free(SynthImg* s) {
    if (!s->ok) return;
    analysis_free(&s->a);
    program_close(&s->p);
    s->ok = false;
}

bool synth_decomp(Analysis* a, Decompiler* d, Rva rva, Vec<char>* text) {
    const u32 fi = an_func_at(a, rva);
    CHECKF(fi != NONE, "func at 0x%X not found", rva);
    if (fi == NONE) return false;
    DecompOut out = {};
    const bool ok = decomp_function(d, fi, 0, &out);
    if (ok) decomp_join(&out, text);
    decomp_out_free(&out);
    return ok;
}

// ---- callbacks for Test 1 (x64) ----

struct X64ProtoCtx {
    Rva rva_variadic;
    Rva rva_fnptr;
    Rva rva_field;
};

bool x64_proto_cb(void* user, Rva target, const char* /*name*/, DecompProto* out) {
    const X64ProtoCtx* c = (const X64ProtoCtx*)user;
    memset(out, 0, sizeof(*out));
    out->cc = ACC_DEFAULT;
    out->stack_pop = 0xFFFF;
    if (target == c->rva_variadic) {
        out->nargs = 1;
        out->ret = RET_INT;
        out->ret_size = 4;
        out->variadic = true;
        out->arg_kind[0] = ARGK_INT;
        out->arg_size[0] = 8;
        out->arg_names[0] = "fmt";
        snprintf(out->arg_type[0], sizeof(out->arg_type[0]), "const char *");
        return true;
    }
    if (target == c->rva_fnptr) {
        out->nargs = 2;
        out->ret = RET_INT;
        out->ret_size = 8;
        out->arg_kind[0] = ARGK_INT;
        out->arg_size[0] = 8;
        out->arg_kind[1] = ARGK_INT;
        out->arg_size[1] = 8;
        snprintf(out->arg_type[0], sizeof(out->arg_type[0]), "long long (*)(void)");
        snprintf(out->arg_type[1], sizeof(out->arg_type[1]), "void (__stdcall *)(int)");
        return true;
    }
    if (target == c->rva_field) {
        out->nargs = 1;
        out->ret = RET_INT;
        out->ret_size = 8;
        out->arg_kind[0] = ARGK_INT;
        out->arg_size[0] = 8;
        snprintf(out->arg_type[0], sizeof(out->arg_type[0]), "struct S *");
        return true;
    }
    return false;
}

bool x64_field_cb(void* /*user*/, const char* ptr_type, u32 off, u32 size, char* path, u32 cap, char* ftype, u32 ftype_cap) {
    (void)ftype;
    (void)ftype_cap;
    if (!ptr_type || strcmp(ptr_type, "struct S *") != 0) return false;
    if (off == 0 && size == 0) { if (cap) path[0] = 0; return true; }
    if (off == 0x10 && size == 4) { snprintf(path, cap, "val"); return true; }
    if (off == 0x20 && size == 4) { snprintf(path, cap, "arr[0]"); return true; }
    return false;
}

// ---- callbacks for Test 2 (x86) ----

struct X86ProtoCtx {
    Rva rva_ret_int;
};

bool x86_proto_cb(void* user, Rva target, const char* /*name*/, DecompProto* out) {
    const X86ProtoCtx* c = (const X86ProtoCtx*)user;
    memset(out, 0, sizeof(*out));
    out->cc = ACC_DEFAULT;
    out->stack_pop = 0xFFFF;
    if (target == c->rva_ret_int) {
        out->nargs = 1;
        out->ret = RET_INT;
        out->ret_size = 4;
        out->arg_kind[0] = ARGK_INT;
        out->arg_size[0] = 4;
        snprintf(out->ret_type, sizeof(out->ret_type), "int");
        snprintf(out->arg_type[0], sizeof(out->arg_type[0]), "int");
        return true;
    }
    return false;
}

}  // namespace

TEST(test_decomp_types_sigs_ext, "decomp variadic, fnptr, double, -1, home-local, sub-switch, roles") {
    constexpr u64 BASE = 0x140000000ull;
    constexpr Rva TEXT_RVA = 0x1000;
    const char* code =
        "entry:\n"
        "  sub rsp, 0x28\n"
        "  call fn_variadic\n"
        "  call fn_fnptr\n"
        "  call fn_double_param\n"
        "  call fn_ret_neg1\n"
        "  call fn_home_local\n"
        "  call fn_sub_switch\n"
        "  call fn_sub_phi_switch\n"
        "  call fn_typed_field\n"
        "  call fn_roles\n"
        "  call fn_split_flags\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // Helper callee so home-space local survives across a call
        "fn_helper:\n"
        "  mov eax, 7\n"
        "  ret\n"
        // 0. Variadic function spilling Win64 register args into home space
        "fn_variadic:\n"
        "  mov qword ptr [rsp+8], rcx\n"
        "  mov qword ptr [rsp+0x10], rdx\n"
        "  mov qword ptr [rsp+0x18], r8\n"
        "  mov qword ptr [rsp+0x20], r9\n"
        "  lea rax, [rsp+0x10]\n"
        "  mov eax, dword ptr [rax]\n"
        "  ret\n"
        // 1. Function-pointer parameters
        "fn_fnptr:\n"
        "  push rbx\n"
        "  sub rsp, 0x20\n"
        "  mov rbx, rdx\n"
        "  call rcx\n"
        "  mov ecx, eax\n"
        "  call rbx\n"
        "  mov eax, 1\n"
        "  add rsp, 0x20\n"
        "  pop rbx\n"
        "  ret\n"
        // 2. double parameter in xmm0 moved to memory (no FP arithmetic op)
        "fn_double_param:\n"
        "  movsd qword ptr [rcx], xmm1\n"
        "  ret\n"
        // 3. Unsigned-voted function returning -1 on error (should not print 0xFFFFFFFF)
        "fn_ret_neg1:\n"
        "  test ecx, ecx\n"
        "  jz neg1_err\n"
        "  mov eax, ecx\n"
        "  shr eax, 2\n"
        "  ret\n"
        "neg1_err:\n"
        "  mov eax, 0xFFFFFFFF\n"
        "  ret\n"
        // 4. Win64 home space [entry_rsp+0x20] reused as a scratch local across a call (not arg_20)
        "fn_home_local:\n"
        "  sub rsp, 0x28\n"
        "  lea eax, [rcx+5]\n"
        "  mov dword ptr [rsp+0x48], eax\n"
        "  call fn_helper\n"
        "  add eax, dword ptr [rsp+0x48]\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // 5. sub ecx, k; jz switch chain
        "fn_sub_switch:\n"
        "  sub ecx, 10\n"
        "  jz sw_10\n"
        "  sub ecx, 5\n"
        "  jz sw_15\n"
        "  sub ecx, 3\n"
        "  jz sw_18\n"
        "  sub ecx, 2\n"
        "  jz sw_20\n"
        "  mov eax, 99\n"
        "  ret\n"
        "sw_10:\n"
        "  mov eax, 100\n"
        "  ret\n"
        "sw_15:\n"
        "  mov eax, 150\n"
        "  ret\n"
        "sw_18:\n"
        "  mov eax, 180\n"
        "  ret\n"
        "sw_20:\n"
        "  mov eax, 200\n"
        "  ret\n"
        // 6. sub ecx, k; jz switch chain merging through a P_PHI
        "fn_sub_phi_switch:\n"
        "  cmp ecx, 2\n"
        "  jbe phi_low\n"
        "  sub ecx, 3\n"
        "  jz phi_c3\n"
        "  jmp phi_join\n"
        "phi_low:\n"
        "  sub ecx, 1\n"
        "  jz phi_c1\n"
        "phi_join:\n"
        "  sub ecx, 1\n"
        "  jz phi_c24\n"
        "  mov eax, -1\n"
        "  ret\n"
        "phi_c1:\n"
        "  mov eax, 11\n"
        "  ret\n"
        "phi_c3:\n"
        "  mov eax, 33\n"
        "  ret\n"
        "phi_c24:\n"
        "  mov eax, 24\n"
        "  ret\n"
        // 7. Address of a typed struct field (&a1->val instead of (char *)a1 + 16)
        "fn_typed_field:\n"
        "  lea rax, [rcx+0x10]\n"
        "  ret\n"
        // 8. Role-based local names: loop index i + unnamed stack flag slot fl*
        "fn_roles:\n"
        "  sub rsp, 0x28\n"
        "  xor eax, eax\n"
        "  mov dword ptr [rsp+0x10], 0\n"
        "roles_loop:\n"
        "  cmp eax, edx\n"
        "  jge roles_done\n"
        "  mov r10d, dword ptr [rcx+rax*4]\n"
        "  test r10d, 1\n"
        "  jz roles_no1\n"
        "  or dword ptr [rsp+0x10], 4\n"
        "roles_no1:\n"
        "  test r10d, 2\n"
        "  jz roles_next\n"
        "  or dword ptr [rsp+0x10], 8\n"
        "roles_next:\n"
        "  inc eax\n"
        "  jmp roles_loop\n"
        "roles_done:\n"
        "  mov eax, dword ptr [rsp+0x10]\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // 9. Split-width flag word unified (byte/dword flag bits -> single fl1, no fl2)
        "fn_split_flags:\n"
        "  xor eax, eax\n"
        "  test ecx, 1\n"
        "  jz sf_1b\n"
        "  or al, 2\n"
        "sf_1b:\n"
        "  test ecx, 2\n"
        "  jz sf_2\n"
        "  or al, 4\n"
        "sf_2:\n"
        "  movzx eax, al\n"
        "  test edx, 1\n"
        "  jz sf_2b\n"
        "  or eax, 8\n"
        "sf_2b:\n"
        "  test edx, 2\n"
        "  jz sf_done\n"
        "  or eax, 0x10\n"
        "sf_done:\n"
        "  ret\n";

    SynthImg s = {};
    if (!synth_build(&s, ARCH_X64, BASE, TEXT_RVA, code)) return;
    CHECKF(s.ntargets == 10, "expected 10 targets, got %u", s.ntargets);
    if (s.ntargets == 10) {
        X64ProtoCtx pctx = { s.targets[0], s.targets[1], s.targets[7] };
        DecompOptions opt = {};
        opt.proto = x64_proto_cb;
        opt.field = x64_field_cb;
        opt.user = &pctx;
        Decompiler d = {};
        CHECK(decomp_init(&d, &s.a, &opt));

        // 0: variadic header
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[0], &t));
            if (g_verbose && t.count) printf("---- fn_variadic\n%s", t.data);
            CHECKF(se_has(t, "fmt, ...)"), "fn_variadic: expected 'fmt, ...)':\n%s", t.count ? t.data : "");
            CHECKF(!se_has(t, ", a2") && !se_has(t, "a2,"), "fn_variadic: leaked spilled arg a2:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 1: function-pointer parameters valid C syntax
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[1], &t));
            if (g_verbose && t.count) printf("---- fn_fnptr\n%s", t.data);
            CHECKF(se_has(t, "long long (*a1)(void)"), "fn_fnptr: expected valid fnptr param a1:\n%s", t.count ? t.data : "");
            CHECKF(se_has(t, "void (__stdcall *a2)(int)"), "fn_fnptr: expected valid fnptr param a2:\n%s", t.count ? t.data : "");
            CHECKF(!se_has(t, "(*)(void) a1"), "fn_fnptr: invalid C syntax for a1:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 2: double parameter not __int64
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[2], &t));
            if (g_verbose && t.count) printf("---- fn_double_param\n%s", t.data);
            CHECKF(se_has(t, "double "), "fn_double_param: expected double parameter:\n%s", t.count ? t.data : "");
            CHECKF(!se_has(t, "__int64 a2"), "fn_double_param: printed double param as __int64:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 3: return -1 instead of 0xFFFFFFFF
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[3], &t));
            if (g_verbose && t.count) printf("---- fn_ret_neg1\n%s", t.data);
            CHECKF(se_has(t, "return -1;") || se_has(t, ": -1;"), "fn_ret_neg1: expected '-1':\n%s", t.count ? t.data : "");
            CHECKF(!se_has(t, "0xFFFFFFFF") && !se_has(t, "4294967295"), "fn_ret_neg1: printed unsigned -1:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 4: Win64 home-space local not named arg_20
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[4], &t));
            if (g_verbose && t.count) printf("---- fn_home_local\n%s", t.data);
            CHECKF(!se_has(t, "arg_20"), "fn_home_local: home-space local named arg_20:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 5: sub ecx, k; jz switch chain
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[5], &t));
            if (g_verbose && t.count) printf("---- fn_sub_switch\n%s", t.data);
            CHECKF(se_has(t, "switch ("), "fn_sub_switch: expected switch:\n%s", t.count ? t.data : "");
            CHECKF(se_has(t, "case 10:") && se_has(t, "case 15:") && se_has(t, "case 18:") && se_has(t, "case 20:"),
                   "fn_sub_switch: missing shifted case labels:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 6: sub ecx, k; jz switch chain through a phi
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[6], &t));
            if (g_verbose && t.count) printf("---- fn_sub_phi_switch\n%s", t.data);
            CHECKF(se_has(t, "switch ("), "fn_sub_phi_switch: expected switch:\n%s", t.count ? t.data : "");
            CHECKF(se_has(t, "case 1:") && se_has(t, "case 2:") && se_has(t, "case 3:") && se_has(t, "case 4:"),
                   "fn_sub_phi_switch: missing phi-shifted case labels:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 7: typed struct field address (&a1->val instead of (char *)a1 + 16)
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[7], &t));
            if (g_verbose && t.count) printf("---- fn_typed_field\n%s", t.data);
            CHECKF(se_has(t, "&a1->val"), "fn_typed_field: expected &a1->val:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 8: DFO_NAMES roles: loop index `i` and unnamed stack flag slot `fl1`
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[8], &t));
            if (g_verbose && t.count) printf("---- fn_roles\n%s", t.data);
            CHECKF(se_has(t, "fl1"), "fn_roles: expected fl1 for unnamed stack flag slot:\n%s", t.count ? t.data : "");
            CHECKF(se_has(t, "for (") && (se_has(t, "int i") || se_has(t, "i = 0") || se_has(t, "++i")),
                   "fn_roles: expected loop index i:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 9: split-width flag word coalesced into single fl1 (no fl2)
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[9], &t));
            if (g_verbose && t.count) printf("---- fn_split_flags\n%s", t.data);
            CHECKF(se_has(t, "fl1"), "fn_split_flags: expected fl1:\n%s", t.count ? t.data : "");
            CHECKF(!se_has(t, "fl2"), "fn_split_flags: unexpected split fl2:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }

        decomp_free(&d);
    }
    synth_free(&s);
}

TEST(test_decomp_x86_ja_and_seh, "decomp x86 ja unsigned cast and x86 SEH trylevels") {
    constexpr u64 BASE = 0x400000ull;
    constexpr Rva TEXT_RVA = 0x1000;
    const char* code =
        "entry:\n"
        "  call fn_x86_ja\n"
        "  call fn_x86_seh\n"
        "  ret\n"
        "fn_ret_int:\n"
        "  mov eax, dword ptr [esp+4]\n"
        "  add eax, 1\n"
        "  ret\n"
        // 0. x86 ja bounds check on signed int return (both variable & inlined callout)
        "fn_x86_ja:\n"
        "  push dword ptr [esp+4]\n"
        "  call fn_ret_int\n"
        "  add esp, 4\n"
        "  cmp eax, 10\n"
        "  ja ja_oob\n"
        "  ret\n"
        "ja_oob:\n"
        "  mov eax, -1\n"
        "  ret\n"
        // 1. x86 SEH4 function with trylevel stores at [ebp-4] (0 -> try, -2 -> outside)
        "fn_x86_seh:\n"
        "  push ebp\n"
        "  mov ebp, esp\n"
        "  sub esp, 0x10\n"
        "  mov dword ptr [ebp-4], 0\n"
        "  lea eax, [ebp-4]\n"
        "  push eax\n"
        "  call fn_ret_int\n"
        "  add esp, 4\n"
        "  mov dword ptr [ebp-4], 0xFFFFFFFE\n"
        "  mov esp, ebp\n"
        "  pop ebp\n"
        "  ret\n";

    SynthImg s = {};
    if (!synth_build(&s, ARCH_X86, BASE, TEXT_RVA, code)) return;
    CHECKF(s.ntargets == 2, "expected 2 targets, got %u", s.ntargets);
    if (s.ntargets == 2) {
        // Locate fn_ret_int from fn_x86_ja's call instruction
        Rva rva_ret_int = RVA_NONE;
        const u32 ja_fi = an_func_at(&s.a, s.targets[0]);
        if (ja_fi != NONE) {
            const Func& jf = s.a.funcs[ja_fi];
            for (u32 bi = jf.first_block; bi < jf.first_block + jf.block_count && rva_ret_int == RVA_NONE; ++bi) {
                const Block& b = s.a.blocks[bi];
                for (u32 ii = b.first_insn; ii < b.first_insn + b.insn_count; ++ii)
                    if (s.a.insns[ii].flow == FLOW_CALL && s.a.insns[ii].target != RVA_NONE) {
                        rva_ret_int = s.a.insns[ii].target;
                        break;
                    }
            }
        }
        CHECK(rva_ret_int != RVA_NONE);

        // Attach synthetic x86 SEH4 scope table to fn_x86_seh (begin == RVA_NONE: trylevel-based)
        EhFunc* ef = arena_push_array<EhFunc>(&s.a.arena, 1);
        EhScope* sc = arena_push_array<EhScope>(&s.a.arena, 1);
        if (ef && sc) {
            memset(ef, 0, sizeof(*ef));
            memset(sc, 0, sizeof(*sc));
            ef[0].func = s.targets[1];
            ef[0].handler = RVA_NONE;
            ef[0].data = RVA_NONE;
            ef[0].kind = EHK_SEH4;
            ef[0].first_scope = 0;
            ef[0].scope_count = 1;
            sc[0].begin = RVA_NONE;
            sc[0].end = RVA_NONE;
            sc[0].filter = RVA_NONE;
            sc[0].handler = RVA_NONE;
            sc[0].enclosing = 0xFFFFFFFFu;
            sc[0].filter_const = 1;
            sc[0].kind = EHS_EXCEPT;
            s.a.eh.funcs = ef;
            s.a.eh.func_count = 1;
            s.a.eh.scopes = sc;
            s.a.eh.scope_count = 1;
        }

        X86ProtoCtx pctx = { rva_ret_int };
        DecompOptions opt = {};
        opt.proto = x86_proto_cb;
        opt.user = &pctx;
        Decompiler d = {};
        CHECK(decomp_init(&d, &s.a, &opt));

        // 0: x86 ja bounds check prints (unsigned int)
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[0], &t));
            if (g_verbose && t.count) printf("---- fn_x86_ja\n%s", t.data);
            CHECKF(se_has(t, "(unsigned int)"), "fn_x86_ja: expected unsigned cast on ja bounds check:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 1: x86 SEH4 trylevels structured into __try / __except and trylevel stores hidden
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[1], &t));
            if (g_verbose && t.count) printf("---- fn_x86_seh\n%s", t.data);
            CHECKF(se_has(t, "__try"), "fn_x86_seh: expected __try block:\n%s", t.count ? t.data : "");
            CHECKF(se_has(t, "__except"), "fn_x86_seh: expected __except handler:\n%s", t.count ? t.data : "");
            CHECKF(!se_has(t, "-2;") && !se_has(t, "0xFFFFFFFE"), "fn_x86_seh: trylevel = -2 store not hidden:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }

        decomp_free(&d);
    }
    synth_free(&s);
}

TEST(test_decomp_inline_eh_void_finally_ord, "decomp inline __except/landing-pad, void __finally, ordinal dynimport") {
    constexpr u64 BASE = 0x140000000ull;
    constexpr Rva TEXT_RVA = 0x1000;
    const char* code =
        "entry:\n"
        "  sub rsp, 0x28\n"
        "  call fn_with_finally\n"
        "  call fn_fin_funclet\n"
        "  call fn_inline_except\n"
        "  call fn_inline_itanium\n"
        "  call fn_ord_call\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        "fn_cleanup:\n"
        "  mov eax, 42\n"
        "  ret\n"
        // 0. Function guarded by a __finally funclet
        "fn_with_finally:\n"
        "  sub rsp, 0x28\n"
        "  call fn_cleanup\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // 1. __finally funclet calling a non-void helper (must print fn_cleanup(); not return fn_cleanup();)
        "fn_fin_funclet:\n"
        "  sub rsp, 0x28\n"
        "  call fn_cleanup\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // 2. Intra-function __except handler block inside the same function
        "fn_inline_except:\n"
        "  sub rsp, 0x28\n"
        "  call fn_cleanup\n"
        "  test eax, eax\n"
        "  jz exc_handler\n"
        "  mov eax, 1\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        "exc_handler:\n"
        "  mov eax, 777\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // 3. Intra-function Itanium landing pad inside the same function
        "fn_inline_itanium:\n"
        "  sub rsp, 0x28\n"
        "  call fn_cleanup\n"
        "  test eax, eax\n"
        "  jz ita_lpad\n"
        "  mov eax, 2\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        "ita_lpad:\n"
        "  mov eax, 888\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // 4. Indirect call resolved via ordinal GetProcAddress (DynImport DIF_ORDINAL)
        "fn_ord_call:\n"
        "  sub rsp, 0x28\n"
        "  call rcx\n"
        "  add rsp, 0x28\n"
        "  ret\n";

    SynthImg s = {};
    if (!synth_build(&s, ARCH_X64, BASE, TEXT_RVA, code)) return;
    CHECKF(s.ntargets == 5, "expected 5 targets, got %u", s.ntargets);
    if (s.ntargets == 5) {
        // Helper to find the first block whose start > func.start and ends in `ret` with `mov eax, imm` (handler block)
        auto find_handler_rva = [&](Rva fn_rva, Rva* try_lo_out, Rva* try_hi_out) -> Rva {
            const u32 fi = an_func_at(&s.a, fn_rva);
            if (fi == NONE) return RVA_NONE;
            const Func& f = s.a.funcs[fi];
            *try_lo_out = f.start;
            Rva h = RVA_NONE;
            for (u32 bi = f.first_block; bi < f.first_block + f.block_count; ++bi) {
                const Block& b = s.a.blocks[bi];
                for (u32 ii = b.first_insn; ii < b.first_insn + b.insn_count; ++ii)
                    if (s.a.insns[ii].flow == FLOW_JCC && s.a.insns[ii].target != RVA_NONE) h = s.a.insns[ii].target;
            }
            *try_hi_out = h != RVA_NONE ? h : f.end;
            return h;
        };

        Rva exc_lo = RVA_NONE, exc_hi = RVA_NONE;
        const Rva exc_h = find_handler_rva(s.targets[2], &exc_lo, &exc_hi);
        Rva ita_lo = RVA_NONE, ita_hi = RVA_NONE;
        const Rva ita_h = find_handler_rva(s.targets[3], &ita_lo, &ita_hi);
        CHECK(exc_h != RVA_NONE && ita_h != RVA_NONE);

        const u32 wf_fi = an_func_at(&s.a, s.targets[0]);
        const Func& wf = s.a.funcs[wf_fi];

        // Build sorted synthetic EhFunc table for fn_with_finally, fn_inline_except, fn_inline_itanium
        EhFunc* efs = arena_push_array<EhFunc>(&s.a.arena, 3);
        EhScope* scs = arena_push_array<EhScope>(&s.a.arena, 2);
        EhCallSite* sites = arena_push_array<EhCallSite>(&s.a.arena, 1);
        EhCatch* catches = arena_push_array<EhCatch>(&s.a.arena, 1);
        EhFunclet* fls = arena_push_array<EhFunclet>(&s.a.arena, 1);
        if (efs && scs && sites && catches && fls) {
            memset(efs, 0, sizeof(EhFunc) * 3);
            memset(scs, 0, sizeof(EhScope) * 2);
            memset(sites, 0, sizeof(EhCallSite));
            memset(catches, 0, sizeof(EhCatch));
            memset(fls, 0, sizeof(EhFunclet));

            // 0: fn_with_finally (EHS_FINALLY -> fn_fin_funclet)
            efs[0].func = s.targets[0];
            efs[0].handler = RVA_NONE;
            efs[0].data = RVA_NONE;
            efs[0].kind = EHK_CSPECIFIC;
            efs[0].first_scope = 0;
            efs[0].scope_count = 1;
            scs[0].begin = wf.start;
            scs[0].end = wf.end;
            scs[0].filter = RVA_NONE;
            scs[0].handler = s.targets[1];
            scs[0].kind = EHS_FINALLY;
            fls[0].start = s.targets[1];
            fls[0].parent = s.targets[0];
            fls[0].kind = EHF_FINALLY;

            // 1: fn_inline_except (EHS_EXCEPT -> intra-function block exc_h)
            efs[1].func = s.targets[2];
            efs[1].handler = RVA_NONE;
            efs[1].data = RVA_NONE;
            efs[1].kind = EHK_CSPECIFIC;
            efs[1].first_scope = 1;
            efs[1].scope_count = 1;
            scs[1].begin = exc_lo;
            scs[1].end = exc_hi;
            scs[1].filter = RVA_NONE;
            scs[1].handler = exc_h;
            scs[1].filter_const = 1;
            scs[1].kind = EHS_EXCEPT;

            // 2: fn_inline_itanium (EHK_ITANIUM -> intra-function landing pad ita_h)
            efs[2].func = s.targets[3];
            efs[2].handler = RVA_NONE;
            efs[2].data = RVA_NONE;
            efs[2].kind = EHK_ITANIUM;
            efs[2].first_site = 0;
            efs[2].site_count = 1;
            sites[0].begin = ita_lo;
            sites[0].end = ita_hi;
            sites[0].landing_pad = ita_h;
            sites[0].first_catch = 0;
            sites[0].catch_count = 1;
            catches[0].type_desc = RVA_NONE;
            catches[0].handler = ita_h;

            // Sort efs by func RVA (an_eh_of uses binary search)
            for (u32 i = 1; i < 3; ++i) {
                const EhFunc x = efs[i];
                u32 j = i;
                while (j && efs[j - 1].func > x.func) { efs[j] = efs[j - 1]; --j; }
                efs[j] = x;
            }
            s.a.eh.funcs = efs;
            s.a.eh.func_count = 3;
            s.a.eh.scopes = scs;
            s.a.eh.scope_count = 2;
            s.a.eh.sites = sites;
            s.a.eh.site_count = 1;
            s.a.eh.catches = catches;
            s.a.eh.catch_count = 1;
            s.a.eh.funclets = fls;
            s.a.eh.funclet_count = 1;
        }

        // Attach synthetic ordinal DynImport on fn_ord_call's indirect `call rcx`
        Rva ord_call_site = RVA_NONE;
        const u32 ord_fi = an_func_at(&s.a, s.targets[4]);
        if (ord_fi != NONE) {
            const Func& of = s.a.funcs[ord_fi];
            for (u32 bi = of.first_block; bi < of.first_block + of.block_count && ord_call_site == RVA_NONE; ++bi) {
                const Block& b = s.a.blocks[bi];
                for (u32 ii = b.first_insn; ii < b.first_insn + b.insn_count; ++ii)
                    if (s.a.insns[ii].flow == FLOW_CALL_IND) { ord_call_site = s.a.insns[ii].rva; break; }
            }
        }
        CHECK(ord_call_site != RVA_NONE);
        DynImport* di = arena_push_array<DynImport>(&s.a.arena, 1);
        if (di && ord_call_site != RVA_NONE) {
            memset(di, 0, sizeof(*di));
            di[0].site = ord_call_site;
            di[0].use = ord_call_site;
            di[0].slot = RVA_NONE;
            di[0].func = ord_fi;
            di[0].name = nullptr;
            di[0].lib = "user32.dll";
            di[0].ordinal = 7;
            di[0].kind = DI_PROC;
            di[0].flags = DIF_ORDINAL;
            s.a.dynimports = di;
            s.a.dynimport_count = 1;
            an_build_dynimport_lookup(&s.a);
        }

        Decompiler d = {};
        CHECK(decomp_init(&d, &s.a, nullptr));

        // 0: void __finally funclet prints call without `return `
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[0], &t));
            if (g_verbose && t.count) printf("---- fn_with_finally\n%s", t.data);
            CHECKF(se_has(t, "__finally"), "fn_with_finally: expected __finally:\n%s", t.count ? t.data : "");
            const char* fin = t.count ? strstr(t.data, "__finally") : nullptr;
            CHECKF(fin && !strstr(fin, "return "), "fn_with_finally: __finally printed a return:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 2: inline intra-function __except handler
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[2], &t));
            if (g_verbose && t.count) printf("---- fn_inline_except\n%s", t.data);
            CHECKF(se_has(t, "__except (1)"), "fn_inline_except: expected __except (1):\n%s", t.count ? t.data : "");
            CHECKF(se_has(t, "777"), "fn_inline_except: handler body not inlined:\n%s", t.count ? t.data : "");
            CHECKF(!se_has(t, "// handler:"), "fn_inline_except: fell back to // handler comment:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 3: inline intra-function Itanium landing pad
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[3], &t));
            if (g_verbose && t.count) printf("---- fn_inline_itanium\n%s", t.data);
            CHECKF(se_has(t, "catch (...)"), "fn_inline_itanium: expected catch (...):\n%s", t.count ? t.data : "");
            CHECKF(se_has(t, "888"), "fn_inline_itanium: landing pad body not inlined:\n%s", t.count ? t.data : "");
            CHECKF(!se_has(t, "// handler:"), "fn_inline_itanium: fell back to // handler comment:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }
        // 4: ordinal GetProcAddress call name
        {
            Vec<char> t = {};
            CHECK(synth_decomp(&s.a, &d, s.targets[4], &t));
            if (g_verbose && t.count) printf("---- fn_ord_call\n%s", t.data);
            CHECKF(se_has(t, "user32_ord_7("), "fn_ord_call: expected user32_ord_7(:\n%s", t.count ? t.data : "");
            vec_free(&t);
        }

        decomp_free(&d);
    }
    synth_free(&s);
}
