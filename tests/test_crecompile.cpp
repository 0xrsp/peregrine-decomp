// C function recompilation tests: preamble generation, external compiler (clang) + TinyCC fallback,
// COFF & ELF mini-linking, in-place patching, `.pgpatch` growth + trampolines, and PE ASLR relocations.
#include "export/crecompile.h"
#include "export/grow.h"
#include "export/tcc_driver.h"
#include "arch/x86.h"
#include "zc/file.h"
#include "db/db.h"
#include "db/patch_vcs.h"
#include "test.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

bool open_fx(Program* p, Analysis* a, Database* db, const char* file) {
    char path[1024], err[256];
    wchar_t wpath[1024];
    wide_from_utf8(wpath, ARRAY_COUNT(wpath), fixture_path(file, path, sizeof(path)));
    if (!program_open(p, wpath, err, sizeof(err))) {
        CHECKF(false, "%s: program_open failed: %s", file, err);
        return false;
    }
    if (!analysis_run(p, a, nullptr)) {
        CHECKF(false, "%s: analysis_run failed", file);
        program_close(p);
        return false;
    }
    if (db) {
        if (!db_init(db)) {
            CHECKF(false, "%s: db_init failed", file);
            analysis_free(a);
            program_close(p);
            return false;
        }
        db_bind(db, p);
    }
    return true;
}

void close_fx(Program* p, Analysis* a, Database* db) {
    if (db) db_free(db);
    analysis_free(a);
    program_close(p);
}

u32 find_func_by_name(const Program* p, const Analysis* a, const char* name) {
    if (const Symbol* s = program_symbol_named(p, name)) {
        const u32 idx = an_func_at(a, s->rva);
        if (idx != NONE) return idx;
    }
    for (u32 i = 0; i < a->func_count; ++i) {
        if (a->funcs[i].name && !strcmp(a->funcs[i].name, name)) return i;
    }
    return NONE;
}

Rva find_import_iat(const Image* img, const char* name) {
    for (u32 i = 0; i < img->import_count; ++i) {
        const Import& im = img->imports[i];
        const char* disp = import_display_name(&im);
        if ((disp && !strcmp(disp, name)) || (im.name && !strcmp(im.name, name)))
            return im.iat;
    }
    return RVA_NONE;
}

bool bytes_contain_str(const Vec<u8>* buf, const char* needle) {
    const size_t nlen = strlen(needle);
    if (!nlen || buf->count < nlen) return false;
    for (u32 i = 0; i + nlen <= buf->count; ++i)
        if (!memcmp(buf->data + i, needle, nlen)) return true;
    return false;
}

struct WalkStats {
    u32 insns;
    u32 invalid;
    bool hit_ret_or_jmp;
    bool hit_call_target;
    bool hit_iat_ref;
};

// BFS-decodes reachable instructions starting at offset 0 of `code` (mapped at `base_rva`) using Zydis.
WalkStats verify_code_bfs(const Image* img, Rva base_rva, const Vec<u8>* code,
                          Rva want_call_rva, Rva want_iat_rva) {
    WalkStats st = {};
    if (!code->count) return st;
    u8* visited = (u8*)calloc(code->count, 1);
    Vec<u32> wl = {};
    if (!visited) return st;
    vec_push(&wl, 0u);
    visited[0] = 1;

    for (u32 qi = 0; qi < wl.count && qi < 4096; ++qi) {
        const u32 off = wl.data[qi];
        if (off >= code->count) continue;
        const u32 avail = code->count - off < 15 ? code->count - off : 15;
        Insn ins = {};
        const u32 len = x86_decode(img->arch, code->data + off, avail, img->base, base_rva + off, &ins);
        ++st.insns;
        if (!len || ins.flow == FLOW_INVALID) {
            ++st.invalid;
            continue;
        }
        if (ins.flow == FLOW_RET || ins.flow == FLOW_JMP || ins.flow == FLOW_JMP_IND)
            st.hit_ret_or_jmp = true;
        if (want_call_rva != RVA_NONE && (ins.flow == FLOW_CALL || ins.flow == FLOW_JMP) &&
            ins.target == want_call_rva)
            st.hit_call_target = true;
        if (want_iat_rva != RVA_NONE && ins.target == want_iat_rva)
            st.hit_iat_ref = true;

        if (ins.flow != FLOW_RET && ins.flow != FLOW_JMP && ins.flow != FLOW_JMP_IND && ins.flow != FLOW_TRAP) {
            const u32 next = off + len;
            if (next < code->count && !visited[next]) {
                visited[next] = 1;
                vec_push(&wl, next);
            }
        }
        if ((ins.flow == FLOW_JMP || ins.flow == FLOW_JCC) && ins.target != RVA_NONE &&
            ins.target >= base_rva && ins.target - base_rva < code->count) {
            const u32 to = ins.target - base_rva;
            if (!visited[to]) {
                visited[to] = 1;
                vec_push(&wl, to);
            }
        }
    }
    vec_free(&wl);
    free(visited);
    return st;
}

void verify_trampoline(const Image* img, Rva func_rva, Rva expected_target, const Vec<u8>* tramp) {
    CHECK(tramp->count >= 5);
    if (tramp->count < 5) return;
    Insn j = {};
    const u32 jl = x86_decode(img->arch, tramp->data, tramp->count < 15 ? tramp->count : 15,
                              img->base, func_rva, &j);
    CHECKF(jl >= 5 && j.flow == FLOW_JMP && j.target == expected_target,
           "trampoline at 0x%X: decoded len=%u flow=%u target=0x%X (want 0x%X)",
           func_rva, jl, j.flow, j.target, expected_target);
    u32 pos = jl;
    while (pos < tramp->count) {
        Insn n = {};
        const u32 avail = tramp->count - pos < 15 ? tramp->count - pos : 15;
        const u32 nl = x86_decode(img->arch, tramp->data + pos, avail, img->base, func_rva + pos, &n);
        CHECKF(nl > 0 && !strncmp(x86_mnemonic_name(n.mnemonic), "nop", 3),
               "trampoline tail at +0x%X is not NOP (mnem=%s)", pos, x86_mnemonic_name(n.mnemonic));
        pos += nl ? nl : 1;
    }
    CHECK(pos == tramp->count);
}

}  // namespace

TEST(test_crecompile_helpers, "crecompile: span, prepare, detect, errors") {
    CHECK(!strcmp(recompile_backend_name(RECOMP_AUTO), "auto"));
    CHECK(!strcmp(recompile_backend_name(RECOMP_CLANG), "clang"));
    CHECK(!strcmp(recompile_backend_name(RECOMP_MSVC), "msvc"));
    CHECK(!strcmp(recompile_backend_name(RECOMP_GCC), "gcc"));
    CHECK(!strcmp(recompile_backend_name(RECOMP_TCC), "tcc"));

    char summary[2048] = {};
    recompile_detect_summary(nullptr, nullptr, summary, sizeof(summary));
    CHECK(summary[0] != 0);

    Program p = {};
    Analysis a = {};
    Database db = {};
    if (!open_fx(&p, &a, &db, "basic_x64_o2.exe")) return;

    const u32 fn = find_func_by_name(&p, &a, "fx_recursive");
    CHECK(fn != NONE);
    if (fn != NONE) {
        const u32 span = recompile_func_span(&a, fn);
        CHECKF(span >= 5, "fx_recursive span too small: %u", span);
        if (fn + 1 < a.func_count)
            CHECK(a.funcs[fn].start + span <= a.funcs[fn + 1].start);

        // prepare_source: preserves C and strips leading blank lines / CRLF
        Vec<char> src = {};
        CHECK(recompile_prepare_source(&a, &db, fn, "\r\n   \r\nint fx_recursive(int n) {\r\n    return n;\r\n}\r\n", &src));
        CHECK(src.count > 0 && !strncmp(src.data, "int fx_recursive", 16));
        CHECK(strchr(src.data, '\r') == nullptr);
        // prepare_source with null synthesizes a valid stub
        CHECK(recompile_prepare_source(&a, &db, fn, nullptr, &src));
        CHECK(src.count > 0 && strstr(src.data, "fx_recursive") != nullptr);
        vec_free(&src);

        // Syntax error on line 3 of edited_c should remap to "line 3" (not preamble line number)
        const char* bad_c =
            "int fx_recursive(int n) {\n"
            "    int x = n + 1;\n"
            "    int y = x + ;\n"
            "    return y;\n"
            "}\n";
        const u8 backends[2] = { RECOMP_AUTO, RECOMP_TCC };
        for (u32 bi = 0; bi < 2; ++bi) {
            if (backends[bi] == RECOMP_TCC && !tcc_available(ARCH_X64, FMT_PE)) continue;
            RecompileOpts opts = {};
            opts.backend = backends[bi];
            RecompileResult res = {};
            const bool ok = recompile_function(&p, &a, &db, fn, bad_c, nullptr, &opts, &res);
            CHECKF(!ok && !res.ok, "expected syntax error failure for backend %s", recompile_backend_name(backends[bi]));
            CHECKF(res.err[0] != 0 && strstr(res.err, "line 3") != nullptr,
                   "expected remapped 'line 3' in error (%s): %s", recompile_backend_name(backends[bi]), res.err);
            recompile_result_free(&res);
        }

        // Unresolved external symbol error
        {
            RecompileOpts opts = {};
            opts.backend = RECOMP_AUTO;
            RecompileResult res = {};
            const char* undef_c =
                "extern int totally_missing_symbol_xyz(int);\n"
                "int fx_recursive(int n) { return totally_missing_symbol_xyz(n); }\n";
            const bool ok = recompile_function(&p, &a, &db, fn, undef_c, nullptr, &opts, &res);
            CHECK(!ok && strstr(res.err, "unresolved external symbol") != nullptr);
            recompile_result_free(&res);
        }

        // Growth required when grow_alloc_rva == RVA_NONE must fail clearly
        {
            RecompileOpts opts = {};
            opts.backend = RECOMP_AUTO;
            opts.prefer_in_place = false;
            RecompileResult res = {};
            const char* tiny_c = "int fx_recursive(int n) { return n + 1; }\n";
            const bool ok = recompile_function(&p, &a, &db, fn, tiny_c, nullptr, &opts, &res);
            CHECK(!ok && strstr(res.err, "unavailable") != nullptr);
            recompile_result_free(&res);
        }
    }

    close_fx(&p, &a, &db);
}

// User compiler folders come before PATH: <dir>\<exe> or <dir>\bin\<exe>; quotes, blanks, trailing slashes and
// empty entries in the ';' list are ignored. The "compilers" here are empty files: detection only checks existence.
TEST(test_crecompile_search_dirs, "crecompile: compiler search folders") {
    char tmp[MAX_PATH], root[MAX_PATH + 64], a[MAX_PATH + 64], b[MAX_PATH + 64], b_bin[MAX_PATH + 64];
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(root, sizeof(root), "%spg_cdirs_%lu", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(a, sizeof(a), "%s\\a", root);
    snprintf(b, sizeof(b), "%s\\b", root);
    snprintf(b_bin, sizeof(b_bin), "%s\\bin", b);
    CreateDirectoryA(root, nullptr);
    CreateDirectoryA(a, nullptr);
    CreateDirectoryA(b, nullptr);
    CreateDirectoryA(b_bin, nullptr);
    char clang[MAX_PATH + 96], gcc[MAX_PATH + 96];
    snprintf(clang, sizeof(clang), "%s\\clang.exe", a);
    snprintf(gcc, sizeof(gcc), "%s\\gcc.exe", b_bin);
    auto touch = [](const char* path) {
        HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        CloseHandle(h);
        return true;
    };
    CHECK(touch(clang));
    CHECK(touch(gcc));

    char dirs[1024], summary[4096], want[MAX_PATH + 128];
    snprintf(dirs, sizeof(dirs), " \"%s\\\" ;;%s/ ", a, b);
    recompile_detect_summary(nullptr, dirs, summary, sizeof(summary));
    snprintf(want, sizeof(want), "clang (%s)", clang);
    CHECKF(strstr(summary, want) != nullptr, "missing '%s' in: %s", want, summary);
    snprintf(want, sizeof(want), "gcc (%s)", gcc);
    CHECKF(strstr(summary, want) != nullptr, "missing '%s' in: %s", want, summary);

    // A bare custom compiler name is looked up in the folders too.
    recompile_detect_summary("clang.exe", dirs, summary, sizeof(summary));
    CHECKF(strstr(summary, "custom (clang.exe)") != nullptr, "custom not found: %s", summary);

    // cl.exe's target arch comes from its folder (bin\Host<h>\<target>).
    char cl_dir[MAX_PATH + 64], cl[MAX_PATH + 96];
    snprintf(cl_dir, sizeof(cl_dir), "%s\\x86", root);
    snprintf(cl, sizeof(cl), "%s\\cl.exe", cl_dir);
    CreateDirectoryA(cl_dir, nullptr);
    CHECK(touch(cl));
    recompile_detect_summary(nullptr, cl_dir, summary, sizeof(summary));
    snprintf(want, sizeof(want), "msvc-cl x86 (%s)", cl);
    CHECKF(strstr(summary, want) != nullptr, "missing '%s' in: %s", want, summary);
    DeleteFileA(cl);
    RemoveDirectoryA(cl_dir);

    DeleteFileA(clang);
    DeleteFileA(gcc);
    RemoveDirectoryA(b_bin);
    RemoveDirectoryA(b);
    RemoveDirectoryA(a);
    RemoveDirectoryA(root);
}

// A compiler planted in the current folder never runs: a bare name found only there and a relative custom path both
// count as missing; the same file by its absolute path is used.
TEST(test_crecompile_safe_search, "crecompile: custom compiler never found in the current folder") {
    wchar_t tmp[MAX_PATH], dir[MAX_PATH], exe[MAX_PATH], old_cwd[MAX_PATH];
    const DWORD tn = GetTempPathW(MAX_PATH, tmp);
    const DWORD cn = GetCurrentDirectoryW(MAX_PATH, old_cwd);
    CHECK(tn && tn < MAX_PATH && cn && cn < MAX_PATH);
    if (!tn || tn >= MAX_PATH || !cn || cn >= MAX_PATH) return;
    _snwprintf_s(dir, _TRUNCATE, L"%spg_cc_plant_%lu", tmp, (unsigned long)GetCurrentProcessId());
    _snwprintf_s(exe, _TRUNCATE, L"%s\\pg_planted_cc.exe", dir);
    CreateDirectoryW(dir, nullptr);
    HANDLE h = CreateFileW(exe, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    CHECK(SetCurrentDirectoryW(dir));
    char summary[1024], abs8[1024];
    recompile_detect_summary("pg_planted_cc.exe", nullptr, summary, sizeof(summary));
    CHECKF(strstr(summary, "custom missing") != nullptr, "bare name found in the current folder: %s", summary);
    recompile_detect_summary(".\\pg_planted_cc.exe", nullptr, summary, sizeof(summary));
    CHECKF(strstr(summary, "custom missing") != nullptr, "relative path found in the current folder: %s", summary);
    utf8_from_wide(abs8, sizeof(abs8), exe);
    recompile_detect_summary(abs8, nullptr, summary, sizeof(summary));
    CHECKF(strstr(summary, "custom (") != nullptr, "absolute path not found: %s", summary);
    SetCurrentDirectoryW(old_cwd);
    DeleteFileW(exe);
    RemoveDirectoryW(dir);
}

TEST(test_crecompile_pe_x64, "crecompile: PE x64 (clang + tcc, in-place + grow)") {
    Program p = {};
    Analysis a = {};
    Database db = {};
    if (!open_fx(&p, &a, &db, "basic_x64_o2.exe")) return;

    const u32 fn = find_func_by_name(&p, &a, "fx_recursive");
    const u32 fn_loop = find_func_by_name(&p, &a, "fx_loop");
    const Rva exit_iat = find_import_iat(&p.img, "ExitProcess");
    CHECK(fn != NONE && fn_loop != NONE && exit_iat != RVA_NONE);
    if (fn == NONE || fn_loop == NONE || exit_iat == RVA_NONE) { close_fx(&p, &a, &db); return; }

    const Rva fn_rva = a.funcs[fn].start;
    const Rva loop_rva = a.funcs[fn_loop].start;
    Rva grow_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
    if (grow_rva == RVA_NONE) grow_rva = (p.img.mem_size + 0xFFFu) & ~0xFFFu;
    const GrowCursor grow = { grow_rva, 0, grow_align(&p.img, p.file.data, p.file.size) };

    CHECKF(tcc_available(ARCH_X64, FMT_PE), "TinyCC x64 PE DLL should be available");
    const u8 backends[2] = { RECOMP_CLANG, RECOMP_TCC };

    for (u32 bi = 0; bi < 2; ++bi) {
        const u8 backend = backends[bi];
        if (backend == RECOMP_TCC && !tcc_available(ARCH_X64, FMT_PE)) continue;
        const char* bname = recompile_backend_name(backend);

        // 1. In-place small function
        {
            RecompileOpts opts = {};
            opts.backend = backend;
            opts.prefer_in_place = true;
            RecompileResult res = {};
            const char* small_c = "int fx_recursive(int n) { return n + 7; }\n";
            const bool ok = recompile_function(&p, &a, &db, fn, small_c, &grow, &opts, &res);
            CHECKF(ok && res.ok, "PE x64 %s in-place failed: %s", bname, res.err);
            if (ok) {
                CHECKF(!res.grew, "PE x64 %s small function unexpectedly grew", bname);
                CHECK(res.alloc_rva == fn_rva);
                CHECK(res.code_bytes.count == res.orig_func_size);
                CHECK(res.tramp_bytes.count == 0);
                const WalkStats st = verify_code_bfs(&p.img, res.alloc_rva, &res.code_bytes, RVA_NONE, RVA_NONE);
                CHECKF(st.insns > 0 && st.invalid == 0 && st.hit_ret_or_jmp,
                       "PE x64 %s in-place decode failed (insns=%u invalid=%u)", bname, st.insns, st.invalid);
            }
            recompile_result_free(&res);
        }

        // 2. Forced growth into .pgpatch + trampoline verification
        {
            RecompileOpts opts = {};
            opts.backend = backend;
            opts.prefer_in_place = false;
            RecompileResult res = {};
            const char* forced_c = "int fx_recursive(int n) { return n * 3 + 1; }\n";
            const bool ok = recompile_function(&p, &a, &db, fn, forced_c, &grow, &opts, &res);
            CHECKF(ok && res.ok, "PE x64 %s forced grow failed: %s", bname, res.err);
            if (ok) {
                CHECK(res.grew);
                CHECK(res.alloc_rva == grow_rva);
                verify_trampoline(&p.img, fn_rva, grow_rva, &res.tramp_bytes);
                const WalkStats st = verify_code_bfs(&p.img, res.alloc_rva, &res.code_bytes, RVA_NONE, RVA_NONE);
                CHECKF(st.insns > 0 && st.invalid == 0 && st.hit_ret_or_jmp,
                       "PE x64 %s forced grow decode failed (insns=%u invalid=%u)", bname, st.insns, st.invalid);
            }
            recompile_result_free(&res);
        }

        // 3. Larger function with new string literal, call to binary function fx_loop, IAT call ExitProcess,
        //    and decompiler helper macros (LOBYTE, __rol32)
        {
            RecompileOpts opts = {};
            opts.backend = backend;
            opts.prefer_in_place = true;
            RecompileResult res = {};
            const char* big_c =
                "int __fastcall fx_recursive(int n) {\n"
                "    const char* msg = \"peregrine x64 recompiled literal!\";\n"
                "    int h = (int)fx_loop(msg);\n"
                "    uint32_t r = __rol32((uint32_t)(h + n), 5);\n"
                "    if (LOBYTE(r) == 0xFE && n == -999999) {\n"
                "        ExitProcess(1);\n"
                "    }\n"
                "    int acc = 0;\n"
                "    for (int i = 0; i < 6; ++i) {\n"
                "        acc += (int)fx_loop(msg + (i & 3)) ^ (int)r;\n"
                "    }\n"
                "    return acc + n;\n"
                "}\n";
            const bool ok = recompile_function(&p, &a, &db, fn, big_c, &grow, &opts, &res);
            CHECKF(ok && res.ok, "PE x64 %s complex function failed: %s", bname, res.err);
            if (ok) {
                CHECK(res.grew);
                CHECK(res.alloc_rva == grow_rva);
                CHECKF(bytes_contain_str(&res.code_bytes, "peregrine x64 recompiled literal!"),
                       "PE x64 %s missing string literal in linked blob", bname);
                verify_trampoline(&p.img, fn_rva, grow_rva, &res.tramp_bytes);
                const WalkStats st = verify_code_bfs(&p.img, res.alloc_rva, &res.code_bytes, loop_rva, exit_iat);
                CHECKF(st.insns > 0 && st.invalid == 0 && st.hit_ret_or_jmp,
                       "PE x64 %s complex decode failed (insns=%u invalid=%u)", bname, st.insns, st.invalid);
                CHECKF(st.hit_call_target, "PE x64 %s did not resolve call to fx_loop (0x%X)", bname, loop_rva);
                CHECKF(st.hit_iat_ref, "PE x64 %s did not reference ExitProcess IAT (0x%X)", bname, exit_iat);
            }
            recompile_result_free(&res);
        }
    }

    close_fx(&p, &a, &db);
}

TEST(test_crecompile_pe_x86, "crecompile: PE x86 (clang + tcc, in-place + grow + relocs)") {
    Program p = {};
    Analysis a = {};
    Database db = {};
    if (!open_fx(&p, &a, &db, "basic_x86_o2.exe")) return;

    const u32 fn = find_func_by_name(&p, &a, "fx_recursive");
    const u32 fn_loop = find_func_by_name(&p, &a, "fx_loop");
    const Rva exit_iat = find_import_iat(&p.img, "ExitProcess");
    CHECK(fn != NONE && fn_loop != NONE && exit_iat != RVA_NONE);
    if (fn == NONE || fn_loop == NONE || exit_iat == RVA_NONE) { close_fx(&p, &a, &db); return; }

    const Rva fn_rva = a.funcs[fn].start;
    const Rva loop_rva = a.funcs[fn_loop].start;
    Rva grow_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
    if (grow_rva == RVA_NONE) grow_rva = (p.img.mem_size + 0xFFFu) & ~0xFFFu;
    const GrowCursor grow = { grow_rva, 0, grow_align(&p.img, p.file.data, p.file.size) };

    CHECKF(tcc_available(ARCH_X86, FMT_PE), "TinyCC x86 PE DLL should be available");
    const u8 backends[2] = { RECOMP_CLANG, RECOMP_TCC };

    for (u32 bi = 0; bi < 2; ++bi) {
        const u8 backend = backends[bi];
        if (backend == RECOMP_TCC && !tcc_available(ARCH_X86, FMT_PE)) continue;
        const char* bname = recompile_backend_name(backend);

        // 1. In-place
        {
            RecompileOpts opts = {};
            opts.backend = backend;
            opts.prefer_in_place = true;
            RecompileResult res = {};
            const char* small_c = "int fx_recursive(int n) { return n + 9; }\n";
            const bool ok = recompile_function(&p, &a, &db, fn, small_c, &grow, &opts, &res);
            CHECKF(ok && res.ok, "PE x86 %s in-place failed: %s", bname, res.err);
            if (ok) {
                CHECK(!res.grew);
                CHECK(res.alloc_rva == fn_rva);
                CHECK(res.code_bytes.count == res.orig_func_size);
                const WalkStats st = verify_code_bfs(&p.img, res.alloc_rva, &res.code_bytes, RVA_NONE, RVA_NONE);
                CHECKF(st.insns > 0 && st.invalid == 0 && st.hit_ret_or_jmp,
                       "PE x86 %s in-place decode failed", bname);
            }
            recompile_result_free(&res);
        }

        // 2. Growth with string literal + fx_loop call + ExitProcess IAT call + PE base relocs
        {
            RecompileOpts opts = {};
            opts.backend = backend;
            opts.prefer_in_place = false;
            RecompileResult res = {};
            const char* big_c =
                "int fx_recursive(int n) {\n"
                "    const char* msg = \"peregrine x86 recompiled!\";\n"
                "    int h = (int)fx_loop(msg);\n"
                "    if (n == -123456) ExitProcess(2);\n"
                "    return h + n * 5;\n"
                "}\n";
            const bool ok = recompile_function(&p, &a, &db, fn, big_c, &grow, &opts, &res);
            CHECKF(ok && res.ok, "PE x86 %s grow failed: %s", bname, res.err);
            if (ok) {
                CHECK(res.grew);
                CHECK(res.alloc_rva == grow_rva);
                CHECK(bytes_contain_str(&res.code_bytes, "peregrine x86 recompiled!"));
                verify_trampoline(&p.img, fn_rva, grow_rva, &res.tramp_bytes);
                // x86 absolute address references (string literal & IAT slot) must emit 4-byte PE base relocs
                CHECKF(res.base_relocs.count >= 2, "PE x86 %s expected >=2 base relocs, got %u",
                       bname, res.base_relocs.count);
                for (u32 ri = 0; ri < res.base_relocs.count; ++ri) {
                    const GrowReloc& gr = res.base_relocs.data[ri];
                    CHECK(gr.width == 4);
                    CHECK(gr.rva >= res.alloc_rva && gr.rva + 4 <= res.alloc_rva + res.code_bytes.count);
                }
                const WalkStats st = verify_code_bfs(&p.img, res.alloc_rva, &res.code_bytes, loop_rva, exit_iat);
                CHECKF(st.insns > 0 && st.invalid == 0 && st.hit_ret_or_jmp,
                       "PE x86 %s grow decode failed (insns=%u invalid=%u)", bname, st.insns, st.invalid);
                CHECKF(st.hit_call_target, "PE x86 %s did not resolve call to fx_loop (0x%X)", bname, loop_rva);
                CHECKF(st.hit_iat_ref, "PE x86 %s did not reference ExitProcess IAT (0x%X)", bname, exit_iat);
            }
            recompile_result_free(&res);
        }
    }

    close_fx(&p, &a, &db);
}

TEST(test_crecompile_elf_x64, "crecompile: ELF x64 (clang + tcc, in-place + grow)") {
    Program p = {};
    Analysis a = {};
    Database db = {};
    if (!open_fx(&p, &a, &db, "elf_basic_x64.elf")) return;

    const u32 fn = find_func_by_name(&p, &a, "fx_recursive");
    const u32 fn_strlen = find_func_by_name(&p, &a, "fx_strlen");
    CHECK(fn != NONE && fn_strlen != NONE);
    if (fn == NONE || fn_strlen == NONE) { close_fx(&p, &a, &db); return; }

    const Rva fn_rva = a.funcs[fn].start;
    const Rva strlen_rva = a.funcs[fn_strlen].start;
    Rva grow_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
    if (grow_rva == RVA_NONE) grow_rva = (p.img.mem_size + 0xFFFu) & ~0xFFFu;
    const GrowCursor grow = { grow_rva, 0, grow_align(&p.img, p.file.data, p.file.size) };

    CHECKF(tcc_available(ARCH_X64, FMT_ELF), "TinyCC x64 ELF DLL should be available");
    const u8 backends[2] = { RECOMP_CLANG, RECOMP_TCC };

    for (u32 bi = 0; bi < 2; ++bi) {
        const u8 backend = backends[bi];
        if (backend == RECOMP_TCC && !tcc_available(ARCH_X64, FMT_ELF)) continue;
        const char* bname = recompile_backend_name(backend);

        // 1. In-place
        {
            RecompileOpts opts = {};
            opts.backend = backend;
            opts.prefer_in_place = true;
            RecompileResult res = {};
            const char* small_c = "int fx_recursive(int n) { return n * 2 + 3; }\n";
            const bool ok = recompile_function(&p, &a, &db, fn, small_c, &grow, &opts, &res);
            CHECKF(ok && res.ok, "ELF x64 %s in-place failed: %s", bname, res.err);
            if (ok) {
                CHECK(!res.grew);
                CHECK(res.alloc_rva == fn_rva);
                CHECK(res.code_bytes.count == res.orig_func_size);
                const WalkStats st = verify_code_bfs(&p.img, res.alloc_rva, &res.code_bytes, RVA_NONE, RVA_NONE);
                CHECKF(st.insns > 0 && st.invalid == 0 && st.hit_ret_or_jmp,
                       "ELF x64 %s in-place decode failed", bname);
            }
            recompile_result_free(&res);
        }

        // 2. Growth with string literal + call to fx_strlen
        {
            RecompileOpts opts = {};
            opts.backend = backend;
            opts.prefer_in_place = false;
            RecompileResult res = {};
            const char* grow_c =
                "int fx_recursive(int n) {\n"
                "    const char* s = \"elf x64 recompiled string!\";\n"
                "    return (int)fx_strlen(s) + n * 4;\n"
                "}\n";
            const bool ok = recompile_function(&p, &a, &db, fn, grow_c, &grow, &opts, &res);
            CHECKF(ok && res.ok, "ELF x64 %s grow failed: %s", bname, res.err);
            if (ok) {
                CHECK(res.grew);
                CHECK(res.alloc_rva == grow_rva);
                CHECK(bytes_contain_str(&res.code_bytes, "elf x64 recompiled string!"));
                verify_trampoline(&p.img, fn_rva, grow_rva, &res.tramp_bytes);
                const WalkStats st = verify_code_bfs(&p.img, res.alloc_rva, &res.code_bytes, strlen_rva, RVA_NONE);
                CHECKF(st.insns > 0 && st.invalid == 0 && st.hit_ret_or_jmp,
                       "ELF x64 %s grow decode failed (insns=%u invalid=%u)", bname, st.insns, st.invalid);
                CHECKF(st.hit_call_target, "ELF x64 %s did not resolve call to fx_strlen (0x%X)", bname, strlen_rva);
            }
            recompile_result_free(&res);
        }
    }

    close_fx(&p, &a, &db);
}

TEST(test_crecompile_elf_x86, "crecompile: ELF x86 (clang + tcc, in-place + grow)") {
    Program p = {};
    Analysis a = {};
    Database db = {};
    if (!open_fx(&p, &a, &db, "elf_basic_x86.elf")) return;

    const u32 fn = find_func_by_name(&p, &a, "fx_recursive");
    const u32 fn_strlen = find_func_by_name(&p, &a, "fx_strlen");
    CHECK(fn != NONE && fn_strlen != NONE);
    if (fn == NONE || fn_strlen == NONE) { close_fx(&p, &a, &db); return; }

    const Rva fn_rva = a.funcs[fn].start;
    const Rva strlen_rva = a.funcs[fn_strlen].start;
    Rva grow_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
    if (grow_rva == RVA_NONE) grow_rva = (p.img.mem_size + 0xFFFu) & ~0xFFFu;
    const GrowCursor grow = { grow_rva, 0, grow_align(&p.img, p.file.data, p.file.size) };

    CHECKF(tcc_available(ARCH_X86, FMT_ELF), "TinyCC x86 ELF DLL should be available");
    const u8 backends[2] = { RECOMP_CLANG, RECOMP_TCC };

    for (u32 bi = 0; bi < 2; ++bi) {
        const u8 backend = backends[bi];
        if (backend == RECOMP_TCC && !tcc_available(ARCH_X86, FMT_ELF)) continue;
        const char* bname = recompile_backend_name(backend);

        // 1. In-place
        {
            RecompileOpts opts = {};
            opts.backend = backend;
            opts.prefer_in_place = true;
            RecompileResult res = {};
            const char* small_c = "int fx_recursive(int n) { return n + 11; }\n";
            const bool ok = recompile_function(&p, &a, &db, fn, small_c, &grow, &opts, &res);
            CHECKF(ok && res.ok, "ELF x86 %s in-place failed: %s", bname, res.err);
            if (ok) {
                CHECK(!res.grew);
                CHECK(res.alloc_rva == fn_rva);
                const WalkStats st = verify_code_bfs(&p.img, res.alloc_rva, &res.code_bytes, RVA_NONE, RVA_NONE);
                CHECKF(st.insns > 0 && st.invalid == 0 && st.hit_ret_or_jmp,
                       "ELF x86 %s in-place decode failed", bname);
            }
            recompile_result_free(&res);
        }

        // 2. Growth with string literal + call to fx_strlen
        {
            RecompileOpts opts = {};
            opts.backend = backend;
            opts.prefer_in_place = false;
            RecompileResult res = {};
            const char* grow_c =
                "int fx_recursive(int n) {\n"
                "    const char* s = \"elf x86 recompiled string!\";\n"
                "    return (int)fx_strlen(s) + n;\n"
                "}\n";
            const bool ok = recompile_function(&p, &a, &db, fn, grow_c, &grow, &opts, &res);
            CHECKF(ok && res.ok, "ELF x86 %s grow failed: %s", bname, res.err);
            if (ok) {
                CHECK(res.grew);
                CHECK(res.alloc_rva == grow_rva);
                CHECK(bytes_contain_str(&res.code_bytes, "elf x86 recompiled string!"));
                verify_trampoline(&p.img, fn_rva, grow_rva, &res.tramp_bytes);
                const WalkStats st = verify_code_bfs(&p.img, res.alloc_rva, &res.code_bytes, strlen_rva, RVA_NONE);
                CHECKF(st.insns > 0 && st.invalid == 0 && st.hit_ret_or_jmp,
                       "ELF x86 %s grow decode failed (insns=%u invalid=%u)", bname, st.insns, st.invalid);
                CHECKF(st.hit_call_target, "ELF x86 %s did not resolve call to fx_strlen (0x%X)", bname, strlen_rva);
            }
            recompile_result_free(&res);
        }
    }

    close_fx(&p, &a, &db);
}

// New writable data (statics) never lands in executable memory: it goes to its own `.pgdata` pages, the code stays
// in place when it fits (else `.pgpatch`), and vcs_alloc with the same sizes hands out the same RVAs.
TEST(test_crecompile_pgdata, "crecompile: writable data goes to .pgdata (PE x64 / x86, clang + tcc)") {
    const char* fixtures[2] = { "basic_x64_o2.exe", "basic_x86_o2.exe" };
    for (u32 fi = 0; fi < 2; ++fi) {
        Program p = {};
        Analysis a = {};
        Database db = {};
        if (!open_fx(&p, &a, &db, fixtures[fi])) continue;
        const u32 fn = find_func_by_name(&p, &a, "fx_recursive");
        CHECK(fn != NONE);
        if (fn == NONE) { close_fx(&p, &a, &db); continue; }
        const Rva fn_rva = a.funcs[fn].start;
        const Rva grow_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
        const u32 align = grow_align(&p.img, p.file.data, p.file.size);
        CHECK(grow_rva != RVA_NONE && align == 0x1000);
        const GrowCursor grow = { grow_rva, 0x24, align };      // mid-page cursor: data still gets a page of its own

        const u8 backends[2] = { RECOMP_CLANG, RECOMP_TCC };
        for (u32 bi = 0; bi < 2; ++bi) {
            const u8 backend = backends[bi];
            if (backend == RECOMP_TCC && !tcc_available(p.img.arch, FMT_PE)) continue;
            const char* bname = recompile_backend_name(backend);
            RecompileOpts opts = {};
            opts.backend = backend;

            // 1. Uninitialized static: code in place (if it fits), the counter on the next page boundary.
            {
                RecompileResult res = {};
                const char* bss_c = "static int calls;\nint fx_recursive(int n) { calls += n; return calls; }\n";
                const bool ok = recompile_function(&p, &a, &db, fn, bss_c, &grow, &opts, &res);
                CHECKF(ok && res.ok, "%s %s static failed: %s", fixtures[fi], bname, res.err);
                if (ok) {
                    CHECK(res.data_rva != RVA_NONE && res.data_rva % align == 0 && res.data_bytes.count >= 4);
                    if (!res.grew) CHECK(res.alloc_rva == fn_rva && res.data_rva == grow_rva + 0x1000);
                    const Rva code_rva = res.grew ? res.alloc_rva : fn_rva;
                    const WalkStats st = verify_code_bfs(&p.img, code_rva, &res.code_bytes, RVA_NONE, res.data_rva);
                    // x86 may use `mov eax, [moffs32]`, which has no decoded memory target: look for the address.
                    bool abs_ref = false;
                    const u32 data_va32 = (u32)(p.img.base + res.data_rva);
                    for (u32 i = 0; p.img.arch == ARCH_X86 && i + 4 <= res.code_bytes.count; ++i)
                        if (!memcmp(res.code_bytes.data + i, &data_va32, 4)) abs_ref = true;
                    CHECKF(st.invalid == 0 && (st.hit_iat_ref || abs_ref), "%s %s: code doesn't reference .pgdata 0x%X",
                           fixtures[fi], bname, res.data_rva);
                }
                recompile_result_free(&res);
            }

            // 2. Initialized static with growth forced: code at the cursor, data on the following page.
            {
                opts.prefer_in_place = false;
                RecompileResult res = {};
                const char* data_c =
                    "static int table[4] = { 0x11223344, 0x55667788, 0x0A0B0C0D, 0x01020304 };\n"
                    "int fx_recursive(int n) { table[n & 3] += n; return table[(n + 1) & 3]; }\n";
                const bool ok = recompile_function(&p, &a, &db, fn, data_c, &grow, &opts, &res);
                CHECKF(ok && res.ok, "%s %s initialized static failed: %s", fixtures[fi], bname, res.err);
                if (ok) {
                    CHECK(res.grew && res.alloc_rva == grow_rva + 0x30);
                    CHECK(res.data_rva == grow_rva + 0x1000);
                    const u8 init[8] = { 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55 };
                    bool found = false;
                    for (u32 i = 0; i + sizeof(init) <= res.data_bytes.count; ++i)
                        if (!memcmp(res.data_bytes.data + i, init, sizeof(init))) found = true;
                    CHECKF(found, "%s %s: initializer not in .pgdata bytes", fixtures[fi], bname);
                    CHECK(!bytes_contain_str(&res.code_bytes, "\x44\x33\x22\x11\x88\x77\x66\x55"));
                    for (u32 i = 0; i < res.base_relocs.count; ++i) {
                        const Rva r = res.base_relocs.data[i].rva;
                        CHECK((r >= res.alloc_rva && r < res.alloc_rva + res.code_bytes.count) ||
                              (r >= res.data_rva && r < res.data_rva + res.data_bytes.count));
                    }

                    PatchVcs v = {};
                    vcs_init(&v);
                    v.grow_cursor = grow.cursor;
                    Rva rx = RVA_NONE, rw = RVA_NONE;
                    CHECK(vcs_alloc(&v, grow_rva, align, res.code_bytes.count, res.data_bytes.count, &rx, &rw));
                    CHECK(rx == res.alloc_rva && rw == res.data_rva);
                    CHECK(v.grow_cursor == 0x2000 && v.grow_align == align);
                    vcs_free(&v);
                }
                recompile_result_free(&res);
                opts.prefer_in_place = true;
            }

            // 3. Writable data without growth fails clearly.
            {
                RecompileResult res = {};
                const char* bss_c = "static int calls;\nint fx_recursive(int n) { calls += n; return calls; }\n";
                const bool ok = recompile_function(&p, &a, &db, fn, bss_c, nullptr, &opts, &res);
                CHECK(!ok && strstr(res.err, ".pgdata") != nullptr);
                recompile_result_free(&res);
            }
        }
        close_fx(&p, &a, &db);
    }
}

namespace {
struct CrThreadJob {
    RecompileJob* job;
    RecompileResult* res;
    bool ok;
};

DWORD WINAPI cr_compile_thread(void* p) {
    CrThreadJob* t = (CrThreadJob*)p;
    t->ok = recompile_job_compile(t->job, t->res);
    return 0;
}
}  // namespace

// The Edit function panel's background test compile: prepare + link here, compile on another thread; the bytes match
// the one-call path and a syntax error comes back with its remapped line.
TEST(test_crecompile_job_thread, "crecompile: job API, compile on a worker thread") {
    Program p = {};
    Analysis a = {};
    Database db = {};
    if (!open_fx(&p, &a, &db, "basic_x64_o2.exe")) return;
    const u32 fn = find_func_by_name(&p, &a, "fx_recursive");
    CHECK(fn != NONE);
    if (fn == NONE || !tcc_available(ARCH_X64, FMT_PE)) { close_fx(&p, &a, &db); return; }
    Rva grow_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
    if (grow_rva == RVA_NONE) grow_rva = (p.img.mem_size + 0xFFFu) & ~0xFFFu;
    const GrowCursor grow = { grow_rva, 0, grow_align(&p.img, p.file.data, p.file.size) };

    RecompileOpts opts = {};
    opts.backend = RECOMP_TCC;
    const char* src = "int fx_recursive(int n) { return n * 5 + 3; }\n";
    RecompileResult direct = {};
    const bool direct_ok = recompile_function(&p, &a, &db, fn, src, &grow, &opts, &direct);
    CHECKF(direct_ok, "direct compile failed: %s", direct.err);

    RecompileResult res = {};
    RecompileJob* job = recompile_job_prepare(&p, &a, &db, fn, src, &opts, &res);
    CHECKF(job != nullptr, "prepare failed: %s", res.err);
    if (job) {
        CrThreadJob t = { job, &res, false };
        HANDLE th = CreateThread(nullptr, 0, cr_compile_thread, &t, 0, nullptr);
        CHECK(th != nullptr);
        if (th) {
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
        }
        CHECKF(t.ok, "worker compile failed: %s", res.err);
        const bool linked = t.ok && recompile_job_link(job, &p, &a, &db, &grow, &res);
        CHECKF(linked && res.ok, "link failed: %s", res.err);
        if (linked && direct_ok) {
            CHECK(res.grew == direct.grew && res.alloc_rva == direct.alloc_rva);
            CHECK(res.code_bytes.count == direct.code_bytes.count &&
                  !memcmp(res.code_bytes.data, direct.code_bytes.data, direct.code_bytes.count));
        }
        recompile_job_free(job);
    }
    recompile_result_free(&res);
    recompile_result_free(&direct);

    const char* bad = "int fx_recursive(int n) {\n    int x = n +;\n    return x;\n}\n";
    job = recompile_job_prepare(&p, &a, &db, fn, bad, &opts, &res);
    CHECK(job != nullptr);
    if (job) {
        CHECK(!recompile_job_compile(job, &res));
        CHECKF(strstr(res.err, "line 2") != nullptr, "expected 'line 2' in: %s", res.err);
        CHECK(!recompile_job_link(job, &p, &a, &db, &grow, &res));
        recompile_job_free(job);
    }
    recompile_result_free(&res);
    close_fx(&p, &a, &db);
}
