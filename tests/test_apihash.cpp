// API hashing (analysis/apihash.h): the catalog against published test vectors (HashDB's TEST_1 over the alphabet,
// constants from the libraries' sources), and the hashimp fixture's schemes found, cracked and named.
#include "test.h"
#include "analysis/apihash.h"
#include "analysis/dynimport.h"
#include "analysis/lowlevel.h"
#include "api/api.h"
#include <stdio.h>
#include <string.h>

namespace {

const char* const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

u64 row_hash(const char* algo, const char* s, u8 form = 0) {
    const u8 id = apihash_algo_find(algo);
    CHECKF(id != 0, "row %s", algo);
    const ApiHashScheme sc = { id, form, apihash_algo_seed(id), 0 };
    return apihash_name(&sc, s);
}

u64 seeded(const char* algo, const char* s, u64 seed, u8 form = 0, u32 key = 0) {
    const ApiHashScheme sc = { apihash_algo_find(algo), form, seed, key };
    return apihash_name(&sc, s);
}

bool open_fx(CmdCtx* ctx, const char* file) {
    ctx_init(ctx, SRC_CLI);
    ctx->deterministic = true;
    ctx->load.no_debug_info = true;         // names from the analysis, not the PDB
    char path[512], err[512];
    const bool ok = ctx_open(ctx, fixture_path(file, path, sizeof(path)), nullptr, false, err, sizeof(err));
    CHECKF(ok, "open %s: %s", file, err);
    if (ok) ctx->db_path[0] = 0;
    return ok;
}

const DynImport* hash_named(const Analysis* a, const char* name, u32 nth = 0) {
    for (u32 i = 0; i < a->dynimport_count; ++i) {
        const DynImport& d = a->dynimports[i];
        if (d.kind == DI_HASH && d.name && !strcmp(d.name, name) && !nth--) return &d;
    }
    return nullptr;
}

}  // namespace

TEST(test_apihash_vectors, "apihash: catalog test vectors") {
    // HashDB TEST_1 (the alphabet, no NUL).
    const struct { const char* algo; u64 v; } t1[] = {
        { "ror13_add", 2879724916u }, { "add_ror13", 3953483048u }, { "rol3_xor", 831512572u },
        { "djb2_uppercase", 0x07AB31C2u }, { "djb2_lowercase", 0xD87D4BEFu }, { "mamon_hash", 3726794573u },
        { "tonepipeshell_alt", 3702427595u }, { "sdbm", 3172443423u }, { "emotet_mul_65599_xor_19ad760", 3163386495u },
        { "revil_010F", 385258u }, { "fnv1", 116207608u }, { "fnv1a", 2603339342u }, { "crc32", 532866770u },
        { "crc32_bzip2", 2691965320u }, { "crc32_mpeg_2", 1603001975u }, { "permutations_82f63b78", 1838188878u },
        { "carbanak", 204821865u }, { "deedrat_export_name", 1493252751u }, { "brc4_1_4_5", 3471553803u },
        { "babbleloader", 4238996181u }, { "babbleloader_0125", 3847507269u }, { "murmur2a", 2524534739u },
        { "lockbit3_C8B32494_string", 1345844799u }, { "lockbit4_0225", 3370265577u }, { "smt_api_hashing", 797271551u },
    };
    for (const auto& t : t1) {
        const u64 h = row_hash(t.algo, ALPHABET);
        CHECKF(h == t.v, "%s: 0x%llX, want 0x%llX", t.algo, (unsigned long long)h, (unsigned long long)t.v);
    }
    // Seeded rows with HashDB's per-file seeds (the conti / murmur3 variants), lowercased murmur3 (conti_mm3).
    CHECK(seeded("murmur2a", ALPHABET, 0x5B2D) == 3350281850u);
    CHECK(seeded("murmur2a", ALPHABET, 0xB801FCDA) == 384343055u);
    CHECK(seeded("murmur2a", ALPHABET, 0xE9FF0077) == 3760887415u);
    CHECK(seeded("murmur3", ALPHABET, 0x4CDC03) == 0x991F78B3u);
    CHECK(seeded("murmur3", ALPHABET, 0x93FB64) == 0x2113849Fu);
    CHECK(seeded("murmur3", ALPHABET, 0xDEADC0DE) == 1653390361u);
    CHECK(seeded("murmur3", ALPHABET, 0xE9FF0077, AHN_LOWER) == 60915229u);

    // Libraries (constants from their sources / generators).
    CHECK(row_hash("metasploit", "LoadLibraryA") == 0);                                     // needs its module
    const u8 msf = apihash_algo_find("metasploit");
    const ApiHashScheme ms = { msf, 0, 0, 0 };
    CHECK(apihash_name(&ms, "LoadLibraryA", "kernel32.dll") == 0x0726774Cu);
    CHECK(apihash_name(&ms, "WSAStartup", "ws2_32.dll") == 0x006B8029u);
    CHECK(apihash_name(&ms, "WinExec", "kernel32.dll") == 0x876F8B31u);
    const ApiHashScheme mi = { apihash_algo_find("metasploit_iv"), 0, 0, 0 };
    CHECK(apihash_name(&mi, "LoadLibraryA", "kernel32.dll") == 0xA22C85D0u);                // since 2026-04, IV 0
    CHECK(row_hash("ror13_add", "LoadLibraryA") == 0xEC0E4E8Eu);                            // ReflectiveLoader
    CHECK(row_hash("ror13_add", "GetProcAddress") == 0x7C0DFCAAu);
    CHECK(row_hash("ror13_add_sub20", "kernel32.dll", AHN_WIDE) == 0x6A4ABC5Bu);           // KERNEL32DLL_HASH
    CHECK(row_hash("ror13_add", "ntdll.dll", AHN_WIDE | AHN_UPPER) == 0x3CFA685Du);
    CHECK(seeded("syswhispers", "ZwClose", 0x12345678) == 0x0C94F5F5u);
    CHECK(row_hash("djb2_64", "NtAllocateVirtualMemory") == 0xF5BD373480A6B89Bull);         // Hell's Gate
    CHECK(row_hash("djb2_64", "NtWriteVirtualMemory") == 0x68A3C2BA486F0741ull);            // TartarusGate
    CHECK(seeded("djb2", "NtAllocateVirtualMemory", 0x5381) == 0x2B73D648u);               // VXUG asm
    CHECK(seeded("djb2", "NtCreateThreadEx", 5381, 0, 0x41424344) == 0x8A4E6274u);         // RecycledGate
    CHECK(seeded("djb2", "NtCreateSection", 5381, 0, 0x41424344) == 0x916C6394u);
    CHECK(row_hash("inline_syscall", "NtAllocateVirtualMemory") == 0x7EA69E72u);
    CHECK(row_hash("inline_syscall", "ZwAllocateVirtualMemory") == 0x7EA69E72u);
    CHECK(row_hash("fnv1a", "fx_exported_mul") != seeded("fnv1a", "fx_exported_mul", 0x2F6B19C7));
    CHECK(seeded("fnv1a", "fx_exported_mul", 0x2F6B19C7) == 0x3D76EBFCu);                  // lazy_importer, dynimp.c
    CHECK(fnv1a32_str("FooBar", FNV1A32_BASIS, true) == seeded("fnv1a", "FooBar", FNV1A32_BASIS, AHN_LOWER));

    // Forms, text, rows by features.
    u8 b[32];
    CHECK(apihash_form("NtClose", AHN_SKIP2 | AHN_NUL, b, sizeof(b)) == 6 && b[0] == 'C' && b[5] == 0);
    CHECK(apihash_form("ab", AHN_WIDE | AHN_UPPER | AHN_NUL, b, sizeof(b)) == 6 && b[0] == 'A' && b[1] == 0 && b[2] == 'B');
    CHECK(apihash_form("NtX", AHN_STRIP_NT, b, sizeof(b)) == 1 && apihash_form("Foo", AHN_STRIP_NT, b, sizeof(b)) == 3);
    char t[128];
    const ApiHashScheme rg = { apihash_algo_find("djb2"), AHN_NUL, 0x5381, 0x41424344 };
    CHECK(!strcmp(apihash_scheme_text(&rg, t, sizeof(t)), "djb2 +nul seed 0x5381 key 0x41424344"));
    ApiHashFeatures f = {};
    f.rot = 1ull << 13;
    u8 rows[64];
    const u32 n = apihash_rows_for(&f, rows, 64);
    bool has_ror13 = false, has_fnv = false;
    for (u32 i = 0; i < n; ++i) {
        has_ror13 |= rows[i] == apihash_algo_find("ror13_add");
        has_fnv |= rows[i] == apihash_algo_find("fnv1a");
    }
    CHECK(has_ror13 && !has_fnv);
    apihash_features_add_imm(&f, apihash_obf2_mul(apihash_obf2_salt(309), 2));
    bool has_obf = false;
    const u32 n2 = apihash_rows_for(&f, rows, 64);
    for (u32 i = 0; i < n2; ++i) has_obf |= rows[i] == apihash_algo_find("obfusheader");
    CHECK(has_obf);
}

// Cracking alone: a seed / key only counts for its group, one strong crack is believed, a single weak one isn't.
TEST(test_apihash_crack, "apihash: crack candidates") {
    ApiHashFeatures f = {};
    apihash_features_add_imm(&f, FNV1A32_PRIME);
    const u64 h1 = seeded("fnv1a", "GetTickCount64", 0x5D21E0A3), h2 = seeded("fnv1a", "CloseHandle", 0x11111111);
    u64 rows[2];
    apihash_row_mask(&f, rows);
    const ApiHashSeed seeds[] = { { 0x5D21E0A3, 1, false, { rows[0], rows[1] } }, { 0x11111111, 2, false, { rows[0], rows[1] } } };
    const ApiHashCand c[] = {
        { h1, 1, true, false },             // its group's basis: cracked
        { h2, 1, true, false },             // basis of group 2 only: not cracked in group 1
        { h2, 2, false, false },            // group 2, weak, alone: not believed
        { 0x12345678, 1, true, false },
    };
    ApiHashResult r[4];
    apihash_crack(&f, seeds, 2, c, 4, r);
    CHECKF(r[0].name && !strcmp(r[0].name, "GetTickCount64") && r[0].scheme.seed == 0x5D21E0A3, "group seed");
    CHECKF(!r[1].name, "other group's seed: %s", r[1].name ? r[1].name : "-");
    CHECKF(!r[2].name, "single weak crack: %s", r[2].name ? r[2].name : "-");
    CHECK(!r[3].name && r[3].scheme.algo == apihash_algo_find("fnv1a"));     // leftover: the best scheme
}

// The fixture: every scheme's constants cracked, at their sites, with the scheme they use.
TEST(test_apihash_fixture, "apihash: hashimp fixture") {
    const char* exes[] = { "hashimp_x64_o2.exe", "hashimp_x86_o2.exe" };
    for (const char* exe : exes) {
        CmdCtx ctx;
        if (!open_fx(&ctx, exe)) continue;
        const Analysis* a = ctx.an;
        const struct { const char* name; const char* algo; } want[] = {
            { "GetTickCount", "metasploit" }, { "Beep", "metasploit" },
            { "LoadLibraryA", "ror13_add" }, { "GetProcAddress", "ror13_add" }, { "VirtualAlloc", "ror13_add" },
            { "GetCurrentProcessId", "crc32" }, { "CloseHandle", "crc32" },
            { "GetCurrentThreadId", "sdbm" }, { "GetTickCount", "sdbm" },
            { "NtCreateThreadEx", "djb2" }, { "NtResumeThread", "djb2" },
            { "NtAllocateVirtualMemory", "djb2_64" }, { "NtProtectVirtualMemory", "djb2_64" },
            { "ZwClose", "syswhispers" }, { "ZwAllocateVirtualMemory", "syswhispers" }, { "ZwWriteVirtualMemory", "syswhispers" },
            { "GetCurrentProcessId", "obfusheader" },
        };
        for (const auto& w : want) {
            const DynImport* d = nullptr;
            // x86 keeps Hell's Gate's 64-bit hashes in two halves: the low one is djb2 with the seed's low half.
            const bool x86_low = strstr(exe, "x86") && !strcmp(w.algo, "djb2_64");
            for (u32 k = 0; k < 4 && !d; ++k) {
                const DynImport* x = hash_named(a, w.name, k);
                if (x && (!strcmp(apihash_algo_name(x->algo), w.algo) || (x86_low && !strcmp(apihash_algo_name(x->algo), "djb2"))))
                    d = x;
            }
            CHECKF(d, "%s: %s by %s", exe, w.name, w.algo);
        }
        // The module hash of ReflectiveLoader, inline_syscall's section (NtX or ZwX: they hash alike).
        bool k32 = false;
        u32 sysc = 0;
        for (u32 i = 0; i < a->dynimport_count; ++i) {
            const DynImport& d = a->dynimports[i];
            if (d.kind != DI_HASH) continue;
            k32 |= (d.flags & DIF_MODULE_HASH) && d.lib && !_stricmp(d.lib, "kernel32.dll");
            sysc += d.func == NONE && d.name && d.algo == apihash_algo_find("inline_syscall");
        }
        CHECKF(k32, "%s: kernel32 module hash", exe);
        CHECKF(sysc == 3, "%s: _sysc hashes %u", exe, sysc);
        // Metasploit: the call through the resolver is named; SysWhispers stubs take their function's name.
        const DynImport* gt = nullptr;
        for (u32 k = 0; k < 4 && !gt; ++k) {
            const DynImport* x = hash_named(a, "GetTickCount", k);
            if (x && x->algo == apihash_algo_find("metasploit")) gt = x;
        }
        CHECKF(gt && gt->use != RVA_NONE, "%s: msf call", exe);
        const DynImport* cl = hash_named(a, "ZwClose");
        CHECKF(cl && (cl->flags & DIF_SYSCALL), "%s: syscall flag", exe);
        char buf[256];
        const char* fn = cl && cl->func != NONE ? an_func_name(a, cl->func, buf, sizeof(buf)) : nullptr;
        CHECKF(fn && !strcmp(fn, "NtClose"), "%s: stub name %s", exe, fn ? fn : "-");
        // Comment at a site, the command.
        const char* c = gt ? an_auto_comment(a, gt->site, buf, sizeof(buf)) : nullptr;
        CHECKF(c && strstr(c, "GetTickCount") && strstr(c, "metasploit"), "%s: comment %s", exe, c ? c : "-");
        CmdOut o;
        out_init(&o, false, 0);
        CHECK(cmd_run_line(&ctx, "dynimports --kind hash", &o) && strstr(o.buf.data, "syswhispers seed 0x5C2F8A1D") &&
              strstr(o.buf.data, "(syscall)"));
        out_free(&o);
        ctx_free(&ctx);
    }
}
