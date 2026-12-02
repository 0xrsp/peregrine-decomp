// NativeAOT / GraalVM native-image runtime metadata (analysis/nativeaot.h, graalvm.h, aot.h): decoder unit checks,
// the fixtures of tools/gen_aot_fixtures.ps1 (committed under tests/fixtures/managed/aot, graal; the full set in
// %PEREGRINE_CORPUS%) and a mutation fuzz of the parsers over those fixtures.
#include "test.h"
#include "managed_fixtures_b.h"
#include "analysis/aot.h"
#include "analysis/graalvm.h"
#include "analysis/nativeaot.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

void add_site(void* user, Rva rva) {
    Rva* s = (Rva*)user;
    if (s[0] < 7) s[1 + s[0]++] = rva;
}

// A fixture of tools/gen_aot_fixtures.ps1: committed (tests/fixtures/managed/aot, graal; tools/slim_fixtures.py) or
// in the corpus. A PDB next to the image is materialized first so the loader finds it beside the inflated copy.
bool corpus_file(const char* rel, char* out, u32 cap) {
    char pdb[600], tmp[1024];
    snprintf(pdb, sizeof(pdb), "%s", rel);
    if (char* dot = strrchr(pdb, '.')) {
        strcpy(dot, ".pdb");
        mfb_fixture_find(pdb, tmp, sizeof(tmp));
    }
    return mfb_fixture_find(rel, out, cap) != nullptr;
}

u8* read_all(const char* path, u64* size) {
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    *size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(*size ? *size : 1);
    if (d && fread(d, 1, *size, f) != *size) { free(d); d = nullptr; }
    fclose(f);
    return d;
}

bool open_corpus(const char* rel, Program* p) {
    char path[700], err[256];
    if (!corpus_file(rel, path, sizeof(path))) return false;
    wchar_t w[700];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 700);
    return program_open(p, w, err, sizeof(err));
}

u32 refs_to(const Analysis* a, Rva rva) {
    u32 first;
    return an_xrefs_to(a, rva, &first);
}

// String literal (scan or runtime) whose text equals `text`, or NONE.
u32 find_string(const Analysis* a, const char* text) {
    char buf[512];
    for (u32 i = 0; i < a->string_count; ++i) {
        an_string_text(a, i, buf, sizeof(buf));
        if (!strcmp(buf, text)) return i;
    }
    return NONE;
}

u32 func_named(const Analysis* a, const char* name) {
    char buf[512];
    for (u32 f = 0; f < a->func_count; ++f)
        if (!strcmp(an_func_name(a, f, buf, sizeof(buf)), name)) return f;
    return NONE;
}

}  // namespace

TEST(test_aot_decoders, "aot: native-format integers, rehydration, java hash") {
    const u8 a[] = { 0x0A };
    u32 v = 0;
    CHECK(nao_read_unsigned(a, a + 1, &v) == 1 && v == 5);
    const u8 b[] = { 0x21, 0x03 };                      // 200 << 2 | 1
    CHECK(nao_read_unsigned(b, b + 2, &v) == 2 && v == 200);
    CHECK(nao_read_unsigned(b, b + 1, &v) == 0);        // truncated
    const u8 c[] = { 0x0F, 0x78, 0x56, 0x34, 0x12 };
    CHECK(nao_read_unsigned(c, c + 5, &v) == 5 && v == 0x12345678);
    const u8 d[] = { 0x1F };                            // invalid length marker
    CHECK(nao_read_unsigned(d, d + 1, &v) == 0);
    i32 s = 0;
    const u8 e[] = { 0xFE };
    CHECK(nao_read_signed(e, e + 1, &s) == 1 && s == -1);
    const u8 f[] = { 0xFD, 0xFF };                      // -1 in two bytes
    CHECK(nao_read_signed(f, f + 2, &s) == 2 && s == -1);

    // Dehydrated stream at 0x100 -> destination 0x800, fixup table after the stream.
    static u8 mem[0x1000];
    memset(mem, 0, sizeof(mem));
    const u64 base = 0x140000000ull;
    i32 rel = 0x700;
    memcpy(mem + 0x100, &rel, 4);
    u32 p = 0x104;
    const u8 copy3[] = { 0x18, 'A', 'B', 'C' };
    memcpy(mem + p, copy3, 4); p += 4;
    mem[p++] = 0x29;                                    // zero fill 5
    mem[p++] = 0x0D;                                    // one inline pointer
    rel = (i32)(0x400 - p);
    memcpy(mem + p, &rel, 4); p += 4;
    mem[p++] = 0x03;                                    // pointer through fixup 0
    mem[p++] = 0x02;                                    // relative pointer through fixup 0
    mem[p++] = 0xE8; mem[p++] = 12;                     // copy 40 (extended payload)
    for (u32 i = 0; i < 40; ++i) mem[p++] = (u8)(0x80 + i);
    const u32 end = p;
    rel = (i32)(0x500 - end);
    memcpy(mem + end, &rel, 4);
    Rva dest = 0;
    u32 size = 0;
    Rva sites[8] = {};
    CHECK(nao_rehydrate(mem, sizeof(mem), base, 8, 0x100, end - 0x100, true, &dest, &size, add_site, sites));
    CHECK(dest == 0x800 && size == 3 + 5 + 8 + 8 + 4 + 40);
    CHECK(!memcmp(mem + 0x800, "ABC\0\0\0\0\0", 8));
    u64 ptr = 0;
    memcpy(&ptr, mem + 0x808, 8);
    CHECK(ptr == base + 0x400);
    memcpy(&ptr, mem + 0x810, 8);
    CHECK(ptr == base + 0x500);
    memcpy(&rel, mem + 0x818, 4);
    CHECK(rel == 0x500 - 0x818);
    CHECK(mem[0x81C] == 0x80 && mem[0x81C + 39] == 0x80 + 39);
    CHECK(sites[0] == 2 && sites[1] == 0x808 && sites[2] == 0x810);
    // Truncated stream / fixup index outside the image / unknown command: rejected, nothing written past the end.
    CHECK(!nao_rehydrate(mem, sizeof(mem), base, 8, 0x100, 6, false, &dest, &size, nullptr, nullptr));
    mem[0x104] = 0x07;
    CHECK(!nao_rehydrate(mem, sizeof(mem), base, 8, 0x100, end - 0x100, false, &dest, &size, nullptr, nullptr));
    mem[0x104] = 0x03 | (31 << 3);                      // fixup index with 3 extra payload bytes
    mem[0x105] = mem[0x106] = mem[0x107] = 0xFF;
    CHECK(!nao_rehydrate(mem, sizeof(mem), base, 8, 0x100, end - 0x100, false, &dest, &size, nullptr, nullptr));
    CHECK(!nao_rehydrate(mem, sizeof(mem), base, 8, 0xFFE, 0x10, false, &dest, &size, nullptr, nullptr));

    CHECK(gvm_java_hash((const u8*)"java.lang.String", 16, false) == 0x473E3665);
    const u8 u16[] = { 'h', 0, 'i', 0 };
    CHECK(gvm_java_hash(u16, 2, true) == gvm_java_hash((const u8*)"hi", 2, false));
    CHECK(!strcmp(nao_section_name(nao_blob_section(NAO_BLOB_STACKTRACE_MAP)), "StackTraceMethodRvaToTokenMapping"));
}

// NativeAOT fixtures: .NET 8 / 9 / 10, with (st) and without (nost) stack-trace metadata.
TEST(test_aot_nativeaot_fixtures, "aot: NativeAOT fixtures") {
    static const struct { const char* file; u8 dotnet; bool st; } fx[] = {
        { "aot/nao_net8_st.exe", 8, true }, { "aot/nao_net8_nost.exe", 8, false },
        { "aot/nao_net9_st.exe", 9, true }, { "aot/nao_net9_nost.exe", 9, false },
        { "aot/nao_net10_st.exe", 10, true }, { "aot/nao_net10_nost.exe", 10, false },
    };
    u32 seen = 0;
    for (const auto& x : fx) {
        Program p;
        if (!open_corpus(x.file, &p)) continue;
        ++seen;
        const NaoInfo* n = p.nao;
        CHECKF(n != nullptr, "%s: not detected as NativeAOT", x.file);
        if (!n) { program_close(&p); continue; }
        CHECKF(n->dotnet == x.dotnet, "%s: .NET %u", x.file, n->dotnet);
        CHECKF(n->version[0] == (char)('0' + (x.dotnet == 10 ? 1 : x.dotnet)), "%s: version '%s'", x.file, n->version);
        CHECKF(n->hydrated_written && n->ptr_site_count > 1000, "%s: rehydration (%u sites)", x.file, n->ptr_site_count);
        CHECKF(!n->warnings[0], "%s: warnings %s", x.file, n->warnings);
        CHECKF(n->str_count > 500 && n->mt_count > 250 && n->named_types > 250, "%s: %u strings, %u / %u types", x.file,
               n->str_count, n->named_types, n->mt_count);
        CHECKF(x.st ? n->method_count > 1500 : n->method_count == 0, "%s: %u methods", x.file, n->method_count);
        // The fixture's own types, with their hierarchy.
        const NaoMethodTable *circle = nullptr, *shape = nullptr;
        for (u32 i = 0; i < n->mt_count; ++i) {
            if (n->mts[i].name && !strcmp(n->mts[i].name, "PeregrineFixture.Circle")) circle = &n->mts[i];
            if (n->mts[i].name && !strcmp(n->mts[i].name, "PeregrineFixture.Shape")) shape = &n->mts[i];
        }
        CHECKF(circle && shape && circle->related == shape->rva && circle->ifaces == 1, "%s: Circle / Shape MethodTables", x.file);
        Analysis a;
        CHECK(analysis_run(&p, &a, nullptr));
        const u32 hello = find_string(&a, "Hello from NativeAOT");
        CHECKF(hello != NONE && refs_to(&a, a.strings[hello].rva) >= 1, "%s: string literal with xrefs", x.file);
        const u32 lit = find_string(&a, " with area ");
        CHECKF(lit != NONE && a.strings[lit].enc == STR_UTF16, "%s: short literal", x.file);
        if (x.st) CHECKF(func_named(&a, "PeregrineFixture.Circle::Area") != NONE, "%s: method names", x.file);
        else CHECKF(func_named(&a, "PeregrineFixture.Circle::vslot_3") != NONE && func_named(&a, "PeregrineFixture.Shape::ToString") != NONE,
                    "%s: virtual methods named from the MethodTables", x.file);
        // Runtime helpers named by the signature set; the throw helpers never return.
        const u32 newfast = func_named(&a, "RhpNewFast"), thr = func_named(&a, "RhpThrowEx");
        CHECKF(newfast != NONE, "%s: RhpNewFast", x.file);
        CHECKF(thr != NONE && (a.funcs[thr].flags & FN_NORETURN), "%s: RhpThrowEx noreturn", x.file);
        CHECKF(an_label_at(&a, circle ? circle->rva : 0) != nullptr, "%s: MethodTable label", x.file);
        char buf[256];
        CHECKF(aot_summary(&p, buf, sizeof(buf)) && strstr(buf, "NativeAOT"), "%s: summary", x.file);
        analysis_free(&a);
        program_close(&p);
    }
    CHECKF(seen == 6, "%u of 6 NativeAOT fixtures (tests/fixtures/managed/aot)", seen);
}

// GraalVM fixtures: CE 21 / 25, without (plain) and with -g (PDB next to the exe). Committed: gvm21_plain, gvm25_g;
// the other two only in the corpus.
TEST(test_aot_graalvm_fixtures, "aot: GraalVM native-image fixtures") {
    static const struct { const char* file; const char* java; bool g; } fx[] = {
        { "graal/gvm21_plain.exe", "21.", false }, { "graal/gvm21_g.exe", "21.", true },
        { "graal/gvm25_plain.exe", "25.", false }, { "graal/gvm25_g.exe", "25.", true },
    };
    u32 seen = 0;
    for (const auto& x : fx) {
        Program p;
        if (!open_corpus(x.file, &p)) continue;
        ++seen;
        const GvmInfo* g = p.gvm;
        CHECKF(g != nullptr && !p.nao, "%s: not detected as native-image", x.file);
        if (!g) { program_close(&p); continue; }
        CHECKF(!strncmp(g->java_version, x.java, 3) && strstr(g->vm_version, "jvmci") && strstr(g->graal_version, "GraalVM"),
               "%s: versions %s / %s / %s", x.file, g->java_version, g->vm_version, g->graal_version);
        CHECKF(g->heap_base >= 0 && g->hub_count > 2000 && g->str_count > 10000 && !g->bad_hash, "%s: %u hubs, %u strings, %u bad",
               x.file, g->hub_count, g->str_count, g->bad_hash);
        bool circle = false, string = false;
        for (u32 i = 0; i < g->hub_count; ++i) {
            circle |= !strcmp(g->hubs[i].name, "GvmHello$Circle");
            string |= !strcmp(g->hubs[i].name, "java.lang.String");
        }
        CHECKF(circle && string, "%s: class names", x.file);
        bool utf16 = false;
        for (u32 i = 0; i < g->str_count && !utf16; ++i)
            utf16 = g->strs[i].utf16 && g->strs[i].len == 22 && !memcmp(p.img.mem + g->strs[i].data, "u\0t\0f\0001\0006\0", 10);
        CHECKF(utf16, "%s: UTF-16 literal", x.file);
        Analysis a;
        CHECK(analysis_run(&p, &a, nullptr));
        const u32 hello = find_string(&a, "Hello from GraalVM native-image");
        CHECKF(hello != NONE && refs_to(&a, a.strings[hello].rva) >= 1, "%s: string literal with xrefs", x.file);
        if (x.g) CHECKF(func_named(&a, "GvmHello::main") != NONE, "%s: -g method names (PDB)", x.file);
        analysis_free(&a);
        program_close(&p);
    }
    CHECKF(seen >= 2, "%u GraalVM fixtures (tests/fixtures/managed/graal)", seen);
}

// Mutation fuzz of the runtime-metadata parsers: header-area and table bytes of the fixtures rewritten, then the
// program opened (load + NativeAOT / GraalVM parse) and every 15th input analysed. PEREGRINE_AOT_FUZZ=N for more.
static bool fuzz_one(const u8* d, u64 size, bool analyse, u32* found) {
    __try {
        Program p;
        char err[256];
        if (program_open_buffer(&p, d, size, "fuzz", err, sizeof(err))) {
            *found += p.nao != nullptr || p.gvm != nullptr;
            if (analyse) {
                Analysis a;
                if (analysis_run(&p, &a, nullptr)) analysis_free(&a);
            }
            char buf[256];
            aot_summary(&p, buf, sizeof(buf));
            program_close(&p);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

TEST(test_aot_fuzz, "aot: runtime metadata fuzz") {
    char env[32] = {};
    GetEnvironmentVariableA("PEREGRINE_AOT_FUZZ", env, sizeof(env));
    const u32 iters = env[0] ? (u32)atoi(env) : 30;
    static const char* const files[] = { "aot/nao_net10_st.exe", "aot/nao_net8_nost.exe", "graal/gvm25_g.exe" };
    u64 rng = 0x9E3779B97F4A7C15ull;
    auto next = [&]() { rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27; return rng * 0x2545F4914F6CDD1Dull; };
    u32 runs = 0, crashes = 0, found = 0;
    for (const char* rel : files) {
        char path[700];
        if (!corpus_file(rel, path, sizeof(path))) continue;
        u64 size = 0;
        u8* orig = read_all(path, &size);
        if (!orig) continue;
        Program p;
        char err[256];
        // Targets: the module header, its sections (dehydrated data, frozen objects, metadata blobs) / the image heap.
        Rva targets[64];
        u32 tcount = 0, tsize[64];
        if (program_open_buffer(&p, orig, size, rel, err, sizeof(err))) {
            if (const NaoInfo* n = p.nao) {
                targets[tcount] = n->rtr; tsize[tcount++] = 16 + n->sec_count * 24;
                for (u32 i = 0; i < n->sec_count && tcount < 64; ++i)
                    if (n->secs[i].size) { targets[tcount] = n->secs[i].start; tsize[tcount++] = n->secs[i].size; }
            }
            if (const GvmInfo* g = p.gvm) { targets[tcount] = g->heap; tsize[tcount++] = g->heap_size; }
            // RVA -> file offset through the segments.
            for (u32 t = 0; t < tcount; ++t) {
                const Segment* s = image_segment_at(&p.img, targets[t]);
                const u32 off = s && targets[t] - s->rva < s->file_size ? s->file_off + (targets[t] - s->rva) : 0;
                targets[t] = off;
                if (off && tsize[t] > size - off) tsize[t] = (u32)(size - off);
            }
            program_close(&p);
        }
        u8* d = (u8*)malloc(size);
        for (u32 it = 0; d && it < iters; ++it) {
            memcpy(d, orig, size);
            const u32 muts = 1 + (u32)(next() % 24);
            for (u32 m = 0; m < muts; ++m) {
                const u32 t = tcount ? (u32)(next() % tcount) : 0;
                if (!tcount || !targets[t] || !tsize[t]) { d[next() % size] = (u8)next(); continue; }
                const u64 at = targets[t] + next() % tsize[t];
                const u32 mode = (u32)(next() % 3);
                if (mode == 0) d[at] = (u8)next();
                else if (mode == 1 && at + 4 <= size) { const u32 v = (u32)next(); memcpy(d + at, &v, 4); }
                else if (at + 4 <= size) { static const u32 vals[] = { 0, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0x10, 0xFFFF }; memcpy(d + at, &vals[next() % 6], 4); }
            }
            ++runs;
            if (!fuzz_one(d, size, it % 15 == 0, &found)) {
                ++crashes;
                CHECKF(false, "fuzz crash: %s iteration %u", rel, it);
            }
        }
        free(d);
        free(orig);
    }
    CHECKF(crashes == 0 && found > 0, "%u runs, %u crashes, %u detected", runs, crashes, found);
}
