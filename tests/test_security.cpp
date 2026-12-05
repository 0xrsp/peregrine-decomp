// Security regression tests (CORE / FMTN / ANLY / MGMT / EMU / EWIN / DBG / DEM / TYP / SRCH / DB / MCP).
// Fast, deterministic, zero network access; every temp file uses a PID-unique name in %TEMP% and is deleted.
#include "test.h"
#include "core/decompress.h"
#include "zc/json.h"
#include "zc/strpool.h"
#include "zc/timer.h"
#include "zc/vec.h"
#include "fmt/archive.h"
#include "fmt/ct.h"
#include "fmt/dotnet/cli_res.h"
#include "fmt/java/jvm_class.h"
#include "fmt/ldutil.h"
#include "fmt/macho_internal.h"
#include "fmt/python/marshal.h"
#include "fmt/vm/dex.h"
#include "emu/emu.h"
#include "emu/win/sys.h"
#include "target/tg_dump.h"
#include "dbg/dwarf/debugfile.h"
#include "dbg/pdb/pdb.h"
#include "demangle/demangle.h"
#include "types/types.h"
#include "search/search.h"
#include "db/an_cache.h"
#include "db/db.h"
#include "db/project.h"
#include "mcp/mcp.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

void sec_put16(u8* p, u16 v) { memcpy(p, &v, 2); }
void sec_put32(u8* p, u32 v) { memcpy(p, &v, 4); }
void sec_put64(u8* p, u64 v) { memcpy(p, &v, 8); }

void sec_put16be(u8* p, u16 v) {
    p[0] = (u8)(v >> 8);
    p[1] = (u8)v;
}

void sec_put32be(u8* p, u32 v) {
    p[0] = (u8)(v >> 24);
    p[1] = (u8)(v >> 16);
    p[2] = (u8)(v >> 8);
    p[3] = (u8)v;
}

void sec_push_u8(Vec<u8>* v, u8 b) { vec_push(v, b); }

void sec_push_u32(Vec<u8>* v, u32 x) {
    const u8 b[4] = { (u8)x, (u8)(x >> 8), (u8)(x >> 16), (u8)(x >> 24) };
    for (u32 i = 0; i < 4; ++i) vec_push(v, b[i]);
}

// Writes an `ar` 60-byte member header at `dst`.
void sec_ar_hdr(u8* dst, const char* name, u64 size) {
    memset(dst, ' ', 60);
    const size_t nlen = strlen(name);
    memcpy(dst, name, nlen < 16 ? nlen : 16);
    char sbuf[16];
    snprintf(sbuf, sizeof(sbuf), "%llu", (unsigned long long)size);
    const size_t slen = strlen(sbuf);
    memcpy(dst + 48, sbuf, slen < 10 ? slen : 10);
    dst[58] = '`';
    dst[59] = '\n';
}

// Builds a minimal single-mapping x86_64 dyld shared cache with one image at VA `img_va`
// (mapped from file offset 0x200, mapping VA 0x10000000, size 0x1000).
void sec_build_cache_base(u8* buf, u64 buf_size, u64 img_va, u32 ncmds, u32 sizeofcmds) {
    memset(buf, 0, (size_t)buf_size);
    memcpy(buf, "dyld_v1  x86_64", 15);
    sec_put32(buf + 0x10, 0x100u);      // mappingOffset
    sec_put32(buf + 0x14, 1u);          // mappingCount
    sec_put32(buf + 0x18, 0x120u);      // imagesOffset
    sec_put32(buf + 0x1C, 1u);          // imagesCount

    // dyld_cache_mapping_info at 0x100
    sec_put64(buf + 0x100, 0x10000000ull);  // address
    sec_put64(buf + 0x108, 0x1000ull);      // size
    sec_put64(buf + 0x110, 0x200ull);       // fileOffset

    // dyld_cache_image_info at 0x120
    sec_put64(buf + 0x120, img_va);         // address
    sec_put32(buf + 0x138, 0x140u);         // pathFileOffset
    memcpy(buf + 0x140, "/usr/lib/libsec.dylib", 22);

    // mach_header_64 inside mapping
    const u64 foff = 0x200ull + (img_va - 0x10000000ull);
    sec_put32(buf + foff + 0, 0xFEEDFACFu);
    sec_put32(buf + foff + 4, CPU_TYPE_X86_64);
    sec_put32(buf + foff + 12, MH_DYLIB);
    sec_put32(buf + foff + 16, ncmds);
    sec_put32(buf + foff + 20, sizeofcmds);
}

void sec_put_seg64(u8* p, const char* name, u64 vmaddr, u64 vmsize, u64 fileoff, u64 filesize) {
    memset(p, 0, 72);
    sec_put32(p + 0, 0x19u);            // LC_SEGMENT_64
    sec_put32(p + 4, 72u);
    const size_t n = strlen(name);
    memcpy(p + 8, name, n < 16 ? n : 16);
    sec_put64(p + 24, vmaddr);
    sec_put64(p + 32, vmsize);
    sec_put64(p + 40, fileoff);
    sec_put64(p + 48, filesize);
    sec_put32(p + 56, 5u);              // maxprot
    sec_put32(p + 60, 5u);              // initprot
}

// Minimal TgTarget backend reading from a flat host buffer at `base_va`.
struct SecDumpCtx {
    u64 base_va;
    const u8* data;
    u64 size;
};

u64 sec_dump_read(TgTarget* t, u64 va, void* out, u64 size) {
    const SecDumpCtx* c = (const SecDumpCtx*)t->impl;
    if (va < c->base_va || va - c->base_va >= c->size) return 0;
    const u64 off = va - c->base_va;
    const u64 avail = c->size - off;
    const u64 take = size < avail ? size : avail;
    memcpy(out, c->data + off, (size_t)take);
    return take;
}

const TgOps s_sec_dump_ops = {
    "sec-dump",
    sec_dump_read,
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr
};

// Minimal Windows sandbox fixture (matches tests/test_emu_win_sys.cpp).
constexpr u64 SEC_SCRATCH = 0x10000000ull;
constexpr u64 SEC_SCRATCH_SIZE = 256 * KiB;
constexpr u64 SEC_STACK = 0x20000000ull;
constexpr u64 SEC_STACK_SIZE = 64 * KiB;

struct SecSys {
    Emu e;
    WinProcess p;
    u64 next;
};

bool sec_sys_setup(SecSys* s, const WinSysConfig* cfg) {
    memset(&s->p, 0, sizeof(s->p));
    if (!emu_init(&s->e, nullptr)) return false;
    s->p.emu = &s->e;
    s->p.pid = 0x1A4;
    s->p.peb = 0x7FF7FFFF0000ull;
    s->p.boot = (WinBoot*)calloc(1, sizeof(WinBoot));
    if (!s->p.boot) { emu_free(&s->e); return false; }
    s->p.boot->start_time = 134116992000000000ull;
    s->p.boot->next_tid = 0x1AC;
    WinThread* th = vec_push(&s->p.threads);
    th->tid = 0x1A8;
    th->state = WIN_THREAD_RUNNING;
    WinThreadBoot* tb = vec_push(&s->p.boot->tb);
    tb->timeout_status = WIN_STATUS_TIMEOUT;
    s->p.cur = 0;
    if (!win_sys_init(&s->p, cfg)) return false;
    if (emu_mem_map(&s->e.mem, SEC_SCRATCH, SEC_SCRATCH_SIZE, EMU_PROT_RW) != EMU_MEM_OK) return false;
    if (emu_mem_map(&s->e.mem, SEC_STACK, SEC_STACK_SIZE, EMU_PROT_RW) != EMU_MEM_OK) return false;
    s->e.cpu.gpr[EMU_RSP] = SEC_STACK + SEC_STACK_SIZE - 0x1000;
    s->e.cpu.rip = 0x1000;
    s->next = SEC_SCRATCH;
    return true;
}

void sec_sys_teardown(SecSys* s) {
    win_sys_free(&s->p);
    if (WinBoot* b = s->p.boot) {
        vec_free(&b->tb);
        vec_free(&b->modules);
        free(b);
        s->p.boot = nullptr;
    }
    win_handles_free(&s->p);
    vec_free(&s->p.threads);
    emu_free(&s->e);
}

u64 sec_galloc(SecSys* s, u64 size) {
    const u64 va = s->next;
    s->next = (s->next + size + 15) & ~15ull;
    return va;
}

u32 sec_syscall(SecSys* s, const char* name, u32 n, const u64* args) {
    const WinSyscallFn fn = win_syscall_find(name);
    if (!fn) return 0xDEADDEADu;
    const EmuGpr regs[4] = { EMU_R10, EMU_RDX, EMU_R8, EMU_R9 };
    for (u32 i = 0; i < 4; ++i) s->e.cpu.gpr[regs[i]] = i < n ? args[i] : 0;
    for (u32 i = 4; i < n; ++i)
        emu_mem_poke(&s->e.mem, s->e.cpu.gpr[EMU_RSP] + 0x28 + 8 * (u64)(i - 4), &args[i], 8);
    WinSyscall sc = {};
    sc.proc = &s->p;
    sc.thread = &s->p.threads.data[s->p.cur];
    sc.e = &s->e;
    sc.name = name;
    s->e.stop_pending = 0;
    return fn(&sc);
}

// Builds a minimal 64-bit ELF containing a `.gnu_debuglink` section with `link_name`.
u32 sec_build_elf_debuglink(u8* buf, u32 cap, const char* link_name) {
    if (cap < 0x300) return 0;
    memset(buf, 0, 0x300);
    // ELF64 header (64 bytes)
    buf[0] = 0x7F; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 2;    // ELFCLASS64
    buf[5] = 1;    // ELFDATA2LSB
    buf[6] = 1;    // EV_CURRENT
    sec_put16(buf + 16, 2u);        // ET_EXEC
    sec_put16(buf + 18, 62u);       // EM_X86_64
    sec_put32(buf + 20, 1u);        // EV_CURRENT
    sec_put64(buf + 40, 0x100ull);  // e_shoff
    sec_put16(buf + 52, 64u);       // e_ehsize
    sec_put16(buf + 58, 64u);       // e_shentsize
    sec_put16(buf + 60, 3u);        // e_shnum
    sec_put16(buf + 62, 1u);        // e_shstrndx

    // .shstrtab at 0x200
    static const char shstr[] = "\0.shstrtab\0.gnu_debuglink\0";
    const u32 shstr_len = (u32)sizeof(shstr);
    memcpy(buf + 0x200, shstr, shstr_len);

    // .gnu_debuglink data at 0x240: name + NUL + pad to 4 + CRC32
    const u32 nlen = (u32)strlen(link_name);
    if (nlen > 120) return 0;
    memcpy(buf + 0x240, link_name, nlen + 1);
    const u32 crc_at = (nlen + 4u) & ~3u;
    sec_put32(buf + 0x240 + crc_at, 0x12345678u);
    const u32 dl_size = crc_at + 4u;

    // Section header 1 (.shstrtab) at 0x140
    u8* sh1 = buf + 0x140;
    sec_put32(sh1 + 0, 1u);         // sh_name = ".shstrtab"
    sec_put32(sh1 + 4, 3u);         // SHT_STRTAB
    sec_put64(sh1 + 24, 0x200ull);  // sh_offset
    sec_put64(sh1 + 32, shstr_len); // sh_size

    // Section header 2 (.gnu_debuglink) at 0x180
    u8* sh2 = buf + 0x180;
    sec_put32(sh2 + 0, 11u);        // sh_name = ".gnu_debuglink"
    sec_put32(sh2 + 4, 1u);         // SHT_PROGBITS
    sec_put64(sh2 + 24, 0x240ull);  // sh_offset
    sec_put64(sh2 + 32, dl_size);   // sh_size
    return 0x300;
}

bool sec_write_temp_file(const char* tag, const char* content, char* path_out, u32 path_cap) {
    wchar_t wdir[MAX_PATH];
    const DWORD n = GetTempPathW(ARRAY_COUNT(wdir), wdir);
    if (!n || n >= ARRAY_COUNT(wdir)) return false;
    char dir[512];
    if (!utf8_from_wide(dir, sizeof(dir), wdir)) return false;
    snprintf(path_out, path_cap, "%spg_sec_%lu_%s.pgproj", dir, (unsigned long)GetCurrentProcessId(), tag);
    wchar_t wpath[1024];
    if (!wide_from_utf8(wpath, ARRAY_COUNT(wpath), path_out)) return false;
    FILE* f = _wfopen(wpath, L"wb");
    if (!f) return false;
    const size_t len = strlen(content);
    const bool ok = fwrite(content, 1, len, f) == len;
    fclose(f);
    return ok;
}

void sec_delete_utf8(const char* path) {
    wchar_t wpath[1024];
    if (wide_from_utf8(wpath, ARRAY_COUNT(wpath), path)) DeleteFileW(wpath);
}

}  // namespace

// ---- 1. Core bounds & decompressors -------------------------------------------------------------------------

TEST(test_sec_core, "security: core bounds & decompressors") {
    // CORE-03: arena overflow / zero-align / huge strdup rejection.
    Arena a = {};
    CHECK(arena_init(&a, 1 * MiB));
    CHECK(arena_push_array<u64>(&a, ~0ull / 4) == nullptr);
    CHECK(arena_push_raw(&a, 16, 0) == nullptr);
    CHECK(arena_strdup(&a, "x", ~0ull) == nullptr);
    arena_free(&a);

    // CORE-06: efi_decompress 8-byte header with comp=0, orig=0x7FFFFFFF fails immediately without huge alloc.
    u8 hdr_bomb[8] = {};
    sec_put32(hdr_bomb + 0, 0u);
    sec_put32(hdr_bomb + 4, 0x7FFFFFFFu);
    DecBuf out = {};
    CHECK(efi_decompress(hdr_bomb, sizeof(hdr_bomb), true, DEC_DEFAULT_CAP, &out) == DEC_BAD);
    CHECK(out.data == nullptr);
    dec_free(&out);

    // CORE-07: efi_decompress stream with block_size == 0 fails cleanly (Tiano & EFI).
    u8 zero_blk[12] = {};
    sec_put32(zero_blk + 0, 4u);    // comp = 4
    sec_put32(zero_blk + 4, 16u);   // orig = 16; payload bytes [8..11] == 0 -> block_size == 0
    CHECK(efi_decompress(zero_blk, sizeof(zero_blk), true, DEC_DEFAULT_CAP, &out) == DEC_BAD);
    dec_free(&out);
    CHECK(efi_decompress(zero_blk, sizeof(zero_blk), false, DEC_DEFAULT_CAP, &out) == DEC_BAD);
    dec_free(&out);

    // CORE-08: strpool_intern with explicit length containing embedded NUL returns valid offset without OOB.
    StrPool sp = {};
    CHECK(strpool_init(&sp));
    const char nul_str[5] = { 'a', 'b', '\0', 'c', 'd' };
    const u32 off1 = strpool_intern(&sp, nul_str, 5);
    const u32 off2 = strpool_intern(&sp, nul_str, 5);
    CHECK(off1 != 0);
    CHECK(off1 == off2);
    CHECK(strcmp(strpool_get(&sp, off1), "ab") == 0);
    strpool_free(&sp);

    // Deeply nested JSON (1000 levels) fails cleanly without stack overflow.
    char deep_json[2001];
    memset(deep_json, '[', 1000);
    memset(deep_json + 1000, ']', 1000);
    deep_json[2000] = 0;
    JsonDoc jd = {};
    CHECK(!json_parse(&jd, deep_json, 2000));
    json_free(&jd);
}

// ---- 2. Native formats & Mach-O cache -----------------------------------------------------------------------

TEST(test_sec_native_fmt, "security: native formats & macho cache") {
    Arena a = {};
    CHECK(arena_init(&a, 64 * MiB));
    char err[256] = {};

    // FMTN-01 / FMTN-02 / FMTN-03: macho_cache_extract on synthetic dyld shared caches.
    {
        u8 cache[0x1200];
        LoadOptions lo = {};
        lo.member = "/usr/lib/libsec.dylib";
        const u8* thin = nullptr;
        u64 thin_size = 0, hdr_off = 0;
        const char* path = nullptr;

        // FMTN-01a: truncated LC_DYSYMTAB (cmdsize = 16) alone -> fails cleanly without OOB read.
        sec_build_cache_base(cache, sizeof(cache), 0x10000000ull, 1, 16);
        sec_put32(cache + 0x220 + 0, 0xBu);     // LC_DYSYMTAB
        sec_put32(cache + 0x220 + 4, 16u);
        DyldCache* c = macho_cache_extract(cache, sizeof(cache), &lo, &a, &thin, &thin_size, &hdr_off, &path, err, sizeof(err));
        CHECK(c == nullptr);

        // FMTN-01b: __TEXT + truncated LC_DYSYMTAB (cmdsize = 16) -> exercises rewrite loop safely without OOB.
        sec_build_cache_base(cache, sizeof(cache), 0x10000000ull, 2, 72 + 16);
        sec_put_seg64(cache + 0x220, "__TEXT", 0x10000000ull, 0x200ull, 0, 0x200ull);
        sec_put32(cache + 0x220 + 72 + 0, 0xBu);
        sec_put32(cache + 0x220 + 72 + 4, 16u);
        c = macho_cache_extract(cache, sizeof(cache), &lo, &a, &thin, &thin_size, &hdr_off, &path, err, sizeof(err));
        if (c) macho_cache_free(c);
        CHECK(true);

        // FMTN-02: overflowing LC_SEGMENT_64 filesize wrapping total -> fails cleanly.
        sec_build_cache_base(cache, sizeof(cache), 0x10000000ull, 2, 144);
        sec_put_seg64(cache + 0x220, "__TEXT", 0x10000000ull, 0x200ull, 0, 0x200ull);
        sec_put_seg64(cache + 0x220 + 72, "__DATA", 0x10001000ull, 0x1000ull, 0, 0xFFFFFFFFFFFFFFF8ull);
        c = macho_cache_extract(cache, sizeof(cache), &lo, &a, &thin, &thin_size, &hdr_off, &path, err, sizeof(err));
        CHECK(c == nullptr);

        // FMTN-03: header + load commands exceeding extracted __TEXT / wrapping hdr_off -> fails cleanly.
        sec_build_cache_base(cache, sizeof(cache), 0x10000040ull, 1, 72);
        sec_put_seg64(cache + 0x260, "__TEXT", 0x10000000ull, 0x1000ull, 0, 0x60ull);
        c = macho_cache_extract(cache, sizeof(cache), &lo, &a, &thin, &thin_size, &hdr_off, &path, err, sizeof(err));
        CHECK(c == nullptr);
    }

    // ANLY-05: macho_cache_subfile_suffixes rejects traversal, ADS, empty, and duplicate suffixes.
    {
        u8 sc[0x500] = {};
        memcpy(sc, "dyld_v1  x86_64", 15);
        sec_put32(sc + 0x10, 0x200u);   // mappingOffset > 0x1C8 -> v2 56-byte subcache entries
        sec_put32(sc + 0x188, 0x200u);  // subCacheArrayOffset
        sec_put32(sc + 0x18C, 6u);      // subCacheArrayCount
        const char* const cand[6] = {
            "\\..\\..\\Windows\\win.ini",
            "../evil",
            ":ads",
            "",
            ".01",
            ".01",
        };
        for (u32 i = 0; i < 6; ++i) {
            const size_t n = strlen(cand[i]);
            memcpy(sc + 0x200 + (u64)i * 56 + 24, cand[i], n < 31 ? n : 31);
        }
        char out_suf[8][32] = {};
        const u32 cnt = macho_cache_subfile_suffixes(sc, sizeof(sc), out_suf, 8);
        CHECK(cnt == 1);
        CHECK(strcmp(out_suf[0], ".01") == 0);
    }

    // FMTN-05: 512-byte synthetic PE claiming SizeOfImage = 0x7FFF0000 clamped under ld_span_limit.
    {
        u8 pe[512] = {};
        sec_put16(pe + 0x00, 0x5A4Du);          // MZ
        sec_put32(pe + 0x3C, 0x40u);            // e_lfanew
        sec_put32(pe + 0x40, 0x00004550u);      // PE\0\0
        sec_put16(pe + 0x44, 0x8664u);          // AMD64
        sec_put16(pe + 0x46, 1u);               // NumberOfSections
        sec_put16(pe + 0x54, 0xF0u);            // SizeOfOptionalHeader
        sec_put16(pe + 0x58, 0x020Bu);          // PE32+
        sec_put64(pe + 0x58 + 24, 0x140000000ull);
        sec_put32(pe + 0x58 + 32, 0x1000u);     // SectionAlignment
        sec_put32(pe + 0x58 + 36, 0x200u);      // FileAlignment
        sec_put32(pe + 0x58 + 56, 0x7FFF0000u); // SizeOfImage
        sec_put32(pe + 0x58 + 60, 0x200u);      // SizeOfHeaders
        // Section 0 at 0x148
        memcpy(pe + 0x148, ".text", 5);
        sec_put32(pe + 0x148 + 8, 0x100u);      // VirtualSize
        sec_put32(pe + 0x148 + 12, 0x1000u);    // VirtualAddress

        Image img = {};
        const bool ok = pe_load(&img, &a, pe, sizeof(pe), err, sizeof(err));
        CHECK(!ok || img.mem_size <= ld_span_limit(sizeof(pe)));
        if (ok) {
            CHECK(img.mem_size < 0x100000u);
            image_free(&img);
        }
    }

    // FMTN-05: 104-byte synthetic Mach-O claiming vmsize = 0xFFFF0000 rejected under ld_span_limit.
    {
        u8 mo[104] = {};
        sec_put32(mo + 0, 0xFEEDFACFu);
        sec_put32(mo + 4, CPU_TYPE_X86_64);
        sec_put32(mo + 12, MH_EXECUTE);
        sec_put32(mo + 16, 1u);
        sec_put32(mo + 20, 72u);
        sec_put_seg64(mo + 32, "__TEXT", 0x100000000ull, 0xFFFF0000ull, 0, 104);

        Image img = {};
        const bool ok = macho_load(&img, &a, mo, sizeof(mo), nullptr, err, sizeof(err));
        CHECK(!ok);
        if (ok) image_free(&img);
    }

    // FMTN-13: ar archive with 1 MiB terminator-free "//" table and 2000 "/0" members completes in < 100 ms.
    {
        const u64 names_sz = 1 * MiB;
        const u32 nmembers = 2000;
        const u64 total = 8 + 60 + names_sz + (u64)nmembers * 60;
        u8* ar_buf = (u8*)malloc((size_t)total);
        CHECK(ar_buf != nullptr);
        if (ar_buf) {
            u64 pos = 0;
            memcpy(ar_buf + pos, "!<arch>\n", 8);
            pos += 8;
            sec_ar_hdr(ar_buf + pos, "//", names_sz);
            pos += 60;
            memset(ar_buf + pos, 'A', (size_t)names_sz);
            pos += names_sz;
            for (u32 i = 0; i < nmembers; ++i) {
                sec_ar_hdr(ar_buf + pos, "/0", 0);
                pos += 60;
            }
            Archive ar = {};
            const f64 t0 = thread_cpu_ms();
            const bool ok = archive_list(ar_buf, total, &a, &ar, err, sizeof(err));
            const f64 ms = thread_cpu_ms() - t0;
            CHECK(ok);
            CHECK(ar.count == nmembers + 1);
            CHECKF(ms < 100.0, "ar_list took %.1f ms of CPU (>= 100 ms)", ms);
            free(ar_buf);
        }
    }

    arena_free(&a);
}

// ---- 3. Managed formats & wrappers --------------------------------------------------------------------------

TEST(test_sec_managed_fmt, "security: managed formats & wrappers") {
    Arena a = {};
    CHECK(arena_init(&a, 256 * MiB));
    char err[256] = {};

    // MGMT-02: synthetic .NET PE with CLR Resources.Size = 2 (res_size < 4) does not underflow or crash.
    {
        u8 pe[0x600] = {};
        sec_put16(pe + 0x00, 0x5A4Du);          // MZ
        sec_put32(pe + 0x3C, 0x40u);            // e_lfanew
        sec_put32(pe + 0x40, 0x00004550u);      // PE\0\0
        sec_put16(pe + 0x44, 0x8664u);          // AMD64
        sec_put16(pe + 0x46, 1u);               // NumberOfSections
        sec_put16(pe + 0x54, 0xF0u);            // SizeOfOptionalHeader
        sec_put16(pe + 0x58, 0x020Bu);          // PE32+
        sec_put64(pe + 0x58 + 24, 0x140000000ull);
        sec_put32(pe + 0x58 + 32, 0x1000u);     // SectionAlignment
        sec_put32(pe + 0x58 + 36, 0x200u);      // FileAlignment
        sec_put32(pe + 0x58 + 56, 0x2000u);     // SizeOfImage
        sec_put32(pe + 0x58 + 60, 0x200u);      // SizeOfHeaders
        sec_put32(pe + 0x58 + 108, 16u);        // NumberOfRvaAndSizes
        // DataDirectory[14] = CLR header at RVA 0x1000, size 72
        sec_put32(pe + 0x58 + 112 + 14 * 8 + 0, 0x1000u);
        sec_put32(pe + 0x58 + 112 + 14 * 8 + 4, 72u);
        // Section 0 (.text) at 0x148: RVA 0x1000, file 0x200, size 0x400
        memcpy(pe + 0x148, ".text", 5);
        sec_put32(pe + 0x148 + 8, 0x400u);
        sec_put32(pe + 0x148 + 12, 0x1000u);
        sec_put32(pe + 0x148 + 16, 0x400u);
        sec_put32(pe + 0x148 + 20, 0x200u);
        sec_put32(pe + 0x148 + 36, 0x60000020u);

        // CLR header at file 0x200 (RVA 0x1000)
        u8* clr = pe + 0x200;
        sec_put32(clr + 0, 72u);                // cb
        sec_put16(clr + 4, 2u);                 // MajorRuntimeVersion
        sec_put16(clr + 6, 5u);                 // MinorRuntimeVersion
        sec_put32(clr + 8, 0x1080u);            // MetaData RVA
        sec_put32(clr + 12, 0x100u);            // MetaData Size
        sec_put32(clr + 16, 1u);                // ILONLY
        sec_put32(clr + 24, 0x1200u);           // Resources RVA
        sec_put32(clr + 28, 2u);                // Resources Size = 2 (MGMT-02)

        // Minimal BSJB metadata at file 0x280 (RVA 0x1080) with 1 ManifestResource row
        u8* md = pe + 0x280;
        memcpy(md + 0, "BSJB", 4);
        sec_put16(md + 4, 1u);
        sec_put16(md + 6, 1u);
        sec_put32(md + 12, 4u);                 // version length
        memcpy(md + 16, "v4\0\0", 4);
        sec_put16(md + 22, 2u);                 // 2 streams
        // Stream 0: "#~" at +0x40, size 0x40
        sec_put32(md + 24, 0x40u);
        sec_put32(md + 28, 0x40u);
        memcpy(md + 32, "#~\0\0", 4);
        // Stream 1: "#Strings" at +0x80, size 0x10
        sec_put32(md + 36, 0x80u);
        sec_put32(md + 40, 0x10u);
        memcpy(md + 44, "#Strings\0\0\0\0", 12);
        // #~ stream at +0x40
        u8* tbl = md + 0x40;
        tbl[4] = 2; tbl[5] = 0; tbl[6] = 0;
        sec_put64(tbl + 8, 1ull << 0x28);       // valid: CLT_MANIFESTRESOURCE (0x28)
        sec_put32(tbl + 24, 1u);                // 1 row
        // Row: Offset=0, Flags=1, Name=1 ("res"), Implementation=0 (embedded)
        sec_put32(tbl + 28 + 0, 0u);
        sec_put32(tbl + 28 + 4, 1u);
        sec_put16(tbl + 28 + 8, 1u);
        sec_put16(tbl + 28 + 10, 0u);
        // #Strings stream at +0x80
        memcpy(md + 0x80, "\0res\0", 5);

        const CtFormatDesc* desc = ct_format_of(CT_DOTNET_RESOURCES);
        CHECK(desc != nullptr && desc->list != nullptr);
        if (desc && desc->list) {
            ContainerList cl = {};
            CHECK(desc->list(pe, sizeof(pe), &a, &cl, err, sizeof(err)));
            CHECK(cl.count == 1);
            CHECK((cl.entries[0].flags & CE_UNSUPPORTED) != 0);
        }
        Program prog = {};
        LoadOptions lo = {};
        lo.no_debug_info = true;
        if (program_open_buffer(&prog, pe, sizeof(pe), "sec_mgmt02.dll", err, sizeof(err), &lo))
            program_close(&prog);
    }

    // MGMT-03: synthetic JVM .class with self-referential CONSTANT_MethodHandle formats without stack overflow.
    {
        u8 cls[64] = {};
        u32 p = 0;
        sec_put32be(cls + p, 0xCAFEBABEu); p += 4;
        sec_put16be(cls + p, 0u); p += 2;       // minor
        sec_put16be(cls + p, 52u); p += 2;      // major (Java 8)
        sec_put16be(cls + p, 4u); p += 2;       // cp_count = 4 (#1..#3)
        // #1: Utf8 "A"
        cls[p++] = JCP_UTF8;
        sec_put16be(cls + p, 1u); p += 2;
        cls[p++] = 'A';
        // #2: Class -> #1
        cls[p++] = JCP_CLASS;
        sec_put16be(cls + p, 1u); p += 2;
        // #3: MethodHandle -> self (#3)
        cls[p++] = JCP_METHOD_HANDLE;
        cls[p++] = 6;                           // REF_invokeStatic
        sec_put16be(cls + p, 3u); p += 2;
        // access, this_class=#2, super=0, ifaces=0, fields=0, methods=0, attrs=0
        sec_put16be(cls + p, (u16)(JACC_PUBLIC | JACC_SUPER)); p += 2;
        sec_put16be(cls + p, 2u); p += 2;
        p += 10;                                // remaining u16 counts are 0

        JvmClassFile cf = {};
        CHECK(jvm_class_parse(cls, p, &a, &cf, err, sizeof(err)));
        char text[128] = {};
        const u32 n = jvm_cp_text(&cf, cls, 3, text, sizeof(text));
        CHECK(n > 0);
    }

    // MGMT-01: synthetic Python 3.11 marshal with TYPE_REF-shared localsplus hits item cap cleanly.
    {
        Vec<u8> ms = {};
        const u32 ncodes = 300;
        const u32 nlocals = 20000;
        // Root: list '[' of ncodes code objects
        sec_push_u8(&ms, '[');
        sec_push_u32(&ms, ncodes);

        // Code 0 defines shared objects with FLAG_REF:
        //   ref 0 = empty bytes (co_code, linetable, exceptiontable)
        //   ref 1 = empty tuple (co_consts, co_names)
        //   ref 2 = localsplusnames tuple (nlocals items)
        //   ref 3 = "x" short ascii str
        //   ref 4 = localspluskinds bytes (nlocals bytes of 0xE0)
        sec_push_u8(&ms, 'c');
        for (u32 k = 0; k < 5; ++k) sec_push_u32(&ms, 0u);  // arg/posonly/kwonly/stack/flags
        sec_push_u8(&ms, (u8)('s' | 0x80)); sec_push_u32(&ms, 0u);          // ref 0: co_code
        sec_push_u8(&ms, (u8)(')' | 0x80)); sec_push_u8(&ms, 0u);           // ref 1: co_consts
        sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 1u);                       // co_names
        sec_push_u8(&ms, (u8)('(' | 0x80)); sec_push_u32(&ms, nlocals);     // ref 2: localsplusnames
        sec_push_u8(&ms, (u8)('z' | 0x80)); sec_push_u8(&ms, 1u); sec_push_u8(&ms, 'x');  // ref 3
        for (u32 i = 1; i < nlocals; ++i) { sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 3u); }
        sec_push_u8(&ms, (u8)('s' | 0x80)); sec_push_u32(&ms, nlocals);     // ref 4: localspluskinds
        const u32 kbase = ms.count;
        if (vec_reserve(&ms, kbase + nlocals)) {
            memset(ms.data + kbase, 0xE0, nlocals);
            ms.count += nlocals;
        }
        sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 3u);       // filename
        sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 3u);       // name
        sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 3u);       // qualname
        sec_push_u32(&ms, 1u);                              // firstlineno
        sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 0u);       // linetable
        sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 0u);       // exceptiontable

        // Codes 1..ncodes-1 reuse ref 2 & ref 4 via TYPE_REF
        for (u32 ci = 1; ci < ncodes; ++ci) {
            sec_push_u8(&ms, 'c');
            for (u32 k = 0; k < 5; ++k) sec_push_u32(&ms, 0u);
            sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 0u);   // co_code
            sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 1u);   // co_consts
            sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 1u);   // co_names
            sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 2u);   // localsplusnames
            sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 4u);   // localspluskinds
            sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 3u);   // filename
            sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 3u);   // name
            sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 3u);   // qualname
            sec_push_u32(&ms, 1u);                          // firstlineno
            sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 0u);   // linetable
            sec_push_u8(&ms, 'r'); sec_push_u32(&ms, 0u);   // exceptiontable
        }

        PyMarshal pm = {};
        const bool ok = py_marshal_read(ms.data, ms.count, 0, 0x030B, &a, &pm);
        CHECK(!ok);
        CHECK(pm.truncated);
        CHECK(strstr(pm.err, "too many items") != nullptr);
        vec_free(&ms);
    }

    // MGMT-09: DEX 041 container with wrapping file_size = 0xFFFFFF88 terminates cleanly without 4096x loop.
    {
        u8 dex[0x100] = {};
        // Logical file 0 at 0x00, file_size = 0x78
        memcpy(dex + 0x00, "dex\n041", 8);
        sec_put32(dex + 0x20, 0x78u);
        sec_put32(dex + 0x24, 0x78u);
        sec_put32(dex + 0x28, 0x12345678u);
        sec_put32(dex + 0x70, 0x100u);
        sec_put32(dex + 0x74, 0u);
        // Logical file 1 at 0x78, file_size = 0xFFFFFF88 (0x78 + 0xFFFFFF88 wraps to 0)
        memcpy(dex + 0x78, "dex\n041", 8);
        sec_put32(dex + 0x78 + 0x20, 0xFFFFFF88u);
        sec_put32(dex + 0x78 + 0x24, 0x78u);
        sec_put32(dex + 0x78 + 0x28, 0x12345678u);
        sec_put32(dex + 0x78 + 0x70, 0x100u);
        sec_put32(dex + 0x78 + 0x74, 0x78u);

        Program prog = {};
        LoadOptions lo = {};
        lo.no_debug_info = true;
        CHECK(program_open_buffer(&prog, dex, sizeof(dex), "sec_mgmt09.dex", err, sizeof(err), &lo));
        const DexModule* dm = dex_module(prog.img.vm);
        CHECK(dm != nullptr && dm->file_count == 2);
        program_close(&prog);
    }

    arena_free(&a);
}

// ---- 4. Emulator & Windows OS sandbox -----------------------------------------------------------------------

TEST(test_sec_emu_win, "security: emu core & win sandbox") {
    char err[256] = {};

    // EMU-01: tg_dump_pe with PE32+ header having SizeOfImage = 1 < secs + 40 * nsec falls back safely.
    {
        u8 mem[0x1000] = {};
        sec_put16(mem + 0x00, 0x5A4Du);         // MZ
        sec_put32(mem + 0x3C, 0x80u);           // e_lfanew
        sec_put32(mem + 0x80, 0x00004550u);     // PE\0\0
        sec_put16(mem + 0x84, 0x8664u);         // AMD64
        sec_put16(mem + 0x86, 1u);              // nsec = 1
        sec_put16(mem + 0x94, 0xF0u);           // opt_size = 0xF0
        sec_put16(mem + 0x98, 0x020Bu);         // PE32+
        sec_put32(mem + 0x98 + 0x20, 0x1000u);  // SectionAlignment
        sec_put32(mem + 0x98 + 0x38, 1u);       // SizeOfImage = 1 < secs + 40 * nsec

        SecDumpCtx dctx = { 0x100000ull, mem, sizeof(mem) };
        TgTarget t = {};
        tg_init(&t, &s_sec_dump_ops, &dctx, TG_EMU_FUNC);
        Vec<u8> dumped = {};
        TgDumpInfo info = {};
        CHECK(tg_dump_pe(&t, 0x100000ull, sizeof(mem), 0, &dumped, &info, err, sizeof(err)));
        CHECK(info.kind == TG_DUMP_WRAPPED);
        CHECK(dumped.count >= sizeof(mem));
        vec_free(&dumped);
        tg_close(&t);
    }

    // EMU-02 / EMU-05 / EMU-06: page-table reclaim, alloc slot reuse, protect arg checks, MXCSR masking.
    {
        EmuMem m = {};
        CHECK(emu_mem_init(&m, 64 * MiB));
        for (u32 i = 0; i < 4000; ++i) {
            const u64 va = 0x10000000ull + (u64)i * (8 * MiB);
            CHECK(emu_mem_reserve(&m, va, EMU_PAGE, EMU_PROT_RW, EMU_MEM_PRIVATE) == EMU_MEM_OK);
            CHECK(emu_mem_release(&m, va) == EMU_MEM_OK);
        }
        CHECK(m.pt_bytes == 0);
        CHECK(m.allocs.count <= 4);

        // EMU-05: unaligned / zero-size / wrapping size rejected with EMU_MEM_E_ARGS.
        CHECK(emu_mem_protect(&m, 0x10001ull, 0, EMU_PROT_R, nullptr) == EMU_MEM_E_ARGS);
        CHECK(emu_mem_protect(&m, 0x10000ull, ~0ull, EMU_PROT_R, nullptr) == EMU_MEM_E_ARGS);
        emu_mem_free(&m);

        // EMU-06: emu_reg_set masks reserved MXCSR bits [31:16].
        EmuCpu cpu = {};
        emu_cpu_reset(&cpu);
        const EmuRegDesc* mxcsr_reg = emu_reg_find("mxcsr");
        CHECK(mxcsr_reg != nullptr);
        if (mxcsr_reg) {
            const u32 all_ones = 0xFFFFFFFFu;
            emu_reg_set(&cpu, mxcsr_reg, &all_ones);
            CHECK((cpu.mxcsr & 0xFFFF0000u) == 0);
            CHECK(cpu.mxcsr == 0xFFFFu);
        }
    }

    // EWIN-03 / EWIN-04: win_vfs 255-char filename and System32 host filter.
    {
        WinVfs* v = win_vfs_create();
        CHECK(v != nullptr);
        if (v) {
            // EWIN-03: 255-char filename in child_key succeeds without stack overflow.
            wchar_t long_path[270];
            long_path[0] = L'C'; long_path[1] = L':'; long_path[2] = L'\\';
            for (u32 i = 0; i < 255; ++i) long_path[3 + i] = L'a';
            long_path[258] = 0;
            const u32 node = win_vfs_add_file(v, long_path, "ok", 2);
            CHECK(node != 0);
            CHECK(win_vfs_lookup(v, long_path, 258) == node);

            // EWIN-04: default System32 host mount exposes kernel32.dll (if present) and hides drivers\etc\hosts.
            wchar_t sysdir[MAX_PATH] = {};
            const UINT sn = GetSystemDirectoryW(sysdir, ARRAY_COUNT(sysdir));
            if (sn > 0 && sn < ARRAY_COUNT(sysdir)) {
                CHECK(win_vfs_add_host_dir(v, L"C:\\Windows\\System32", sysdir) != 0);
                const wchar_t* hosts = L"C:\\Windows\\System32\\drivers\\etc\\hosts";
                CHECK(win_vfs_lookup(v, hosts, (u32)wcslen(hosts)) == 0);

                wchar_t host_k32[MAX_PATH + 32];
                _snwprintf_s(host_k32, ARRAY_COUNT(host_k32), _TRUNCATE, L"%ls\\kernel32.dll", sysdir);
                if (GetFileAttributesW(host_k32) != INVALID_FILE_ATTRIBUTES) {
                    const wchar_t* guest_k32 = L"C:\\Windows\\System32\\kernel32.dll";
                    CHECK(win_vfs_lookup(v, guest_k32, (u32)wcslen(guest_k32)) != 0);
                }
            }
            win_vfs_destroy(v);
        }
    }

    // EWIN-01 / EWIN-02: NtExtendSection on CSR SharedSection and win_console_ioctl integer overflow.
    {
        SecSys s = {};
        WinSysConfig cfg = {};
        cfg.console_mode = true;
        const bool sys_ok = sec_sys_setup(&s, &cfg);
        CHECK(sys_ok);
        if (sys_ok) {
            // EWIN-01: open CSR \Sessions\1\Windows\SharedSection and attempt NtExtendSection -> ACCESS_DENIED.
            WinSyscall sc = {};
            sc.proc = &s.p;
            sc.thread = &s.p.threads.data[s.p.cur];
            sc.e = &s.e;
            sc.name = "NtOpenSection";

            WinObjAttr oa = {};
            const wchar_t* csr_name = L"\\Sessions\\1\\Windows\\SharedSection";
            wcscpy_s(oa.name, ARRAY_COUNT(oa.name), csr_name);
            oa.len = (u32)wcslen(csr_name);
            const u64 hsec_va = sec_galloc(&s, 8);
            CHECK(win_sys_csr_open_section(&sc, &oa, 0x0004u, hsec_va) == WIN_STATUS_SUCCESS);
            u64 hsec = 0;
            emu_mem_peek(&s.e.mem, hsec_va, &hsec, 8);
            CHECK(hsec != 0);

            const u64 ext_va = sec_galloc(&s, 8);
            const u64 want_sz = 0x100000ull;
            emu_mem_poke(&s.e.mem, ext_va, &want_sz, 8);
            const u64 ext_args[2] = { hsec, ext_va };
            CHECK(sec_syscall(&s, "NtExtendSection", 2, ext_args) == WIN_STATUS_ACCESS_DENIED);

            // EWIN-02: win_console_ioctl with nin = 0xFFFFFFFE, nout = 3 -> WIN_STATUS_INVALID_PARAMETER.
            u64 hin = 0, hout = 0, herr = 0, hsrv = 0;
            CHECK(win_console_std_handles(&s.p, &hin, &hout, &herr, &hsrv));
            WinSysFile* cf = win_sys_file(&s.p, hout, nullptr);
            CHECK(cf != nullptr);
            if (cf) {
                struct { u64 client; u32 nin, nout; } hdr = { 0, 0xFFFFFFFEu, 3u };
                const u64 io_va = sec_galloc(&s, 32);
                emu_mem_poke(&s.e.mem, io_va, &hdr, sizeof(hdr));
                u64 info = 0;
                CHECK(win_console_ioctl(&sc, cf, WIN_IOCTL_CONDRV_ISSUE_USER_IO, io_va, 32, &info) ==
                      WIN_STATUS_INVALID_PARAMETER);
            }

            sec_sys_teardown(&s);
        }
    }
}

// ---- 5. Debug, Demangle & Types -----------------------------------------------------------------------------

TEST(test_sec_dbg_demangle_types, "security: dbg, demangle & types") {
    // DBG-01: pdb_find_in rejects UNC & device paths without network access.
    {
        DebugInfo dbg = {};
        dbg.present = true;
        dbg.age = 1;
        dbg.guid[0] = 0x5A;
        wchar_t wout[512] = {};
        const f64 t0 = timer_now();
        const char* const bad_pdb[] = {
            "\\\\127.0.0.1\\share\\evil.pdb",
            "//127.0.0.1/share/evil.pdb",
            "\\\\.\\pipe\\evil",
        };
        for (u32 i = 0; i < ARRAY_COUNT(bad_pdb); ++i) {
            snprintf(dbg.pdb_path, sizeof(dbg.pdb_path), "%s", bad_pdb[i]);
            CHECK(!pdb_find_in(&dbg, nullptr, nullptr, wout, ARRAY_COUNT(wout)));
        }
        snprintf(dbg.pdb_path, sizeof(dbg.pdb_path), "evil.pdb");
        CHECK(!pdb_find_in(&dbg, nullptr, "\\\\127.0.0.1\\share", wout, ARRAY_COUNT(wout)));
        CHECK((timer_now() - t0) < 1.0);
    }

    // DBG-02: debug_file_find rejects .gnu_debuglink with traversal, UNC, or drive-letter colon.
    {
        const char* const bad_links[] = {
            "../evil.debug",
            "\\\\host\\share\\evil.debug",
            "C:evil.debug",
        };
        u8 elf[0x300];
        char out_path[512] = {};
        char link_name[128] = {};
        u32 crc = 0;
        for (u32 i = 0; i < ARRAY_COUNT(bad_links); ++i) {
            const u32 n = sec_build_elf_debuglink(elf, sizeof(elf), bad_links[i]);
            CHECK(n > 0);
            DwarfSections secs = {};
            CHECK(dwarf_sections_from_file(&secs, elf, n, nullptr));
            CHECK(secs.sec[DWS_DEBUGLINK].data != nullptr);
            CHECK(!gnu_debuglink(&secs, link_name, sizeof(link_name), &crc));
            CHECK(!debug_file_find("C:\\nonexistent\\app.elf", elf, n, "C:\\nonexistent\\dbg", out_path, sizeof(out_path)));
        }
    }

    // DEM-01 / DEM-02: deep template / vendor qualifier chains do not overflow the stack.
    {
        char out[256] = {};
        // DEM-01: "?" + 6000x "?$"
        const u32 msvc_len = 1 + 6000 * 2;
        char* msvc = (char*)malloc(msvc_len + 1);
        CHECK(msvc != nullptr);
        if (msvc) {
            msvc[0] = '?';
            for (u32 i = 0; i < 6000; ++i) { msvc[1 + i * 2] = '?'; msvc[2 + i * 2] = '$'; }
            msvc[msvc_len] = 0;
            CHECK(!demangle(msvc, out, sizeof(out)));
            free(msvc);
        }

        // DEM-02: "_Z1f" + 15000x "U1a"
        const u32 it_len = 4 + 15000 * 3;
        char* it = (char*)malloc(it_len + 1);
        CHECK(it != nullptr);
        if (it) {
            memcpy(it, "_Z1f", 4);
            for (u32 i = 0; i < 15000; ++i) memcpy(it + 4 + i * 3, "U1a", 3);
            it[it_len] = 0;
            CHECK(!demangle(it, out, sizeof(out)));
            free(it);
        }
        demangle_thread_release();
    }

    // TYP-01 / TYP-02 / TYP-07 / TYP-08 / TYP-09 / TYP-10: types_parse security checks.
    {
        // TYP-01a: PARSE_NO_INCLUDES rejects #include and makes __has_include false.
        {
            TypeTable t = {};
            types_init(&t, ABI_WIN64);
            ParseOptions po = {};
            po.flags = PARSE_NO_INCLUDES | PARSE_NO_PREDEFINES;
            ParseResult res = {};
            const char* src = "#include \"nonexistent_sec_test.h\"\n";
            types_parse(&t, src, (u32)strlen(src), &po, &res);
            CHECK(res.errors > 0);
            ParseResult res2 = {};
            const char* src2 = "#if __has_include(\"nonexistent_sec_test.h\")\n#error bad\n#endif\nint ok;\n";
            types_parse(&t, src2, (u32)strlen(src2), &po, &res2);
            CHECK(res2.errors == 0 && res2.warnings == 0);
            types_free(&t);
        }

        // TYP-01b: UNC #include and #line UNC redirection rejected without network access.
        {
            TypeTable t = {};
            types_init(&t, ABI_WIN64);
            ParseOptions po = {};
            po.flags = PARSE_NO_PREDEFINES;
            ParseResult res = {};
            const f64 t0 = timer_now();
            const char* unc_inc = "#include \"\\\\127.0.0.1\\share\\a.h\"\n";
            types_parse(&t, unc_inc, (u32)strlen(unc_inc), &po, &res);
            CHECK(res.errors > 0);

            ParseResult res_line = {};
            const char* unc_line = "#line 1 \"\\\\127.0.0.1\\share\\x\"\n#include \"a.h\"\n";
            types_parse(&t, unc_line, (u32)strlen(unc_line), &po, &res_line);
            CHECK(res_line.warnings > 0 || res_line.errors > 0);
            CHECK((timer_now() - t0) < 1.0);
            types_free(&t);
        }

        // TYP-02: INT64_MIN / -1 and INT64_MIN % -1 do not trap / crash.
        {
            TypeTable t = {};
            types_init(&t, ABI_WIN64);
            ParseOptions po = {};
            po.flags = PARSE_NO_INCLUDES | PARSE_NO_PREDEFINES;
            ParseResult res = {};
            const char* src = "enum { A = (-9223372036854775807LL - 1) / -1, B = (-9223372036854775807LL - 1) % -1 };\n";
            types_parse(&t, src, (u32)strlen(src), &po, &res);
            CHECK(true);
            types_free(&t);
        }

        // TYP-07: 800-deep nested function-like macro F(F(...1...)) completes without stack overflow.
        {
            Vec<char> src = {};
            const char* def = "#define F(x) x\nint v = ";
            buf_append(&src, def, (u32)strlen(def));
            for (u32 i = 0; i < 800; ++i) buf_append(&src, "F(", 2);
            buf_append(&src, "1", 1);
            for (u32 i = 0; i < 800; ++i) buf_append(&src, ")", 1);
            buf_append(&src, ";\n", 2);
            TypeTable t = {};
            types_init(&t, ABI_WIN64);
            ParseOptions po = {};
            po.flags = PARSE_NO_INCLUDES | PARSE_NO_PREDEFINES;
            ParseResult res = {};
            types_parse(&t, src.data, src.count, &po, &res);
            CHECK(true);
            types_free(&t);
            vec_free(&src);
        }

        // TYP-08: 5,000-deep parenthesized declarator fails cleanly without stack overflow.
        {
            Vec<char> src = {};
            buf_append(&src, "int ", 4);
            for (u32 i = 0; i < 5000; ++i) buf_append(&src, "(", 1);
            buf_append(&src, "x", 1);
            for (u32 i = 0; i < 5000; ++i) buf_append(&src, ")", 1);
            buf_append(&src, ";\n", 2);
            TypeTable t = {};
            types_init(&t, ABI_WIN64);
            ParseOptions po = {};
            po.flags = PARSE_NO_INCLUDES | PARSE_NO_PREDEFINES;
            ParseResult res = {};
            types_parse(&t, src.data, src.count, &po, &res);
            CHECK(res.errors > 0);
            types_free(&t);
            vec_free(&src);
        }

        // TYP-09: cyclic aligned struct completes in < 50 ms.
        {
            TypeTable t = {};
            types_init(&t, ABI_WIN64);
            ParseOptions po = {};
            po.flags = PARSE_NO_INCLUDES | PARSE_NO_PREDEFINES;
            ParseResult res = {};
            const char* src = "struct __declspec(align(8)) A { struct A a; struct A b; }; struct B { struct A x; };\n";
            const f64 t0 = thread_cpu_ms();
            types_parse(&t, src, (u32)strlen(src), &po, &res);
            const f64 ms = thread_cpu_ms() - t0;
            CHECKF(ms < 50.0, "cyclic aligned struct took %.1f ms of CPU (>= 50 ms)", ms);
            types_free(&t);
        }

        // TYP-10: exponential macro bomb terminates cleanly under budget.
        {
            Vec<char> src = {};
            buf_append(&src, "#define A0 1 1\n", 15);
            for (u32 i = 1; i <= 25; ++i)
                buf_printf(&src, "#define A%u A%u A%u\n", i, i - 1, i - 1);
            const char* tail = "int arr[] = { A25 };\n";
            buf_append(&src, tail, (u32)strlen(tail));
            TypeTable t = {};
            types_init(&t, ABI_WIN64);
            ParseOptions po = {};
            po.flags = PARSE_NO_INCLUDES | PARSE_NO_PREDEFINES;
            ParseResult res = {};
            const f64 t0 = thread_cpu_ms();
            types_parse(&t, src.data, src.count, &po, &res);
            const f64 ms = thread_cpu_ms() - t0;
            CHECK(res.errors > 0 || res.warnings > 0);
            // the expansion cap stops it (8M tokens: 0.35-0.55 s of CPU here); without the cap it is 2^26 tokens
            CHECKF(strstr(res.messages, "macro expansion limit reached"), "macro bomb: %s", res.messages);
            CHECKF(ms < 2000.0, "macro bomb took %.1f ms of CPU", ms);
            types_free(&t);
            vec_free(&src);
        }
    }
}

// ---- 6. Search, DB & MCP ------------------------------------------------------------------------------------

TEST(test_sec_search_db_mcp, "security: search, db & mcp") {
    char err[256] = {};

    // SRCH-01 / SRCH-02: regex_compile rejects repeated / nested quantifier bombs in < 50 ms.
    {
        Vec<char> pat = {};
        buf_append(&pat, "a", 1);
        for (u32 i = 0; i < 5000; ++i) buf_append(&pat, "{1}", 3);
        vec_push(&pat, '\0');
        Regex re = {};
        f64 t0 = thread_cpu_ms();
        CHECK(!regex_compile(&re, pat.data, 0, err, sizeof(err)));
        f64 ms = thread_cpu_ms() - t0;
        CHECKF(ms < 50.0, "SRCH-01 regex_compile took %.1f ms of CPU", ms);
        regex_free(&re);
        vec_free(&pat);

        t0 = thread_cpu_ms();
        CHECK(!regex_compile(&re, "(){1000}{1000}{1000}{1000}", 0, err, sizeof(err)));
        ms = thread_cpu_ms() - t0;
        CHECKF(ms < 50.0, "SRCH-02 regex_compile took %.1f ms of CPU", ms);
        regex_free(&re);
    }

    // SRCH-03: insn_pattern_compile + match with 16 consecutive '*' wildcards finishes in < 50 ms.
    {
        InsnPattern ip = {};
        const char* pat = "* * * * * * * * * * * * * * * * zzz";
        const char* subj = "mov rax, qword ptr [rbx + rcx*8 + 0x10]";
        const f64 t0 = thread_cpu_ms();
        CHECK(insn_pattern_compile(&ip, pat, err, sizeof(err)));
        CHECK(!insn_pattern_match(&ip, 0, subj));
        const f64 ms = thread_cpu_ms() - t0;
        CHECKF(ms < 50.0, "SRCH-03 insn_pattern took %.1f ms of CPU", ms);
    }

    // DB-01: db_member_path with 1,600-byte input + "member/a:b" does not overflow stack.
    {
        char big_in[1601];
        memset(big_in, 'a', 1600);
        big_in[1600] = 0;
        char out[2048] = {};
        db_member_path(big_in, "member/a:b", out, sizeof(out));
        const size_t n = strlen(out);
        CHECK(n > 5 && n < sizeof(out));
        CHECK(strcmp(out + n - 5, ".pgdb") == 0);
        // Also verify normal member sanitization keeps '#' and replaces '/' and ':'.
        db_member_path("sample.bin", "member/a:b", out, sizeof(out));
        CHECK(strstr(out, "#member_a_b.pgdb") != nullptr);
    }

    // DB-03: an_cache_read rejects corrupt header with present == 0 && count > 0 without NULL deref.
    {
        const u8 code[16] = { 0xC3 };       // ret
        Program prog = {};
        LoadOptions lo = {};
        lo.format = FMT_RAW;
        lo.arch = ARCH_X64;
        lo.has_base = true;
        lo.base = 0x10000ull;
        lo.no_debug_info = true;
        CHECK(program_open_buffer(&prog, code, sizeof(code), "sec_db03.bin", err, sizeof(err), &lo));
        Analysis an = {};
        AnalysisOptions ao = {};
        ao.no_default_sigs = true;
        CHECK(analysis_run(&prog, &an, nullptr, &ao));
        an_cache_key(&prog, &ao, an.input_key);
        Vec<u8> blob = {};
        CHECK(an_cache_write(&an, &blob));
        CHECK(blob.count >= 128 + 64);

        // Patch CacheTable[1] (id == 2, insns): present = 0, count = 1, offset = 0; then rehash.
        u64 dir_off = 0;
        memcpy(&dir_off, blob.data + 64, 8);
        CHECK(dir_off + 64 <= blob.count);
        if (dir_off + 64 <= blob.count) {
            u8* ent = blob.data + dir_off + 32;
            sec_put64(ent + 8, 1ull);       // count = 1
            sec_put64(ent + 16, 0ull);      // offset = 0
            ent[24] = 0;                    // present = 0
            an_cache_rehash(blob.data, blob.count);

            Analysis an2 = {};
            CHECK(!an_cache_read(&prog, blob.data, blob.count, an.input_key, &an2, err, sizeof(err)));
            analysis_free(&an2);
        }
        vec_free(&blob);
        analysis_free(&an);
        program_close(&prog);
    }

    // DB-02: project_load rejects UNC "path", UNC "db", "db" escaping outside project directory, "db" naming a stream.
    {
        const struct { const char* tag; const char* json; } cases[4] = {
            { "unc_path", "{\"format\":\"peregrine-project\",\"version\":1,\"programs\":[{\"name\":\"a\",\"path\":\"\\\\\\\\127.0.0.1\\\\share\\\\a.exe\"}]}" },
            { "unc_db",   "{\"format\":\"peregrine-project\",\"version\":1,\"programs\":[{\"name\":\"a\",\"path\":\"a.exe\",\"db\":\"\\\\\\\\127.0.0.1\\\\share\\\\a.pgdb\"}]}" },
            { "esc_db",   "{\"format\":\"peregrine-project\",\"version\":1,\"programs\":[{\"name\":\"a\",\"path\":\"a.exe\",\"db\":\"..\\\\..\\\\escape.pgdb\"}]}" },
            { "ads_db",   "{\"format\":\"peregrine-project\",\"version\":1,\"programs\":[{\"name\":\"a\",\"path\":\"a.exe\",\"db\":\"sub:x.pgdb\"}]}" },
        };
        for (u32 i = 0; i < ARRAY_COUNT(cases); ++i) {
            char fpath[1024] = {};
            CHECK(sec_write_temp_file(cases[i].tag, cases[i].json, fpath, sizeof(fpath)));
            Project pr = {};
            CHECK(!project_load(&pr, fpath, err, sizeof(err)));
            project_free(&pr);
            sec_delete_utf8(fpath);
        }
    }

    // MCP-02: mcp_tools_json sets destructiveHint=true for write commands ("save"),
    // and mcp_handle rejects JSON-RPC batches > 128 items.
    {
        Vec<char> tools = {};
        mcp_tools_json(&tools);
        CHECK(tools.count > 0);
        JsonDoc td = {};
        CHECK(json_parse(&td, tools.data, tools.count));
        const u32 arr = json_get(&td, 0, "tools");
        CHECK(json_kind(&td, arr) == JSON_ARRAY);
        bool found_save = false, save_destructive = false;
        if (json_kind(&td, arr) == JSON_ARRAY) {
            for (u32 c = td.nodes.data[arr].first; c != JSON_NONE; c = td.nodes.data[c].next) {
                if (strcmp(json_str(&td, json_get(&td, c, "name")), "save") == 0) {
                    found_save = true;
                    const u32 ann = json_get(&td, c, "annotations");
                    json_bool(&td, json_get(&td, ann, "destructiveHint"), &save_destructive);
                    break;
                }
            }
        }
        CHECK(found_save);
        CHECK(save_destructive);
        json_free(&td);
        vec_free(&tools);

        CmdCtx* ctx = (CmdCtx*)calloc(1, sizeof(CmdCtx));
        CHECK(ctx != nullptr);
        if (ctx) {
            ctx_init(ctx, SRC_AGENT);
            McpServer srv = {};
            mcp_init(&srv, ctx);

            Vec<char> batch = {};
            buf_append(&batch, "[", 1);
            for (u32 i = 0; i < 129; ++i) {
                if (i) buf_append(&batch, ",", 1);
                buf_printf(&batch, "{\"jsonrpc\":\"2.0\",\"id\":%u,\"method\":\"ping\"}", i + 1);
            }
            buf_append(&batch, "]", 1);

            Vec<char> reply = {};
            mcp_handle(&srv, batch.data, batch.count, &reply);
            CHECK(reply.count > 0);
            CHECK(reply.data && strstr(reply.data, "batch too large") != nullptr);
            JsonDoc rd = {};
            CHECK(json_parse(&rd, reply.data, reply.count));
            CHECK(json_get(&rd, 0, "error") != JSON_NONE);
            json_free(&rd);
            vec_free(&reply);
            vec_free(&batch);
            ctx_free(ctx);
            free(ctx);
        }
    }
}
