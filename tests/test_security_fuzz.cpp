// Security fuzz targets covering previously unfuzzed attack surfaces (decompressors, demanglers, debug info,
// native formats, JSON/MCP, regex/insn patterns, C preprocessor/types, .pgcache, and CPU emulator).
// Self-registers via FUZZ_TARGET so `peregrine-tests --fuzz` and `test_fuzz_quick()` exercise all targets.
#include "test.h"
#include "api/api.h"
#include "arch/asm.h"
#include "core/arena.h"
#include "core/decompress.h"
#include "core/file.h"
#include "core/json.h"
#include "core/lz4.h"
#include "core/lzx.h"
#include "core/vec.h"
#include "db/an_cache.h"
#include "dbg/dwarf/dwarf.h"
#include "dbg/dwarf/elf_sections.h"
#include "dbg/pdb/msf.h"
#include "dbg/pdb/pdb.h"
#include "demangle/demangle.h"
#include "emu/emu.h"
#include "fmt/archive.h"
#include "fmt/container.h"
#include "fmt/raw.h"
#include "fmt/uefi.h"
#include "mcp/mcp.h"
#include "search/search.h"
#include "types/convert.h"
#include "types/types.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

u8* test_read_fixture(const char* name, u64* size);     // tests/test_decompress.cpp

namespace {

constexpr u64 SEC_DEC_CAP = 4 * MiB;

u16 rd16le(const u8* p) {
    return (u16)((u16)p[0] | ((u16)p[1] << 8));
}

u32 rd32le(const u8* p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

void wr16le(u8* p, u16 v) {
    p[0] = (u8)(v & 0xFF);
    p[1] = (u8)((v >> 8) & 0xFF);
}

void wr32le(u8* p, u32 v) {
    p[0] = (u8)(v & 0xFF);
    p[1] = (u8)((v >> 8) & 0xFF);
    p[2] = (u8)((v >> 16) & 0xFF);
    p[3] = (u8)((v >> 24) & 0xFF);
}

void wr64le(u8* p, u64 v) {
    wr32le(p, (u32)(v & 0xFFFFFFFFu));
    wr32le(p + 4, (u32)(v >> 32));
}

u8* dup_bytes(const void* src, u64 n, u64* out_size) {
    u8* buf = (u8*)malloc(n ? (size_t)n : 1);
    if (!buf) {
        *out_size = 0;
        return nullptr;
    }
    if (n) memcpy(buf, src, (size_t)n);
    *out_size = n;
    return buf;
}

// Packs two byte buffers as [u16 a_len][a][b] so mutations within the first 4 KiB reach both headers.
u8* pack_two(const u8* a, u64 an, const u8* b, u64 bn, u64* out_size) {
    if (an > 0xFFFFu) an = 0xFFFFu;
    const u64 total = 2 + an + bn;
    u8* buf = (u8*)malloc((size_t)total);
    if (!buf) {
        *out_size = 0;
        return nullptr;
    }
    wr16le(buf, (u16)an);
    if (an) memcpy(buf + 2, a, (size_t)an);
    if (bn) memcpy(buf + 2 + an, b, (size_t)bn);
    *out_size = total;
    return buf;
}

// =================================================================================================
// 1. Decompressors
// =================================================================================================

// ---- 1a. inflate / zlib / gzip ----

u8* seed_inflate_zlib_gzip(u64* size) {
    u64 gn = 0, zn = 0, dn = 0;
    u8* g = test_read_fixture("vec_text.gz", &gn);
    u8* z = test_read_fixture("vec_text.zlib", &zn);
    u8* d = test_read_fixture("vec_text.deflate", &dn);
    u8* out = nullptr;
    if (g && z && d && gn <= 0xFFFFu && zn <= 0xFFFFu) {
        const u64 total = 4 + gn + zn + dn;
        out = (u8*)malloc((size_t)total);
        if (out) {
            wr16le(out, (u16)gn);
            wr16le(out + 2, (u16)zn);
            memcpy(out + 4, g, (size_t)gn);
            memcpy(out + 4 + gn, z, (size_t)zn);
            memcpy(out + 4 + gn + zn, d, (size_t)dn);
            *size = total;
        }
    } else {
        // Fallback: minimal valid stored zlib block ("hello")
        static const u8 fallback[] = { 0x78, 0x01, 0x01, 0x05, 0x00, 0xFA, 0xFF, 'h', 'e', 'l', 'l', 'o',
                                       0x06, 0x2C, 0x02, 0x15 };
        out = dup_bytes(fallback, sizeof(fallback), size);
    }
    free(g);
    free(z);
    free(d);
    return out;
}

void run_inflate_zlib_gzip(const u8* d, u64 n) {
    DecBuf out = {};
    u64 consumed = 0;
    u8 fixed[4096];
    u64 fixed_n = 0;

    if (n >= 4) {
        const u64 gn = rd16le(d);
        const u64 zn = rd16le(d + 2);
        if (4 + gn <= n) {
            gzip_decode(d + 4, gn, SEC_DEC_CAP, &out);
            dec_free(&out);
            if (4 + gn + zn <= n) {
                zlib_decode(d + 4 + gn, zn, SEC_DEC_CAP, &out);
                dec_free(&out);
                const u64 off = 4 + gn + zn;
                inflate_raw(d + off, n - off, SEC_DEC_CAP, &out, &consumed);
                dec_free(&out);
                inflate_raw_fixed(d + off, n - off, fixed, sizeof(fixed), &fixed_n);
            }
        }
    }

    // Also exercise all three decoders directly on raw mutated bytes.
    gzip_decode(d, n, SEC_DEC_CAP, &out);
    dec_free(&out);
    zlib_decode(d, n, SEC_DEC_CAP, &out);
    dec_free(&out);
    inflate_raw(d, n, SEC_DEC_CAP, &out, &consumed);
    dec_free(&out);
}

// ---- 1b. LZ4 raw block ----

u8* seed_lz4(u64* size) {
    u8 plain[2048];
    static const char pattern[] = "peregrine_lz4_security_fuzz_block_0123456789_AABBCCDD ";
    const u32 plen = (u32)strlen(pattern);
    for (u32 i = 0; i < sizeof(plain); ++i) plain[i] = (u8)pattern[i % plen];

    const u32 bound = lz4_compress_bound((u32)sizeof(plain));
    u8* buf = (u8*)malloc(4 + bound);
    if (!buf) {
        *size = 0;
        return nullptr;
    }
    const u32 cn = lz4_compress(plain, (u32)sizeof(plain), buf + 4, bound);
    wr32le(buf, (u32)sizeof(plain));
    *size = 4 + (u64)cn;
    return buf;
}

void run_lz4(const u8* d, u64 n) {
    u8 small_dst[4096];
    const u32 raw_n = n > 0xFFFFFFFFu ? 0xFFFFFFFFu : (u32)n;

    if (n >= 4) {
        u32 dst_len = rd32le(d);
        if (dst_len > (u32)SEC_DEC_CAP) dst_len = (u32)SEC_DEC_CAP;
        u8* dst = dst_len ? (u8*)malloc(dst_len) : nullptr;
        if (dst || dst_len == 0) {
            const u32 src_len = (n - 4) > 0xFFFFFFFFu ? 0xFFFFFFFFu : (u32)(n - 4);
            lz4_decompress(d + 4, src_len, dst ? dst : small_dst, dst_len);
            free(dst);
        }
    }

    // Boundary & direct raw tests on a fixed stack buffer.
    const u32 small_len = n < sizeof(small_dst) ? (u32)n : (u32)sizeof(small_dst);
    lz4_decompress(d, raw_n, small_dst, small_len);
    lz4_decompress(d, raw_n, small_dst, 0);
    lz4_decompress(d, raw_n, small_dst, 1);
}

// ---- 1c. LZX / CAB folder ----

u8* seed_lzx(u64* size) {
    u8* d = test_read_fixture("vec_mg_lzx15.cab", size);
    if (d) return d;
    static const u8 fallback[48] = { 'M', 'S', 'C', 'F' };
    return dup_bytes(fallback, sizeof(fallback), size);
}

void run_lzx(const u8* d, u64 n) {
    // Parse CAB folder blocks when the header is intact, otherwise fall back to raw LZX / MSZIP frames.
    bool parsed = false;
    if (n >= 44 && !memcmp(d, "MSCF", 4)) {
        const u16 folders = rd16le(d + 26);
        const u16 flags = rd16le(d + 30);
        u64 p = 36;
        u32 res_data = 0;
        bool ok = !(flags & 3) && folders >= 1;
        if (ok && (flags & 4)) {
            if (p + 4 > n) ok = false;
            else {
                const u16 hdr = rd16le(d + p);
                res_data = d[p + 3];
                p += 4 + (u64)hdr;
            }
        }
        if (ok && p + 8 <= n) {
            const u32 coff_start = rd32le(d + p);
            const u16 ndata = rd16le(d + p + 4);
            const u16 type_compress = rd16le(d + p + 6);
            LzxBlockRef blocks[32];
            u32 bcount = 0;
            u64 q = coff_start;
            for (u32 i = 0; i < ndata && bcount < ARRAY_COUNT(blocks); ++i) {
                if (q + 8 + res_data > n) break;
                const u16 cb = rd16le(d + q + 4);
                const u16 cu = rd16le(d + q + 6);
                q += 8 + res_data;
                if (q + cb > n) break;
                blocks[bcount++] = { d + q, cb, cu };
                q += cb;
            }
            if (bcount > 0) {
                parsed = true;
                DecBuf out = {};
                cab_folder_decode(type_compress, blocks, bcount, SEC_DEC_CAP, &out);
                dec_free(&out);

                u32 wbits = (u32)((type_compress >> 8) & 31u);
                if (wbits < 15 || wbits > 21) wbits = 15;
                if (LzxDec* dec = lzx_create(wbits)) {
                    u8* frame = (u8*)malloc(LZX_FRAME);
                    if (frame) {
                        const u32 flim = bcount < 4 ? bcount : 4;
                        for (u32 i = 0; i < flim; ++i) {
                            u32 out_len = blocks[i].out_size;
                            if (out_len == 0) out_len = 1;
                            if (out_len > LZX_FRAME) out_len = LZX_FRAME;
                            if (lzx_decode_frame(dec, blocks[i].data, blocks[i].size, frame, out_len) != DEC_OK) break;
                        }
                        free(frame);
                    }
                    lzx_destroy(dec);
                }
            }
        }
    }

    if (!parsed) {
        const u32 in_len = n > 64 * KiB ? (u32)(64 * KiB) : (u32)n;
        LzxBlockRef blk = { d, in_len, LZX_FRAME };
        DecBuf out = {};
        cab_folder_decode((u16)((15u << 8) | LZX_CAB_LZX), &blk, 1, SEC_DEC_CAP, &out);
        dec_free(&out);
        cab_folder_decode(LZX_CAB_MSZIP, &blk, 1, SEC_DEC_CAP, &out);
        dec_free(&out);
        if (LzxDec* dec = lzx_create(15)) {
            u8* frame = (u8*)malloc(LZX_FRAME);
            if (frame) {
                lzx_decode_frame(dec, d, in_len, frame, LZX_FRAME);
                free(frame);
            }
            lzx_destroy(dec);
        }
    }
}

// ---- 1d. Tiano / EFI ----

u8* seed_tiano_efi(u64* size) {
    u64 en = 0, tn = 0;
    u8* e = test_read_fixture("vec_text.efi", &en);
    u8* t = test_read_fixture("vec_text.tiano", &tn);
    u8* out = nullptr;
    if (e && t) {
        out = pack_two(e, en, t, tn, size);
    } else {
        static const u8 fallback[16] = { 8, 0, 0, 0, 4, 0, 0, 0 };
        out = dup_bytes(fallback, sizeof(fallback), size);
    }
    free(e);
    free(t);
    return out;
}

void run_tiano_efi(const u8* d, u64 n) {
    DecBuf out = {};
    u32 orig = 0;
    if (n >= 2) {
        const u64 en = rd16le(d);
        if (2 + en <= n) {
            efi_decompress_info(d + 2, en, &orig);
            efi_decompress(d + 2, en, false, SEC_DEC_CAP, &out);
            dec_free(&out);
            const u8* t = d + 2 + en;
            const u64 tn = n - (2 + en);
            efi_decompress_info(t, tn, &orig);
            efi_decompress(t, tn, true, SEC_DEC_CAP, &out);
            dec_free(&out);
        }
    }
    efi_decompress_info(d, n, &orig);
    efi_decompress(d, n, false, SEC_DEC_CAP, &out);
    dec_free(&out);
    efi_decompress(d, n, true, SEC_DEC_CAP, &out);
    dec_free(&out);
}

// ---- 1e. LZMA / LZMA2 ----

u8* seed_lzma(u64* size) {
    u64 n1 = 0, n2 = 0;
    u8* a = test_read_fixture("vec_text.lzma", &n1);
    u8* b = test_read_fixture("vec_text.lzma2", &n2);
    u8* out = nullptr;
    if (a && b) {
        out = pack_two(a, n1, b, n2, size);
    } else {
        static const u8 fallback[16] = { 0x5D, 0x00, 0x00, 0x01, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0 };
        out = dup_bytes(fallback, sizeof(fallback), size);
    }
    free(a);
    free(b);
    return out;
}

void run_lzma(const u8* d, u64 n) {
    DecBuf out = {};
    if (n >= 2) {
        const u64 n1 = rd16le(d);
        if (2 + n1 <= n) {
            lzma_alone_decode(d + 2, n1, SEC_DEC_CAP, &out);
            dec_free(&out);
            if (n1 > 13) {
                lzma_raw_decode(d + 2, d + 15, n1 - 13, ~0ull, SEC_DEC_CAP, &out);
                dec_free(&out);
            }
            const u8* b = d + 2 + n1;
            const u64 n2 = n - (2 + n1);
            lzma2_decode(16, b, n2, SEC_DEC_CAP, &out);
            dec_free(&out);
            if (n2 > 1) {
                lzma2_decode(b[0], b + 1, n2 - 1, SEC_DEC_CAP, &out);
                dec_free(&out);
            }
        }
    }
    lzma_alone_decode(d, n, SEC_DEC_CAP, &out);
    dec_free(&out);
    lzma2_decode(n ? d[0] : 16, n > 1 ? d + 1 : d, n > 1 ? n - 1 : n, SEC_DEC_CAP, &out);
    dec_free(&out);
}

// ---- 1f. Zstd ----

u8* seed_zstd(u64* size) {
    u8* d = test_read_fixture("vec_text.zst", size);
    if (d) return d;
    static const u8 fallback[8] = { 0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x01, 0x00 };
    return dup_bytes(fallback, sizeof(fallback), size);
}

void run_zstd(const u8* d, u64 n) {
    DecBuf out = {};
    zstd_decode(d, n, SEC_DEC_CAP, &out);
    dec_free(&out);
}

// =================================================================================================
// 2. Demanglers
// =================================================================================================

u8* seed_demangle(u64* size) {
    static const char SEEDS[] =
        "?foo@Bar@@QEAAHAEBV?$vector@HV?$allocator@H@std@@@std@@PEAD@Z\n"
        ".?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@\n"
        "??$make_pair@HPEBD@std@@YA?AU?$pair@HPEBD@0@$$QEAH$$QEAPEBD@Z\n"
        "_CreateFileW@28\n"
        "@fast_call_fn@12\n"
        "_ZN3foo3barIiNSt3__16vectorIiNS1_9allocatorIiEEEEEEvT_RKT0_PFiPKcE\n"
        "__ZN5Outer5Inner3runEv.cold.0\n"
        "_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$17h1234567890abcdefE\n"
        "_RNvXs0_NtCs1234_4core3fmtNtB5_5ErrorNtB5_7Display3fmtCs5678_3app\n";
    return dup_bytes(SEEDS, sizeof(SEEDS) - 1, size);
}

void run_demangle(const u8* d, u64 n) {
    char sym[1024];
    char out[2048];
    char small_out[32];
    u64 pos = 0;
    u32 count = 0;
    while (pos < n && count < 32) {
        u64 end = pos;
        while (end < n && d[end] != '\n' && d[end] != '\0') ++end;
        const u64 len = end - pos;
        if (len > 0) {
            const u32 clen = len < sizeof(sym) - 1 ? (u32)len : (u32)(sizeof(sym) - 1);
            memcpy(sym, d + pos, clen);
            sym[clen] = 0;
            (void)demangle_kind(sym);
            demangle(sym, out, sizeof(out), 0);
            demangle(sym, out, sizeof(out), DEM_NAME_ONLY | DEM_TRUNCATE);
            demangle_n((const char*)(d + pos), len > 4096 ? 4096u : (u32)len, small_out, sizeof(small_out), DEM_TRUNCATE);
            ++count;
        }
        pos = end + 1;
    }
    const u32 whole = n > 4096 ? 4096u : (u32)n;
    demangle_n((const char*)d, whole, out, sizeof(out), DEM_TRUNCATE);
}

// =================================================================================================
// 3. Debug info (PDB / MSF, DWARF)
// =================================================================================================

u8* seed_pdb(u64* size) {
    return test_read_fixture("basic_x64_o2.pdb", size);
}

void run_pdb(const u8* d, u64 n) {
    char err[256];
    Arena a;
    if (arena_init(&a, 256 * MiB)) {
        Msf msf = {};
        if (msf_open(&msf, d, n, &a, err, sizeof(err))) {
            const u32 lim = msf.stream_count < 16 ? msf.stream_count : 16;
            for (u32 s = 0; s < lim; ++s) {
                u32 sz = 0;
                (void)msf_stream(&msf, s, &a, &sz);
            }
        }
        arena_free(&a);
    }

    Pdb pdb = {};
    if (pdb_open_buffer(&pdb, d, n, PDB_LOAD_ALL, err, sizeof(err))) {
        TypeTable tt = {};
        types_init(&tt, ABI_WIN64);
        DebugTypes dt = {};
        types_from_pdb(&tt, &pdb, &dt);
        if (pdb.tpi.end > pdb.tpi.begin) {
            char tbuf[256];
            const u32 avail = pdb.tpi.end - pdb.tpi.begin;
            const u32 lim = avail < 64 ? avail : 64;
            for (u32 i = 0; i < lim; ++i) pdb_type_name(&pdb, pdb.tpi.begin + i, tbuf, sizeof(tbuf));
        }
        debug_types_free(&dt);
        types_free(&tt);
        pdb_close(&pdb);
    }
}

u8* seed_dwarf(u64* size) {
    return test_read_fixture("elf_dwarf_x64.elf", size);
}

void run_dwarf(const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 256 * MiB)) return;
    DwarfSections secs = {};
    if (dwarf_sections_from_file(&secs, d, n, &a)) {
        Dwarf dw = {};
        if (dwarf_open(&dw, &secs)) {
            TypeTable tt = {};
            types_init(&tt, secs.addr_size == 4 ? ABI_SYSV32 : ABI_SYSV64);
            DebugTypes dt = {};
            types_from_dwarf(&tt, &dw, secs.image_base, 0x10000000u, &dt);
            char tbuf[256];
            const u32 lim = dw.type_count < 64 ? dw.type_count : 64;
            for (u32 i = 0; i < lim; ++i) dwarf_type_name(&dw, i, tbuf, sizeof(tbuf));
            debug_types_free(&dt);
            types_free(&tt);
            dwarf_free(&dw);
        }
    }
    arena_free(&a);
}

// =================================================================================================
// 4. Native formats (ELF shared, Mach-O fat & objc, COFF, AR archive, UEFI / raw)
// =================================================================================================

u8* seed_elf_so(u64* size) { return test_read_fixture("libfx_x64.so", size); }
u8* seed_macho_fat(u64* size) { return test_read_fixture("macho_fat.macho", size); }
u8* seed_macho_objc(u64* size) { return test_read_fixture("macho_objc_x64.o", size); }
u8* seed_coff(u64* size) { return test_read_fixture("coff_basic_x64.obj", size); }

void run_macho_fat(const u8* d, u64 n) {
    Arena a;
    if (arena_init(&a, 64 * MiB)) {
        ContainerList cl = {};
        char err[256];
        fat_container_list(d, n, &a, &cl, err, sizeof(err));
        arena_free(&a);
    }
    fuzz_default_run(d, n);
}

// ---- 4e. AR archive (synthetic) ----

void ar_append_member(Vec<u8>* out, const char* name, const u8* body, u32 body_len) {
    char hdr[60];
    memset(hdr, ' ', sizeof(hdr));
    const u32 nlen = (u32)strlen(name);
    memcpy(hdr, name, nlen < 16 ? nlen : 16);
    memcpy(hdr + 16, "0", 1);
    memcpy(hdr + 28, "0", 1);
    memcpy(hdr + 34, "0", 1);
    memcpy(hdr + 40, "100644", 6);
    char szbuf[16];
    const int sn = snprintf(szbuf, sizeof(szbuf), "%u", body_len);
    if (sn > 0) memcpy(hdr + 48, szbuf, (size_t)(sn < 10 ? sn : 10));
    hdr[58] = '`';
    hdr[59] = '\n';
    if (!vec_reserve(out, out->count + 60 + body_len + 1)) return;
    memcpy(out->data + out->count, hdr, 60);
    out->count += 60;
    if (body_len) {
        memcpy(out->data + out->count, body, body_len);
        out->count += body_len;
    }
    if (body_len & 1u) vec_push(out, (u8)'\n');
}

u8* seed_ar(u64* size) {
    Vec<u8> v = {};
    static const char magic[] = "!<arch>\n";
    if (!vec_reserve(&v, 512)) {
        *size = 0;
        return nullptr;
    }
    memcpy(v.data, magic, 8);
    v.count = 8;

    // Member 1: GNU long-name table ("//")
    static const char names[] = "long_import_member.dll/\n";
    ar_append_member(&v, "//", (const u8*)names, (u32)(sizeof(names) - 1));

    // Member 2: short COFF import object referencing "/0"
    u8 imp[20 + 20] = {};
    wr16le(imp + 0, 0);             // Sig1 = 0
    wr16le(imp + 2, 0xFFFF);        // Sig2 = 0xFFFF
    wr16le(imp + 4, 0);             // Version = 0
    wr16le(imp + 6, 0x8664);        // Machine = AMD64
    wr32le(imp + 12, 16);           // SizeOfData
    wr16le(imp + 16, 1);            // Ordinal/Hint
    wr16le(imp + 18, (1u << 2));    // Type = code (0), NameType = name (1)
    memcpy(imp + 20, "foo\0bar.dll\0", 12);
    ar_append_member(&v, "/0", imp, 32);

    // Member 3: plain dummy object member
    static const u8 dummy[16] = { 0x90, 0x90, 0xC3 };
    ar_append_member(&v, "plain.o/", dummy, sizeof(dummy));

    u8* out = dup_bytes(v.data, v.count, size);
    vec_free(&v);
    return out;
}

void run_ar(const u8* d, u64 n) {
    Arena a;
    if (arena_init(&a, 64 * MiB)) {
        Archive ar = {};
        char err[256];
        if (archive_list(d, n, &a, &ar, err, sizeof(err))) {
            (void)archive_find(&ar, nullptr);
            (void)archive_find(&ar, "#0");
            (void)archive_find(&ar, "long_import_member.dll");
        }
        ContainerList cl = {};
        ar_container_list(d, n, &a, &cl, err, sizeof(err));
        arena_free(&a);
    }
    fuzz_default_run(d, n);
}

// ---- 4f. UEFI / raw (synthetic Intel HEX + minimal UEFI FV) ----

void append_ihex_record(Vec<u8>* out, u16 addr, u8 type, const u8* payload, u8 len) {
    u8 sum = (u8)(len + (addr >> 8) + (addr & 0xFF) + type);
    char line[600];
    int pos = snprintf(line, sizeof(line), ":%02X%04X%02X", len, addr, type);
    for (u8 i = 0; i < len; ++i) {
        sum = (u8)(sum + payload[i]);
        pos += snprintf(line + pos, sizeof(line) - (size_t)pos, "%02X", payload[i]);
    }
    const u8 chk = (u8)(0u - sum);
    pos += snprintf(line + pos, sizeof(line) - (size_t)pos, "%02X\n", chk);
    if (pos > 0 && vec_reserve(out, out->count + (u32)pos)) {
        memcpy(out->data + out->count, line, (size_t)pos);
        out->count += (u32)pos;
    }
}

u8* seed_uefi_raw(u64* size) {
    Vec<u8> v = {};
    // Part 1: valid Intel HEX records at offset 0 (triggers raw_detect -> RAW_IHEX + ihex_parse + fuzz_default_run)
    const u8 ext_addr[2] = { 0x00, 0x01 };
    const u8 code[16] = { 0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3,
                          0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
    append_ihex_record(&v, 0x0000, 0x04, ext_addr, 2);
    append_ihex_record(&v, 0x0000, 0x00, code, sizeof(code));
    append_ihex_record(&v, 0x0000, 0x01, nullptr, 0);
    while (v.count & 15u) vec_push(&v, (u8)'\n');

    // Part 2: minimal valid UEFI FFS2 firmware volume (256 bytes) scanned by uefi_parse()
    u8 fv[256];
    memset(fv, 0xFF, sizeof(fv));
    memset(fv, 0, 72);
    // FFS2 filesystem GUID: 8C8CE578-8A3D-4F1C-9935-896185C32DD3
    static const u8 ffs2_guid[16] = { 0x78, 0xE5, 0x8C, 0x8C, 0x3D, 0x8A, 0x1C, 0x4F,
                                      0x99, 0x35, 0x89, 0x61, 0x85, 0xC3, 0x2D, 0xD3 };
    memcpy(fv + 16, ffs2_guid, 16);
    wr64le(fv + 32, sizeof(fv));        // FvLength
    memcpy(fv + 40, "_FVH", 4);         // Signature
    wr32le(fv + 44, 0x0004F800u);       // Attributes (ERASE_POLARITY = 1)
    wr16le(fv + 48, 72);                // HeaderLength
    fv[55] = 2;                         // Revision
    wr32le(fv + 56, 1);                 // BlockMap[0].NumBlocks
    wr32le(fv + 60, (u32)sizeof(fv));   // BlockMap[0].Length
    u16 hsum = 0;
    for (u32 k = 0; k < 72; k += 2) hsum = (u16)(hsum + rd16le(fv + k));
    wr16le(fv + 50, (u16)(0u - hsum));  // Checksum

    // FFS file at offset 72: UI section (20 B) + RAW section (16 B) => total file size = 24 + 36 = 60 B
    u8* f = fv + 72;
    memset(f, 0, 60);
    for (u32 i = 0; i < 16; ++i) f[i] = (u8)(0x10 + i);  // File Name GUID
    f[17] = 0xAA;                       // Data checksum (unused without FFS_ATTRIB_CHECKSUM)
    f[18] = 0x02;                       // EFI_FV_FILETYPE_FREEFORM
    f[19] = 0x00;                       // Attributes
    f[20] = 60;                         // Size (24-bit LE)
    f[23] = 0xF8;                       // State (~0xF8 = 0x07: constructed)
    u8 fsum = 0;
    for (u32 k = 0; k < 24; ++k) fsum = (u8)(fsum + (k == 17 || k == 23 ? 0 : f[k]));
    f[16] = (u8)(0u - fsum);

    // Section 1: UI section (type 0x15), 4-byte header + UTF-16LE "SecTest\0" (16 bytes) = 20 bytes
    u8* s1 = f + 24;
    s1[0] = 20;
    s1[3] = 0x15;
    static const char ui_name[] = "SecTest";
    for (u32 i = 0; i < sizeof(ui_name); ++i) {
        s1[4 + i * 2] = (u8)ui_name[i];
        s1[4 + i * 2 + 1] = 0;
    }

    // Section 2: RAW section (type 0x19), 4-byte header + 12 bytes = 16 bytes
    u8* s2 = f + 44;
    s2[0] = 16;
    s2[3] = 0x19;
    memcpy(s2 + 4, "uefi_payload", 12);

    if (vec_reserve(&v, v.count + (u32)sizeof(fv))) {
        memcpy(v.data + v.count, fv, sizeof(fv));
        v.count += (u32)sizeof(fv);
    }

    u8* out = dup_bytes(v.data, v.count, size);
    vec_free(&v);
    return out;
}

void run_uefi_raw(const u8* d, u64 n) {
    Arena a;
    if (arena_init(&a, 64 * MiB)) {
        UefiTree tree = {};
        uefi_parse(d, n, &a, &tree, SEC_DEC_CAP);
        RawBlocks rb = {};
        char err[256];
        (void)raw_detect(d, n);
        ihex_parse(d, n, &a, &rb, err, sizeof(err));
        srec_parse(d, n, &a, &rb, err, sizeof(err));
        arena_free(&a);
    }
    fuzz_default_run(d, n);
}

// =================================================================================================
// 5. Parsers, Engines & Sandbox
// =================================================================================================

// ---- 5a. JSON & MCP RPC ----

u8* seed_json_mcp(u64* size) {
    static const char MSG[] =
        "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\","
        "\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},"
        "\"clientInfo\":{\"name\":\"fuzz\\u0020\\\"bot\\\"\",\"version\":\"1.0\"}}},"
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"},"
        "{\"jsonrpc\":\"2.0\",\"id\":\"p2\",\"method\":\"ping\"},"
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"info\",\"arguments\":{\"json\":true,\"extra\":[1,-2.5,true,false,null]}}}]";
    return dup_bytes(MSG, sizeof(MSG) - 1, size);
}

void run_json_mcp(const u8* d, u64 n) {
    const u32 len = n > (1u << 20) ? (1u << 20) : (u32)n;

    JsonDoc doc = {};
    if (json_parse(&doc, (const char*)d, len)) {
        (void)json_get(&doc, 0, "method");
        (void)json_str(&doc, 0);
        u64 u = 0;
        (void)json_u64(&doc, 0, &u);
        bool b = false;
        (void)json_bool(&doc, 0, &b);
    }
    json_free(&doc);

    CmdCtx ctx;
    ctx_init(&ctx, SRC_AGENT);
    ctx.default_limit = 32;
    ctx.out_cap = 16 * 1024;
    ctx.deterministic = true;
    McpServer srv;
    mcp_init(&srv, &ctx);
    srv.hard_cap = 16 * 1024;
    Vec<char> out = {};
    mcp_handle(&srv, (const char*)d, len, &out);
    vec_free(&out);
    ctx_free(&ctx);
}

// ---- 5b. Regex & Insn Pattern ----

u8* seed_regex_insn(u64* size) {
    static const char SEED[] =
        "^([a-z0-9_]+|0x[0-9a-fA-F]{1,8})\\s*(?:mov|call|jmp)\\s+[^\\n\\r\\t]*?(\\d{2,4})?$\n"
        "mov ?, [rsp+?]; call *; j* ?\n";
    return dup_bytes(SEED, sizeof(SEED) - 1, size);
}

void run_regex_insn(const u8* d, u64 n) {
    static const char HAYSTACK[] =
        "0x140001000 mov rax, [rsp+0x20]\ncall sub_140002000\njne loc_140001040\nfoo_bar_1234\n";

    const u8* nl = (const u8*)memchr(d, '\n', (size_t)n);
    const u64 rlen = nl ? (u64)(nl - d) : n;
    const u8* ip_src = nl && (u64)(nl + 1 - d) < n ? nl + 1 : d;
    const u64 ilen = nl && (u64)(nl + 1 - d) < n ? n - (u64)(nl + 1 - d) : n;

    char rpat[512];
    const u32 rclen = rlen < sizeof(rpat) - 1 ? (u32)rlen : (u32)(sizeof(rpat) - 1);
    memcpy(rpat, d, rclen);
    rpat[rclen] = 0;

    char ipat[512];
    const u32 iclen = ilen < sizeof(ipat) - 1 ? (u32)ilen : (u32)(sizeof(ipat) - 1);
    memcpy(ipat, ip_src, iclen);
    ipat[iclen] = 0;

    char err[128];
    Regex re = {};
    RegexScratch sc = {};
    if (regex_compile(&re, rpat, 0, err, sizeof(err))) {
        (void)regex_find(&re, &sc, HAYSTACK, sizeof(HAYSTACK) - 1);
        u64 mb = 0, me = 0;
        (void)regex_search(&re, &sc, (const u8*)HAYSTACK, sizeof(HAYSTACK) - 1, 0, &mb, &me);
    }
    regex_free(&re);
    if (regex_compile(&re, rpat, RE_ICASE, err, sizeof(err)))
        (void)regex_find(&re, &sc, HAYSTACK, sizeof(HAYSTACK) - 1);
    regex_free(&re);
    regex_scratch_free(&sc);

    InsnPattern ip = {};
    if (insn_pattern_compile(&ip, ipat, err, sizeof(err))) {
        for (u32 k = 0; k < ip.seq_len; ++k) {
            (void)insn_pattern_match(&ip, k, "mov rax, qword ptr [rsp+0x20]");
            (void)insn_pattern_match(&ip, k, "call 0x140002000");
        }
    }
}

// ---- 5c. C Preprocessor & Types ----

u8* seed_c_types(u64* size) {
    static const char C_SRC[] =
        "#pragma pack(push, 1)\n"
        "#define MAKE_TAG(a, b) a##_##b\n"
        "#define STR(x) #x\n"
        "#define FLAG_A (1u << 0)\n"
        "#define FLAG_B (1u << 1)\n"
        "#if (FLAG_A | FLAG_B) == 3\n"
        "typedef unsigned int u32_t;\n"
        "#endif\n"
        "enum Mode { MODE_A = 0, MODE_B = -1, MODE_C = 0x10 };\n"
        "struct Node {\n"
        "    struct Node *next;\n"
        "    u32_t flags : 4;\n"
        "    u32_t tag : 28;\n"
        "    union { int i; double d; };\n"
        "    int (*cb)(const void *ctx, int code, ...);\n"
        "};\n"
        "typedef struct Node Node;\n"
        "int __stdcall dispatch(Node *n, enum Mode m);\n"
        "#pragma pack(pop)\n";
    const u32 clen = (u32)(sizeof(C_SRC) - 1);

    TypeTable tt = {};
    types_init(&tt, ABI_WIN64);
    ParseOptions opts = {};
    opts.flags = PARSE_NO_INCLUDES;
    opts.filename = "fuzz.h";
    ParseResult res = {};
    types_parse(&tt, C_SRC, clen, &opts, &res);
    Vec<u8> bin = {};
    types_serialize(&tt, &bin);
    types_free(&tt);

    u8* out = pack_two((const u8*)C_SRC, clen, bin.data, bin.count, size);
    vec_free(&bin);
    return out;
}

void run_c_types(const u8* d, u64 n) {
    const u8* c_src = d;
    u64 c_len = n;
    const u8* bin = nullptr;
    u64 bin_len = 0;

    if (n >= 2) {
        const u64 split = rd16le(d);
        if (2 + split <= n) {
            c_src = d + 2;
            c_len = split;
            bin = d + 2 + split;
            bin_len = n - (2 + split);
        }
    }
    if (c_len > 64 * KiB) c_len = 64 * KiB;

    TypeTable tt = {};
    types_init(&tt, ABI_WIN64);
    ParseOptions opts = {};
    opts.flags = PARSE_NO_INCLUDES;
    opts.filename = "fuzz.h";
    ParseResult res = {};
    types_parse(&tt, (const char*)c_src, (u32)c_len, &opts, &res);
    Vec<char> hdr = {};
    types_export_header(&tt, &hdr);
    vec_free(&hdr);
    types_free(&tt);

    char err[256];
    if (bin && bin_len) {
        TypeTable tb = {};
        if (types_load_buffer(&tb, bin, bin_len, err, sizeof(err))) types_free(&tb);
    }
    TypeTable tr = {};
    if (types_load_buffer(&tr, d, n, err, sizeof(err))) types_free(&tr);
}

// ---- 5d. Analysis cache (.pgcache) ----

struct SecCacheState {
    Program prog;
    u8 key[32];
    bool tried;
    bool ok;
};

SecCacheState s_cache_state;

void cache_prog_cleanup() {
    if (s_cache_state.ok) {
        program_close(&s_cache_state.prog);
        s_cache_state.ok = false;
    }
}

bool ensure_cache_prog() {
    if (s_cache_state.tried) return s_cache_state.ok;
    s_cache_state.tried = true;
    static const char* const CANDIDATES[] = { "elf_basic_x64.elf", "basic_x64_o2.exe" };
    char path[1024], err[256];
    wchar_t wpath[1024];
    for (u32 i = 0; i < ARRAY_COUNT(CANDIDATES); ++i) {
        fixture_path(CANDIDATES[i], path, (u32)sizeof(path));
        wide_from_utf8(wpath, (u32)ARRAY_COUNT(wpath), path);
        if (program_open(&s_cache_state.prog, wpath, err, sizeof(err))) {
            an_cache_key(&s_cache_state.prog, nullptr, s_cache_state.key);
            s_cache_state.ok = true;
            atexit(cache_prog_cleanup);
            return true;
        }
    }
    return false;
}

u8* seed_an_cache(u64* size) {
    if (!ensure_cache_prog()) {
        *size = 0;
        return nullptr;
    }
    Analysis a = {};
    if (!analysis_run_cached(&s_cache_state.prog, &a, nullptr, nullptr, nullptr)) {
        *size = 0;
        return nullptr;
    }
    memcpy(s_cache_state.key, a.input_key, 32);
    Vec<u8> blob = {};
    const bool ok = an_cache_write(&a, &blob);
    analysis_free(&a);
    u8* out = ok && blob.count ? dup_bytes(blob.data, blob.count, size) : nullptr;
    if (!out) *size = 0;
    vec_free(&blob);
    return out;
}

void run_an_cache(const u8* d, u64 n) {
    if (!ensure_cache_prog()) return;
    char err[256];

    // 1. Direct mutated bytes (exercises header & hash validation).
    Analysis out = {};
    if (an_cache_read(&s_cache_state.prog, d, n, s_cache_state.key, &out, err, sizeof(err)))
        analysis_free(&out);

    // 2. Rehashed copy (bypasses payload hash so structural table validation is exercised).
    if (n > 0 && n <= SEC_DEC_CAP) {
        u8* copy = (u8*)malloc((size_t)n);
        if (copy) {
            memcpy(copy, d, (size_t)n);
            an_cache_rehash(copy, n);
            Analysis out2 = {};
            if (an_cache_read(&s_cache_state.prog, copy, n, s_cache_state.key, &out2, err, sizeof(err)))
                analysis_free(&out2);
            free(copy);
        }
    }
}

// ---- 5e. Emulator CPU ----

constexpr u64 EMU_CODE_VA = 0x10000;
constexpr u64 EMU_DATA_VA = 0x20000;
constexpr u64 EMU_STACK_VA = 0x30000;

u8* seed_emu_cpu(u64* size) {
    static const char PROG[] =
        "push rbp\n"
        "mov rbp, rsp\n"
        "sub rsp, 0x40\n"
        "mov [rax], rdx\n"
        "add rdx, 0x1234\n"
        "xor r8, rdx\n"
        "rol r8, 5\n"
        "bswap r8d\n"
        "bsf r9, rdx\n"
        "movdqu xmm0, [rax]\n"
        "paddd xmm0, xmm0\n"
        "movdqu [rbx], xmm0\n"
        "rep movsb\n"
        "cpuid\n"
        "rdtsc\n"
        "test r8, r8\n"
        "jz done\n"
        "inc r8\n"
        "done:\n"
        "leave\n"
        "hlt\n";

    u8 buf[512];
    AsmOpts ao;
    ao.arch = ARCH_X64;
    ao.va = EMU_CODE_VA;
    AsmResult ar = {};
    if (asm_assemble(&ao, PROG, buf, sizeof(buf), &ar) && ar.size > 0)
        return dup_bytes(buf, ar.size, size);

    static const u8 fallback[] = { 0x48, 0x31, 0xC0, 0x48, 0xFF, 0xC0, 0xF4 };
    return dup_bytes(fallback, sizeof(fallback), size);
}

void run_emu_cpu(const u8* d, u64 n) {
    EmuConfig cfg = {};
    cfg.mem_limit = 4 * MiB;
    cfg.max_insns = 1024;
    cfg.time_ms = 20;

    Emu e;
    if (!emu_init(&e, &cfg)) return;

    const u64 code_n = n < 0x1000 ? n : 0x1000;
    if (emu_mem_map(&e.mem, EMU_CODE_VA, 0x1000, EMU_PROT_RWX) == EMU_MEM_OK &&
        emu_mem_map(&e.mem, EMU_DATA_VA, 0x2000, EMU_PROT_RW) == EMU_MEM_OK &&
        emu_mem_map(&e.mem, EMU_STACK_VA, 0x4000, EMU_PROT_RW) == EMU_MEM_OK) {
        if (code_n) emu_mem_poke(&e.mem, EMU_CODE_VA, d, code_n);
        emu_mem_protect(&e.mem, EMU_CODE_VA, 0x1000, EMU_PROT_RX, nullptr);
        e.cpu.rip = EMU_CODE_VA;
        e.cpu.gpr[EMU_RSP] = EMU_STACK_VA + 0x3F00;
        e.cpu.gpr[EMU_RBP] = EMU_STACK_VA + 0x3F00;
        e.cpu.gpr[EMU_RAX] = EMU_DATA_VA;
        e.cpu.gpr[EMU_RBX] = EMU_DATA_VA + 0x100;
        e.cpu.gpr[EMU_RCX] = 16;
        e.cpu.gpr[EMU_RDX] = 0x12345678u;
        e.cpu.gpr[EMU_RSI] = EMU_DATA_VA;
        e.cpu.gpr[EMU_RDI] = EMU_DATA_VA + 0x200;

        EmuRunOpts ro = {};
        ro.max_insns = 1024;
        ro.until = EMU_NO_ADDR;
        ro.time_ms = 20;
        (void)emu_run(&e, &ro);
    }
    emu_free(&e);
}

}  // namespace

// 1. Decompressors
FUZZ_TARGET(s_sec_inflate, "Sec inflate / zlib / gzip", seed_inflate_zlib_gzip, run_inflate_zlib_gzip);
FUZZ_TARGET(s_sec_lz4, "Sec lz4", seed_lz4, run_lz4);
FUZZ_TARGET(s_sec_lzx, "Sec lzx", seed_lzx, run_lzx);
FUZZ_TARGET(s_sec_tiano, "Sec tiano / efi", seed_tiano_efi, run_tiano_efi);
FUZZ_TARGET(s_sec_lzma, "Sec lzma / lzma2", seed_lzma, run_lzma);
FUZZ_TARGET(s_sec_zstd, "Sec zstd", seed_zstd, run_zstd);

// 2. Demanglers
FUZZ_TARGET(s_sec_demangle, "Sec demangle", seed_demangle, run_demangle);

// 3. Debug info
FUZZ_TARGET(s_sec_pdb, "Sec PDB / MSF", seed_pdb, run_pdb);
FUZZ_TARGET(s_sec_dwarf, "Sec DWARF", seed_dwarf, run_dwarf);

// 4. Native formats
FUZZ_TARGET(s_sec_elf_so, "Sec ELF (x64 shared)", seed_elf_so, nullptr);
FUZZ_TARGET(s_sec_macho_fat, "Sec Mach-O (fat)", seed_macho_fat, run_macho_fat);
FUZZ_TARGET(s_sec_macho_objc, "Sec Mach-O (objc)", seed_macho_objc, nullptr);
FUZZ_TARGET(s_sec_coff, "Sec COFF", seed_coff, nullptr);
FUZZ_TARGET(s_sec_ar, "Sec AR archive", seed_ar, run_ar);
FUZZ_TARGET(s_sec_uefi_raw, "Sec UEFI / raw", seed_uefi_raw, run_uefi_raw);

// 5. Parsers, Engines & Sandbox
FUZZ_TARGET(s_sec_json_mcp, "Sec JSON & MCP RPC", seed_json_mcp, run_json_mcp);
FUZZ_TARGET(s_sec_regex_insn, "Sec Regex & Insn Pattern", seed_regex_insn, run_regex_insn);
FUZZ_TARGET(s_sec_c_types, "Sec C Preprocessor & Types", seed_c_types, run_c_types);
FUZZ_TARGET(s_sec_an_cache, "Sec Analysis cache (.pgcache)", seed_an_cache, run_an_cache);
FUZZ_TARGET(s_sec_emu_cpu, "Sec Emulator CPU", seed_emu_cpu, run_emu_cpu);
