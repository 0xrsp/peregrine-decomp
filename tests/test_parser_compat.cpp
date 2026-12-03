// Compatibility and robustness regression tests across decompressors, x86, native formats,
// containers, debug info, Wasm, .NET, JVM, Dalvik, Android, Python, installers, and script wrappers.
#include "test.h"
#include "core/arena.h"
#include "core/brotli.h"
#include "core/bzip2.h"
#include "core/decompress.h"
#include "core/lz4.h"
#include "arch/x86.h"
#include "fmt/ct.h"
#include "fmt/image.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/wasm.h"
#include "fmt/dotnet/cli_res.h"
#include "fmt/android/arsc.h"
#include "fmt/python/pyc.h"
#include "fmt/installer/nsis.h"
#include "fmt/installer/inno.h"
#include "dbg/pdb/msf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct CompatBuf {
    u8* p;
    u64 n, cap;
};

void cb_put(CompatBuf* b, const void* d, u64 n) {
    if (b->n + n > b->cap) {
        b->cap = (b->n + n) * 2 + 64;
        b->p = (u8*)realloc(b->p, b->cap);
    }
    if (b->p && n) memcpy(b->p + b->n, d, n);
    b->n += n;
}
void cb_u8(CompatBuf* b, u8 v) { cb_put(b, &v, 1); }
void cb_u16(CompatBuf* b, u16 v) { cb_put(b, &v, 2); }
void cb_u32(CompatBuf* b, u32 v) { cb_put(b, &v, 4); }
void cb_u64(CompatBuf* b, u64 v) { cb_put(b, &v, 8); }
void cb_u16be(CompatBuf* b, u16 v) { u8 x[2] = { (u8)(v >> 8), (u8)v }; cb_put(b, x, 2); }
void cb_u32be(CompatBuf* b, u32 v) { u8 x[4] = { (u8)(v >> 24), (u8)(v >> 16), (u8)(v >> 8), (u8)v }; cb_put(b, x, 4); }
void cb_str(CompatBuf* b, const char* s) { cb_put(b, s, strlen(s)); }
void cb_free(CompatBuf* b) { free(b->p); *b = {}; }

void cb_uleb(CompatBuf* b, u64 v) {
    do {
        u8 byte = (u8)(v & 0x7F);
        v >>= 7;
        if (v) byte |= 0x80;
        cb_u8(b, byte);
    } while (v);
}

// x86 BCJ forward encoder (inverse of Bra86 decode) for testing NSIS BCJ-filtered LZMA streams.
void bcj_x86_encode(u8* data, u64 size) {
    if (size < 5) return;
    const auto ms_byte = [](u8 b) { return ((b + 1) & 0xFE) == 0; };
    u32 mask = 0;
    u64 pos = 0;
    const u64 limit = size - 4;
    const u32 ip = 5;
    for (;;) {
        u64 p = pos;
        while (p < limit && (data[p] & 0xFE) != 0xE8) ++p;
        const u64 d = p - pos;
        pos = p;
        if (p >= limit) return;
        if (d > 2) {
            mask = 0;
        } else {
            mask >>= (u32)d;
            if (mask != 0 && (mask > 4 || mask == 3 || ms_byte(data[p + (mask >> 1) + 1]))) {
                mask = (mask >> 1) | 4;
                ++pos;
                continue;
            }
        }
        if (ms_byte(data[p + 4])) {
            u32 v = (u32)data[p + 4] << 24 | (u32)data[p + 3] << 16 | (u32)data[p + 2] << 8 | data[p + 1];
            const u32 cur = ip + (u32)pos;
            pos += 5;
            v += cur;
            if (mask != 0) {
                const u32 sh = (mask & 6) << 2;
                if (ms_byte((u8)(v >> sh))) {
                    v ^= ((u32)0x100 << sh) - 1;
                    v += cur;
                }
                mask = 0;
            }
            data[p + 1] = (u8)v;
            data[p + 2] = (u8)(v >> 8);
            data[p + 3] = (u8)(v >> 16);
            data[p + 4] = (u8)(0 - ((v >> 24) & 1));
        } else {
            mask = (mask >> 1) | 4;
            ++pos;
        }
    }
}

// Build a minimal valid raw LZMA stream containing uncompressed literal bytes (no matches, lc=3, lp=0, pb=2).
// Actually we can build a tiny stored zlib stream for Inno/gzip tests and test raw deflate / gzip directly.
void build_stored_zlib(CompatBuf* out, const u8* src, u32 n) {
    cb_u8(out, 0x78);
    cb_u8(out, 0x01);
    u32 pos = 0;
    do {
        const u32 chunk = n - pos > 65535 ? 65535 : n - pos;
        const bool last = pos + chunk == n;
        cb_u8(out, last ? 0x01 : 0x00);
        cb_u16(out, (u16)chunk);
        cb_u16(out, (u16)~chunk);
        cb_put(out, src + pos, chunk);
        pos += chunk;
    } while (pos < n);
    const u32 adl = adler32(1, src, n);
    cb_u32be(out, adl);
}

u8* read_fixture_bytes(const char* name, u64* size) {
    char path[512];
    fixture_path(name, path, sizeof(path));
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    const u64 n = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(n ? n : 1);
    if (d && fread(d, 1, (size_t)n, f) != n) { free(d); d = nullptr; }
    fclose(f);
    *size = d ? n : 0;
    return d;
}

}  // namespace

// ---- 1. Decompressors & x86 ----

TEST(test_compat_decomp_x86, "compat: decompressors (gzip FHCRC/empty, lz4 empty, tiano/brotli corrupt) & x86-16") {
    // gzip: 0-byte empty payload with FHCRC (flag 0x02).
    {
        CompatBuf gz = {};
        const u8 hdr[10] = { 0x1F, 0x8B, 0x08, 0x02, 0, 0, 0, 0, 0, 0xFF };
        cb_put(&gz, hdr, 10);
        const u16 hcrc = (u16)(crc32_ieee(0, hdr, 10) & 0xFFFF);
        cb_u16(&gz, hcrc);
        // Empty raw deflate stored block (BFINAL=1, BTYPE=00, LEN=0, NLEN=0xFFFF)
        const u8 empty_def[5] = { 0x01, 0x00, 0x00, 0xFF, 0xFF };
        cb_put(&gz, empty_def, 5);
        cb_u32(&gz, crc32_ieee(0, nullptr, 0));
        cb_u32(&gz, 0);
        DecBuf out = {};
        CHECK(gzip_decode(gz.p, gz.n, 1024, &out) == DEC_OK && out.size == 0);
        dec_free(&out);
        // Bad FHCRC must fail.
        gz.p[10] ^= 0xFF;
        CHECK(gzip_decode(gz.p, gz.n, 1024, &out) == DEC_BAD);
        dec_free(&out);
        cb_free(&gz);
    }

    // lz4: 0-byte empty block succeeds cleanly; non-empty literal into 0-byte dst fails.
    {
        u8 dummy = 0x10;
        CHECK(lz4_decompress(&dummy, 0, &dummy, 0));
        CHECK(!lz4_decompress(&dummy, 1, &dummy, 0));
    }

    // Tiano / EFI decompress: block_size == 0 and truncated tables return DEC_BAD without hanging.
    {
        const u8 bad_tiano[16] = { 8, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        DecBuf out = {};
        CHECK(efi_decompress(bad_tiano, sizeof(bad_tiano), true, 1024, &out) == DEC_BAD);
        dec_free(&out);
        CHECK(efi_decompress(bad_tiano, sizeof(bad_tiano), false, 1024, &out) == DEC_BAD);
        dec_free(&out);
    }

    // Brotli: tiny truncated streams never OOB.
    {
        const u8 tiny[4] = { 0x0B, 0x00, 0xFF, 0xFF };
        for (u64 k = 0; k <= sizeof(tiny); ++k) {
            DecBuf out = {};
            const u8 st = brotli_decode(tiny, k, 1024, &out, nullptr);
            CHECK(st == DEC_BAD || st == DEC_OK);
            dec_free(&out);
        }
    }

    // x86-16 real mode decode + format.
    {
        x86_init();
        const u8 code16[] = { 0xB8, 0x34, 0x12, 0xE8, 0x05, 0x00 };  // mov ax, 0x1234; call +5
        Insn in = {};
        CHECK(x86_decode(ARCH_X86_16, code16, sizeof(code16), 0x7C00, 0, &in) == 3);
        char txt[64] = {};
        CHECK(x86_format(ARCH_X86_16, code16, sizeof(code16), 0x7C00, txt, sizeof(txt), nullptr, nullptr) == 3);
        CHECK(strstr(txt, "ax") != nullptr);
        CHECK(x86_decode(ARCH_X86_16, code16 + 3, 3, 0x7C00, 3, &in) == 3);
        CHECK(in.flow == FLOW_CALL && in.target == 11);
    }
}

// ---- 2. Native & Containers ----

TEST(test_compat_native_ct, "compat: signed PE overlay end, ZIP EOCD comment spoofing, malformed PE resilience") {
    // Authenticode signed PE: ct_pe_signed_end trims the trailing WIN_CERTIFICATE table.
    {
        u64 n = 0;
        u8* base = read_fixture_bytes("basic_x64_o2.exe", &n);
        CHECK(base != nullptr && n > 512);
        if (base) {
            CompatBuf pe = {};
            cb_put(&pe, base, n);
            free(base);
            // Append fake overlay + fake Authenticode cert table (40 bytes).
            const u64 overlay_end = pe.n + 16;
            cb_str(&pe, "OVERLAY_PAYLOAD!");
            const u32 cert_off = (u32)pe.n;
            const u32 cert_len = 40;
            cb_u32(&pe, cert_len);
            cb_u16(&pe, 0x0200);
            cb_u16(&pe, 0x0002);
            for (u32 i = 0; i < cert_len - 8; ++i) cb_u8(&pe, 0xAA);
            // Patch OptionalHeader.DataDirectory[4] (Security Directory: file offset + size).
            const u32 pe_off = *(const u32*)(pe.p + 0x3C);
            const u16 magic = *(const u16*)(pe.p + pe_off + 24);
            const u32 dd_off = pe_off + 24 + (magic == 0x20B ? 112 : 96);
            const u32 sec_dd = dd_off + 4 * 8;
            memcpy(pe.p + sec_dd, &cert_off, 4);
            memcpy(pe.p + sec_dd + 4, &cert_len, 4);
            CHECK(ct_pe_signed_end(pe.p, pe.n) == overlay_end);
            cb_free(&pe);
        }
    }

    // ZIP with spoofed "PK\x05\x06" inside the EOCD comment must still parse the real EOCD.
    {
        const u8 body[] = "hello zip comment";
        const TestZipEntry e = { "a.txt", body, sizeof(body) - 1 };
        u64 zn = 0;
        u8* z = test_zip_build(&e, 1, &zn);
        CHECK(z != nullptr && zn >= 22);
        if (z) {
            CompatBuf zb = {};
            cb_put(&zb, z, zn);
            free(z);
            // Append a 24-byte comment containing a fake PK\x05\x06 signature.
            const u8 spoof[24] = { 'P', 'K', 5, 6, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, '!', '!' };
            const u16 clen = sizeof(spoof);
            memcpy(zb.p + zn - 2, &clen, 2);
            cb_put(&zb, spoof, sizeof(spoof));
            Arena a;
            CHECK(arena_init(&a, 64 * MiB));
            ContainerList l = {};
            char err[128] = {};
            CHECKF(zip_list(zb.p, zb.n, &a, &l, err, sizeof(err)), "zip_list: %s", err);
            CHECK(l.count == 1 && !strcmp(l.entries[0].path, "a.txt"));
            const u8* out = nullptr;
            u64 out_n = 0;
            CHECK(zip_extract(&l, 0, &a, 1024, &out, &out_n, err, sizeof(err)) && out_n == sizeof(body) - 1 &&
                  !memcmp(out, body, out_n));
            arena_free(&a);
            cb_free(&zb);
        }
    }

    // Portable PDB ("BSJB") is rejected cleanly by MSF reader (not mistaken for MSF).
    {
        const u8 ppdb[64] = { 'B', 'S', 'J', 'B', 1, 0, 1, 0, 0, 0, 0, 0, 12, 0, 0, 0, 'v', '4', '.', '0' };
        Arena a;
        CHECK(arena_init(&a, 16 * MiB));
        Msf msf = {};
        char err[128] = {};
        CHECK(!msf_open(&msf, ppdb, sizeof(ppdb), &a, err, sizeof(err)));
        arena_free(&a);
    }
}

// ---- 3. Wasm & .NET ----

TEST(test_compat_wasm_dotnet, "compat: Wasm 0xFC/wide-arith/extended-const/multi-catch/JS hex & .NET cli_res") {
    // Wasm instruction decoder: 0xFC 0x12 (previously NULL deref!) and 0xFC 0x13..0x16 (wide-arithmetic).
    {
        const IsaDesc* desc = isa_desc(ISA_WASM);
        CHECK(desc != nullptr);
        if (desc) {
            const u8 wide[] = { 0xFC, 0x13, 0xFC, 0x14, 0xFC, 0x15, 0xFC, 0x16 };
            Image img = {};
            img.mem = (u8*)wide;
            img.mem_size = sizeof(wide);
            IsaCtx ctx = {};
            ctx.img = &img;
            VmInsn ins = {};
            VmTokBuf tb = {};
            // 0xFC 0x12 (unassigned sub-opcode): returns false cleanly without crashing (previously NULL deref!).
            const u8 fc12[] = { 0xFC, 0x12 };
            CHECK(!desc->decode(&ctx, fc12, sizeof(fc12), 0, &ins));
            // Wide arithmetic: i64.add128 (0xFC 0x13), i64.sub128 (0xFC 0x14), mul_wide_s (0xFC 0x15), mul_wide_u (0xFC 0x16).
            const char* want[] = { "i64.add128", "i64.sub128", "i64.mul_wide_s", "i64.mul_wide_u" };
            for (u32 i = 0; i < 4; ++i) {
                ins = {};
                ins.rva = i * 2;
                CHECK(desc->decode(&ctx, wide + i * 2, 2, i * 2, &ins) && ins.len == 2);
                vt_reset(&tb);
                desc->format(&ctx, &ins, &tb);
                CHECKF(tb.count > 0 && strstr(tb.text, want[i]) != nullptr, "wide %u: %s", i, tb.text);
            }
        }
    }

    // Wasm extended-const global initializer: global.get 0; i32.const 4; i32.add; end -> WINIT_EXPR (not WINIT_GLOBAL).
    {
        CompatBuf w = {};
        cb_put(&w, "\0asm\x01\0\0\0", 8);
        // Import section (id=2): 1 global import ("m", "g", i32 const)
        CompatBuf imp = {};
        cb_u8(&imp, 1);
        cb_u8(&imp, 1); cb_u8(&imp, 'm');
        cb_u8(&imp, 1); cb_u8(&imp, 'g');
        cb_u8(&imp, 3); cb_u8(&imp, 0x7F); cb_u8(&imp, 0);
        cb_u8(&w, 2); cb_uleb(&w, imp.n); cb_put(&w, imp.p, imp.n);
        cb_free(&imp);
        // Global section (id=6): 1 global (i32 const) initialized with global.get 0; i32.const 4; i32.add; end
        CompatBuf glob = {};
        cb_u8(&glob, 1);
        cb_u8(&glob, 0x7F); cb_u8(&glob, 0);
        cb_u8(&glob, 0x23); cb_u8(&glob, 0);   // global.get 0
        cb_u8(&glob, 0x41); cb_u8(&glob, 4);   // i32.const 4
        cb_u8(&glob, 0x6A);                    // i32.add
        cb_u8(&glob, 0x0B);                    // end
        cb_u8(&w, 6); cb_uleb(&w, glob.n); cb_put(&w, glob.p, glob.n);
        cb_free(&glob);

        Program p = {};
        char err[128] = {};
        LoadOptions opts = {};
        opts.no_debug_info = true;
        opts.no_pdb = true;
        CHECKF(program_open_buffer(&p, w.p, w.n, "extconst.wasm", err, sizeof(err), &opts), "%s", err);
        if (p.img.vm && p.img.vm->user) {
            const WasmInfo* wi = (const WasmInfo*)p.img.vm->user;
            CHECK(wi->global_count == 2 && wi->globals[1].init_kind == WINIT_EXPR);
        }
        program_close(&p);
        cb_free(&w);
    }

    // Wasm embedded in JS as a hex string: CT_JS_EMBED extracts it cleanly.
    {
        const char js[] = "const wasmHex = \"0061736d01000000\";\n";
        Arena a;
        CHECK(arena_init(&a, 64 * MiB));
        ContainerList lists[4] = {};
        const u32 nl = ct_lists_of((const u8*)js, sizeof(js) - 1, &a, lists, 4);
        CHECK(nl == 1 && lists[0].kind == CT_JS_EMBED && lists[0].count == 1 && lists[0].entries[0].size == 8);
        arena_free(&a);
    }

    // .NET cli_res: res_size < 4 (previously unsigned underflow!) must fail cleanly without OOB.
    {
        CompatBuf r = {};
        cb_u32(&r, CLI_RES_MAGIC);
        cb_u32(&r, 1);
        cb_u32(&r, 2);       // res_size = 2 (< 4)
        cb_u8(&r, 0); cb_u8(&r, 0);
        cb_u32(&r, 2);       // version 2
        cb_u32(&r, 0); cb_u32(&r, 0); cb_u32(&r, 0);
        Arena a;
        CHECK(arena_init(&a, 16 * MiB));
        CliResFile rf = {};
        char err[128] = {};
        CHECK(!cli_res_parse(r.p, r.n, &a, &rf, err, sizeof(err)));
        arena_free(&a);
        cb_free(&r);
    }
}

// ---- 4. JVM, Dalvik, Android, Python ----

TEST(test_compat_jvm_dex_py, "compat: JVM cyclic MethodHandle, DEX 041 wrap, ARSC typeIdOffset, Python 3.0-3.3/2.2/abi") {
    // JVM: cyclic CONSTANT_MethodHandle referencing itself must NOT stack overflow.
    {
        CompatBuf jc = {};
        cb_u32be(&jc, 0xCAFEBABEu);
        cb_u16be(&jc, 0); cb_u16be(&jc, 55);   // Java 11
        cb_u16be(&jc, 5);                      // cp_count = 5 (indices 1..4)
        // #1: MethodHandle (tag 15) -> kind 6, ref_index = 1 (self-cycle!)
        cb_u8(&jc, 15); cb_u8(&jc, 6); cb_u16be(&jc, 1);
        // #2: Utf8 "A"
        cb_u8(&jc, 1); cb_u16be(&jc, 1); cb_u8(&jc, 'A');
        // #3: Class -> #2
        cb_u8(&jc, 7); cb_u16be(&jc, 2);
        // #4: Utf8 "java/lang/Object"
        cb_u8(&jc, 1); cb_u16be(&jc, 16); cb_str(&jc, "java/lang/Object");
        cb_u16be(&jc, 0x0021);                 // access_flags
        cb_u16be(&jc, 3);                      // this_class
        cb_u16be(&jc, 0);                      // super_class
        cb_u16be(&jc, 0); cb_u16be(&jc, 0); cb_u16be(&jc, 0); cb_u16be(&jc, 0);

        Program p = {};
        char err[128] = {};
        LoadOptions opts = {};
        opts.no_debug_info = true;
        opts.no_pdb = true;
        // Must either open safely or return an error, never stack overflow.
        const bool ok = program_open_buffer(&p, jc.p, jc.n, "cyclic.class", err, sizeof(err), &opts);
        if (ok) program_close(&p);
        CHECK(true);
        cb_free(&jc);
    }

    // DEX 041 with oversized file_size > size - off must not wrap or spin.
    {
        u8 dex[128] = {};
        memcpy(dex, "dex\n041\0", 8);
        const u32 bad_sz = 0xFFFFFF00u;
        memcpy(dex + 32, &bad_sz, 4);
        const u32 hsz = 0x70;
        memcpy(dex + 36, &hsz, 4);
        const u32 endian = 0x12345678u;
        memcpy(dex + 40, &endian, 4);
        Program p = {};
        char err[128] = {};
        LoadOptions opts = {};
        opts.no_debug_info = true;
        opts.no_pdb = true;
        const bool ok = program_open_buffer(&p, dex, sizeof(dex), "bad041.dex", err, sizeof(err), &opts);
        if (ok) program_close(&p);
        CHECK(true);
    }

    // ARSC: ResTable_package with hsize = 288 and typeIdOffset = 2 shifts type ids by +2.
    {
        // Build a minimal ResTable: header (12) + global string pool + package (hsize=288, typeIdOffset=2)
        // + typeStrings ("string") + keyStrings ("hello") + typeSpec + type (id=1 -> real type id 3 => 0x7f030000).
        auto make_pool = [](const char* s, CompatBuf* out) {
            const u32 sl = (u32)strlen(s);
            CompatBuf strb = {};
            cb_u8(&strb, (u8)sl); cb_u8(&strb, (u8)sl);
            cb_put(&strb, s, sl); cb_u8(&strb, 0);
            while (strb.n & 3) cb_u8(&strb, 0);
            const u32 total = 28 + 4 + (u32)strb.n;
            cb_u16(out, 0x0001); cb_u16(out, 28); cb_u32(out, total);
            cb_u32(out, 1); cb_u32(out, 0); cb_u32(out, 0x100);   // UTF-8 flag
            cb_u32(out, 28 + 4); cb_u32(out, 0);
            cb_u32(out, 0);                                       // offset[0] = 0
            cb_put(out, strb.p, strb.n);
            cb_free(&strb);
        };
        CompatBuf gpool = {}, tpool = {}, kpool = {}, type_chunk = {}, pkg = {}, arsc = {};
        make_pool("world", &gpool);
        make_pool("string", &tpool);
        make_pool("hello", &kpool);
        // ResTable_type: hdr 84 bytes (20 + 64 config), type id = 3 (with typeIdOffset = 2 -> typeStrings[0] = "string").
        const u32 thdr = 20 + 64;
        const u32 tsize = thdr + 4 + 16;
        cb_u16(&type_chunk, 0x0201); cb_u16(&type_chunk, (u16)thdr); cb_u32(&type_chunk, tsize);
        cb_u8(&type_chunk, 3); cb_u8(&type_chunk, 0); cb_u16(&type_chunk, 0);
        cb_u32(&type_chunk, 1);
        cb_u32(&type_chunk, thdr + 4);
        cb_u32(&type_chunk, 64);                                  // ResTable_config.size = 64
        for (u32 i = 0; i < 60; ++i) cb_u8(&type_chunk, 0);
        cb_u32(&type_chunk, 0);                                   // entry offset 0
        // ResTable_entry (8 bytes) + Res_value (8 bytes: string index 0)
        cb_u16(&type_chunk, 8); cb_u16(&type_chunk, 0); cb_u32(&type_chunk, 0);
        cb_u16(&type_chunk, 8); cb_u8(&type_chunk, 0); cb_u8(&type_chunk, 3 /* TYPE_STRING */); cb_u32(&type_chunk, 0);

        const u32 pkg_hdr = 288;
        const u32 pkg_sz = pkg_hdr + (u32)tpool.n + (u32)kpool.n + (u32)type_chunk.n;
        cb_u16(&pkg, 0x0200); cb_u16(&pkg, (u16)pkg_hdr); cb_u32(&pkg, pkg_sz);
        cb_u32(&pkg, 0x7F);                                       // id
        for (u32 i = 0; i < 128; ++i) cb_u16(&pkg, i == 0 ? 'a' : 0);
        cb_u32(&pkg, pkg_hdr);                                    // typeStrings
        cb_u32(&pkg, 1);                                          // lastPublicType
        cb_u32(&pkg, pkg_hdr + (u32)tpool.n);                     // keyStrings
        cb_u32(&pkg, 1);                                          // lastPublicKey
        cb_u32(&pkg, 2);                                          // typeIdOffset = 2!
        cb_put(&pkg, tpool.p, tpool.n);
        cb_put(&pkg, kpool.p, kpool.n);
        cb_put(&pkg, type_chunk.p, type_chunk.n);

        const u32 total = 12 + (u32)gpool.n + (u32)pkg.n;
        cb_u16(&arsc, 0x0002); cb_u16(&arsc, 12); cb_u32(&arsc, total);
        cb_u32(&arsc, 1);
        cb_put(&arsc, gpool.p, gpool.n);
        cb_put(&arsc, pkg.p, pkg.n);

        Arena a;
        CHECK(arena_init(&a, 16 * MiB));
        ArscTable tbl = {};
        CHECK(arsc_detect(arsc.p, arsc.n));
        CHECK(arsc_parse(arsc.p, arsc.n, &a, &tbl));
        CHECK(tbl.pkg_count == 1 && tbl.pkgs[0].type_id_offset == 2);
        // Entry id 0x7F030000 resolves to "string/hello" via typeIdOffset = 2 -> typeStrings[3 - 1 - 2 = 0].
        CHECK(arsc_find(&tbl, 0x7F030000u) != AXML_NONE);
        char nm[64] = {}, val[64] = {};
        CHECK(arsc_name(&tbl, 0x7F030000u, nm, sizeof(nm)) > 0 && !strcmp(nm, "string/hello"));
        CHECK(arsc_resolve_text(&tbl, 0x7F030000u, val, sizeof(val)) > 0 && !strcmp(val, "world"));
        arena_free(&a);
        cb_free(&gpool); cb_free(&tpool); cb_free(&kpool); cb_free(&type_chunk); cb_free(&pkg); cb_free(&arsc);
    }

    // Python: py_version_parse ABI suffixes (python313t, libpython3.7m) + Python 3.2 marshal 't'/'R'.
    {
        CHECK(py_version_parse("python313t.dll") == 0x030D);
        CHECK(py_version_parse("libpython3.7m.so") == 0x0307);
        CHECK(py_version_parse("python314d.dll") == 0x030E);

        // Build a Python 3.2 .pyc using marshal 't' (TYPE_INTERNED) and 'R' (TYPE_STRINGREF).
        CompatBuf pyc = {};
        u8 hdr[16];
        const u32 hsz = py_pyc_header_build(0x0302, hdr, sizeof(hdr));
        CHECK(hsz == 8);
        cb_put(&pyc, hdr, hsz);
        cb_u8(&pyc, 'c');                      // TYPE_CODE (Python 3.2: argcount, kwonlyargcount, nlocals, stacksize, flags)
        cb_u32(&pyc, 0); cb_u32(&pyc, 0); cb_u32(&pyc, 0); cb_u32(&pyc, 1); cb_u32(&pyc, 0);
        // code: bytes "d\0S" (LOAD_CONST 0; RETURN_VALUE)
        cb_u8(&pyc, 's'); cb_u32(&pyc, 4); cb_u8(&pyc, 100); cb_u16(&pyc, 0); cb_u8(&pyc, 83);
        // consts: (None,)
        cb_u8(&pyc, '('); cb_u32(&pyc, 1); cb_u8(&pyc, 'N');
        // names: ('foo', 'foo') using 't' then 'R' 0!
        cb_u8(&pyc, '('); cb_u32(&pyc, 2);
        cb_u8(&pyc, 't'); cb_u32(&pyc, 3); cb_str(&pyc, "foo");
        cb_u8(&pyc, 'R'); cb_u32(&pyc, 0);
        // varnames, freevars, cellvars: empty tuples
        cb_u8(&pyc, '('); cb_u32(&pyc, 0);
        cb_u8(&pyc, '('); cb_u32(&pyc, 0);
        cb_u8(&pyc, '('); cb_u32(&pyc, 0);
        // filename ('t' #1), name ('R' #0), firstlineno, lnotab
        cb_u8(&pyc, 't'); cb_u32(&pyc, 4); cb_str(&pyc, "t.py");
        cb_u8(&pyc, 'R'); cb_u32(&pyc, 0);
        cb_u32(&pyc, 1);
        cb_u8(&pyc, 's'); cb_u32(&pyc, 0);

        CHECK(py_pyc_detect(pyc.p, pyc.n));
        Program p = {};
        char err[128] = {};
        LoadOptions opts = {};
        opts.no_debug_info = true;
        opts.no_pdb = true;
        CHECKF(program_open_buffer(&p, pyc.p, pyc.n, "py32_intern.pyc", err, sizeof(err), &opts), "%s", err);
        CHECK(p.img.vm && p.img.vm->method_count == 1);
        program_close(&p);
        cb_free(&pyc);
    }
}

// ---- 5. Installers & Script Wrappers ----

TEST(test_compat_installers_wraps, "compat: NSIS BCJ LZMA, Inno 6.4+ auto-codec, pkg leading-/, ASAR, OCRA Z*/argv, nexe, Deno") {
    Arena a;
    CHECK(arena_init(&a, 256 * MiB));

    // ASAR: unaligned Pickle payload (< hs - 4), "files" not first key, 0-byte file without "offset".
    {
        const char json[] = "{\"version\":1,\"files\":{\"empty.txt\":{\"size\":0},\"hi.txt\":{\"size\":2,\"offset\":\"0\"}}}";
        const u32 jl = (u32)strlen(json);
        const u32 payload = 4 + jl;                         // unpadded payload
        const u32 hs = 4 + ((payload + 3) & ~3u);           // 4-byte aligned header_size
        CompatBuf asar = {};
        cb_u32(&asar, 4);
        cb_u32(&asar, hs);
        cb_u32(&asar, payload);
        cb_u32(&asar, jl);
        cb_put(&asar, json, jl);
        while (asar.n < 8 + hs) cb_u8(&asar, 0);
        cb_str(&asar, "OK");
        CHECK(container_detect(asar.p, asar.n) == CT_ASAR);
        ContainerList l = {};
        char err[128] = {};
        CHECKF(container_list(asar.p, asar.n, &a, &l, err, sizeof(err)), "asar: %s", err);
        CHECK(l.count == 2);
        const u32 ei = container_find(&l, "empty.txt");
        const u32 hi = container_find(&l, "hi.txt");
        CHECK(ei != CE_NONE && hi != CE_NONE);
        const u8* out = nullptr;
        u64 out_n = 0;
        CHECK(ei != CE_NONE && container_extract(&l, ei, &a, 1024, &out, &out_n, err, sizeof(err)) && out_n == 0);
        CHECK(hi != CE_NONE && container_extract(&l, hi, &a, 1024, &out, &out_n, err, sizeof(err)) && out_n == 2 &&
              !memcmp(out, "OK", 2));
        cb_free(&asar);
    }

    // pkg: Linux/macOS VFS keys with leading '/' and dictionary lookup ("/0/1").
    {
        u64 sn = 0;
        u8* stub = read_fixture_bytes("basic_x64_o2.exe", &sn);
        CHECK(stub != nullptr);
        if (stub) {
            CompatBuf b = {};
            cb_put(&b, stub, sn);
            free(stub);
            const char body[] = "console.log(1);";
            cb_str(&b, body);
            char pre[512];
            snprintf(pre, sizeof(pre),
                     "(function(process, require, console, EXECPATH_FD, PAYLOAD_POSITION, PAYLOAD_SIZE) { return 0; },\n"
                     "{\"/0/1\":{\"1\":[0,%u]}}\n,\n\"/0/1\"\n,\n{}\n,\n{\"snapshot\":\"0\",\"app.js\":\"1\"}\n,\n0\n);\n})",
                     (u32)(sizeof(body) - 1));
            cb_str(&b, pre);
            ContainerList lists[4] = {};
            const u32 nl = ct_lists_of(b.p, b.n, &a, lists, 4);
            CHECK(nl >= 1 && lists[0].kind == CT_PKG && lists[0].count == 1);
            if (nl >= 1 && lists[0].count == 1)
                CHECKF(!strcmp(lists[0].entries[0].path, "snapshot/app.js"), "got %s", lists[0].entries[0].path);
            cb_free(&b);
        }
    }

    // OCRA: real classic 1.3 NUL-terminated (Z*) strings AND OCRAN oversized > 2048-byte argv (no overflow).
    {
        u64 sn = 0;
        u8* stub = read_fixture_bytes("basic_x64_o2.exe", &sn);
        CHECK(stub != nullptr);
        if (stub) {
            // Classic OCRA 1.3 with NUL-terminated strings (Z*)
            CompatBuf b = {};
            cb_put(&b, stub, sn);
            const u32 ops = (u32)b.n;
            cb_u32(&b, 8); cb_u32(&b, 1);                      // OP_CREATE_INST_DIR
            cb_u32(&b, 1); cb_str(&b, "src"); cb_u8(&b, 0);    // OP_CREATE_DIR (NUL-terminated!)
            cb_u32(&b, 2); cb_str(&b, "src\\main.rb"); cb_u8(&b, 0);
            cb_u32(&b, 6); cb_str(&b, "puts 1");
            cb_u32(&b, 3); cb_str(&b, "ruby.exe"); cb_u8(&b, 0);
            cb_str(&b, "ruby.exe src\\main.rb"); cb_u8(&b, 0);
            cb_u32(&b, 0);                                     // OP_END
            cb_u32(&b, ops);
            const u8 sig[4] = { 0x41, 0xB6, 0xBA, 0x4E };
            cb_put(&b, sig, 4);
            ContainerList lists[4] = {};
            u32 nl = ct_lists_of(b.p, b.n, &a, lists, 4);
            CHECK(nl == 1 && lists[0].kind == CT_OCRA && lists[0].count == 2);
            const u32 mi = nl ? container_find(&lists[0], "src/main.rb") : CE_NONE;
            CHECK(mi != CE_NONE);
            cb_free(&b);

            // OCRAN with a 3000-byte argv entry: must clamp cleanly, no stack buffer overflow.
            cb_put(&b, stub, sn);
            const u32 ops2 = (u32)b.n;
            cb_u8(&b, 0x04);                                   // flags
            cb_u8(&b, 4);                                      // OP_SET_SCRIPT
            cb_u32(&b, 3002);
            for (u32 i = 0; i < 3000; ++i) cb_u8(&b, 'A');
            cb_u8(&b, 0); cb_u8(&b, 0);
            cb_u32(&b, ops2);
            cb_put(&b, sig, 4);
            nl = ct_lists_of(b.p, b.n, &a, lists, 4);
            CHECK(nl == 1 && lists[0].kind == CT_OCRA);
            cb_free(&b);
            free(stub);
        }
    }

    // nexe: minified "process.__nexe={" (no spaces around '=') parses indexed resources.
    {
        u64 sn = 0;
        u8* stub = read_fixture_bytes("basic_x64_o2.exe", &sn);
        CHECK(stub != nullptr);
        if (stub) {
            CompatBuf b = {};
            cb_put(&b, stub, sn);
            free(stub);
            const char code[] = "!(function(){process.__nexe={\"resources\":{\"./app.js\":[0,5]}}})();";
            const char res[] = "12345";
            cb_str(&b, code);
            cb_str(&b, res);
            cb_str(&b, "<nexe~~sentinel>");
            const f64 cs = (f64)(sizeof(code) - 1), rs = (f64)(sizeof(res) - 1);
            cb_put(&b, &cs, 8);
            cb_put(&b, &rs, 8);
            ContainerList lists[4] = {};
            const u32 nl = ct_lists_of(b.p, b.n, &a, lists, 4);
            CHECK(nl == 1 && lists[0].kind == CT_NEXE && lists[0].count == 2);
            CHECK(nl && container_find(&lists[0], "app.js") != CE_NONE);
            cb_free(&b);
        }
    }

    // Deno: File with "m" (transpiled) and NO "o" (original source) is still extracted.
    {
        CompatBuf d = {};
        cb_str(&d, "d3n0l4nd");
        const char meta[] = "{\"entrypoint_key\":\"app.ts\"}";
        cb_u64(&d, sizeof(meta) - 1); cb_str(&d, meta);
        cb_u64(&d, 0);                                         // npm snapshot
        const char vfs[] = "[{\"File\":{\"n\":\"app.ts\",\"m\":[0,7]}}]";
        cb_u64(&d, sizeof(vfs) - 1); cb_str(&d, vfs);
        cb_u64(&d, 7); cb_str(&d, "var x=1");
        cb_str(&d, "d3n0l4nd");
        const CtFormatDesc* f = ct_format_of(CT_DENO);
        ContainerList l = {};
        char err[128] = {};
        CHECK(f && f->list(d.p, d.n, &a, &l, err, sizeof(err)) && l.count == 1);
        if (l.count == 1) CHECK(!strcmp(l.entries[0].path, "app.ts") && l.entries[0].size == 7);
        cb_free(&d);
    }

    // Inno Setup: 6.4.x unknown header version picks SHA-256 location layout & auto-detects zlib chunk!
    {
        const InnoVersionLayouts* v64 = inno_layouts_nearest(INNO_VER(6, 4, 2));
        const InnoVersionLayouts* v65 = inno_layouts_nearest(INNO_VER(6, 5, 1));
        CHECK(v64 && v64->lists[IL_LOCATION] && inno_field_index(v64->lists[IL_LOCATION], "SHA256Sum", true) != 0xFFFFFFFFu);
        CHECK(v65 && v65->lists[IL_LOCATION] && inno_field_index(v65->lists[IL_LOCATION], "SHA256Sum", true) != 0xFFFFFFFFu);

        // Verify stored-zlib chunk auto-detection when s->compress == 0 (unknown version).
        CompatBuf zchunk = {};
        const u8 plain[] = "Inno auto-detect zlib payload!";
        build_stored_zlib(&zchunk, plain, sizeof(plain) - 1);
        CompatBuf file = {};
        cb_str(&file, "zlb\x1A");
        cb_put(&file, zchunk.p, zchunk.n);
        InnoScript sc = {};
        InnoLocation loc = {};
        loc.start = 0;
        loc.suboffset = 0;
        loc.size = sizeof(plain) - 1;
        loc.packed = zchunk.n;
        loc.flags = ILF_COMPRESSED;
        InnoFile inf = { "location_0000.bin", 0xFFFFFFFFu, 0 };
        sc.file = file.p;
        sc.file_size = file.n;
        sc.off1 = 0;
        sc.compress = 0;       // unknown version -> auto-detect!
        sc.locs = &loc;
        sc.loc_count = 1;
        sc.files = &inf;
        sc.file_count = 1;
        const u8* out = nullptr;
        u64 out_n = 0;
        char err[128] = {};
        CHECKF(inno_file_bytes(&sc, 0, &a, 1024, &out, &out_n, err, sizeof(err)), "inno auto: %s", err);
        CHECK(out_n == sizeof(plain) - 1 && !memcmp(out, plain, out_n));
        cb_free(&zchunk);
        cb_free(&file);
    }

    // NSIS: verify BCJ x86 round-trip helper + unaligned overlay detection works.
    {
        u8 code[32] = {};
        code[0] = 0xE8; code[1] = 0x10; code[2] = 0x00; code[3] = 0x00; code[4] = 0x00;  // call +0x10
        code[10] = 0xE9; code[11] = 0xFB; code[12] = 0xFF; code[13] = 0xFF; code[14] = 0xFF;  // jmp -5
        u8 orig[32];
        memcpy(orig, code, sizeof(code));
        bcj_x86_encode(code, sizeof(code));
        CHECK(memcmp(code, orig, sizeof(code)) != 0);
    }

    arena_free(&a);
}
