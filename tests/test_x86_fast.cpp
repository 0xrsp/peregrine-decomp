// Differential verification of the x86-64 fast-path decoder and formatter against Zydis across real x64 binaries
// and random 15-byte fuzz sequences (including truncated buffers and symbolizer callbacks).
#include "test.h"
#include "arch/x86_fast.h"
#include <stdio.h>
#include <string.h>

namespace {

const char* dummy_sym(void*, u64 va) {
    if ((va & 0xF) == 0) return "sym_aligned";
    return nullptr;
}

void dump_bytes(const u8* b, u32 n, char* out, u32 cap) {
    u32 pos = 0;
    for (u32 i = 0; i < n && pos + 4 < cap; ++i) pos += (u32)snprintf(out + pos, cap - pos, "%02X ", b[i]);
    if (pos) out[pos - 1] = 0;
    else out[0] = 0;
}

void check_one(const u8* code, u32 avail, u64 base, Rva rva, u32* bad_dec, u32* bad_ops, u32* bad_fmt, u32* hits) {
    const u64 va = base + rva;
    // 1. x86_fast_decode64 vs Zydis
    Insn fi = {}, zi = {};
    u32 flen = 0;
    if (x86_fast_decode64(code, avail, base, rva, &fi, &flen)) {
        ++(*hits);
        const u32 zlen = x86_decode64_zydis(code, avail, base, rva, &zi);
        if (flen != zlen || memcmp(&fi, &zi, sizeof(Insn)) != 0) {
            if (*bad_dec < 20) {
                char hx[64];
                dump_bytes(code, avail < 15 ? avail : 15, hx, sizeof(hx));
                printf("  [decode mismatch] [%s] fast(len=%u flow=%u mn=%u tgt=%X) vs zydis(len=%u flow=%u mn=%u tgt=%X)\n",
                       hx, flen, fi.flow, fi.mnemonic, fi.target, zlen, zi.flow, zi.mnemonic, zi.target);
            }
            ++(*bad_dec);
        }
    }
    // 2. x86_fast_decode_ops64 vs Zydis
    X86Ins fo = {}, zo = {};
    if (x86_fast_decode_ops64(code, avail, va, &fo)) {
        const bool zok = x86_decode_ops64_zydis(code, avail, va, &zo);
        if (!zok || memcmp(&fo, &zo, sizeof(X86Ins)) != 0) {
            if (*bad_ops < 20) {
                char hx[64];
                dump_bytes(code, avail < 15 ? avail : 15, hx, sizeof(hx));
                printf("  [ops mismatch] [%s] zok=%d fast(len=%u k=%u c=%u n=%u v=%u osz=%u mn=%u) vs zydis(len=%u k=%u c=%u n=%u v=%u osz=%u mn=%u)\n",
                       hx, (int)zok, fo.len, fo.kind, fo.cond, fo.op_count, fo.visible, fo.op_size, fo.mnemonic,
                       zo.len, zo.kind, zo.cond, zo.op_count, zo.visible, zo.op_size, zo.mnemonic);
                const u32 mx = fo.op_count > zo.op_count ? fo.op_count : zo.op_count;
                for (u32 k = 0; k < mx && k < 6; ++k) {
                    if (memcmp(&fo.ops[k], &zo.ops[k], sizeof(X86Op)) != 0) {
                        const X86Op& a = fo.ops[k];
                        const X86Op& b = zo.ops[k];
                        printf("    op[%u] fast(t=%u sz=%u r=%u b=%u ix=%u sc=%u seg=%u acc=%u hid=%u ag=%u d=%lld im=%llX)\n",
                               k, a.type, a.size, a.reg, a.base, a.index, a.scale, a.seg, a.access, a.hidden, a.agen,
                               (long long)a.disp, (unsigned long long)a.imm);
                        printf("    op[%u] zyd (t=%u sz=%u r=%u b=%u ix=%u sc=%u seg=%u acc=%u hid=%u ag=%u d=%lld im=%llX)\n",
                               k, b.type, b.size, b.reg, b.base, b.index, b.scale, b.seg, b.access, b.hidden, b.agen,
                               (long long)b.disp, (unsigned long long)b.imm);
                    }
                }
            }
            ++(*bad_ops);
        }
    }
    // 3. x86_fast_format64 vs Zydis (both with and without symbolizer)
    char ft[256] = {}, zt[256] = {};
    u32 fmt_len = 0;
    if (x86_fast_format64(code, avail, va, ft, sizeof(ft), nullptr, nullptr, &fmt_len)) {
        const u32 zlen = x86_format64_zydis(code, avail, va, zt, sizeof(zt), nullptr, nullptr);
        if (fmt_len != zlen || strcmp(ft, zt) != 0) {
            if (*bad_fmt < 20) {
                char hx[64];
                dump_bytes(code, avail < 15 ? avail : 15, hx, sizeof(hx));
                printf("  [fmt mismatch] [%s] fast='%s' (%u) vs zydis='%s' (%u)\n", hx, ft, fmt_len, zt, zlen);
            }
            ++(*bad_fmt);
        }
    }
    if (x86_fast_format64(code, avail, va, ft, sizeof(ft), dummy_sym, nullptr, &fmt_len)) {
        const u32 zlen = x86_format64_zydis(code, avail, va, zt, sizeof(zt), dummy_sym, nullptr);
        if (fmt_len != zlen || strcmp(ft, zt) != 0) {
            if (*bad_fmt < 20) {
                char hx[64];
                dump_bytes(code, avail < 15 ? avail : 15, hx, sizeof(hx));
                printf("  [fmt+sym mismatch] [%s] fast='%s' (%u) vs zydis='%s' (%u)\n", hx, ft, fmt_len, zt, zlen);
            }
            ++(*bad_fmt);
        }
    }
}

u64 xorshift64(u64* s) {
    u64 x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return *s = x;
}

}  // namespace

TEST(test_x86_fast_equiv, "x86-64 fast-path vs Zydis equivalence") {
    x86_init();
    u32 bad_dec = 0, bad_ops = 0, bad_fmt = 0, hits = 0;

    // 1. Fuzz 200,000 random 15-byte sequences + biased REX / 0F / ModRM sequences and truncated lengths.
    u64 rng = 0x123456789ABCDEF0ull;
    for (u32 t = 0; t < 200000; ++t) {
        u8 buf[16];
        const u64 w0 = xorshift64(&rng), w1 = xorshift64(&rng);
        memcpy(buf, &w0, 8);
        memcpy(buf + 8, &w1, 8);
        // Bias half the samples toward REX prefixes or 0F 2-byte opcodes for dense coverage.
        if (t % 4 == 1) buf[0] = (u8)(0x40 | (buf[0] & 0x0F));
        else if (t % 4 == 2) { buf[0] = (u8)(0x40 | (buf[0] & 0x0F)); buf[1] = 0x0F; }
        else if (t % 4 == 3) buf[0] = 0x0F;
        const u32 avail = (t % 17 == 0) ? (1u + (t % 14)) : 15u;
        check_one(buf, avail, 0x180000000ull, 0x1000 + (t & 0xFFFF), &bad_dec, &bad_ops, &bad_fmt, &hits);
    }

    // 2. Real compiled x64 binary fixture (all instructions in basic_x64_o2.exe).
    char path[512];
    if (fixture_path("basic_x64_o2.exe", path, sizeof(path))) {
        wchar_t wpath[512];
        u32 n = 0;
        for (; path[n] && n + 1 < 512; ++n) wpath[n] = (wchar_t)(u8)path[n];
        wpath[n] = 0;
        Program prog = {};
        char err[256] = {};
        if (program_open(&prog, wpath, err, sizeof(err))) {
            Analysis an = {};
            if (analysis_run(&prog, &an, nullptr)) {
                const Image* img = &prog.img;
                for (u32 i = 0; i < an.insn_count; ++i) {
                    const Rva rva = an.insns[i].rva;
                    if (rva >= img->mem_size) continue;
                    const u32 left = img->mem_size - rva;
                    check_one(img->mem + rva, left < 15 ? left : 15, img->base, rva, &bad_dec, &bad_ops, &bad_fmt, &hits);
                }
                analysis_free(&an);
            }
            program_close(&prog);
        }
    }

    CHECKF(hits > 50000, "fast path hit count too low: %u", hits);
    CHECKF(bad_dec == 0, "x86_fast_decode64 mismatches: %u", bad_dec);
    CHECKF(bad_ops == 0, "x86_fast_decode_ops64 mismatches: %u", bad_ops);
    CHECKF(bad_fmt == 0, "x86_fast_format64 mismatches: %u", bad_fmt);
}
