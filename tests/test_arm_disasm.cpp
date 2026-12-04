// ARM64 (A64) & ARM32 / Thumb-2 (A32/T16/T32) decoder, VIXL formatter, ISA_REGISTER token,
// real fixture full-code-sweep, and random-word fuzz tests (Wave 4B-1).
#include "test.h"
#include "arch/arch.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include "core/arena.h"
#include "fmt/image.h"
#include "fmt/vm/isa.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct TestSymCtx {
    u64 want_va;
    const char* name;
    u32 hits;
};

const char* test_sym_cb(void* user, u64 va) {
    auto* c = (TestSymCtx*)user;
    if (va == c->want_va) {
        ++c->hits;
        return c->name;
    }
    return nullptr;
}

void put32(u8* dst, u32 w) {
    memcpy(dst, &w, 4);
}

void put16(u8* dst, u16 h) {
    memcpy(dst, &h, 2);
}

void put_t32(u8* dst, u16 hw0, u16 hw1) {
    memcpy(dst, &hw0, 2);
    memcpy(dst + 2, &hw1, 2);
}

u64 xorshift64(u64* s) {
    u64 x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

struct ArmFxImg {
    u8* data;
    u64 size;
    Arena arena;
    Image img;
    bool ok;
};

bool load_fx(ArmFxImg* out, const char* rel) {
    *out = {};
    char path[1024];
    fixture_path(rel, path, sizeof(path));
    FILE* f = fopen(path, "rb");
    CHECKF(f != nullptr, "cannot open fixture %s", path);
    if (!f) return false;
    _fseeki64(f, 0, SEEK_END);
    out->size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    out->data = (u8*)malloc(out->size ? (size_t)out->size : 1);
    if (!out->data || (out->size && fread(out->data, 1, (size_t)out->size, f) != out->size)) {
        fclose(f);
        free(out->data);
        out->data = nullptr;
        return false;
    }
    fclose(f);
    if (!arena_init(&out->arena, 32 * MiB)) {
        free(out->data);
        out->data = nullptr;
        return false;
    }
    char err[256] = "";
    out->ok = image_load(&out->img, &out->arena, out->data, out->size, nullptr, err, sizeof(err));
    CHECKF(out->ok, "image_load(%s) failed: %s", rel, err);
    if (!out->ok) {
        arena_free(&out->arena);
        free(out->data);
        out->data = nullptr;
    }
    return out->ok;
}

void close_fx(ArmFxImg* f) {
    if (f->ok) image_free(&f->img);
    if (f->arena.base) arena_free(&f->arena);
    free(f->data);
    *f = {};
}

bool in_data_range(const Image* img, Rva rva, Rva* skip_to) {
    for (u32 i = 0; i < img->data_range_count; ++i) {
        const DataRange& dr = img->data_ranges[i];
        if (rva >= dr.rva && rva - dr.rva < dr.size) {
            if (skip_to) *skip_to = dr.rva + dr.size;
            return true;
        }
    }
    return false;
}

bool has_tok_kind(const VmTokBuf* tb, u8 kind) {
    for (u32 i = 0; i < tb->count; ++i) {
        if (tb->toks[i].kind == kind) return true;
    }
    return false;
}

}  // namespace

TEST(test_arm64_disasm_unit, "arm64 disasm unit") {
    u8 b[4];
    Arm64Insn full;
    Insn in;
    char text[256];
    const u64 base = 0x400000ull;

    // B +0x40
    put32(b, 0x14000010u);
    CHECK(arm64_decode_full(b, 4, base + 0x1000, &full) == 4);
    CHECK(full.op == A64_B && full.flow == FLOW_JMP && full.target == base + 0x1040);
    CHECK(arm64_decode(b, 4, base, 0x1000, &in) == 4);
    CHECK(in.flow == FLOW_JMP && in.mnemonic == A64_B && in.target == 0x1040);

    // BL +0x80 with symbolizer
    put32(b, 0x94000020u);
    CHECK(arm64_decode_full(b, 4, base + 0x1000, &full) == 4);
    CHECK(full.op == A64_BL && full.flow == FLOW_CALL && full.target == base + 0x1080);
    TestSymCtx sym = { base + 0x1080, "my_callee", 0 };
    CHECK(arm64_format(b, 4, base + 0x1000, text, sizeof(text), test_sym_cb, &sym) == 4);
    CHECK(sym.hits == 1 && strstr(text, "bl") != nullptr && strstr(text, "my_callee") != nullptr);

    // B.EQ +0x10
    put32(b, 0x54000080u);
    CHECK(arm64_decode_full(b, 4, base + 0x1000, &full) == 4);
    CHECK(full.op == A64_B_COND && full.flow == FLOW_JCC && full.cond == A64C_EQ && full.target == base + 0x1010);

    // CBZ X0, +0x10
    put32(b, 0xB4000080u);
    CHECK(arm64_decode_full(b, 4, base + 0x1000, &full) == 4);
    CHECK(full.op == A64_CBZ && full.flow == FLOW_JCC && full.target == base + 0x1010);
    CHECK(full.nops == 2 && full.ops[0].kind == A64O_REG && full.ops[0].reg_class == A64R_X && full.ops[0].reg == 0);

    // TBNZ W1, #5, +0x10
    put32(b, 0x37280081u);
    CHECK(arm64_decode_full(b, 4, base + 0x1000, &full) == 4);
    CHECK(full.op == A64_TBNZ && full.flow == FLOW_JCC && full.target == base + 0x1010);
    CHECK(full.nops == 3 && full.ops[0].reg == 1 && full.ops[1].imm == 5);

    // RET / RETAA / BR / BLR
    put32(b, 0xD65F03C0u);
    CHECK(arm64_decode_full(b, 4, base + 0x1000, &full) == 4);
    CHECK(full.op == A64_RET && full.flow == FLOW_RET);

    put32(b, 0xD65F0BFFu);
    CHECK(arm64_decode_full(b, 4, base + 0x1000, &full) == 4);
    CHECK(full.op == A64_RETAA && full.flow == FLOW_RET);

    put32(b, 0xD61F0200u);
    CHECK(arm64_decode_full(b, 4, base + 0x1000, &full) == 4);
    CHECK(full.op == A64_BR && full.flow == FLOW_JMP_IND && full.ops[0].reg == 16);

    put32(b, 0xD63F0100u);
    CHECK(arm64_decode_full(b, 4, base + 0x1000, &full) == 4);
    CHECK(full.op == A64_BLR && full.flow == FLOW_CALL_IND && full.ops[0].reg == 8);

    // NOP / BRK / UDF padding
    put32(b, 0xD503201Fu);
    CHECK(arm64_is_nop_padding(b, 4) && !arm64_is_trap_padding(b, 4));
    CHECK(arch_is_nop_padding(ISA_ARM64, b, 4));

    put32(b, 0xD4200000u);
    CHECK(arm64_decode_full(b, 4, base, &full) == 4 && full.op == A64_BRK && full.flow == FLOW_TRAP);
    CHECK(arm64_is_trap_padding(b, 4) && arch_is_trap_padding(ISA_ARM64, b, 4));

    put32(b, 0x00000000u);
    CHECK(arm64_decode_full(b, 4, base, &full) == 4 && full.op == A64_UDF && full.flow == FLOW_TRAP);
    CHECK(arm64_is_trap_padding(b, 4));

    // ADRP X0, page (+1 page from 0x401004 -> 0x402000) + ADD X0, X0, #0x123
    put32(b, 0xB0000000u);
    CHECK(arm64_decode_full(b, 4, base + 0x1004, &full) == 4);
    CHECK(full.op == A64_ADRP && full.target == base + 0x2000 && full.mem_access == MEM_OFFSET);
    CHECK(arch_mem_access(ISA_ARM64, b, 4) == MEM_OFFSET);

    put32(b, 0x91048C00u);
    CHECK(arm64_decode_full(b, 4, base + 0x1008, &full) == 4);
    CHECK(full.op == A64_ADD && full.nops == 3 && full.ops[2].imm == 0x123);

    // LDR X0, literal (+8)
    put32(b, 0x58000040u);
    CHECK(arm64_decode_full(b, 4, base + 0x1000, &full) == 4);
    CHECK(full.op == A64_LDR && full.mem_access == MEM_READ && full.mem_size == 8);
    CHECK(full.target == base + 0x1008 && full.ops[1].kind == A64O_MEM && full.ops[1].addr_mode == A64M_LITERAL);

    // CSEL X0, X1, X2, NE & CSET W0, EQ
    put32(b, 0x9A821020u);
    CHECK(arm64_decode_full(b, 4, base, &full) == 4);
    CHECK(full.op == A64_CSEL && full.cond == A64C_NE && full.nops == 4);

    put32(b, 0x1A9F17E0u);
    CHECK(arm64_decode_full(b, 4, base, &full) == 4);
    CHECK(full.op == A64_CSET && full.cond == A64C_EQ && full.ops[0].reg_class == A64R_W);

    // STP X29, X30, [SP, #-16]! & LDP X29, X30, [SP], #16
    put32(b, 0xA9BF7BFDu);
    CHECK(arm64_decode_full(b, 4, base, &full) == 4);
    CHECK(full.op == A64_STP && full.mem_access == MEM_WRITE && full.mem_size == 16);
    CHECK(full.ops[0].reg == 29 && full.ops[1].reg == 30 && full.ops[2].reg_class == A64R_SP &&
          full.ops[2].addr_mode == A64M_PRE && full.ops[2].imm == -16);

    put32(b, 0xA8C17BFDu);
    CHECK(arm64_decode_full(b, 4, base, &full) == 4);
    CHECK(full.op == A64_LDP && full.mem_access == MEM_READ && full.mem_size == 16);
    CHECK(full.ops[2].addr_mode == A64M_POST && full.ops[2].imm == 16);

    // FADD D0, D1, D2
    put32(b, 0x1E622820u);
    CHECK(arm64_decode_full(b, 4, base, &full) == 4);
    CHECK(full.op == A64_FADD && full.is_fp == 1 && full.size == 8);

    // MOVZ X0, #0x1234, LSL #16 -> imm_values
    put32(b, 0xD2A24680u);
    u64 imms[4] = {};
    CHECK(arm64_imm_values(b, 4, imms, 4) == 1 && imms[0] == 0x12340000ull);

    // ISA_ARM64 registration & colored token output
    const IsaDesc* desc = isa_desc(ISA_ARM64);
    CHECK(desc != nullptr && desc->isa == ISA_ARM64 && strcmp(desc->op_name(A64_BL), "bl") == 0);
    if (desc) {
        u8 mem[16] = {};
        put32(mem, 0x91048C00u);      // add x0, x0, #0x123
        put32(mem + 4, 0x14000001u);  // b +4 (rva 8)
        Image fake = {};
        fake.mem = mem;
        fake.mem_size = sizeof(mem);
        fake.base = base;
        fake.isa = ISA_ARM64;
        IsaCtx ic = {};
        ic.img = &fake;

        VmInsn vi;
        CHECK(isa_decode(&ic, ISA_ARM64, 0, &vi));
        VmTokBuf tb;
        vt_reset(&tb);
        desc->format(&ic, &vi, &tb);
        CHECK(has_tok_kind(&tb, VT_MNEMONIC) && has_tok_kind(&tb, VT_REG) && has_tok_kind(&tb, VT_NUM));

        CHECK(isa_decode(&ic, ISA_ARM64, 4, &vi));
        vt_reset(&tb);
        desc->format(&ic, &vi, &tb);
        CHECK(has_tok_kind(&tb, VT_MNEMONIC) && has_tok_kind(&tb, VT_ADDR));
    }
}

TEST(test_arm32_thumb_disasm_unit, "arm32 & thumb-2 disasm unit") {
    u8 b[8];
    Arm32Insn full;
    Insn in;
    char text[256];
    const u64 base = 0x10000ull;

    // A32 B +0x18 (va + 8 + 16)
    put32(b, 0xEA000004u);
    CHECK(arm32_decode_full(b, 4, base + 0x1000, false, &full) == 4);
    CHECK(full.op == A32_B && full.flow == FLOW_JMP && full.target == base + 0x1018 && full.target_thumb == 0);

    // A32 BLX <label> -> Thumb (H=0 & H=1)
    put32(b, 0xFA000004u);
    u8 target_isa = 0;
    CHECK(arm32_branch_target_isa(b, 4, false, &target_isa) && target_isa == ISA_THUMB);
    CHECK(arm32_decode_full(b, 4, base + 0x1000, false, &full) == 4);
    CHECK(full.op == A32_BLX && full.flow == FLOW_CALL && full.target == base + 0x1018 && full.target_thumb == 1);

    put32(b, 0xFB000004u);
    CHECK(arm32_decode_full(b, 4, base + 0x1000, false, &full) == 4);
    CHECK(full.op == A32_BLX && full.flow == FLOW_CALL && full.target == base + 0x101A && full.target_thumb == 1);

    // A32 unconditional BX lr vs predicated BXEQ lr
    put32(b, 0xE12FFF1Eu);
    CHECK(arm32_decode_full(b, 4, base, false, &full) == 4);
    CHECK(full.op == A32_BX && full.cond == A32C_AL && full.flow == FLOW_RET);

    put32(b, 0x012FFF1Eu);
    CHECK(arm32_decode_full(b, 4, base, false, &full) == 4);
    CHECK(full.op == A32_BX && full.cond == A32C_EQ && full.flow == FLOW_NONE);

    // A32 unconditional POP {r4, pc} vs predicated POPEQ {r4, pc}
    put32(b, 0xE8BD8010u);
    CHECK(arm32_decode_full(b, 4, base, false, &full) == 4);
    CHECK(full.op == A32_POP && full.flow == FLOW_RET && full.reglist == 0x8010u);

    put32(b, 0x08BD8010u);
    CHECK(arm32_decode_full(b, 4, base, false, &full) == 4);
    CHECK(full.op == A32_POP && full.cond == A32C_EQ && full.flow == FLOW_NONE);

    // A32 literal LDR r0, [pc, #0x10] (va + 8 + 0x10)
    put32(b, 0xE59F0010u);
    CHECK(arm32_decode_full(b, 4, base + 0x1000, false, &full) == 4);
    CHECK(full.op == A32_LDR && full.target == base + 0x1018 && full.ops[1].addr_mode == A32M_LITERAL);

    // Thumb-16 literal LDR r0, [pc, #8] at unaligned +2 address: ((va + 4) & ~3) + 8
    put16(b, 0x4802u);
    CHECK(arm32_decode_full(b, 2, base + 0x1002, true, &full) == 2);
    CHECK(full.op == A32_LDR && full.target == base + 0x100C && full.ops[1].addr_mode == A32M_LITERAL);

    // Thumb-16 CBZ r0, +8 at +2 address: (va + 4) + 8
    put16(b, 0xB120u);
    CHECK(arm32_decode_full(b, 2, base + 0x1002, true, &full) == 2);
    CHECK(full.op == A32_CBZ && full.flow == FLOW_JCC && full.target == base + 0x100E);

    // Thumb-16 POP {r4, pc}
    put16(b, 0xBD10u);
    CHECK(arm32_decode_full(b, 2, base + 0x1000, true, &full) == 2);
    CHECK(full.op == A32_POP && full.flow == FLOW_RET && full.reglist == 0x8010u);

    // Thumb IT block: ITE EQ; MOVEQ r0, #1; BXNE lr; BX lr
    u8 it_seq[8];
    put16(it_seq + 0, 0xBF0Cu);  // ite eq
    put16(it_seq + 2, 0x2001u);  // moveq r0, #1 (no flags inside IT!)
    put16(it_seq + 4, 0x4770u);  // bxne lr (predicated -> MUST NOT be FLOW_RET!)
    put16(it_seq + 6, 0x4770u);  // bx lr (unconditional -> FLOW_RET!)

    u8 it_state = 0;
    CHECK(arm32_decode_full(it_seq + 0, 8, base + 0x1000, true, &full, &it_state) == 2);
    CHECK(full.op == A32_IT && full.flow == FLOW_NONE && it_state == 0x0Cu);

    CHECK(arm32_decode_full(it_seq + 2, 6, base + 0x1002, true, &full, &it_state) == 2);
    CHECK(full.op == A32_MOV && full.cond == A32C_EQ && full.setflags == 0 && it_state == 0x18u);

    CHECK(arm32_decode_full(it_seq + 4, 4, base + 0x1004, true, &full, &it_state) == 2);
    CHECK(full.op == A32_BX && full.cond == A32C_NE && full.flow == FLOW_NONE && it_state == 0u);

    CHECK(arm32_decode_full(it_seq + 6, 2, base + 0x1006, true, &full, &it_state) == 2);
    CHECK(full.op == A32_BX && full.cond == A32C_AL && full.flow == FLOW_RET);

    // Verify IT formatting propagates condition suffixes
    u8 fmt_it = 0;
    CHECK(arm32_format(it_seq + 0, 8, base + 0x1000, true, text, sizeof(text), nullptr, nullptr, &fmt_it) == 2);
    CHECK(strstr(text, "ite") != nullptr && fmt_it == 0x0Cu);
    CHECK(arm32_format(it_seq + 2, 6, base + 0x1002, true, text, sizeof(text), nullptr, nullptr, &fmt_it) == 2);
    CHECK(strstr(text, "moveq") != nullptr && fmt_it == 0x18u);
    CHECK(arm32_format(it_seq + 4, 4, base + 0x1004, true, text, sizeof(text), nullptr, nullptr, &fmt_it) == 2);
    CHECK(strstr(text, "bxne") != nullptr && fmt_it == 0u);

    // Thumb-2 TBB [pc, r0] & TBH [pc, r0, lsl #1]
    put_t32(b, 0xE8DFu, 0xF000u);
    CHECK(arm32_decode_full(b, 4, base + 0x1002, true, &full) == 4);
    CHECK(full.op == A32_TBB && full.flow == FLOW_JMP_TABLE && full.target == base + 0x1006);
    CHECK(thumb_decode(b, 4, base, 0x1002, &in) == 4 && in.flow == FLOW_JMP_TABLE && in.target == 0x1006);

    put_t32(b, 0xE8DFu, 0xF010u);
    CHECK(arm32_decode_full(b, 4, base + 0x1002, true, &full) == 4);
    CHECK(full.op == A32_TBH && full.flow == FLOW_JMP_TABLE && full.target == base + 0x1006);

    // Thumb-2 BLX <label> -> ARM32 (target = ((va + 4) & ~3) + 8)
    put_t32(b, 0xF000u, 0xE804u);
    target_isa = 0;
    CHECK(arm32_branch_target_isa(b, 4, true, &target_isa) && target_isa == ISA_ARM32);
    CHECK(arm32_decode_full(b, 4, base + 0x1002, true, &full) == 4);
    CHECK(full.op == A32_BLX && full.flow == FLOW_CALL && full.target_thumb == 0 && full.target == base + 0x100C);

    // Symbolizer through arm32_format (A32 B +0x18)
    put32(b, 0xEA000004u);
    TestSymCtx sym = { base + 0x1018, "arm_target", 0 };
    CHECK(arm32_format(b, 4, base + 0x1000, false, text, sizeof(text), test_sym_cb, &sym) == 4);
    CHECK(sym.hits == 1 && strstr(text, "arm_target") != nullptr);

    // ISA_ARM32 & ISA_THUMB registration + colored tokens
    const IsaDesc* d_a32 = isa_desc(ISA_ARM32);
    const IsaDesc* d_thm = isa_desc(ISA_THUMB);
    CHECK(d_a32 != nullptr && d_thm != nullptr);
    if (d_a32 && d_thm) {
        u8 mem[16] = {};
        put32(mem, 0xE2800001u);      // add r0, r0, #1
        put16(mem + 4, 0x2001u);      // movs r0, #1
        Image fake = {};
        fake.mem = mem;
        fake.mem_size = sizeof(mem);
        fake.base = base;
        fake.isa = ISA_ARM32;
        IsaCtx ic = {};
        ic.img = &fake;

        VmInsn vi;
        VmTokBuf tb;
        CHECK(isa_decode(&ic, ISA_ARM32, 0, &vi));
        vt_reset(&tb);
        d_a32->format(&ic, &vi, &tb);
        CHECK(has_tok_kind(&tb, VT_MNEMONIC) && has_tok_kind(&tb, VT_REG) && has_tok_kind(&tb, VT_NUM));

        CHECK(isa_decode(&ic, ISA_THUMB, 4, &vi));
        vt_reset(&tb);
        d_thm->format(&ic, &vi, &tb);
        CHECK(has_tok_kind(&tb, VT_MNEMONIC) && has_tok_kind(&tb, VT_REG) && has_tok_kind(&tb, VT_NUM));
    }
}

TEST(test_arm_fixtures_disasm, "arm fixtures full code disasm") {
    const char* const fixtures[] = {
        "arm/arm64_static.elf",
        "arm/arm32_arm.elf",
        "arm/arm32_thumb.elf",
        "arm/arm32_interwork.elf",
    };

    for (u32 fi = 0; fi < ARRAY_COUNT(fixtures); ++fi) {
        ArmFxImg fx;
        if (!load_fx(&fx, fixtures[fi])) continue;
        const Image* img = &fx.img;

        u32 total_insns = 0;
        u32 invalid_insns = 0;
        u32 fmt_failures = 0;
        u32 seen_arm32 = 0;
        u32 seen_thumb = 0;

        for (u32 si = 0; si < img->sym_count; ++si) {
            const ImgSym& sym = img->syms[si];
            if (sym.kind != ISYM_FUNC || sym.size == 0) continue;
            if (sym.rva >= img->mem_size) continue;
            const Rva end = (sym.rva + sym.size <= img->mem_size) ? (sym.rva + sym.size) : img->mem_size;

            u8 it_state = 0;
            Rva rva = sym.rva;
            while (rva < end) {
                Rva skip_to = 0;
                if (in_data_range(img, rva, &skip_to)) {
                    it_state = 0;
                    rva = (skip_to > rva) ? skip_to : (rva + 2u);
                    continue;
                }
                const u8 isa = image_isa_at(img, rva);
                if (isa == ISA_ARM32) ++seen_arm32;
                else if (isa == ISA_THUMB) ++seen_thumb;

                const u32 avail = end - rva;
                Insn in;
                u32 len = 0;
                char text[256] = "";
                u32 flen = 0;
                if (isa == ISA_ARM64) {
                    len = arm64_decode(img->mem + rva, avail, img->base, rva, &in);
                    flen = arm64_format(img->mem + rva, avail, img->base + rva, text, sizeof(text), nullptr, nullptr);
                } else if (isa == ISA_ARM32) {
                    it_state = 0;
                    len = arm32_decode(img->mem + rva, avail, img->base, rva, &in);
                    flen = arm32_format(img->mem + rva, avail, img->base + rva, false, text, sizeof(text), nullptr, nullptr);
                } else {
                    u8 fmt_it = it_state;
                    len = thumb_decode(img->mem + rva, avail, img->base, rva, &in, &it_state);
                    flen = arm32_format(img->mem + rva, avail, img->base + rva, true, text, sizeof(text), nullptr, nullptr, &fmt_it);
                }
                ++total_insns;
                if (len == 0 || in.flow == FLOW_INVALID) {
                    ++invalid_insns;
                    rva += (isa == ISA_THUMB) ? 2u : 4u;
                    continue;
                }
                if (flen != len || !text[0] || strncmp(text, "dd ", 3) == 0 || strncmp(text, "dw ", 3) == 0 ||
                    strncmp(text, "unallocated", 11) == 0) {
                    ++fmt_failures;
                }
                rva += len;
            }
        }

        CHECKF(total_insns > 20, "%s: expected >20 instructions, got %u", fixtures[fi], total_insns);
        CHECKF(invalid_insns == 0, "%s: %u FLOW_INVALID instructions out of %u", fixtures[fi], invalid_insns, total_insns);
        CHECKF(fmt_failures == 0, "%s: %u formatting mismatches out of %u", fixtures[fi], fmt_failures, total_insns);
        if (strstr(fixtures[fi], "interwork") != nullptr) {
            CHECKF(seen_arm32 > 0 && seen_thumb > 0, "arm32_interwork.elf: arm32=%u thumb=%u", seen_arm32, seen_thumb);
        }
        close_fx(&fx);
    }
}

TEST(test_arm_disasm_fuzz, "arm64/arm32/thumb random word fuzz") {
    u64 rng = 0x504552454752494Eull;
    char text[256];
    u64 imms[4];

    // 10,000 random AArch64 words
    u32 a64_valid = 0;
    for (u32 i = 0; i < 10000; ++i) {
        u8 b[4];
        const u32 w = (u32)xorshift64(&rng);
        put32(b, w);
        Arm64Insn full;
        Insn in;
        const u32 l1 = arm64_decode_full(b, 4, 0x400000ull + i * 4ull, &full);
        const u32 l2 = arm64_decode(b, 4, 0x400000ull, i * 4u, &in);
        const u32 lf = arm64_format(b, 4, 0x400000ull + i * 4ull, text, sizeof(text), nullptr, nullptr);
        CHECK(l1 == l2 && (l1 == 0 || l1 == 4) && (lf == 0 || lf == 4));
        CHECK(text[0] != 0);
        (void)arm64_mem_access(b, 4);
        (void)arm64_imm_values(b, 4, imms, 4);
        if (l1 == 4) ++a64_valid;
    }
    // Truncated avail edge cases
    for (u32 avail = 0; avail < 4; ++avail) {
        u8 b[4] = { 0x1F, 0x20, 0x03, 0xD5 };
        Arm64Insn full;
        Insn in;
        CHECK(arm64_decode_full(b, avail, 0, &full) == 0);
        CHECK(arm64_decode(b, avail, 0, 0, &in) == 0);
        CHECK(arm64_format(b, avail, 0, text, sizeof(text), nullptr, nullptr) == 0);
    }
    CHECK(a64_valid > 100);

    // 10,000 random A32 words
    u32 a32_valid = 0;
    for (u32 i = 0; i < 10000; ++i) {
        u8 b[4];
        const u32 w = (u32)xorshift64(&rng);
        put32(b, w);
        Arm32Insn full;
        Insn in;
        const u32 l1 = arm32_decode_full(b, 4, 0x10000ull + i * 4ull, false, &full);
        const u32 l2 = arm32_decode(b, 4, 0x10000ull, i * 4u, &in);
        const u32 lf = arm32_format(b, 4, 0x10000ull + i * 4ull, false, text, sizeof(text), nullptr, nullptr);
        CHECK(l1 == l2 && (l1 == 0 || l1 == 4) && (lf == 0 || lf == 4));
        CHECK(text[0] != 0);
        (void)arm32_mem_access(b, 4, false);
        (void)arm32_imm_values(b, 4, false, imms, 4);
        if (l1 == 4) ++a32_valid;
    }
    CHECK(a32_valid > 100);

    // 10,000 random Thumb / Thumb-2 16/32-bit words (including random IT state)
    u32 thm_valid = 0;
    for (u32 i = 0; i < 10000; ++i) {
        u8 b[4];
        const u32 w = (u32)xorshift64(&rng);
        put32(b, w);
        const u32 avail = (i % 7u == 0u) ? 2u : 4u;
        u8 it1 = (i % 5u == 0u) ? (u8)(((i & 0xDu) << 4) | 0x8u) : 0u;
        u8 it2 = it1;
        u8 it3 = it1;
        Arm32Insn full;
        Insn in;
        const u32 l1 = arm32_decode_full(b, avail, 0x10000ull + i * 2ull, true, &full, &it1);
        const u32 l2 = thumb_decode(b, avail, 0x10000ull, i * 2u, &in, &it2);
        const u32 lf = arm32_format(b, avail, 0x10000ull + i * 2ull, true, text, sizeof(text), nullptr, nullptr, &it3);
        CHECK(l1 == l2 && l1 <= avail && (l1 == 0 || l1 == 2 || l1 == 4));
        CHECK(lf <= avail && (lf == 0 || lf == 2 || lf == 4));
        CHECK(text[0] != 0);
        (void)arm32_mem_access(b, avail, true);
        (void)arm32_imm_values(b, avail, true, imms, 4);
        if (l1 > 0) ++thm_valid;
    }
    CHECK(thm_valid > 100);
}
