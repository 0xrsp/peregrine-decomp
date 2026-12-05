// Instruction normalization for diffing: class, masked bytes (addresses and branch targets wildcarded), constants.
// Uses Zydis' instruction-only decode on x86 and POD ARM64 / ARM32 decoders on ARM.
#include "diff/internal.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include <Zydis.h>
#include <string.h>

namespace {
struct Decoders { ZydisDecoder d32, d64, d16; };
}   // namespace

static const Decoders& decoders() {
    static const Decoders s = [] {
        Decoders d;
        ZydisDecoderInit(&d.d32, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
        ZydisDecoderInit(&d.d64, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        ZydisDecoderInit(&d.d16, ZYDIS_MACHINE_MODE_REAL_16, ZYDIS_STACK_WIDTH_16);
        return d;
    }();
    return s;
}

u64 hash_bytes(const void* data, u64 n, u64 seed) {
    const u8* p = (const u8*)data;
    u64 h = hash_mix64(seed ^ (n * 0x9E3779B97F4A7C15ull));
    while (n >= 8) {
        u64 v;
        memcpy(&v, p, 8);
        h = hash_mix64(h ^ v) + 0x632BE59BD9B4E019ull;
        p += 8;
        n -= 8;
    }
    u64 v = 0;
    memcpy(&v, p, n);
    return hash_mix64(h ^ v ^ (n << 56));
}

static u8 classify(const ZydisDecodedInstruction& in) {
    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_CMP: case ZYDIS_MNEMONIC_TEST: return IC_CMP;
        case ZYDIS_MNEMONIC_LEA: return IC_LEA;
        case ZYDIS_MNEMONIC_INT3: return IC_NOP;
        default: break;
    }
    switch (in.meta.category) {
        case ZYDIS_CATEGORY_DATAXFER: case ZYDIS_CATEGORY_CONVERT: return IC_MOV;
        case ZYDIS_CATEGORY_BINARY: case ZYDIS_CATEGORY_DECIMAL: case ZYDIS_CATEGORY_ADOX_ADCX: return IC_ARITH;
        case ZYDIS_CATEGORY_LOGICAL: return IC_LOGIC;
        case ZYDIS_CATEGORY_SHIFT: case ZYDIS_CATEGORY_ROTATE: case ZYDIS_CATEGORY_BITBYTE:
        case ZYDIS_CATEGORY_BMI1: case ZYDIS_CATEGORY_BMI2: case ZYDIS_CATEGORY_LZCNT: return IC_SHIFT;
        case ZYDIS_CATEGORY_COND_BR: return IC_JCC;
        case ZYDIS_CATEGORY_UNCOND_BR: return IC_JMP;
        case ZYDIS_CATEGORY_CALL: return IC_CALL;
        case ZYDIS_CATEGORY_RET: return IC_RET;
        case ZYDIS_CATEGORY_PUSH: case ZYDIS_CATEGORY_POP: return IC_STACK;
        case ZYDIS_CATEGORY_STRINGOP: case ZYDIS_CATEGORY_IOSTRINGOP: return IC_STRING;
        case ZYDIS_CATEGORY_SSE: case ZYDIS_CATEGORY_AVX: case ZYDIS_CATEGORY_AVX2: case ZYDIS_CATEGORY_AVX512:
        case ZYDIS_CATEGORY_X87_ALU: case ZYDIS_CATEGORY_FCMOV: case ZYDIS_CATEGORY_MMX: case ZYDIS_CATEGORY_LOGICAL_FP:
        case ZYDIS_CATEGORY_FMA4: case ZYDIS_CATEGORY_VFMA: case ZYDIS_CATEGORY_BROADCAST: case ZYDIS_CATEGORY_BLEND:
        case ZYDIS_CATEGORY_FP16: case ZYDIS_CATEGORY_AVX2GATHER: case ZYDIS_CATEGORY_STTNI: return IC_FLOAT;
        case ZYDIS_CATEGORY_CMOV: case ZYDIS_CATEGORY_SETCC: return IC_CMOVSET;
        case ZYDIS_CATEGORY_NOP: case ZYDIS_CATEGORY_WIDENOP: return IC_NOP;
        default: return IC_OTHER;
    }
}

static bool is_reloc_site(const Image* img, Rva site) {
    u32 lo = 0, hi = img->reloc_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (img->relocs[mid] < site) lo = mid + 1;
        else hi = mid;
    }
    return lo < img->reloc_count && img->relocs[lo] == site;
}

static bool looks_like_address(const Image* img, u64 v, u32 size_bits) {
    if (size_bits < 32) return false;
    if (img->arch != ARCH_X64) v &= 0xFFFFFFFFull;
    return v >= img->base && v - img->base < img->mem_size;
}

static u8 classify_arm64(const Arm64Insn& ai) {
    if (ai.is_fp || ai.is_vec) return IC_FLOAT;
    switch (ai.op) {
        case A64_CMP: case A64_CMN: case A64_TST: case A64_CCMP: case A64_CCMN: return IC_CMP;
        case A64_ADR: case A64_ADRP: return IC_LEA;
        case A64_B: case A64_BR: case A64_BRAA: case A64_BRAB: return IC_JMP;
        case A64_B_COND: case A64_CBZ: case A64_CBNZ: case A64_TBZ: case A64_TBNZ: return IC_JCC;
        case A64_BL: case A64_BLR: case A64_BLRAA: case A64_BLRAB: return IC_CALL;
        case A64_RET: case A64_RETAA: case A64_RETAB: case A64_ERET: return IC_RET;
        case A64_NOP: case A64_HINT: case A64_BTI: case A64_PACIASP: case A64_PACIBSP:
        case A64_AUTIASP: case A64_AUTIBSP: case A64_XPACI: case A64_XPACD: return IC_NOP;
        case A64_CSEL: case A64_CSINC: case A64_CSINV: case A64_CSNEG: case A64_CSET:
        case A64_CSETM: case A64_CINC: case A64_CINV: case A64_CNEG: return IC_CMOVSET;
        case A64_MOV: case A64_MOVZ: case A64_MOVN: case A64_MOVK:
        case A64_LDR: case A64_LDRB: case A64_LDRH: case A64_LDRSB: case A64_LDRSH: case A64_LDRSW:
        case A64_LDUR: case A64_LDURB: case A64_LDURH: case A64_LDURSB: case A64_LDURSH: case A64_LDURSW:
        case A64_STR: case A64_STRB: case A64_STRH: case A64_STUR: case A64_STURB: case A64_STURH:
        case A64_LDP: case A64_LDPSW: case A64_LDNP: case A64_STP: case A64_STNP:
        case A64_SXTB: case A64_SXTH: case A64_SXTW: case A64_UXTB: case A64_UXTH: return IC_MOV;
        case A64_ADD: case A64_ADDS: case A64_SUB: case A64_SUBS: case A64_ADC: case A64_ADCS:
        case A64_SBC: case A64_SBCS: case A64_NEG: case A64_NEGS: case A64_NGC:
        case A64_MUL: case A64_MADD: case A64_MSUB: case A64_MNEG:
        case A64_SMULL: case A64_SMADDL: case A64_SMSUBL: case A64_SMULH:
        case A64_UMULL: case A64_UMADDL: case A64_UMSUBL: case A64_UMULH:
        case A64_SDIV: case A64_UDIV: return IC_ARITH;
        case A64_AND: case A64_ANDS: case A64_ORR: case A64_ORN: case A64_EOR: case A64_EON:
        case A64_BIC: case A64_BICS: case A64_MVN: return IC_LOGIC;
        case A64_LSL: case A64_LSR: case A64_ASR: case A64_ROR: case A64_EXTR:
        case A64_BFM: case A64_SBFM: case A64_UBFM: case A64_UBFX: case A64_SBFX:
        case A64_BFI: case A64_BFXIL: case A64_CLZ: case A64_CLS: case A64_RBIT:
        case A64_REV: case A64_REV16: case A64_REV32: return IC_SHIFT;
        default: return IC_OTHER;
    }
}

static u8 classify_arm32(const Arm32Insn& ai) {
    if (ai.is_fp || ai.is_vec) return IC_FLOAT;
    if (ai.flow == FLOW_RET) return IC_RET;
    if (ai.flow == FLOW_CALL || ai.flow == FLOW_CALL_IND || ai.flow == FLOW_CALL_NORET) return IC_CALL;
    if (ai.flow == FLOW_JCC) return IC_JCC;
    if (ai.flow == FLOW_JMP || ai.flow == FLOW_JMP_IND || ai.flow == FLOW_JMP_TABLE) return IC_JMP;
    switch (ai.op) {
        case A32_CMP: case A32_CMN: case A32_TST: case A32_TEQ: return IC_CMP;
        case A32_ADR: return IC_LEA;
        case A32_PUSH: case A32_POP: case A32_VPUSH: case A32_VPOP: return IC_STACK;
        case A32_NOP: case A32_HINT: case A32_IT: return IC_NOP;
        case A32_MOV: case A32_MOVW: case A32_MOVT: case A32_MVN:
        case A32_LDR: case A32_LDRB: case A32_LDRH: case A32_LDRSB: case A32_LDRSH: case A32_LDRD:
        case A32_STR: case A32_STRB: case A32_STRH: case A32_STRD:
        case A32_LDM: case A32_STM: case A32_SXTB: case A32_SXTH: case A32_UXTB: case A32_UXTH: return IC_MOV;
        case A32_ADD: case A32_ADC: case A32_SUB: case A32_SBC: case A32_RSB: case A32_RSC:
        case A32_MUL: case A32_MLA: case A32_MLS: case A32_SMULL: case A32_UMULL:
        case A32_SMLAL: case A32_UMLAL: case A32_SDIV: case A32_UDIV: return IC_ARITH;
        case A32_AND: case A32_ORR: case A32_ORN: case A32_EOR: case A32_BIC: return IC_LOGIC;
        case A32_LSL: case A32_LSR: case A32_ASR: case A32_ROR: case A32_RRX:
        case A32_UBFX: case A32_SBFX: case A32_BFI: case A32_BFC:
        case A32_CLZ: case A32_RBIT: case A32_REV: case A32_REV16: case A32_REVSH: return IC_SHIFT;
        default: return IC_OTHER;
    }
}

static bool insn_info_arm64(const Image* img, Rva rva, InsnInfo* out) {
    const u32 avail = img->mem_size - rva < 4 ? img->mem_size - rva : 4;
    const u8* code = img->mem + rva;
    Arm64Insn ai;
    if (!arm64_decode_full(code, avail, img->base + rva, &ai)) {
        out->h_exact = out->h_masked = out->h_fuzzy = hash_bytes(code, avail ? (avail < 4 ? avail : 4) : 0, 0xBAD);
        return false;
    }
    out->len = 4;
    out->mnemonic = ai.op;
    out->cls = classify_arm64(ai);
    out->h_exact = hash_bytes(code, 4, 1);

    auto add_addr = [&](u64 va) {
        if (out->addr_count < 2 && va >= img->base && va - img->base < img->mem_size)
            out->addrs[out->addr_count++] = (Rva)(va - img->base);
    };
    if (ai.target != ~0ull) add_addr(ai.target);

    // Mask PC-relative branch/address displacements and relocated pageoff immediates.
    u32 mw = ai.raw;
    if (ai.op == A64_B || ai.op == A64_BL) mw &= ~0x03FFFFFFu;
    else if (ai.op == A64_B_COND || ai.op == A64_CBZ || ai.op == A64_CBNZ) mw &= ~(0x7FFFFu << 5);
    else if (ai.op == A64_TBZ || ai.op == A64_TBNZ) mw &= ~(0x3FFFu << 5);
    else if (ai.op == A64_ADR || ai.op == A64_ADRP) mw &= ~((3u << 29) | (0x7FFFFu << 5));
    else if (ai.nops >= 2 && ai.ops[1].kind == A64O_MEM && ai.ops[1].addr_mode == A64M_LITERAL)
        mw &= ~(0x7FFFFu << 5);
    else if (is_reloc_site(img, rva))
        mw &= ~(0xFFFu << 10);

    const bool sp_adjust = (ai.op == A64_ADD || ai.op == A64_SUB) && ai.nops >= 3 &&
                           ai.ops[0].kind == A64O_REG && (ai.ops[0].reg_class == A64R_SP || ai.ops[0].reg_class == A64R_WSP);
    u64 struct_h = hash_mix64((u64)ai.op | ((u64)ai.cond << 16) | ((u64)ai.nops << 24) | ((u64)ai.size << 32));
    for (u32 k = 0; k < ai.nops; ++k) {
        const Arm64Operand& o = ai.ops[k];
        struct_h = hash_combine64(struct_h, (u64)o.kind | ((u64)o.reg_class << 8) | ((u64)o.addr_mode << 16));
        if (o.kind == A64O_IMM && !sp_adjust) {
            const u64 mag = o.imm < 0 ? (u64)(-o.imm) : (u64)o.imm;
            if (mag >= 0x100 && out->const_count < 2) out->consts[out->const_count++] = (u64)o.imm;
        }
    }
    out->h_masked = hash_combine64(hash_bytes(&mw, 4, 0x5EED6400ull + ai.op), struct_h);

    // Fuzzy hash: also mask stack-frame size adjustments and SP/FP slot offsets.
    u32 fw = mw;
    if (sp_adjust) {
        fw &= ~(0xFFFu << 10);
    } else if (ai.mem_access != MEM_NONE) {
        for (u32 k = 0; k < ai.nops; ++k) {
            const Arm64Operand& o = ai.ops[k];
            if (o.kind == A64O_MEM && o.idx_reg == 0xFF &&
                (o.reg_class == A64R_SP || o.reg_class == A64R_WSP ||
                 ((o.reg_class == A64R_X || o.reg_class == A64R_W) && o.reg == 29))) {
                if (ai.op == A64_LDP || ai.op == A64_STP || ai.op == A64_LDNP || ai.op == A64_STNP || ai.op == A64_LDPSW)
                    fw &= ~(0x7Fu << 15);
                else
                    fw &= ~(0xFFFu << 10);
            }
        }
    }
    out->h_fuzzy = fw == mw ? out->h_masked : hash_combine64(hash_bytes(&fw, 4, 0x5EED6400ull + ai.op), struct_h);
    return true;
}

static bool insn_info_arm32(const Image* img, Rva rva, InsnInfo* out) {
    const u32 avail = img->mem_size - rva < 4 ? img->mem_size - rva : 4;
    const u8* code = img->mem + rva;
    const bool thumb = image_isa_at(img, rva) == ISA_THUMB;
    Arm32Insn ai;
    if (!arm32_decode_full(code, avail, img->base + rva, thumb, &ai) || !ai.len) {
        out->h_exact = out->h_masked = out->h_fuzzy = hash_bytes(code, avail ? (avail < 2 ? avail : 2) : 0, 0xBAD);
        return false;
    }
    out->len = ai.len;
    out->mnemonic = ai.op;
    out->cls = classify_arm32(ai);
    out->h_exact = hash_bytes(code, ai.len, 1);

    auto add_addr = [&](u64 va) {
        va &= ~1ull;
        if (out->addr_count < 2 && va >= img->base && va - img->base < img->mem_size)
            out->addrs[out->addr_count++] = (Rva)(va - img->base);
    };
    if (ai.target != ~0ull) add_addr(ai.target);

    const bool is_pcrel = ai.target != ~0ull || ai.op == A32_B || ai.op == A32_BL || ai.op == A32_BLX ||
                          ai.op == A32_CBZ || ai.op == A32_CBNZ || ai.op == A32_ADR ||
                          (ai.nops >= 2 && ai.ops[1].kind == A32O_MEM && ai.ops[1].addr_mode == A32M_LITERAL) ||
                          is_reloc_site(img, rva);
    const bool sp_adjust = (ai.op == A32_ADD || ai.op == A32_SUB) && ai.nops >= 2 &&
                           ai.ops[0].kind == A32O_REG && ai.ops[0].reg_class == A32R_GPR && ai.ops[0].reg == 13;

    // Build structural hash over opcode, condition, operand kinds/reg classes, and non-PC-rel immediates.
    u64 sh = hash_mix64((u64)ai.op | ((u64)ai.cond << 16) | ((u64)ai.nops << 24) | ((u64)ai.thumb << 32));
    u64 fh = sh;
    for (u32 k = 0; k < ai.nops; ++k) {
        const Arm32Operand& o = ai.ops[k];
        const u64 op_tag = (u64)o.kind | ((u64)o.reg_class << 8) | ((u64)o.addr_mode << 16) | ((u64)o.shift << 24);
        sh = hash_combine64(sh, op_tag);
        fh = hash_combine64(fh, op_tag);
        if (o.kind == A32O_REG) {
            sh = hash_combine64(sh, o.reg);
            fh = hash_combine64(fh, o.reg);
        } else if (o.kind == A32O_IMM) {
            if (!is_pcrel) sh = hash_combine64(sh, (u64)o.imm);
            if (!is_pcrel && !sp_adjust) {
                fh = hash_combine64(fh, (u64)o.imm);
                const u64 mag = o.imm < 0 ? (u64)(-o.imm) : (u64)o.imm;
                if (mag >= 0x100 && out->const_count < 2) out->consts[out->const_count++] = (u64)o.imm;
            }
        } else if (o.kind == A32O_MEM) {
            sh = hash_combine64(sh, o.reg);
            fh = hash_combine64(fh, o.reg);
            const bool stack_mem = o.reg_class == A32R_GPR && (o.reg == 13 || o.reg == 11 || o.reg == 7);
            if (o.addr_mode != A32M_LITERAL && !is_pcrel) {
                sh = hash_combine64(sh, (u64)o.imm);
                if (!stack_mem) fh = hash_combine64(fh, (u64)o.imm);
            }
        } else if (o.kind == A32O_REGLIST) {
            sh = hash_combine64(sh, (u64)ai.reglist);
            fh = hash_combine64(fh, (u64)ai.reglist);
        }
    }
    out->h_masked = sh;
    out->h_fuzzy = fh;
    return true;
}

bool insn_info(const Image* img, Rva rva, InsnInfo* out) {
    memset(out, 0, sizeof(*out));
    out->len = 1;
    out->cls = IC_OTHER;
    if (rva >= img->mem_size) return false;
    if (img->arch == ARCH_ARM64) return insn_info_arm64(img, rva, out);
    if (img->arch == ARCH_ARM32) return insn_info_arm32(img, rva, out);
    const u32 avail = img->mem_size - rva < 15 ? img->mem_size - rva : 15;
    const u8* code = img->mem + rva;
    const Decoders& d = decoders();
    const ZydisDecoder* dec = img->arch == ARCH_X64 ? &d.d64 : img->arch == ARCH_X86_16 ? &d.d16 : &d.d32;
    ZydisDecoderContext ctx;
    ZydisDecodedInstruction in;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(dec, &ctx, code, avail, &in))) {
        out->h_exact = out->h_masked = out->h_fuzzy = hash_bytes(code, avail ? 1 : 0, 0xBAD);
        return false;
    }
    out->len = in.length;
    out->mnemonic = (u16)in.mnemonic;
    out->cls = classify(in);
    u8 masked[16];
    memcpy(masked, code, in.length);
    out->h_exact = hash_bytes(code, in.length, 1);
    const bool x64 = img->arch == ARCH_X64;
    const u64 next = img->base + rva + in.length;
    auto add_addr = [&](u64 va) {
        if (!x64) va &= 0xFFFFFFFFull;
        if (out->addr_count < 2 && va >= img->base && va - img->base < img->mem_size) out->addrs[out->addr_count++] = (Rva)(va - img->base);
    };

    // Displacement: rip-relative (x64) or absolute disp32 (x86), or a relocated / address-looking value.
    if (in.raw.disp.size) {
        const bool absolute = (in.attributes & ZYDIS_ATTRIB_HAS_MODRM) && in.raw.modrm.mod == 0 &&
                              (in.raw.modrm.rm == 5 || ((in.attributes & ZYDIS_ATTRIB_HAS_SIB) && in.raw.sib.base == 5));
        const bool riprel = x64 && absolute && in.raw.modrm.rm == 5;
        const bool moffs = !(in.attributes & ZYDIS_ATTRIB_HAS_MODRM);      // mov eax, [moffs]
        // MSVC x64 image-base-relative tables: [base_reg + index*4 + table_rva] with base_reg = __ImageBase.
        const bool rva_table = x64 && (in.attributes & ZYDIS_ATTRIB_HAS_SIB) && in.raw.sib.index != 4 && in.raw.disp.size == 32 &&
                               img->seg_count && in.raw.disp.value >= (i64)img->segs[0].rva && in.raw.disp.value < (i64)img->mem_size;
        if (absolute || moffs || is_reloc_site(img, rva + in.raw.disp.offset) ||
            looks_like_address(img, (u64)in.raw.disp.value, in.raw.disp.size)) {
            memset(masked + in.raw.disp.offset, 0, in.raw.disp.size / 8);
            add_addr(riprel ? next + (u64)in.raw.disp.value : (u64)in.raw.disp.value);
        } else if (rva_table) {
            memset(masked + in.raw.disp.offset, 0, 4);
            add_addr(img->base + (u64)in.raw.disp.value);
        }
    }
    const bool stack_adjust = (in.mnemonic == ZYDIS_MNEMONIC_SUB || in.mnemonic == ZYDIS_MNEMONIC_ADD) &&
                              (in.attributes & ZYDIS_ATTRIB_HAS_MODRM) && in.raw.modrm.mod == 3 && in.raw.modrm.rm == 4;
    i32 frame_imm = -1;
    for (u32 i = 0; i < 2; ++i) {
        const auto& imm = in.raw.imm[i];
        if (!imm.size) continue;
        bool mask = imm.is_relative || is_reloc_site(img, rva + imm.offset) || looks_like_address(img, imm.value.u, imm.size);
        if (mask) {
            memset(masked + imm.offset, 0, imm.size / 8);
            add_addr(imm.is_relative ? next + imm.value.u : imm.value.u);
            continue;
        }
        if (stack_adjust) { frame_imm = (i32)i; continue; }
        const i64 sv = imm.is_signed ? imm.value.s : (i64)imm.value.u;
        const u64 mag = sv < 0 ? (u64)-sv : (u64)sv;
        if (mag >= 0x100 && out->const_count < 2) out->consts[out->const_count++] = imm.value.u;
    }
    out->h_masked = hash_bytes(masked, in.length, 0x5EED0000ull + in.mnemonic);
    if (frame_imm >= 0) {       // frame size: differs with unrelated locals between versions / compilers
        memset(masked + in.raw.imm[frame_imm].offset, 0, in.raw.imm[frame_imm].size / 8);
        out->h_fuzzy = hash_bytes(masked, in.length, 0x5EED0000ull + in.mnemonic);
    } else {
        out->h_fuzzy = out->h_masked;
    }
    return true;
}

void minhash_build(const u64* shingles, u32 n, u32* out) {
    for (u32 i = 0; i < DIFF_MINHASH; ++i) out[i] = 0xFFFFFFFFu;
    if (!n) return;
    bool filled[DIFF_MINHASH] = {};
    for (u32 i = 0; i < n; ++i) {
        const u64 h = hash_mix64(shingles[i] ^ 0xA0761D6478BD642Full);
        const u32 slot = (u32)(h >> 58);                // 64 slots
        const u32 v = (u32)h;
        if (!filled[slot] || v < out[slot]) { out[slot] = v; filled[slot] = true; }
    }
    // Densify: an empty slot borrows the next filled slot (circular), re-hashed with the distance.
    for (u32 i = 0; i < DIFF_MINHASH; ++i) {
        if (filled[i]) continue;
        for (u32 k = 1; k < DIFF_MINHASH; ++k) {
            const u32 j = (i + k) % DIFF_MINHASH;
            if (filled[j]) { out[i] = (u32)hash_mix64((u64)out[j] + k * 0x9E3779B97F4A7C15ull); break; }
        }
    }
}

f32 minhash_similarity(const u32* a, const u32* b) {
    u32 eq = 0;
    for (u32 i = 0; i < DIFF_MINHASH; ++i) eq += a[i] == b[i];
    return (f32)eq / DIFF_MINHASH;
}

f32 hist_similarity(const u16* a, const u16* b, u32 n) {
    u32 mn = 0, mx = 0;
    for (u32 i = 0; i < n; ++i) {
        mn += a[i] < b[i] ? a[i] : b[i];
        mx += a[i] < b[i] ? b[i] : a[i];
    }
    return mx ? (f32)mn / mx : 1.0f;
}

f32 sorted_jaccard_u64(const u64* a, u32 na, const u64* b, u32 nb) {
    if (!na && !nb) return 1.0f;
    u32 i = 0, j = 0, both = 0;
    while (i < na && j < nb) {
        if (a[i] == b[j]) { ++both; ++i; ++j; }
        else if (a[i] < b[j]) ++i;
        else ++j;
    }
    return (f32)both / (f32)(na + nb - both);
}
