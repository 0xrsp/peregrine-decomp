// Instruction normalization for diffing: class, masked bytes (addresses and branch targets wildcarded), constants.
// Uses Zydis' instruction-only decode (raw prefix / ModRM / displacement / immediate fields, no operands).
#include "diff/internal.h"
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
    u64 h = mix64(seed ^ (n * 0x9E3779B97F4A7C15ull));
    while (n >= 8) {
        u64 v;
        memcpy(&v, p, 8);
        h = mix64(h ^ v) + 0x632BE59BD9B4E019ull;
        p += 8;
        n -= 8;
    }
    u64 v = 0;
    memcpy(&v, p, n);
    return mix64(h ^ v ^ (n << 56));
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

bool insn_info(const Image* img, Rva rva, InsnInfo* out) {
    memset(out, 0, sizeof(*out));
    out->len = 1;
    out->cls = IC_OTHER;
    if (rva >= img->mem_size) return false;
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
        const u64 h = mix64(shingles[i] ^ 0xA0761D6478BD642Full);
        const u32 slot = (u32)(h >> 58);                // 64 slots
        const u32 v = (u32)h;
        if (!filled[slot] || v < out[slot]) { out[slot] = v; filled[slot] = true; }
    }
    // Densify: an empty slot borrows the next filled slot (circular), re-hashed with the distance.
    for (u32 i = 0; i < DIFF_MINHASH; ++i) {
        if (filled[i]) continue;
        for (u32 k = 1; k < DIFF_MINHASH; ++k) {
            const u32 j = (i + k) % DIFF_MINHASH;
            if (filled[j]) { out[i] = (u32)mix64((u64)out[j] + k * 0x9E3779B97F4A7C15ull); break; }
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
