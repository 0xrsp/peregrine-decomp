// Compiler intrinsic names (immintrin.h / intrin.h) for instructions the lifter has no C form for. Vector names get
// the prefix of the operand width (_mm_ / _mm256_ / _mm512_); shifts pick the immediate-count form (`_mm_slli_epi64`)
// when the count is an immediate. Instructions without a standard intrinsic keep the generic `__mnemonic` name.
#include "ir/x86_code.h"
#include <stdio.h>
#include <string.h>

namespace {
enum InKind : u8 {
    IN_PLAIN,                       // the full name as is
    IN_VEC,                         // base name after _mm_ / _mm256_ / _mm512_ (si128 -> si256 / si512)
    IN_SHIFT,                       // like IN_VEC; an immediate count inserts 'i' after the operation ("sll" -> "slli")
    IN_SIZED,                       // full name + suffix by the operand size of op[0]: _u8 / _u16 / _u32 / _u64
    IN_SIZED_SRC,                   // the same by the last operand (crc32: the data operand)
};

struct InName {
    ZydisMnemonic legacy, vex;
    const char* name;
    u8 kind;                        // InKind
};
}  // namespace

#define IV(m, n) { ZYDIS_MNEMONIC_##m, ZYDIS_MNEMONIC_V##m, n, IN_VEC }
#define IS(m, n) { ZYDIS_MNEMONIC_##m, ZYDIS_MNEMONIC_V##m, n, IN_SHIFT }
#define IP(m, n) { ZYDIS_MNEMONIC_##m, ZYDIS_MNEMONIC_INVALID, n, IN_PLAIN }
#define IX(m, n) { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_V##m, n, IN_VEC }  // VEX / EVEX only

static const InName s_names[] = {
    // floating point
    IV(ADDPS, "add_ps"), IV(ADDPD, "add_pd"), IV(SUBPS, "sub_ps"), IV(SUBPD, "sub_pd"), IV(MULPS, "mul_ps"),
    IV(MULPD, "mul_pd"), IV(DIVPS, "div_ps"), IV(DIVPD, "div_pd"), IV(MINPS, "min_ps"), IV(MINPD, "min_pd"),
    IV(MAXPS, "max_ps"), IV(MAXPD, "max_pd"), IV(SQRTPS, "sqrt_ps"), IV(SQRTPD, "sqrt_pd"), IV(RCPPS, "rcp_ps"),
    IV(RSQRTPS, "rsqrt_ps"), IV(ANDPS, "and_ps"), IV(ANDPD, "and_pd"), IV(ANDNPS, "andnot_ps"), IV(ANDNPD, "andnot_pd"),
    IV(ORPS, "or_ps"), IV(ORPD, "or_pd"), IV(XORPS, "xor_ps"), IV(XORPD, "xor_pd"), IV(HADDPS, "hadd_ps"),
    IV(HADDPD, "hadd_pd"), IV(HSUBPS, "hsub_ps"), IV(HSUBPD, "hsub_pd"), IV(ADDSUBPS, "addsub_ps"),
    IV(ADDSUBPD, "addsub_pd"), IV(UNPCKLPS, "unpacklo_ps"), IV(UNPCKLPD, "unpacklo_pd"), IV(UNPCKHPS, "unpackhi_ps"),
    IV(UNPCKHPD, "unpackhi_pd"), IV(SHUFPS, "shuffle_ps"), IV(SHUFPD, "shuffle_pd"), IV(MOVMSKPS, "movemask_ps"),
    IV(MOVMSKPD, "movemask_pd"), IV(BLENDPS, "blend_ps"), IV(BLENDPD, "blend_pd"), IV(BLENDVPS, "blendv_ps"),
    IV(BLENDVPD, "blendv_pd"), IV(DPPS, "dp_ps"), IV(DPPD, "dp_pd"), IV(ROUNDPS, "round_ps"), IV(ROUNDPD, "round_pd"),
    IV(MOVHLPS, "movehl_ps"), IV(MOVLHPS, "movelh_ps"), IV(MOVDDUP, "movedup_pd"), IV(MOVSLDUP, "moveldup_ps"),
    IV(MOVSHDUP, "movehdup_ps"), IV(INSERTPS, "insert_ps"), IV(EXTRACTPS, "extract_ps"),
    IV(CVTDQ2PS, "cvtepi32_ps"), IV(CVTDQ2PD, "cvtepi32_pd"), IV(CVTPS2DQ, "cvtps_epi32"), IV(CVTTPS2DQ, "cvttps_epi32"),
    IV(CVTPD2DQ, "cvtpd_epi32"), IV(CVTTPD2DQ, "cvttpd_epi32"), IV(CVTPS2PD, "cvtps_pd"), IV(CVTPD2PS, "cvtpd_ps"),
    // integer
    IV(PADDB, "add_epi8"), IV(PADDW, "add_epi16"), IV(PADDD, "add_epi32"), IV(PADDQ, "add_epi64"),
    IV(PADDSB, "adds_epi8"), IV(PADDSW, "adds_epi16"), IV(PADDUSB, "adds_epu8"), IV(PADDUSW, "adds_epu16"),
    IV(PSUBB, "sub_epi8"), IV(PSUBW, "sub_epi16"), IV(PSUBD, "sub_epi32"), IV(PSUBQ, "sub_epi64"),
    IV(PSUBSB, "subs_epi8"), IV(PSUBSW, "subs_epi16"), IV(PSUBUSB, "subs_epu8"), IV(PSUBUSW, "subs_epu16"),
    IV(PMULLW, "mullo_epi16"), IV(PMULLD, "mullo_epi32"), IV(PMULHW, "mulhi_epi16"), IV(PMULHUW, "mulhi_epu16"),
    IV(PMULHRSW, "mulhrs_epi16"), IV(PMULUDQ, "mul_epu32"), IV(PMULDQ, "mul_epi32"), IV(PMADDWD, "madd_epi16"),
    IV(PMADDUBSW, "maddubs_epi16"), IV(PAVGB, "avg_epu8"), IV(PAVGW, "avg_epu16"), IV(PSADBW, "sad_epu8"),
    IV(PMINUB, "min_epu8"), IV(PMINUW, "min_epu16"), IV(PMINUD, "min_epu32"), IV(PMINSB, "min_epi8"),
    IV(PMINSW, "min_epi16"), IV(PMINSD, "min_epi32"), IV(PMAXUB, "max_epu8"), IV(PMAXUW, "max_epu16"),
    IV(PMAXUD, "max_epu32"), IV(PMAXSB, "max_epi8"), IV(PMAXSW, "max_epi16"), IV(PMAXSD, "max_epi32"),
    IV(PABSB, "abs_epi8"), IV(PABSW, "abs_epi16"), IV(PABSD, "abs_epi32"), IV(PSIGNB, "sign_epi8"),
    IV(PSIGNW, "sign_epi16"), IV(PSIGND, "sign_epi32"), IV(PHADDW, "hadd_epi16"), IV(PHADDD, "hadd_epi32"),
    IV(PHSUBW, "hsub_epi16"), IV(PHSUBD, "hsub_epi32"),
    IV(PCMPEQB, "cmpeq_epi8"), IV(PCMPEQW, "cmpeq_epi16"), IV(PCMPEQD, "cmpeq_epi32"), IV(PCMPEQQ, "cmpeq_epi64"),
    IV(PCMPGTB, "cmpgt_epi8"), IV(PCMPGTW, "cmpgt_epi16"), IV(PCMPGTD, "cmpgt_epi32"), IV(PCMPGTQ, "cmpgt_epi64"),
    IV(PAND, "and_si128"), IV(PANDN, "andnot_si128"), IV(POR, "or_si128"), IV(PXOR, "xor_si128"),
    IX(PANDD, "and_si128"), IX(PANDQ, "and_si128"), IX(PORD, "or_si128"), IX(PORQ, "or_si128"), IX(PXORD, "xor_si128"),
    IX(PXORQ, "xor_si128"), IX(PANDND, "andnot_si128"), IX(PANDNQ, "andnot_si128"),
    IV(PUNPCKLBW, "unpacklo_epi8"), IV(PUNPCKLWD, "unpacklo_epi16"), IV(PUNPCKLDQ, "unpacklo_epi32"),
    IV(PUNPCKLQDQ, "unpacklo_epi64"), IV(PUNPCKHBW, "unpackhi_epi8"), IV(PUNPCKHWD, "unpackhi_epi16"),
    IV(PUNPCKHDQ, "unpackhi_epi32"), IV(PUNPCKHQDQ, "unpackhi_epi64"), IV(PACKSSWB, "packs_epi16"),
    IV(PACKSSDW, "packs_epi32"), IV(PACKUSWB, "packus_epi16"), IV(PACKUSDW, "packus_epi32"),
    IV(PSHUFD, "shuffle_epi32"), IV(PSHUFLW, "shufflelo_epi16"), IV(PSHUFHW, "shufflehi_epi16"),
    IV(PSHUFB, "shuffle_epi8"), IV(PALIGNR, "alignr_epi8"), IV(PBLENDW, "blend_epi16"), IV(PBLENDVB, "blendv_epi8"),
    IV(PMOVMSKB, "movemask_epi8"), IV(PEXTRB, "extract_epi8"), IV(PEXTRW, "extract_epi16"),
    IV(PEXTRD, "extract_epi32"), IV(PEXTRQ, "extract_epi64"), IV(PINSRB, "insert_epi8"), IV(PINSRW, "insert_epi16"),
    IV(PINSRD, "insert_epi32"), IV(PINSRQ, "insert_epi64"),
    IV(PMOVZXBW, "cvtepu8_epi16"), IV(PMOVZXBD, "cvtepu8_epi32"), IV(PMOVZXBQ, "cvtepu8_epi64"),
    IV(PMOVZXWD, "cvtepu16_epi32"), IV(PMOVZXWQ, "cvtepu16_epi64"), IV(PMOVZXDQ, "cvtepu32_epi64"),
    IV(PMOVSXBW, "cvtepi8_epi16"), IV(PMOVSXBD, "cvtepi8_epi32"), IV(PMOVSXBQ, "cvtepi8_epi64"),
    IV(PMOVSXWD, "cvtepi16_epi32"), IV(PMOVSXWQ, "cvtepi16_epi64"), IV(PMOVSXDQ, "cvtepi32_epi64"),
    IV(PSLLDQ, "slli_si128"), IV(PSRLDQ, "srli_si128"),
    IS(PSLLW, "sll_epi16"), IS(PSLLD, "sll_epi32"), IS(PSLLQ, "sll_epi64"), IS(PSRLW, "srl_epi16"),
    IS(PSRLD, "srl_epi32"), IS(PSRLQ, "srl_epi64"), IS(PSRAW, "sra_epi16"), IS(PSRAD, "sra_epi32"),
    IX(PSLLVD, "sllv_epi32"), IX(PSLLVQ, "sllv_epi64"), IX(PSRLVD, "srlv_epi32"), IX(PSRLVQ, "srlv_epi64"),
    IX(PSRAVD, "srav_epi32"), IX(PBLENDD, "blend_epi32"), IX(PBROADCASTB, "broadcastb_epi8"),
    IX(PBROADCASTW, "broadcastw_epi16"), IX(PBROADCASTD, "broadcastd_epi32"), IX(PBROADCASTQ, "broadcastq_epi64"),
    IX(BROADCASTSS, "broadcastss_ps"), IX(BROADCASTSD, "broadcastsd_pd"),
    // crypto
    IV(AESENC, "aesenc_si128"), IV(AESENCLAST, "aesenclast_si128"), IV(AESDEC, "aesdec_si128"),
    IV(AESDECLAST, "aesdeclast_si128"), IV(AESIMC, "aesimc_si128"), IV(AESKEYGENASSIST, "aeskeygenassist_si128"),
    IV(PCLMULQDQ, "clmulepi64_si128"),
    IP(SHA1RNDS4, "_mm_sha1rnds4_epu32"), IP(SHA1NEXTE, "_mm_sha1nexte_epu32"), IP(SHA1MSG1, "_mm_sha1msg1_epu32"),
    IP(SHA1MSG2, "_mm_sha1msg2_epu32"), IP(SHA256RNDS2, "_mm_sha256rnds2_epu32"), IP(SHA256MSG1, "_mm_sha256msg1_epu32"),
    IP(SHA256MSG2, "_mm_sha256msg2_epu32"),
    // AVX lanes (256-bit only)
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VINSERTF128, "_mm256_insertf128_ps", IN_PLAIN },
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VEXTRACTF128, "_mm256_extractf128_ps", IN_PLAIN },
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VINSERTI128, "_mm256_inserti128_si256", IN_PLAIN },
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VEXTRACTI128, "_mm256_extracti128_si256", IN_PLAIN },
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VPERM2F128, "_mm256_permute2f128_ps", IN_PLAIN },
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VPERM2I128, "_mm256_permute2x128_si256", IN_PLAIN },
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VPERMQ, "_mm256_permute4x64_epi64", IN_PLAIN },
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VPERMPD, "_mm256_permute4x64_pd", IN_PLAIN },
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VPERMD, "_mm256_permutevar8x32_epi32", IN_PLAIN },
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VPERMPS, "_mm256_permutevar8x32_ps", IN_PLAIN },
    // scalar / system
    IP(RDTSC, "__rdtsc"), IP(CPUID, "__cpuid"), IP(PAUSE, "_mm_pause"), IP(XGETBV, "_xgetbv"),
    IP(SYSCALL, "__syscall"), IP(RDRAND, "_rdrand32_step"), IP(BSF, "_BitScanForward"), IP(BSR, "_BitScanReverse"),
    IP(FLDCW, "__fldcw"), IP(FNSTCW, "__fnstcw"), IP(CMPXCHG16B, "_InterlockedCompareExchange128"),
    IP(MFENCE, "_mm_mfence"), IP(STMXCSR, "_mm_getcsr"), IP(LDMXCSR, "_mm_setcsr"),
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VSTMXCSR, "_mm_getcsr", IN_PLAIN },
    { ZYDIS_MNEMONIC_INVALID, ZYDIS_MNEMONIC_VLDMXCSR, "_mm_setcsr", IN_PLAIN },
    IP(CLFLUSH, "_mm_clflush"), IP(CLFLUSHOPT, "_mm_clflushopt"), IP(MONITOR, "_mm_monitor"), IP(MWAIT, "_mm_mwait"),
    IP(MONITORX, "_mm_monitorx"), IP(MWAITX, "_mm_mwaitx"), IP(XSAVE, "_xsave"), IP(XSAVE64, "_xsave64"),
    IP(XRSTOR, "_xrstor"), IP(XRSTOR64, "_xrstor64"), IP(XSAVEOPT, "_xsaveopt"), IP(XSAVEOPT64, "_xsaveopt64"),
    IP(XSAVEC, "_xsavec"), IP(XSAVEC64, "_xsavec64"), IP(XSAVES, "_xsaves"), IP(XSAVES64, "_xsaves64"),
    IP(XRSTORS, "_xrstors"), IP(XRSTORS64, "_xrstors64"), IP(FXSAVE, "_fxsave"), IP(FXSAVE64, "_fxsave64"),
    IP(FXRSTOR, "_fxrstor"), IP(FXRSTOR64, "_fxrstor64"), IP(XBEGIN, "_xbegin"), IP(XEND, "_xend"),
    IP(XABORT, "_xabort"), IP(XTEST, "_xtest"), IP(INVLPG, "__invlpg"), IP(WBINVD, "__wbinvd"),
    IP(RDMSR, "__readmsr"), IP(WRMSR, "__writemsr"), IP(RDPMC, "__readpmc"), IP(LIDT, "__lidt"), IP(SIDT, "__sidt"),
    IP(CLI, "_disable"), IP(STI, "_enable"), IP(LSL, "__segmentlimit"), IP(RDTSCP, "__rdtscp"),
    IP(RDPID, "_rdpid_u32"), IP(CLWB, "_mm_clwb"), IP(PUSHFQ, "__readeflags"), IP(PUSHFD, "__readeflags"),
    IX(EXTRACTI32X4, "extracti32x4_epi32"), IX(EXTRACTI64X2, "extracti64x2_epi64"),
    IX(INSERTI32X4, "inserti32x4"), IX(INSERTI64X2, "inserti64x2"),
    { ZYDIS_MNEMONIC_POPCNT, ZYDIS_MNEMONIC_INVALID, "__popcnt", IN_SIZED },
    { ZYDIS_MNEMONIC_LZCNT, ZYDIS_MNEMONIC_INVALID, "__lzcnt", IN_SIZED },
    { ZYDIS_MNEMONIC_TZCNT, ZYDIS_MNEMONIC_INVALID, "_tzcnt", IN_SIZED },
    { ZYDIS_MNEMONIC_PDEP, ZYDIS_MNEMONIC_INVALID, "_pdep", IN_SIZED },
    { ZYDIS_MNEMONIC_PEXT, ZYDIS_MNEMONIC_INVALID, "_pext", IN_SIZED },
    { ZYDIS_MNEMONIC_BZHI, ZYDIS_MNEMONIC_INVALID, "_bzhi", IN_SIZED },
    { ZYDIS_MNEMONIC_ANDN, ZYDIS_MNEMONIC_INVALID, "_andn", IN_SIZED },
    { ZYDIS_MNEMONIC_BLSR, ZYDIS_MNEMONIC_INVALID, "_blsr", IN_SIZED },
    { ZYDIS_MNEMONIC_BLSI, ZYDIS_MNEMONIC_INVALID, "_blsi", IN_SIZED },
    { ZYDIS_MNEMONIC_BLSMSK, ZYDIS_MNEMONIC_INVALID, "_blsmsk", IN_SIZED },
    { ZYDIS_MNEMONIC_BEXTR, ZYDIS_MNEMONIC_INVALID, "_bextr", IN_SIZED },
    { ZYDIS_MNEMONIC_RDFSBASE, ZYDIS_MNEMONIC_INVALID, "_readfsbase", IN_SIZED },
    { ZYDIS_MNEMONIC_RDGSBASE, ZYDIS_MNEMONIC_INVALID, "_readgsbase", IN_SIZED },
    { ZYDIS_MNEMONIC_CRC32, ZYDIS_MNEMONIC_INVALID, "_mm_crc32", IN_SIZED_SRC },
};

#undef IV
#undef IS
#undef IP
#undef IX

static u32 vec_width(const DInsn* d) {
    u32 w = 0;
    for (u32 i = 0; i < d->in.operand_count_visible; ++i) {
        const XOp& o = d->op[i];
        if (o.type != ZYDIS_OPERAND_TYPE_REGISTER) continue;
        const ZydisRegisterClass c = ZydisRegisterGetClass(o.reg.value);
        if (c == ZYDIS_REGCLASS_XMM || c == ZYDIS_REGCLASS_YMM || c == ZYDIS_REGCLASS_ZMM) w = o.size / 8 > w ? o.size / 8 : w;
    }
    return w;
}

static const char* sized_suffix(u32 bits) {
    switch (bits) {
        case 8: return "_u8";
        case 16: return "_u16";
        case 64: return "_u64";
        default: return "_u32";
    }
}

const char* x86_intrin_name(const DInsn* d, char* buf, u32 cap) {
    const ZydisMnemonic m = d->in.mnemonic;
    if (m == ZYDIS_MNEMONIC_RDRAND && d->in.operand_count_visible >= 1) {
        const u32 bits = d->op[0].size;
        return bits == 64 ? "_rdrand64_step" : bits == 16 ? "_rdrand16_step" : "_rdrand32_step";
    }
    const InName* n = nullptr;
    for (const InName& e : s_names)
        if (e.legacy == m || e.vex == m) { n = &e; break; }
    if (!n) return nullptr;
    const u32 nvis = d->in.operand_count_visible;
    switch (n->kind) {
        case IN_PLAIN: return n->name;
        case IN_SIZED: case IN_SIZED_SRC: {
            const u32 i = n->kind == IN_SIZED || !nvis ? 0 : nvis - 1;
            const u32 bits = d->op[i].size;
            // MSVC spells the 32-bit forms without a suffix (__popcnt / __lzcnt; __popcnt16 / __popcnt64)
            if (!strncmp(n->name, "__", 2)) snprintf(buf, cap, "%s%s", n->name, bits == 64 ? "64" : bits == 16 ? "16" : "");
            else snprintf(buf, cap, "%s%s", n->name, sized_suffix(bits));
            return buf;
        }
        default: break;
    }
    const u32 w = vec_width(d);
    const char* prefix = w >= 64 ? "_mm512_" : w >= 32 ? "_mm256_" : "_mm_";
    char base[48];
    snprintf(base, sizeof(base), "%s", n->name);
    if (n->kind == IN_SHIFT && nvis && d->op[nvis - 1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        const char* u = strchr(n->name, '_');
        if (u) snprintf(base, sizeof(base), "%.*si%s", (int)(u - n->name), n->name, u);
    }
    if (w >= 32) {
        // 256 / 512-bit integer logic: _si256 / _si512; lane-wise crypto: _epi128
        char* s = strstr(base, "si128");
        if (s) {
            const bool lane = !strncmp(base, "aes", 3) || !strncmp(base, "clmul", 5);
            char tail[48];
            snprintf(tail, sizeof(tail), "%s", s + 5);
            snprintf(s, sizeof(base) - (size_t)(s - base), "%s%s", lane ? "epi128" : w >= 64 ? "si512" : "si256", tail);
        }
    }
    snprintf(buf, cap, "%s%s", prefix, base);
    return buf;
}
