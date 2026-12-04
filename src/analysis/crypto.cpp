// Crypto constant scan (analysis/crypto.h). Data: every table signature becomes one or more byte patterns (element
// encodings), indexed by an 8-byte anchor inside the pattern; one pass over the initialized bytes of every segment
// looks the anchor up at each offset and compares the whole pattern on a hit. Code: immediates and large
// displacements of each function's instructions are looked up in the sorted constant list.
#include "analysis/crypto.h"
#include "arch/arch.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include "core/jobs.h"
#include "core/vec.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

enum CryptoSigFlags : u8 { CS_WIDEN = 1, CS_BIG_ENDIAN = 2 };

struct CryptoSig {
    const char* label;
    const char* algorithm;
    u8 width;
    u32 count;
    const void* values;
    u8 flags;
};

struct CryptoConst {
    u64 value;
    const char* group;
    bool strong;
};

#include "analysis/crypto_sigs.inc"

struct CryptoPattern {
    u32 sig;
    u8 width;
    u8 big_endian;
    u8* bytes;
    u32 len;
    u32 anchor;             // offset of the 8 indexed bytes
    u32 next;               // next pattern with the same anchor hash, or NONE
};

struct CryptoPatternSet {
    Vec<CryptoPattern> pats;
    u32* buckets;           // anchor hash -> first pattern
    u32 mask;
};

struct CryptoCodeMatch {
    u32 group;
    u64 value;
    Rva rva;
};

u64 sig_value(const CryptoSig& s, u32 i) {
    switch (s.width) {
        case 1: return ((const u8*)s.values)[i];
        case 2: return ((const u16*)s.values)[i];
        case 4: return ((const u32*)s.values)[i];
        default: return ((const u64*)s.values)[i];
    }
}

u32 anchor_hash(u64 v, u32 mask) {
    return (u32)((v * 0x9E3779B97F4A7C15ull) >> 40) & mask;
}

bool add_pattern(CryptoPatternSet* ps, u32 sig, u8 width, bool be) {
    const CryptoSig& s = SIGS[sig];
    const u32 len = s.count * width;
    u8* b = (u8*)malloc(len);
    if (!b) return false;
    for (u32 i = 0; i < s.count; ++i) {
        const u64 v = sig_value(s, i);
        for (u32 k = 0; k < width; ++k) b[i * width + k] = (u8)(v >> (8 * (be ? width - 1 - k : k)));
    }
    // Anchor: the first 8-byte window with at least 4 distinct bytes (CRC tables start with zeros).
    u32 anchor = 0;
    for (u32 a = 0; a + 8 <= len; ++a) {
        u32 distinct = 0;
        for (u32 x = 0; x < 8; ++x) {
            bool seen = false;
            for (u32 y = 0; y < x; ++y) seen |= b[a + y] == b[a + x];
            distinct += !seen;
        }
        if (distinct >= 4) { anchor = a; break; }
    }
    if (!vec_push(&ps->pats, CryptoPattern{ sig, width, (u8)be, b, len, anchor, NONE })) { free(b); return false; }
    return true;
}

bool build_patterns(CryptoPatternSet* ps) {
    for (u32 i = 0; i < ARRAY_COUNT(SIGS); ++i) {
        const CryptoSig& s = SIGS[i];
        if (!add_pattern(ps, i, s.width, false)) return false;
        if ((s.flags & CS_BIG_ENDIAN) && s.width > 1 && !add_pattern(ps, i, s.width, true)) return false;
        if (s.flags & CS_WIDEN)
            for (u8 w = (u8)(s.width * 2); w <= 4; w = (u8)(w * 2))
                if (!add_pattern(ps, i, w, false)) return false;
    }
    u32 n = 64;
    while (n < ps->pats.count * 4) n *= 2;
    ps->mask = n - 1;
    ps->buckets = (u32*)malloc((size_t)n * sizeof(u32));
    if (!ps->buckets) return false;
    memset(ps->buckets, 0xFF, (size_t)n * sizeof(u32));
    for (u32 i = 0; i < ps->pats.count; ++i) {
        CryptoPattern& p = ps->pats.data[i];
        u64 key;
        memcpy(&key, p.bytes + p.anchor, 8);
        const u32 h = anchor_hash(key, ps->mask);
        p.next = ps->buckets[h];
        ps->buckets[h] = i;
    }
    return true;
}

bool scan_data_slice(const Image* img, const CryptoPatternSet* ps, u64 seg_lo, u64 seg_hi, u64 p_lo, u64 p_hi,
                     Vec<CryptoHit>* out) {
    const u8* mem = img->mem;
    const u32* buckets = ps->buckets;
    const u32 mask = ps->mask;
    const CryptoPattern* pats = ps->pats.data;
    for (u64 p = p_lo; p < p_hi; ++p) {
        u64 key;
        memcpy(&key, mem + p, 8);
        for (u32 i = buckets[anchor_hash(key, mask)]; i != NONE; i = pats[i].next) {
            const CryptoPattern& pt = pats[i];
            if (p < seg_lo + pt.anchor) continue;
            const u64 start = p - pt.anchor;
            if (start + pt.len > seg_hi || memcmp(mem + start, pt.bytes, pt.len)) continue;
            const CryptoSig& sg = SIGS[pt.sig];
            CryptoHit h = { (Rva)start, pt.len, sg.label, sg.algorithm, NONE, sg.count, CRYPTO_DATA, pt.width, pt.big_endian };
            if (!vec_push(out, h)) return false;
        }
    }
    return true;
}

bool scan_data(const Image* img, const CryptoPatternSet* ps, Vec<CryptoHit>* out) {
    constexpr u64 CHUNK = 256 * 1024;
    struct Slice { u64 seg_lo, seg_hi, p_lo, p_hi; };
    Vec<Slice> slices = {};
    for (u32 s = 0; s < img->seg_count; ++s) {
        const Segment& seg = img->segs[s];
        const u64 lo = seg.rva;
        u64 hi = lo + (seg.file_size < seg.vsize ? seg.file_size : seg.vsize);
        if (hi > img->mem_size) hi = img->mem_size;
        if (hi < lo + 8) continue;
        const u64 end = hi - 7;
        for (u64 p = lo; p < end; p += CHUNK) {
            const u64 pe = end - p < CHUNK ? end : p + CHUNK;
            vec_push(&slices, Slice{ lo, hi, p, pe });
        }
    }
    const u32 ns = slices.count;
    const u32 threads = job_threads(8);
    if (threads > 1 && ns >= 2) {
        Vec<CryptoHit>* parts = (Vec<CryptoHit>*)calloc(ns, sizeof(Vec<CryptoHit>));
        if (parts) {
            bool ok = true;
            job_for(ns, 1, threads, [&](u32 lo_s, u32 hi_s) {
                for (u32 i = lo_s; i < hi_s; ++i) {
                    const Slice& sl = slices.data[i];
                    if (!scan_data_slice(img, ps, sl.seg_lo, sl.seg_hi, sl.p_lo, sl.p_hi, &parts[i]))
                        __atomic_store_n(&ok, false, __ATOMIC_RELAXED);
                }
            });
            for (u32 i = 0; i < ns; ++i) {
                for (u32 k = 0; ok && k < parts[i].count; ++k)
                    if (!vec_push(out, parts[i].data[k])) ok = false;
                vec_free(&parts[i]);
            }
            free(parts);
            vec_free(&slices);
            return ok;
        }
    }
    bool ok = true;
    for (u32 i = 0; i < ns && ok; ++i) {
        const Slice& sl = slices.data[i];
        ok = scan_data_slice(img, ps, sl.seg_lo, sl.seg_hi, sl.p_lo, sl.p_hi, out);
    }
    vec_free(&slices);
    return ok;
}

static INIT_ONCE s_pats_once = INIT_ONCE_STATIC_INIT;
static CryptoPatternSet s_pats;
static bool s_pats_ok;

static BOOL CALLBACK init_pats_cb(PINIT_ONCE, PVOID, PVOID*) {
    s_pats_ok = build_patterns(&s_pats);
    return TRUE;
}

const CryptoPatternSet* shared_patterns() {
    InitOnceExecuteOnce(&s_pats_once, init_pats_cb, nullptr, nullptr);
    return s_pats_ok ? &s_pats : nullptr;
}

int cmp_hit(const void* x, const void* y) {
    const CryptoHit* p = (const CryptoHit*)x;
    const CryptoHit* q = (const CryptoHit*)y;
    if (p->rva != q->rva) return p->rva < q->rva ? -1 : 1;
    if (p->size != q->size) return p->size > q->size ? -1 : 1;     // longer first
    return p->kind - q->kind;
}

// Drops data hits inside a longer one (md5_iv inside sha1_iv) and names repeated labels name_2, name_3 ...
bool finish_data(Arena* arena, Vec<CryptoHit>* hits) {
    qsort(hits->data, hits->count, sizeof(CryptoHit), cmp_hit);
    u32 n = 0;
    u64 cover_end = 0;
    for (u32 i = 0; i < hits->count; ++i) {
        const CryptoHit& h = hits->data[i];
        if (h.kind == CRYPTO_DATA) {
            if ((u64)h.rva + h.size <= cover_end) continue;
            if ((u64)h.rva + h.size > cover_end) cover_end = (u64)h.rva + h.size;
        }
        hits->data[n++] = h;
    }
    hits->count = n;
    Vec<const char*> base = {};
    for (u32 i = 0; i < n; ++i)
        if (!vec_push(&base, hits->data[i].name)) { vec_free(&base); return false; }
    bool ok = true;
    for (u32 i = 0; i < n && ok; ++i) {
        CryptoHit& h = hits->data[i];
        if (h.kind != CRYPTO_DATA) continue;
        u32 seen = 0;
        for (u32 k = 0; k < i; ++k) seen += hits->data[k].kind == CRYPTO_DATA && !strcmp(base.data[k], base.data[i]);
        if (!seen) continue;
        char buf[64];
        const int len = snprintf(buf, sizeof(buf), "%s_%u", base.data[i], seen + 1);
        h.name = arena_strdup(arena, buf, (u64)len);
        ok = h.name != nullptr;
    }
    vec_free(&base);
    return ok;
}

int cmp_code(const void* x, const void* y) {
    const CryptoCodeMatch* p = (const CryptoCodeMatch*)x;
    const CryptoCodeMatch* q = (const CryptoCodeMatch*)y;
    if (p->group != q->group) return p->group < q->group ? -1 : 1;
    if (p->value != q->value) return p->value < q->value ? -1 : 1;
    return p->rva < q->rva ? -1 : p->rva > q->rva;
}

// Every value x86_imm_values can report (imm32 / imm64 / disp32, or its negation) has its low 32 bits as four
// consecutive instruction bytes. A bitmap over the low 32 bits of the constants (and their negations) screens
// instructions before the decode: no window hits -> no match is possible.
struct ConstScreen {
    u64 bits[1024];         // 64 Ki bits
};

u32 screen_slot(u32 w) { return (w * 0x9E3779B1u) >> 16; }

void screen_build(ConstScreen* cs) {
    memset(cs->bits, 0, sizeof(cs->bits));
    for (u32 i = 0; i < ARRAY_COUNT(CONSTS); ++i) {
        const u32 lo = (u32)CONSTS[i].value;
        const u32 slots[2] = { screen_slot(lo), screen_slot(0u - lo) };
        for (u32 k = 0; k < 2; ++k) cs->bits[slots[k] >> 6] |= 1ull << (slots[k] & 63);
    }
}

bool screen_hit(const ConstScreen* cs, const u8* code, u32 len) {
    for (u32 k = 0; k + 4 <= len; ++k) {
        u32 w;
        memcpy(&w, code + k, 4);
        const u32 slot = screen_slot(w);
        if (cs->bits[slot >> 6] & (1ull << (slot & 63))) return true;
    }
    return false;
}

bool scan_code(const Analysis* a, Vec<CryptoHit>* out) {
    const Image* img = &a->prog->img;
    ConstScreen screen;
    screen_build(&screen);
    // Groups by name (the generated table repeats the literals).
    const char* groups[64];
    u32 ngroups = 0;
    u32 group_of[ARRAY_COUNT(CONSTS)];
    for (u32 i = 0; i < ARRAY_COUNT(CONSTS); ++i) {
        u32 g = 0;
        while (g < ngroups && strcmp(groups[g], CONSTS[i].group)) ++g;
        if (g == ngroups && ngroups < ARRAY_COUNT(groups)) groups[ngroups++] = CONSTS[i].group;
        group_of[i] = g;
    }
    Vec<CryptoCodeMatch> m = {};
    bool ok = true;
    for (u32 f = 0; ok && f < a->func_count; ++f) {
        const Func& fn = a->funcs[f];
        if (an_is_vm_code(a, fn.start)) continue;
        m.count = 0;
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count && b < a->block_count; ++b) {
            const Block& bl = a->blocks[b];
            u64 a64_val[31] = {};
            u8 a64_valid[31] = {};
            u32 a32_val[15] = {};
            u8 a32_valid[15] = {};
            for (u32 k = bl.first_insn; k < bl.first_insn + bl.insn_count && k < a->insn_count; ++k) {
                const Insn& in = a->insns[k];
                const u8 isa = arch_is_arm(img->arch) ? an_isa_at(a, in.rva) : img->isa;
                u64 vals[8];
                u32 nv = 0;
                if (isa_is_x86(isa)) {
                    if (in.len < 5) continue;                       // no room for a 32-bit immediate / displacement
                    const u32 avail = img->mem_size - in.rva < 15 ? img->mem_size - in.rva : 15;
                    if (!screen_hit(&screen, img->mem + in.rva, in.len < avail ? in.len : avail)) continue;
                    nv = x86_imm_values(arch_of_isa(isa), img->mem + in.rva, avail, vals, 2);
                } else if (isa_is_arm(isa)) {
                    const u32 avail = img->mem_size - in.rva < 4 ? img->mem_size - in.rva : 4;
                    nv = arch_imm_values(isa, img->mem + in.rva, avail, vals, 2);
                    if (isa == ISA_ARM64 && avail == 4) {
                        if (in.mnemonic == A64_MOVZ || in.mnemonic == A64_MOVN || in.mnemonic == A64_MOVK) {
                            Arm64Insn ai;
                            if (arm64_decode_full(img->mem + in.rva, 4, img->base + in.rva, &ai) && ai.nops >= 2 &&
                                ai.ops[0].kind == A64O_REG && ai.ops[0].reg < 31 && ai.ops[1].kind == A64O_IMM) {
                                const u8 rd = ai.ops[0].reg;
                                const u32 sh = ai.ops[1].shift_amt < 64 ? ai.ops[1].shift_amt : 0u;
                                u64 imm = (u64)ai.ops[1].imm;
                                if (in.mnemonic == A64_MOVZ) {
                                    if (sh && imm <= 0xFFFFu) imm <<= sh;
                                    a64_val[rd] = imm;
                                    a64_valid[rd] = 1;
                                } else if (in.mnemonic == A64_MOVN) {
                                    if (sh && imm <= 0xFFFFu) imm <<= sh;
                                    a64_val[rd] = ai.ops[0].reg_class == A64R_W ? (u32)~imm : ~imm;
                                    a64_valid[rd] = 1;
                                } else if (a64_valid[rd]) {
                                    a64_val[rd] = (a64_val[rd] & ~(0xFFFFull << sh)) | ((imm & 0xFFFFull) << sh);
                                    if (ai.ops[0].reg_class == A64R_W) a64_val[rd] &= 0xFFFFFFFFull;
                                    if (nv < 4) vals[nv++] = a64_val[rd];
                                }
                            }
                        } else if (in.mnemonic == A64_LDR && in.target != RVA_NONE && in.target + 4 <= img->mem_size) {
                            Arm64Insn ai;
                            if (arm64_decode_full(img->mem + in.rva, 4, img->base + in.rva, &ai) &&
                                ((ai.nops >= 2 && ai.ops[1].kind == A64O_MEM && ai.ops[1].addr_mode == A64M_LITERAL) ||
                                 (ai.nops >= 2 && ai.ops[1].kind == A64O_ADDR))) {
                                if (ai.mem_size == 8 && in.target + 8 <= img->mem_size) {
                                    u64 v64 = 0;
                                    memcpy(&v64, img->mem + in.target, 8);
                                    if (nv < 4) vals[nv++] = v64;
                                } else {
                                    u32 v32 = 0;
                                    memcpy(&v32, img->mem + in.target, 4);
                                    if (nv < 4) vals[nv++] = v32;
                                }
                            }
                        }
                    } else if ((isa == ISA_ARM32 || isa == ISA_THUMB) && avail >= 2) {
                        if (in.mnemonic == A32_MOVW || in.mnemonic == A32_MOVT) {
                            Arm32Insn ai;
                            if (arm32_decode_full(img->mem + in.rva, avail, img->base + in.rva, isa == ISA_THUMB, &ai) &&
                                ai.nops >= 2 && ai.ops[0].kind == A32O_REG && ai.ops[0].reg < 15 && ai.ops[1].kind == A32O_IMM) {
                                const u8 rd = ai.ops[0].reg;
                                if (in.mnemonic == A32_MOVW) {
                                    a32_val[rd] = (u32)ai.ops[1].imm & 0xFFFFu;
                                    a32_valid[rd] = 1;
                                } else if (a32_valid[rd]) {
                                    a32_val[rd] = (a32_val[rd] & 0xFFFFu) | (((u32)ai.ops[1].imm & 0xFFFFu) << 16);
                                    if (nv < 4) vals[nv++] = a32_val[rd];
                                }
                            }
                        } else if (in.mnemonic == A32_LDR && in.target != RVA_NONE && in.target + 4 <= img->mem_size) {
                            Arm32Insn ai;
                            if (arm32_decode_full(img->mem + in.rva, avail, img->base + in.rva, isa == ISA_THUMB, &ai) &&
                                ai.nops >= 2 &&
                                ((ai.ops[1].kind == A32O_MEM && (ai.ops[1].addr_mode == A32M_LITERAL ||
                                                                 (ai.ops[1].reg == 15 && ai.ops[1].idx_reg == 0xFF))) ||
                                 ai.ops[1].kind == A32O_ADDR)) {
                                u32 v32 = 0;
                                memcpy(&v32, img->mem + in.target, 4);
                                if (nv < 4) vals[nv++] = v32;
                            }
                        }
                    }
                }
                for (u32 v = 0, n0 = nv; v < n0; ++v)          // `sub x, K` is often emitted as `add x, -K`
                    vals[nv++] = vals[v] <= 0xFFFFFFFFull ? (0u - (u32)vals[v]) : 0 - vals[v];
                for (u32 v = 0; v < nv; ++v) {
                    u32 lo = 0, hi = (u32)ARRAY_COUNT(CONSTS);
                    while (lo < hi) {
                        const u32 mid = (lo + hi) / 2;
                        if (CONSTS[mid].value < vals[v]) lo = mid + 1;
                        else hi = mid;
                    }
                    for (u32 c = lo; c < ARRAY_COUNT(CONSTS) && CONSTS[c].value == vals[v]; ++c)
                        ok = ok && vec_push(&m, CryptoCodeMatch{ group_of[c], vals[v], in.rva });
                }
            }
        }
        if (!m.count) continue;
        qsort(m.data, m.count, sizeof(CryptoCodeMatch), cmp_code);
        for (u32 i = 0; i < m.count && ok;) {
            u32 j = i, distinct = 0;
            bool strong = false;
            Rva first = m.data[i].rva;
            for (; j < m.count && m.data[j].group == m.data[i].group; ++j) {
                if (j == i || m.data[j].value != m.data[j - 1].value) {
                    ++distinct;
                    for (u32 c = 0; c < ARRAY_COUNT(CONSTS); ++c)
                        if (CONSTS[c].value == m.data[j].value && group_of[c] == m.data[i].group) strong |= CONSTS[c].strong;
                }
                if (m.data[j].rva < first) first = m.data[j].rva;
            }
            if (distinct >= 2 || strong) {
                const char* g = groups[m.data[i].group];
                ok = vec_push(out, CryptoHit{ first, 0, g, g, f, distinct, CRYPTO_CODE, 0, 0 });
            }
            i = j;
        }
    }
    vec_free(&m);
    return ok;
}

}  // namespace

u32 crypto_signature_count() { return (u32)ARRAY_COUNT(SIGS); }

void crypto_scan_data(CryptoDataScan* s) {
    const CryptoPatternSet* ps = shared_patterns();
    s->ok = ps && scan_data(s->img, ps, &s->hits);
}

void crypto_scan_code(const Analysis* a, CryptoDataScan* s) {
    s->ok = s->ok && scan_code(a, &s->hits);
    s->code_done = true;
}

bool crypto_scan(Analysis* a, CryptoDataScan* pre) {
    a->crypto = nullptr;
    a->crypto_count = 0;
    Vec<CryptoHit> hits = {};
    bool ok, code_done = false;
    if (pre) {
        hits = pre->hits;
        pre->hits = {};
        ok = pre->ok;
        code_done = pre->code_done;
    } else {
        CryptoDataScan s = { &a->prog->img, {}, false, false };
        crypto_scan_data(&s);
        hits = s.hits;
        ok = s.ok;
    }
    ok = ok && (code_done || scan_code(a, &hits)) && finish_data(&a->arena, &hits);
    if (ok) {
        a->crypto = arena_push_array<CryptoHit>(&a->arena, hits.count ? hits.count : 1);
        ok = a->crypto != nullptr;
        if (ok) {
            memcpy(a->crypto, hits.data, (size_t)hits.count * sizeof(CryptoHit));
            a->crypto_count = hits.count;
        }
    }
    vec_free(&hits);
    return ok;
}

const char* an_crypto_label(const Analysis* a, Rva rva) {
    u32 lo = 0, hi = a->crypto_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->crypto[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    for (; lo < a->crypto_count && a->crypto[lo].rva == rva; ++lo)
        if (a->crypto[lo].kind == CRYPTO_DATA) return a->crypto[lo].name;
    return nullptr;
}
