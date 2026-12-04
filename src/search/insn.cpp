// Instruction searches: scalar operand values and text patterns over the analysed instructions; name search.
#include "arch/arch.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include "arch/zyd.h"
#include "core/jobs.h"
#include "core/ram_budget.h"
#include "search/internal.h"
#include <atomic>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- scalars ----

static bool in_range(const ScalarQuery* q, u64 v) {
    if (q->is_signed) return (i64)v >= (i64)q->lo && (i64)v <= (i64)q->hi;
    return v >= q->lo && v <= q->hi;
}

// Immediate: value at operand size, or its sign extension.
static bool imm_matches(const ScalarQuery* q, u64 raw, u32 bits) {
    if (bits == 0 || bits > 64) bits = 64;
    const u64 mask = bits == 64 ? ~0ull : (1ull << bits) - 1;
    const u64 u = raw & mask;
    const u64 s = bits == 64 ? u : (u & (1ull << (bits - 1))) ? u | ~mask : u;
    return in_range(q, u) || in_range(q, s);
}

namespace {
struct ScopeCache {
    Rva lo, hi;
    bool ok;
};
}  // namespace

static inline bool scope_ok_cached(const Image* img, u8 scope, Rva rva, ScopeCache* sc) {
    if (scope == SCOPE_ALL) return true;
    if (rva >= sc->lo && rva < sc->hi) return sc->ok;
    const Segment* s = image_segment_at(img, rva);
    if (!s) { sc->lo = sc->hi = 0; sc->ok = false; return false; }
    sc->lo = s->rva;
    sc->hi = s->vsize > img->mem_size - s->rva ? img->mem_size : s->rva + s->vsize;
    const bool exec = (s->flags & (SEG_EXEC | SEG_CODE)) != 0;
    sc->ok = scope == SCOPE_CODE ? exec : !exec;
    return sc->ok;
}

static bool scalar_check_insn(const Image* img, const ScalarQuery* q, const ZydisDecoder* dec, const Insn& ins,
                              bool may_implicit, u32* out_op) {
    if (ins.flow == FLOW_INVALID || ins.rva >= img->mem_size) return false;
    const u32 avail = img->mem_size - ins.rva;
    ZydisDecodedInstruction in;
    ZydisDecoderContext ctx;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(dec, &ctx, img->mem + ins.rva, avail < 15 ? avail : 15, &in)))
        return false;
    // Fast skip: instructions with no encoded immediate/displacement cannot match unless an implicit 1/3 is in range.
    if (!may_implicit && !in.raw.imm[0].size && !in.raw.imm[1].size && !in.raw.disp.size) return false;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT_VISIBLE];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(dec, &ctx, &in, ops, in.operand_count_visible))) return false;
    const u64 va = img->base + ins.rva;
    for (u32 k = 0; k < in.operand_count_visible; ++k) {
        const ZydisDecodedOperand& op = ops[k];
        bool hit = false;
        if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            if (op.imm.is_relative) {
                ZyanU64 t;
                hit = (q->what & SCALAR_ADDR) && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&in, &op, va, &t)) && in_range(q, t);
            } else {
                hit = (q->what & SCALAR_IMM) && imm_matches(q, op.imm.value.u, op.size ? op.size : in.operand_width);
            }
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.disp.has_displacement) {
            const bool riprel = op.mem.base == ZYDIS_REGISTER_RIP || op.mem.base == ZYDIS_REGISTER_EIP;
            const bool absolute = op.mem.base == ZYDIS_REGISTER_NONE && op.mem.index == ZYDIS_REGISTER_NONE;
            if (riprel || absolute) {
                ZyanU64 t;
                hit = (q->what & SCALAR_ADDR) && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&in, &op, va, &t)) && in_range(q, t);
                if (!hit && absolute && (q->what & SCALAR_DISP)) hit = in_range(q, (u64)op.mem.disp.value);
            } else if (q->what & SCALAR_DISP) {
                hit = in_range(q, (u64)op.mem.disp.value);
            }
        }
        if (hit) {
            *out_op = k;
            return true;
        }
    }
    return false;
}

static bool scalar_check_arm(const Analysis* a, const ScalarQuery* q, const Insn& ins, u32* out_op) {
    const Image* img = &a->prog->img;
    if (ins.flow == FLOW_INVALID || ins.rva >= img->mem_size) return false;
    const u32 avail = img->mem_size - ins.rva < 4 ? img->mem_size - ins.rva : 4;
    const u64 va = img->base + ins.rva;
    const u8 isa = an_isa_at(a, ins.rva);
    if (isa == ISA_ARM64) {
        Arm64Insn ai;
        if (!arm64_decode_full(img->mem + ins.rva, avail, va, &ai)) return false;
        for (u32 k = 0; k < ai.nops; ++k) {
            const Arm64Operand& op = ai.ops[k];
            bool hit = false;
            if (op.kind == A64O_IMM) {
                if (q->what & SCALAR_IMM) {
                    const u32 bits = ai.size ? (u32)ai.size * 8u : 64u;
                    hit = imm_matches(q, (u64)op.imm, bits);
                    if (!hit && op.shift == A64SH_LSL && op.shift_amt > 0 && op.shift_amt < 64 &&
                        (u64)op.imm < (1ull << (64 - op.shift_amt)))
                        hit = imm_matches(q, (u64)op.imm << op.shift_amt, bits);
                }
            } else if (op.kind == A64O_ADDR) {
                hit = (q->what & SCALAR_ADDR) && in_range(q, (u64)op.imm);
            } else if (op.kind == A64O_MEM) {
                if (op.addr_mode == A64M_LITERAL) hit = (q->what & SCALAR_ADDR) && in_range(q, (u64)op.imm);
                else if (op.imm != 0 && (q->what & SCALAR_DISP)) hit = in_range(q, (u64)op.imm);
            }
            if (hit) { *out_op = k; return true; }
        }
    } else if (isa == ISA_ARM32 || isa == ISA_THUMB) {
        Arm32Insn ai;
        if (!arm32_decode_full(img->mem + ins.rva, avail, va, isa == ISA_THUMB, &ai)) return false;
        for (u32 k = 0; k < ai.nops; ++k) {
            const Arm32Operand& op = ai.ops[k];
            bool hit = false;
            if (op.kind == A32O_IMM) {
                hit = (q->what & SCALAR_IMM) && imm_matches(q, (u64)op.imm, 32);
            } else if (op.kind == A32O_ADDR) {
                hit = (q->what & SCALAR_ADDR) && in_range(q, (u64)op.imm);
            } else if (op.kind == A32O_MEM) {
                if (op.addr_mode == A32M_LITERAL) hit = (q->what & SCALAR_ADDR) && in_range(q, (u64)op.imm);
                else if (op.imm != 0 && (q->what & SCALAR_DISP)) hit = in_range(q, (u64)op.imm);
            }
            if (hit) { *out_op = k; return true; }
        }
    }
    if (ins.target != RVA_NONE && (q->what & SCALAR_ADDR) && in_range(q, img->base + ins.target)) {
        *out_op = 0;
        return true;
    }
    if (q->what & SCALAR_IMM) {
        u64 imms[4];
        const u32 n = arch_imm_values(isa, img->mem + ins.rva, avail, imms, 4);
        for (u32 k = 0; k < n; ++k) {
            if (imm_matches(q, imms[k], isa == ISA_ARM64 ? 64u : 32u)) {
                *out_op = k;
                return true;
            }
        }
    }
    return false;
}

bool search_scalar(const Analysis* a, const ScalarQuery* q, const SearchOpts* o, SearchResult* r) {
    HitSink sink = sink_begin(r, o);
    const Image* img = &a->prog->img;
    const u32 first = an_insn_lower_bound(a, search_start(o));
    const u32 end = o->to == RVA_NONE ? a->insn_count : an_insn_lower_bound(a, o->to);
    if (first >= end) return true;
    const u32 total = end - first;
    const bool is_arm = arch_is_arm(img->arch);
    const bool may_implicit = (q->what & SCALAR_IMM) && (in_range(q, 1) || in_range(q, 3));
    const u32 rb = ram_budget_search_threads();
    const u32 threads = job_threads(rb < 16 ? rb : 16);
    constexpr u32 BLOCK = 16384;
    if (threads > 1 && total >= BLOCK * 2) {
        const u32 nblocks = (total + BLOCK - 1) / BLOCK;
        Vec<SearchHit>* parts = (Vec<SearchHit>*)calloc(nblocks, sizeof(Vec<SearchHit>));
        if (parts) {
            const u32 need = sink.max < 0xFFFFFFFFu ? sink.max + 1 : 0xFFFFFFFFu;
            std::atomic<u32> cut{ nblocks };
            job_for(nblocks, 1, threads, [&](u32 lo_b, u32 hi_b) {
                ZydisDecoder dec;
                if (!is_arm) zyd_decoder(&dec, img->arch);
                ScopeCache sc = {};
                for (u32 bk = lo_b; bk < hi_b; ++bk) {
                    if (bk >= cut.load(std::memory_order_relaxed)) break;
                    const u32 ilo = first + bk * BLOCK;
                    const u32 ihi = end - ilo < BLOCK ? end : ilo + BLOCK;
                    Vec<SearchHit>& dst = parts[bk];
                    for (u32 i = ilo; i < ihi; ++i) {
                        if ((i & 511) == 0 && bk >= cut.load(std::memory_order_relaxed)) break;
                        const Insn& ins = a->insns[i];
                        if (ins.flow == FLOW_INVALID || !scope_ok_cached(img, o->scope, ins.rva, &sc)) continue;
                        u32 op_idx = 0;
                        const bool hit = is_arm ? scalar_check_arm(a, q, ins, &op_idx)
                                                : scalar_check_insn(img, q, &dec, ins, may_implicit, &op_idx);
                        if (hit) {
                            vec_push(&dst, SearchHit{ ins.rva, ins.len, op_idx, HIT_SCALAR });
                            if (dst.count >= need) {
                                u32 cur = cut.load(std::memory_order_relaxed);
                                while (bk + 1 < cur && !cut.compare_exchange_weak(cur, bk + 1, std::memory_order_relaxed)) {}
                                break;
                            }
                        }
                    }
                }
            });
            for (u32 bk = 0; bk < nblocks && !sink.full; ++bk)
                for (u32 k = 0; k < parts[bk].count; ++k) {
                    const SearchHit& h = parts[bk].data[k];
                    if (!sink_add(&sink, h.rva, h.len, h.aux, h.kind, h.rva)) break;
                }
            for (u32 bk = 0; bk < nblocks; ++bk) vec_free(&parts[bk]);
            free(parts);
            return true;
        }
    }
    ZydisDecoder dec;
    if (!is_arm) zyd_decoder(&dec, img->arch);
    ScopeCache sc = {};
    for (u32 i = first; i < end && !sink.full; ++i) {
        const Insn& ins = a->insns[i];
        if (ins.flow == FLOW_INVALID || !scope_ok_cached(img, o->scope, ins.rva, &sc)) continue;
        u32 op_idx = 0;
        const bool hit = is_arm ? scalar_check_arm(a, q, ins, &op_idx)
                                : scalar_check_insn(img, q, &dec, ins, may_implicit, &op_idx);
        if (hit) sink_add(&sink, ins.rva, ins.len, op_idx, HIT_SCALAR, ins.rva);
    }
    return true;
}

// ---- instruction text patterns ----

static bool is_punct(char c) { return c && strchr(",[]+-:{}()", c) != nullptr; }
static bool is_blank(char c) { return c == ' ' || c == '\t'; }

// Splits lowercase text into tokens. Returns the count (<= cap).
static u32 tokenize(const char* s, u32 base, u16* off, u8* len, u32 cap) {
    u32 n = 0;
    u32 i = 0;
    while (s[i] && n < cap) {
        if (is_blank(s[i])) { ++i; continue; }
        const u32 b = i;
        if (is_punct(s[i])) ++i;
        else while (s[i] && !is_blank(s[i]) && !is_punct(s[i]) && i - b < 255) ++i;
        off[n] = (u16)(base + b);
        len[n] = (u8)(i - b);
        ++n;
    }
    return n;
}

bool insn_pattern_compile(InsnPattern* p, const char* text, char* err, u32 err_cap) {
    memset(p, 0, sizeof(*p));
    const size_t n = strlen(text);
    if (n >= sizeof(p->text)) { snprintf(err, err_cap, "pattern too long"); return false; }
    for (size_t i = 0; i <= n; ++i) {
        const char c = text[i];
        p->text[i] = c >= 'A' && c <= 'Z' ? (char)(c + 32) : c;
    }
    u32 tok = 0;
    char* s = p->text;
    while (*s) {
        char* end = strchr(s, ';');
        if (end) *end = 0;
        if (p->seq_len >= INSN_PAT_MAX_SEQ) { snprintf(err, err_cap, "at most %u instructions", INSN_PAT_MAX_SEQ); return false; }
        u32 cnt = tokenize(s, (u32)(s - p->text), p->tok_off + tok, p->tok_len + tok, INSN_PAT_MAX_TOKENS - tok);
        u32 w = 0;
        for (u32 i = 0; i < cnt; ++i) {
            const bool is_star = p->tok_len[tok + i] == 1 && p->text[p->tok_off[tok + i]] == '*';
            const bool prev_star = w > 0 && p->tok_len[tok + w - 1] == 1 && p->text[p->tok_off[tok + w - 1]] == '*';
            if (is_star && prev_star) continue;
            p->tok_off[tok + w] = p->tok_off[tok + i];
            p->tok_len[tok + w] = p->tok_len[tok + i];
            ++w;
        }
        cnt = w;
        if (cnt) {
            p->seq_first[p->seq_len] = (u8)tok;
            p->seq_count[p->seq_len] = (u8)cnt;
            ++p->seq_len;
            tok += cnt;
        }
        if (!end) break;
        s = end + 1;
    }
    if (!p->seq_len) { snprintf(err, err_cap, "empty pattern"); return false; }
    for (u32 t = 0; t < tok; ++t)
        if (p->tok_len[t] == 3 && !memcmp(p->text + p->tok_off[t], "ptr", 3)) p->want_ptr = true;
    return true;
}

static bool glob(const char* pat, u32 pn, const char* s, u32 sn) {
    u32 pi = 0, si = 0, star_p = 0xFFFFFFFF, star_s = 0;
    while (si < sn) {
        if (pi < pn && (pat[pi] == '?' || pat[pi] == s[si])) { ++pi; ++si; }
        else if (pi < pn && pat[pi] == '*') { star_p = pi++; star_s = si; }
        else if (star_p != 0xFFFFFFFF) { pi = star_p + 1; si = ++star_s; }
        else return false;
    }
    while (pi < pn && pat[pi] == '*') ++pi;
    return pi == pn;
}

namespace {
struct TokSeq {
    const char* base;
    const u16* off;
    const u8* len;
    u32 count;
};
}  // namespace

static inline bool tok_is(const TokSeq& t, u32 i, const char* s) {
    const u32 n = (u32)strlen(s);
    return t.len[i] == n && !memcmp(t.base + t.off[i], s, n);
}

static bool match_from(const TokSeq& p, u32 pi, const TokSeq& t, u32 ti, u32 depth, u64 visited[65]) {
    if (depth > 64) return false;
    if (pi == p.count) return ti == t.count;
    if (ti < 65 && pi < 64 && (visited[ti] & (1ull << pi))) return false;
    bool res = false;
    if (tok_is(p, pi, "*")) {
        for (u32 k = ti; k <= t.count; ++k)
            if (match_from(p, pi + 1, t, k, depth + 1, visited)) return true;
    } else if (ti < t.count) {
        if (tok_is(p, pi, "?")) {
            u32 end = ti;
            bool ok = true;
            if (tok_is(t, ti, "[")) {
                while (end < t.count && !tok_is(t, end, "]")) ++end;
                if (end == t.count) ok = false;
                else ++end;
            } else if (!is_punct(t.base[t.off[ti]])) {
                end = ti + 1;
                // segment-prefixed memory: fs:[...]
                if (end + 1 < t.count && tok_is(t, end, ":") && tok_is(t, end + 1, "[")) {
                    end += 1;
                    while (end < t.count && !tok_is(t, end, "]")) ++end;
                    if (end < t.count) ++end;
                }
            } else {
                ok = false;
            }
            if (ok) res = match_from(p, pi + 1, t, end, depth + 1, visited);
        } else {
            const char* ps = p.base + p.off[pi];
            const char* ts = t.base + t.off[ti];
            const bool ok = is_punct(ps[0]) ? (t.len[ti] == 1 && ts[0] == ps[0]) : !is_punct(ts[0]) && glob(ps, p.len[pi], ts, t.len[ti]);
            if (ok) res = match_from(p, pi + 1, t, ti + 1, depth + 1, visited);
        }
    }
    if (!res && ti < 65 && pi < 64) visited[ti] |= 1ull << pi;
    return res;
}

bool insn_pattern_match(const InsnPattern* p, u32 idx, const char* insn_text) {
    if (idx >= p->seq_len) return false;
    char low[256];
    u32 n = 0;
    for (; insn_text[n] && n + 1 < sizeof(low); ++n) {
        const char c = insn_text[n];
        low[n] = c >= 'A' && c <= 'Z' ? (char)(c + 32) : c;
    }
    low[n] = 0;
    u16 off[INSN_PAT_MAX_TOKENS];
    u8 len[INSN_PAT_MAX_TOKENS];
    u32 cnt = tokenize(low, 0, off, len, INSN_PAT_MAX_TOKENS);
    if (!p->want_ptr) {         // drop "<size> ptr"
        u32 w = 0;
        for (u32 i = 0; i < cnt; ++i) {
            if (i + 1 < cnt && len[i + 1] == 3 && !memcmp(low + off[i + 1], "ptr", 3) && !is_punct(low[off[i]])) { ++i; continue; }
            off[w] = off[i];
            len[w] = len[i];
            ++w;
        }
        cnt = w;
    }
    const TokSeq t = { low, off, len, cnt };
    const TokSeq pat = { p->text, p->tok_off + p->seq_first[idx], p->tok_len + p->seq_first[idx], p->seq_count[idx] };
    u64 visited[65] = {};
    return match_from(pat, 0, t, 0, 0, visited);
}

// Private formatter: rip-relative memory stays relative ([rip+0x10]), branch targets print as analysis names.
namespace {
struct PatFmt {
    ZydisFormatter fmt;
    ZydisFormatterFunc print_abs;
};
}  // namespace
static thread_local PatFmt* t_fmt;

static ZyanStatus fmt_append(ZyanString* s, const char* text) {
    const ZyanUSize len = strlen(text);
    ZyanVector* v = &s->vector;
    if (v->size == 0 || v->size + len > v->capacity) return ZYAN_STATUS_INSUFFICIENT_BUFFER_SIZE;
    char* data = (char*)v->data;
    memcpy(data + v->size - 1, text, len);
    v->size += len;
    data[v->size - 1] = 0;
    return ZYAN_STATUS_SUCCESS;
}

static ZyanStatus print_abs(const ZydisFormatter* f, ZydisFormatterBuffer* buf, ZydisFormatterContext* ctx) {
    const Analysis* a = (const Analysis*)ctx->user_data;
    ZyanU64 addr = 0;
    if (a && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(ctx->instruction, ctx->operand, ctx->runtime_address, &addr))) {
        const Rva rva = image_rva(&a->prog->img, addr);
        char tmp[256];
        if (rva != RVA_NONE)
            if (const char* name = an_name_at(a, rva, tmp, sizeof(tmp))) {
                ZYAN_CHECK(ZydisFormatterBufferAppend(buf, ZYDIS_TOKEN_SYMBOL));
                ZyanString* s = nullptr;
                ZYAN_CHECK(ZydisFormatterBufferGetString(buf, &s));
                return fmt_append(s, name);
            }
    }
    return t_fmt->print_abs(f, buf, ctx);
}

// Resolves a literal non-prefix mnemonic token to its ZydisMnemonic id (0 = wildcard/ambiguous, 0xFFFF = impossible).
static u16 resolve_mnemonic_filter(const InsnPattern* pat, u32 step) {
    const char* t = pat->text + pat->tok_off[pat->seq_first[step]];
    const u32 n = pat->tok_len[pat->seq_first[step]];
    static const char* const prefixes[] = { "lock", "rep", "repe", "repz", "repne", "repnz", "bnd", "notrack",
                                            "xacquire", "xrelease" };
    if (!n || n >= 32 || memchr(t, '*', n) || memchr(t, '?', n) || is_punct(t[0])) return 0;
    for (u32 k = 0; k < ARRAY_COUNT(prefixes); ++k)
        if (strlen(prefixes[k]) == n && !memcmp(prefixes[k], t, n)) return 0;
    char mn[32];
    memcpy(mn, t, n);
    mn[n] = 0;
    u16 match = 0;
    for (u32 m = 1; m < ZYDIS_MNEMONIC_MAX_VALUE; ++m) {
        if (!strcmp(x86_mnemonic_name((u16)m), mn)) {
            if (match) return 0;        // ambiguous name: don't pre-filter
            match = (u16)m;
        }
    }
    return match ? match : (u16)0xFFFF;
}

static const char* arm_search_sym(void* user, u64 va) {
    static thread_local char s_buf[256];
    const Analysis* a = (const Analysis*)user;
    if (!a) return nullptr;
    const Rva rva = image_rva(&a->prog->img, va);
    return rva != RVA_NONE ? an_name_at(a, rva, s_buf, sizeof(s_buf)) : nullptr;
}

static bool match_seq_at(const Analysis* a, const InsnPattern* pat, const u16 mn_id[INSN_PAT_MAX_SEQ], u32 i,
                         const ZydisDecoder* dec, const PatFmt* pf, u32* out_len) {
    const Image* img = &a->prog->img;
    if (i + pat->seq_len > a->insn_count) return false;
    const bool is_arm = arch_is_arm(img->arch);
    // Fast pre-filter across the whole sequence: mnemonics, validity, and contiguity before any decode/format.
    for (u32 k = 0; k < pat->seq_len; ++k) {
        const Insn& ins = a->insns[i + k];
        if (ins.flow == FLOW_INVALID || ins.rva >= img->mem_size) return false;
        if (!is_arm && mn_id[k] && ins.mnemonic != mn_id[k]) return false;
        if (k && ins.rva != a->insns[i + k - 1].rva + a->insns[i + k - 1].len) return false;
    }
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT_VISIBLE];
    char text[256];
    u32 len = 0;
    for (u32 k = 0; k < pat->seq_len; ++k) {
        const Insn& ins = a->insns[i + k];
        const u32 avail = img->mem_size - ins.rva;
        if (is_arm) {
            const u8 isa = an_isa_at(a, ins.rva);
            if (!arch_format(isa, img->mem + ins.rva, avail < 4 ? avail : 4, img->base + ins.rva,
                             text, sizeof(text), arm_search_sym, (void*)a))
                return false;
        } else {
            if (!zyd_decode_visible(dec, img->mem + ins.rva, avail < 15 ? avail : 15, &in, ops)) return false;
            if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&pf->fmt, &in, ops, in.operand_count_visible, text,
                                                              sizeof(text), img->base + ins.rva, (void*)a)))
                return false;
        }
        if (!insn_pattern_match(pat, k, text)) return false;
        len += ins.len;
    }
    *out_len = len;
    return true;
}

static void init_pat_fmt(PatFmt* pf) {
    ZydisFormatterInit(&pf->fmt, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisFormatterSetProperty(&pf->fmt, ZYDIS_FORMATTER_PROP_FORCE_RELATIVE_RIPREL, ZYAN_TRUE);
    ZydisFormatterSetProperty(&pf->fmt, ZYDIS_FORMATTER_PROP_FORCE_SIZE, ZYAN_TRUE);    // "qword ptr" patterns can match
    pf->print_abs = (ZydisFormatterFunc)&print_abs;
    ZydisFormatterSetHook(&pf->fmt, ZYDIS_FORMATTER_FUNC_PRINT_ADDRESS_ABS, (const void**)&pf->print_abs);
}

bool search_insn_pattern(const Analysis* a, const InsnPattern* pat, const SearchOpts* o, SearchResult* r) {
    HitSink sink = sink_begin(r, o);
    const Image* img = &a->prog->img;
    const bool is_arm = arch_is_arm(img->arch);
    u16 mn_id[INSN_PAT_MAX_SEQ] = {};
    if (!is_arm) {
        for (u32 k = 0; k < pat->seq_len; ++k) {
            mn_id[k] = resolve_mnemonic_filter(pat, k);
            if (mn_id[k] == 0xFFFF) return true;    // unknown literal mnemonic: no instruction can match
        }
    }
    const u32 first = an_insn_lower_bound(a, search_start(o));
    const u32 end = o->to == RVA_NONE ? a->insn_count : an_insn_lower_bound(a, o->to);
    if (first >= end) return true;
    const u32 total = end - first;
    const u32 rb = ram_budget_search_threads();
    const u32 threads = job_threads(rb < 16 ? rb : 16);
    constexpr u32 BLOCK = 16384;
    if (threads > 1 && total >= BLOCK * 2) {
        const u32 nblocks = (total + BLOCK - 1) / BLOCK;
        Vec<SearchHit>* parts = (Vec<SearchHit>*)calloc(nblocks, sizeof(Vec<SearchHit>));
        if (parts) {
            const u32 need = sink.max < 0xFFFFFFFFu ? sink.max + 1 : 0xFFFFFFFFu;
            std::atomic<u32> cut{ nblocks };
            job_for(nblocks, 1, threads, [&](u32 lo_b, u32 hi_b) {
                PatFmt pf;
                init_pat_fmt(&pf);
                PatFmt* saved = t_fmt;
                t_fmt = &pf;
                ZydisDecoder dec;
                if (!is_arm) zyd_decoder(&dec, img->arch);
                ScopeCache sc = {};
                for (u32 bk = lo_b; bk < hi_b; ++bk) {
                    if (bk >= cut.load(std::memory_order_relaxed)) break;
                    const u32 ilo = first + bk * BLOCK;
                    const u32 ihi = end - ilo < BLOCK ? end : ilo + BLOCK;
                    Vec<SearchHit>& dst = parts[bk];
                    for (u32 i = ilo; i < ihi; ++i) {
                        if ((i & 511) == 0 && bk >= cut.load(std::memory_order_relaxed)) break;
                        const Insn& f0 = a->insns[i];
                        if (mn_id[0] && f0.mnemonic != mn_id[0]) continue;
                        if (!scope_ok_cached(img, o->scope, f0.rva, &sc)) continue;
                        u32 len = 0;
                        if (match_seq_at(a, pat, mn_id, i, &dec, &pf, &len)) {
                            vec_push(&dst, SearchHit{ f0.rva, len, 0, HIT_INSN });
                            if (dst.count >= need) {
                                u32 cur = cut.load(std::memory_order_relaxed);
                                while (bk + 1 < cur && !cut.compare_exchange_weak(cur, bk + 1, std::memory_order_relaxed)) {}
                                break;
                            }
                        }
                    }
                }
                t_fmt = saved;
            });
            for (u32 bk = 0; bk < nblocks && !sink.full; ++bk)
                for (u32 k = 0; k < parts[bk].count; ++k) {
                    const SearchHit& h = parts[bk].data[k];
                    if (!sink_add(&sink, h.rva, h.len, h.aux, h.kind, h.rva)) break;
                }
            for (u32 bk = 0; bk < nblocks; ++bk) vec_free(&parts[bk]);
            free(parts);
            return true;
        }
    }
    PatFmt pf;
    init_pat_fmt(&pf);
    PatFmt* saved = t_fmt;
    t_fmt = &pf;
    ZydisDecoder dec;
    if (!is_arm) zyd_decoder(&dec, img->arch);
    ScopeCache sc = {};
    for (u32 i = first; i < end && !sink.full; ++i) {
        const Insn& f0 = a->insns[i];
        if (mn_id[0] && f0.mnemonic != mn_id[0]) continue;
        if (!scope_ok_cached(img, o->scope, f0.rva, &sc)) continue;
        u32 len = 0;
        if (match_seq_at(a, pat, mn_id, i, &dec, &pf, &len)) sink_add(&sink, f0.rva, len, 0, HIT_INSN, f0.rva);
    }
    t_fmt = saved;
    return true;
}

// ---- names ----

bool search_names(NameIndex* x, const char* query, const SearchOpts* o, SearchResult* r) {
    HitSink sink = sink_begin(r, o);
    if (o->cursor >= x->entries.count) return true;
    const u64 want64 = (u64)o->cursor + (u64)sink.max;
    const u32 want = want64 > x->entries.count ? x->entries.count : (u32)want64;
    u32* idx = (u32*)malloc((size_t)want * sizeof(u32));
    if (!idx) return false;
    const u32 total = names_match(x, query, idx, want);
    const u32 got = total < want ? total : want;
    for (u32 i = o->cursor; i < got; ++i) {
        const NameEntry& e = x->entries.data[idx[i]];
        if (e.rva < o->from || e.rva >= o->to) continue;
        sink_add(&sink, e.rva, 0, idx[i], HIT_NAME, i);
    }
    r->next = total > want ? want : 0xFFFFFFFFu;
    free(idx);
    return true;
}
