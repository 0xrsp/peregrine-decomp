// Instruction searches: scalar operand values and text patterns over the analysed instructions; name search.
#include "arch/zyd.h"
#include "core/jobs.h"
#include "core/ram_budget.h"
#include "search/internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
constexpr u32 PAR_THRESHOLD = 32768;
constexpr u32 PAR_BLOCK = 8192;
constexpr u32 MAX_SEARCH_WORKERS = 16;

struct ScalarJobArg {
    const Analysis* a;
    const ScalarQuery* q;
    const SearchOpts* o;
    u32 lo;
    u32 hi;
    u32 need;
    Vec<SearchHit>* out;
};
}  // namespace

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

static bool scalar_match_insn(const Image* img, const ZydisDecoder* dec, ZydisDecodedInstruction* in,
                              ZydisDecodedOperand* ops, const ScalarQuery* q, const SearchOpts* o,
                              const Insn& ins, u32* out_op) {
    if (ins.flow == FLOW_INVALID || !search_scope_ok(img, ins.rva, o->scope)) return false;
    const u32 avail = img->mem_size - ins.rva;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(dec, img->mem + ins.rva, avail < 15 ? avail : 15, in, ops))) return false;
    const u64 va = img->base + ins.rva;
    for (u32 k = 0; k < in->operand_count_visible; ++k) {
        const ZydisDecodedOperand& op = ops[k];
        bool hit = false;
        if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            if (op.imm.is_relative) {
                ZyanU64 t;
                hit = (q->what & SCALAR_ADDR) && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(in, &op, va, &t)) && in_range(q, t);
            } else {
                hit = (q->what & SCALAR_IMM) && imm_matches(q, op.imm.value.u, op.size ? op.size : in->operand_width);
            }
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.disp.has_displacement) {
            const bool riprel = op.mem.base == ZYDIS_REGISTER_RIP || op.mem.base == ZYDIS_REGISTER_EIP;
            const bool absolute = op.mem.base == ZYDIS_REGISTER_NONE && op.mem.index == ZYDIS_REGISTER_NONE;
            if (riprel || absolute) {
                ZyanU64 t;
                hit = (q->what & SCALAR_ADDR) && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(in, &op, va, &t)) && in_range(q, t);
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

static void scalar_worker(void* p) {
    ScalarJobArg* w = (ScalarJobArg*)p;
    const Analysis* a = w->a;
    const Image* img = &a->prog->img;
    ZydisDecoder dec;
    zyd_decoder(&dec, img->arch);
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    for (u32 i = w->lo; i < w->hi && w->out->count < w->need; ++i) {
        const Insn& ins = a->insns[i];
        if (ins.rva >= w->o->to || ins.rva >= img->mem_size) break;
        u32 op_idx = 0;
        if (scalar_match_insn(img, &dec, &in, ops, w->q, w->o, ins, &op_idx))
            vec_push(w->out, SearchHit{ ins.rva, ins.len, op_idx, HIT_SCALAR });
    }
}

bool search_scalar(const Analysis* a, const ScalarQuery* q, const SearchOpts* o, SearchResult* r) {
    HitSink sink = sink_begin(r, o);
    const Image* img = &a->prog->img;
    const u32 start_idx = an_insn_lower_bound(a, search_start(o));
    const u32 end_idx = an_insn_lower_bound(a, o->to);
    const u32 rem = end_idx > start_idx ? end_idx - start_idx : 0;
    const u32 threads = ram_budget_search_threads();
    const u32 nw = threads < MAX_SEARCH_WORKERS ? threads : MAX_SEARCH_WORKERS;
    if (rem >= PAR_THRESHOLD && nw > 1) {
        Vec<SearchHit> local[MAX_SEARCH_WORKERS] = {};
        ScalarJobArg args[MAX_SEARCH_WORKERS];
        Job jobs[MAX_SEARCH_WORKERS];
        u32 cur = start_idx;
        while (cur < end_idx && !sink.full) {
            const u32 left = sink.max > r->hits.count ? sink.max - r->hits.count : 0;
            const u32 need = left < 0xFFFFFFFFu ? left + 1 : 0xFFFFFFFFu;
            u32 chunks = 0;
            while (chunks < nw && cur < end_idx) {
                const u32 lo = cur;
                const u32 hi = end_idx - cur < PAR_BLOCK ? end_idx : cur + PAR_BLOCK;
                cur = hi;
                local[chunks].count = 0;
                args[chunks] = { a, q, o, lo, hi, need, &local[chunks] };
                ++chunks;
            }
            for (u32 w = 1; w < chunks; ++w) job_start(&jobs[w], scalar_worker, &args[w]);
            scalar_worker(&args[0]);
            for (u32 w = 1; w < chunks; ++w) job_wait(&jobs[w]);
            for (u32 w = 0; w < chunks && !sink.full; ++w) {
                for (u32 k = 0; k < local[w].count && !sink.full; ++k) {
                    const SearchHit& h = local[w].data[k];
                    sink_add(&sink, h.rva, h.len, h.aux, h.kind, h.rva);
                }
            }
        }
        for (u32 w = 0; w < nw; ++w) vec_free(&local[w]);
        return true;
    }
    ZydisDecoder dec;
    zyd_decoder(&dec, img->arch);
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    for (u32 i = start_idx; i < end_idx && !sink.full; ++i) {
        const Insn& ins = a->insns[i];
        if (ins.rva >= o->to || ins.rva >= img->mem_size) break;
        u32 op_idx = 0;
        if (scalar_match_insn(img, &dec, &in, ops, q, o, ins, &op_idx))
            sink_add(&sink, ins.rva, ins.len, op_idx, HIT_SCALAR, ins.rva);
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
        const u32 cnt = tokenize(s, (u32)(s - p->text), p->tok_off + tok, p->tok_len + tok, INSN_PAT_MAX_TOKENS - tok);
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

static bool match_from(const TokSeq& p, u32 pi, const TokSeq& t, u32 ti, u32 depth) {
    if (depth > 64) return false;
    if (pi == p.count) return ti == t.count;
    if (tok_is(p, pi, "*")) {
        for (u32 k = ti; k <= t.count; ++k)
            if (match_from(p, pi + 1, t, k, depth + 1)) return true;
        return false;
    }
    if (ti >= t.count) return false;
    if (tok_is(p, pi, "?")) {
        u32 end = ti;
        if (tok_is(t, ti, "[")) {
            while (end < t.count && !tok_is(t, end, "]")) ++end;
            if (end == t.count) return false;
            ++end;
        } else if (!is_punct(t.base[t.off[ti]])) {
            end = ti + 1;
            // segment-prefixed memory: fs:[...]
            if (end + 1 < t.count && tok_is(t, end, ":") && tok_is(t, end + 1, "[")) {
                end += 1;
                while (end < t.count && !tok_is(t, end, "]")) ++end;
                if (end < t.count) ++end;
            }
        } else {
            return false;
        }
        return match_from(p, pi + 1, t, end, depth + 1);
    }
    const char* ps = p.base + p.off[pi];
    const char* ts = t.base + t.off[ti];
    const bool ok = is_punct(ps[0]) ? (t.len[ti] == 1 && ts[0] == ps[0]) : !is_punct(ts[0]) && glob(ps, p.len[pi], ts, t.len[ti]);
    return ok && match_from(p, pi + 1, t, ti + 1, depth + 1);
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
    return match_from(pat, 0, t, 0, 0);
}

// Private formatter: rip-relative memory stays relative ([rip+0x10]), branch targets print as analysis names.
namespace {
struct PatFmt {
    ZydisFormatter fmt;
    ZydisFormatterFunc print_abs;
};
struct PatJobArg {
    const Analysis* a;
    const InsnPattern* pat;
    const SearchOpts* o;
    const char* mn;
    u32 lo;
    u32 hi;
    u32 need;
    Vec<SearchHit>* out;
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

static void pat_worker(void* p) {
    PatJobArg* w = (PatJobArg*)p;
    const Analysis* a = w->a;
    const Image* img = &a->prog->img;
    const InsnPattern* pat = w->pat;
    const SearchOpts* o = w->o;
    const char* mn = w->mn;
    PatFmt pf;
    ZydisFormatterInit(&pf.fmt, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisFormatterSetProperty(&pf.fmt, ZYDIS_FORMATTER_PROP_FORCE_RELATIVE_RIPREL, ZYAN_TRUE);
    ZydisFormatterSetProperty(&pf.fmt, ZYDIS_FORMATTER_PROP_FORCE_SIZE, ZYAN_TRUE);    // "qword ptr" patterns can match
    pf.print_abs = (ZydisFormatterFunc)&print_abs;
    ZydisFormatterSetHook(&pf.fmt, ZYDIS_FORMATTER_FUNC_PRINT_ADDRESS_ABS, (const void**)&pf.print_abs);
    PatFmt* saved = t_fmt;
    t_fmt = &pf;
    ZydisDecoder dec;
    zyd_decoder(&dec, img->arch);
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    char text[256];
    auto format = [&](const Insn& ins) -> bool {
        if (ins.flow == FLOW_INVALID || ins.rva >= img->mem_size) return false;
        const u32 avail = img->mem_size - ins.rva;
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, img->mem + ins.rva, avail < 15 ? avail : 15, &in, ops))) return false;
        return ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&pf.fmt, &in, ops, in.operand_count_visible, text,
                                                            sizeof(text), img->base + ins.rva, (void*)a));
    };
    for (u32 i = w->lo; i < w->hi && w->out->count < w->need; ++i) {
        const Insn& first = a->insns[i];
        if (first.rva >= o->to) break;
        if (mn[0] && strcmp(x86_mnemonic_name(first.mnemonic), mn)) continue;
        if (!search_scope_ok(img, first.rva, o->scope)) continue;
        u32 k = 0, len = 0;
        for (; k < pat->seq_len && i + k < a->insn_count; ++k) {
            const Insn& ins = a->insns[i + k];
            if (k && ins.rva != a->insns[i + k - 1].rva + a->insns[i + k - 1].len) break;    // not contiguous
            if (!format(ins) || !insn_pattern_match(pat, k, text)) break;
            len += ins.len;
        }
        if (k == pat->seq_len) vec_push(w->out, SearchHit{ first.rva, len, 0, HIT_INSN });
    }
    t_fmt = saved;
}

bool search_insn_pattern(const Analysis* a, const InsnPattern* pat, const SearchOpts* o, SearchResult* r) {
    HitSink sink = sink_begin(r, o);
    const Image* img = &a->prog->img;
    // Literal first mnemonic (no glob, not a prefix): skip other instructions without formatting them.
    char mn[32] = "";
    {
        const char* t = pat->text + pat->tok_off[pat->seq_first[0]];
        const u32 n = pat->tok_len[pat->seq_first[0]];
        static const char* const prefixes[] = { "lock", "rep", "repe", "repz", "repne", "repnz", "bnd", "notrack",
                                                "xacquire", "xrelease" };
        bool literal = n < sizeof(mn) && !memchr(t, '*', n) && !memchr(t, '?', n) && !is_punct(t[0]);
        for (u32 k = 0; k < ARRAY_COUNT(prefixes) && literal; ++k)
            literal = !(strlen(prefixes[k]) == n && !memcmp(prefixes[k], t, n));
        if (literal) { memcpy(mn, t, n); mn[n] = 0; }
    }
    const u32 start_idx = an_insn_lower_bound(a, search_start(o));
    const u32 end_idx = an_insn_lower_bound(a, o->to);
    const u32 rem = end_idx > start_idx ? end_idx - start_idx : 0;
    const u32 threads = ram_budget_search_threads();
    const u32 nw = threads < MAX_SEARCH_WORKERS ? threads : MAX_SEARCH_WORKERS;
    if (rem >= PAR_THRESHOLD && nw > 1) {
        Vec<SearchHit> local[MAX_SEARCH_WORKERS] = {};
        PatJobArg args[MAX_SEARCH_WORKERS];
        Job jobs[MAX_SEARCH_WORKERS];
        u32 cur = start_idx;
        while (cur < end_idx && !sink.full) {
            const u32 left = sink.max > r->hits.count ? sink.max - r->hits.count : 0;
            const u32 need = left < 0xFFFFFFFFu ? left + 1 : 0xFFFFFFFFu;
            u32 chunks = 0;
            while (chunks < nw && cur < end_idx) {
                const u32 lo = cur;
                const u32 hi = end_idx - cur < PAR_BLOCK ? end_idx : cur + PAR_BLOCK;
                cur = hi;
                local[chunks].count = 0;
                args[chunks] = { a, pat, o, mn, lo, hi, need, &local[chunks] };
                ++chunks;
            }
            for (u32 w = 1; w < chunks; ++w) job_start(&jobs[w], pat_worker, &args[w]);
            pat_worker(&args[0]);
            for (u32 w = 1; w < chunks; ++w) job_wait(&jobs[w]);
            for (u32 w = 0; w < chunks && !sink.full; ++w) {
                for (u32 k = 0; k < local[w].count && !sink.full; ++k) {
                    const SearchHit& h = local[w].data[k];
                    sink_add(&sink, h.rva, h.len, h.aux, h.kind, h.rva);
                }
            }
        }
        for (u32 w = 0; w < nw; ++w) vec_free(&local[w]);
        return true;
    }
    PatFmt pf;
    ZydisFormatterInit(&pf.fmt, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisFormatterSetProperty(&pf.fmt, ZYDIS_FORMATTER_PROP_FORCE_RELATIVE_RIPREL, ZYAN_TRUE);
    ZydisFormatterSetProperty(&pf.fmt, ZYDIS_FORMATTER_PROP_FORCE_SIZE, ZYAN_TRUE);    // "qword ptr" patterns can match
    pf.print_abs = (ZydisFormatterFunc)&print_abs;
    ZydisFormatterSetHook(&pf.fmt, ZYDIS_FORMATTER_FUNC_PRINT_ADDRESS_ABS, (const void**)&pf.print_abs);
    PatFmt* saved = t_fmt;
    t_fmt = &pf;
    ZydisDecoder dec;
    zyd_decoder(&dec, img->arch);
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    char text[256];
    auto format = [&](const Insn& ins) -> bool {
        if (ins.flow == FLOW_INVALID || ins.rva >= img->mem_size) return false;
        const u32 avail = img->mem_size - ins.rva;
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, img->mem + ins.rva, avail < 15 ? avail : 15, &in, ops))) return false;
        return ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&pf.fmt, &in, ops, in.operand_count_visible, text,
                                                            sizeof(text), img->base + ins.rva, (void*)a));
    };
    for (u32 i = start_idx; i < end_idx && !sink.full; ++i) {
        const Insn& first = a->insns[i];
        if (first.rva >= o->to) break;
        if (mn[0] && strcmp(x86_mnemonic_name(first.mnemonic), mn)) continue;
        if (!search_scope_ok(img, first.rva, o->scope)) continue;
        u32 k = 0, len = 0;
        for (; k < pat->seq_len && i + k < a->insn_count; ++k) {
            const Insn& ins = a->insns[i + k];
            if (k && ins.rva != a->insns[i + k - 1].rva + a->insns[i + k - 1].len) break;    // not contiguous
            if (!format(ins) || !insn_pattern_match(pat, k, text)) break;
            len += ins.len;
        }
        if (k == pat->seq_len) sink_add(&sink, first.rva, len, 0, HIT_INSN, first.rva);
    }
    t_fmt = saved;
    return true;
}

// ---- names ----

bool search_names(NameIndex* x, const char* query, const SearchOpts* o, SearchResult* r) {
    HitSink sink = sink_begin(r, o);
    const u32 want = o->cursor + sink.max;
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
