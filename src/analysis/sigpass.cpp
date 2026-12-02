// Library signatures as an analysis pass (DESIGN.md §6.13): after each discovery round's CFG, every function start
// without a name of its own is matched against the signature sets; matches name the function (name_functions) and
// noreturn library functions (exit, abort, ...) join the noreturn set before the next round.
#include "analysis/aot.h"
#include "analysis/internal.h"
#include "core/jobs.h"
#include "core/sort.h"
#include <stdlib.h>

void prepare_signatures(Builder* b) {
    b->sig_count = 0;
    const AnalysisOptions* o = b->opts;
    const u8 family = sig_family_of(b->img->format);
    if (family == SIGF_NONE || (b->img->arch != ARCH_X86 && b->img->arch != ARCH_X64)) return;
    if (!o->no_default_sigs) b->sig_count = sig_default_sets(b->img->arch, family, b->sigs, ARRAY_COUNT(b->sigs));
    for (u32 i = 0; i < o->sig_file_count && b->sig_count < ARRAY_COUNT(b->sigs); ++i) {
        char err[300];
        const SigSet* s = o->sig_files[i] ? sig_cache_open(o->sig_files[i], err, sizeof(err)) : nullptr;
        if (!s || s->hdr->arch != b->img->arch || s->hdr->family != family) continue;
        bool dup = false;
        for (u32 k = 0; k < b->sig_count; ++k) dup |= b->sigs[k] == s;
        if (!dup) b->sigs[b->sig_count++] = s;
    }
    if (!o->no_default_sigs) aot_add_signature_sets(b);     // NativeAOT runtime helpers (aot.h)
}

const SigHit* sig_hit_at(const Builder* b, Rva rva) {
    u32 lo = 0, hi = b->sig_hits.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->sig_hits.data[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < b->sig_hits.count && b->sig_hits.data[lo].rva == rva ? &b->sig_hits.data[lo] : nullptr;
}

// A file / debug-info name at the function start: signatures never replace it.
static bool has_own_name(const Program* p, Rva rva) {
    for (const Symbol* s = program_symbol_at(p, rva); s && s < p->syms + p->sym_count && s->rva == rva; ++s)
        if (s->kind == SYM_EXPORT || s->kind == SYM_FILE || s->kind == SYM_PDB || s->kind == SYM_DEBUG) return true;
    return false;
}

// Names for comparing signature refs: program symbols (imports through their slots), then this round's matches.
static const char* name_at(void* user, Rva rva) {
    const Builder* b = (const Builder*)user;
    if (const Symbol* s = program_symbol_at(b->prog, rva)) return s->display;
    if (const SigHit* h = sig_hit_at(b, rva)) return h->display;
    return nullptr;
}

static const SigTry* find_try(const Vec<SigTry>& v, Rva rva) {
    u32 lo = 0, hi = v.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (v.data[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < v.count && v.data[lo].rva == rva ? &v.data[lo] : nullptr;
}

namespace {
struct SigWork {
    const Builder* b;
    const Vec<SigTry>* prev;
    SigTry* out;
    u8* valid;
    u32 lo, hi;
};
}  // namespace

static void sig_worker(void* arg) {
    SigWork* w = (SigWork*)arg;
    const Builder* b = w->b;
    const Vec<SigTry>& prev = *w->prev;
    for (u32 f = w->lo; f < w->hi; ++f) {
        const Func& fn = b->funcs.data[f];
        if (has_own_name(b->prog, fn.start) || is_user_deleted(b, fn.start)) continue;
        SigHit h;
        bool ambiguous = false, hit;
        const SigTry* t = find_try(prev, fn.start);
        if (t && t->end == fn.end) {
            hit = t->hit;
            h = t->h;
            ambiguous = t->ambiguous;
        } else {
            hit = sig_match(b->sigs, b->sig_count, b->img, fn.start, fn.end, nullptr, (void*)b, &h, &ambiguous);
        }
        w->out[f] = SigTry{ fn.start, fn.end, hit, ambiguous, hit ? h : SigHit{} };
        w->valid[f] = 1;
    }
}

void match_signatures(Builder* b) {
    if (!b->sig_count) return;
    // Most functions are unchanged from the previous round: reuse those lookups (the bodies are the same bytes).
    Vec<SigTry> prev = b->sig_tries;
    b->sig_tries = {};
    b->sig_hits.count = 0;
    const u32 nf = b->funcs.count;
    // Two passes: bodies shared by several library functions are told apart by what they reference, which is often
    // a function only the first pass names.
    Vec<u32> retry = {};
    const u32 nt = nf >= 256 ? job_threads(8) : 1;
    if (nt > 1) {
        SigTry* out = (SigTry*)malloc((size_t)nf * sizeof(SigTry));
        u8* valid = (u8*)calloc(nf, 1);
        if (out && valid) {
            SigWork work[8];
            Job jobs[8];
            const u32 chunk = (nf + nt - 1) / nt;
            u32 launched = 0;
            for (u32 t = 0; t < nt; ++t) {
                const u32 lo = t * chunk;
                const u32 hi = lo + chunk < nf ? lo + chunk : nf;
                if (lo >= hi) break;
                work[launched] = SigWork{ b, &prev, out, valid, lo, hi };
                ++launched;
            }
            for (u32 t = 1; t < launched; ++t) job_start(&jobs[t], sig_worker, &work[t]);
            if (launched) sig_worker(&work[0]);
            for (u32 t = 1; t < launched; ++t) job_wait(&jobs[t]);
            vec_reserve(&b->sig_tries, nf);
            for (u32 f = 0; f < nf; ++f) {
                if (!valid[f]) continue;
                const SigTry& st = out[f];
                vec_push(&b->sig_tries, st);
                if (st.hit) vec_push(&b->sig_hits, st.h);
                else if (st.ambiguous) vec_push(&retry, f);
            }
            free(out);
            free(valid);
        } else {
            free(out);
            free(valid);
            goto serial;
        }
    } else {
    serial:
        for (u32 f = 0; f < nf; ++f) {
            const Func& fn = b->funcs.data[f];
            if (has_own_name(b->prog, fn.start) || is_user_deleted(b, fn.start)) continue;
            SigHit h;
            bool ambiguous = false, hit;
            const SigTry* t = find_try(prev, fn.start);
            if (t && t->end == fn.end) {
                hit = t->hit;
                h = t->h;
                ambiguous = t->ambiguous;
            } else {
                hit = sig_match(b->sigs, b->sig_count, b->img, fn.start, fn.end, nullptr, b, &h, &ambiguous);
            }
            vec_push(&b->sig_tries, SigTry{ fn.start, fn.end, hit, ambiguous, hit ? h : SigHit{} });
            if (hit) vec_push(&b->sig_hits, h);                     // funcs are sorted: hits stay sorted
            else if (ambiguous) vec_push(&retry, f);
        }
    }
    vec_free(&prev);
    if (retry.count) {
        Vec<SigHit> late = {};
        for (u32 i = 0; i < retry.count; ++i) {
            const Func& fn = b->funcs.data[retry.data[i]];
            SigHit h;
            if (sig_match(b->sigs, b->sig_count, b->img, fn.start, fn.end, name_at, b, &h)) vec_push(&late, h);
        }
        for (u32 i = 0; i < late.count; ++i) vec_push(&b->sig_hits, late.data[i]);
        SigHit* tmp = (SigHit*)malloc((size_t)(b->sig_hits.count ? b->sig_hits.count : 1) * sizeof(SigHit));
        if (tmp) radix_sort(b->sig_hits.data, tmp, b->sig_hits.count, [](const SigHit& h) { return h.rva; });
        free(tmp);
        vec_free(&late);
    }
    vec_free(&retry);
    // Library functions known not to return (exit can't be proven noreturn from its code: common_exit also serves
    // _cexit): flag them here, the noreturn set picks them up for the next round.
    u32 h = 0;
    for (u32 f = 0; f < b->funcs.count && h < b->sig_hits.count; ++f) {
        while (h < b->sig_hits.count && b->sig_hits.data[h].rva < b->funcs.data[f].start) ++h;
        if (h < b->sig_hits.count && b->sig_hits.data[h].rva == b->funcs.data[f].start &&
            (b->sig_hits.data[h].flags & SF_NORETURN))
            b->funcs.data[f].flags |= FN_NORETURN;
    }
}
