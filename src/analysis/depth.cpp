// Shared plumbing of the analysis-depth passes: builder state cleanup, label sorting and the read-only queries
// over the published tables (depth.h).
#include "analysis/internal.h"
#include "core/sort.h"

void depth_free(DepthState* d) {
    vec_free(&d->ind_jumps);
    vec_free(&d->switches);
    vec_free(&d->sw_refs);
    vec_free(&d->sw_recent);
    vec_free(&d->sw_jumped);
    vec_free(&d->links);
    vec_free(&d->not_funcs);
    vec_free(&d->eh_sites);
    vec_free(&d->seh_refs);
    vec_free(&d->cxx_refs);
    vec_free(&d->eh_pushes);
    vec_free(&d->eh_funcs);
    vec_free(&d->eh_scopes);
    vec_free(&d->eh_tries);
    vec_free(&d->eh_catches);
    vec_free(&d->eh_unwinds);
    vec_free(&d->eh_ips);
    vec_free(&d->eh_funclets);
    vec_free(&d->eh_sites_it);
    itanium_eh_free(d);
    vec_free(&d->classes);
    vec_free(&d->bases);
    vec_free(&d->vtables);
    vec_free(&d->vslots);
    vec_free(&d->frames);
    vec_free(&d->slots);
    vec_free(&d->labels);
}

bool is_not_func(const Builder* b, Rva rva) {
    const Vec<Rva>& v = b->d.not_funcs;
    u32 lo = 0, hi = v.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (v.data[mid] < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < v.count && v.data[lo] == rva;
}

// Sorted by rva; the first label at an address wins.
void sort_labels(Builder* b) {
    Vec<MetaLabel>* v = &b->d.labels;
    if (v->count > 1) {
        MetaLabel* tmp = (MetaLabel*)malloc((size_t)v->count * sizeof(MetaLabel));
        if (tmp) radix_sort(v->data, tmp, v->count, [](const MetaLabel& l) { return l.rva; });
        free(tmp);
    }
    u32 n = 0;
    for (u32 i = 0; i < v->count; ++i)
        if (!n || v->data[n - 1].rva != v->data[i].rva) v->data[n++] = v->data[i];
    v->count = n;
}

// ---- queries ----

const SwitchTable* an_switch_at(const Analysis* a, Rva jmp) {
    u32 lo = 0, hi = a->switch_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->switches[mid].jmp < jmp) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->switch_count && a->switches[lo].jmp == jmp ? &a->switches[lo] : nullptr;
}

const char* an_label_at(const Analysis* a, Rva rva) {
    u32 lo = 0, hi = a->label_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->labels[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->label_count && a->labels[lo].rva == rva ? a->labels[lo].name : nullptr;
}

const Frame* an_frame_of(const Analysis* a, u32 func) {
    return a->frames.frames && func < a->func_count ? &a->frames.frames[func] : nullptr;
}

const EhFunc* an_eh_of(const Analysis* a, Rva func_start) {
    u32 lo = 0, hi = a->eh.func_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->eh.funcs[mid].func < func_start) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->eh.func_count && a->eh.funcs[lo].func == func_start ? &a->eh.funcs[lo] : nullptr;
}

const EhFunclet* an_funclet_at(const Analysis* a, Rva start) {
    u32 lo = 0, hi = a->eh.funclet_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->eh.funclets[mid].start < start) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->eh.funclet_count && a->eh.funclets[lo].start == start ? &a->eh.funclets[lo] : nullptr;
}

const Vtable* an_vtable_at(const Analysis* a, Rva rva) {
    u32 lo = 0, hi = a->rtti.vtable_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->rtti.vtables[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->rtti.vtable_count && a->rtti.vtables[lo].rva == rva ? &a->rtti.vtables[lo] : nullptr;
}
