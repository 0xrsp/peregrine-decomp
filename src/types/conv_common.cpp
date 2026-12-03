// Shared by the PDB and DWARF converters: records defined by the ABI rules and checked against the recorded layout.
#include "types/convert.h"
#include "types/internal.h"
#include "core/sort.h"
#include <stdlib.h>
#include <string.h>

void tt_define_checked(TypeTable* t, u32 id, const Member* given, u32 n, u32 size, TypeConvStats* st) {
    ++st->records;
    if (!types_define_record(t, id, given, n, 0, 0, 0)) return;
    const Type* ty = type_get(t, id);
    bool same = ty->size == size;
    const Member* cm = type_members(t, ty);
    for (u32 i = 0; i < n && same; ++i)
        same = (u64)cm[i].offset * 8 + cm[i].bit_offset == (u64)given[i].offset * 8 + given[i].bit_offset;
    if (same) return;
    // Keep what the compiler recorded. Alignment: the largest member alignment that still divides the size.
    u32 align = 1;
    for (u32 i = 0; i < n; ++i) {
        const u32 a = type_align(t, given[i].type);
        if (a > align) align = a;
    }
    while (align > 1 && size % align) align >>= 1;
    types_define_record_explicit(t, id, given, n, size, align);
    ++st->explicit_layouts;
}

void tt_sort_typed(Vec<DebugTyped>* v) {
    if (v->count < 2) return;
    DebugTyped* tmp = (DebugTyped*)malloc((size_t)v->count * sizeof(DebugTyped));
    if (!tmp) return;
    radix_sort(v->data, tmp, v->count, [](const DebugTyped& x) { return x.rva; });
    free(tmp);
    u32 k = 0;
    for (u32 i = 0; i < v->count; ++i)
        if (!k || v->data[k - 1].rva != v->data[i].rva) v->data[k++] = v->data[i];
    v->count = k;
}

void debug_typed_sort(Vec<DebugTyped>* v) { tt_sort_typed(v); }

void debug_types_free(DebugTypes* dt) {
    vec_free(&dt->funcs);
    vec_free(&dt->data);
    *dt = {};
}

const DebugTyped* debug_typed_at(const Vec<DebugTyped>* v, Rva rva) {
    u32 lo = 0, hi = v->count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (v->data[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < v->count && v->data[lo].rva == rva ? &v->data[lo] : nullptr;
}
