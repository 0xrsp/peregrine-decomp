#pragma once
// Type manager panel (M6): filtered list of the named types of a table, the selected type's C definition and its
// data layout (offsets, sizes, fields). Not hooked into views.cpp yet: call types_view_draw inside a window.
#include "types/types.h"

struct ImFont;

struct TypesViewState {
    char filter[128];
    char built_filter[128];         // filter the row list was built for
    u32 built_count;                // type count the row list was built for
    const TypeTable* built_table;
    Vec<u32> rows;                  // type ids shown
    u32 selected;                   // type id, 0 = none
};

void types_view_draw(const TypeTable* t, TypesViewState* st, ImFont* mono);
void types_view_free(TypesViewState* st);
