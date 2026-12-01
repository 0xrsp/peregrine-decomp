// lld-link /MAP reader: "Publics by Value" and "Static symbols" lines look like
//   " 0001:00000010       main                       0000000140001010     t-fa9a8b.obj"
#include "test.h"
#include "core/vec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool map_load(MapFile* m, const char* path) {
    *m = {};
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    Vec<MapSym> syms = {};
    Vec<char> names = {};
    char line[4096], name[2048];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long base = 0;
        if (sscanf(line, " Preferred load address is %llx", &base) == 1) { m->base = base; continue; }
        unsigned sec = 0, off = 0;
        unsigned long long va = 0;
        if (sscanf(line, " %x:%x %2047s %llx", &sec, &off, name, &va) != 4) continue;
        if (sec == 0 || va < m->base || !m->base) continue;     // absolute symbols, or the section table
        if (name[0] == '$') continue;                           // compiler labels ($LN9, $ehgcr_7_1, $$000000)
        MapSym* s = vec_push(&syms);
        if (!s) break;
        s->rva = (Rva)(va - m->base);
        s->name = names.count;
        for (const char* c = name; ; ++c) {
            vec_push(&names, *c);
            if (!*c) break;
        }
    }
    fclose(f);
    m->syms = syms.data;
    m->count = syms.count;
    m->names = names.data;
    return m->count > 0;
}

void map_free(MapFile* m) {
    free(m->syms);
    free(m->names);
    *m = {};
}

static bool c_name_matches(const char* sym, const char* want) {
    if (*sym == '_' && strncmp(want, "_", 1) != 0) ++sym;
    const size_t n = strlen(want);
    return !strncmp(sym, want, n) && (sym[n] == 0 || sym[n] == '@');
}

Rva map_find(const MapFile* m, const char* want) {
    const bool cpp = strchr(want, '@') != nullptr;
    for (u32 i = 0; i < m->count; ++i) {
        const char* sym = m->names + m->syms[i].name;
        if (cpp ? strstr(sym, want) != nullptr : (c_name_matches(sym, want) || !strcmp(sym, want))) return m->syms[i].rva;
    }
    return RVA_NONE;
}

const char* map_name_at(const MapFile* m, Rva rva) {
    for (u32 i = 0; i < m->count; ++i)
        if (m->syms[i].rva == rva) return m->names + m->syms[i].name;
    return nullptr;
}
