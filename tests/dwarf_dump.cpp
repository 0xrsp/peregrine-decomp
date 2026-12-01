// llvm-dwarfdump / llvm-nm text parsers for the DWARF / CFI / Go tests (ground truth).
#include "dwarf_dump.h"
#include "core/vec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

u8* slurp(const char* path, u64* size) {
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    *size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(*size + 1);
    if (d && fread(d, 1, *size, f) != *size) { free(d); d = nullptr; }
    if (d) d[*size] = 0;
    fclose(f);
    return d;
}

// Calls fn(line) for every line of a text file (CR / LF stripped, NUL-terminated in place).
template <class Fn> static bool each_line(const char* path, Fn fn) {
    u64 size;
    u8* buf = slurp(path, &size);
    if (!buf) return false;
    char* p = (char*)buf;
    char* end = p + size;
    while (p < end) {
        char* nl = (char*)memchr(p, '\n', (size_t)(end - p));
        char* e = nl ? nl : end;
        if (e > p && e[-1] == '\r') e[-1] = 0;
        *e = 0;
        fn(p);
        p = e + 1;
    }
    free(buf);
    return true;
}

// Copies the first "..." string inside s (dwarfdump escapes are kept verbatim except \\ -> \).
static void quoted(const char* s, char* out, u32 cap) {
    out[0] = 0;
    const char* q = strchr(s, '"');
    if (!q) return;
    u32 n = 0;
    for (++q; *q && *q != '"' && n + 1 < cap; ++q) {
        if (q[0] == '\\' && q[1]) ++q;
        out[n++] = *q;
    }
    out[n] = 0;
}

bool dump_info(Dump* d, const char* path) {
    Vec<DumpDie> dies = {};
    struct Open { u32 col; u32 die; };
    Open stack[512];
    u32 depth = 0;
    bool in_types = false;
    const bool ok = each_line(path, [&](char* line) {
        if (strstr(line, ".debug_types contents")) { in_types = true; return; }
        if (strstr(line, ".debug_info contents")) { in_types = false; return; }
        if (strstr(line, "Compile Unit:") || strstr(line, "Type Unit:") || strstr(line, "Skeleton Unit")) { depth = 0; return; }
        if (line[0] == '0' && line[1] == 'x') {
            char* colon = strchr(line, ':');
            if (!colon) return;
            const char* t = colon + 1;
            while (*t == ' ') ++t;
            const u32 col = (u32)(t - line);
            if (strncmp(t, "NULL", 4) == 0) return;
            if (strncmp(t, "DW_TAG_", 7) != 0) return;
            DumpDie* x = vec_push(&dies);
            if (!x) return;
            x->off = strtoull(line, nullptr, 16);
            x->in_types = in_types;
            u32 n = 0;
            while (t[n] && t[n] != ' ' && n + 1 < sizeof(x->tag)) { x->tag[n] = t[n]; ++n; }
            x->tag[n] = 0;
            while (depth && stack[depth - 1].col >= col) --depth;
            x->parent = depth ? stack[depth - 1].die : ~0u;
            if (depth < 512) stack[depth++] = { col, dies.count - 1 };
            return;
        }
        const char* a = line;
        while (*a == ' ') ++a;
        if (strncmp(a, "DW_AT_", 6) != 0 || !dies.count) return;
        DumpDie* x = &dies.data[dies.count - 1];
        const char* val = strchr(a, '(');
        if (!val) return;
        if (strncmp(a, "DW_AT_name\t", 11) == 0) quoted(val, x->name, sizeof(x->name));
        else if (strncmp(a, "DW_AT_linkage_name\t", 19) == 0) quoted(val, x->linkage, sizeof(x->linkage));
        else if ((strncmp(a, "DW_AT_abstract_origin\t", 22) == 0 || strncmp(a, "DW_AT_specification\t", 20) == 0) && !x->name[0])
            quoted(val, x->name, sizeof(x->name));
        else if (strncmp(val, "(0x", 3) != 0) return;     // unresolved (e.g. addrx in a lone .dwo)
        else if (strncmp(a, "DW_AT_low_pc\t", 13) == 0) { x->low = strtoull(val + 1, nullptr, 16); x->has_low = true; }
        else if (strncmp(a, "DW_AT_high_pc\t", 14) == 0) { x->high = strtoull(val + 1, nullptr, 16); x->has_high = true; }
    });
    d->dies = dies.data;
    d->die_count = dies.count;
    return ok;
}

bool dump_lines(Dump* d, const char* path) {
    Vec<DumpRow> rows = {};
    const bool ok = each_line(path, [&](char* line) {
        if (line[0] != '0' || line[1] != 'x') return;
        DumpRow r = {};
        char* p;
        r.addr = strtoull(line, &p, 16);
        r.line = (u32)strtoul(p, &p, 10);
        r.col = (u32)strtoul(p, &p, 10);
        r.end_seq = strstr(p, "end_sequence") != nullptr;
        vec_push(&rows, r);
    });
    d->rows = rows.data;
    d->row_count = rows.count;
    return ok;
}

bool dump_frames(Dump* d, const char* path) {
    Vec<DumpFde> fdes = {};
    Vec<DumpCfa> cfas = {};
    bool eh = false, in_fde = false;
    const bool ok = each_line(path, [&](char* line) {
        if (strstr(line, ".eh_frame contents")) { eh = true; return; }
        if (strstr(line, ".debug_frame contents")) { eh = false; return; }
        if (strstr(line, " CIE")) { in_fde = false; return; }
        const char* pc = strstr(line, " FDE cie=");
        if (pc && (pc = strstr(pc, "pc=")) != nullptr) {
            DumpFde f = {};
            char* p;
            f.lo = strtoull(pc + 3, &p, 16);
            if (p[0] == '.' && p[1] == '.' && p[2] == '.') f.hi = strtoull(p + 3, nullptr, 16);
            f.eh = eh;
            vec_push(&fdes, f);
            in_fde = true;
            return;
        }
        const char* a = line;
        while (*a == ' ') ++a;
        if (!in_fde || a == line || a[0] != '0' || a[1] != 'x') return;
        const char* cfa = strstr(a, ": CFA=");
        if (!cfa) return;
        DumpCfa c = {};
        c.addr = strtoull(a, nullptr, 16);
        c.eh = eh;
        const char* r = cfa + 6;
        u32 n = 0;
        while (r[n] && r[n] != '+' && r[n] != '-' && r[n] != ':' && n + 1 < sizeof(c.reg)) { c.reg[n] = r[n]; ++n; }
        c.reg[n] = 0;
        c.off = (r[n] == '+' || r[n] == '-') ? strtoll(r + n, nullptr, 10) : 0;
        vec_push(&cfas, c);
    });
    d->fdes = fdes.data;
    d->fde_count = fdes.count;
    d->cfas = cfas.data;
    d->cfa_count = cfas.count;
    return ok;
}

bool dump_nm(Dump* d, const char* path) {
    Vec<DumpSym> syms = {};
    const bool ok = each_line(path, [&](char* line) {
        char* p;
        if (line[0] == ' ') return;                     // undefined symbols have no address
        DumpSym s = {};
        s.addr = strtoull(line, &p, 16);
        if (p == line || p[0] != ' ' || !p[1] || p[2] != ' ') return;
        s.type = p[1];
        snprintf(s.name, sizeof(s.name), "%s", p + 3);
        vec_push(&syms, s);
    });
    d->syms = syms.data;
    d->sym_count = syms.count;
    return ok;
}

const DumpSym* dump_sym(const Dump* d, const char* name) {
    for (u32 i = 0; i < d->sym_count; ++i)
        if (strcmp(d->syms[i].name, name) == 0) return &d->syms[i];
    return nullptr;
}

void dump_free(Dump* d) {
    free(d->dies);
    free(d->rows);
    free(d->fdes);
    free(d->cfas);
    free(d->syms);
    *d = {};
}
