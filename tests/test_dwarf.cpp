// DWARF reader vs llvm-dwarfdump ground truth on the fixtures built by tests/fixtures/dwarf.cmake.
#include "test.h"
#include "dwarf_dump.h"
#include "dbg/dwarf/dwarf.h"
#include "dbg/dwarf/consts.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* const DW_FIXTURES[] = {
    "dwarf_c_x64_o2_d5.elf", "dwarf_c_x64_o0_d4.elf", "dwarf_c_x64_o0_d5_dw64.elf", "dwarf_c_x64_o1_d3.elf",
    "dwarf_c_x86_o2_d4.elf", "dwarf_c_x86_o0_d5.elf", "dwarf_c_x86_o1_d2.elf", "dwarf_cpp_x64_o2_d5.elf",
    "dwarf_cpp_x86_o0_d4.elf", "dwarf_cpp_x64_o0_d4_tu.elf", "dwarf_cpp_x64_o2_d5_tu.elf", "dwarf_c_pe64.exe",
    "dwarf_c_macho.o",
};

namespace {
struct Loaded {
    u8* file;
    u64 size;
    DwarfSections secs;
    Dwarf d;
    bool ok;
};
}  // namespace

static bool load(Loaded* l, const char* name) {
    *l = {};
    char path[512];
    l->file = slurp(fixture_path(name, path, sizeof(path)), &l->size);
    if (!l->file) return false;
    if (!dwarf_sections_from_file(&l->secs, l->file, l->size, nullptr)) return false;
    l->ok = dwarf_open(&l->d, &l->secs);
    return l->ok;
}

static void unload(Loaded* l) {
    if (l->ok) dwarf_free(&l->d);
    free(l->file);
    *l = {};
}

static bool is_type_tag(const char* t) {
    static const char* const tags[] = { "DW_TAG_base_type", "DW_TAG_pointer_type", "DW_TAG_reference_type",
        "DW_TAG_rvalue_reference_type", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type",
        "DW_TAG_atomic_type", "DW_TAG_typedef", "DW_TAG_structure_type", "DW_TAG_class_type", "DW_TAG_union_type",
        "DW_TAG_enumeration_type", "DW_TAG_array_type", "DW_TAG_subroutine_type", "DW_TAG_ptr_to_member_type",
        "DW_TAG_unspecified_type", "DW_TAG_subrange_type" };
    for (const char* x : tags)
        if (strcmp(t, x) == 0) return true;
    return false;
}

static const char* parent_tag(const Dump* dp, const DumpDie* x) {
    return x->parent == ~0u ? "" : dp->dies[x->parent].tag;
}

static u32 var_by_die(const Dwarf* d, u64 die) {
    for (u32 i = 0; i < d->var_count; ++i)
        if (d->vars[i].die == die) return i;
    return DW_NONE;
}

// Compares every DIE kind we model, by DIE offset, against the dump. `key_base` maps dump offsets to DIE keys.
static void compare_info(const Dwarf* d, const Dump* dp, const char* name, u64 key_base, bool check_pc) {
    u32 nf = 0, nv = 0, nt = 0, nm = 0, ne = 0, nd = 0, np = 0, bad_f = 0, bad_v = 0, bad_t = 0;
    for (u32 i = 0; i < dp->die_count; ++i) {
        const DumpDie* x = &dp->dies[i];
        const u64 key = key_base + (x->in_types ? DW_KEY_TYPES : 0) + x->off;
        const char* pt = parent_tag(dp, x);
        if (!strcmp(x->tag, "DW_TAG_subprogram") || !strcmp(x->tag, "DW_TAG_inlined_subroutine")) {
            ++nf;
            const u32 f = dwarf_func_by_die(d, key);
            bool good = f != DW_NONE;
            if (good && x->linkage[0]) good = !strcmp(dwarf_str(d, d->funcs[f].linkage), x->linkage);
            if (good && x->name[0])     // dwarfdump shows the linkage name for origins / specifications
                good = !strcmp(dwarf_str(d, d->funcs[f].name), x->name) || !strcmp(dwarf_str(d, d->funcs[f].linkage), x->name) ||
                       (d->funcs[f].origin != DW_NONE && !strcmp(dwarf_str(d, d->funcs[d->funcs[f].origin].linkage), x->name));
            if (good && check_pc && x->has_low && x->has_high && x->high > x->low)
                good = (d->funcs[f].flags & DWF_HAS_PC) && d->funcs[f].low == x->low && d->funcs[f].high == x->high;
            if (!good) {
                ++bad_f;
                if (g_verbose) printf("    %s: func DIE 0x%llx %s mismatch\n", name, (unsigned long long)x->off, x->name);
            }
        } else if (!strcmp(x->tag, "DW_TAG_variable") || !strcmp(x->tag, "DW_TAG_formal_parameter")) {
            if (!strcmp(pt, "DW_TAG_subroutine_type")) { ++np; continue; }
            if (!strcmp(pt, "DW_TAG_structure_type") || !strcmp(pt, "DW_TAG_class_type") || !strcmp(pt, "DW_TAG_union_type")) {
                ++nm;
                continue;
            }
            ++nv;
            const u32 v = var_by_die(d, key);
            if (v == DW_NONE || (x->name[0] && strcmp(dwarf_str(d, d->vars[v].name), x->name) != 0)) {
                ++bad_v;
                if (g_verbose) printf("    %s: var DIE 0x%llx %s mismatch\n", name, (unsigned long long)x->off, x->name);
            }
        } else if (!strcmp(x->tag, "DW_TAG_member") || !strcmp(x->tag, "DW_TAG_inheritance")) {
            ++nm;
        } else if (!strcmp(x->tag, "DW_TAG_enumerator")) {
            ++ne;
        } else if (!strcmp(x->tag, "DW_TAG_subrange_type") && !strcmp(pt, "DW_TAG_array_type")) {
            ++nd;
        } else if (is_type_tag(x->tag)) {
            ++nt;
            const u32 t = dwarf_type_by_die(d, key);
            if (t == DW_NONE || (x->name[0] && strcmp(dwarf_str(d, d->types[t].name), x->name) != 0)) {
                ++bad_t;
                if (g_verbose) printf("    %s: type DIE 0x%llx %s mismatch\n", name, (unsigned long long)x->off, x->name);
            }
        }
    }
    CHECKF(nf > 5 && bad_f == 0, "%s: %u of %u functions differ", name, bad_f, nf);
    CHECKF(nv > 5 && bad_v == 0, "%s: %u of %u variables differ", name, bad_v, nv);
    CHECKF(nt > 5 && bad_t == 0, "%s: %u of %u types differ", name, bad_t, nt);
    CHECKF(d->func_count == nf, "%s: %u functions, dump has %u", name, d->func_count, nf);
    CHECKF(d->var_count == nv, "%s: %u variables, dump has %u", name, d->var_count, nv);
    CHECKF(d->type_count == nt, "%s: %u types, dump has %u", name, d->type_count, nt);
    CHECKF(d->member_count == nm, "%s: %u members, dump has %u", name, d->member_count, nm);
    CHECKF(d->enumerator_count == ne && d->dim_count == nd && d->type_param_count == np,
           "%s: enumerators %u/%u dims %u/%u params %u/%u", name, d->enumerator_count, ne, d->dim_count, nd,
           d->type_param_count, np);
}

static int row_cmp(const void* a, const void* b) {
    const DumpRow* x = (const DumpRow*)a;
    const DumpRow* y = (const DumpRow*)b;
    if (x->addr != y->addr) return x->addr < y->addr ? -1 : 1;
    if (x->end_seq != y->end_seq) return x->end_seq ? -1 : 1;
    if (x->line != y->line) return x->line < y->line ? -1 : 1;
    return x->col < y->col ? -1 : x->col > y->col ? 1 : 0;
}

static void compare_lines(const Dwarf* d, const Dump* dp, const char* name) {
    DumpRow* ours = (DumpRow*)malloc(((size_t)d->line_count + 1) * sizeof(DumpRow));
    DumpRow* theirs = (DumpRow*)malloc(((size_t)dp->row_count + 1) * sizeof(DumpRow));
    for (u32 i = 0; i < d->line_count; ++i)
        ours[i] = { d->lines[i].addr, d->lines[i].line, d->lines[i].column, (d->lines[i].flags & DWLN_END_SEQ) != 0 };
    memcpy(theirs, dp->rows, (size_t)dp->row_count * sizeof(DumpRow));
    qsort(ours, d->line_count, sizeof(DumpRow), row_cmp);
    qsort(theirs, dp->row_count, sizeof(DumpRow), row_cmp);
    u32 diff = 0;
    for (u32 i = 0; i < d->line_count && i < dp->row_count; ++i)
        if (row_cmp(&ours[i], &theirs[i]) != 0) ++diff;
    CHECKF(dp->row_count > 20 && d->line_count == dp->row_count && diff == 0, "%s: %u line rows (dump %u), %u differ",
           name, d->line_count, dp->row_count, diff);
    // Rows are sorted by address (sequences ordered by start).
    bool sorted = true;
    for (u32 i = 1; i < d->line_count; ++i) sorted &= d->lines[i - 1].addr <= d->lines[i].addr;
    CHECKF(sorted, "%s: line rows not sorted", name);
    free(ours);
    free(theirs);
}

TEST(test_dwarf_fixtures, "dwarf fixtures vs llvm-dwarfdump") {
    f64 total_ms = 0;
    u32 total_dies = 0;
    for (const char* name : DW_FIXTURES) {
        Loaded l;
        if (!load(&l, name)) { CHECKF(false, "%s: not loadable", name); unload(&l); continue; }
        char path[512], dpath[600];
        fixture_path(name, path, sizeof(path));
        Dump dp = {};
        snprintf(dpath, sizeof(dpath), "%s.info.txt", path);
        CHECKF(dump_info(&dp, dpath), "%s: no dump", dpath);
        snprintf(dpath, sizeof(dpath), "%s.line.txt", path);
        dump_lines(&dp, dpath);
        const bool is_obj = strstr(name, ".o") != nullptr && !strstr(name, ".elf");
        compare_info(&l.d, &dp, name, 0, !is_obj);
        compare_lines(&l.d, &dp, name);
        CHECKF(l.d.warnings[0] == 0, "%s: warnings: %s", name, l.d.warnings);
        total_ms += l.d.stats.parse_ms;
        total_dies += l.d.stats.dies;
        dump_free(&dp);
        unload(&l);
    }
    if (g_verbose) printf("  dwarf: %u DIEs in %.2f ms\n", total_dies, total_ms);
}

// ---- semantics on the C fixture ----------------------------------------------------------------------------

static u32 find_type(const Dwarf* d, u8 kind, const char* name) {
    for (u32 i = 0; i < d->type_count; ++i)
        if (d->types[i].kind == kind && strcmp(dwarf_str(d, d->types[i].name), name) == 0 &&
            !(d->types[i].flags & DWTF_DECLARATION))
            return i;
    return DW_NONE;
}

static const DwMember* find_member(const Dwarf* d, u32 type, const char* name) {
    if (type == DW_NONE) return nullptr;
    const DwType* t = &d->types[type];
    for (u32 k = 0; k < t->count; ++k)
        if (strcmp(dwarf_str(d, d->members[t->first + k].name), name) == 0) return &d->members[t->first + k];
    return nullptr;
}

static u32 find_func(const Dwarf* d, const char* name, u32 need_flags = DWF_HAS_PC) {
    for (u32 i = 0; i < d->func_count; ++i)
        if ((d->funcs[i].flags & need_flags) == need_flags && strcmp(dwarf_str(d, d->funcs[i].name), name) == 0) return i;
    return DW_NONE;
}

static u32 find_var(const Dwarf* d, const char* name, u32 func = DW_NONE) {
    for (u32 i = 0; i < d->var_count; ++i)
        if (strcmp(dwarf_str(d, d->vars[i].name), name) == 0 && (func == DW_NONE || d->vars[i].func == func)) return i;
    return DW_NONE;
}

static void check_c_semantics(const char* name, bool optimized) {
    Loaded l;
    if (!load(&l, name)) { CHECKF(false, "%s: not loadable", name); unload(&l); return; }
    const Dwarf* d = &l.d;
    char tn[256];

    // Bitfields: same bit offsets whether DWARF 2/3 (MSB-relative DW_AT_bit_offset) or 4/5 (data_bit_offset).
    const u32 flags = find_type(d, DWT_STRUCT, "flags");
    const DwMember* a = find_member(d, flags, "a");
    const DwMember* b = find_member(d, flags, "b");
    const DwMember* c = find_member(d, flags, "c");
    const DwMember* w = find_member(d, flags, "wide");
    // MS bitfield layout (MinGW): a different declared type starts a new storage unit.
    const bool ms = l.secs.container == DWC_PE;
    CHECKF(flags != DW_NONE && d->types[flags].size == (ms ? 16u : 8u), "%s: struct flags", name);
    CHECKF(a && b && c && w && a->bit_offset == 0 && a->bit_size == 3 && b->bit_offset == 3 && b->bit_size == 5 &&
           c->bit_offset == 8 && c->bit_size == 7 && w->bit_offset == (ms ? 64u : 15u) && w->bit_size == 40,
           "%s: bitfields", name);

    const u32 node = find_type(d, DWT_STRUCT, "node");
    const u32 ptr = l.secs.addr_size;
    const DwMember* next = find_member(d, node, "next");
    const DwMember* val = find_member(d, node, "val");
    const DwMember* matrix = find_member(d, node, "matrix");
    const DwMember* cb = find_member(d, node, "callback");
    CHECKF(node != DW_NONE && d->types[node].count == 7 && next && next->bit_offset == 0 && val &&
           val->bit_offset == 16 * ptr, "%s: struct node layout", name);
    CHECKF(next && !strcmp(dwarf_type_name(d, next->type, tn, sizeof(tn)), "struct node *"), "%s: next is %s", name, tn);
    CHECKF(val && !strcmp(dwarf_type_name(d, val->type, tn, sizeof(tn)), "const union value *"), "%s: val is %s", name, tn);
    CHECKF(matrix && !strcmp(dwarf_type_name(d, matrix->type, tn, sizeof(tn)), "int [3][4]") &&
           d->types[matrix->type].size == 48, "%s: matrix is %s", name, tn);
    CHECKF(cb && !strcmp(dwarf_type_name(d, cb->type, tn, sizeof(tn)), "int (int, const char *, ...) *"),
           "%s: callback is %s", name, tn);

    const u32 color = find_type(d, DWT_ENUM, "color");
    CHECKF(color != DW_NONE && d->types[color].count == 3 && d->enumerators[d->types[color].first + 1].value == 5 &&
           d->enumerators[d->types[color].first + 2].value == -3 &&
           !strcmp(dwarf_str(d, d->enumerators[d->types[color].first + 2].name), "BLUE"), "%s: enum color", name);
    const u32 val_u = find_type(d, DWT_UNION, "value");
    CHECKF(val_u != DW_NONE && d->types[val_u].size == 8 && d->types[val_u].count == 4, "%s: union value", name);

    // Globals: locations agree with the symbol table.
    char path[512], npath[600];
    snprintf(npath, sizeof(npath), "%s.nm.txt", fixture_path(name, path, sizeof(path)));
    Dump nm = {};
    dump_nm(&nm, npath);
    static const char* const globals[] = { "g_counter", "g_message", "g_nodes", "s_hidden", "s_sink" };
    for (const char* gname : globals) {
        const u32 v = find_var(d, gname);
        const DumpSym* s = dump_sym(&nm, gname);
        bool good = v != DW_NONE && s && d->vars[v].kind == DWV_GLOBAL && d->vars[v].loc_count == 1 &&
                    d->locs[d->vars[v].first_loc].kind == DWL_ADDR && (u64)d->locs[d->vars[v].first_loc].value == s->addr;
        // Optimized builds fold the never-written static into its value.
        if (!good && optimized && !strcmp(gname, "s_hidden"))
            good = v != DW_NONE && (d->vars[v].flags & DWVF_CONST_VALUE) && d->vars[v].const_value == 3;
        CHECKF(good, "%s: global %s", name, gname);
    }
    const u32 gc = find_var(d, "g_counter");
    CHECKF(gc != DW_NONE && (d->vars[gc].flags & DWVF_EXTERNAL), "%s: g_counter external", name);
    const u32 sh = find_var(d, "s_hidden");
    CHECKF(sh != DW_NONE && !(d->vars[sh].flags & DWVF_EXTERNAL), "%s: s_hidden static", name);

    // Functions: noreturn, address lookups, line info.
    const u32 halt = find_func(d, "fx_halt");
    CHECKF(halt != DW_NONE && (d->funcs[halt].flags & DWF_NORETURN), "%s: fx_halt noreturn", name);
    const DumpSym* fib = dump_sym(&nm, "fx_fib");
    const u32 ff = fib ? dwarf_func_at(d, fib->addr + 1) : DW_NONE;
    CHECKF(ff != DW_NONE && !strcmp(dwarf_str(d, d->funcs[ff].name), "fx_fib") && d->funcs[ff].low == fib->addr,
           "%s: func_at(fx_fib)", name);
    DwLine row = {};
    CHECKF(fib && dwarf_line_at(d, fib->addr, &row) && row.line >= 59 && row.line <= 60 && row.file != DW_NONE &&
           strstr(dwarf_str(d, d->files[row.file].path), "dwarf_basic.c"), "%s: line at fx_fib = %u", name, row.line);
    CHECKF(ff != DW_NONE && d->funcs[ff].decl_line == 59 && d->funcs[ff].decl_file != DW_NONE &&
           strstr(dwarf_str(d, d->files[d->funcs[ff].decl_file].path), "dwarf_basic.c"), "%s: fx_fib decl", name);
    CHECKF(ff != DW_NONE && !strcmp(dwarf_type_name(d, d->funcs[ff].type, tn, sizeof(tn)), "int"), "%s: fx_fib returns %s", name, tn);

    // Parameters / locals / scopes.
    const u32 sc = find_func(d, "fx_scopes");
    const u32 pa = find_var(d, "a", sc), outer = find_var(d, "outer", sc), inner = find_var(d, "inner", sc);
    CHECKF(sc != DW_NONE && pa != DW_NONE && d->vars[pa].kind == DWV_PARAM && outer != DW_NONE &&
           d->vars[outer].kind == DWV_LOCAL && d->vars[outer].block == DW_NONE, "%s: fx_scopes vars", name);
    CHECKF(inner != DW_NONE && d->vars[inner].block != DW_NONE && d->blocks[d->vars[inner].block].func == sc,
           "%s: inner scope", name);
    if (!optimized) {
        // -O0: frame-base-relative stack slots, frame base = rbp / ebp.
        const DwFunc* f = sc != DW_NONE ? &d->funcs[sc] : nullptr;
        const u8 fp = ptr == 8 ? 6 : 5;
        CHECKF(f && f->frame_base_count == 1 && d->locs[f->frame_base].kind == DWL_REG && d->locs[f->frame_base].reg == fp,
               "%s: frame base", name);
        CHECKF(pa != DW_NONE && d->vars[pa].loc_count == 1 && d->locs[d->vars[pa].first_loc].kind == DWL_FBREG &&
               d->locs[d->vars[pa].first_loc].value != 0, "%s: param a on the stack", name);
    } else {
        // -O2: fx_square is inlined somewhere with its name from the abstract origin.
        bool inl = false;
        for (u32 i = 0; i < d->func_count; ++i) {
            const DwFunc* f = &d->funcs[i];
            if ((f->flags & DWF_INLINED) && f->origin != DW_NONE && !strcmp(dwarf_str(d, f->name), "fx_square") &&
                f->parent != DW_NONE && f->call_line > 0)
                inl = true;
        }
        CHECKF(inl, "%s: inlined fx_square", name);
    }
    dump_free(&nm);
    unload(&l);
}

TEST(test_dwarf_semantics, "dwarf semantics (C)") {
    check_c_semantics("dwarf_c_x64_o0_d4.elf", false);
    check_c_semantics("dwarf_c_x64_o2_d5.elf", true);
    check_c_semantics("dwarf_c_x64_o0_d5_dw64.elf", false);
    check_c_semantics("dwarf_c_x64_o1_d3.elf", true);
    check_c_semantics("dwarf_c_x86_o0_d5.elf", false);
    check_c_semantics("dwarf_c_x86_o2_d4.elf", true);
    check_c_semantics("dwarf_c_x86_o1_d2.elf", true);
    check_c_semantics("dwarf_c_pe64.exe", true);
}

TEST(test_dwarf_cpp, "dwarf semantics (C++)") {
    static const char* const names[] = { "dwarf_cpp_x64_o2_d5.elf", "dwarf_cpp_x86_o0_d4.elf", "dwarf_cpp_x64_o0_d4_tu.elf",
                                         "dwarf_cpp_x64_o2_d5_tu.elf" };
    for (const char* name : names) {
        Loaded l;
        if (!load(&l, name)) { CHECKF(false, "%s: not loadable", name); unload(&l); continue; }
        const Dwarf* d = &l.d;
        char tn[256];
        const u32 rect = find_type(d, DWT_CLASS, "Rect");
        const DwMember* base = find_member(d, rect, "");
        const u32 shape = base ? dwarf_type_complete(d, base->type) : DW_NONE;
        CHECKF(rect != DW_NONE && base && (base->flags & DWM_BASE) && shape != DW_NONE &&
               !strcmp(dwarf_str(d, d->types[shape].name), "Shape") && d->types[shape].count >= 2, "%s: Rect : Shape", name);
        bool vptr = false;
        for (u32 k = 0; shape != DW_NONE && k < d->types[shape].count; ++k)
            vptr |= (d->members[d->types[shape].first + k].flags & DWM_ARTIFICIAL) != 0;
        CHECKF(vptr, "%s: Shape vptr", name);
        const u32 buf = find_type(d, DWT_STRUCT, "Buffer<long, 6>");
        const DwMember* items = find_member(d, buf, "items");
        CHECKF(items && !strcmp(dwarf_type_name(d, items->type, tn, sizeof(tn)), "long [6]"), "%s: Buffer items %s", name, tn);
        const u32 mp = find_var(d, "g_member_ptr");
        const u32 mpt = mp != DW_NONE ? d->vars[mp].type : DW_NONE;
        CHECKF(mpt != DW_NONE && d->types[mpt].kind == DWT_PTR_TO_MEMBER && d->types[mpt].containing != DW_NONE &&
               !strcmp(dwarf_str(d, d->types[dwarf_type_complete(d, d->types[mpt].containing)].name), "Point"),
               "%s: member pointer", name);
        const u32 ur = find_func(d, "use_refs");
        const u32 p = find_var(d, "p", ur), q = find_var(d, "q", ur);
        CHECKF(p != DW_NONE && d->types[d->vars[p].type].kind == DWT_REFERENCE && q != DW_NONE &&
               d->types[d->vars[q].type].kind == DWT_RVALUE_REF, "%s: reference params", name);
        // Out-of-line member function definitions take their name / scope from the declaration.
        const u32 area = find_func(d, "area");
        CHECKF(area != DW_NONE && d->funcs[area].origin != DW_NONE && d->funcs[area].linkage &&
               d->funcs[area].scope_type != DW_NONE, "%s: Rect::area", name);
        // Type units: declarations point at the definition from the type unit.
        if (strstr(name, "_tu")) {
            u32 resolved = 0;
            for (u32 i = 0; i < d->type_count; ++i)
                if ((d->types[i].flags & DWTF_DECLARATION) && d->types[i].target != DW_NONE &&
                    d->types[d->types[i].target].count > 0 && !(d->types[d->types[i].target].flags & DWTF_DECLARATION))
                    ++resolved;
            CHECKF(resolved >= 4, "%s: %u signature references resolved", name, resolved);
        }
        unload(&l);
    }
}

// Split DWARF: skeleton unit in the executable, full unit in the .dwo next to it.
TEST(test_dwarf_split, "dwarf split (.dwo)") {
    Loaded l;
    if (!load(&l, "dwarf_c_split.elf")) { CHECKF(false, "split: not loadable"); unload(&l); return; }
    u32 skel = DW_NONE;
    for (u32 i = 0; i < l.d.cu_count; ++i)
        if (l.d.cus[i].dwo_id && l.d.cus[i].dwo_name) skel = i;
    CHECKF(skel != DW_NONE && strstr(dwarf_str(&l.d, l.d.cus[skel].dwo_name), "dwarf_c_split.dwo"), "split: skeleton");
    char path[512], dpath[600];
    u64 dsize;
    u8* dwo = slurp(fixture_path("dwarf_c_split.dwo", path, sizeof(path)), &dsize);
    DwarfSections dsecs;
    CHECKF(dwo && dwarf_sections_from_file(&dsecs, dwo, dsize, nullptr) && dsecs.dwo, "split: .dwo sections");
    const DwarfSections* dwos[1] = { &dsecs };
    Dwarf d;
    CHECKF(dwo && dwarf_open(&d, &l.secs, dwos, 1), "split: open with .dwo");
    if (dwo) {
        Dump dp = {}, nm = {};
        snprintf(dpath, sizeof(dpath), "%s.info.txt", path);
        dump_info(&dp, dpath);
        // .dwo DIE keys live in their own key space: bit 62 + file index (1) << 44.
        CHECKF(l.d.func_count == 0, "split: skeleton has no functions");
        compare_info(&d, &dp, "dwarf_c_split.dwo", 1ull << 62 | 1ull << 44, false);
        snprintf(dpath, sizeof(dpath), "%s.nm.txt", fixture_path("dwarf_c_split.elf", path, sizeof(path)));
        dump_nm(&nm, dpath);
        u32 good = 0, total = 0;
        for (u32 i = 0; i < nm.sym_count; ++i) {
            if (nm.syms[i].type != 'T' && nm.syms[i].type != 't') continue;
            ++total;
            const u32 f = dwarf_func_at(&d, nm.syms[i].addr);
            good += f != DW_NONE && d.funcs[f].low == nm.syms[i].addr && !strcmp(dwarf_str(&d, d.funcs[f].name), nm.syms[i].name);
        }
        CHECKF(total >= 7 && good == total, "split: %u of %u functions at their symbol address", good, total);
        DwLine row;
        CHECKF(nm.sym_count && dwarf_line_at(&d, dump_sym(&nm, "fx_fib") ? dump_sym(&nm, "fx_fib")->addr : 0, &row) &&
               row.line == 59, "split: line table from the skeleton");
        CHECKF(d.warnings[0] == 0, "split: warnings: %s", d.warnings);
        dump_free(&dp);
        dump_free(&nm);
        dwarf_free(&d);
    }
    free(dwo);
    unload(&l);
}