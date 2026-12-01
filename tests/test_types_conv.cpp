// Debug info -> types (src/types/conv_*.cpp): converted fixture records checked against llvm-pdbutil and
// llvm-dwarfdump dumps (sizes and member offsets), plus prototypes / data types by address.
#include "test.h"
#include "types/convert.h"
#include "dbg/pdb/pdb.h"
#include "dbg/dwarf/dwarf.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct RefMember { char name[64]; u64 bit; };
struct RefRecord { char name[128]; u64 size; u32 first, count; bool dup; };

struct RefSet {
    Vec<RefRecord> recs;
    Vec<RefMember> members;
};

char* read_all(const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    fseek(f, 0, SEEK_END);
    const long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char* b = (char*)malloc((size_t)n + 1);
    if (b && fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); b = nullptr; }
    fclose(f);
    if (b) b[n] = 0;
    return b;
}

// Next line of a text buffer (in place); null at the end.
char* next_line(char** p) {
    if (!**p) return nullptr;
    char* s = *p;
    char* e = strchr(s, '\n');
    if (e) { *e = 0; *p = e + 1; } else *p = s + strlen(s);
    const size_t n = strlen(s);
    if (n && s[n - 1] == '\r') s[n - 1] = 0;
    return s;
}

bool backtick(const char* s, const char* key, char* out, u32 cap) {
    const char* k = strstr(s, key);
    if (!k) return false;
    const char* a = strchr(k, '`');
    const char* b = a ? strchr(a + 1, '`') : nullptr;
    if (!b) return false;
    snprintf(out, cap, "%.*s", (int)(b - a - 1), a + 1);
    return true;
}

void add_record(RefSet* r, const char* name, u64 size, const RefMember* ms, u32 n) {
    for (u32 i = 0; i < r->recs.count; ++i)
        if (!strcmp(r->recs.data[i].name, name)) { r->recs.data[i].dup = true; return; }
    RefRecord* rec = vec_push(&r->recs);
    snprintf(rec->name, sizeof(rec->name), "%s", name);
    rec->size = size;
    rec->first = r->members.count;
    rec->count = n;
    for (u32 i = 0; i < n; ++i) vec_push(&r->members, ms[i]);
}

// llvm-pdbutil dump --types: LF_FIELDLIST members (name, offset) and defined LF_STRUCTURE / LF_CLASS / LF_UNION.
void parse_pdbutil(char* text, RefSet* out) {
    struct FL { u32 ti, first, count; };
    Vec<FL> lists = {};
    Vec<RefMember> fm = {};
    struct Rec { char name[128]; u32 list; u64 size; bool fwd; };
    Vec<Rec> recs = {};
    char* p = text;
    FL* cur_list = nullptr;
    Rec* cur_rec = nullptr;
    while (char* line = next_line(&p)) {
        u32 ti;
        char leaf[32];
        if (sscanf(line, " 0x%x | %31s", &ti, leaf) == 2) {
            cur_list = nullptr;
            cur_rec = nullptr;
            if (!strcmp(leaf, "LF_FIELDLIST")) {
                cur_list = vec_push(&lists);
                cur_list->ti = ti;
                cur_list->first = fm.count;
            } else if (!strcmp(leaf, "LF_STRUCTURE") || !strcmp(leaf, "LF_CLASS") || !strcmp(leaf, "LF_UNION")) {
                cur_rec = vec_push(&recs);
                backtick(line, "]", cur_rec->name, sizeof(cur_rec->name));
            }
            continue;
        }
        if (cur_list && strstr(line, "- LF_MEMBER [")) {
            RefMember m = {};
            const char* o = strstr(line, "offset = ");
            if (!backtick(line, "name =", m.name, sizeof(m.name)) || !o) continue;
            m.bit = strtoull(o + 9, nullptr, 0) * 8;
            vec_push(&fm, m);
            ++lists.data[lists.count - 1].count;
        } else if (cur_rec) {
            const char* fl = strstr(line, "field list: ");
            if (fl) cur_rec->list = (u32)strtoul(fl + 12, nullptr, 16);
            if (strstr(line, "forward ref")) cur_rec->fwd = true;
            const char* sz = strstr(line, "sizeof ");
            if (sz) cur_rec->size = strtoull(sz + 7, nullptr, 10);
        }
    }
    for (u32 i = 0; i < recs.count; ++i) {
        const Rec& r = recs.data[i];
        if (r.fwd || !r.list || r.name[0] == '<' || strchr(r.name, '<')) continue;
        for (u32 k = 0; k < lists.count; ++k)
            if (lists.data[k].ti == r.list) add_record(out, r.name, r.size, fm.data + lists.data[k].first, lists.data[k].count);
    }
    vec_free(&lists);
    vec_free(&fm);
    vec_free(&recs);
}

// llvm-dwarfdump --debug-info: named struct / union DIEs with their direct DW_TAG_member children.
void parse_dwarfdump(char* text, RefSet* out) {
    char* p = text;
    char name[128] = {};
    u64 size = 0;
    bool in_rec = false, in_member = false;
    Vec<RefMember> ms = {};
    RefMember cur = {};
    auto flush_member = [&]() {
        if (in_member && cur.name[0]) vec_push(&ms, cur);
        in_member = false;
        cur = {};
    };
    auto flush_rec = [&]() {
        flush_member();
        if (in_rec && name[0] && size) add_record(out, name, size, ms.data, ms.count);
        in_rec = false;
        ms.count = 0;
        name[0] = 0;
        size = 0;
    };
    while (char* line = next_line(&p)) {
        if (strstr(line, ": ") && strstr(line, "DW_TAG_")) {
            const char* tag = strstr(line, "DW_TAG_");
            if (!strncmp(tag, "DW_TAG_member", 13) && in_rec) { flush_member(); in_member = true; continue; }
            flush_rec();
            in_rec = !strncmp(tag, "DW_TAG_structure_type", 21) || !strncmp(tag, "DW_TAG_union_type", 17);
            continue;
        }
        if (!in_rec) continue;
        const char* a = strstr(line, "DW_AT_");
        if (!a) continue;
        const char* v = strchr(a, '(');
        if (!v) continue;
        if (!strncmp(a, "DW_AT_name", 10)) {
            char n[128] = {};
            sscanf(v, "(\"%127[^\"]", n);
            if (in_member) snprintf(cur.name, sizeof(cur.name), "%s", n);
            else snprintf(name, sizeof(name), "%s", n);
        } else if (!strncmp(a, "DW_AT_byte_size", 15) && !in_member) {
            size = strtoull(v + 1, nullptr, 0);
        } else if (!strncmp(a, "DW_AT_data_member_location", 26) && in_member) {
            cur.bit = strtoull(v + 1, nullptr, 0) * 8;
        } else if (!strncmp(a, "DW_AT_data_bit_offset", 21) && in_member) {
            cur.bit = strtoull(v + 1, nullptr, 0);
        } else if (!strncmp(a, "DW_AT_declaration", 17) && !in_member) {
            in_rec = false;
        }
    }
    flush_rec();
    vec_free(&ms);
}

// Compares every reference record with the converted one. Returns the number of records compared.
u32 compare(const TypeTable* t, const RefSet* ref, const char* what, bool bitfield_units) {
    u32 compared = 0;
    for (u32 i = 0; i < ref->recs.count; ++i) {
        const RefRecord& r = ref->recs.data[i];
        if (r.dup) continue;
        const u32 id = types_find_tag(t, r.name);
        CHECKF(id, "%s: %s not converted", what, r.name);
        if (!id) continue;
        ++compared;
        CHECKF(type_size(t, id) == r.size, "%s: %s size %u, reference %llu", what, r.name, type_size(t, id), (unsigned long long)r.size);
        const Type* x = type_get(t, id);
        for (u32 k = 0; k < r.count; ++k) {
            const RefMember& m = ref->members.data[r.first + k];
            const Member* found = nullptr;
            for (u32 j = 0; j < x->count && !found; ++j)
                if (!strcmp(types_str(t, type_members(t, x)[j].name), m.name)) found = &type_members(t, x)[j];
            CHECKF(found, "%s: %s.%s missing", what, r.name, m.name);
            if (!found) continue;
            // PDB bitfields give the storage unit's offset; DWARF the exact bit.
            const u64 bit = bitfield_units && (found->flags & MF_BITFIELD) ? (u64)found->offset * 8
                                                                           : (u64)found->offset * 8 + found->bit_offset;
            CHECKF(bit == m.bit, "%s: %s.%s at bit %llu, reference %llu", what, r.name, m.name, (unsigned long long)bit,
                   (unsigned long long)m.bit);
        }
    }
    return compared;
}

} // namespace

TEST(test_types_from_pdb, "types from pdb") {
    static const struct { const char* name; Abi abi; u32 min_records; } k_cases[] = {
        { "cpp_x64_o2", ABI_WIN64, 50 }, { "cpp_x86_o2", ABI_WIN32, 50 }, { "basic_x64_o2", ABI_WIN64, 20 },
    };
    for (u32 i = 0; i < ARRAY_COUNT(k_cases); ++i) {
        char path[512], dump[512], dname[128];
        snprintf(dname, sizeof(dname), "%s.types.txt", k_cases[i].name);
        fixture_path(dname, dump, sizeof(dump));
        char pdbname[128];
        snprintf(pdbname, sizeof(pdbname), "%s.pdb", k_cases[i].name);
        fixture_path(pdbname, path, sizeof(path));
        wchar_t w[512];
        MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 512);
        Pdb pdb;
        char err[256];
        if (!pdb_open(&pdb, w, PDB_LOAD_ALL, err, sizeof(err))) { CHECKF(false, "%s: %s", path, err); continue; }
        TypeTable t;
        types_init(&t, k_cases[i].abi);
        DebugTypes dt;
        CHECK(types_from_pdb(&t, &pdb, &dt));
        char* text = read_all(dump);
        CHECKF(text, "missing %s", dump);
        RefSet ref = {};
        if (text) parse_pdbutil(text, &ref);
        const u32 n = compare(&t, &ref, k_cases[i].name, true);
        CHECKF(n >= k_cases[i].min_records, "%s: only %u records compared", k_cases[i].name, n);
        CHECK(dt.funcs.count > 100 && dt.stats.funcs > 100);
        if (g_verbose) {
            u32 shown = 0;
            for (u32 id = 1; id < t.types.count && shown < 12; ++id)
                if ((t.types.data[id].flags & TF_EXPLICIT) && (t.types.data[id].kind == TK_STRUCT || t.types.data[id].kind == TK_UNION)) {
                    Vec<char> def = {};
                    types_print_def(&t, id, &def);
                    printf("  explicit (size %u): %.*s", t.types.data[id].size, (int)(def.count < 300 ? def.count : 300), def.data);
                    vec_free(&def);
                    ++shown;
                }
        }
        // A known prototype: fx_make / main exist in every fixture build.
        const u32 d = types_find_decl(&t, "main");
        CHECK(d && type_get(&t, t.decls.data[d].type)->kind == TK_FUNC);
        if (g_verbose)
            printf("  %s: %u records compared; %u converted (%u kept the recorded layout), %u enums, %u typedefs, %u functions, "
                   "%u data, %u constants\n", k_cases[i].name, n, dt.stats.records, dt.stats.explicit_layouts, dt.stats.enums,
                   dt.stats.typedefs, dt.stats.funcs, dt.stats.data, dt.stats.consts);
        // The converted table survives an archive round trip (explicit layouts included).
        Vec<u8> blob = {};
        types_serialize(&t, &blob);
        TypeTable b;
        CHECKF(types_load_buffer(&b, blob.data, blob.count, err, sizeof(err)), "%s", err);
        if (b.types.count) {
            CHECK(compare(&b, &ref, "reloaded", true) == n);
            types_free(&b);
        }
        vec_free(&blob);
        vec_free(&ref.recs);
        vec_free(&ref.members);
        free(text);
        debug_types_free(&dt);
        types_free(&t);
        pdb_close(&pdb);
    }
}

TEST(test_types_from_dwarf, "types from dwarf") {
    static const struct { const char* file; Abi abi; } k_cases[] = {
        { "dwarf_c_x64_o0_d4.elf", ABI_SYSV64 }, { "dwarf_c_x86_o2_d4.elf", ABI_SYSV32 }, { "dwarf_c_x64_o2_d5.elf", ABI_SYSV64 },
        { "dwarf_cpp_x64_o2_d5.elf", ABI_SYSV64 }, { "dwarf_cpp_x86_o0_d4.elf", ABI_SYSV32 },
    };
    for (u32 i = 0; i < ARRAY_COUNT(k_cases); ++i) {
        char path[512], dump[600];
        fixture_path(k_cases[i].file, path, sizeof(path));
        snprintf(dump, sizeof(dump), "%s.info.txt", path);
        wchar_t w[512];
        MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 512);
        Program p;
        char err[256];
        if (!program_open(&p, w, err, sizeof(err))) { CHECKF(false, "%s: %s", path, err); continue; }
        CHECKF(p.dwarf, "%s: no DWARF", k_cases[i].file);
        if (p.dwarf) {
            TypeTable t;
            types_init(&t, k_cases[i].abi);
            DebugTypes dt;
            CHECK(types_from_dwarf(&t, p.dwarf, p.img.base, p.img.mem_size, &dt));
            char* text = read_all(dump);
            RefSet ref = {};
            if (text) parse_dwarfdump(text, &ref);
            const u32 n = compare(&t, &ref, k_cases[i].file, false);
            CHECKF(n >= 3, "%s: only %u records compared", k_cases[i].file, n);
            CHECK(dt.funcs.count >= 3);
            if (g_verbose)
                printf("  %s: %u records compared; %u converted (%u kept the recorded layout), %u functions, %u data\n",
                       k_cases[i].file, n, dt.stats.records, dt.stats.explicit_layouts, dt.stats.funcs, dt.stats.data);
            vec_free(&ref.recs);
            vec_free(&ref.members);
            free(text);
            debug_types_free(&dt);
            types_free(&t);
        }
        program_close(&p);
    }
}
