// Type system (src/types/): table, layout vs clang's record layouts, parser + preprocessor, printing round trip,
// archives (incl. mutation fuzzing), applying types to data, bundled libraries.
#include "test.h"
#include "types/types.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char* read_text(const char* path, u32* len) {
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    fseek(f, 0, SEEK_END);
    const long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char* buf = (char*)malloc((size_t)n + 1);
    if (buf && fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); buf = nullptr; }
    fclose(f);
    if (buf) { buf[n] = 0; *len = (u32)n; }
    return buf;
}

static void tt_test_append(Vec<char>* v, const char* s, u32 n) {
    if (!vec_reserve(v, v->count + n)) return;
    memcpy(v->data + v->count, s, n);
    v->count += n;
}

static const Member* member_named(const TypeTable* t, u32 rec, const char* name) {
    const Type* x = type_get(t, types_resolve(t, rec));
    const Member* ms = type_members(t, x);
    for (u32 i = 0; i < x->count; ++i)
        if (!strcmp(types_str(t, ms[i].name), name)) return &ms[i];
    return nullptr;
}

static const char* print(const TypeTable* t, u32 type, const char* name = nullptr) {
    static char buf[512];
    types_print(t, type, name, buf, sizeof(buf));
    return buf;
}

TEST(test_types_table, "types table") {
    TypeTable t;
    types_init(&t, ABI_WIN64);
    CHECK(types_count(&t) == T_BUILTIN_COUNT);
    CHECK(type_size(&t, T_LONG) == 4 && type_size(&t, T_WCHAR) == 2 && type_size(&t, T_LDOUBLE) == 8);
    const u32 p1 = types_pointer(&t, T_CHAR);
    CHECK(p1 && types_pointer(&t, T_CHAR) == p1 && type_size(&t, p1) == 8);
    const u32 cc = types_qual(&t, T_CHAR, Q_CONST);
    CHECK(types_qual(&t, cc, Q_CONST) == cc && types_qual(&t, cc, Q_VOLATILE) != cc);
    CHECK(types_resolve(&t, cc) == T_CHAR);
    Param ps[2] = { { types_intern(&t, "a", 1), T_INT }, { 0, p1 } };
    const u32 f1 = types_func(&t, T_VOID, ps, 2, CC_STDCALL, 0);
    CHECK(f1 && types_func(&t, T_VOID, ps, 2, CC_STDCALL, 0) == f1);
    CHECK(types_func(&t, T_VOID, ps, 2, CC_CDECL, 0) != f1);
    CHECK(types_func_with_cc(&t, f1, CC_CDECL) == types_func(&t, T_VOID, ps, 2, CC_CDECL, 0));
    const u32 arr = types_array(&t, T_INT, 10);
    CHECK(type_size(&t, arr) == 40 && type_align(&t, arr) == 4);
    const u32 s = types_tag(&t, TK_STRUCT, "node");
    CHECK(s && (type_get(&t, s)->flags & TF_FORWARD) && types_tag(&t, TK_STRUCT, "node") == s);
    const u32 ps_ = types_pointer(&t, s);
    Member m[3] = {};
    m[0].name = types_intern(&t, "next", 4); m[0].type = ps_;
    m[1].name = types_intern(&t, "c", 1); m[1].type = T_CHAR;
    m[2].name = types_intern(&t, "v", 1); m[2].type = T_DOUBLE;
    CHECK(types_define_record(&t, s, m, 3, 0, 0, 0));
    CHECK(type_size(&t, s) == 24 && type_align(&t, s) == 8 && member_named(&t, s, "v")->offset == 16);
    const u32 td = types_typedef(&t, "NODE", s);
    CHECK(td && types_find(&t, "NODE") == td && types_find(&t, "struct node") == s && types_find(&t, "union node") == 0);
    CHECK(types_find(&t, "unsigned long long") == T_ULLONG);
    CHECK(type_size(&t, td) == 24);
    types_relayout(&t, ABI_WIN32);
    CHECK(type_size(&t, s) == 16 && type_size(&t, ps_) == 4 && member_named(&t, s, "v")->offset == 8);
    types_relayout(&t, ABI_SYSV32);
    CHECK(type_size(&t, s) == 16 && type_align(&t, s) == 4 && member_named(&t, s, "v")->offset == 8);
    const u32 k = types_add_const(&t, "MAGIC", 0xFFFFFFFFull, 4, CF_MACRO | CF_HEX);
    CHECK(k && types_add_const(&t, "MAGIC", 1, 4, 0) == k && types_find_const(&t, "MAGIC") == k);
    u32 hits[4];
    CHECK(types_consts_by_value(&t, 0xFFFFFFFFull, 4, hits, 4) == 1 && hits[0] == k);
    CHECK(types_consts_by_value(&t, ~0ull, 4, hits, 4) == 1 && types_consts_by_value(&t, ~0ull, 8, hits, 4) == 0);
    const u32 fn = types_func(&t, T_INT, nullptr, 0, CC_DEFAULT, TF_VARARGS);
    const u32 d = types_add_decl(&t, "printf", fn, DECL_FUNC, 0);
    CHECK(d && types_find_proto(&t, "printf") == d && types_find_proto(&t, "_printf") == d);
    CHECK(types_find_proto(&t, "__imp_printf") == d && types_find_proto(&t, "printf@GLIBC_2.2.5") == d);
    CHECK(types_find_proto(&t, "_printf@12") == d && types_find_proto(&t, "puts") == 0);
    types_free(&t);
}

// ---- layout vs clang ----

namespace {
struct ClangLine {
    u32 depth;
    u64 bit;
    u32 width;
    bool bitfield;
};
}   // namespace

namespace {
struct ClangRec {
    char name[64];
    u32 size, align;
    u32 first, count;
};
}   // namespace

static void parse_dump(const char* text, Vec<ClangRec>* recs, Vec<ClangLine>* lines) {
    const char* p = text;
    ClangRec* cur = nullptr;
    bool skip = true;
    while (*p) {
        const char* e = strchr(p, '\n');
        const u32 n = e ? (u32)(e - p) : (u32)strlen(p);
        char line[512];
        snprintf(line, sizeof(line), "%.*s", (int)(n < 511 ? n : 511), p);
        p = e ? e + 1 : p + n;
        const char* bar = strchr(line, '|');
        if (strstr(line, "*** Dumping")) { cur = nullptr; skip = true; continue; }
        if (!bar) continue;
        const char* right = bar + 1;
        if (*right == ' ') ++right;
        if (!strncmp(right, "[sizeof=", 8)) {
            if (cur && !skip) sscanf(right, "[sizeof=%u, align=%u", &cur->size, &cur->align);
            cur = nullptr;
            continue;
        }
        u32 spaces = 0;
        while (right[spaces] == ' ') ++spaces;
        if (spaces == 0 && !cur) {
            const char* name = !strncmp(right, "struct ", 7) ? right + 7 : !strncmp(right, "union ", 6) ? right + 6 : nullptr;
            skip = !name || strchr(name, '(') || strchr(name, ':') || !strncmp(name, "__", 2);
            if (skip) continue;
            cur = vec_push(recs);
            snprintf(cur->name, sizeof(cur->name), "%s", name);
            cur->first = lines->count;
            continue;
        }
        if (!cur || skip) continue;
        ClangLine* l = vec_push(lines);
        l->depth = spaces / 2;
        u32 byte = 0, lo = 0, hi = 0;
        if (sscanf(line, " %u:%u-%u", &byte, &lo, &hi) == 3) {
            l->bitfield = true;
            l->bit = (u64)byte * 8 + lo;
            l->width = hi - lo + 1;
        } else if (strchr(line, ':') && strchr(line, ':') < bar) {
            sscanf(line, " %u", &byte);
            l->bitfield = true;
            l->bit = (u64)byte * 8;
        } else {
            sscanf(line, " %u", &byte);
            l->bit = (u64)byte * 8;
        }
        ++cur->count;
    }
}

static void flatten(const TypeTable* t, u32 rec, u64 base, u32 depth, Vec<ClangLine>* out) {
    const Type* x = type_get(t, types_resolve(t, rec));
    const Member* ms = type_members(t, x);
    for (u32 i = 0; i < x->count; ++i) {
        const Member& m = ms[i];
        ClangLine* l = vec_push(out);
        l->depth = depth;
        l->bit = base + (u64)m.offset * 8 + m.bit_offset;
        l->bitfield = (m.flags & MF_BITFIELD) != 0;
        l->width = l->bitfield ? m.bit_width : 0;
        const u8 k = type_get(t, types_resolve(t, m.type))->kind;
        if (k == TK_STRUCT || k == TK_UNION) flatten(t, m.type, base + (u64)m.offset * 8, depth + 1, out);
    }
}

TEST(test_types_layout, "types layout vs clang") {
    static const struct { const char* name; Abi abi; } k_abis[] = {
        { "win64", ABI_WIN64 }, { "win32", ABI_WIN32 }, { "sysv64", ABI_SYSV64 }, { "sysv32", ABI_SYSV32 },
        { "darwin64", ABI_DARWIN64 }, { "darwin32", ABI_DARWIN32 },
    };
    char path[512], header[512];
    fixture_path("types_layout.h", header, sizeof(header));
    for (u32 a = 0; a < ARRAY_COUNT(k_abis); ++a) {
        char file[64];
        snprintf(file, sizeof(file), "types_layout.%s.txt", k_abis[a].name);
        u32 len = 0;
        char* dump = read_text(fixture_path(file, path, sizeof(path)), &len);
        CHECKF(dump, "missing %s", path);
        if (!dump) continue;
        TypeTable t;
        types_init(&t, k_abis[a].abi);
        ParseResult res;
        types_parse_file(&t, header, nullptr, &res);
        CHECKF(res.errors == 0, "%s: %u parse errors\n%s", k_abis[a].name, res.errors, res.messages);
        Vec<ClangRec> recs = {};
        Vec<ClangLine> lines = {};
        parse_dump(dump, &recs, &lines);
        u32 compared = 0;
        for (u32 r = 0; r < recs.count; ++r) {
            const ClangRec& cr = recs.data[r];
            const u32 id = types_find_tag(&t, cr.name);
            CHECKF(id, "%s: struct %s not parsed", k_abis[a].name, cr.name);
            if (!id) continue;
            ++compared;
            CHECKF(type_size(&t, id) == cr.size && type_align(&t, id) == cr.align, "%s: %s size/align %u/%u, clang %u/%u",
                   k_abis[a].name, cr.name, type_size(&t, id), type_align(&t, id), cr.size, cr.align);
            Vec<ClangLine> mine = {};
            flatten(&t, id, 0, 1, &mine);
            CHECKF(mine.count == cr.count, "%s: %s has %u lines, clang %u", k_abis[a].name, cr.name, mine.count, cr.count);
            for (u32 i = 0; i < mine.count && i < cr.count; ++i) {
                const ClangLine& x = mine.data[i];
                const ClangLine& y = lines.data[cr.first + i];
                CHECKF(x.depth == y.depth && x.bit == y.bit && x.bitfield == y.bitfield && x.width == y.width,
                       "%s: %s field %u: bit %llu w%u (depth %u), clang bit %llu w%u (depth %u)", k_abis[a].name, cr.name, i,
                       (unsigned long long)x.bit, x.width, x.depth, (unsigned long long)y.bit, y.width, y.depth);
            }
            vec_free(&mine);
        }
        CHECKF(compared >= 37, "%s: only %u records compared", k_abis[a].name, compared);
        if (g_verbose) printf("  %s: %u records match clang\n", k_abis[a].name, compared);
        vec_free(&recs);
        vec_free(&lines);
        types_free(&t);
        free(dump);
    }
}

// ---- parser ----

static const char k_src[] =
    "#define FOO 0x10\n"
    "#define BAR (FOO << 2)\n"
    "#define NEG (-5)\n"
    "#define BIG 0x80000000\n"
    "#define LLV 5LL\n"
    "#define STR \"x\"\n"
    "#define FN(a, b) ((a) + (b))\n"
    "#define CAT(a, b) a##b\n"
    "#define STRINGIZE(x) #x\n"
    "#define VA(fmt, ...) printf(fmt, __VA_ARGS__)\n"
    "#define DW(x) ((DWORD)(x))\n"
    "typedef unsigned long DWORD;\n"
    "#define MASK DW(0xFFFF0000)\n"
    "#define CH 'A'\n"
    "#if defined(FOO) && FOO == 16 && !defined NOPE\n"
    "typedef int foo_ok;\n"
    "#else\n"
    "typedef int foo_bad;\n"
    "#endif\n"
    "#ifdef NOPE\n"
    "  #if 1\n bogus tokens here (\n  #endif\n"
    "#elif BAR > 10\n"
    "typedef char elif_ok;\n"
    "#else\n"
    "typedef char elif_bad;\n"
    "#endif\n"
    "typedef struct _NODE { struct _NODE* next; DWORD value; char name[FN(2, 6)]; } NODE, *PNODE;\n"
    "typedef int (__stdcall *CALLBACK_FN)(void* ctx, const char* fmt, ...);\n"
    "int __cdecl printf(const char* fmt, ...);\n"
    "_Check_return_ void* WINAPI CreateThing(_In_ const wchar_t* name, _Out_opt_ DWORD* flags, IN OPTIONAL int x);\n"
    "enum Color { RED, GREEN = 5, BLUE, MAX_COLOR = BLUE * 2, NEG_C = -1 };\n"
    "enum Color CAT(get, Color)(void);\n"
    "__declspec(noreturn) void die(int code);\n"
    "void (*signal(int sig, void (*func)(int)))(int);\n"
    "extern int errno_value;\n"
    "static __inline int inl(int x) { return x * 2; }\n"
    "struct BAD { int x } ;\n"
    "typedef long long after_error;\n"
    "#pragma pack(push, 1)\n"
    "struct PACKED { char c; int i; };\n"
    "#pragma pack(pop)\n"
    "struct UNPACKED { char c; int i; };\n"
    "struct ANON { union { int a; float b; }; struct { short lo, hi; } parts; int bits : 3; };\n"
    "typedef void (CALLBACK *TIMERPROC)(void* hwnd, unsigned msg, DWORD_PTR_unknown id);\n"
    "char str_test[sizeof(STRINGIZE(abc))];\n"
    "int arr2[2][3];\n"
    "const char* const cpc;\n"
    "typedef struct { int x; } ANON_T, *PANON_T;\n"
    "static_assert(sizeof(NODE) == 24, \"size\");\n"
    "extern \"C\" { int in_extern_c(void); }\n"
    "unsigned __int64 __fastcall u64fn(unsigned short a, signed char b, long double c);\n";

TEST(test_types_parse, "types parser") {
    TypeTable t;
    types_init(&t, ABI_WIN64);
    ParseResult res;
    types_parse(&t, k_src, sizeof(k_src) - 1, nullptr, &res);
    CHECKF(res.errors == 2, "expected 2 errors (BAD, TIMERPROC), got %u:\n%s", res.errors, res.messages);
    auto cval = [&](const char* n) -> const Const* {
        const u32 k = types_find_const(&t, n);
        return k ? &t.consts.data[k] : nullptr;
    };
    CHECK(cval("FOO") && cval("FOO")->value == 16 && const_size(*cval("FOO")) == 4 && (const_flags(*cval("FOO")) & CF_HEX));
    CHECK(cval("BAR") && cval("BAR")->value == 64);
    CHECK(cval("NEG") && (i64)cval("NEG")->value == -5 && (const_flags(*cval("NEG")) & CF_SIGNED));
    CHECK(cval("BIG") && cval("BIG")->value == 0x80000000ull && const_size(*cval("BIG")) == 4 && !(const_flags(*cval("BIG")) & CF_SIGNED));
    CHECK(cval("LLV") && const_size(*cval("LLV")) == 8);
    CHECK(!cval("STR") && !cval("FN"));
    CHECK(cval("MASK") && cval("MASK")->value == 0xFFFF0000ull && const_size(*cval("MASK")) == 4);
    CHECK(cval("CH") && cval("CH")->value == 'A');
    CHECK(types_find_typedef(&t, "foo_ok") && !types_find_typedef(&t, "foo_bad"));
    CHECK(types_find_typedef(&t, "elif_ok") && !types_find_typedef(&t, "elif_bad"));
    const u32 node = types_find(&t, "NODE");
    CHECK(node && type_size(&t, node) == 24);
    const Member* name = member_named(&t, node, "name");
    CHECK(name && name->offset == 12 && type_get(&t, name->type)->count == 8);
    CHECK(!strcmp(print(&t, types_find(&t, "PNODE")), "PNODE"));
    CHECK(!strcmp(print(&t, type_get(&t, types_find(&t, "PNODE"))->base), "struct _NODE *"));
    const u32 cb = types_find(&t, "CALLBACK_FN");
    CHECK(!strcmp(print(&t, type_get(&t, cb)->base, "f"), "int (__stdcall *f)(void *ctx, const char *fmt, ...)"));
    const u32 dp = types_find_decl(&t, "printf");
    CHECK(dp && !strcmp(print(&t, t.decls.data[dp].type, "printf"), "int __cdecl printf(const char *fmt, ...)"));
    const u32 dc = types_find_decl(&t, "CreateThing");
    CHECK(dc && !strcmp(print(&t, t.decls.data[dc].type, "CreateThing"),
                         "void *__stdcall CreateThing(const wchar_t *name, DWORD *flags, int x)"));
    const u32 color = types_find(&t, "enum Color");
    const Type* ce = type_get(&t, color);
    CHECK(color && ce->count == 5 && type_size(&t, color) == 4);
    if (ce->count == 5) {
        const Const* cs = type_consts(&t, ce);
        CHECK(cs[1].value == 5 && cs[2].value == 6 && cs[3].value == 12 && (i64)cs[4].value == -1);
    }
    CHECK(cval("GREEN") && const_owner(*cval("GREEN")) == color);
    u32 hits[8];
    const u32 nh = types_consts_by_value(&t, 5, 4, hits, 8);
    bool green = false;
    for (u32 i = 0; i < nh && i < 8; ++i) green |= hits[i] == types_find_const(&t, "GREEN");
    CHECK(green);
    CHECK(types_find_decl(&t, "getColor"));
    const u32 die = types_find_decl(&t, "die");
    CHECK(die && (type_get(&t, t.decls.data[die].type)->flags & TF_NORETURN));
    const u32 sig = types_find_decl(&t, "signal");
    CHECK(sig && !strcmp(print(&t, t.decls.data[sig].type, "signal"), "void (*signal(int sig, void (*func)(int)))(int)"));
    const u32 ev = types_find_decl(&t, "errno_value");
    CHECK(ev && t.decls.data[ev].kind == DECL_VAR);
    const u32 inl = types_find_decl(&t, "inl");
    CHECK(inl && (t.decls.data[inl].flags & DF_INLINE));
    CHECK(types_find_typedef(&t, "after_error"));
    CHECK(type_size(&t, types_find(&t, "struct PACKED")) == 5 && type_size(&t, types_find(&t, "struct UNPACKED")) == 8);
    const u32 anon = types_find(&t, "struct ANON");
    CHECK(anon && type_size(&t, anon) == 12 && member_named(&t, anon, "parts")->offset == 4);
    CHECK(type_get(&t, anon)->count == 3 && (type_members(&t, type_get(&t, anon))[0].flags & MF_ANON));
    const u32 st = types_find_decl(&t, "str_test");
    CHECK(st && type_get(&t, t.decls.data[st].type)->count == 4);
    CHECK(!strcmp(print(&t, t.decls.data[types_find_decl(&t, "arr2")].type, "a"), "int a[2][3]"));
    CHECK(!strcmp(print(&t, t.decls.data[types_find_decl(&t, "cpc")].type), "const char *const"));
    CHECK(!strcmp(print(&t, types_find(&t, "PANON_T")), "PANON_T"));
    CHECK(types_find_decl(&t, "in_extern_c"));
    const u32 u64fn = types_find_decl(&t, "u64fn");
    CHECK(u64fn && !strcmp(print(&t, t.decls.data[u64fn].type, "u64fn"),
                           "unsigned long long __fastcall u64fn(unsigned short a, signed char b, long double c)"));

    char err[256], nm[64];
    const u32 pa = types_parse_type(&t, "int (*)[3]", err, sizeof(err));
    CHECK(pa && !strcmp(print(&t, pa), "int (*)[3]") && type_size(&t, pa) == 8);
    CHECK(types_parse_type(&t, "struct _NODE *", err, sizeof(err)) == types_pointer(&t, types_find(&t, "struct _NODE")));
    CHECK(types_parse_type(&t, "unsigned long long", err, sizeof(err)) == T_ULLONG);
    CHECK(types_parse_type(&t, "NO_SUCH_TYPE *", err, sizeof(err)) == 0 && err[0]);
    const u32 fd = types_parse_decl(&t, "int __stdcall frob(int a, char *b)", nm, sizeof(nm), err, sizeof(err));
    CHECK(fd && !strcmp(nm, "frob") && types_find_decl(&t, "frob") && types_effective_cc(&t, fd) == CC_WIN64);
    CHECK(types_parse_decl(&t, "struct NEWS { int a; char b; }", nm, sizeof(nm), err, sizeof(err)) == types_find(&t, "struct NEWS"));
    // PARSE_REPLACE through parse_decl: a user redefinition replaces the struct, same id.
    const u32 news = types_find(&t, "struct NEWS");
    types_parse_decl(&t, "struct NEWS { long long a; }", nm, sizeof(nm), err, sizeof(err));
    CHECK(types_find(&t, "struct NEWS") == news && type_size(&t, news) == 8);
    types_free(&t);
}

TEST(test_types_pp, "types preprocessor") {
    static const char src[] =
        "#define EMPTY\n"
        "#define F(x) x + 1\n"
        "#define G(x) F(x) * 2\n"
        "#define SELF SELF + 1\n"
        "#define PASTE(a, b) a ## b\n"
        "#define LIST(first, ...) first, ## __VA_ARGS__\n"
        "#define NOARGS() 7\n"
        "enum { E1 = G(3), E2 = PASTE(1, 0), E3 = NOARGS() EMPTY, LIST(E4 = 4), LIST(E5 = 6, E11 = 11) };\n"
        "#define LATER 3\n"
        "#undef LATER\n"
        "#define LATER 4\n"
        "#pragma push_macro(\"LATER\")\n"
        "#undef LATER\n"
        "#define LATER 9\n"
        "enum { E6 = LATER };\n"
        "#pragma pop_macro(\"LATER\")\n"
        "enum { E7 = LATER };\n"
        "#if (1 ? 2 : 3) == 2 && (0x10 >> 4) == 1 && -1 < 0 && 1u > 0 && !(0) && (5 % 3 == 2)\n"
        "enum { E8 = 1 };\n"
        "#endif\n"
        "#if __has_include(<definitely_missing_header.h>) || UNDEFINED_THING(3)\n"
        "enum { E9 = 1 };\n"
        "#endif\n"
        "#define LONGLINE 1 + \\\n 2\n"
        "enum { E10 = LONGLINE }; /* comment\n spanning */ // and a line comment\n"
        "_Pragma(\"pack(push, 2)\") struct PP2 { char c; int i; }; __pragma(pack(pop)) struct PP4 { char c; int i; };\n";
    TypeTable t;
    types_init(&t, ABI_WIN32);
    ParseResult res;
    types_parse(&t, src, sizeof(src) - 1, nullptr, &res);
    CHECKF(res.errors == 0, "%s", res.messages);
    auto v = [&](const char* n) -> i64 { const u32 k = types_find_const(&t, n); return k ? (i64)t.consts.data[k].value : -999; };
    CHECK(v("E1") == 5 && v("E2") == 10 && v("E3") == 7 && v("E4") == 4 && v("E5") == 6 && v("E11") == 11);
    CHECK(v("E6") == 9 && v("E7") == 4 && v("E8") == 1 && v("E9") == -999 && v("E10") == 3);
    CHECK(v("LATER") == 4);
    CHECK(type_size(&t, types_find(&t, "struct PP2")) == 6 && type_size(&t, types_find(&t, "struct PP4")) == 8);
    types_free(&t);
}

// ---- printing round trip ----

static void compare_tables(const TypeTable* a, const TypeTable* b, const char* what) {
    u32 named = 0;
    for (u32 id = T_BUILTIN_COUNT; id < a->types.count; ++id) {
        const Type* x = &a->types.data[id];
        if (!x->name || (x->kind != TK_STRUCT && x->kind != TK_UNION && x->kind != TK_ENUM && x->kind != TK_TYPEDEF)) continue;
        char full[300];
        snprintf(full, sizeof(full), "%s%s", x->kind == TK_STRUCT ? "struct " : x->kind == TK_UNION ? "union " :
                                             x->kind == TK_ENUM ? "enum " : "", types_str(a, x->name));
        const u32 y = types_find(b, full);
        CHECKF(y, "%s: %s missing", what, full);
        if (!y) continue;
        ++named;
        CHECKF(type_size(a, id) == type_size(b, y) && type_align(a, id) == type_align(b, y), "%s: %s size %u/%u vs %u/%u", what, full,
               type_size(a, id), type_align(a, id), type_size(b, y), type_align(b, y));
        const Type* bx = type_get(b, types_resolve(b, y));
        const Type* ax = type_get(a, types_resolve(a, id));
        CHECKF(ax->count == bx->count, "%s: %s count %u vs %u", what, full, ax->count, bx->count);
        if ((ax->kind == TK_STRUCT || ax->kind == TK_UNION) && ax->count == bx->count) {
            for (u32 i = 0; i < ax->count; ++i) {
                const Member& ma = type_members(a, ax)[i];
                const Member& mb = type_members(b, bx)[i];
                CHECKF(ma.offset == mb.offset && ma.bit_offset == mb.bit_offset && ma.bit_width == mb.bit_width &&
                       !strcmp(types_str(a, ma.name), types_str(b, mb.name)), "%s: %s member %u", what, full, i);
            }
        }
    }
    for (u32 i = 1; i < a->decls.count; ++i) {
        const char* n = types_str(a, a->decls.data[i].name);
        const u32 d = types_find_decl(b, n);
        CHECKF(d, "%s: decl %s missing", what, n);
        if (!d) continue;
        char pa[512], pb[512];
        types_print(a, a->decls.data[i].type, n, pa, sizeof(pa));
        types_print(b, b->decls.data[d].type, n, pb, sizeof(pb));
        CHECKF(!strcmp(pa, pb), "%s: %s vs %s", what, pa, pb);
    }
    for (u32 i = 1; i < a->consts.count; ++i) {
        const Const& c = a->consts.data[i];
        const u32 k = types_find_const(b, types_str(a, c.name));
        CHECKF(k && b->consts.data[k].value == c.value && const_size(b->consts.data[k]) == const_size(c),
               "%s: const %s", what, types_str(a, c.name));
    }
    CHECK(named > 0);
}

TEST(test_types_roundtrip, "types print round trip") {
    char header[512];
    fixture_path("types_layout.h", header, sizeof(header));
    for (u32 pass = 0; pass < 2; ++pass) {
        TypeTable a, b;
        types_init(&a, pass ? ABI_SYSV64 : ABI_WIN64);
        types_init(&b, a.abi);
        ParseResult res;
        if (pass == 0) types_parse(&a, k_src, sizeof(k_src) - 1, nullptr, &res);
        else types_parse_file(&a, header, nullptr, &res);
        Vec<char> text = {};
        types_export_header(&a, &text);
        ParseResult res2;
        types_parse(&b, text.data, text.count, nullptr, &res2);
        CHECKF(res2.errors == 0, "re-parse errors:\n%s", res2.messages);
        if (res2.errors && g_verbose) printf("%.*s\n", (int)text.count, text.data);
        compare_tables(&a, &b, pass ? "layout.h" : "k_src");
        vec_free(&text);
        types_free(&a);
        types_free(&b);
    }
}

// ---- archives ----

TEST(test_types_archive, "types archive") {
    TypeTable a;
    types_init(&a, ABI_WIN64);
    ParseResult res;
    types_parse(&a, k_src, sizeof(k_src) - 1, nullptr, &res);
    snprintf(a.name, sizeof(a.name), "test-lib");
    Vec<u8> blob = {};
    CHECK(types_serialize(&a, &blob) && blob.count > 0);
    TypeTable b;
    char err[256];
    CHECKF(types_load_buffer(&b, blob.data, blob.count, err, sizeof(err)), "%s", err);
    CHECK(!strcmp(b.name, "test-lib") && b.abi == ABI_WIN64);
    compare_tables(&a, &b, "load_buffer");
    u32 hits[4];
    CHECK(types_consts_by_value(&b, 64, 4, hits, 4) >= 1);

    // Mapped load from a file, then edits (copy on write).
    char path[512];
    fixture_path("types_test.pgtypes", path, sizeof(path));
    CHECKF(types_save(&a, path, err, sizeof(err)), "%s", err);
    TypeTable m;
    CHECKF(types_load(&m, path, err, sizeof(err)), "%s", err);
    CHECK(m.mapped);
    compare_tables(&a, &m, "mapped");
    CHECK(types_consts_by_value(&m, 64, 4, hits, 4) >= 1);
    const u32 p = types_pointer(&m, types_find(&m, "NODE"));
    CHECK(p && !m.mapped && types_find(&m, "PNODE") && type_size(&m, types_find(&m, "NODE")) == 24);
    types_free(&m);

    // Copy one type with its closure into another ABI.
    TypeTable c;
    types_init(&c, ABI_WIN32);
    const u32 node = types_copy(&c, &a, types_find(&a, "PNODE"), nullptr);
    CHECK(node && type_size(&c, types_find(&c, "struct _NODE")) == 16 && types_find(&c, "PNODE") == node);
    CHECK(types_merge(&c, &a) && types_find_decl(&c, "CreateThing") && types_find_const(&c, "MASK"));
    CHECK(type_size(&c, types_find(&c, "struct ANON")) == 12 && type_size(&c, types_find(&c, "CALLBACK_FN")) == 4);
    types_free(&c);

    // Mutation fuzzing: corrupted archives are rejected or load into something usable, never crash.
    u64 x = 0x9E3779B97F4A7C15ull;
    auto rnd = [&]() { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; };
    Vec<u8> mut = {};
    vec_reserve(&mut, blob.count);
    u32 loaded = 0;
    for (u32 it = 0; it < 1500; ++it) {
        memcpy(mut.data, blob.data, blob.count);
        mut.count = blob.count;
        const u32 edits = 1 + (u32)(rnd() % 8);
        for (u32 e = 0; e < edits && mut.count; ++e) {
            const u32 at = (u32)(rnd() % mut.count);
            switch (rnd() % 4) {
            case 0: mut.data[at] = (u8)rnd(); break;
            case 1: if (at + 4 <= mut.count) { const u32 v = (u32)rnd() % 64; memcpy(mut.data + at, &v, 4); } break;
            case 2: if (at + 4 <= mut.count) { const u32 v = 0xFFFFFFFFu - (u32)(rnd() % 4); memcpy(mut.data + at, &v, 4); } break;
            case 3: mut.count = at; break;
            }
        }
        TypeTable f;
        if (!types_load_buffer(&f, mut.data, mut.count, err, sizeof(err))) continue;
        ++loaded;
        Vec<char> text = {};
        types_export_header(&f, &text);
        types_relayout(&f, ABI_SYSV32);
        DataField fields[64];
        for (u32 id = 1; id < f.types.count; id += 7) types_data_layout(&f, id, fields, 64, 8);
        types_pointer(&f, T_INT);
        vec_free(&text);
        types_free(&f);
    }
    if (g_verbose) printf("  fuzz: %u of 1500 mutated archives loaded\n", loaded);
    vec_free(&mut);
    vec_free(&blob);
    types_free(&b);
    types_free(&a);
}

// ---- applying types ----

TEST(test_types_apply, "types apply to data") {
    static const char src[] =
        "typedef struct _HDR { unsigned long long Signature; unsigned Revision; unsigned HeaderSize; } HDR;\n"
        "typedef struct _TBL { HDR Hdr; void* Vendor; struct { short a, b; } pairs[3]; unsigned flags : 3; unsigned mode : 5; } TBL;\n";
    TypeTable t;
    types_init(&t, ABI_WIN64);
    ParseResult res;
    types_parse(&t, src, sizeof(src) - 1, nullptr, &res);
    CHECK(res.errors == 0);
    const u32 tbl = types_find(&t, "TBL");
    CHECK(type_size(&t, tbl) == 40);
    DataField f[64];
    const u32 n = types_data_layout(&t, tbl, f, 64);
    // TBL, Hdr, 3 fields, Vendor, pairs, 3 x (elem, a, b), flags, mode
    CHECK(n == 1 + 1 + 3 + 1 + 1 + 9 + 2);
    CHECK(f[0].depth == 0 && f[0].expanded && f[1].depth == 1 && !strcmp(types_str(&t, f[1].name), "Hdr"));
    CHECK(f[3].offset == 8 && f[3].size == 4);
    CHECK(f[n - 1].bit_offset == 3 && f[n - 1].bit_width == 5 && f[n - 1].offset == 36);
    char path[128];
    u32 off = 0;
    u32 ft = types_field_at(&t, tbl, 12, 4, path, sizeof(path), &off);
    CHECK(ft && !strcmp(path, "Hdr.HeaderSize") && off == 12);
    ft = types_field_at(&t, tbl, 30, 2, path, sizeof(path), &off);
    CHECK(ft == T_SHORT && !strcmp(path, "pairs[1].b") && off == 30);
    ft = types_field_at(&t, tbl, 0, 16, path, sizeof(path), &off);
    CHECK(ft == types_find(&t, "HDR") && !strcmp(path, "Hdr"));
    CHECK(types_field_at(&t, tbl, 40, 4, path, sizeof(path), &off) == 0);
    types_free(&t);
}

// ---- real SDK headers through the own preprocessor (no clang) ----

TEST(test_types_windows_h, "types windows.h (own preprocessor)") {
    char path[512];
    u32 len = 0;
    char* dirs_txt = read_text(fixture_path("types_sdk_dirs.txt", path, sizeof(path)), &len);
    if (!dirs_txt || !len) {
        printf("  skipped: no Windows SDK / MSVC headers found\n");
        free(dirs_txt);
        return;
    }
    const char* dirs[8];
    u32 nd = 0;
    for (char* p = dirs_txt; *p && nd < 8;) {
        char* e = strchr(p, '\n');
        if (e) *e = 0;
        for (char* c = p; *c; ++c) {
            if (*c == '/') *c = '\\';
            if (*c == '\r') *c = 0;
        }
        if (*p) dirs[nd++] = p;
        if (!e) break;
        p = e + 1;
    }
    static const char src[] = "#define WIN32_LEAN_AND_MEAN\n#include <windows.h>\n#include <winternl.h>\n";
    static const struct { Abi abi; u32 context; u8 cc; } k_cases[] = { { ABI_WIN64, 1232, CC_WIN64 }, { ABI_WIN32, 716, CC_STDCALL } };
    for (u32 c = 0; c < ARRAY_COUNT(k_cases); ++c) {
        TypeTable t;
        types_init(&t, k_cases[c].abi);
        ParseOptions o = {};
        o.include_dirs = dirs;
        o.include_dir_count = nd;
        ParseResult res;
        const u64 t0 = GetTickCount64();
        types_parse(&t, src, sizeof(src) - 1, &o, &res);
        CHECKF(res.errors == 0 && res.decls > 1000, "%s: %u errors\n%s", abi_name(k_cases[c].abi), res.errors, res.messages);
        const u32 cf = types_find_decl(&t, "CreateFileW");
        CHECK(cf && type_get(&t, t.decls.data[cf].type)->count == 7 && types_effective_cc(&t, t.decls.data[cf].type) == k_cases[c].cc);
        CHECKF(type_size(&t, types_find(&t, "CONTEXT")) == k_cases[c].context, "CONTEXT is %u bytes", type_size(&t, types_find(&t, "CONTEXT")));
        const u32 gr = types_find_const(&t, "GENERIC_READ");
        CHECK(gr && t.consts.data[gr].value == 0x80000000ull);
        const u32 mp = types_find_const(&t, "MAX_PATH");
        CHECK(mp && t.consts.data[mp].value == 260);
        CHECK(types_find(&t, "struct _PEB") && types_find_decl(&t, "NtQueryInformationProcess"));
        if (g_verbose)
            printf("  %s: %u decls, %u typedefs, %u records, %u constants, %u warnings, %llu ms\n", abi_name(k_cases[c].abi),
                   res.decls, res.typedefs, res.records, res.consts, res.warnings, (unsigned long long)(GetTickCount64() - t0));
        types_free(&t);
    }
    free(dirs_txt);
}
// ---- bundled libraries (data/typelibs) ----

static u32 size_of(const TypeTable* t, const char* name) { return type_size(t, types_find(t, name)); }

static u32 offset_of(const TypeTable* t, const char* type, const char* member) {
    const Member* m = member_named(t, types_find(t, type), member);
    return m ? m->offset : ~0u;
}

TEST(test_types_typelibs, "types bundled libraries") {
    char dir[1024];
    if (!typelib_dir(dir, sizeof(dir))) {
        printf("  skipped: data/typelibs not found\n");
        return;
    }
    TypeLibSet s;
    const TypeTable* lib = nullptr;
    char buf[512];

    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&a);
    CHECK(typelibs_open(&s, ABI_WIN64) == 2);
    QueryPerformanceCounter(&b);
    if (g_verbose) printf("  win64 libraries opened in %.1f ms\n", (b.QuadPart - a.QuadPart) * 1000.0 / f.QuadPart);
    u32 d = typelibs_find_proto(&s, "CreateFileW", &lib);
    CHECK(d && lib == &s.libs[0]);
    if (d) {
        const u32 ft = lib->decls.data[d].type;
        CHECK(type_get(lib, ft)->count == 7 && types_effective_cc(lib, ft) == CC_WIN64);
        types_print(lib, ft, "CreateFileW", buf, sizeof(buf));
        CHECKF(!strncmp(buf, "HANDLE __stdcall CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess", 70), "%s", buf);
    }
    d = typelibs_find_proto(&s, "__imp_NtQueryInformationProcess", &lib);
    CHECK(d && lib == &s.libs[0]);
    d = typelibs_find_proto(&s, "printf", &lib);
    CHECK(d && lib == &s.libs[1] && (type_get(lib, lib->decls.data[d].type)->flags & TF_VARARGS));
    const TypeTable* w = &s.libs[0];
    CHECK(size_of(w, "CONTEXT") == 1232 && size_of(w, "IMAGE_NT_HEADERS64") == 264 && size_of(w, "IMAGE_DOS_HEADER") == 64);
    CHECK(size_of(w, "IMAGE_SECTION_HEADER") == 40 && size_of(w, "SYSTEM_INFO") == 48 && size_of(w, "STARTUPINFOW") == 104);
    CHECK(size_of(w, "PROCESS_INFORMATION") == 24 && size_of(w, "OVERLAPPED") == 32 && size_of(w, "WSADATA") == 408);
    CHECK(size_of(w, "struct sockaddr_in") == 16 && size_of(w, "GUID") == 16 && size_of(w, "CRITICAL_SECTION") == 40);
    CHECK(size_of(w, "PEB") > 0 && offset_of(w, "IMAGE_NT_HEADERS64", "OptionalHeader") == 24);
    u32 hits[16];
    u32 n = types_consts_by_value(&s.libs[0], 0xC0000022, 4, hits, 16);
    bool found = false;
    for (u32 i = 0; i < n && i < 16; ++i) found |= !strcmp(types_str(w, w->consts.data[hits[i]].name), "STATUS_ACCESS_DENIED");
    CHECK(found);
    const u32 gr = types_find_const(w, "GENERIC_READ");
    CHECK(gr && w->consts.data[gr].value == 0x80000000ull && const_size(w->consts.data[gr]) == 4);
    typelibs_close(&s);

    CHECK(typelibs_open(&s, ABI_WIN32) == 2);
    d = typelibs_find_proto(&s, "_CreateFileW@28", &lib);
    CHECK(d && types_effective_cc(lib, lib->decls.data[d].type) == CC_STDCALL);
    w = &s.libs[0];
    CHECK(size_of(w, "CONTEXT") == 716 && size_of(w, "IMAGE_NT_HEADERS32") == 248 && size_of(w, "WSADATA") == 400);
    CHECK(size_of(w, "SYSTEM_INFO") == 36 && size_of(w, "PROCESS_INFORMATION") == 16 && size_of(w, "CRITICAL_SECTION") == 24);
    typelibs_close(&s);

    static const struct { Abi abi; u32 stat, sigaction, dirent, jmpbuf, addrinfo, mutex; } k_posix[] = {
        { ABI_SYSV64, 144, 152, 280, 200, 48, 40 }, { ABI_SYSV32, 88, 140, 268, 156, 32, 24 },
    };
    for (u32 i = 0; i < 2; ++i) {
        CHECK(typelibs_open(&s, k_posix[i].abi) == 1);
        const TypeTable* p = &s.libs[0];
        CHECKF(size_of(p, "struct stat") == k_posix[i].stat && size_of(p, "struct sigaction") == k_posix[i].sigaction &&
               size_of(p, "struct dirent") == k_posix[i].dirent && size_of(p, "jmp_buf") == k_posix[i].jmpbuf &&
               size_of(p, "struct addrinfo") == k_posix[i].addrinfo && size_of(p, "pthread_mutex_t") == k_posix[i].mutex,
               "posix %u: stat %u sigaction %u dirent %u jmp_buf %u addrinfo %u mutex %u", i, size_of(p, "struct stat"),
               size_of(p, "struct sigaction"), size_of(p, "struct dirent"), size_of(p, "jmp_buf"), size_of(p, "struct addrinfo"),
               size_of(p, "pthread_mutex_t"));
        CHECK(size_of(p, "siginfo_t") == 128 && size_of(p, "struct epoll_event") == 12 && size_of(p, "struct sockaddr_storage") == 128);
        CHECK(typelibs_find_proto(&s, "fopen@GLIBC_2.2.5", &lib) && typelibs_find_proto(&s, "__libc_start_main", &lib));
        typelibs_close(&s);
    }

    {
        // Every bundled archive loads (with the reason when it doesn't).
        static const char* const k_names[] = { "win32-x64", "win32-x86", "ucrt-x64", "ucrt-x86", "posix-x64", "posix-x86", "uefi-x64" };
        for (u32 i = 0; i < ARRAY_COUNT(k_names); ++i) {
            char path[1200], err[256];
            snprintf(path, sizeof(path), "%s\\%s.pgtypes", dir, k_names[i]);
            TypeTable t;
            CHECKF(types_load(&t, path, err, sizeof(err)), "%s: %s", k_names[i], err);
            types_free(&t);
        }
    }
    // macOS: darwin-x64 (Darwin libc layouts, mach, dispatch, CoreFoundation, objc runtime); no posix fallback.
    CHECK(typelibs_open(&s, ABI_DARWIN64) == 1 && !strcmp(s.libs[0].name, "darwin-x64"));
    if (s.count) {
        const TypeTable* m = &s.libs[0];
        CHECK(size_of(m, "struct stat") == 144 && size_of(m, "struct dirent") == 1048 && size_of(m, "struct sigaction") == 16);
        CHECK(size_of(m, "siginfo_t") == 104 && size_of(m, "struct sockaddr") == 16 && size_of(m, "struct sockaddr_in6") == 28);
        CHECK(size_of(m, "struct addrinfo") == 48 && offset_of(m, "struct addrinfo", "ai_addr") == 32);
        CHECK(size_of(m, "struct msghdr") == 48 && size_of(m, "struct passwd") == 72 && size_of(m, "jmp_buf") == 148);
        CHECK(size_of(m, "pthread_mutex_t") == 64 && size_of(m, "struct utsname") == 1280 && size_of(m, "struct mach_header_64") == 32);
        CHECK(size_of(m, "mach_msg_header_t") == 24 && size_of(m, "CFRange") == 16 && size_of(m, "struct objc_super") == 16);
        CHECK(typelibs_find_proto(&s, "_stat$INODE64", &lib) && typelibs_find_proto(&s, "_dispatch_once", &lib));
        const u32 ms = typelibs_find_proto(&s, "_objc_msgSend", &lib);
        CHECK(ms && (type_get(lib, lib->decls.data[ms].type)->flags & TF_VARARGS));
        const u32 ea = types_find_const(m, "EAGAIN");
        CHECK(ea && m->consts.data[ea].value == 35 && types_find_const(m, "MAP_ANON") && !types_find_decl(m, "epoll_wait"));
    }
    typelibs_close(&s);
    if (!typelibs_open(&s, ABI_UEFI)) {
        CHECK(!"uefi-x64 missing");
        return;
    }
    const TypeTable* u = &s.libs[0];
    CHECK(offset_of(u, "EFI_SYSTEM_TABLE", "BootServices") == 0x60 && offset_of(u, "EFI_BOOT_SERVICES", "LocateProtocol") == 0x140);
    CHECK(offset_of(u, "EFI_RUNTIME_SERVICES", "GetVariable") == 0x48 && size_of(u, "EFI_MEMORY_DESCRIPTOR") == 40);
    char path[128];
    u32 off = 0;
    const u32 ft = types_field_at(u, types_find(u, "EFI_BOOT_SERVICES"), 0x140, 8, path, sizeof(path), &off);
    CHECK(ft && !strcmp(path, "LocateProtocol") && !strcmp(type_name(u, ft), "EFI_LOCATE_PROTOCOL"));
    const u32 le = types_find_const(u, "EFI_LOAD_ERROR");
    CHECK(le && u->consts.data[le].value == 0x8000000000000001ull && const_size(u->consts.data[le]) == 8);
    typelibs_close(&s);
}
TEST(test_types_typelib_roundtrip, "types bundled library round trip") {
    TypeLibSet s;
    if (!typelibs_open(&s, ABI_WIN64)) {
        printf("  skipped: data/typelibs not found\n");
        return;
    }
    // The whole Win32 library as a header, parsed back: every type, constant and prototype must survive.
    Vec<char> text = {};
    types_export_header(&s.libs[0], &text);
    TypeTable b;
    types_init(&b, ABI_WIN64);
    ParseResult res;
    types_parse(&b, text.data, text.count, nullptr, &res);
    CHECKF(res.errors == 0, "%u errors\n%s", res.errors, res.messages);
    const u32 before = g_failures;
    compare_tables(&s.libs[0], &b, "win32-x64");
    if (g_verbose) printf("  %u KB header, %u types re-parsed, %u new failures\n", text.count / 1024, b.types.count, g_failures - before);
    vec_free(&text);
    types_free(&b);
    typelibs_close(&s);
}
// ---- parser robustness ----

TEST(test_types_parse_fuzz, "types parser fuzz") {
    char header[512];
    u32 hlen = 0;
    char* layout_h = read_text(fixture_path("types_layout.h", header, sizeof(header)), &hlen);
    const char* seeds[2] = { k_src, layout_h ? layout_h : k_src };
    const u32 seed_len[2] = { (u32)sizeof(k_src) - 1, layout_h ? hlen : (u32)sizeof(k_src) - 1 };
    static const char* const k_snippets[] = { "(", ")", "{", "}", "[", "]", ";", ",", "*", "#define X X X\n", "#if 1\n",
                                              "#endif\n", "struct ", "typedef ", "__declspec(", "__attribute__((", ":", "...",
                                              "#include \"types_layout.h\"\n", "\\\n", "'", "\"", "/*", "#define F(a) F(a a)\n" };
    u64 x = 0x243F6A8885A308D3ull;
    auto rnd = [&]() { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; };
    Vec<char> buf = {};
    u32 parsed = 0;
    for (u32 it = 0; it < 400; ++it) {
        const u32 s = it & 1;
        buf.count = 0;
        tt_test_append(&buf, seeds[s], seed_len[s]);
        const u32 edits = 1 + (u32)(rnd() % 6);
        for (u32 e = 0; e < edits && buf.count; ++e) {
            const u32 at = (u32)(rnd() % buf.count);
            const u32 kind = (u32)(rnd() % 3);
            if (kind == 0) {
                const u32 n = 1 + (u32)(rnd() % 16);
                const u32 end = at + n < buf.count ? at + n : buf.count;
                memmove(buf.data + at, buf.data + end, buf.count - end);
                buf.count -= end - at;
            } else {
                const char* sn = kind == 1 ? k_snippets[rnd() % ARRAY_COUNT(k_snippets)] : nullptr;
                char one = (char)(rnd() % 96 + 32);
                const u32 n = sn ? (u32)strlen(sn) : 1;
                if (!vec_reserve(&buf, buf.count + n)) break;
                memmove(buf.data + at + n, buf.data + at, buf.count - at);
                memcpy(buf.data + at, sn ? sn : &one, n);
                buf.count += n;
            }
        }
        TypeTable t;
        types_init(&t, it % 3 == 0 ? ABI_SYSV32 : ABI_WIN64);
        ParseOptions o = {};
        o.filename = header;
        ParseResult res;
        types_parse(&t, buf.data ? buf.data : "", buf.count, &o, &res);
        Vec<char> text = {};
        types_export_header(&t, &text);
        DataField fields[32];
        for (u32 id = T_BUILTIN_COUNT; id < t.types.count; id += 5) types_data_layout(&t, id, fields, 32, 4);
        parsed += res.errors == 0;
        vec_free(&text);
        types_free(&t);
    }
    if (g_verbose) printf("  %u of 400 mutated inputs parsed without errors\n", parsed);
    CHECK(true);
    vec_free(&buf);
    free(layout_h);
}
