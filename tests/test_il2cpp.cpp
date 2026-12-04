// Unity IL2CPP (fmt/il2cpp/il2.h): synthetic global-metadata.dat files written here for every layout version (24.0,
// 24.2, 24.4/24.5, 27, 29, 31) next to the il2cpp_fx.c fixture DLLs (one per version, tests/fixtures/il2cpp.cmake), laid
// out like a Unity build (GameAssembly.dll + Game_Data/il2cpp_data/Metadata/). Checks method / usage names against the
// linker map, field offsets and prototypes in the type table, wrong-magic / unknown-version handling, and mutation fuzzing.
#include "test.h"
#include "fixtures/il2cpp_model.h"
#include "fmt/il2cpp/il2.h"
#include "api/api.h"
#include "types/convert.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

void put(Vec<u8>* v, const void* p, u32 n) {
    if (!vec_reserve(v, v->count + n)) return;
    memcpy(v->data + v->count, p, n);
    v->count += n;
}
void p32(Vec<u8>* v, u32 x) { put(v, &x, 4); }
void p16(Vec<u8>* v, u16 x) { put(v, &x, 2); }
// A 38+ variable-width index (1 / 2 / 4 bytes; -1 = all ones).
void pidx(Vec<u8>* v, i32 x, u32 w) {
    const u32 u = x < 0 ? (w == 4 ? ~0u : (1u << (8 * w)) - 1) : (u32)x;
    put(v, &u, w);
}

struct StrTab {
    Vec<u8> b;
};
u32 sadd(StrTab* s, const char* text) {
    const u32 off = s->b.count;
    put(&s->b, text, (u32)strlen(text) + 1);
    return off;
}

struct TdRow { const char* ns; const char* name; i32 byval, declaring, parent; i32 fs, fc, ms, mc, ns_start, nc; u32 bitfield, flags; };
const TdRow k_tds[IL2FX_TYPEDEFS] = {
    { "", "<Module>", 9, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0 },
    { "System", "Object", 5, -1, -1, 0, 0, 0, 1, 0, 0, 0, 0x100001 },
    { "System", "String", 4, -1, 5, 0, 0, 1, 1, 0, 0, 0, 0x100101 },
    { "System", "Int32", 2, -1, 5, 0, 0, 0, 0, 0, 0, 1, 0x102101 },
    { "System", "Single", 3, -1, 5, 0, 0, 0, 0, 0, 0, 1, 0x102101 },
    { "System", "Boolean", 1, -1, 5, 0, 0, 0, 0, 0, 0, 1, 0x102101 },
    { "System", "Void", 0, -1, 5, 0, 0, 0, 0, 0, 0, 1, 0x102101 },
    { "", "<Module>", 10, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0 },
    { "Game", "Player", 6, -1, 5, 0, 7, 2, 6, 0, 1, 0, 0x100001 },
    { "Game", "Vec2", 7, -1, 5, 7, 2, 8, 1, 0, 0, 1, 0x100109 },
    { "Game", "Boss", 8, -1, 6, 9, 1, 9, 2, 0, 0, 0, 0x100001 },
    { "", "Stats", 18, 6, 5, 10, 1, 11, 1, 0, 0, 0, 0x100002 },
};
struct MRow { const char* name; i32 decl, ret, ps, pc; u16 flags; u32 token; i32 index; };
const MRow k_methods[IL2FX_METHODS] = {
    { ".ctor", 1, 0, 0, 0, 0x1886, 0x06000001, 0 },
    { "Concat", 2, 4, 2, 2, 0x0096, 0x06000002, 1 },
    { ".ctor", 8, 0, 0, 0, 0x1886, 0x06000001, 2 },
    { "TakeDamage", 8, 0, 0, 1, 0x0086, 0x06000002, 3 },
    { "get_Speed", 8, 3, 0, 0, 0x0886, 0x06000003, 4 },
    { "Greet", 8, 4, 0, 0, 0x0086, 0x06000004, 5 },
    { "Create", 8, 6, 1, 1, 0x0096, 0x06000005, 6 },
    { "OnDeath", 8, 0, 0, 0, 0x05C6, 0x06000006, -1 },
    { "Length", 9, 3, 0, 0, 0x0086, 0x06000007, 7 },
    { "Enrage", 10, 0, 0, 0, 0x0086, 0x06000008, 8 },
    { "TakeDamage", 10, 0, 4, 1, 0x00C6, 0x06000009, 9 },
    { "Reset", 11, 0, 0, 0, 0x0086, 0x0600000A, 10 },
};
struct NRow { const char* name; i32 type; };
const NRow k_params[] = { { "dmg", 2 }, { "name", 4 }, { "a", 4 }, { "b", 4 }, { "dmg", 2 } };
const NRow k_fields[] = { { "hp", 12 }, { "speed", 13 }, { "name", 14 }, { "pos", 16 }, { "s_count", 15 }, { "s_instance", 17 },
                          { "scores", 19 }, { "x", 13 }, { "y", 13 }, { "rage", 12 }, { "kills", 12 } };
const char* const k_literals[] = { "Hello, I am a player", "RAAAGH!", "Player" };
#define USAGE_ROW(kind, index) { kind, index },
const u32 k_usages[IL2FX_USAGE_COUNT][2] = { IL2FX_USAGES(USAGE_ROW) };

// Layout version of the metadata file for a fixture version (the file can't tell sub-versions with the same layout).
u16 layout_of(u16 v) { return v >= 350 ? v : v >= 310 ? 310 : v >= 290 ? 290 : v >= 270 ? 270 : v >= 244 ? 244 : v >= 242 ? 242 : v; }

// Writes global-metadata.dat for layout `lv`, independently of the reader's tables (field lists spelled out here).
void build_meta(u16 lv, Vec<u8>* out) {
    StrTab str = {};
    sadd(&str, "");
    Vec<u8> sec[40] = {};
    enum { LIT, LITDATA, STR, METHODS, PARAMS, FIELDS, NESTED, TYPEDEFS, IMAGES, ASMS, ULISTS, UPAIRS, FREFS };
    // 38+: narrow indices (this model's tables all fit in one byte); 39 also narrows ParameterIndex
    const u32 ti = lv >= 380 ? 1 : 4, tdi = ti, gci = ti, pi = lv >= 390 ? 1 : 4;
    u32 counts_of[40] = {};
    // literals (35+: no length, one extra entry marking the end of the data)
    for (u32 i = 0; i < ARRAY_COUNT(k_literals); ++i) {
        if (lv <= 310) p32(&sec[LIT], (u32)strlen(k_literals[i]));
        p32(&sec[LIT], sec[LITDATA].count);
        put(&sec[LITDATA], k_literals[i], (u32)strlen(k_literals[i]));
    }
    counts_of[LIT] = ARRAY_COUNT(k_literals);
    if (lv >= 350) { p32(&sec[LIT], sec[LITDATA].count); ++counts_of[LIT]; }
    counts_of[LITDATA] = sec[LITDATA].count;
    // methods
    for (const MRow& m : k_methods) {
        Vec<u8>* v = &sec[METHODS];
        p32(v, sadd(&str, m.name)); pidx(v, m.decl, tdi); pidx(v, m.ret, ti);
        if (lv >= 310) p32(v, 0x08000000);                 // returnParameterToken
        pidx(v, m.ps, pi);
        if (lv == 240) p32(v, ~0u);                         // customAttributeIndex
        pidx(v, -1, gci);                                   // genericContainerIndex
        if (lv <= 241) { p32(v, (u32)m.index); p32(v, ~0u); p32(v, ~0u); p32(v, ~0u); p32(v, 0); }
        p32(v, m.token); p16(v, m.flags); p16(v, 0); p16(v, 0xFFFF); p16(v, (u16)m.pc);
    }
    u32 tok = 0x08000001;
    for (const NRow& p : k_params) {
        p32(&sec[PARAMS], sadd(&str, p.name)); p32(&sec[PARAMS], tok++);
        if (lv == 240) p32(&sec[PARAMS], ~0u);
        pidx(&sec[PARAMS], p.type, ti);
    }
    tok = 0x04000001;
    for (const NRow& f : k_fields) {
        p32(&sec[FIELDS], sadd(&str, f.name)); pidx(&sec[FIELDS], f.type, ti);
        if (lv == 240) p32(&sec[FIELDS], ~0u);
        p32(&sec[FIELDS], tok++);
    }
    p32(&sec[NESTED], 11);                                  // Player's nested types: Stats
    for (u32 i = 0; i < IL2FX_TYPEDEFS; ++i) {
        const TdRow& t = k_tds[i];
        Vec<u8>* v = &sec[TYPEDEFS];
        p32(v, sadd(&str, t.name)); p32(v, t.ns[0] ? sadd(&str, t.ns) : 0);
        if (lv == 240) p32(v, ~0u);
        pidx(v, t.byval, ti);
        if (lv < 270) p32(v, (u32)t.byval);                 // byrefTypeIndex
        pidx(v, t.declaring, ti); pidx(v, t.parent, ti);
        if (lv <= 310) p32(v, ~0u);                         // elementTypeIndex
        if (lv <= 241) { p32(v, ~0u); p32(v, 0); }
        pidx(v, -1, gci); p32(v, t.flags);
        p32(v, t.fc ? (u32)t.fs : ~0u); p32(v, t.mc ? (u32)t.ms : ~0u); p32(v, ~0u); p32(v, ~0u);
        p32(v, t.nc ? (u32)t.ns_start : ~0u); p32(v, ~0u); p32(v, ~0u); p32(v, ~0u);
        p16(v, (u16)t.mc); p16(v, 0); p16(v, (u16)t.fc); p16(v, 0); p16(v, (u16)t.nc); p16(v, 0); p16(v, 0); p16(v, 0);
        p32(v, t.bitfield); p32(v, 0x02000001 + (i < 7 ? i : i - 7));
    }
    const char* const images[2] = { "mscorlib.dll", "Assembly-CSharp.dll" };
    const u32 starts[2] = { 0, 7 }, counts[2] = { 7, 5 };
    for (u32 i = 0; i < 2; ++i) {
        Vec<u8>* v = &sec[IMAGES];
        p32(v, sadd(&str, images[i])); p32(v, i); pidx(v, (i32)starts[i], tdi); p32(v, counts[i]); pidx(v, -1, tdi); p32(v, 0);
        p32(v, ~0u); p32(v, 1);
        if (lv >= 241) { p32(v, 0); p32(v, 0); }
        Vec<u8>* a = &sec[ASMS];
        p32(a, i); p32(a, 0x20000001);
        if (lv >= 380) p32(a, 0x00000001);                  // moduleToken
        p32(a, ~0u); p32(a, 0);
        p32(a, sadd(&str, i ? "Assembly-CSharp" : "mscorlib")); p32(a, 0);
        if (lv <= 242) p32(a, 0);                           // hashValueIndex (<= 24.3)
        p32(a, 0); p32(a, 0); p32(a, 0); p32(a, 0); p32(a, 4); p32(a, 0); p32(a, 0); p32(a, 0);
        p32(a, 0); p32(a, 0);
    }
    if (lv < 270) {
        p32(&sec[ULISTS], 0); p32(&sec[ULISTS], IL2FX_USAGE_COUNT);
        for (u32 i = 0; i < IL2FX_USAGE_COUNT; ++i) { p32(&sec[UPAIRS], i); p32(&sec[UPAIRS], k_usages[i][0] << 29 | k_usages[i][1]); }
    }
    pidx(&sec[FREFS], 6, ti); p32(&sec[FREFS], 0);        // Player.hp
    counts_of[METHODS] = IL2FX_METHODS; counts_of[PARAMS] = ARRAY_COUNT(k_params); counts_of[FIELDS] = ARRAY_COUNT(k_fields);
    counts_of[NESTED] = 1; counts_of[TYPEDEFS] = IL2FX_TYPEDEFS; counts_of[IMAGES] = 2; counts_of[ASMS] = 2; counts_of[FREFS] = 1;
    // Header: the sections in file order, each one either one of ours or empty.
    struct H { int idx; bool present; };
    const H order[] = {
        { LIT, true }, { LITDATA, true }, { STR, true }, { -1, true }, { -1, true }, { METHODS, true }, { -1, true }, { -1, true },
        { -1, true }, { -1, true }, { PARAMS, true }, { FIELDS, true }, { -1, true }, { -1, true }, { -1, true }, { NESTED, true },
        { -1, true }, { -1, true }, { -1, true }, { TYPEDEFS, true }, { -1, lv <= 241 }, { IMAGES, true }, { ASMS, true },
        { ULISTS, lv < 270 }, { UPAIRS, lv < 270 }, { FREFS, true }, { -1, true }, { -1, lv < 290 }, { -1, lv < 290 },
        { -1, lv >= 290 }, { -1, lv >= 290 }, { -1, true }, { -1, true }, { -1, true }, { -1, lv >= 270 }, { -1, true },
    };
    u32 nsec = 0;
    for (const H& h : order) nsec += h.present;
    const u32 desc = lv >= 380 ? 12 : 8;
    const u32 header = 8 + desc * nsec;
    out->count = 0;
    p32(out, IL2_SANITY);
    p32(out, lv / 10);
    u32 pos = header;
    for (const H& h : order) {
        if (!h.present) continue;
        const Vec<u8>* s = h.idx == STR ? &str.b : h.idx >= 0 ? &sec[h.idx] : nullptr;
        const u32 n = s ? s->count : 0;
        p32(out, pos); p32(out, n);
        if (desc == 12) p32(out, h.idx == STR ? n : h.idx >= 0 ? counts_of[h.idx] : 0);
        pos += (n + 3) & ~3u;
    }
    for (const H& h : order) {
        if (!h.present) continue;
        const Vec<u8>* s = h.idx == STR ? &str.b : h.idx >= 0 ? &sec[h.idx] : nullptr;
        if (!s || !s->count) continue;
        put(out, s->data, s->count);
        while (out->count & 3) { const u8 z = 0; put(out, &z, 1); }
    }
    for (Vec<u8>& v : sec) vec_free(&v);
    vec_free(&str.b);
}

bool write_file(const char* path, const void* d, u32 n) {
    FILE* f = fopen(path, "wb");
    if (!f) return false;
    const bool ok = fwrite(d, 1, n, f) == n;
    fclose(f);
    return ok;
}

// <fixtures>/il2cpp/<name>/GameAssembly.dll + Game_Data/il2cpp_data/Metadata/global-metadata.dat + globalgamemanagers.
// Tests run in parallel processes: each test uses its own folder names.
bool make_game_dir(const char* name, const char* dll, const Vec<u8>& meta, char* dll_out, u32 cap) {
    char dir[1024], p[1100];
    snprintf(dir, sizeof(dir), "%s/il2cpp", PG_FIXTURE_DIR);
    CreateDirectoryA(dir, nullptr);
    snprintf(dir, sizeof(dir), "%s/il2cpp/%s", PG_FIXTURE_DIR, name);
    CreateDirectoryA(dir, nullptr);
    snprintf(p, sizeof(p), "%s/Game_Data", dir); CreateDirectoryA(p, nullptr);
    snprintf(p, sizeof(p), "%s/Game_Data/il2cpp_data", dir); CreateDirectoryA(p, nullptr);
    snprintf(p, sizeof(p), "%s/Game_Data/il2cpp_data/Metadata", dir); CreateDirectoryA(p, nullptr);
    snprintf(p, sizeof(p), "%s/Game_Data/il2cpp_data/Metadata/global-metadata.dat", dir);
    if (!write_file(p, meta.data, meta.count)) return false;
    static const u8 ggm[] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16, 0, 0, 0, 0, '2', '0', '2', '1', '.', '3', '.', '5', 'f', '1', 0, 0 };
    snprintf(p, sizeof(p), "%s/Game_Data/globalgamemanagers", dir);
    if (!write_file(p, ggm, sizeof(ggm))) return false;
    char src[1024];
    fixture_path(dll, src, sizeof(src));
    snprintf(dll_out, cap, "%s/GameAssembly.dll", dir);
    return CopyFileA(src, dll_out, FALSE) != 0;
}

bool open_game(Program* p, const char* path, const char* meta_path = nullptr) {
    wchar_t w[1024];
    wide_from_utf8(w, 1024, path);
    LoadOptions o = {};
    o.no_pdb = true;                    // names must come from the metadata, not the fixture's PDB
    o.il2cpp_metadata = meta_path;
    char err[256];
    return program_open(p, w, err, sizeof(err), &o);
}

const char* sym_name(const Program* p, Rva rva) {
    const Symbol* s = program_symbol_at(p, rva);
    return s ? s->name : "(none)";
}

const Member* member_named(const TypeTable* t, u32 rec, const char* name) {
    const Type* ty = type_get(t, rec);
    const Member* m = type_members(t, ty);
    for (u32 i = 0; i < ty->count; ++i)
        if (!strcmp(types_str(t, m[i].name), name)) return &m[i];
    return nullptr;
}

void check_version(u16 v, const char* arch) {
    char name[64], dll[64], path[1100], mapp[1024];
    snprintf(name, sizeof(name), "il2fx_v%u_%s", v, arch);
    snprintf(dll, sizeof(dll), "%s.dll", name);
    Vec<u8> meta = {};
    const u16 lv = layout_of(v);
    build_meta(lv, &meta);
    if (!make_game_dir(name, dll, meta, path, sizeof(path))) { CHECKF(false, "%s: can't write the game folder", name); vec_free(&meta); return; }
    vec_free(&meta);
    Program p;
    if (!open_game(&p, path)) { CHECKF(false, "%s: open failed", name); return; }
    const Il2Info* il = p.il2;
    CHECKF(il != nullptr, "%s: no IL2CPP info (%s)", name, p.img.warnings);
    MapFile map = {};
    snprintf(mapp, sizeof(mapp), "%s/%s.map", PG_FIXTURE_DIR, name);
    if (!il || !map_load(&map, mapp)) { CHECKF(!il, "%s: no map", name); program_close(&p); return; }
    const u32 ps = image_ptr_size(&p.img);
    CHECKF(il->meta.ver == lv, "%s: layout %u, expected %u", name, il->meta.ver, lv);
    CHECKF(il->meta.raw_version == lv / 10u, "%s: raw version", name);
    CHECKF(!strcmp(il->unity_version, "2021.3.5f1"), "%s: unity version '%s'", name, il->unity_version);
    CHECKF(il->meta_reg == p.img.base + map_find(&map, "g_MetadataRegistration"), "%s: metadata registration", name);
    CHECKF(il->code_reg == p.img.base + map_find(&map, "g_CodeRegistration"), "%s: code registration %llX", name,
           (unsigned long long)il->code_reg);
    CHECKF(il->named_methods == 11 && il->method_rva[7] == RVA_NONE, "%s: %u bodies", name, il->named_methods);
    CHECKF(il->ver == v, "%s: refined version %u", name, il->ver);
    static const struct { const char* fn; const char* want; } methods[] = {
        { "Object__ctor", "System.Object$$.ctor" }, { "String__Concat", "System.String$$Concat" },
        { "Player__ctor", "Game.Player$$.ctor" }, { "Player__TakeDamage", "Game.Player$$TakeDamage" },
        { "Player__get_Speed", "Game.Player$$get_Speed" }, { "Player__Greet", "Game.Player$$Greet" },
        { "Player__Create", "Game.Player$$Create" }, { "Vec2__Length", "Game.Vec2$$Length" },
        { "Boss__Enrage", "Game.Boss$$Enrage" }, { "Boss__TakeDamage", "Game.Boss$$TakeDamage" },
        { "Stats__Reset", "Game.Player.Stats$$Reset" },
    };
    for (const auto& m : methods) {
        const Rva r = map_find(&map, m.fn);
        CHECKF(r != RVA_NONE && !strcmp(sym_name(&p, r), m.want), "%s: %s named '%s', want '%s'", name, m.fn,
               r == RVA_NONE ? "?" : sym_name(&p, r), m.want);
        bool seed = false;
        for (u32 i = 0; i < p.dbg_func_count; ++i) seed |= p.dbg_funcs[i] == r;
        CHECKF(seed, "%s: %s not seeded", name, m.fn);
    }
    static const char* const usages[IL2FX_USAGE_COUNT] = { "StringLiteral_0", "StringLiteral_1", "StringLiteral_2",
        "Game.Player_TypeInfo", "Method$Game.Player..ctor()", "Field$Game.Player.hp", "Game.Vec2_var" };
    const Rva slots = map_find(&map, "g_usage");
    CHECKF(il->usage_count == IL2FX_USAGE_COUNT, "%s: %u usages", name, il->usage_count);
    for (u32 i = 0; i < IL2FX_USAGE_COUNT && slots != RVA_NONE; ++i)
        CHECKF(!strcmp(sym_name(&p, slots + i * ps), usages[i]), "%s: usage %u named '%s'", name, i, sym_name(&p, slots + i * ps));
    const char* lit;
    u32 len;
    CHECK(il2_meta_literal(&il->meta, 1, &lit, &len) && len == 7 && !memcmp(lit, "RAAAGH!", 7));
    // Types: offsets, inheritance, statics, prototypes, usage globals.
    TypeTable t;
    types_init(&t, ps == 8 ? ABI_WIN64 : ABI_WIN32);
    DebugTypes dt = {};
    CHECKF(il2_types_build(&t, il, &dt), "%s: types", name);
    const u32 pf = types_find_tag(&t, "Game_Player_Fields"), bf = types_find_tag(&t, "Game_Boss_Fields");
    const u32 po = types_find_tag(&t, "Game_Player_o"), vo = types_find_tag(&t, "Game_Vec2_o");
    const u32 st = types_find_tag(&t, "Game_Player_StaticFields"), pc = types_find_tag(&t, "Game_Player_c");
    CHECKF(pf && bf && po && vo && st && pc, "%s: class structs missing", name);
    if (pf && bf && po && vo && st && pc) {
        const Member* hp = member_named(&t, pf, "hp");
        const Member* pos = member_named(&t, pf, "pos");
        const Member* nm = member_named(&t, pf, "name");
        const Member* sc = member_named(&t, pf, "scores");
        CHECKF(hp && hp->offset == 0 && hp->type == T_INT, "%s: Player.hp", name);
        CHECKF(pos && pos->offset == 8 + ps && pos->type == vo && type_size(&t, vo) == 8, "%s: Player.pos", name);
        CHECKF(nm && nm->offset == 8 && type_get(&t, nm->type)->kind == TK_POINTER, "%s: Player.name", name);
        char buf[256];
        CHECKF(sc && types_print(&t, sc->type, nullptr, buf, sizeof(buf)) && strstr(buf, "int_array"), "%s: Player.scores", name);
        CHECKF(!member_named(&t, pf, "s_count"), "%s: static field in instance fields", name);
        CHECKF(type_size(&t, pf) == IL2FX_PLAYER_SIZE(ps) - 2 * ps, "%s: Player_Fields size %u", name, type_size(&t, pf));
        const Member* rage = member_named(&t, bf, "rage");
        CHECKF(member_named(&t, bf, "hp") && rage && rage->offset == IL2FX_PLAYER_SIZE(ps) - 2 * ps, "%s: Boss fields", name);
        const Member* si = member_named(&t, st, "s_instance");
        CHECKF(si && si->offset == ps && member_named(&t, st, "s_count"), "%s: static fields", name);
        const Member* of = member_named(&t, po, "fields");
        CHECKF(of && of->offset == 2 * ps && of->type == pf, "%s: Player_o.fields", name);
        const Member* sf = member_named(&t, pc, "static_fields");
        CHECKF(sf && sf->offset == 23 * ps, "%s: Player_c.static_fields", name);
        const DebugTyped* td = debug_typed_at(&dt.funcs, map_find(&map, "Player__TakeDamage"));
        CHECKF(td != nullptr, "%s: no prototype for TakeDamage", name);
        if (td) {
            types_print(&t, td->type, "f", buf, sizeof(buf));
            CHECKF(strstr(buf, "Game_Player_o *__this") && strstr(buf, "int dmg") && strstr(buf, "MethodInfo *method"),
                   "%s: TakeDamage prototype '%s'", name, buf);
        }
        const DebugTyped* cr = debug_typed_at(&dt.funcs, map_find(&map, "Player__Create"));
        if (cr) types_print(&t, cr->type, "f", buf, sizeof(buf));
        CHECKF(cr && !strstr(buf, "__this") && strstr(buf, "Game_Player_o *f("), "%s: Create prototype '%s'", name, cr ? buf : "");
        const DebugTyped* ti = debug_typed_at(&dt.data, slots + 3 * ps);
        if (ti) types_print(&t, ti->type, nullptr, buf, sizeof(buf));
        CHECKF(ti && strstr(buf, "Game_Player_c"), "%s: TypeInfo global type", name);
    }
    debug_types_free(&dt);
    types_free(&t);
    map_free(&map);
    // The analysis keeps the names (functions start at the bodies).
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        const Rva r = map_find(&map, "Player__Greet");
        (void)r;
        u32 named = 0;
        char buf[256];
        for (u32 f = 0; f < a.func_count; ++f) named += strstr(an_func_name(&a, f, buf, sizeof(buf)), "$$") != nullptr;
        CHECKF(named >= 11, "%s: %u analysed functions with IL2CPP names", name, named);
        analysis_free(&a);
    } else {
        CHECKF(false, "%s: analysis failed", name);
    }
    program_close(&p);
}

}  // namespace

TEST(test_il2cpp_versions, "il2cpp metadata versions + registrations") {
    static const u16 x64[] = { 240, 242, 245, 271, 272, 290, 291, 310, 350, 380, 390 };
    for (u16 v : x64) check_version(v, "x64");
    check_version(242, "x86");
    check_version(290, "x86");
    check_version(390, "x86");
}

namespace {
bool run_has(CmdCtx* ctx, const char* line, const char* want) {
    CmdOut o;
    out_init(&o, false, 0);
    const bool ok = cmd_run_line(ctx, line, &o);
    vec_push(&o.buf, '\0');
    const bool has = ok && o.buf.data && strstr(o.buf.data, want);
    if (!has) printf("  `%s` output:\n%s\n", line, o.buf.data ? o.buf.data : o.err);
    out_free(&o);
    return has;
}
}  // namespace

// Commands and the decompiler on a laid-out game folder: typed `__this` members, literal / usage names.
TEST(test_il2cpp_commands, "il2cpp commands + decompiler members") {
    static const char* const names[] = { "il2fx_v290_x64", "il2fx_v290_x86" };
    for (const char* n : names) {
        char path[1100], err[512], dll[64];
        snprintf(dll, sizeof(dll), "%s.dll", n);
        Vec<u8> meta = {};
        build_meta(290, &meta);
        char folder[80];
        snprintf(folder, sizeof(folder), "cmd_%s", n);         // not the folder "il2cpp metadata versions" writes meanwhile
        const bool made = make_game_dir(folder, dll, meta, path, sizeof(path));
        vec_free(&meta);
        if (!made) { CHECKF(false, "%s: game folder", n); continue; }
        CmdCtx ctx;
        ctx_init(&ctx, SRC_CLI);
        ctx.load.no_pdb = true;
        ctx.deterministic = true;
        if (!ctx_open(&ctx, path, nullptr, false, err, sizeof(err))) { CHECKF(false, "%s: %s", n, err); ctx_free(&ctx); continue; }
        ctx.db_path[0] = 0;
        CHECKF(run_has(&ctx, "info", "il2cpp      metadata 29"), "%s: info", n);
        CHECKF(run_has(&ctx, "il2cpp methods --filter TakeDamage", "Game.Boss$$TakeDamage  void TakeDamage(int dmg)"), "%s: methods", n);
        CHECKF(run_has(&ctx, "il2cpp strings", "\"RAAAGH!\""), "%s: strings", n);
        CHECKF(run_has(&ctx, "il2cpp classes", "struct    Game.Vec2"), "%s: classes", n);
        CHECKF(run_has(&ctx, "decompile Game.Player$$TakeDamage", "__this->fields.hp"), "%s: decompiled member", n);
        CHECKF(run_has(&ctx, "decompile Game.Player$$Greet", "StringLiteral_0, __this->fields.name"), "%s: decompiled literal", n);
        CHECKF(run_has(&ctx, "decompile Game.Vec2$$Length", "__this->fields.y"), "%s: value type members", n);
        CHECKF(run_has(&ctx, "xrefs StringLiteral_1", "Game.Boss$$Enrage"), "%s: literal xrefs", n);
        ctx_free(&ctx);
    }
}

TEST(test_il2cpp_bad_metadata, "il2cpp encrypted / unsupported metadata") {
    Vec<u8> meta = {};
    build_meta(290, &meta);
    meta.data[0] ^= 0x5A;                                   // "encrypted": wrong magic
    char path[1100];
    if (!make_game_dir("il2fx_badmagic", "il2fx_v290_x64.dll", meta, path, sizeof(path))) { CHECK(false); vec_free(&meta); return; }
    Program p;
    CHECK(open_game(&p, path));
    CHECK(!p.il2 && strstr(p.img.warnings, "IL2CPP") && strstr(p.img.warnings, "magic"));
    Analysis a;
    CHECK(analysis_run(&p, &a, nullptr) && a.func_count > 5);   // the native analysis goes on
    analysis_free(&a);
    program_close(&p);
    meta.data[0] ^= 0x5A;
    const u32 v12 = 12;
    memcpy(meta.data + 4, &v12, 4);
    CHECK(make_game_dir("il2fx_badver", "il2fx_v290_x64.dll", meta, path, sizeof(path)));
    CHECK(open_game(&p, path));
    CHECK(!p.il2 && strstr(p.img.warnings, "unsupported IL2CPP metadata version 12"));
    program_close(&p);
    // A layout that matches no candidate (a 31 file claiming 29: longer method records).
    build_meta(310, &meta);
    const u32 v29 = 29;
    memcpy(meta.data + 4, &v29, 4);
    Il2Meta m;
    Arena arena;
    arena_init(&arena, 1u << 30);
    char err[256];
    CHECK(!il2_meta_parse(&m, &arena, meta.data, meta.count, err, sizeof(err)) && strstr(err, "no known layout"));
    arena_free(&arena);
    // --metadata override: the file isn't next to the binary.
    build_meta(290, &meta);
    char mp[1100], dll[1100];
    snprintf(mp, sizeof(mp), "%s/il2cpp/override-metadata.dat", PG_FIXTURE_DIR);
    CHECK(write_file(mp, meta.data, meta.count));
    fixture_path("il2fx_v290_x64.dll", dll, sizeof(dll));
    CHECK(open_game(&p, dll, mp));
    CHECK(p.il2 && p.il2->named_methods == 11 && !strcmp(p.il2->path, mp));
    program_close(&p);
    CHECK(open_game(&p, dll));                              // no metadata next to it, not named GameAssembly: nothing
    CHECK(!p.il2);
    program_close(&p);
    vec_free(&meta);
}

namespace {
u64 rnd(u64* s) {
    *s ^= *s >> 12; *s ^= *s << 25; *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

// One mutated (metadata, image) pair: load, attach, name everything, build the types. False on a crash.
bool fuzz_one(const u8* img, u64 img_size, const u8* meta, u64 meta_size) {
    __try {
        Program p;
        char err[256];
        if (!program_open_buffer(&p, img, img_size, "fuzz.dll", err, sizeof(err))) return true;
        if (program_attach_il2cpp_buffer(&p, meta, meta_size, err, sizeof(err))) {
            TypeTable t;
            types_init(&t, ABI_WIN64);
            DebugTypes dt = {};
            il2_types_build(&t, p.il2, &dt);
            char buf[512];
            for (u32 i = 0; i < p.il2->meta.type_count; ++i) il2_type_name(p.il2, i, buf, sizeof(buf));
            debug_types_free(&dt);
            types_free(&t);
        }
        program_close(&p);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
}  // namespace

TEST(test_il2cpp_fuzz, "il2cpp metadata + registration fuzz") {
    char path[1024];
    fixture_path("il2fx_v290_x64.dll", path, sizeof(path));
    FILE* f = fopen(path, "rb");
    if (!f) { CHECK(false); return; }
    _fseeki64(f, 0, SEEK_END);
    const u64 isz = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* img = (u8*)malloc(isz);
    const bool read_ok = img && fread(img, 1, isz, f) == isz;
    fclose(f);
    if (!read_ok) { free(img); CHECK(false); return; }
    u8* img2 = (u8*)malloc(isz);
    u32 iters = 300;
    char env[16] = {};
    if (GetEnvironmentVariableA("PEREGRINE_IL2_FUZZ", env, sizeof(env))) iters = (u32)atoi(env);
    u32 crashes = 0;
    static const u16 lvs[] = { 240, 242, 244, 270, 290, 310, 350, 380, 390 };
    for (u16 lv : lvs) {
        Vec<u8> meta = {};
        build_meta(lv, &meta);
        u8* m2 = (u8*)malloc(meta.count);
        u64 s = 0x1234567 + lv;
        for (u32 it = 0; it < iters; ++it) {
            memcpy(m2, meta.data, meta.count);
            memcpy(img2, img, isz);
            u64 msz = meta.count;
            const u32 mode = (u32)(rnd(&s) % 4);
            if (mode == 0) {                                // header / record words
                for (u32 k = 0, n = 1 + (u32)(rnd(&s) % 6); k < n; ++k) {
                    static const u32 vals[] = { 0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFF, 3, 0x10000 };
                    const u32 v = (rnd(&s) & 1) ? vals[rnd(&s) % ARRAY_COUNT(vals)] : (u32)rnd(&s);
                    memcpy(m2 + ((rnd(&s) % (msz - 3)) & ~3ull), &v, 4);
                }
            } else if (mode == 1) {                         // random bytes
                for (u32 k = 0, n = 1 + (u32)(rnd(&s) % 32); k < n; ++k) m2[rnd(&s) % msz] = (u8)rnd(&s);
            } else if (mode == 2) {                         // truncation
                msz = 8 + rnd(&s) % (msz - 8);
            } else {                                        // the registrations in the image
                for (u32 k = 0, n = 1 + (u32)(rnd(&s) % 16); k < n; ++k) {
                    const u64 v = (rnd(&s) & 1) ? rnd(&s) : rnd(&s) % 64;
                    memcpy(img2 + (((isz / 3) + rnd(&s) % (isz - isz / 3 - 8)) & ~7ull), &v, 8);
                }
            }
            if (!fuzz_one(img2, isz, m2, msz)) {
                ++crashes;
                printf("  il2cpp fuzz crash: layout %u iteration %u\n", lv, it);
            }
        }
        free(m2);
        vec_free(&meta);
    }
    free(img);
    free(img2);
    CHECKF(crashes == 0, "%u il2cpp fuzz crashes", crashes);
}
