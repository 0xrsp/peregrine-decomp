/* Synthetic IL2CPP "GameAssembly.dll" (tests/test_il2cpp.cpp): method bodies of the model in il2cpp_model.h plus the
   runtime registration data a Unity build would generate, laid out for metadata version IL2_VER (version * 10:
   240, 242, 245, 271, 272, 290, 291, 310). Built once per version by tests/fixtures/il2cpp.cmake. */
#include <stdint.h>
#include "il2cpp_model.h"

#ifndef IL2_VER
#define IL2_VER 290
#endif

#define PS ((int)sizeof(void*))
#define NI __declspec(noinline)
#define EXPORT __declspec(dllexport)

typedef struct Il2CppObject { void* klass; void* monitor; } Il2CppObject;
typedef struct Vec2 { float x, y; } Vec2;
typedef struct Player_o {
    Il2CppObject obj;
    int32_t hp;
    float speed;
    void* name;
    Vec2 pos;
    void* scores;
} Player_o;
typedef struct Boss_o { Player_o base; int32_t rage; } Boss_o;
typedef struct Stats_o { Il2CppObject obj; int32_t kills; } Stats_o;

/* ---- metadata usage globals (27+: encoded tokens until the runtime resolves them) ---- */
#if IL2_VER >= 270
#define ENC(kind, index) (void*)(uintptr_t)(((uint32_t)(kind) << 29) | ((uint32_t)(index) << 1) | 1u),
void* volatile g_usage[IL2FX_USAGE_COUNT] = { IL2FX_USAGES(ENC) };
#else
void* volatile g_usage[IL2FX_USAGE_COUNT];
#endif

void* volatile g_heap;

static NI void* il2fx_alloc(void* klass) {
    Player_o* p = (Player_o*)g_heap;
    p->obj.klass = klass;
    return p;
}

/* ---- method bodies ---- */
NI void Object__ctor(Il2CppObject* __this, const void* method) { __this->monitor = (void*)method; }
NI void* String__Concat(void* a, void* b, const void* method) { return method ? a : b; }
NI void Player__ctor(Player_o* __this, const void* method) {
    Object__ctor(&__this->obj, method);
    __this->hp = 100;
    __this->speed = 1.5f;
}
NI void Player__TakeDamage(Player_o* __this, int32_t dmg, const void* method) {
    __this->hp -= dmg;
    if (__this->hp < 0) __this->hp = 0;
    (void)method;
}
NI float Player__get_Speed(Player_o* __this, const void* method) { (void)method; return __this->speed * 2.0f; }
NI void* Player__Greet(Player_o* __this, const void* method) { return String__Concat(g_usage[0], __this->name, method); }
NI Player_o* Player__Create(void* name, const void* method) {
    Player_o* p = (Player_o*)il2fx_alloc(g_usage[3]);
    Player__ctor(p, g_usage[4]);
    p->name = name ? name : g_usage[2];
    (void)method;
    return p;
}
NI float Vec2__Length(Vec2* __this, const void* method) { (void)method; return __this->x * __this->x + __this->y * __this->y; }
NI void Boss__Enrage(Boss_o* __this, const void* method) {
    __this->rage += 10;
    __this->base.name = String__Concat(g_usage[1], g_usage[5], method);
}
NI void Boss__TakeDamage(Boss_o* __this, int32_t dmg, const void* method) {
    Player__TakeDamage(&__this->base, dmg / 2, method);
    if (__this->base.hp < 50) Boss__Enrage(__this, g_usage[6]);
}
NI void Stats__Reset(Stats_o* __this, const void* method) { __this->kills = (int32_t)(intptr_t)method; }

EXPORT int il2cpp_init(const char* domain) { return domain != 0; }

/* ---- Il2CppType table ---- */
typedef struct Il2CppType { void* data; uint32_t bits; } Il2CppType;
#if IL2_VER >= 272
#define VT_BIT(t) ((t) == 0x11 ? 0x80000000u : 0u)
#else
#define VT_BIT(t) 0u
#endif
#define T(t, a) ((uint32_t)(a) | ((uint32_t)(t) << 16) | VT_BIT(t))
#define I(x) ((void*)(uintptr_t)(x))
/* the table of il2cpp_model.h */
const Il2CppType g_type_entries[IL2FX_TYPE_COUNT] = {
    { 0, T(0x01, 0) }, { 0, T(0x02, 0) }, { 0, T(0x08, 0) }, { 0, T(0x0C, 0) }, { 0, T(0x0E, 0) }, { 0, T(0x1C, 0) },
    { I(8), T(0x12, 0) }, { I(9), T(0x11, 0) }, { I(10), T(0x12, 0) }, { I(0), T(0x12, 0) }, { I(7), T(0x12, 0) },
    { (void*)&g_type_entries[2], T(0x1D, 0) },
    { 0, T(0x08, 0x0001) }, { 0, T(0x0C, 0x0006) }, { 0, T(0x0E, 0x0001) }, { 0, T(0x08, 0x0011) },
    { I(9), T(0x11, 0x0006) }, { I(8), T(0x12, 0x0016) }, { I(11), T(0x12, 0) },
    { (void*)&g_type_entries[2], T(0x1D, 0x0006) },
};
const Il2CppType* const g_types[IL2FX_TYPE_COUNT] = {
    &g_type_entries[0], &g_type_entries[1], &g_type_entries[2], &g_type_entries[3], &g_type_entries[4],
    &g_type_entries[5], &g_type_entries[6], &g_type_entries[7], &g_type_entries[8], &g_type_entries[9],
    &g_type_entries[10], &g_type_entries[11], &g_type_entries[12], &g_type_entries[13], &g_type_entries[14],
    &g_type_entries[15], &g_type_entries[16], &g_type_entries[17], &g_type_entries[18], &g_type_entries[19],
};

/* ---- field offsets / type sizes ---- */
static const int32_t fo_player[7] = { 2 * PS, 2 * PS + 4, 2 * PS + 8, 2 * PS + 8 + PS, 0, PS, 2 * PS + 8 + PS + 8 };
static const int32_t fo_vec2[2] = { 2 * PS, 2 * PS + 4 };
static const int32_t fo_boss[1] = { IL2FX_PLAYER_SIZE(PS) };
static const int32_t fo_stats[1] = { 2 * PS };
const int32_t* const g_field_offsets[IL2FX_TYPEDEFS] = { 0, 0, 0, 0, 0, 0, 0, 0, fo_player, fo_vec2, fo_boss, fo_stats };

typedef struct Il2CppTypeDefinitionSizes { uint32_t instance_size; int32_t native_size; uint32_t static_fields_size, thread_static_fields_size; } Sizes;
static const Sizes sz_obj = { 2 * PS, -1, 0, 0 }, sz_player = { IL2FX_PLAYER_SIZE(PS), -1, 2 * PS, 0 },
                   sz_vec2 = { 2 * PS + 8, 8, 0, 0 }, sz_boss = { IL2FX_PLAYER_SIZE(PS) + PS, -1, 0, 0 },
                   sz_stats = { 3 * PS, -1, 0, 0 };
const Sizes* const g_type_sizes[IL2FX_TYPEDEFS] = { &sz_obj, &sz_obj, &sz_obj, &sz_obj, &sz_obj, &sz_obj, &sz_obj, &sz_obj,
                                                    &sz_player, &sz_vec2, &sz_boss, &sz_stats };

void* const g_metadata_usages[IL2FX_USAGE_COUNT] = { (void*)&g_usage[0], (void*)&g_usage[1], (void*)&g_usage[2],
    (void*)&g_usage[3], (void*)&g_usage[4], (void*)&g_usage[5], (void*)&g_usage[6] };

#define P(x) ((void*)(uintptr_t)(x))
const void* const g_MetadataRegistration[16] = {
    P(0), 0, P(0), 0, P(0), 0,                                  /* genericClasses, genericInsts, genericMethodTable */
    P(IL2FX_TYPE_COUNT), (const void*)g_types,
    P(0), 0,                                                    /* methodSpecs */
    P(IL2FX_TYPEDEFS), (const void*)g_field_offsets,
    P(IL2FX_TYPEDEFS), (const void*)g_type_sizes,
#if IL2_VER < 270
    P(IL2FX_USAGE_COUNT), (const void*)g_metadata_usages,
#else
    P(0), 0,
#endif
};

/* ---- code registration ---- */
#if IL2_VER <= 241
/* one flat table indexed by the metadata's methodIndex (OnDeath has none) */
const void* const g_method_pointers[11] = { (void*)Object__ctor, (void*)String__Concat, (void*)Player__ctor,
    (void*)Player__TakeDamage, (void*)Player__get_Speed, (void*)Player__Greet, (void*)Player__Create,
    (void*)Vec2__Length, (void*)Boss__Enrage, (void*)Boss__TakeDamage, (void*)Stats__Reset };
const void* const g_CodeRegistration[14] = {
    P(11), (const void*)g_method_pointers, P(0), 0, P(0), 0, P(0), 0, P(0), 0, P(0), 0, P(0), 0,
};
#else
static const void* const mscorlib_ptrs[2] = { (void*)Object__ctor, (void*)String__Concat };
static const void* const acs_ptrs[10] = { (void*)Player__ctor, (void*)Player__TakeDamage, (void*)Player__get_Speed,
    (void*)Player__Greet, (void*)Player__Create, 0 /* OnDeath */, (void*)Vec2__Length, (void*)Boss__Enrage,
    (void*)Boss__TakeDamage, (void*)Stats__Reset };
#if IL2_VER == 245 || IL2_VER >= 271
#define ADJ P(0), 0,
#else
#define ADJ
#endif
#if IL2_VER >= 270 && IL2_VER <= 272
#define CA_GEN 0,
#else
#define CA_GEN
#endif
#if IL2_VER >= 270
#define MOD_TAIL 0, 0, 0, 0,
#else
#define MOD_TAIL
#endif
#define MODULE(name, count, ptrs) { (const void*)name, P(count), (const void*)ptrs, ADJ 0, P(0), 0, P(0), 0, P(0), 0, 0, CA_GEN MOD_TAIL }
static const void* const mod_mscorlib[] = MODULE("mscorlib.dll", 2, mscorlib_ptrs);
static const void* const mod_acs[] = MODULE("Assembly-CSharp.dll", 10, acs_ptrs);
const void* const g_code_gen_modules[2] = { (const void*)mod_acs, (const void*)mod_mscorlib };

/* Every count is non-zero with an array behind it, as in a real build: that is what tells the sub-versions apart. */
static const void* const g_dummy_ptrs[2] = { (void*)Object__ctor, (void*)String__Concat };
#define PAIR P(1), (const void*)g_dummy_ptrs
const void* const g_CodeRegistration[] = {
    PAIR,                       /* reversePInvokeWrappers */
    PAIR,                       /* genericMethodPointers */
#if IL2_VER == 245 || IL2_VER >= 271
    (const void*)g_dummy_ptrs,  /* genericAdjustorThunks */
#endif
    PAIR,                       /* invokerPointers */
#if IL2_VER <= 245
    PAIR,                       /* customAttributeGenerators */
#endif
    PAIR,                       /* unresolvedVirtualCallPointers */
#if IL2_VER >= 291
    (const void*)g_dummy_ptrs, (const void*)g_dummy_ptrs,   /* unresolvedInstance / StaticCallPointers */
#endif
    PAIR,                       /* interopData */
#if IL2_VER >= 243
    PAIR,                       /* windowsRuntimeFactoryTable */
#endif
    P(2), (const void*)g_code_gen_modules,
};
#endif

/* Keeps the registrations (normally passed to il2cpp_codegen_register by the generated code). */
EXPORT const void* il2cpp_codegen_registration(int which) {
    return which == 0 ? (const void*)g_CodeRegistration : which == 1 ? (const void*)g_MetadataRegistration : (const void*)g_metadata_usages;
}
