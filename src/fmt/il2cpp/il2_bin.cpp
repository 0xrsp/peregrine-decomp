// IL2CPP image side (il2.h): finds g_MetadataRegistration and g_CodeRegistration (or the code-gen modules they
// point to) by scanning the data segments for structures that validate against the metadata counts, then resolves
// method bodies, metadata-usage globals, generic method bodies and the Il2CppType table.
//   MetadataRegistration (all 24+ versions, pointer-sized slots): genericClasses, genericInsts, genericMethodTable,
//     types, methodSpecs, fieldOffsets, typeDefinitionsSizes (count / pointer pairs), metadataUsages (<= 26).
//     fieldOffsetsCount and typeDefinitionsSizesCount both equal the metadata's typedef count: the scan key.
//   CodeRegistration <= 24.1: methodPointersCount / methodPointers first (indexed by Il2Method.method_index).
//   CodeRegistration 24.2+: ends with codeGenModulesCount / codeGenModules; each module starts with moduleName (an
//     image name such as "Assembly-CSharp.dll"), methodPointerCount, methodPointers (indexed by token rid - 1).
//   Metadata usages: <= 24.5 the metadata's usage pairs (destination slot index -> encoded source) through
//     MetadataRegistration.metadataUsages; 27+ every usage global starts as an encoded token
//     ((kind << 29) | (index << 1) | 1) that the runtime replaces on first use, so the data segments are scanned.
#include "fmt/il2cpp/il2.h"
#include "core/hashmap.h"
#include "fmt/image.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_COUNT = 1u << 24;

struct Bin {
    const Image* img;
    u32 ps;                         // pointer size
};

bool rd_ptr(const Bin& b, u64 va, u64* out) {
    const Rva r = image_rva(b.img, va);
    if (r == RVA_NONE || r + (u64)b.ps > b.img->mem_size) return false;
    *out = 0;
    memcpy(out, b.img->mem + r, b.ps);
    return true;
}

bool rd_u32(const Bin& b, u64 va, u32* out) {
    const Rva r = image_rva(b.img, va);
    if (r == RVA_NONE || r + 4ull > b.img->mem_size) return false;
    memcpy(out, b.img->mem + r, 4);
    return true;
}

bool in_image(const Bin& b, u64 va) { return image_rva(b.img, va) != RVA_NONE; }

bool exec_va(const Bin& b, u64 va, Rva* out) {
    const Rva r = image_rva(b.img, va);
    if (r == RVA_NONE || !image_is_exec(b.img, r)) return false;
    *out = r;
    return true;
}

bool data_seg(const Segment& s) { return !(s.flags & (SEG_EXEC | SEG_CODE)) && s.vsize; }

// A count slot: a non-negative 32-bit count in a pointer-sized slot (zero padding above it on 64-bit).
bool count_slot(u64 v, u32 max = MAX_COUNT) { return (v >> 32) == 0 && v <= max; }
bool ptr_slot(const Bin& b, u64 v) { return v == 0 || in_image(b, v); }

// Calls fn(va, value) for every pointer-aligned slot of the data segments.
template <class Fn> void each_slot(const Bin& b, Fn fn) {
    const Image* img = b.img;
    for (u32 s = 0; s < img->seg_count; ++s) {
        const Segment& sg = img->segs[s];
        if (!data_seg(sg)) continue;
        Rva lo = (sg.rva + b.ps - 1) & ~(b.ps - 1);
        const u64 hi = (u64)sg.rva + sg.vsize;
        for (Rva r = lo; r + (u64)b.ps <= hi && r + (u64)b.ps <= img->mem_size; r += b.ps) {
            u64 v = 0;
            memcpy(&v, img->mem + r, b.ps);
            if (!fn(img->base + r, v)) return;
        }
    }
}

void warn(Il2Info* info, const char* fmt, const char* a = "") {
    const size_t n = strlen(info->warnings);
    char text[256];
    snprintf(text, sizeof(text), fmt, a);
    snprintf(info->warnings + n, sizeof(info->warnings) - n, "%s%s", n ? "; " : "", text);
}

// ---- MetadataRegistration ---------------------------------------------------------------------------------------

bool find_meta_reg(Il2Info* info, const Bin& b) {
    const u32 tc = info->meta.type_count;
    if (!tc) return false;
    const u32 nslots = info->meta.ver >= 270 ? 14u : 16u;
    u64 found = 0;
    each_slot(b, [&](u64 va, u64 v) {
        if ((u32)v != tc || (v >> 32)) return true;
        // candidate: this slot is fieldOffsetsCount (slot 10); the struct starts 10 slots earlier
        const u64 start = va - 10ull * b.ps;
        u64 s[16] = {};
        for (u32 i = 0; i < nslots; ++i)
            if (!rd_ptr(b, start + (u64)i * b.ps, &s[i])) return true;
        if (!count_slot(s[12]) || (u32)s[12] != tc) return true;
        if (!s[11] || !s[13] || !s[7] || !in_image(b, s[11]) || !in_image(b, s[13]) || !in_image(b, s[7])) return true;
        if (!s[6] || !count_slot(s[6])) return true;
        for (u32 i = 0; i < 10; i += 2)
            if (!count_slot(s[i]) || !ptr_slot(b, s[i + 1]) || (s[i] && !s[i + 1])) return true;
        u64 t0;
        if (!rd_ptr(b, s[7], &t0) || !in_image(b, t0)) return true;
        found = start;
        return false;
    });
    if (!found) return false;
    u64 s[16] = {};
    for (u32 i = 0; i < nslots; ++i) rd_ptr(b, found + (u64)i * b.ps, &s[i]);
    info->meta_reg = found;
    info->generic_inst_count = (u32)s[2];
    info->generic_insts_va = s[3];
    info->generic_method_count = (u32)s[4];
    info->generic_methods_va = s[5];
    info->bin_type_count = (u32)s[6];
    info->types_va = s[7];
    info->method_spec_count = (u32)s[8];
    info->method_specs_va = s[9];
    info->field_offsets_va = s[11];
    info->type_sizes_va = s[13];
    return true;
}

// ---- CodeRegistration -------------------------------------------------------------------------------------------

enum CrField : u8 { CR_RPW_COUNT, CR_RPW, CR_GMP_COUNT, CR_GMP, CR_GADJ, CR_INV_COUNT, CR_INV, CR_CA_COUNT, CR_CA,
                    CR_UVC_COUNT, CR_UVC, CR_UIC, CR_USC, CR_INTEROP_COUNT, CR_INTEROP, CR_WINRT_COUNT, CR_WINRT,
                    CR_CGM_COUNT, CR_CGM, CR_COUNT };
struct CrSpec { u8 field; bool is_count; u16 min, max, min2, max2; };   // present in [min, max] or [min2, max2]
const CrSpec k_code_reg[] = {
    { CR_RPW_COUNT, true, 0, 0xFFFF, 1, 0 }, { CR_RPW, false, 0, 0xFFFF, 1, 0 },
    { CR_GMP_COUNT, true, 0, 0xFFFF, 1, 0 }, { CR_GMP, false, 0, 0xFFFF, 1, 0 },
    { CR_GADJ, false, 245, 245, 271, 0xFFFF },
    { CR_INV_COUNT, true, 0, 0xFFFF, 1, 0 }, { CR_INV, false, 0, 0xFFFF, 1, 0 },
    { CR_CA_COUNT, true, 0, 245, 1, 0 }, { CR_CA, false, 0, 245, 1, 0 },
    { CR_UVC_COUNT, true, 0, 0xFFFF, 1, 0 }, { CR_UVC, false, 0, 0xFFFF, 1, 0 },
    { CR_UIC, false, 291, 299, 311, 0xFFFF }, { CR_USC, false, 291, 299, 311, 0xFFFF },
    { CR_INTEROP_COUNT, true, 0, 0xFFFF, 1, 0 }, { CR_INTEROP, false, 0, 0xFFFF, 1, 0 },
    { CR_WINRT_COUNT, true, 243, 0xFFFF, 1, 0 }, { CR_WINRT, false, 243, 0xFFFF, 1, 0 },
    { CR_CGM_COUNT, true, 242, 0xFFFF, 1, 0 }, { CR_CGM, false, 242, 0xFFFF, 1, 0 },
};

bool cr_has(const CrSpec& s, u16 ver) { return (ver >= s.min && ver <= s.max) || (ver >= s.min2 && ver <= s.max2); }

// Slot index of each field for a version (~0u = absent).
void cr_layout(u16 ver, u32* idx) {
    u32 n = 0;
    for (u32 f = 0; f < CR_COUNT; ++f) idx[f] = ~0u;
    for (const CrSpec& s : k_code_reg)
        if (cr_has(s, ver)) idx[s.field] = n++;
}

// Scores a CodeRegistration candidate whose codeGenModulesCount slot is at `cgm_count_va`: -1 = implausible (a count
// slot that isn't a count, a pointer outside the image, a non-zero count with a null array), 1 = plausible, 3 = the
// genericMethodPointers array also matches the generic method table exactly (the strong signal on real games;
// layouts that differ only by slots that are zero stay ambiguous and keep the metadata's layout version).
int score_code_reg(const Il2Info* info, const Bin& b, u16 ver, u64 cgm_count_va, u64* start_out) {
    u32 idx[CR_COUNT];
    cr_layout(ver, idx);
    if (cgm_count_va < (u64)idx[CR_CGM_COUNT] * b.ps) return -1;
    const u64 start = cgm_count_va - (u64)idx[CR_CGM_COUNT] * b.ps;
    u64 prev_count = 0;
    bool prev_is_count = false;
    for (const CrSpec& s : k_code_reg) {
        if (!cr_has(s, ver)) continue;
        u64 v;
        if (!rd_ptr(b, start + (u64)idx[s.field] * b.ps, &v)) return -1;
        if (s.is_count ? !count_slot(v) : !ptr_slot(b, v)) return -1;
        if (!s.is_count && prev_is_count && prev_count && !v) return -1;
        prev_is_count = s.is_count;
        prev_count = v;
    }
    *start_out = start;
    if (!info->generic_method_count) return 1;
    u64 gmp_count = 0, gmp = 0;
    rd_ptr(b, start + (u64)idx[CR_GMP_COUNT] * b.ps, &gmp_count);
    rd_ptr(b, start + (u64)idx[CR_GMP] * b.ps, &gmp);
    const u32 es = (ver == 245 || ver >= 271) ? 16 : 12;
    u32 max_index = 0;
    for (u32 i = 0; i < info->generic_method_count && i < 4096; ++i) {
        u32 mi;
        if (rd_u32(b, info->generic_methods_va + (u64)i * es + 4, &mi) && mi < MAX_COUNT && mi + 1 > max_index) max_index = mi + 1;
    }
    if (gmp_count < max_index) return -1;
    u64 f0;
    Rva r;
    return gmp_count == max_index && rd_ptr(b, gmp, &f0) && exec_va(b, f0, &r) ? 3 : 1;
}

// Every image's code-gen module: its name string points at the image name. Returns the number found.
u32 find_modules(Il2Info* info, const Bin& b, u64* mod_va) {
    const Il2Meta& m = info->meta;
    HashMap names = {};
    for (u32 i = 0; i < m.image_count; ++i) {
        const char* n = il2_meta_str(&m, m.images[i].name);
        if (n[0]) hm_put(&names, hash64_str(n), i);
    }
    // Pass 1: image-name strings in the data segments -> their VAs (string VA -> image index). A string can follow
    // other bytes directly (packed / 4-byte aligned data), so every string end is matched against each name length.
    // Prefilter: the last 3 bytes of every name ("dll" nearly always), so only string ends that can match get hashed.
    u32 lens[256], nlens = 0, tails[16], ntails = 0;
    bool any_tail = false;
    for (u32 i = 0; i < m.image_count; ++i) {
        const char* nm = il2_meta_str(&m, m.images[i].name);
        const u32 l = (u32)strlen(nm);
        bool known = l < 3 || l >= 256;
        for (u32 k = 0; k < nlens && !known; ++k) known = lens[k] == l;
        if (!known && nlens < ARRAY_COUNT(lens)) lens[nlens++] = l;
        if (l < 3 || l >= 256) continue;
        const u32 t = (u32)(u8)nm[l - 3] | (u32)(u8)nm[l - 2] << 8 | (u32)(u8)nm[l - 1] << 16;
        bool seen = false;
        for (u32 k = 0; k < ntails && !seen; ++k) seen = tails[k] == t;
        if (!seen && ntails < ARRAY_COUNT(tails)) tails[ntails++] = t;
        else if (!seen) any_tail = true;                // too many different endings: no prefilter
    }
    HashMap str_va = {};
    const Image* img = b.img;
    for (u32 s = 0; s < img->seg_count; ++s) {
        const Segment& sg = img->segs[s];
        if (!data_seg(sg)) continue;
        const u8* p = img->mem + sg.rva;
        const u64 n = sg.vsize;
        if ((u64)sg.rva + n > img->mem_size) continue;
        for (u64 i = 1; i < n; ++i) {
            if (p[i] || !p[i - 1] || p[i - 1] < 0x20 || i < 3) continue;
            if (!any_tail) {
                const u32 t = (u32)p[i - 3] | (u32)p[i - 2] << 8 | (u32)p[i - 1] << 16;
                bool hit = false;
                for (u32 k = 0; k < ntails && !hit; ++k) hit = tails[k] == t;
                if (!hit) continue;
            }
            for (u32 k = 0; k < nlens; ++k) {
                const u32 len = lens[k];
                if (len > i) continue;
                u32 idx;
                const u8* q = p + i - len;
                if (hm_get(&names, hash64(q, len), &idx) && !memcmp(il2_meta_str(&m, m.images[idx].name), q, len))
                    hm_put(&str_va, img->base + sg.rva + (i - len), idx);
            }
        }
    }
    hm_free(&names);
    // The metadata's methods per image: the module's methodPointerCount covers the largest token rid.
    u32* max_rid = (u32*)calloc(m.image_count ? m.image_count : 1, sizeof(u32));
    if (!max_rid) { hm_free(&str_va); return 0; }
    for (u32 i = 0; i < m.method_count; ++i) {
        const i32 d = m.methods[i].declaring;
        if (d < 0 || (u32)d >= m.type_count) continue;
        const u32 im = m.types[d].image, rid = m.methods[i].token & 0xFFFFFF;
        if (im < m.image_count && rid > max_rid[im]) max_rid[im] = rid;
    }
    // Pass 2: slots pointing at those strings, followed by a plausible count and method pointer array.
    u32 found = 0;
    if (str_va.count) {
        each_slot(b, [&](u64 va, u64 v) {
            u32 idx;
            if (!v || !hm_get(&str_va, v, &idx) || mod_va[idx]) return true;
            u64 count, ptrs;
            if (!rd_ptr(b, va + b.ps, &count) || !rd_ptr(b, va + 2ull * b.ps, &ptrs)) return true;
            if (!count_slot(count) || (u32)count < max_rid[idx] || (count && !in_image(b, ptrs))) return true;
            mod_va[idx] = va;
            ++found;
            return true;
        });
    }
    free(max_rid);
    hm_free(&str_va);
    return found;
}

// codeGenModules array (a run of module pointers) and the CodeRegistration that ends with its count / pointer.
void find_code_reg_modules(Il2Info* info, const Bin& b, const u64* mod_va) {
    const u32 n = info->meta.image_count;
    HashMap mods = {};
    for (u32 i = 0; i < n; ++i)
        if (mod_va[i]) hm_put(&mods, mod_va[i], i);
    u64 run_start = 0, best_start = 0;
    u32 run = 0, best = 0;
    u64 prev = 0;
    each_slot(b, [&](u64 va, u64 v) {
        u32 idx;
        const bool hit = v && hm_get(&mods, v, &idx);
        if (hit && run && va == prev + b.ps) ++run;
        else if (hit) { run = 1; run_start = va; }
        else run = 0;
        if (hit) prev = va;
        if (run > best) { best = run; best_start = run_start; }
        return true;
    });
    hm_free(&mods);
    if (!best) return;
    info->code_modules = best_start;
    // The CodeRegistration slot pointing at the array, preceded by its count.
    u64 cgm_count_va = 0;
    each_slot(b, [&](u64 va, u64 v) {
        if (v != best_start) return true;
        u64 c;
        if (rd_ptr(b, va - b.ps, &c) && count_slot(c) && (u32)c >= best) { cgm_count_va = va - b.ps; return false; }
        return true;
    });
    if (!cgm_count_va) return;
    // Candidates: the metadata's layout first (kept on ties), then the sub-versions with the same file layout. 311 is
    // version 31 with 29.1's unresolved instance / static call arrays (Unity 2022.3 / 6), reported as 31.
    static const u16 by_layout[][5] = { { 242, 243, 244, 245, 0 }, { 244, 245, 242, 243, 0 }, { 270, 271, 272, 0, 0 },
                                        { 290, 291, 0, 0, 0 }, { 311, 310, 0, 0, 0 }, { 0, 0, 0, 0, 0 } };
    const u16 base = info->meta.ver;
    const u32 row = base == 242 ? 0 : base == 244 ? 1 : base < 290 ? 2 : base < 310 ? 3 : base == 310 ? 4 : 5;
    u16 list[5] = { base, 0, 0, 0, 0 };                 // 35+: one layout
    if (row < 5) memcpy(list, by_layout[row], sizeof(list));
    int best_score = -1;
    for (u32 i = 0; i < 5 && list[i]; ++i) {
        const u16 v = list[i];
        u64 start;
        const int s = score_code_reg(info, b, v, cgm_count_va, &start);
        if (s > best_score) { best_score = s; info->code_reg = start; info->code_reg_layout = v; info->ver = v == 311 ? 310 : v; }
    }
}

bool find_code_reg_flat(Il2Info* info, const Bin& b, u64* ptrs_va, u32* count_out) {
    const Il2Meta& m = info->meta;
    u32 expected = 0;
    for (u32 i = 0; i < m.method_count; ++i)
        if (m.methods[i].method_index >= 0 && (u32)m.methods[i].method_index + 1 > expected) expected = (u32)m.methods[i].method_index + 1;
    if (!expected) return false;
    u64 found = 0;
    each_slot(b, [&](u64 va, u64 v) {
        if ((u32)v != expected || (v >> 32)) return true;
        u64 arr;
        if (!rd_ptr(b, va + b.ps, &arr) || !in_image(b, arr)) return true;
        u32 good = 0;
        for (u32 i = 0; i < expected && i < 16; ++i) {
            u64 f;
            Rva r;
            if (!rd_ptr(b, arr + (u64)i * b.ps, &f) || (f && !exec_va(b, f, &r))) return true;
            good += f != 0;
        }
        if (!good) return true;
        found = va;
        return false;
    });
    if (!found) return false;
    info->code_reg = found;
    rd_ptr(b, found + b.ps, ptrs_va);
    *count_out = expected;
    u64 gc = 0, gp = 0;                             // genericMethodPointersCount / genericMethodPointers: slots 4 / 5
    rd_ptr(b, found + 4ull * b.ps, &gc);
    rd_ptr(b, found + 5ull * b.ps, &gp);
    if (count_slot(gc) && in_image(b, gp)) { info->generic_ptr_count = (u32)gc; info->generic_ptrs_va = gp; }
    return true;
}

// ---- metadata usages ---------------------------------------------------------------------------------------------

u32 usage_limit(const Il2Info* info, u32 kind) {
    switch (kind) {
    case IL2U_TYPEINFO: case IL2U_TYPE: return info->bin_type_count;
    case IL2U_METHODDEF: return info->meta.method_count;
    case IL2U_FIELDINFO: case IL2U_FIELDRVA: return info->meta.field_ref_count;
    case IL2U_STRING: return info->meta.strlit_count;
    case IL2U_METHODREF: return info->method_spec_count;
    default: return 0;
    }
}

void collect_usages(Il2Info* info, const Bin& b) {
    Vec<Il2Usage> out = {};
    const Il2Meta& m = info->meta;
    if (m.usage_pair_count) {
        u64 s[2] = {};
        if (info->meta_reg) {
            rd_ptr(b, info->meta_reg + 14ull * b.ps, &s[0]);
            rd_ptr(b, info->meta_reg + 15ull * b.ps, &s[1]);
        }
        const u32 count = count_slot(s[0], 0xFFFFFFFFu) ? (u32)s[0] : 0;
        for (u32 i = 0; i < m.usage_pair_count && count; ++i) {
            const Il2UsagePair& p = m.usage_pairs[i];
            const u32 kind = p.src >> 29, index = p.src & 0x1FFFFFFFu;
            if (p.dest >= count || index >= usage_limit(info, kind)) continue;
            u64 slot;
            if (!rd_ptr(b, s[1] + (u64)p.dest * b.ps, &slot)) continue;
            const Rva r = image_rva(b.img, slot);
            if (r == RVA_NONE || image_is_exec(b.img, r)) continue;
            vec_push(&out, Il2Usage{ r, (u8)kind, index });
        }
    } else if (m.ver >= 270) {
        const Image* img = b.img;
        for (u32 s = 0; s < img->seg_count; ++s) {
            const Segment& sg = img->segs[s];
            if (!data_seg(sg) || !(sg.flags & SEG_WRITE)) continue;
            for (Rva r = (sg.rva + b.ps - 1) & ~(b.ps - 1); r + (u64)b.ps <= (u64)sg.rva + sg.vsize && r + (u64)b.ps <= img->mem_size; r += b.ps) {
                u64 v = 0;
                memcpy(&v, img->mem + r, b.ps);
                if (!(v & 1) || (v >> 32)) continue;
                const u32 kind = (u32)(v >> 29) & 7, index = ((u32)v & 0x1FFFFFFEu) >> 1;
                if (kind == IL2U_INVALID || index >= usage_limit(info, kind)) continue;
                vec_push(&out, Il2Usage{ r, (u8)kind, index });
            }
        }
    }
    if (out.count) {
        info->usages = arena_push_array<Il2Usage>(&info->arena, out.count);
        if (info->usages) {
            memcpy(info->usages, out.data, (size_t)out.count * sizeof(Il2Usage));
            info->usage_count = out.count;
        }
    }
    vec_free(&out);
}

// ---- generic method bodies -------------------------------------------------------------------------------------

void collect_generic_fns(Il2Info* info, const Bin& b) {
    if (!info->generic_method_count || !info->generic_ptrs_va) return;
    const u32 es = info->gm_entry_size;
    Vec<Il2GenericFn> out = {};
    for (u32 i = 0; i < info->generic_method_count; ++i) {
        u32 spec, mi;
        if (!rd_u32(b, info->generic_methods_va + (u64)i * es, &spec) || !rd_u32(b, info->generic_methods_va + (u64)i * es + 4, &mi))
            break;
        if (spec >= info->method_spec_count || mi >= info->generic_ptr_count) continue;
        u32 def, ci, mii;
        const u64 sp = info->method_specs_va + (u64)spec * 12;
        if (!rd_u32(b, sp, &def) || !rd_u32(b, sp + 4, &ci) || !rd_u32(b, sp + 8, &mii) || def >= info->meta.method_count) continue;
        u64 fn;
        Rva r;
        if (!rd_ptr(b, info->generic_ptrs_va + (u64)mi * b.ps, &fn) || !exec_va(b, fn, &r)) continue;
        vec_push(&out, Il2GenericFn{ r, def, ci < info->generic_inst_count ? ci : ~0u, mii < info->generic_inst_count ? mii : ~0u });
    }
    if (out.count && (info->generic_fns = arena_push_array<Il2GenericFn>(&info->arena, out.count)) != nullptr) {
        memcpy(info->generic_fns, out.data, (size_t)out.count * sizeof(Il2GenericFn));
        info->generic_fn_count = out.count;
    }
    vec_free(&out);
}

}  // namespace

// ---- public ------------------------------------------------------------------------------------------------------

bool il2_read_type_at(const Il2Info* info, u64 va, Il2Ty* out) {
    const Bin b = { info->img, image_ptr_size(info->img) };
    u64 data;
    u32 bits;
    if (!rd_ptr(b, va, &data) || !rd_u32(b, va + b.ps, &bits)) return false;
    out->data = data;
    out->attrs = bits & 0xFFFF;
    out->type = (u8)(bits >> 16);
    out->byref = info->ver >= 272 ? (bits >> 29) & 1 : (bits >> 30) & 1;
    return true;
}

bool il2_read_type(const Il2Info* info, u32 type_index, Il2Ty* out) {
    if (type_index >= info->bin_type_count || !info->type_rva || info->type_rva[type_index] == RVA_NONE) return false;
    return il2_read_type_at(info, info->img->base + info->type_rva[type_index], out);
}

u32 il2_type_typedef(const Il2Info* info, const Il2Ty* t) {
    if (t->type == IL2T_CLASS || t->type == IL2T_VALUETYPE) {
        const u32 td = (u32)t->data;
        return td < info->meta.type_count ? td : ~0u;
    }
    if (t->type != IL2T_GENERICINST) return ~0u;
    const Bin b = { info->img, image_ptr_size(info->img) };
    u64 first;
    if (!rd_ptr(b, t->data, &first)) return ~0u;
    if (info->ver < 270) return (u32)first < info->meta.type_count ? (u32)first : ~0u;
    Il2Ty inner;
    if (!il2_read_type_at(info, first, &inner) || inner.type == IL2T_GENERICINST) return ~0u;
    return il2_type_typedef(info, &inner);
}

i32 il2_field_offset(const Il2Info* info, u32 td, u32 i) {
    if (!info->field_offsets_va || td >= info->meta.type_count || i >= info->meta.types[td].field_count) return IL2_NO_OFFSET;
    const Bin b = { info->img, image_ptr_size(info->img) };
    u64 arr;
    u32 off;
    if (!rd_ptr(b, info->field_offsets_va + (u64)td * b.ps, &arr) || !arr || !rd_u32(b, arr + 4ull * i, &off)) return IL2_NO_OFFSET;
    return (i32)off;
}

u32 il2_instance_size(const Il2Info* info, u32 td) {
    if (!info->type_sizes_va || td >= info->meta.type_count) return 0;
    const Bin b = { info->img, image_ptr_size(info->img) };
    u64 p;
    u32 size;
    if (!rd_ptr(b, info->type_sizes_va + (u64)td * b.ps, &p) || !p || !rd_u32(b, p, &size) || size > (1u << 24)) return 0;
    return size;
}

bool il2_generic_inst(const Il2Info* info, u32 inst, u64* argv_va, u32* argc) {
    if (inst >= info->generic_inst_count) return false;
    const Bin b = { info->img, image_ptr_size(info->img) };
    u64 gi, c, v;
    if (!rd_ptr(b, info->generic_insts_va + (u64)inst * b.ps, &gi) || !rd_ptr(b, gi, &c) || !rd_ptr(b, gi + b.ps, &v)) return false;
    if (!count_slot(c, 64)) return false;
    *argc = (u32)c;
    *argv_va = v;
    return true;
}

bool il2_locate(Il2Info* info, const Image* img) {
    info->img = img;
    info->ver = info->meta.ver;
    if (img->arch != ARCH_X64 && img->arch != ARCH_X86) { warn(info, "IL2CPP: only x86 / x64 images are analysed"); return false; }
    const Bin b = { img, image_ptr_size(img) };
    const Il2Meta& m = info->meta;
    info->method_rva = arena_push_array<Rva>(&info->arena, m.method_count ? m.method_count : 1);
    if (!info->method_rva) return false;
    for (u32 i = 0; i < m.method_count; ++i) info->method_rva[i] = RVA_NONE;

    const bool have_meta_reg = find_meta_reg(info, b);
    if (!have_meta_reg) warn(info, "IL2CPP: g_MetadataRegistration not found (no field offsets / types)");
    info->gm_entry_size = 12;

    bool have_code = false;
    if (m.ver <= 241) {
        u64 ptrs = 0;
        u32 count = 0;
        if (find_code_reg_flat(info, b, &ptrs, &count)) {
            have_code = true;
            for (u32 i = 0; i < m.method_count; ++i) {
                const i32 mi = m.methods[i].method_index;
                u64 fn;
                Rva r;
                if (mi >= 0 && (u32)mi < count && rd_ptr(b, ptrs + (u64)mi * b.ps, &fn) && exec_va(b, fn, &r)) info->method_rva[i] = r;
            }
        }
    } else {
        u64* mod_va = (u64*)calloc(m.image_count ? m.image_count : 1, sizeof(u64));
        if (!mod_va) return false;
        if (find_modules(info, b, mod_va)) {
            have_code = true;
            find_code_reg_modules(info, b, mod_va);
            for (u32 i = 0; i < m.method_count; ++i) {
                const Il2Method& md = m.methods[i];
                if (md.declaring < 0 || (u32)md.declaring >= m.type_count) continue;
                const u32 im = m.types[md.declaring].image;
                const u32 rid = md.token & 0xFFFFFF;
                if (im >= m.image_count || !mod_va[im] || !rid) continue;
                u64 count, ptrs, fn;
                Rva r;
                if (!rd_ptr(b, mod_va[im] + b.ps, &count) || rid > (u32)count || !rd_ptr(b, mod_va[im] + 2ull * b.ps, &ptrs)) continue;
                if (rd_ptr(b, ptrs + (u64)(rid - 1) * b.ps, &fn) && exec_va(b, fn, &r)) info->method_rva[i] = r;
            }
            if (info->code_reg) {
                u32 idx[CR_COUNT];
                cr_layout(info->code_reg_layout, idx);
                u64 gc = 0, gp = 0;
                rd_ptr(b, info->code_reg + (u64)idx[CR_GMP_COUNT] * b.ps, &gc);
                rd_ptr(b, info->code_reg + (u64)idx[CR_GMP] * b.ps, &gp);
                if (count_slot(gc) && in_image(b, gp)) { info->generic_ptr_count = (u32)gc; info->generic_ptrs_va = gp; }
            }
        }
        free(mod_va);
    }
    if (!have_code) warn(info, "IL2CPP: g_CodeRegistration / code-gen modules not found (no method names)");
    if (info->ver == 245 || info->ver >= 271) info->gm_entry_size = 16;

    // The Il2CppType table, and 27.0 / 27.1 vs 27.2 (bit layout) from the valuetype flag of value-type entries.
    if (have_meta_reg && info->bin_type_count) {
        info->type_rva = arena_push_array<Rva>(&info->arena, info->bin_type_count);
        if (info->type_rva) {
            bool vt_bit = false, vt_seen = false;
            for (u32 i = 0; i < info->bin_type_count; ++i) {
                u64 p;
                info->type_rva[i] = RVA_NONE;
                if (!rd_ptr(b, info->types_va + (u64)i * b.ps, &p)) continue;
                const Rva r = image_rva(img, p);
                if (r == RVA_NONE || r + 2ull * b.ps > img->mem_size) continue;
                info->type_rva[i] = r;
                u32 bits;
                memcpy(&bits, img->mem + r + b.ps, 4);
                if (((bits >> 16) & 0xFF) == IL2T_VALUETYPE) { vt_seen = true; vt_bit |= (bits >> 31) != 0; }
            }
            if (info->ver >= 270 && info->ver < 290 && vt_seen) {
                if (vt_bit && info->ver < 272) info->ver = 272;
                else if (!vt_bit && info->ver == 272) info->ver = 271;
            }
        }
    }
    collect_usages(info, b);
    collect_generic_fns(info, b);
    for (u32 i = 0; i < m.method_count; ++i) info->named_methods += info->method_rva[i] != RVA_NONE;
    return have_code || have_meta_reg;
}
