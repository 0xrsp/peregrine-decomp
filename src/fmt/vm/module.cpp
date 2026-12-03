// Module tables (module.h): growable while a format loader fills them, frozen into the program arena by
// vm_module_finish, which also maps them onto the image (import slots, symbols, entry, ISA ranges).
#include "fmt/vm/module.h"
#include "fmt/vm/java_desc.h"
#include "fmt/vm/reader.h"
#include "fmt/ldutil.h"
#include "core/arena.h"
#include "core/strpool.h"
#include "core/vec.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr u32 MAX_ROWS = 1u << 24;           // per table: keeps the import slots and ids far from u32 limits

struct VmModuleBuild {
    Vec<VmType> types;
    Vec<VmMethod> methods;
    Vec<VmField> fields;
    Vec<VmRef> refs;
    Vec<VmString> strings;
    Vec<VmRes> res;
    Vec<VmEh> ehs;
    StrPool pool;
};

VmModule* vm_module_new(Arena* arena, u8 isa, u8 style, u8 format) {
    VmModule* m = arena_push_array<VmModule>(arena, 1);
    if (!m) return nullptr;
    m->isa = isa;
    m->style = style;
    m->format = format;
    m->entry_method = VM_NONE;
    m->extern_rva = RVA_NONE;
    m->b = (VmModuleBuild*)calloc(1, sizeof(VmModuleBuild));
    if (!m->b || !strpool_init(&m->b->pool)) { free(m->b); m->b = nullptr; return nullptr; }
    m->pool = m->b->pool.data;
    m->pool_size = m->b->pool.size;
    return m;
}

void vm_module_discard(VmModule* m) {
    if (!m || !m->b) return;
    if (m->release) m->release(m);
    VmModuleBuild* b = m->b;
    vec_free(&b->types); vec_free(&b->methods); vec_free(&b->fields); vec_free(&b->refs);
    vec_free(&b->strings); vec_free(&b->res); vec_free(&b->ehs);
    strpool_free(&b->pool);
    free(b);
    m->b = nullptr;
    m->types = nullptr; m->methods = nullptr; m->fields = nullptr; m->refs = nullptr;
    m->strings = nullptr; m->res = nullptr; m->ehs = nullptr;
    m->type_count = m->method_count = m->field_count = m->ref_count = m->string_count = m->res_count = m->eh_count = 0;
    m->pool = "";
    m->pool_size = 1;
}

u32 vm_intern(VmModule* m, const char* s, u32 len) {
    if (!m->b || !s) return 0;
    if (len == 0xFFFFFFFFu) len = (u32)strlen(s);
    if (!len) return 0;
    const u32 id = strpool_intern(&m->b->pool, s, len);
    m->pool = m->b->pool.data;
    m->pool_size = m->b->pool.size;
    return id;
}

u32 vm_intern_mutf8(VmModule* m, const u8* s, u32 len) {
    if (len > 0x7FFFFFFEu) return 0;
    const u64 need = (u64)len * 2 + 1;
    char stack[512];
    char* buf = need <= sizeof(stack) ? stack : (char*)malloc((size_t)need);
    if (!buf) return 0;
    const u32 n = mutf8_to_utf8(s, len, buf, (u32)need, nullptr);
    const u32 id = vm_intern(m, buf, n);
    if (buf != stack) free(buf);
    return id;
}

const char* vm_str(const VmModule* m, u32 id) {
    return m && m->pool && id < m->pool_size ? m->pool + id : "";
}

// Appends to a build table and keeps the public pointer / count in step.
template <class T> static u32 add_row(VmModule* m, Vec<T>* v, T** arr, u32* count, const T& row) {
    if (!m->b || v->count >= MAX_ROWS || !vec_push(v, row)) return VM_NONE;
    *arr = v->data;
    *count = v->count;
    return v->count - 1;
}

u32 vm_add_type(VmModule* m, const VmType& t) { return m->b ? add_row(m, &m->b->types, &m->types, &m->type_count, t) : VM_NONE; }
u32 vm_add_method(VmModule* m, const VmMethod& x) { return m->b ? add_row(m, &m->b->methods, &m->methods, &m->method_count, x) : VM_NONE; }
u32 vm_add_field(VmModule* m, const VmField& f) { return m->b ? add_row(m, &m->b->fields, &m->fields, &m->field_count, f) : VM_NONE; }
u32 vm_add_ref(VmModule* m, const VmRef& r) { return m->b ? add_row(m, &m->b->refs, &m->refs, &m->ref_count, r) : VM_NONE; }
u32 vm_add_string(VmModule* m, const VmString& s) { return m->b ? add_row(m, &m->b->strings, &m->strings, &m->string_count, s) : VM_NONE; }
u32 vm_add_res(VmModule* m, const VmRes& r) { return m->b ? add_row(m, &m->b->res, &m->res, &m->res_count, r) : VM_NONE; }
u32 vm_add_eh(VmModule* m, const VmEh& e) { return m->b ? add_row(m, &m->b->ehs, &m->ehs, &m->eh_count, e) : VM_NONE; }

VmMethod vm_method_init() {
    VmMethod x = {};
    x.type = VM_NONE;
    x.code = RVA_NONE;
    x.parent = VM_NONE;
    return x;
}

VmType vm_type_init() {
    VmType t = {};
    t.outer = VM_NONE;
    t.member = VM_NONE;
    return t;
}

VmField vm_field_init() {
    VmField f = {};
    f.type = VM_NONE;
    f.data = RVA_NONE;
    return f;
}

const char* vm_ref_kind_name(u8 kind) {
    static const char* const names[] = { "type", "method", "field", "func", "global", "table", "memory", "tag", "other" };
    return kind < ARRAY_COUNT(names) ? names[kind] : "?";
}

// ---- lookups ----

u32 vm_method_at(const VmModule* m, Rva rva) {
    if (!m || !m->by_code) return VM_NONE;
    u32 lo = 0, hi = m->by_code_count;              // last method starting at or before rva
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (m->methods[m->by_code[mid]].code <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return VM_NONE;
    const VmMethod& x = m->methods[m->by_code[lo - 1]];
    return rva - x.code < x.code_size ? m->by_code[lo - 1] : VM_NONE;
}

u32 vm_method_starting(const VmModule* m, Rva rva) {
    const u32 id = vm_method_at(m, rva);
    return id != VM_NONE && m->methods[id].code == rva ? id : VM_NONE;
}

u32 vm_string_at(const VmModule* m, Rva rva) {
    if (!m || !m->frozen || !m->string_count) return VM_NONE;
    u32 lo = 0, hi = m->string_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (m->strings[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < m->string_count && m->strings[lo].rva == rva ? lo : VM_NONE;
}

// ---- display ----

namespace {
struct Out {
    char* buf;
    u32 cap, n;
    void put(const char* s, u32 len) {
        if (!cap || n + 1 >= cap) return;
        if (len > cap - 1 - n) len = cap - 1 - n;
        memcpy(buf + n, s, len);
        n += len;
        buf[n] = 0;
    }
    void str(const char* s) { put(s, (u32)strlen(s)); }
};
}  // namespace

u32 vm_name_display(const VmModule* m, const char* written, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (m && m->style == VNS_JAVA) {
        const u32 n = jd_type_display(written, (u32)strlen(written), buf, cap);
        if (n || !written[0]) return n;
    }
    Out o = { buf, cap, 0 };
    o.str(written);
    return o.n;
}

u32 vm_type_display(const VmModule* m, u32 type, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (!m || type >= m->type_count) return 0;
    if (m->display) return m->display(m, 1, type, buf, cap);
    const VmType& t = m->types[type];
    if (m->style == VNS_JAVA) return vm_name_display(m, vm_str(m, t.name), buf, cap);
    Out o = { buf, cap, 0 };
    if (m->style == VNS_DOTNET && t.outer < m->type_count && t.outer != type) {
        u32 chain[32];
        u32 depth = 0;
        u32 cur = t.outer;
        while (cur < m->type_count && cur != type && depth < ARRAY_COUNT(chain)) {
            bool cyc = false;
            for (u32 k = 0; k < depth && !cyc; ++k) cyc = chain[k] == cur;
            if (cyc) break;
            chain[depth++] = cur;
            cur = m->types[cur].outer;
        }
        for (u32 i = depth; i-- > 0;) {
            const VmType& ot = m->types[chain[i]];
            if (i == depth - 1 && ot.ns) { o.str(vm_str(m, ot.ns)); o.str("."); }
            o.str(vm_str(m, ot.name));
            o.str("/");
        }
    } else if (t.ns) {
        o.str(vm_str(m, t.ns));
        o.str(".");
    }
    o.str(vm_str(m, t.name));
    return o.n;
}

u32 vm_method_display(const VmModule* m, u32 method, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (!m || method >= m->method_count) return 0;
    if (m->display) return m->display(m, 0, method, buf, cap);
    const VmMethod& x = m->methods[method];
    Out o = { buf, cap, 0 };
    if (x.type < m->type_count) {
        char t[384];
        vm_type_display(m, x.type, t, sizeof(t));
        o.str(t);
        o.str(m->style == VNS_DOTNET ? "::" : ".");
    }
    o.str(vm_str(m, x.name));
    return o.n;
}

u32 vm_ref_display(const VmModule* m, u32 ref, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (!m || ref >= m->ref_count) return 0;
    if (m->display) return m->display(m, 2, ref, buf, cap);
    const VmRef& r = m->refs[ref];
    Out o = { buf, cap, 0 };
    if (r.owner) {
        char t[384];
        vm_name_display(m, vm_str(m, r.owner), t, sizeof(t));
        o.str(t);
        if (r.name) o.str(r.kind == VREF_TYPE ? "/" : m->style == VNS_DOTNET ? "::" : ".");
    } else if (r.scope && m->style == VNS_PLAIN) {
        o.str(vm_str(m, r.scope));
        if (r.name) o.str(".");
    }
    if (r.kind == VREF_TYPE && !r.owner) {
        char t[384];
        vm_name_display(m, vm_str(m, r.name), t, sizeof(t));
        o.str(t);
    } else {
        o.str(vm_str(m, r.name));
    }
    return o.n;
}

u32 vm_method_raw(const VmModule* m, u32 method, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (!m || method >= m->method_count) return 0;
    const VmMethod& x = m->methods[method];
    Out o = { buf, cap, 0 };
    if (x.type < m->type_count) {
        const VmType& t = m->types[x.type];
        if (t.ns) { o.str(vm_str(m, t.ns)); o.str("."); }
        o.str(vm_str(m, t.name));
        o.str(".");
    }
    o.str(vm_str(m, x.name));
    o.str(vm_str(m, x.sig));
    return o.n;
}

// ---- finish: freeze + map onto the image ----

template <class T> static T* freeze(Arena* arena, Vec<T>* v) {
    T* p = arena_push_array<T>(arena, v->count ? v->count : 1);
    if (p && v->count) memcpy(p, v->data, (size_t)v->count * sizeof(T));
    vec_free(v);
    return p;
}

static int cmp_code(void* ctx, const void* a, const void* b) {
    const VmModule* m = (const VmModule*)ctx;
    const Rva x = m->methods[*(const u32*)a].code, y = m->methods[*(const u32*)b].code;
    return x < y ? -1 : x > y ? 1 : 0;
}

static int cmp_string(const void* a, const void* b) {
    const Rva x = ((const VmString*)a)->rva, y = ((const VmString*)b)->rva;
    return x < y ? -1 : x > y ? 1 : 0;
}

static int cmp_range(const void* a, const void* b) {
    const Rva x = ((const IsaRange*)a)->rva, y = ((const IsaRange*)b)->rva;
    return x < y ? -1 : x > y ? 1 : 0;
}

static bool grow_mem(Image* img, u32 new_size) {
    u8* mem = (u8*)VirtualAlloc(nullptr, new_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!mem) return false;
    if (img->mem) {
        memcpy(mem, img->mem, img->mem_size);
        VirtualFree(img->mem, 0, MEM_RELEASE);
    }
    img->mem = mem;
    img->mem_size = new_size;
    return true;
}

bool vm_module_finish(VmModule* m, Image* img, Arena* arena, char* err, u32 err_cap) {
    if (!m->b) { snprintf(err, err_cap, "module already finished"); return false; }
    if (m->prefinish && !m->prefinish(m, img, arena)) img_warn(img, "module references not resolved");
    if (m->release) m->release(m);
    VmModuleBuild* b = m->b;
    m->types = freeze(arena, &b->types);
    m->methods = freeze(arena, &b->methods);
    m->fields = freeze(arena, &b->fields);
    m->refs = freeze(arena, &b->refs);
    m->strings = freeze(arena, &b->strings);
    m->res = freeze(arena, &b->res);
    m->ehs = freeze(arena, &b->ehs);
    char* pool = (char*)arena_push(arena, b->pool.size ? b->pool.size : 1, 1);
    if (pool && b->pool.size) memcpy(pool, b->pool.data, b->pool.size);
    m->pool = pool ? pool : "";
    m->pool_size = pool ? b->pool.size : 1;
    strpool_free(&b->pool);
    free(b);
    m->b = nullptr;
    m->frozen = true;
    if (!m->types || !m->methods || !m->fields || !m->refs || !m->strings || !m->res || !m->ehs || !pool) {
        snprintf(err, err_cap, "out of memory");
        return false;
    }

    // Literals sorted by address (ids are not referenced by the tables; decoders point at literals by rva).
    if (m->string_count > 1) qsort(m->strings, m->string_count, sizeof(VmString), cmp_string);
    u32 keep = 0;                                   // drop literals outside the image
    for (u32 i = 0; i < m->string_count; ++i) {
        const VmString& s = m->strings[i];
        const u64 bytes = (u64)s.len * (s.enc == VSE_UTF16 ? 2 : 1);
        if (s.rva < img->mem_size && bytes <= img->mem_size - s.rva && (!keep || m->strings[keep - 1].rva != s.rva))
            m->strings[keep++] = s;
    }
    m->string_count = keep;

    // Methods with code, by address; code outside the image is dropped (code = RVA_NONE).
    m->by_code = arena_push_array<u32>(arena, m->method_count ? m->method_count : 1);
    if (!m->by_code) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < m->method_count; ++i) {
        VmMethod& x = m->methods[i];
        if (x.code == RVA_NONE || !x.code_size) continue;
        if (x.code >= img->mem_size || x.code_size > img->mem_size - x.code) { x.code = RVA_NONE; x.code_size = 0; continue; }
        if (x.isa >= ISA_COUNT) x.isa = m->isa;
        m->by_code[m->by_code_count++] = i;
    }
    qsort_s(m->by_code, m->by_code_count, sizeof(u32), cmp_code, m);
    // Overlapping code (corrupt metadata): later methods lose their code.
    u32 n = 0;
    for (u32 i = 0; i < m->by_code_count; ++i) {
        VmMethod& x = m->methods[m->by_code[i]];
        if (n) {
            const VmMethod& prev = m->methods[m->by_code[n - 1]];
            if (x.code < prev.code + prev.code_size) { x.code = RVA_NONE; x.code_size = 0; continue; }
        }
        m->by_code[n++] = m->by_code[i];
    }
    m->by_code_count = n;
    if (m->entry_method < m->method_count && m->methods[m->entry_method].code != RVA_NONE)
        img->entry = m->methods[m->entry_method].code;

    // Import slots: one 4-byte slot per ref in an .extern segment after the image.
    if (m->ref_count) {
        const u64 start64 = ((u64)img->mem_size + 15) & ~15ull;
        const u64 end = start64 + (u64)m->ref_count * 4;
        if (end > 0x7FFFFFFFull || !grow_mem(img, (u32)end)) { snprintf(err, err_cap, "import slots don't fit"); return false; }
        const u32 start = (u32)start64;
        m->extern_rva = start;
        m->extern_size = (u32)(end - start);
        Segment* segs = arena_push_array<Segment>(arena, (u64)img->seg_count + 1);
        if (!segs) { snprintf(err, err_cap, "out of memory"); return false; }
        if (img->seg_count) memcpy(segs, img->segs, (size_t)img->seg_count * sizeof(Segment));
        Segment* s = &segs[img->seg_count];
        *s = {};
        s->rva = start;
        s->vsize = m->extern_size;
        s->flags = SEG_READ | SEG_UDATA;
        strcpy_s(s->name, ".extern");
        img->segs = segs;
        ++img->seg_count;
        for (u32 i = 0; i < m->ref_count; ++i) m->refs[i].slot = start + i * 4;
    }

    // Imports (methods / fields / functions ...) and symbols (methods with code, type refs at their slots).
    u32 imports = 0, syms = 0;
    for (u32 i = 0; i < m->ref_count; ++i) (m->refs[i].kind == VREF_TYPE ? syms : imports) += 1;
    syms += m->by_code_count;
    Import* imp = arena_push_array<Import>(arena, (u64)img->import_count + imports + 1);
    ImgSym* sym = arena_push_array<ImgSym>(arena, (u64)img->sym_count + syms + 1);
    if (!imp || !sym) { snprintf(err, err_cap, "out of memory"); return false; }
    if (img->import_count) memcpy(imp, img->imports, (size_t)img->import_count * sizeof(Import));
    if (img->sym_count) memcpy(sym, img->syms, (size_t)img->sym_count * sizeof(ImgSym));
    u32 ni = img->import_count, ns = img->sym_count;
    char buf[1024];
    for (u32 i = 0; i < m->ref_count; ++i) {
        const VmRef& r = m->refs[i];
        const u32 len = vm_ref_display(m, i, buf, sizeof(buf));
        const char* name = arena_strdup(arena, buf, len);
        if (!name) { snprintf(err, err_cap, "out of memory"); return false; }
        if (r.kind == VREF_TYPE) {
            sym[ns++] = ImgSym{ r.slot, 4, name, ISYM_DATA, 1, nullptr };
            continue;
        }
        Import& x = imp[ni++];
        x = {};
        x.iat = r.slot;
        x.dll = r.scope ? vm_str(m, r.scope) : "";
        x.name = name;
    }
    for (u32 k = 0; k < m->by_code_count; ++k) {
        const u32 i = m->by_code[k];
        const VmMethod& x = m->methods[i];
        u32 len = vm_method_raw(m, i, buf, sizeof(buf));
        const char* raw = arena_strdup(arena, buf, len);
        len = vm_method_display(m, i, buf, sizeof(buf));
        const char* disp = arena_strdup(arena, buf, len);
        if (!raw || !disp) { snprintf(err, err_cap, "out of memory"); return false; }
        sym[ns++] = ImgSym{ x.code, x.code_size, raw, ISYM_FUNC, 1, disp };
    }
    img->imports = imp;
    img->import_count = ni;
    img->syms = sym;
    img->sym_count = ns;

    // ISA ranges: the image's own plus methods whose ISA differs from the image default.
    u32 extra = 0;
    for (u32 k = 0; k < m->by_code_count; ++k) extra += m->methods[m->by_code[k]].isa != img->isa;
    if (extra) {
        IsaRange* r = arena_push_array<IsaRange>(arena, (u64)img->isa_range_count + extra);
        if (!r) { snprintf(err, err_cap, "out of memory"); return false; }
        if (img->isa_range_count) memcpy(r, img->isa_ranges, (size_t)img->isa_range_count * sizeof(IsaRange));
        u32 c = img->isa_range_count;
        for (u32 k = 0; k < m->by_code_count; ++k) {
            const VmMethod& x = m->methods[m->by_code[k]];
            if (x.isa != img->isa) r[c++] = IsaRange{ x.code, x.code_size, x.isa };
        }
        qsort(r, c, sizeof(IsaRange), cmp_range);
        u32 w = 0;                                  // merge touching ranges of one ISA, drop overlaps
        for (u32 i = 0; i < c; ++i) {
            if (w && r[i].rva < r[w - 1].rva + r[w - 1].size) continue;
            if (w && r[w - 1].isa == r[i].isa && r[w - 1].rva + r[w - 1].size == r[i].rva) { r[w - 1].size += r[i].size; continue; }
            r[w++] = r[i];
        }
        img->isa_ranges = r;
        img->isa_range_count = w;
    }
    img->vm = m;
    return true;
}
