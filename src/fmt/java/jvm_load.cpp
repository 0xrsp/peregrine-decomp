// Java class files and jars as VM modules (docs/MANAGED.md §3.4, §2.12): the "Java class" format row.
// A flat .class file or every *.class member of a jar / war / ear / Spring Boot jar (one bundle image) fills one
// VmModule: a VmType per class, its fields and methods (code = the Code attribute's bytes), exception tables as VmEh
// clauses, CONSTANT_String literals. When the last member is loaded, every class's constant pool is resolved against
// the whole module (jvm_module.h): references to classes / methods / fields defined in the bundle point at them (so
// calls between classes are direct xrefs), everything else becomes one deduplicated VmRef (import).
#include "fmt/java/jvm_module.h"
#include "fmt/java/jvm_jar.h"
#include "fmt/vm/java_desc.h"
#include "fmt/vm/reader.h"
#include "fmt/vm/vm_format.h"
#include "core/arena.h"
#include "core/hashmap.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- state lookups ----

const JvmModState* jvm_state(const VmModule* m) {
    if (!m || !m->user || m->isa != ISA_JVM) return nullptr;
    const JvmModState* s = (const JvmModState*)m->user;
    return s->magic == JVM_STATE_MAGIC ? s : nullptr;
}

const JvmClassInfo* jvm_class_of_type(const VmModule* m, u32 type) {
    const JvmModState* s = jvm_state(m);
    if (!s || !s->class_of_type || type >= s->type_count) return nullptr;
    const u32 i = s->class_of_type[type];
    return i < s->class_count ? &s->classes[i] : nullptr;
}

const JvmClassInfo* jvm_class_of_method(const VmModule* m, u32 method) {
    if (!m || method >= m->method_count) return nullptr;
    return jvm_class_of_type(m, m->methods[method].type);
}

const JvmClassInfo* jvm_class_at(const VmModule* m, Rva rva) {
    const JvmModState* s = jvm_state(m);
    if (!s) return nullptr;
    u32 lo = 0, hi = s->class_count;                // classes are in ascending base order
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (s->classes[mid].base <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return nullptr;
    const JvmClassInfo* ci = &s->classes[lo - 1];
    return rva - ci->base < ci->cf.size ? ci : nullptr;
}

bool jvm_params_text(const char* desc, char* out, u32 cap) {
    if (!cap) return false;
    out[0] = 0;
    const u32 len = (u32)strlen(desc);
    if (!len || desc[0] != '(') return false;
    u32 pos = 1, n = 0;
    bool first = true;
    while (pos < len && desc[pos] != ')') {
        char one[256];
        u32 used = 0;
        if (!jd_field_desc(desc + pos, len - pos, one, sizeof(one), &used) || !used) return false;
        pos += used;
        const int w = snprintf(out + n, cap - n, "%s%s", first ? "" : ", ", one);
        if (w < 0 || n + (u32)w >= cap) { out[cap - 1] = 0; return true; }
        n += (u32)w;
        first = false;
    }
    return pos < len;
}

namespace {

// Display forms: types dotted ("com.x.Outer$Inner", multi-release overlays "com.x.A[17]"), methods with their
// parameter types so overloads stay distinct ("com.x.A.run(int, java.lang.String)"), refs likewise.
u32 jvm_display(const VmModule* m, u8 what, u32 id, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    char t[512], p[512];
    if (what == 1) {
        if (id >= m->type_count) return 0;
        const char* name = vm_str(m, m->types[id].name);
        if (!jd_type_display(name, (u32)strlen(name), t, sizeof(t))) snprintf(t, sizeof(t), "%s", name);
        const JvmClassInfo* ci = jvm_class_of_type(m, id);
        if (ci && ci->overlay) snprintf(buf, cap, "%s[%u]", t, ci->overlay);
        else snprintf(buf, cap, "%s", t);
        return (u32)strlen(buf);
    }
    const char* owner = nullptr;
    const char* name = nullptr;
    const char* sig = nullptr;
    u8 kind = VREF_METHOD;
    if (what == 0) {
        if (id >= m->method_count) return 0;
        const VmMethod& x = m->methods[id];
        jvm_display(m, 1, x.type, t, sizeof(t));
        name = vm_str(m, x.name);
        sig = vm_str(m, x.sig);
        if (!jvm_params_text(sig, p, sizeof(p))) p[0] = 0;
        snprintf(buf, cap, "%s.%s(%s)", t, name, p);
        return (u32)strlen(buf);
    }
    if (id >= m->ref_count) return 0;
    const VmRef& r = m->refs[id];
    owner = vm_str(m, r.owner);
    name = vm_str(m, r.name);
    sig = vm_str(m, r.sig);
    kind = r.kind;
    if (kind == VREF_TYPE) {
        if (!jd_type_display(name, (u32)strlen(name), buf, cap)) snprintf(buf, cap, "%s", name);
        return (u32)strlen(buf);
    }
    if (!jd_type_display(owner, (u32)strlen(owner), t, sizeof(t))) snprintf(t, sizeof(t), "%s", owner);
    if (kind == VREF_METHOD) {
        if (!jvm_params_text(sig, p, sizeof(p))) p[0] = 0;
        snprintf(buf, cap, "%s.%s(%s)", t, name, p);
    } else {
        snprintf(buf, cap, "%s.%s", t, name);
    }
    return (u32)strlen(buf);
}

bool is_class_path(const char* path) {
    const size_t n = strlen(path);
    return n > 6 && !strcmp(path + n - 6, ".class") && path[n - 7] != '/';
}

bool jvm_bundle_member(const char* path) { return is_class_path(path); }

bool jvm_detect(const u8* d, u64 n) { return jvm_class_detect(d, n); }

JvmModState* state_for(VmLoadCtx* c) {
    VmModule* m = c->mod;
    if (m->user) return (JvmModState*)m->user;
    JvmModState* s = arena_push_array<JvmModState>(c->arena, 1);
    const u32 cap = c->member_count ? c->member_count : 1;
    if (!s) return nullptr;
    s->magic = JVM_STATE_MAGIC;
    s->classes = arena_push_array<JvmClassInfo>(c->arena, cap);
    if (!s->classes) return nullptr;
    s->class_cap = cap;
    s->module_info = VM_NONE;
    m->user = s;
    m->display = jvm_display;
    return s;
}

// Package of an internal name ("java/io/PrintStream" -> "java.io"); "" for the default package / arrays.
u32 intern_package(VmModule* m, const char* cls) {
    if (cls[0] == '[') return 0;
    const char* slash = strrchr(cls, '/');
    if (!slash) return 0;
    char tmp[512];
    u32 n = (u32)(slash - cls);
    if (n >= sizeof(tmp)) n = sizeof(tmp) - 1;
    for (u32 i = 0; i < n; ++i) tmp[i] = cls[i] == '/' ? '.' : cls[i];
    tmp[n] = 0;
    return vm_intern(m, tmp, n);
}

u32 intern_cp(VmModule* m, const JvmClassFile* cf, const u8* d, u32 idx) {
    u32 len;
    const u8* s = jvm_cp_utf8(cf, d, idx, &len);
    return s ? vm_intern_mutf8(m, s, len) : 0;
}

// Exception table -> VmEh clauses (JVMS §4.7.3): pcs are checked against the code length.
void add_handlers(VmLoadCtx* c, const JvmClassInfo* ci, const JvmMember& mm, const u8* d, VmMethod* x) {
    if (!mm.exc_count) return;
    const Rva code = ci->base + mm.code_off;
    x->first_eh = c->mod->eh_count;
    u32 added = 0;
    for (u32 i = 0; i < mm.exc_count && added < 0xFFFF; ++i) {
        const u8* e = d + mm.exc_off + i * 8;
        const u16 start = jvm_be16(e), end = jvm_be16(e + 2), handler = jvm_be16(e + 4), type = jvm_be16(e + 6);
        if (start >= end || end > mm.code_len || handler >= mm.code_len) { vm_warn(c, "bad exception entry"); continue; }
        VmEh h = {};
        h.try_start = code + start;
        h.try_end = code + end;
        h.handler = code + handler;
        h.filter = RVA_NONE;
        h.kind = type ? VEH_CATCH : VEH_FINALLY;
        h.catch_type = type ? intern_cp(c->mod, &ci->cf, d, jvm_cp_name_index(&ci->cf, d, type)) : 0;
        if (vm_add_eh(c->mod, h) == VM_NONE) break;
        ++added;
    }
    x->eh_count = (u16)added;
}

bool load_class(VmLoadCtx* c, Rva base, u32 size) {
    JvmModState* s = state_for(c);
    if (!s || s->class_count >= s->class_cap) return false;
    VmModule* m = c->mod;
    const u8* d = c->img->mem + base;
    JvmClassInfo ci = {};
    char err[160];
    if (!jvm_class_parse(d, size, c->arena, &ci.cf, err, sizeof(err))) {
        vm_warn(c, "%s: %s", c->member ? c->member : "class", err);
        return false;
    }
    if (ci.cf.warnings) vm_warn(c, "%s: %u malformed attributes skipped", c->member ? c->member : "class", ci.cf.warnings);
    ci.base = base;
    ci.member = c->member_index;
    ci.path = c->member;
    ci.overlay = c->member ? jvm_overlay_of(c->member) : 0;
    ci.type = VM_NONE;
    if (!s->min_major || ci.cf.major < s->min_major) s->min_major = ci.cf.major;
    if (ci.cf.major > s->max_major) s->max_major = ci.cf.major;
    const JvmClassFile& cf = ci.cf;
    if (cf.access & JACC_MODULE) {                  // module-info: no type, read by the manifest provider
        if (s->module_info == VM_NONE || (!ci.overlay && s->classes[s->module_info].overlay))
            s->module_info = s->class_count;
        s->classes[s->class_count++] = ci;
        return true;
    }
    VmType t = vm_type_init();
    t.name = intern_cp(m, &cf, d, jvm_cp_name_index(&cf, d, cf.this_class));
    t.base = cf.super_class ? intern_cp(m, &cf, d, jvm_cp_name_index(&cf, d, cf.super_class)) : 0;
    t.flags = cf.access;
    t.member = c->member ? c->member_index : VM_NONE;
    t.first_field = m->field_count;
    t.field_count = cf.field_count;
    t.first_method = m->method_count;
    t.method_count = cf.method_count;
    ci.type = vm_add_type(m, t);
    if (ci.type == VM_NONE) return false;
    ci.first_field = m->field_count;
    for (u32 i = 0; i < cf.field_count; ++i) {
        const JvmMember& f = cf.fields[i];
        VmField x = vm_field_init();
        x.type = ci.type;
        x.name = intern_cp(m, &cf, d, f.name);
        x.sig = intern_cp(m, &cf, d, f.desc);
        x.flags = f.flags;
        x.data = base + f.off;                      // the field_info record: field xrefs point here
        if (vm_add_field(m, x) == VM_NONE) return false;
    }
    ci.first_method = m->method_count;
    for (u32 i = 0; i < cf.method_count; ++i) {
        const JvmMember& mm = cf.methods[i];
        VmMethod x = vm_method_init();
        x.type = ci.type;
        x.name = intern_cp(m, &cf, d, mm.name);
        x.sig = intern_cp(m, &cf, d, mm.desc);
        x.flags = mm.flags;
        x.isa = ISA_JVM;
        if (mm.code_len) {
            x.code = base + mm.code_off;
            x.code_size = mm.code_len;
            x.max_stack = mm.max_stack;
            x.locals = mm.max_locals;
            add_handlers(c, &ci, mm, d, &x);
        }
        if (vm_add_method(m, x) == VM_NONE) return false;
    }
    // CONSTANT_String literals: the Utf8's characters right after its u2 length (two String entries naming one Utf8
    // give the same rva; vm_module_finish keeps one).
    for (u32 i = 1; i < cf.cp_count; ++i) {
        if (cf.cp[i].tag != JCP_STRING) continue;
        const u16 u = jvm_cp_name_index(&cf, d, i);
        u32 len;
        const u8* text = jvm_cp_utf8(&cf, d, u, &len);
        if (!text) continue;
        const Rva at = base + cf.cp[u].off + 3;
        // a StringConcatFactory recipe ("x \1 y", \1 = an argument, \2 = a constant): its constant pieces are the
        // literals (vl_jvm.cpp prints `__concat("x ", a, " y")`)
        bool recipe = false;
        for (u32 k = 0; k < len && !recipe; ++k) recipe = text[k] == 1 || text[k] == 2;
        if (!recipe) {
            vm_add_string(m, VmString{ at, len, VSE_MUTF8 });
            continue;
        }
        for (u32 k = 0; k < len;) {
            u32 e = k;
            while (e < len && text[e] != 1 && text[e] != 2) ++e;
            if (e > k) vm_add_string(m, VmString{ at + k, e - k, VSE_MUTF8 });
            k = e + 1;
        }
    }
    s->classes[s->class_count++] = ci;
    return true;
}

// ---- resolution (after the last member) ----

struct KeyMT { u32 type, name, sig; };

u64 key3(u32 a, u32 b, u32 c) {
    const KeyMT k = { a, b, c };
    return hash64(&k, sizeof(k));
}

struct Resolver {
    VmLoadCtx* c;
    JvmModState* s;
    HashMap types, methods, fields, refs;
    u32 depth_cap;
};

u32 type_named(Resolver* r, u32 name_id) {
    u32 t;
    return name_id && hm_get(&r->types, name_id, &t) ? t : VM_NONE;
}

// Method / field `name sig` declared by `type` or (walking the in-module superclasses and their direct interfaces) an
// ancestor; VM_NONE when it leaves the module.
u32 find_member(Resolver* r, bool method, u32 type, u32 name, u32 sig) {
    VmModule* m = r->c->mod;
    HashMap* map = method ? &r->methods : &r->fields;
    for (u32 step = 0; type != VM_NONE && step < 32; ++step) {
        u32 id;
        if (hm_get(map, key3(type, name, sig), &id)) {
            const bool ok = method ? id < m->method_count && m->methods[id].type == type && m->methods[id].name == name &&
                                         m->methods[id].sig == sig
                                   : id < m->field_count && m->fields[id].type == type && m->fields[id].name == name &&
                                         m->fields[id].sig == sig;
            if (ok) return id;
        }
        // Interfaces of this class (default methods / interface constants), BFS up to 64 super-interfaces.
        if (r->s->class_of_type[type] >= r->s->class_count) break;
        u32 iq[64];
        u32 ih = 0, itail = 0;
        iq[itail++] = type;
        while (ih < itail) {
            const u32 cur = iq[ih++];
            if (r->s->class_of_type[cur] >= r->s->class_count) continue;
            const JvmClassInfo* ci = &r->s->classes[r->s->class_of_type[cur]];
            const u8* d = r->c->img->mem + ci->base;
            for (u32 k = 0; k < ci->cf.iface_count; ++k) {
                const u16 ic = jvm_be16(d + ci->cf.iface_off + k * 2);
                u32 len;
                const u8* nm = jvm_cp_utf8(&ci->cf, d, jvm_cp_name_index(&ci->cf, d, ic), &len);
                if (!nm) continue;
                const u32 it = type_named(r, vm_intern_mutf8(m, nm, len));
                if (it == VM_NONE) continue;
                if (hm_get(map, key3(it, name, sig), &id)) {
                    const bool ok = method
                        ? id < m->method_count && m->methods[id].type == it && m->methods[id].name == name && m->methods[id].sig == sig
                        : id < m->field_count && m->fields[id].type == it && m->fields[id].name == name && m->fields[id].sig == sig;
                    if (ok) return id;
                }
                if (itail < ARRAY_COUNT(iq)) {
                    bool seen = false;
                    for (u32 s = 0; s < itail && !seen; ++s) seen = iq[s] == it;
                    if (!seen) iq[itail++] = it;
                }
            }
        }
        type = type_named(r, m->types[type].base);
    }
    return VM_NONE;
}

u32 ref_for(Resolver* r, u8 kind, u32 owner, u32 name, u32 sig) {
    VmModule* m = r->c->mod;
    const u64 key = key3(owner, name, sig) ^ ((u64)kind << 59);
    u32 id;
    if (hm_get(&r->refs, key, &id) && id < m->ref_count && m->refs[id].kind == kind && m->refs[id].owner == owner &&
        m->refs[id].name == name && m->refs[id].sig == sig)
        return id;
    VmRef x = {};
    x.kind = kind;
    x.owner = owner;
    x.name = name;
    x.sig = sig;
    x.scope = intern_package(m, vm_str(m, kind == VREF_TYPE ? name : owner));
    id = vm_add_ref(m, x);
    if (id != VM_NONE) hm_put(&r->refs, key, id);
    return id;
}

// Element class of an array descriptor ("[[Lpkg/A;" -> "pkg/A"), or null for primitive arrays.
u32 element_class(VmModule* m, const char* name) {
    const char* p = name;
    while (*p == '[') ++p;
    if (*p != 'L') return 0;
    const char* end = strchr(p, ';');
    return end && end > p + 1 ? vm_intern(m, p + 1, (u32)(end - p - 1)) : 0;
}

void resolve_class(Resolver* r, JvmClassInfo* ci) {
    VmModule* m = r->c->mod;
    const JvmClassFile& cf = ci->cf;
    ci->res = arena_push_array<JvmRes>(r->c->arena, cf.cp_count ? cf.cp_count : 1);
    if (!ci->res) return;
    for (u32 i = 1; i < cf.cp_count; ++i) {
        const u8* d = r->c->img->mem + ci->base;         // re-read: interning never moves image memory
        const u8 tag = cf.cp[i].tag;
        JvmRes& out = ci->res[i];
        if (tag == JCP_CLASS) {
            const u32 name = intern_cp(m, &cf, d, jvm_cp_name_index(&cf, d, i));
            if (!name) continue;
            const char* nm = vm_str(m, name);
            u32 t = type_named(r, name);
            if (t == VM_NONE && nm[0] == '[') {         // arrays of module classes point at the element class
                const u32 el = element_class(m, nm);
                t = type_named(r, el);
            }
            if (t != VM_NONE) out = { t, JR_TYPE };
            else {
                const u32 id = ref_for(r, VREF_TYPE, 0, name, 0);
                if (id != VM_NONE) out = { id, JR_REF };
            }
        } else if (tag == JCP_FIELDREF || tag == JCP_METHODREF || tag == JCP_IMETHODREF) {
            u16 cls, nm, ds;
            if (!jvm_cp_member(&cf, d, i, &cls, &nm, &ds)) continue;
            const u32 owner = intern_cp(m, &cf, d, cls), name = intern_cp(m, &cf, d, nm), sig = intern_cp(m, &cf, d, ds);
            const bool method = tag != JCP_FIELDREF;
            const u32 id = find_member(r, method, type_named(r, owner), name, sig);
            if (id != VM_NONE) out = { id, (u8)(method ? JR_METHOD : JR_FIELD) };
            else {
                const u32 ref = ref_for(r, method ? VREF_METHOD : VREF_FIELD, owner, name, sig);
                if (ref != VM_NONE) out = { ref, JR_REF };
            }
        }
    }
    // Method handles take the resolution of the member they reference.
    for (u32 i = 1; i < cf.cp_count; ++i) {
        if (cf.cp[i].tag != JCP_METHOD_HANDLE) continue;
        u16 kind, ref;
        jvm_cp_pair(&cf, r->c->img->mem + ci->base, i, &kind, &ref);
        if (ref < cf.cp_count) ci->res[i] = ci->res[ref];
    }
}

// Entry candidates: Start-Class (Spring Boot) then Main-Class from META-INF/MANIFEST.MF of the bundle's container, as
// string ids of types the module defines (up to 2, in that order).
u32 manifest_mains(VmLoadCtx* c, u32 out[2]) {
    const Image* img = c->img;
    u32 count = 0;
    if (img->format != FMT_BUNDLE || !img->file) return 0;
    Arena tmp;
    if (!arena_init(&tmp, 1 * GiB)) return 0;
    ContainerList l;
    char err[160];
    if (container_list(img->file, img->file_size, &tmp, &l, err, sizeof(err))) {
        u64 n;
        const u8* mf = jvm_zip_read(&l, "META-INF/MANIFEST.MF", &tmp, 1 * MiB, &n);
        JvmManifest man;
        if (mf && jvm_manifest_parse(mf, n, &tmp, &man)) {
            const char* names[2] = { jvm_manifest_get(&man, "Start-Class"), jvm_manifest_get(&man, "Main-Class") };
            for (const char* nm : names) {
                if (!nm || !nm[0]) continue;
                char internal[512];
                u32 k = 0;
                for (; nm[k] && k + 1 < sizeof(internal); ++k) internal[k] = nm[k] == '.' ? '/' : nm[k];
                internal[k] = 0;
                while (k && (internal[k - 1] == ' ' || internal[k - 1] == '\t')) internal[--k] = 0;
                const u32 id = vm_intern(c->mod, internal, k);
                bool found = false;
                for (u32 t = 0; t < c->mod->type_count && !found; ++t) found = c->mod->types[t].name == id;
                if (found) out[count++] = id;
            }
        }
    }
    arena_free(&tmp);
    return count;
}

// `main(String[])` (or Java 25's `main()`) of the manifest's classes in order; without a manifest entry, the only
// class with a `static void main(String[])`.
void pick_entry(VmLoadCtx* c, JvmModState* s) {
    VmModule* m = c->mod;
    u32 want[2];
    const u32 nwant = manifest_mains(c, want);
    if (nwant) s->main_class = want[0];
    const u32 main_name = vm_intern(m, "main");
    const u32 main_sig = vm_intern(m, "([Ljava/lang/String;)V");
    const u32 void_sig = vm_intern(m, "()V");
    u32 found[4] = { VM_NONE, VM_NONE, VM_NONE, VM_NONE }, count = 0, void_count = 0;
    for (u32 i = 0; i < m->method_count; ++i) {
        const VmMethod& x = m->methods[i];
        if (x.name != main_name || x.code == RVA_NONE || (x.sig != main_sig && x.sig != void_sig)) continue;
        const u32 tn = x.type < m->type_count ? m->types[x.type].name : 0;
        for (u32 k = 0; k < nwant; ++k)
            if (tn == want[k] && (found[k] == VM_NONE || x.sig == main_sig)) found[k] = i;
        if ((x.flags & JACC_STATIC) && x.sig == main_sig) {
            if (found[2] == VM_NONE) found[2] = i;
            ++count;
        } else if (x.sig == void_sig) {
            if (found[3] == VM_NONE) found[3] = i;
            ++void_count;
        }
    }
    for (u32 k = 0; k < nwant; ++k)
        if (found[k] != VM_NONE) { m->entry_method = found[k]; return; }
    if (!nwant && count == 1) m->entry_method = found[2];
    else if (!nwant && !count && void_count == 1) m->entry_method = found[3];
}

// Data symbols for classes (their first byte) and fields (their field_info record), so xrefs to them have names.
void add_symbols(VmLoadCtx* c, JvmModState* s) {
    VmModule* m = c->mod;
    Image* img = c->img;
    u32 extra = 0;
    for (u32 i = 0; i < s->class_count; ++i)
        if (s->classes[i].type != VM_NONE) extra += 1 + s->classes[i].cf.field_count;
    if (!extra) return;
    ImgSym* syms = arena_push_array<ImgSym>(c->arena, (u64)img->sym_count + extra);
    if (!syms) return;
    if (img->sym_count) memcpy(syms, img->syms, (size_t)img->sym_count * sizeof(ImgSym));
    u32 n = img->sym_count;
    char raw[1024], disp[1024];
    for (u32 i = 0; i < s->class_count; ++i) {
        const JvmClassInfo& ci = s->classes[i];
        if (ci.type == VM_NONE) continue;
        const char* tname = vm_str(m, m->types[ci.type].name);
        u32 len = jvm_display(m, 1, ci.type, disp, sizeof(disp));
        syms[n++] = ImgSym{ ci.base, 0, arena_strdup(c->arena, tname, strlen(tname)), ISYM_DATA, 1,
                            arena_strdup(c->arena, disp, len) };
        for (u32 f = 0; f < ci.cf.field_count; ++f) {
            const VmField& x = m->fields[ci.first_field + f];
            snprintf(raw, sizeof(raw), "%s.%s:%s", tname, vm_str(m, x.name), vm_str(m, x.sig));
            len = jvm_display(m, 1, ci.type, disp, sizeof(disp));
            snprintf(disp + len, sizeof(disp) - len, ".%s", vm_str(m, x.name));
            syms[n++] = ImgSym{ x.data, 0, arena_strdup(c->arena, raw, strlen(raw)), ISYM_DATA, 1,
                                arena_strdup(c->arena, disp, strlen(disp)) };
        }
    }
    img->syms = syms;
    img->sym_count = n;
}

void resolve_module(VmLoadCtx* c, JvmModState* s) {
    VmModule* m = c->mod;
    Resolver r = {};
    r.c = c;
    r.s = s;
    s->type_count = m->type_count;
    s->class_of_type = arena_push_array<u32>(c->arena, m->type_count ? m->type_count : 1);
    if (!s->class_of_type) return;
    for (u32 t = 0; t < m->type_count; ++t) s->class_of_type[t] = VM_NONE;
    for (u32 i = 0; i < s->class_count; ++i)
        if (s->classes[i].type < m->type_count) s->class_of_type[s->classes[i].type] = i;
    // Types by name: base classes first, multi-release overlays only for names the base doesn't define.
    for (u32 pass = 0; pass < 2; ++pass)
        for (u32 i = 0; i < s->class_count; ++i) {
            const JvmClassInfo& ci = s->classes[i];
            if (ci.type == VM_NONE || (ci.overlay != 0) != (pass == 1)) continue;
            u32 old;
            if (!hm_get(&r.types, m->types[ci.type].name, &old)) hm_put(&r.types, m->types[ci.type].name, ci.type);
        }
    for (u32 i = 0; i < m->method_count; ++i) {
        const VmMethod& x = m->methods[i];
        u32 old;
        const u64 k = key3(x.type, x.name, x.sig);
        if (!hm_get(&r.methods, k, &old)) hm_put(&r.methods, k, i);
    }
    for (u32 i = 0; i < m->field_count; ++i) {
        const VmField& x = m->fields[i];
        u32 old;
        const u64 k = key3(x.type, x.name, x.sig);
        if (!hm_get(&r.fields, k, &old)) hm_put(&r.fields, k, i);
    }
    // Enclosing classes from InnerClasses (inner == this class).
    for (u32 i = 0; i < s->class_count; ++i) {
        JvmClassInfo& ci = s->classes[i];
        if (ci.type == VM_NONE) continue;
        const u8* d = c->img->mem + ci.base;
        const JvmAttr* a = jvm_class_attr(&ci.cf, JATTR_INNER_CLASSES);
        if (!a || a->len < 2) continue;
        const u16 n = jvm_be16(d + a->off);
        for (u32 k = 0; k < n && 2 + (k + 1) * 8 <= a->len; ++k) {
            const u8* e = d + a->off + 2 + k * 8;
            if (jvm_be16(e) != ci.cf.this_class || !jvm_be16(e + 2)) continue;
            const u32 outer = type_named(&r, intern_cp(m, &ci.cf, d, jvm_cp_name_index(&ci.cf, d, jvm_be16(e + 2))));
            if (outer != VM_NONE && outer != ci.type) m->types[ci.type].outer = outer;
            break;
        }
    }
    for (u32 i = 0; i < s->class_count; ++i) resolve_class(&r, &s->classes[i]);
    hm_free(&r.types);
    hm_free(&r.methods);
    hm_free(&r.fields);
    hm_free(&r.refs);
    pick_entry(c, s);
    add_symbols(c, s);
    if (s->max_major) {
        char note[64];
        const char* lo = jvm_release_name(s->min_major);
        const char* hi = jvm_release_name(s->max_major);
        if (s->min_major == s->max_major) snprintf(note, sizeof(note), "Java %s (class %u)", hi ? hi : "?", s->max_major);
        else snprintf(note, sizeof(note), "Java %s .. %s (class %u .. %u)", lo ? lo : "?", hi ? hi : "?", s->min_major, s->max_major);
        m->producer = arena_strdup(c->arena, note, strlen(note));
    }
}

bool jvm_load(VmLoadCtx* c, Rva base, u32 size) {
    const bool ok = load_class(c, base, size);
    if (c->member_index + 1 >= c->member_count) {
        JvmModState* s = state_for(c);
        if (s) {
            c->mod->version = s->max_major;
            resolve_module(c, s);
        }
    }
    return ok;
}

const VmFormatDesc s_jvm_format = { "Java class", FMT_JAVA_CLASS, ISA_JVM, VNS_JAVA, VFF_BUNDLE, jvm_detect,
                                    jvm_bundle_member, jvm_load };
VM_FORMAT_REGISTER(s_jvm_format);

}  // namespace
