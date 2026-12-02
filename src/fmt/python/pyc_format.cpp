// .pyc as a bytecode module (docs/MANAGED.md §3.8 T3): the VM format row (flat file, bundle members `*.pyc`),
// code objects -> VmMethods (nested code objects are child methods), string constants -> literals, imports ->
// VmRefs, and the per-file tables the ISA row needs (pending EXTENDED_ARG values, line starts, import operands).
#include "fmt/python/pyc_internal.h"
#include "core/hashmap.h"
#include "core/vec.h"
#include "fmt/vm/module.h"
#include "fmt/vm/vm_format.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 CO_NEWLOCALS = 0x2;
constexpr u32 MAX_NAME = 1024;

PyModuleInfo* module_info(VmLoadCtx* c) {
    VmModule* m = c->mod;
    if (!m->user) m->user = arena_push_array<PyModuleInfo>(c->arena, 1);
    return (PyModuleInfo*)m->user;
}

bool add_file(VmLoadCtx* c, PyFile* f) {
    PyModuleInfo* mi = module_info(c);
    if (!mi) return false;
    if (mi->file_count == mi->file_cap) {
        const u32 cap = mi->file_cap ? mi->file_cap * 2 : 8;
        PyFile** files = arena_push_array<PyFile*>(c->arena, cap);
        if (!files) return false;
        if (mi->file_count) memcpy(files, mi->files, (size_t)mi->file_count * sizeof(PyFile*));
        mi->files = files;
        mi->file_cap = cap;
    }
    mi->files[mi->file_count++] = f;
    return true;
}

// Module name of a bundle member ("pkg/sub/mod.pyc" -> "pkg.sub.mod", "__pycache__/x.cpython-312.pyc" -> "x") or of
// a flat file (co_filename stem).
const char* module_name(VmLoadCtx* c, const PyMarshal* m, const PyCode* root) {
    char buf[512];
    if (c->member) {
        const char* p = c->member;
        if (!strncmp(p, "./", 2)) p += 2;
        u32 n = 0;
        for (; *p && n + 1 < sizeof(buf); ++p) buf[n++] = *p == '/' || *p == '\\' ? '.' : *p;
        buf[n] = 0;
        char* pc = strstr(buf, "__pycache__.");
        if (pc) memmove(pc, pc + 12, strlen(pc + 12) + 1);
        const size_t len = strlen(buf);
        if (len > 4 && !_stricmp(buf + len - 4, ".pyc")) buf[len - 4] = 0;
        char* tag = strstr(buf, ".cpython-");              // PEP 3147 tag
        if (tag) *tag = 0;
        if (strlen(buf) > 9 && !strcmp(buf + strlen(buf) - 9, ".__init__")) buf[strlen(buf) - 9] = 0;
    } else {
        char file[512];
        py_str_copy(m, root->filename, file, sizeof(file));
        const char* b = file;
        for (const char* q = file; *q; ++q) if (*q == '/' || *q == '\\') b = q + 1;
        strncpy_s(buf, b, _TRUNCATE);
        const size_t len = strlen(buf);
        if (len > 3 && !_stricmp(buf + len - 3, ".py")) buf[len - 3] = 0;
        if (!buf[0]) strcpy_s(buf, "<module>");
    }
    return arena_strdup(c->arena, buf, strlen(buf));
}

// qualname: co_qualname (3.11+), else rebuilt the way the compiler builds it (functions add ".<locals>").
u32 qualname(const PyMarshal* m, u32 ver, u32 ci, char* buf, u32 cap, u32 depth = 0) {
    const PyCode& c = m->codes[ci];
    if (ver >= 0x030B && c.qualname != PY_NO_OBJ) return py_str_copy(m, c.qualname, buf, cap);
    char name[MAX_NAME];
    py_str_copy(m, c.name, name, sizeof(name));
    if (c.parent >= m->code_count || m->codes[c.parent].parent == PY_NO_OBJ || depth > 64) {
        snprintf(buf, cap, "%s", name);
        return (u32)strlen(buf);
    }
    char pq[MAX_NAME];
    qualname(m, ver, c.parent, pq, sizeof(pq), depth + 1);
    const bool fn = (m->codes[c.parent].flags & CO_NEWLOCALS) != 0;
    snprintf(buf, cap, "%s.%s%s", pq, fn ? "<locals>." : "", name);
    return (u32)strlen(buf);
}

// Adds the str constants of a const (recursively through tuples / frozensets) as literals, once per object.
void add_strings(VmLoadCtx* c, PyFile* f, u32 id, u8* seen, u32 depth) {
    const PyMarshal* m = &f->m;
    const PyObj* o = py_obj(m, id);
    if (!o || seen[id] || depth > 8) return;
    seen[id] = 1;
    if (o->kind == PYT_STR || (o->kind == PYT_BYTES && (o->flags & PYF_PY2))) {
        if (o->n && (u64)o->at + o->n <= m->size) vm_add_string(c->mod, VmString{ f->base + o->at, o->n, VSE_UTF8 });
    } else if (o->kind == PYT_TUPLE || o->kind == PYT_FROZENSET) {
        for (u32 k = 0; k < o->n; ++k) add_strings(c, f, py_item(m, id, k), seen, depth + 1);
    }
}

struct Scan {
    Vec<PyExt> ext;
    Vec<PyLine> lines;
    Vec<PyImp> imps;
    HashMap refs;               // (scope << 32 | name) string ids -> VmRef id
};

u32 import_ref(VmLoadCtx* c, Scan* s, const char* module, const char* attr) {
    VmModule* mod = c->mod;
    const u32 scope = vm_intern(mod, module);
    const u32 name = attr ? vm_intern(mod, attr) : 0;
    const u64 key = (u64)scope << 32 | name;
    u32 id;
    if (hm_get(&s->refs, key, &id)) return id;
    VmRef r = {};
    r.scope = scope;
    r.name = name;
    r.kind = VREF_OTHER;
    id = vm_add_ref(mod, r);
    if (id != VM_NONE) hm_put(&s->refs, key, id);
    return id;
}

// One linear pass over a code object: EXTENDED_ARG values, line starts, import operands.
void scan_code(VmLoadCtx* c, PyFile* f, u32 ci, Scan* s) {
    const PyMarshal* m = &f->m;
    const PyCode& pc = m->codes[ci];
    const PyObj* co = py_obj(m, pc.code);
    if (!co || !co->n) return;
    const u8* code = m->data + co->at;
    const u32 n = co->n;
    const Rva base = f->base + co->at;
    const PyOpTable* t = f->ops;
    const u32 ver = f->ver;
    i64 ext = 0;
    PyIns prev[2] = {};
    char modname[MAX_NAME] = "";
    for (u32 off = 0; off < n;) {
        PyIns in;
        i64 next;
        if (!py_decode(t, ver, code, n, off, ext, &in, &next)) break;
        if (ext && !vec_push(&s->ext, PyExt{ base + off, ext })) return;
        const u8 sp = in.row->special;
        if (sp == PYS_IMPORT_NAME && in.has_arg) {
            i64 level = 0;
            const PyIns& lv = prev[1];
            if (lv.row && lv.has_arg && lv.row->special == PYS_LOAD_CONST) {
                const PyObj* o = py_obj(m, py_item(m, pc.consts, (u32)lv.arg));
                if (o && o->kind == PYT_INT) level = o->i;
            } else if (lv.row && lv.has_arg && lv.row->special == PYS_LOAD_SMALL_INT) {
                level = lv.arg;
            }
            u32 k = 0;
            for (; level > 0 && k < 32; --level) modname[k++] = '.';
            u32 len;
            const char* nm = py_str(m, py_item(m, pc.names, (u32)in.arg), &len);
            if (len > sizeof(modname) - 1 - k) len = (u32)sizeof(modname) - 1 - k;
            memcpy(modname + k, nm, len);
            modname[k + len] = 0;
            if (modname[0]) {
                const u32 r = import_ref(c, s, modname, nullptr);
                if (r != VM_NONE && !vec_push(&s->imps, PyImp{ base + off, r })) return;
            }
        } else if (sp == PYS_IMPORT_FROM && in.has_arg && modname[0]) {
            char attr[MAX_NAME];
            py_str_copy(m, py_item(m, pc.names, (u32)in.arg), attr, sizeof(attr));
            if (attr[0]) {
                const u32 r = import_ref(c, s, modname, attr);
                if (r != VM_NONE && !vec_push(&s->imps, PyImp{ base + off, r })) return;
            }
        }
        if (sp != PYS_EXTENDED_ARG) { prev[1] = prev[0]; prev[0] = in; }
        ext = next;
        off += in.size;
    }
    const u32 nls = py_line_starts(m, &pc, ver, nullptr, 0);
    if (!nls) return;
    PyLineStart* ls = (PyLineStart*)malloc((size_t)nls * sizeof(PyLineStart));
    if (!ls) return;
    py_line_starts(m, &pc, ver, ls, nls);
    for (u32 i = 0; i < nls; ++i) {
        if (ls[i].offset >= n || ls[i].line < 0) continue;
        if (s->lines.count && s->lines.data[s->lines.count - 1].rva == base + ls[i].offset)
            s->lines.data[s->lines.count - 1].line = ls[i].line;
        else if (!vec_push(&s->lines, PyLine{ base + ls[i].offset, ls[i].line })) break;
    }
    free(ls);
}

template <class T> T* freeze(Arena* a, Vec<T>* v, u32* count) {
    *count = v->count;
    T* p = arena_push_array<T>(a, v->count ? v->count : 1);
    if (p && v->count) memcpy(p, v->data, (size_t)v->count * sizeof(T));
    vec_free(v);
    return p;
}

template <class T> void sort_by_rva(T* a, u32 n) {
    qsort(a, n, sizeof(T), [](const void* x, const void* y) {
        const Rva p = ((const T*)x)->rva, q = ((const T*)y)->rva;
        return p < q ? -1 : p > q ? 1 : 0;
    });
}

// 3.11+ exception table entries -> EH clauses (handlers become block starts; depth / lasti stay in the table).
void add_handlers(VmLoadCtx* c, const PyMarshal* m, const PyCode* pc, Rva code, u32 code_size, VmMethod* x) {
    const u32 n = py_exc_table(m, pc, nullptr, 0);
    if (!n) return;
    PyExcEntry* e = (PyExcEntry*)malloc((size_t)n * sizeof(PyExcEntry));
    if (!e) return;
    py_exc_table(m, pc, e, n);
    x->first_eh = c->mod->eh_count;
    for (u32 i = 0; i < n && x->eh_count < 0xFFFF; ++i) {
        if (e[i].start >= e[i].end || e[i].end > code_size || e[i].target >= code_size) continue;
        VmEh h = {};
        h.try_start = code + e[i].start;
        h.try_end = code + e[i].end;
        h.handler = code + e[i].target;
        h.filter = RVA_NONE;
        h.kind = VEH_CATCH;
        if (vm_add_eh(c->mod, h) != VM_NONE) ++x->eh_count;
    }
    free(e);
}

// Display names: methods and refs as written ("pkg.mod:f.<locals>.g", "collections.OrderedDict"); a relative import
// scope ending in '.' ("..") is not followed by another dot.
u32 py_display(const VmModule* m, u8 what, u32 id, char* buf, u32 cap) {
    const char* scope = "";
    const char* name = "";
    if (what == 0 && id < m->method_count) name = vm_str(m, m->methods[id].name);
    else if (what == 1 && id < m->type_count) name = vm_str(m, m->types[id].name);
    else if (what == 2 && id < m->ref_count) { scope = vm_str(m, m->refs[id].scope); name = vm_str(m, m->refs[id].name); }
    const size_t sl = strlen(scope);
    const char* sep = sl && name[0] && scope[sl - 1] != '.' ? "." : "";
    const int n = snprintf(buf, cap, "%s%s%s", scope, sep, name);
    return n < 0 ? 0 : (u32)n < cap ? (u32)n : cap - 1;
}

bool pyc_detect(const u8* d, u64 n) { return py_pyc_detect(d, n); }

bool pyc_member(const char* path) {
    const size_t n = strlen(path);
    return n > 4 && !_stricmp(path + n - 4, ".pyc");
}

bool pyc_load(VmLoadCtx* c, Rva base, u32 size) {
    const u8* d = c->img->mem + base;
    if (!py_pyc_detect(d, size)) { vm_warn(c, "pyc: %s: bad header", c->member ? c->member : "file"); return false; }
    const u16 magic = (u16)(d[0] | d[1] << 8);
    bool exact;
    const u32 ver = py_version_for_magic(magic, &exact);
    const PyOpTable* ops = py_op_table(ver);
    if (!ops) { vm_warn(c, "pyc: unsupported magic %u", magic); return false; }
    PyFile* f = arena_push_array<PyFile>(c->arena, 1);
    if (!f) return false;
    f->ver = ver;
    f->magic = magic;
    f->exact = exact;
    f->ops = ops;
    f->base = base;
    // Header layout of the magic's own version (a newer-than-known 3.x still has 16 bytes).
    f->hdr_size = ver >= 0x0307 || (magic >= 3390 && magic < 4000) ? 16 : py_pyc_header_size(ver);
    if (f->hdr_size == 16) f->pyc_flags = (u32)d[4] | (u32)d[5] << 8 | (u32)d[6] << 16 | (u32)d[7] << 24;
    f->member = c->member_index;
    if (!exact)
        vm_warn(c, "pyc: magic %u is not a final Python %u.%u release; decoded with the %u.%u tables", magic, ver >> 8,
                ver & 0xFF, ver >> 8, ver & 0xFF);
    if (!py_marshal_read(d, size, f->hdr_size, ver, c->arena, &f->m)) {
        vm_warn(c, "pyc: %s", f->m.err);
        return false;
    }
    if (f->m.truncated) vm_warn(c, "pyc: %s (partial)", f->m.err);
    const PyObj* root = py_obj(&f->m, f->m.root);
    if (!root || root->kind != PYT_CODE || !f->m.code_count) { vm_warn(c, "pyc: the top object is not a code object"); return false; }
    VmModule* mod = c->mod;
    if (!mod->version) mod->version = ver;
    mod->display = py_display;
    const PyMarshal* m = &f->m;
    f->module = module_name(c, m, &m->codes[0]);
    f->first_method = mod->method_count;
    f->method_of = arena_push_array<u32>(c->arena, m->code_count);
    u8* seen = (u8*)calloc(m->obj_count ? m->obj_count : 1, 1);
    u8* code_used = (u8*)calloc(m->obj_count ? m->obj_count : 1, 1);
    if (!f->method_of || !seen || !code_used) { free(seen); free(code_used); return false; }
    char qn[MAX_NAME], full[MAX_NAME + 512];
    u32 shared = 0;
    for (u32 i = 0; i < m->code_count; ++i) {
        f->method_of[i] = VM_NONE;
        const PyCode& pc = m->codes[i];
        if (pc.obj == PY_NO_OBJ) continue;
        VmMethod x = vm_method_init();
        if (pc.parent == PY_NO_OBJ) strcpy_s(qn, "<module>");
        else qualname(m, ver, i, qn, sizeof(qn));
        if (c->member) snprintf(full, sizeof(full), "%s:%s", f->module, qn);
        else snprintf(full, sizeof(full), "%s", qn);
        x.name = vm_intern(mod, full);
        x.flags = pc.flags;
        x.isa = ISA_PYC;
        x.max_stack = pc.stacksize < 0 ? 0 : pc.stacksize > 0xFFFF ? 0xFFFF : (u16)pc.stacksize;
        x.locals = pc.nlocals < 0 ? 0 : pc.nlocals > 0xFFFF ? 0xFFFF : (u16)pc.nlocals;
        const PyObj* co = py_obj(m, pc.code);
        if (co && co->n && (u64)co->at + co->n <= size) {
            if (code_used[pc.code]) ++shared;        // the same bytes object shared by two code objects (marshal ref)
            else { code_used[pc.code] = 1; x.code = base + co->at; x.code_size = co->n; }
        }
        if (pc.parent != PY_NO_OBJ && pc.parent < m->code_count && f->method_of[pc.parent] != VM_NONE) {
            x.parent = f->method_of[pc.parent];
            x.parent_valid = 1;
        }
        if (x.code != RVA_NONE && ver >= 0x030B) add_handlers(c, m, &pc, x.code, x.code_size, &x);
        f->method_of[i] = vm_add_method(mod, x);
        add_strings(c, f, pc.consts, seen, 0);
    }
    if (shared) vm_warn(c, "pyc: %u code objects share their bytecode with another one (listed once)", shared);
    free(seen);
    free(code_used);
    if (!c->member || c->member_count == 1 || strstr(f->module, "__main__")) {
        if (mod->entry_method == VM_NONE && f->method_of[0] != VM_NONE) mod->entry_method = f->method_of[0];
    }
    Scan s = {};
    for (u32 i = 0; i < m->code_count; ++i)
        if (m->codes[i].obj != PY_NO_OBJ) scan_code(c, f, i, &s);
    hm_free(&s.refs);
    sort_by_rva(s.ext.data, s.ext.count);
    sort_by_rva(s.lines.data, s.lines.count);
    sort_by_rva(s.imps.data, s.imps.count);
    f->ext = freeze(c->arena, &s.ext, &f->ext_count);
    f->lines = freeze(c->arena, &s.lines, &f->line_count);
    f->imps = freeze(c->arena, &s.imps, &f->imp_count);
    if (!mod->producer) {
        char tmp[64];
        snprintf(tmp, sizeof(tmp), "Python %u.%u (magic %u)", ver >> 8, ver & 0xFF, magic);
        mod->producer = arena_strdup(c->arena, tmp, strlen(tmp));
    }
    return add_file(c, f);
}

const VmFormatDesc s_pyc_format = { "Python bytecode", FMT_PYC, ISA_PYC, VNS_PLAIN, VFF_BUNDLE, pyc_detect, pyc_member, pyc_load };
VM_FORMAT_REGISTER(s_pyc_format);

}  // namespace

const PyFile* py_file_of_method(const VmModule* mod, u32 method, u32* code_index) {
    if (!mod || mod->isa != ISA_PYC || !mod->user || method == VM_NONE) return nullptr;
    const PyModuleInfo* mi = (const PyModuleInfo*)mod->user;
    // Files are in method order: the last one whose first_method <= method.
    u32 lo = 0, hi = mi->file_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (mi->files[mid]->first_method <= method) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return nullptr;
    const PyFile* f = mi->files[lo - 1];
    // method_of is increasing over complete code objects: binary search for the code index.
    u32 a = 0, b = f->m.code_count;
    while (a < b) {
        const u32 mid = (a + b) / 2;
        const u32 mm = f->method_of[mid];
        if (mm == VM_NONE) {                                    // incomplete code object: scan linearly
            for (u32 i = 0; i < f->m.code_count; ++i)
                if (f->method_of[i] == method) { if (code_index) *code_index = i; return f; }
            return nullptr;
        }
        if (mm < method) a = mid + 1;
        else b = mid;
    }
    if (a >= f->m.code_count || f->method_of[a] != method) return nullptr;
    if (code_index) *code_index = a;
    return f;
}

PyMarshal py_file_marshal(const PyFile* f, const Image* img) {
    PyMarshal m = f->m;
    m.data = img->mem + f->base;
    return m;
}

u32 py_dis_text(const Image* img, u32 method, char* out, u32 cap) {
    u32 ci;
    const PyFile* f = py_file_of_method(img->vm, method, &ci);
    PyOut o = py_out(out, cap);
    if (!f) return 0;
    const PyMarshal m = py_file_marshal(f, img);
    py_dis_code(&o, &m, ci, f->ver);
    return o.len;
}
