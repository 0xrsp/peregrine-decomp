// Manifest / metadata providers for loaded .pyc files (docs/MANAGED.md §2.6): a "Python" manifest section (version,
// magic, pyc header: timestamp / hash, module, imports) and the tables `code` (code objects), `consts`, `exceptions`
// (3.11+ exception table) and `dis` (CPython's exact dis text, one row per line).
#include "fmt/python/pyc_internal.h"
#include "fmt/mf.h"
#include "fmt/vm/module.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

namespace {

const PyModuleInfo* info(const MfSource* s) {
    const Image* img = s->img;
    if (!img || !img->vm || img->vm->isa != ISA_PYC || !img->vm->user) return nullptr;
    const PyModuleInfo* mi = (const PyModuleInfo*)img->vm->user;
    return mi->file_count ? mi : nullptr;
}

bool applies(const MfSource* s) { return info(s) != nullptr; }

u32 rd32(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }

void header_fields(MfDoc* d, u32 sec, const Image* img, const PyFile* f) {
    const u8* h = img->mem + f->base;
    mf_kvf(d, sec, "Python", "%u.%u%s", f->ver >> 8, f->ver & 0xFF, f->exact ? "" : " (pre-release / unknown magic)");
    mf_kvf(d, sec, "Magic", "%u (%02X %02X 0D 0A)", f->magic, h[0], h[1]);
    char tbuf[64] = "";
    auto time_text = [&](u32 t) {
        const time_t tt = (time_t)t;
        struct tm g;
        if (!gmtime_s(&g, &tt)) strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S UTC", &g);
        return tbuf;
    };
    if (f->hdr_size == 16) {
        if (f->pyc_flags & 1) {
            mf_kvf(d, sec, "Invalidation", "hash-based, %s (flags %u)", f->pyc_flags & 2 ? "checked" : "unchecked", f->pyc_flags);
            mf_kvf(d, sec, "Source hash", "%02x%02x%02x%02x%02x%02x%02x%02x", h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]);
        } else {
            mf_kvf(d, sec, "Invalidation", "timestamp (flags %u)", f->pyc_flags);
            mf_kvf(d, sec, "Source mtime", "%u (%s)", rd32(h + 8), time_text(rd32(h + 8)));
            mf_kvf(d, sec, "Source size", "%u", rd32(h + 12));
        }
    } else if (f->hdr_size >= 8) {
        mf_kvf(d, sec, "Source mtime", "%u (%s)", rd32(h + 4), time_text(rd32(h + 4)));
        if (f->hdr_size >= 12) mf_kvf(d, sec, "Source size", "%u", rd32(h + 8));
    }
}

bool build(const MfSource* s, MfDoc* d) {
    const PyModuleInfo* mi = info(s);
    if (!mi) return false;
    const Image* img = s->img;
    const VmModule* m = img->vm;
    const u32 sec = mf_section_get(d, MF_ROOT, "Python");
    if (mi->file_count == 1) {
        const PyFile* f = mi->files[0];
        header_fields(d, sec, img, f);
        const PyMarshal pm = py_file_marshal(f, img);
        char file[512];
        py_str_copy(&pm, pm.codes[0].filename, file, sizeof(file));
        mf_kv(d, sec, "Module", f->module);
        mf_kv(d, sec, "Source file", file);
        mf_kvf(d, sec, "Code objects", "%u", pm.code_count);
        if (pm.truncated) mf_kv(d, sec, "Warning", pm.err);
    } else {
        u32 vers[32], nv = 0, codes = 0;
        for (u32 i = 0; i < mi->file_count; ++i) {
            codes += mi->files[i]->m.code_count;
            bool seen = false;
            for (u32 k = 0; k < nv; ++k) seen |= vers[k] == mi->files[i]->ver;
            if (!seen && nv < 32) vers[nv++] = mi->files[i]->ver;
        }
        char vtext[256] = "";
        for (u32 k = 0; k < nv; ++k) {
            char one[16];
            snprintf(one, sizeof(one), "%s%u.%u", k ? ", " : "", vers[k] >> 8, vers[k] & 0xFF);
            strcat_s(vtext, one);
        }
        mf_kv(d, sec, "Python", vtext);
        mf_kvf(d, sec, "Modules", "%u", mi->file_count);
        mf_kvf(d, sec, "Code objects", "%u", codes);
    }
    if (m->ref_count) {
        const u32 l = mf_list(d, sec, "Imports");
        char buf[512];
        for (u32 i = 0; i < m->ref_count; ++i) {
            vm_ref_display(m, i, buf, sizeof(buf));
            mf_item(d, l, buf);
        }
    }
    return true;
}

const MfManifestProvider s_pyc_manifest = { "Python bytecode", 100, build };
MF_MANIFEST_REGISTER(s_pyc_manifest);

// ---- tables ----

struct CodeRef { u32 file, code; };
struct ConstRef { u32 file, code, index; };
struct ExcRef { u32 file, code; PyExcEntry e; };
struct DisLine { u32 file, code; const char* text; };

struct State {
    CodeRef* codes; u32 code_count;
    ConstRef* consts; u32 const_count;
    ExcRef* excs; u32 exc_count;
    DisLine* dis; u32 dis_count;
    bool dis_built;
};

const PyFile* file_at(const MfSource* s, u32 i) { return info(s)->files[i]; }

void method_name(const MfSource* s, u32 file, u32 code, char* buf, u32 cap) {
    const PyFile* f = file_at(s, file);
    const u32 meth = f->method_of[code];
    if (meth == VM_NONE) { snprintf(buf, cap, "#%u", code); return; }
    vm_method_display(s->img->vm, meth, buf, cap);
}

void* open_state(const MfSource* s) {
    const PyModuleInfo* mi = info(s);
    State* st = arena_push_array<State>(s->arena, 1);
    if (!mi || !st) return st;
    constexpr u32 MAX_META_ROWS = 1u << 22;
    u64 nc64 = 0, nk64 = 0, ne64 = 0;
    u32 max_per_code = 0;
    for (u32 i = 0; i < mi->file_count; ++i) {
        const PyMarshal pm = py_file_marshal(mi->files[i], s->img);
        for (u32 c = 0; c < pm.code_count; ++c) {
            if (pm.codes[c].obj == PY_NO_OBJ) continue;
            ++nc64;
            nk64 += py_len(&pm, pm.codes[c].consts);
            if (mi->files[i]->ver >= 0x030B) {
                const u32 n = py_exc_table(&pm, &pm.codes[c], nullptr, 0);
                ne64 += n;
                if (n <= MAX_META_ROWS && n > max_per_code) max_per_code = n;
            }
        }
    }
    const u32 nc = nc64 > MAX_META_ROWS ? MAX_META_ROWS : (u32)nc64;
    const u32 nk = nk64 > MAX_META_ROWS ? MAX_META_ROWS : (u32)nk64;
    const u32 ne = ne64 > MAX_META_ROWS ? MAX_META_ROWS : (u32)ne64;
    st->codes = arena_push_array<CodeRef>(s->arena, nc ? nc : 1);
    st->consts = arena_push_array<ConstRef>(s->arena, nk ? nk : 1);
    st->excs = arena_push_array<ExcRef>(s->arena, ne ? ne : 1);
    PyExcEntry* tmp = max_per_code ? arena_push_array<PyExcEntry>(s->arena, max_per_code) : nullptr;
    if (!st->codes || !st->consts || !st->excs) return st;
    for (u32 i = 0; i < mi->file_count; ++i) {
        const PyMarshal pm = py_file_marshal(mi->files[i], s->img);
        for (u32 c = 0; c < pm.code_count; ++c) {
            const PyCode* pc = &pm.codes[c];
            if (pc->obj == PY_NO_OBJ) continue;
            if (st->code_count < nc) st->codes[st->code_count++] = CodeRef{ i, c };
            const u32 k = py_len(&pm, pc->consts);
            for (u32 j = 0; j < k && st->const_count < nk; ++j) st->consts[st->const_count++] = ConstRef{ i, c, j };
            if (mi->files[i]->ver < 0x030B || !tmp) continue;
            const u32 n = py_exc_table(&pm, pc, nullptr, 0);
            if (!n || n > max_per_code || n > ne - st->exc_count) continue;
            py_exc_table(&pm, pc, tmp, n);
            for (u32 j = 0; j < n; ++j) st->excs[st->exc_count++] = ExcRef{ i, c, tmp[j] };
        }
    }
    return st;
}

const MfColumn s_code_cols[] = { { "name", MFC_STR, -36 }, { "line", MFC_U64, 5 }, { "args", MFC_U64, 4 },
                                 { "posonly", MFC_U64, 4 }, { "kwonly", MFC_U64, 4 }, { "locals", MFC_U64, 5 },
                                 { "stack", MFC_U64, 5 }, { "flags", MFC_HEX, 10 }, { "code", MFC_RVA, 10 },
                                 { "size", MFC_U64, 6 }, { "consts", MFC_U64, 5 }, { "names", MFC_U64, 5 },
                                 { "varnames", MFC_STR, 0 } };
u32 code_rows(const MfSource*, void* st) { return st ? ((State*)st)->code_count : 0; }
bool code_cell(const MfSource* s, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const CodeRef& r = ((State*)st)->codes[row];
    const PyFile* f = file_at(s, r.file);
    const PyMarshal pm = py_file_marshal(f, s->img);
    const PyCode& c = pm.codes[r.code];
    switch (col) {
        case 0: method_name(s, r.file, r.code, buf, cap); out->str = buf; return true;
        case 1: out->num = (u64)(i64)c.firstlineno; return true;
        case 2: out->num = (u64)(i64)c.argcount; return true;
        case 3: out->num = (u64)(i64)c.posonlyargcount; return true;
        case 4: out->num = (u64)(i64)c.kwonlyargcount; return true;
        case 5: out->num = (u64)(i64)c.nlocals; return true;
        case 6: out->num = (u64)(i64)c.stacksize; return true;
        case 7: out->num = c.flags; return true;
        case 8: {
            const PyObj* o = py_obj(&pm, c.code);
            out->num = o ? f->base + o->at : RVA_NONE;
            return true;
        }
        case 9: { u32 n; py_str(&pm, c.code, &n); out->num = n; return true; }
        case 10: out->num = py_len(&pm, c.consts); return true;
        case 11: out->num = py_len(&pm, c.names); return true;
        case 12: {
            PyOut o = py_out(buf, cap);
            for (u32 k = 0; k < py_len(&pm, c.varnames); ++k) {
                if (k) py_putc(&o, ' ');
                u32 n;
                const char* t = py_str(&pm, py_item(&pm, c.varnames, k), &n);
                py_put(&o, t, n);
            }
            out->str = buf;
            return true;
        }
    }
    return false;
}

const char* kind_name(const PyObj* o) {
    if (!o) return "?";
    static const char* const names[] = { "null", "None", "bool", "bool", "Ellipsis", "StopIteration", "int", "int",
                                         "float", "complex", "bytes", "str", "tuple", "list", "set", "frozenset",
                                         "dict", "code", "slice", "unknown" };
    if ((o->kind == PYT_BYTES && (o->flags & PYF_PY2))) return "str";
    if ((o->kind == PYT_STR && (o->flags & PYF_PY2))) return "unicode";
    return o->kind < sizeof(names) / sizeof(names[0]) ? names[o->kind] : "?";
}

const MfColumn s_const_cols[] = { { "code", MFC_STR, -36 }, { "index", MFC_U64, 5 }, { "type", MFC_STR, -9 },
                                  { "address", MFC_RVA, 10 }, { "value", MFC_STR, 0 } };
u32 const_rows(const MfSource*, void* st) { return st ? ((State*)st)->const_count : 0; }
bool const_cell(const MfSource* s, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const ConstRef& r = ((State*)st)->consts[row];
    const PyFile* f = file_at(s, r.file);
    const PyMarshal pm = py_file_marshal(f, s->img);
    const u32 id = py_item(&pm, pm.codes[r.code].consts, r.index);
    const PyObj* o = py_obj(&pm, id);
    switch (col) {
        case 0: method_name(s, r.file, r.code, buf, cap); out->str = buf; return true;
        case 1: out->num = r.index; return true;
        case 2: out->str = kind_name(o); return true;
        case 3: out->num = o && (o->kind == PYT_STR || o->kind == PYT_BYTES || o->kind == PYT_LONG) ? f->base + o->at : RVA_NONE; return true;
        case 4: {
            PyOut t = py_out(buf, cap > 512 ? 512 : cap);
            py_repr(&t, &pm, id, f->ver);
            if (t.full && t.len > 3) memcpy(buf + t.len - 3, "...", 3);
            out->str = buf;
            return true;
        }
    }
    return false;
}

const MfColumn s_exc_cols[] = { { "code", MFC_STR, -36 }, { "start", MFC_RVA, 10 }, { "end", MFC_RVA, 10 },
                                { "target", MFC_RVA, 10 }, { "depth", MFC_U64, 5 }, { "lasti", MFC_STR, -5 } };
u32 exc_rows(const MfSource*, void* st) { return st ? ((State*)st)->exc_count : 0; }
bool exc_cell(const MfSource* s, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const ExcRef& r = ((State*)st)->excs[row];
    const PyFile* f = file_at(s, r.file);
    const PyMarshal pm = py_file_marshal(f, s->img);
    const PyObj* co = py_obj(&pm, pm.codes[r.code].code);
    const Rva base = co ? f->base + co->at : 0;
    switch (col) {
        case 0: method_name(s, r.file, r.code, buf, cap); out->str = buf; return true;
        case 1: out->num = base + r.e.start; return true;
        case 2: out->num = base + r.e.end; return true;
        case 3: out->num = base + r.e.target; return true;
        case 4: out->num = r.e.depth; return true;
        case 5: out->str = r.e.lasti ? "lasti" : ""; return true;
    }
    return false;
}

// dis text: built on first use (all code objects), one row per line.
void build_dis(const MfSource* s, State* st) {
    st->dis_built = true;
    const PyModuleInfo* mi = info(s);
    u32 lines = 0;
    constexpr u32 CAP = 4u << 20;
    char* text = (char*)arena_push(s->arena, CAP, 1);
    if (!text) return;
    text[CAP - 1] = 0;
    // Pass 1: texts (each code object's dis, then a NUL); pass 2: line pointers.
    u32 used = 0;
    u32* starts = arena_push_array<u32>(s->arena, st->code_count ? st->code_count : 1);
    for (u32 i = 0; i < st->code_count && starts; ++i) {
        if (used + 1 >= CAP) { starts[i] = CAP - 1; continue; }
        const CodeRef& r = st->codes[i];
        const PyFile* f = mi->files[r.file];
        const PyMarshal pm = py_file_marshal(f, s->img);
        starts[i] = used;
        PyOut o = py_out(text + used, CAP - used);
        py_dis_code(&o, &pm, r.code, f->ver);
        used += o.len + 1;
        for (u32 k = 0; k < o.len; ++k) lines += o.buf[k] == '\n';
        ++lines;
    }
    st->dis = arena_push_array<DisLine>(s->arena, lines ? lines : 1);
    if (!st->dis || !starts) return;
    for (u32 i = 0; i < st->code_count; ++i) {
        char* p = text + starts[i];
        for (;;) {
            char* e = strchr(p, '\n');
            if (e) *e = 0;
            if (st->dis_count < lines) st->dis[st->dis_count++] = DisLine{ st->codes[i].file, st->codes[i].code, p };
            if (!e) break;
            p = e + 1;
        }
    }
}

const MfColumn s_dis_cols[] = { { "code", MFC_STR, -36 }, { "text", MFC_STR, 0 } };
u32 dis_rows(const MfSource* s, void* st) {
    State* x = (State*)st;
    if (!x) return 0;
    if (!x->dis_built) build_dis(s, x);
    return x->dis_count;
}
bool dis_cell(const MfSource* s, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const DisLine& l = ((State*)st)->dis[row];
    if (col == 0) { method_name(s, l.file, l.code, buf, cap); out->str = buf; return true; }
    if (col == 1) { out->str = l.text; return true; }
    return false;
}

const MfTableDesc s_pyc_tables[] = {
    { "code", "Code objects (co_* fields)", MF_COLS(s_code_cols), code_rows, code_cell },
    { "consts", "co_consts of every code object", MF_COLS(s_const_cols), const_rows, const_cell },
    { "exceptions", "3.11+ exception tables (co_exceptiontable)", MF_COLS(s_exc_cols), exc_rows, exc_cell },
    { "dis", "CPython dis text of every code object", MF_COLS(s_dis_cols), dis_rows, dis_cell },
};
const MfTableProvider s_pyc_tp = { "Python bytecode", applies, open_state, MF_COLS(s_pyc_tables) };
MF_TABLES_REGISTER(s_pyc_tp);

}  // namespace
