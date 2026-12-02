// ISA_PYC row: one CPython instruction per VmInsn (EXTENDED_ARG prefixes are their own instructions as in dis; the
// inline CACHE entries of 3.11+ belong to the instruction before them and are hidden). Operands are formatted like
// dis (argrepr), with jump targets, nested code objects, string constants and import slots as image addresses.
#include "fmt/python/pyc_internal.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/module.h"
#include <stdio.h>
#include <string.h>

namespace {

// Insn.mnemonic = table index << 8 | opcode, so op_name works without the version.
u16 op_id(const PyOpTable* t, u8 op) { return (u16)(py_op_table_index(t) << 8 | op); }

struct Where {
    const PyFile* f;
    PyMarshal m;                // f->m with data in the current image
    const PyCode* code;
    u32 ci;
    Rva start;                  // first byte of co_code
    u32 size;
    const PyOpTable* t;
    u32 ver;
};

bool where(const IsaCtx* c, Rva rva, Where* w) {
    *w = {};
    u32 method = c->method;
    if (method == 0xFFFFFFFFu && c->mod) method = vm_method_at(c->mod, rva);
    if (method != 0xFFFFFFFFu && c->mod && method < c->mod->method_count) {
        w->f = py_file_of_method(c->mod, method, &w->ci);
        if (w->f) { w->code = &w->f->m.codes[w->ci]; w->m = py_file_marshal(w->f, c->img); }
        w->start = c->mod->methods[method].code;
        w->size = c->mod->methods[method].code_size;
    }
    w->ver = w->f ? w->f->ver : c->version ? c->version : 0x030C;
    w->t = w->f ? w->f->ops : py_op_table(w->ver);
    if (!w->t) { w->ver = 0x030C; w->t = py_op_table(w->ver); }
    if (w->start == RVA_NONE || rva < w->start || rva - w->start >= w->size) { w->start = rva; w->size = 0; }
    return w->t != nullptr;
}

template <class T> const T* find_rva(const T* a, u32 n, Rva rva) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && a[lo].rva == rva ? &a[lo] : nullptr;
}

bool pyc_decode(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) {
    Where w;
    if (!where(c, rva, &w)) return false;
    // Decode relative to the code object so jump arithmetic uses dis offsets.
    const u32 off = rva - w.start;
    const u8* code = p - off;
    const u32 n = off + avail;
    i64 ext = 0;
    if (w.f) {
        const PyExt* e = find_rva(w.f->ext, w.f->ext_count, rva);
        if (e) ext = e->ext;
    }
    PyIns in;
    i64 next;
    if (!py_decode(w.t, w.ver, code, n, off, ext, &in, &next)) return false;
    out->len = in.size;
    out->op = op_id(w.t, in.op);
    out->ops[0] = in.op;
    out->ops[1] = (u32)(u64)in.arg;
    out->ops[2] = (u32)((u64)in.arg >> 32);
    out->ops[3] = in.has_arg;
    out->nops = 4;
    const PyOpRow* r = in.row;
    if (r->flow == FLOW_INVALID) return false;
    u8 flow = r->flow;
    if (flow == FLOW_JMP || flow == FLOW_JCC) {
        const i64 tg = py_jump_target(w.t, w.ver, &in);
        const u32 span = w.size ? w.size : off + avail;
        if (tg >= 0 && (u64)tg < span) out->target = w.start + (u32)tg;
        else flow = flow == FLOW_JMP ? (u8)FLOW_JMP_IND : (u8)FLOW_NONE;     // outside the code object
    }
    out->flow = flow;
    if (!w.f || !w.code || !in.has_arg) return true;
    const PyMarshal* m = &w.m;
    if (r->kind == PYK_CONST && in.arg >= 0 && in.arg < 0x7FFFFFFF) {
        const PyObj* o = py_obj(m, py_item(m, w.code->consts, (u32)in.arg));
        if (o && o->kind == PYT_CODE && o->at < m->code_count) {
            const u32 meth = w.f->method_of[o->at];
            if (meth != VM_NONE && c->mod->methods[meth].code != RVA_NONE) {
                out->ref = c->mod->methods[meth].code;
                out->ref_kind = VACC_OFFSET;
            }
        } else if (o && o->n && (o->kind == PYT_STR || (o->kind == PYT_BYTES && (o->flags & PYF_PY2)))) {
            out->ref = w.f->base + o->at;
            out->ref_kind = VACC_READ;
        }
    } else if (r->special == PYS_IMPORT_NAME || r->special == PYS_IMPORT_FROM) {
        const PyImp* im = find_rva(w.f->imps, w.f->imp_count, rva);
        if (im && im->ref < c->mod->ref_count && c->mod->refs[im->ref].slot != RVA_NONE) {
            out->ref = c->mod->refs[im->ref].slot;
            out->ref_kind = VACC_READ;
        }
    }
    return true;
}

u32 pyc_format(const IsaCtx* c, const VmInsn* in, VmTokBuf* t) {
    Where w;
    if (!where(c, in->rva, &w)) return 0;
    const u8 op = (u8)in->ops[0];
    const PyOpRow* r = &w.t->ops[op];
    vt_put(t, VT_MNEMONIC, "%s", r->name);
    if (!in->ops[3]) return t->count;
    PyIns pi = {};
    pi.offset = in->rva - w.start;
    pi.size = in->len;
    pi.op = op;
    pi.has_arg = true;
    pi.arg = (i64)((u64)in->ops[1] | (u64)in->ops[2] << 32);
    pi.row = r;
    vt_put(t, VT_NUM, "%lld", (long long)pi.arg);
    // Operands that are image addresses.
    if (in->target != RVA_NONE && (in->flow == FLOW_JMP || in->flow == FLOW_JCC)) {
        vt_put(t, VT_TEXT, " (to ");
        vt_addr(t, in->target);
        vt_put(t, VT_TEXT, ")");
    } else if (in->ref != RVA_NONE && in->ref_kind == VACC_OFFSET) {
        vt_put(t, VT_TEXT, " (");
        vt_addr(t, in->ref);
        vt_put(t, VT_TEXT, ")");
    } else if (w.f && w.code) {
        char buf[600];
        PyOut o = py_out(buf, 400);
        py_argrepr(&o, w.t, w.ver, &w.m, w.code, &pi, nullptr, nullptr);
        if (o.full) py_puts(&o, "...");
        if (o.len) {
            vt_put(t, VT_TEXT, " (");
            const u8 kind = r->kind == PYK_CONST ? (u8)VT_STRING : r->kind == PYK_NAME || r->kind == PYK_LOCAL ||
                            r->kind == PYK_FREE ? (u8)VT_NAME : (u8)VT_TEXT;
            vt_text(t, kind, o.buf, o.len);
            vt_put(t, VT_TEXT, ")");
        }
    }
    if (w.f) {
        const PyLine* l = find_rva(w.f->lines, w.f->line_count, in->rva);
        if (l) vt_put(t, VT_COMMENT, "  # line %d", l->line);
    }
    return t->count;
}

const char* pyc_op_name(u16 op) {
    const PyOpTable* t = py_op_table_at(op >> 8);
    return t ? t->ops[op & 0xFF].name : nullptr;
}

const IsaDesc s_pyc_isa = { ISA_PYC, "Python bytecode", 64, pyc_decode, pyc_format, nullptr, pyc_op_name, nullptr, nullptr };
ISA_REGISTER(s_pyc_isa);

}  // namespace
