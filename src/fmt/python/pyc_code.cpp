// Code objects with CPython `dis` semantics per version: instruction decoding (_unpack_opargs), jump targets,
// argrepr (_get_instructions_bytes / ArgResolver), line starts (findlinestarts over co_lnotab, the 3.10 line table
// and the 3.11+ location table), the 3.11+ exception table, and the full dis text (Instruction._disassemble /
// Formatter). Written from the dis.py / codeobject.c of each CPython version.
#include "fmt/python/pyc_internal.h"
#include "core/vec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool py_wordcode(u32 ver) { return ver >= 0x0306; }

// ---- decoding ----

bool py_decode(const PyOpTable* t, u32 ver, const u8* code, u32 n, u32 off, i64 ext, PyIns* out, i64* next_ext) {
    *out = {};
    out->offset = off;
    *next_ext = 0;
    if (!t || off >= n) return false;
    const u8 op = code[off];
    const PyOpRow* row = &t->ops[op];
    out->op = op;
    out->row = row;
    const bool has_arg = ver >= 0x030C ? (row->flags & PYO_ARG) != 0 : op >= t->have_argument;
    const bool is_ext = op == t->extended_arg;
    if (!py_wordcode(ver)) {
        if (!has_arg) { out->size = 1; *next_ext = ext; return true; }
        if (n - off < 3) return false;
        out->size = 3;
        out->has_arg = true;
        out->arg = (i64)((u64)(code[off + 1] | code[off + 2] << 8) | (u64)ext);
        *next_ext = is_ext ? (i64)(((u64)out->arg & 0xFFFFu) << 16) : 0;
        return true;
    }
    if (n - off < 2) return false;
    u32 size = 2 + 2u * row->caches;
    if (size > n - off) size = n - off;
    out->size = size;
    if (has_arg) {
        out->has_arg = true;
        out->arg = (i64)((u64)code[off + 1] | (u64)ext);
        u64 eu = is_ext ? (((u64)out->arg & 0xFFFFFFu) << 8) : 0;
        i64 e = (i64)eu;
        if (ver >= 0x030B && e >= ((i64)1 << 31)) e -= (i64)1 << 32;       // dis: the oparg is a signed C int
        *next_ext = e;
    } else {
        *next_ext = ver < 0x030A ? ext : 0;          // 3.6 - 3.9 keep a pending EXTENDED_ARG across no-arg opcodes
    }
    return true;
}

i64 py_jump_target(const PyOpTable* t, u32 ver, const PyIns* in) {
    (void)t;
    if (!in->has_arg || !in->row) return -1;
    const i64 arg = in->arg;
    if (in->row->kind == PYK_JABS) return ver >= 0x030A ? arg * 2 : arg;
    if (in->row->kind != PYK_JREL) return -1;
    if (!py_wordcode(ver)) return (i64)in->offset + 3 + arg;
    if (ver < 0x030A) return (i64)in->offset + 2 + arg;
    const i64 signed_arg = ver >= 0x030B && (in->row->flags & PYO_BACK) ? -arg : arg;
    i64 target = (i64)in->offset + 2 + signed_arg * 2;
    if (ver >= 0x030C) target += 2 * (i64)in->row->caches;
    return target;
}

// ---- names ----

u32 py_local_name(const PyMarshal* m, const PyCode* c, u32 ver, bool free_var, i64 arg) {
    if (arg < 0 || arg > 0xFFFFFFF) return PY_NO_OBJ;
    if (ver >= 0x030B) return py_item(m, c->localsplusnames, (u32)arg);
    if (!free_var) return py_item(m, c->varnames, (u32)arg);
    const u32 ncell = py_len(m, c->cellvars);
    return (u32)arg < ncell ? py_item(m, c->cellvars, (u32)arg) : py_item(m, c->freevars, (u32)arg - ncell);
}

namespace {

void put_name(PyOut* o, const PyMarshal* m, u32 id) {
    u32 n;
    const char* s = py_str(m, id, &n);
    if (id == PY_NO_OBJ) { py_puts(o, "<?>"); return; }
    py_put(o, s, n);
}

void put_list_item(PyOut* o, const char* const* list, u32 count, i64 k) {
    if (k >= 0 && k < (i64)count && list[k]) py_puts(o, list[k]);
    else py_putf(o, "<%lld>", (long long)k);
}

}  // namespace

void py_argrepr(PyOut* o, const PyOpTable* t, u32 ver, const PyMarshal* m, const PyCode* c, const PyIns* in,
                PyLabelFn label_of, void* user) {
    if (!in->has_arg || !in->row) return;
    const PyOpRow* r = in->row;
    const i64 arg = in->arg;
    const u8 sp = r->special;
    switch (r->kind) {
        case PYK_CONST: {
            if (ver == 0x030B && sp != PYS_LOAD_CONST) return;      // 3.11 resolves only LOAD_CONST (KW_NAMES: none)
            const u32 id = arg >= 0 && arg < 0x7FFFFFFF ? py_item(m, c->consts, (u32)arg) : PY_NO_OBJ;
            if (id == PY_NO_OBJ) py_putf(o, "<const %lld>", (long long)arg);
            else py_repr(o, m, id, ver);
            return;
        }
        case PYK_NAME: {
            i64 idx = arg;
            const char* null_text = nullptr;
            bool after = ver >= 0x030D;
            if (ver >= 0x030B && sp == PYS_LOAD_GLOBAL) { idx = arg >> 1; if (arg & 1) null_text = "NULL"; }
            else if (ver >= 0x030C && sp == PYS_LOAD_ATTR) { idx = arg >> 1; if (arg & 1) null_text = "NULL|self"; }
            else if (ver >= 0x030C && sp == PYS_LOAD_SUPER_ATTR) { idx = arg >> 2; if (arg & 1) null_text = "NULL|self"; }
            const u32 id = idx >= 0 && idx < 0x7FFFFFFF ? py_item(m, c->names, (u32)idx) : PY_NO_OBJ;
            if (null_text && !after) { py_puts(o, null_text); py_puts(o, " + "); }
            put_name(o, m, id);
            if (null_text && after) { py_puts(o, " + "); py_puts(o, null_text); }
            return;
        }
        case PYK_JABS: case PYK_JREL: {
            if (ver < 0x030A && r->kind == PYK_JABS) return;           // 3.5 - 3.9: no argrepr for absolute jumps
            const i64 target = py_jump_target(t, ver, in);
            const char* prep = ver >= 0x030E && sp == PYS_END_ASYNC_FOR ? "from" : "to";
            if (ver >= 0x030D && label_of) {
                const u32 lbl = target >= 0 && target < 0xFFFFFFFF ? label_of(user, (u32)target) : 0;
                if (lbl) py_putf(o, "%s L%u", prep, lbl);
                else py_putf(o, "%s %lld", prep, (long long)target);
            } else {
                py_putf(o, "%s %lld", prep, (long long)target);
            }
            return;
        }
        default: break;
    }
    if (ver >= 0x030D && (sp == PYS_LOAD_FAST_LOAD_FAST || sp == PYS_STORE_FAST_LOAD_FAST || sp == PYS_STORE_FAST_STORE_FAST ||
                          sp == PYS_LOAD_FAST_BORROW_LOAD_FAST_BORROW)) {
        put_name(o, m, py_local_name(m, c, ver, false, arg >> 4));
        py_puts(o, ", ");
        put_name(o, m, py_local_name(m, c, ver, false, arg & 15));
        return;
    }
    if (r->kind == PYK_LOCAL || r->kind == PYK_FREE) {
        put_name(o, m, py_local_name(m, c, ver, r->kind == PYK_FREE, arg));
        return;
    }
    if (r->kind == PYK_NARGS) {                                     // the two argument bytes, without EXTENDED_ARG
        py_putf(o, "%u positional, %u keyword pair", (u32)(arg & 0xFF), (u32)((arg >> 8) & 0xFF));
        return;
    }
    if (r->kind == PYK_COMPARE) {
        if (ver >= 0x030D) {
            if (arg & 16) py_puts(o, "bool(");
            put_list_item(o, t->cmp, t->cmp_count, arg >> 5);
            if (arg & 16) py_putc(o, ')');
        } else {
            put_list_item(o, t->cmp, t->cmp_count, ver >= 0x030C ? arg >> 4 : arg);
        }
        return;
    }
    static const char* const CONV[] = { "", "str", "repr", "ascii" };
    switch (sp) {
        case PYS_FORMAT_VALUE:
            py_puts(o, CONV[arg & 3]);
            if (arg & 4) { if (arg & 3) py_puts(o, ", "); py_puts(o, "with format"); }
            break;
        case PYS_CONVERT_VALUE: put_list_item(o, CONV, 4, arg); break;
        case PYS_MAKE_FUNCTION: case PYS_SET_FUNCTION_ATTRIBUTE: {
            if (sp == PYS_MAKE_FUNCTION && ver >= 0x030D) break;
            bool first = true;
            for (u32 i = 0; i < t->fnflags_count; ++i)
                if (arg & (1ll << i)) { if (!first) py_puts(o, ", "); py_puts(o, t->fnflags[i]); first = false; }
            break;
        }
        case PYS_BINARY_OP: if (ver >= 0x030B) put_list_item(o, t->nb, t->nb_count, arg); break;
        case PYS_CALL_INTRINSIC_1: put_list_item(o, t->intr1, t->intr1_count, arg); break;
        case PYS_CALL_INTRINSIC_2: put_list_item(o, t->intr2, t->intr2_count, arg); break;
        case PYS_LOAD_COMMON_CONSTANT: put_list_item(o, t->common, t->common_count, arg); break;
        case PYS_LOAD_SPECIAL: put_list_item(o, t->special, t->special_count, arg); break;
        case PYS_IS_OP: if (ver >= 0x030E) py_puts(o, arg ? "is not" : "is"); break;
        case PYS_CONTAINS_OP: if (ver >= 0x030E) py_puts(o, arg ? "not in" : "in"); break;
        default: break;
    }
}

// ---- line tables ----

namespace {

struct LineRange { u32 start, end; i32 line; };

// 3.10 co_lines (PyLineTable_NextAddressRange over (sdelta, ldelta) byte pairs; ldelta -128 = no line).
void co_lines_310(const u8* p, u32 n, i32 first, Vec<LineRange>* out) {
    u32 at = 0;
    i64 start = -1, end = 0;
    i32 computed = first, line = -1;
    auto advance = [&]() {
        start = end;
        end += p[at];
        const i8 ld = (i8)p[at + 1];
        at += 2;
        if (ld == -128) line = -1;
        else { computed = (i32)((u32)computed + (u32)(i32)ld); line = computed; }
    };
    while (at + 1 < n) {
        advance();
        while (start == end && at + 1 < n) advance();
        if (start == end) break;
        if (!vec_push(out, LineRange{ (u32)start, (u32)end, line })) return;
    }
}

u32 scan_varint(const u8* p, u32 n, u32* at) {
    u32 read = *at < n ? p[(*at)++] : 0;
    u32 val = read & 63, shift = 0;
    while ((read & 64) && *at < n && shift < 30) {
        read = p[(*at)++];
        shift += 6;
        val |= (read & 63) << shift;
    }
    return val;
}

i32 scan_signed_varint(const u8* p, u32 n, u32* at) {
    const u32 u = scan_varint(p, n, at);
    return (u & 1) ? -(i32)(u >> 1) : (i32)(u >> 1);
}

// 3.11+ co_lines over the location table, consecutive entries of the same line merged (lineiter_next).
void co_lines_311(const u8* p, u32 n, i32 first, Vec<LineRange>* out) {
    u32 at = 0;
    u32 end = 0;
    i32 computed = first;
    Vec<LineRange> raw = {};
    while (at < n) {
        const u8 b = p[at];
        if (!(b & 0x80)) { ++at; continue; }                // resynchronize on an entry start
        const u32 code = (b >> 3) & 15;
        u32 q = at + 1;
        i32 delta = 0;
        if (code == 13 || code == 14) delta = scan_signed_varint(p, n, &q);
        else if (code == 11) delta = 1;
        else if (code == 12) delta = 2;
        computed = (i32)((u32)computed + (u32)delta);
        const i32 line = code == 15 ? -1 : computed;
        const u32 start = end;
        end += ((b & 7) + 1) * 2;
        ++at;
        while (at < n && !(p[at] & 0x80)) ++at;
        if (!vec_push(&raw, LineRange{ start, end, line })) break;
    }
    for (u32 i = 0; i < raw.count;) {
        u32 j = i + 1;
        while (j < raw.count && raw.data[j].line == raw.data[i].line) ++j;
        if (!vec_push(out, LineRange{ raw.data[i].start, raw.data[j - 1].end, raw.data[i].line })) break;
        i = j;
    }
    vec_free(&raw);
}

}  // namespace

u32 py_line_starts(const PyMarshal* m, const PyCode* c, u32 ver, PyLineStart* out, u32 cap) {
    u32 count = 0;
    auto emit = [&](u32 off, i32 line) {
        if (count < cap) out[count] = PyLineStart{ off, line };
        ++count;
    };
    u32 n;
    const u8* p = (const u8*)py_str(m, c->linetable, &n);
    u32 code_len;
    py_str(m, c->code, &code_len);
    if (ver < 0x030A) {
        // findlinestarts over co_lnotab (byte increment, line increment pairs).
        i64 last = -0x7FFFFFFF, line = c->firstlineno;
        u32 addr = 0;
        for (u32 i = 0; i + 1 < n; i += 2) {
            const u32 bi = p[i];
            i32 li = p[i + 1];
            if (bi) {
                if (line != last) { emit(addr, (i32)line); last = line; }
                addr += bi;
                if (ver >= 0x0308 && addr >= code_len) return count;
            }
            if (ver >= 0x0306 && li >= 0x80) li -= 0x100;
            line += li;
        }
        if (line != last) emit(addr, (i32)line);
        return count;
    }
    Vec<LineRange> lr = {};
    if (ver == 0x030A) co_lines_310(p, n, c->firstlineno, &lr);
    else co_lines_311(p, n, c->firstlineno, &lr);
    if (ver >= 0x030D) {
        bool have_last = false;
        i32 last = 0;
        for (u32 i = 0; i < lr.count; ++i) {
            if (!have_last || lr.data[i].line != last) { emit(lr.data[i].start, lr.data[i].line); last = lr.data[i].line; have_last = true; }
        }
    } else {
        i32 last = -1;
        bool have_last = false;
        for (u32 i = 0; i < lr.count; ++i) {
            const i32 line = lr.data[i].line;
            if (line >= 0 && (!have_last || line != last)) { emit(lr.data[i].start, line); last = line; have_last = true; }
        }
    }
    vec_free(&lr);
    return count;
}

u32 py_exc_table(const PyMarshal* m, const PyCode* c, PyExcEntry* out, u32 cap) {
    u32 n;
    const u8* p = (const u8*)py_str(m, c->exceptiontable, &n);
    if (c->exceptiontable == PY_NO_OBJ) return 0;
    u32 at = 0, count = 0;
    auto varint = [&](u32* v) {
        if (at >= n) return false;
        u32 b = p[at++];
        u64 val = b & 63;
        while (b & 64) {
            if (at >= n) return false;
            b = p[at++];
            val = val << 6 | (b & 63);
            if (val > 0x3FFFFFFF) val = 0x3FFFFFFF;
        }
        *v = (u32)val;
        return true;
    };
    for (;;) {
        u32 start, len, target, dl;
        if (!varint(&start) || !varint(&len) || !varint(&target) || !varint(&dl)) break;
        if (count < cap) {
            PyExcEntry& e = out[count];
            e.start = start * 2;
            e.end = (u64)start * 2 + (u64)len * 2 <= 0xFFFFFFFFull ? start * 2 + len * 2 : 0xFFFFFFFFu;
            e.target = target * 2;
            e.depth = dl >> 1;
            e.lasti = (dl & 1) != 0;
        }
        ++count;
    }
    return count;
}

// ---- labels ----

namespace {

u32 find_sorted(const u32* a, u32 n, u32 v) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a[mid] < v) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && a[lo] == v ? lo : 0xFFFFFFFFu;
}

}  // namespace

bool py_labels_build(const PyMarshal* m, const PyCode* c, u32 ver, bool exc, PyLabels* out) {
    *out = {};
    const PyOpTable* t = py_op_table(ver);
    if (!t) return false;
    u32 n;
    const u8* code = (const u8*)py_str(m, c->code, &n);
    Vec<u32> labels = {};
    i64 ext = 0;
    for (u32 off = 0; off < n;) {
        PyIns in;
        i64 next;
        if (!py_decode(t, ver, code, n, off, ext, &in, &next)) break;
        if (!py_wordcode(ver) && in.has_arg) in.arg = code[off + 1] | code[off + 2] << 8;   // 3.5 findlabels: no EXTENDED_ARG
        const i64 tg = py_jump_target(t, ver, &in);
        if (tg >= 0 && tg < 0xFFFFFFFF && !vec_push(&labels, (u32)tg)) break;
        ext = next;
        off += in.size;
    }
    if (ver >= 0x030B && exc) {
        const u32 nex = py_exc_table(m, c, nullptr, 0);
        PyExcEntry* ex = nex ? (PyExcEntry*)malloc((size_t)nex * sizeof(PyExcEntry)) : nullptr;
        if (ex) {
            py_exc_table(m, c, ex, nex);
            for (u32 i = 0; i < nex; ++i) {
                if (ex[i].start < ex[i].end || ver >= 0x030D) vec_push(&labels, ex[i].target);
                if (ver >= 0x030D) { vec_push(&labels, ex[i].start); vec_push(&labels, ex[i].end); }
            }
            free(ex);
        }
    }
    if (labels.count) {
        qsort(labels.data, labels.count, sizeof(u32), [](const void* a, const void* b) {
            const u32 x = *(const u32*)a, y = *(const u32*)b;
            return x < y ? -1 : x > y ? 1 : 0;
        });
        vec_unique(&labels);
    }
    out->offs = labels.data;
    out->count = labels.count;
    return true;
}

void py_labels_free(PyLabels* l) {
    free(l->offs);
    *l = {};
}

u32 py_label_of(void* labels, u32 offset) {
    const PyLabels* l = (const PyLabels*)labels;
    const u32 i = find_sorted(l->offs, l->count, offset);
    return i == 0xFFFFFFFFu ? 0 : i + 1;
}

// ---- dis text ----

namespace {

void pad_left(PyOut* o, const char* s, u32 width) {
    const u32 n = (u32)strlen(s);
    for (u32 k = n; k < width; ++k) py_putc(o, ' ');
    py_puts(o, s);
}

u32 dec_width(u64 v) {
    u32 w = 1;
    while (v >= 10) { v /= 10; ++w; }
    return w;
}

}  // namespace

void py_dis_code(PyOut* o, const PyMarshal* m, u32 code_index, u32 ver) {
    if (code_index >= m->code_count || m->codes[code_index].obj == PY_NO_OBJ) return;
    const PyCode* c = &m->codes[code_index];
    const PyOpTable* t = py_op_table(ver);
    if (!t) return;
    u32 n;
    const u8* code = (const u8*)py_str(m, c->code, &n);

    // Line starts.
    const u32 nls = py_line_starts(m, c, ver, nullptr, 0);
    PyLineStart* ls = (PyLineStart*)malloc((size_t)(nls ? nls : 1) * sizeof(PyLineStart));
    PyExcEntry* ex = nullptr;
    if (!ls) return;
    py_line_starts(m, c, ver, ls, nls);
    // Offsets are non-decreasing; the last entry of an offset wins (dict(findlinestarts(co))).
    auto line_at = [&](u32 off, bool* found) -> i32 {
        u32 lo = 0, hi = nls;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (ls[mid].offset <= off) lo = mid + 1;
            else hi = mid;
        }
        *found = lo > 0 && ls[lo - 1].offset == off;
        return *found ? ls[lo - 1].line : 0;
    };

    // Exception table (3.11+).
    const u32 nex = ver >= 0x030B ? py_exc_table(m, c, nullptr, 0) : 0;
    if (nex) {
        ex = (PyExcEntry*)malloc((size_t)nex * sizeof(PyExcEntry));
        if (!ex) { free(ls); return; }
        py_exc_table(m, c, ex, nex);
    }

    PyLabels labels;
    py_labels_build(m, c, ver, true, &labels);

    // Column widths.
    u32 lineno_width = 0, offset_width = 4, label_width = 0;
    if (ver >= 0x030D) {
        i64 maxl = -1;
        bool none = false;
        for (u32 i = 0; i < nls; ++i) {
            if (ls[i].line < 0) none = true;
            else if (ls[i].line > 0 && ls[i].line > maxl) maxl = ls[i].line;
        }
        if (maxl >= 0) {
            lineno_width = dec_width((u64)maxl) > 3 ? dec_width((u64)maxl) : 3;
            if (lineno_width < 4 && none) lineno_width = 4;
        }
        offset_width = dec_width(n >= 2 && n - 2 > 9999 ? n - 2 : 9999);
        label_width = 4 + dec_width(labels.count);
    } else if (ver >= 0x0307) {              // 3.7+: widths grow for line numbers >= 1000 / offsets >= 10000
        if (ver < 0x030B || nls) {
            i64 maxl = 0;
            for (u32 i = 0; i < nls; ++i) if (ls[i].line > maxl) maxl = ls[i].line;
            lineno_width = maxl >= 1000 ? dec_width((u64)maxl) : 3;
        }
        offset_width = n >= 2 && n - 2 >= 10000 ? dec_width(n - 2) : 4;
    } else {
        lineno_width = 3;
    }

    // Instructions.
    i64 ext = 0;
    bool first_line = true;
    i32 cur_line = -1;
    for (u32 off = 0; off < n;) {
        PyIns in;
        i64 next;
        if (!py_decode(t, ver, code, n, off, ext, &in, &next)) break;
        bool starts;
        const i32 line = line_at(off, &starts);
        bool show_line = starts;
        if (ver >= 0x030D) {
            if (starts) cur_line = line;
        } else if (starts && line < 0) {
            show_line = false;
        }
        if (!first_line) py_putc(o, '\n');
        if (lineno_width && show_line && off > 0) py_putc(o, '\n');
        first_line = false;
        const u32 line_begin = o->len;
        char tmp[64];
        if (lineno_width) {
            if (show_line) {
                if (ver >= 0x030D && cur_line < 0) pad_left(o, "  --", lineno_width);
                else { snprintf(tmp, sizeof(tmp), "%d", line); pad_left(o, tmp, lineno_width); }
            } else {
                for (u32 k = 0; k < lineno_width; ++k) py_putc(o, ' ');
            }
            py_putc(o, ' ');
        }
        if (ver >= 0x030D) {
            const u32 lbl = py_label_of(&labels, off);
            if (lbl) { snprintf(tmp, sizeof(tmp), "L%u:", lbl); pad_left(o, tmp, label_width); }
            else for (u32 k = 0; k < label_width; ++k) py_putc(o, ' ');
            py_putc(o, ' ');
            snprintf(tmp, sizeof(tmp), "%u", off);
            pad_left(o, tmp, offset_width);
            py_puts(o, "       ");          // "  " + join + marker "   " + join
        } else {
            py_puts(o, "    ");
            py_puts(o, py_label_of(&labels, off) ? ">>" : "  ");
            py_putc(o, ' ');
            snprintf(tmp, sizeof(tmp), "%u", off);
            pad_left(o, tmp, offset_width);
            py_putc(o, ' ');
        }
        const char* name = in.row ? in.row->name : "?";
        py_puts(o, name);
        const u32 nl = (u32)strlen(name);
        for (u32 k = nl; k < 20; ++k) py_putc(o, ' ');
        if (in.has_arg) {
            py_putc(o, ' ');
            snprintf(tmp, sizeof(tmp), "%lld", (long long)in.arg);
            const u32 excess = ver >= 0x030D && nl > 20 ? nl - 20 : 0;
            pad_left(o, tmp, 5 > excess ? 5 - excess : 0);
            // argrepr straight into the output (constants can be long): " (" is taken back when it is empty.
            const u32 mark = o->len;
            py_puts(o, " (");
            const u32 at = o->len;
            py_argrepr(o, t, ver, m, c, &in, py_label_of, &labels);
            if (o->len == at && !o->full) { o->len = mark; o->buf[mark] = 0; }
            else py_putc(o, ')');
        }
        // rstrip
        while (o->len > line_begin && o->buf[o->len - 1] == ' ') o->buf[--o->len] = 0;
        ext = next;
        off += in.size;
    }
    if (nex) {
        py_puts(o, "\nExceptionTable:");
        for (u32 i = 0; i < nex; ++i) {
            if (ver >= 0x030D)
                py_putf(o, "\n  L%u to L%u -> L%u [%u]%s", py_label_of(&labels, ex[i].start), py_label_of(&labels, ex[i].end),
                        py_label_of(&labels, ex[i].target), ex[i].depth, ex[i].lasti ? " lasti" : "");
            else
                py_putf(o, "\n  %u to %u -> %u [%u]%s", ex[i].start, ex[i].end >= 2 ? ex[i].end - 2 : 0, ex[i].target, ex[i].depth,
                        ex[i].lasti ? " lasti" : "");
        }
    }
    free(ls);
    free(ex);
    py_labels_free(&labels);
}
