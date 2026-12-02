// Python bytecode (docs/MANAGED.md §3.8 T3) against CPython's own ground truth (tests/fixtures/managed/python, made by
// tools/managed_fixtures/py_dump.py / py_marshal.py with every interpreter 3.5 - 3.14):
//   - <name>.insns.txt   dis.get_instructions per code object: offset, opcode, opname, arg, jump target, argrepr
//   - <name>.dis.txt     code object fields + the exact dis text (line numbers, labels, exception table)
//   - marshal/*.bin      marshal edge cases vs marshal.loads (types, refs, versions 0 - 5)
// Every comparison is exact; the first difference of each file is printed.
#include "test.h"
#include "managed_fixtures.h"
#include "core/arena.h"
#include "fmt/python/pyc_internal.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/module.h"
#include "fmt/vm/vm_format.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

const char* const VERSIONS[] = { "3.5", "3.6", "3.7", "3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14" };

struct Text {
    char* s;
    u64 n;
};

// Fixture root: the committed fixtures (tests/fixtures/managed/python) or the stdlib corpus.
char g_root[600];

bool read_text(const char* rel, Text* t) {
    char p[800];
    snprintf(p, sizeof(p), "%s/%s", g_root, rel);
    t->s = (char*)mgfx_read(p, &t->n);
    if (!t->s) return false;
    t->s = (char*)realloc(t->s, t->n + 1);
    t->s[t->n] = 0;
    return true;
}

struct Big {
    char* buf;
    u32 cap;
};
PyOut big_out(Big* b) { return py_out(b->buf, b->cap); }

// Ground-truth path of each code object: root = file stem, children = parent path + "/" + co_name.
void code_path(const PyMarshal* m, u32 ci, const char* stem, char* out, u32 cap, u32 depth = 0) {
    const PyCode& c = m->codes[ci];
    char name[256];
    py_str_copy(m, c.name, name, sizeof(name));
    if (c.parent == PY_NO_OBJ || depth > 64) { snprintf(out, cap, "%s", stem); return; }
    char pp[1024];
    code_path(m, c.parent, stem, pp, sizeof(pp), depth + 1);
    snprintf(out, cap, "%s/%s", pp, name);
}

int cmp_str(const void* a, const void* b) { return strcmp(*(const char* const*)a, *(const char* const*)b); }

// py_dump.const_repr: code -> "<code NAME line N>", sets sorted by repr, the rest repr().
void const_repr(PyOut* o, const PyMarshal* m, u32 id, u32 ver) {
    const PyObj* x = py_obj(m, id);
    if (x && x->kind == PYT_CODE && x->at < m->code_count) {
        char name[256];
        py_str_copy(m, m->codes[x->at].name, name, sizeof(name));
        py_putf(o, "<code %s line %d>", name, m->codes[x->at].firstlineno);
        return;
    }
    if (x && (x->kind == PYT_FROZENSET || x->kind == PYT_SET)) {
        char** items = (char**)calloc(x->n ? x->n : 1, sizeof(char*));
        for (u32 k = 0; k < x->n; ++k) {
            char tmp[4096];
            PyOut t = py_out(tmp, sizeof(tmp));
            py_repr(&t, m, py_item(m, id, k), ver);
            items[k] = _strdup(tmp);
        }
        qsort(items, x->n, sizeof(char*), cmp_str);
        py_puts(o, x->kind == PYT_SET ? "set([" : "frozenset([");
        for (u32 k = 0; k < x->n; ++k) { if (k) py_puts(o, ", "); py_puts(o, items[k]); free(items[k]); }
        py_puts(o, "])");
        free(items);
        return;
    }
    py_repr(o, m, id, ver);
}

void put_hex(PyOut* o, const PyMarshal* m, u32 id) {
    u32 n;
    const u8* p = (const u8*)py_str(m, id, &n);
    for (u32 k = 0; k < n; ++k) py_putf(o, "%02x", p[k]);
}

void put_names(PyOut* o, const PyMarshal* m, const char* label, u32 tuple) {
    const u32 n = py_len(m, tuple);
    py_putf(o, "%s: %u ", label, n);
    for (u32 k = 0; k < n; ++k) {
        if (k) py_putc(o, ' ');
        u32 len;
        const char* s = py_str(m, py_item(m, tuple, k), &len);
        py_put(o, s, len);
    }
}

// py_dump.header_lines (flags without the pretty names, which differ per version).
void header_text(PyOut* o, const PyMarshal* m, u32 ci, u32 ver, const char* path) {
    const PyCode& c = m->codes[ci];
    char s[1024];
    py_putf(o, "## code %s\n", path);
    py_str_copy(m, c.name, s, sizeof(s));
    py_putf(o, "name: %s\n", s);
    if (ver >= 0x030B) { py_str_copy(m, c.qualname, s, sizeof(s)); py_putf(o, "qualname: %s\n", s); }
    else py_puts(o, "qualname: -\n");
    py_str_copy(m, c.filename, s, sizeof(s));
    py_putf(o, "filename: %s\nfirstlineno: %d\nargcount: %d\n", s, c.firstlineno, c.argcount);
    if (ver >= 0x0308) py_putf(o, "posonlyargcount: %d\n", c.posonlyargcount);
    else py_puts(o, "posonlyargcount: -\n");
    py_putf(o, "kwonlyargcount: %d\nnlocals: %d\nstacksize: %d\nflags: 0x%08x\n", c.kwonlyargcount, c.nlocals, c.stacksize,
            c.flags);
    const u32 nc = py_len(m, c.consts);
    py_putf(o, "consts: %u\n", nc);
    for (u32 k = 0; k < nc; ++k) {
        py_putf(o, "  %u: ", k);
        const_repr(o, m, py_item(m, c.consts, k), ver);
        py_putc(o, '\n');
    }
    put_names(o, m, "names", c.names); py_putc(o, '\n');
    put_names(o, m, "varnames", c.varnames); py_putc(o, '\n');
    put_names(o, m, "cellvars", c.cellvars); py_putc(o, '\n');
    put_names(o, m, "freevars", c.freevars); py_putc(o, '\n');
    u32 n;
    py_str(m, c.code, &n);
    py_putf(o, "code: %u bytes ", n);
    put_hex(o, m, c.code);
    py_putc(o, '\n');
    if (ver >= 0x030B) { py_puts(o, "exceptiontable: "); put_hex(o, m, c.exceptiontable); py_putc(o, '\n'); }
    py_puts(o, ver >= 0x030A ? "linetable: " : "lnotab: ");
    put_hex(o, m, c.linetable);
    py_putc(o, '\n');
}

// py_dump.insn_lines.
void insn_text(PyOut* o, const PyMarshal* m, u32 ci, u32 ver, const char* path) {
    const PyCode& c = m->codes[ci];
    const PyOpTable* t = py_op_table(ver);
    py_putf(o, "## code %s\n", path);
    PyLabels labels;
    py_labels_build(m, &c, ver, false, &labels);
    u32 n;
    const u8* code = (const u8*)py_str(m, c.code, &n);
    i64 ext = 0;
    for (u32 off = 0; off < n;) {
        PyIns in;
        i64 next;
        if (!py_decode(t, ver, code, n, off, ext, &in, &next)) break;
        py_putf(o, "%u\t%u\t%s\t", off, in.op, in.row->name);
        if (in.has_arg) py_putf(o, "%lld\t", (long long)in.arg);
        else py_puts(o, "-\t");
        if (in.row->kind == PYK_JREL || in.row->kind == PYK_JABS) {
            const i64 tg = py_jump_target(t, ver, &in);
            if (in.has_arg) py_putf(o, "->%lld", (long long)tg);
            else py_puts(o, "->None");
        }
        py_putc(o, '\t');
        py_argrepr(o, t, ver, m, &c, &in, py_label_of, &labels);
        py_putc(o, '\n');
        ext = next;
        off += in.size;
    }
    py_labels_free(&labels);
}

// The elements of every "frozenset({...})" sorted: CPython prints a frozenset in hash order, and string hashes
// depend on the interpreter's hash seed, so the order is not a property of the pyc (we print marshal order).
void canon_frozensets(char* s) {
    for (char* p = strstr(s, "frozenset({"); p; p = strstr(p + 1, "frozenset({")) {
        char* body = p + 11;
        // Split at top-level ", " up to the matching '}'.
        char* parts[512];
        u32 np = 0, depth = 0;
        char q = 0;
        char* start = body;
        char* e = body;
        for (; *e; ++e) {
            if (q) { if (*e == '\\' && e[1]) ++e; else if (*e == q) q = 0; continue; }
            if (*e == '\'' || *e == '"') q = *e;
            else if (*e == '(' || *e == '[' || *e == '{') ++depth;
            else if (*e == ')' || *e == ']') --depth;
            else if (*e == '}') { if (!depth) break; --depth; }
            else if (*e == ',' && !depth && e[1] == ' ' && np < 511) { *e = 0; parts[np++] = start; start = e + 2; }
        }
        if (!*e) return;
        const char saved = *e;
        *e = 0;
        if (np < 512) parts[np++] = start;
        qsort(parts, np, sizeof(char*), cmp_str);
        const size_t len = (size_t)(e - body);
        char* tmp = (char*)malloc(len + 1);
        size_t at = 0;
        for (u32 k = 0; k < np; ++k) {
            const size_t l = strlen(parts[k]);
            memcpy(tmp + at, parts[k], l);
            at += l;
            if (k + 1 < np) { tmp[at++] = ','; tmp[at++] = ' '; }
        }
        memcpy(body, tmp, at);
        free(tmp);
        *e = saved;
    }
}

bool same_line(const char* a, u32 an, const char* b, u32 bn) {
    if (an == bn && !memcmp(a, b, an)) return true;
    if (an != bn || !strstr(a, "frozenset({")) return false;
    char* x = (char*)malloc(an + 1);
    char* y = (char*)malloc(bn + 1);
    memcpy(x, a, an); x[an] = 0;
    memcpy(y, b, bn); y[bn] = 0;
    canon_frozensets(x);
    canon_frozensets(y);
    const bool same = !strcmp(x, y);
    free(x);
    free(y);
    return same;
}

// Compares `mine` against `truth` line by line (frozenset element order ignored); prints the first difference.
bool same_text(const char* what, const char* mine, const char* truth, u32 truth_len, bool print) {
    u32 line = 1;
    const char* a = mine;
    const char* b = truth;
    const char* be = truth + truth_len;
    for (;;) {
        const char* ae = strchr(a, '\n');
        const u32 al = ae ? (u32)(ae - a) : (u32)strlen(a);
        const char* bee = (const char*)memchr(b, '\n', (size_t)(be - b));
        const u32 bl = bee ? (u32)(bee - b) : (u32)(be - b);
        if (!same_line(a, al, b, bl) || (!ae) != (!bee)) {
            if (print)
                printf("    %s: line %u differs\n      mine:  %.*s\n      truth: %.*s\n", what, line, (int)(al > 400 ? 400 : al), a,
                       (int)(bl > 400 ? 400 : bl), b);
            return false;
        }
        if (!ae) return true;
        a = ae + 1;
        b = bee + 1;
        ++line;
    }
}

struct PycFile {
    u8* data;
    u64 size;
    u32 ver;
    PyMarshal m;
};

bool open_pyc(const char* rel, Arena* a, PycFile* f) {
    char p[800];
    snprintf(p, sizeof(p), "%s/%s", g_root, rel);
    f->data = mgfx_read(p, &f->size);
    if (!f->data) return false;
    if (!py_pyc_detect(f->data, f->size)) return false;
    bool exact;
    f->ver = py_version_for_magic((u16)(f->data[0] | f->data[1] << 8), &exact);
    return py_marshal_read(f->data, (u32)f->size, py_pyc_header_size(f->ver), f->ver, a, &f->m) && !f->m.truncated;
}

// Next section of a ground-truth file ("## code <path>" up to the next "## code" or the end) after *cur; the
// sections are in the same order as the code objects in the marshal stream. Null when the path differs.
const char* next_section(const Text* t, const char** cur, const char* path, u32* len) {
    const char* s = strstr(*cur, "\n## code ");
    if (!s) return nullptr;
    ++s;
    const char* e = strstr(s, "\n## code ");
    *len = e ? (u32)(e - s + 1) : (u32)(t->s + t->n - s);
    *cur = s;
    const size_t pl = strlen(path);
    if (strncmp(s + 8, path, pl) || s[8 + pl] != '\n') return nullptr;
    return s;
}

struct Tally {
    u32 files, objs, bad_files;
};

void check_pyc(const char* dir, const char* stem, const char* pyc_name, Arena* a, Big* big, Tally* tally) {
    char rel[300];
    snprintf(rel, sizeof(rel), "%s/%s", dir, pyc_name);
    PycFile f = {};
    arena_reset(a);
    const bool ok = open_pyc(rel, a, &f);
    CHECKF(ok, "pyc %s opens (%s)", rel, f.m.err);
    if (!ok) { free(f.data); ++tally->bad_files; return; }
    Text ins = {}, dis = {};
    snprintf(rel, sizeof(rel), "%s/%s.insns.txt", dir, stem);
    const bool have_ins = read_text(rel, &ins);
    snprintf(rel, sizeof(rel), "%s/%s.dis.txt", dir, stem);
    const bool have_dis = read_text(rel, &dis);
    CHECKF(have_ins && have_dis, "ground truth for %s/%s", dir, stem);
    ++tally->files;
    // Code object count from the dis header ("..., N code objects").
    const char* nco = have_dis ? strstr(dis.s, "marshal version") : nullptr;
    u32 expect = 0;
    if (nco && (nco = strchr(nco, ','))) expect = (u32)atoi(nco + 1);
    CHECKF(expect == f.m.code_count, "%s/%s: %u code objects (truth %u)", dir, pyc_name, f.m.code_count, expect);
    u32 bad_ins = 0, bad_hdr = 0, bad_dis = 0;
    const char* ins_cur = ins.s;
    const char* dis_cur = dis.s;
    for (u32 ci = 0; ci < f.m.code_count && have_ins && have_dis; ++ci) {
        char path[1024];
        code_path(&f.m, ci, stem, path, sizeof(path));
        u32 slen;
        const char* sec = next_section(&ins, &ins_cur, path, &slen);
        CHECKF(sec != nullptr, "%s/%s: section %s in insns.txt", dir, stem, path);
        if (!sec) { ++bad_ins; break; }
        ++tally->objs;
        PyOut o = big_out(big);
        insn_text(&o, &f.m, ci, f.ver, path);
        char what[1200];
        snprintf(what, sizeof(what), "%s/%s insns %s", dir, pyc_name, path);
        // Section ends with a blank line before the next one.
        u32 tl = slen;
        while (tl && (sec[tl - 1] == '\n')) --tl;
        o.len = o.len && o.buf[o.len - 1] == '\n' ? o.len - 1 : o.len;
        o.buf[o.len] = 0;
        if (!same_text(what, o.buf, sec, tl, !bad_ins)) ++bad_ins;

        sec = next_section(&dis, &dis_cur, path, &slen);
        if (!sec) { CHECKF(false, "%s/%s: section %s in dis.txt", dir, stem, path); ++bad_dis; break; }
        const char* dpos = strstr(sec, "\ndis:\n");
        if (!dpos || dpos > sec + slen) { CHECKF(false, "%s: dis section", path); continue; }
        o = big_out(big);
        header_text(&o, &f.m, ci, f.ver, path);
        // Header: compare all lines but "flags:" only up to the hex value.
        {
            char* mine = _strdup(o.buf);
            const u32 hl = (u32)(dpos - sec + 1);
            char* truth = (char*)malloc(hl + 1);
            memcpy(truth, sec, hl);
            truth[hl] = 0;
            char* fl = strstr(truth, "\nflags: 0x");
            if (fl) { char* e = strchr(fl + 1, '\n'); char* sp = strchr(fl + 8, ' '); if (sp && e && sp < e) memmove(sp, e, strlen(e) + 1); }
            snprintf(what, sizeof(what), "%s/%s header %s", dir, pyc_name, path);
            if (!same_text(what, mine, truth, (u32)strlen(truth), !bad_hdr)) ++bad_hdr;
            free(mine);
            free(truth);
        }
        o = big_out(big);
        py_dis_code(&o, &f.m, ci, f.ver);
        const char* dt = dpos + 6;
        u32 dl = (u32)(sec + slen - dt);
        while (dl && dt[dl - 1] == '\n') --dl;
        snprintf(what, sizeof(what), "%s/%s dis %s", dir, pyc_name, path);
        if (!same_text(what, o.buf, dt, dl, !bad_dis)) ++bad_dis;
    }
    CHECKF(!bad_ins && !bad_hdr && !bad_dis, "%s/%s: %u / %u / %u of %u code objects differ (insns / header / dis)", dir,
           pyc_name, bad_ins, bad_hdr, bad_dis, f.m.code_count);
    if (bad_ins || bad_hdr || bad_dis) ++tally->bad_files;
    free(ins.s);
    free(dis.s);
    free(f.data);
}

// Every <root>/<version>/*.pyc with its ground truth.
Tally check_tree(Arena* a, Big* big) {
    Tally t = {};
    for (const char* v : VERSIONS) {
        char pat[800];
        snprintf(pat, sizeof(pat), "%s/%s/*.pyc", g_root, v);
        WIN32_FIND_DATAA fd;
        HANDLE h = FindFirstFileA(pat, &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            char stem[260];
            strcpy_s(stem, fd.cFileName);
            char* dot = strchr(stem, '.');
            if (dot) *dot = 0;
            check_pyc(v, stem, fd.cFileName, a, big, &t);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    return t;
}

}  // namespace

TEST(test_pyc_fixtures, "pyc: dis ground truth, every CPython 3.5 - 3.14 fixture") {
    Arena a;
    if (!arena_init(&a, 1 * GiB)) { CHECK(false); return; }
    Big big = { (char*)malloc(8 << 20), 8 << 20 };
    mgfx_path("python", g_root, sizeof(g_root));
    const Tally t = check_tree(&a, &big);
    CHECKF(t.files == 49 && t.objs == 818 && !t.bad_files, "pyc fixtures: %u files (%u differ), %u code objects (49 / 818 expected)",
           t.files, t.bad_files, t.objs);
    free(big.buf);
    arena_free(&a);
}

// CPython's standard library compiled by every interpreter (tools/pyc/gen_stdlib_corpus.py): ~300 modules, ~25k code
// objects. Skipped without PEREGRINE_CORPUS.
TEST(test_pyc_stdlib_corpus, "pyc: stdlib corpus (PEREGRINE_CORPUS)") {
    if (!mgfx_corpus_path("python/stdlib", g_root, sizeof(g_root)) || GetFileAttributesA(g_root) == INVALID_FILE_ATTRIBUTES) {
        printf("  note: %%PEREGRINE_CORPUS%%/python/stdlib missing (tools/pyc/gen_stdlib_corpus.py), skipped\n");
        return;
    }
    Arena a;
    if (!arena_init(&a, 4 * GiB)) { CHECK(false); return; }
    Big big = { (char*)malloc(64 << 20), 64 << 20 };
    const Tally t = check_tree(&a, &big);
    printf("  stdlib corpus: %u files, %u code objects, %u files differ\n", t.files, t.objs, t.bad_files);
    CHECKF(t.files > 0 && !t.bad_files, "stdlib corpus: %u of %u files differ", t.bad_files, t.files);
    free(big.buf);
    arena_free(&a);
}
