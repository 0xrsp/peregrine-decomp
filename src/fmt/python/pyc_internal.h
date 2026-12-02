#pragma once
// Python bytecode internals shared by the pyc files (fmt/python/pyc_*.cpp): generated opcode tables, the text sink,
// repr(), line / exception tables, instruction decoding with dis semantics per version, the loaded-file records.
#include "arch/x86.h"
#include "fmt/image.h"
#include "fmt/python/marshal.h"
#include "fmt/python/pyc.h"

// ---- generated tables (pyc_opcodes.inc, tools/pyc/gen_pyc_opcodes.py) ----

enum PyArgKind : u8 { PYK_PLAIN, PYK_CONST, PYK_NAME, PYK_JABS, PYK_JREL, PYK_LOCAL, PYK_FREE, PYK_COMPARE,
                     PYK_NARGS /* 3.4 / 3.5 CALL_FUNCTION*: "N positional, M keyword pair" */ };
enum PyOpFlags : u8 { PYO_ARG = 1 /* in hasarg (3.12+ meaning; older: op >= HAVE_ARGUMENT) */, PYO_BACK = 2 };

// Opcodes dis treats specially (names listed in SPECIALS of the generator; same order is not required).
enum PySpecial : u8 {
    PYS_NONE,
    PYS_EXTENDED_ARG, PYS_LOAD_GLOBAL, PYS_LOAD_ATTR, PYS_LOAD_SUPER_ATTR, PYS_FORMAT_VALUE, PYS_CONVERT_VALUE,
    PYS_MAKE_FUNCTION, PYS_SET_FUNCTION_ATTRIBUTE, PYS_BINARY_OP, PYS_CALL_INTRINSIC_1, PYS_CALL_INTRINSIC_2,
    PYS_LOAD_COMMON_CONSTANT, PYS_LOAD_SPECIAL, PYS_IS_OP, PYS_CONTAINS_OP, PYS_LOAD_FAST_LOAD_FAST,
    PYS_LOAD_FAST_BORROW_LOAD_FAST_BORROW, PYS_STORE_FAST_LOAD_FAST, PYS_STORE_FAST_STORE_FAST, PYS_END_ASYNC_FOR,
    PYS_IMPORT_NAME, PYS_IMPORT_FROM, PYS_LOAD_CONST, PYS_COMPARE_OP, PYS_LOAD_SMALL_INT, PYS_RETURN_CONST,
    PYS_BUILD_CONST_KEY_MAP, PYS_LOAD_METHOD, PYS_CACHE, PYS_RESUME, PYS_MAKE_CLOSURE, PYS_LOAD_CLOSURE,
    PYS_LOAD_FAST_BORROW, PYS_LOAD_CONST_IMMORTAL, PYS_LOAD_CONST_MORTAL,
};

struct PyOpRow {
    const char* name;           // "<N>" for an undefined opcode (as dis prints it)
    u8 kind;                    // PyArgKind
    u8 flags;                   // PyOpFlags
    u8 flow;                    // InsnFlow
    u8 caches;                  // inline CACHE code units after the instruction (3.11+)
    u8 special;                 // PySpecial
};

struct PyOpTable {
    u16 ver;                    // 0x030C
    u16 magic;                  // final-release magic
    u8 have_argument, extended_arg;
    const PyOpRow* ops;         // 256 rows
    const char* const* cmp; u8 cmp_count;
    const char* const* nb; u8 nb_count;             // BINARY_OP symbols (3.11+)
    const char* const* intr1; u8 intr1_count;
    const char* const* intr2; u8 intr2_count;
    const char* const* common; u8 common_count;     // LOAD_COMMON_CONSTANT (3.14)
    const char* const* special; u8 special_count;   // LOAD_SPECIAL (3.14)
    const char* const* fnflags; u8 fnflags_count;   // MAKE_FUNCTION / SET_FUNCTION_ATTRIBUTE flag names
};

struct PyMagicRow {
    u16 magic;
    u16 ver;
    const char* tag;            // "a1", "b3", "rc2", "" (as listed in CPython's magic number history)
};

struct PyUniRange { u32 lo, hi; };

u32 py_op_table_count();
const PyOpTable* py_op_table_at(u32 i);
const PyOpTable* py_op_table(u32 ver);          // exact major.minor, null when unsupported
u32 py_op_table_index(const PyOpTable* t);
bool py_unicode_printable(u32 cp);              // str.isprintable() of one code point

// ---- text sink ----

struct PyOut {
    char* buf;
    u32 cap;
    u32 len;
    bool full;                  // something was cut
};
inline PyOut py_out(char* buf, u32 cap) { PyOut o = { buf, cap, 0, false }; if (cap) buf[0] = 0; return o; }
void py_put(PyOut* o, const char* s, u32 n);
void py_puts(PyOut* o, const char* s);
void py_putc(PyOut* o, char c);
void py_putf(PyOut* o, const char* fmt, ...);

// ---- repr ----

// repr() of a marshal object as Python `ver` prints it (2.x: u'' unicode, L longs). `budget` caps the output (a huge
// constant ends with "..."); recursion (tuples of tuples) is capped.
void py_repr(PyOut* o, const PyMarshal* m, u32 id, u32 ver);
void py_repr_float(PyOut* o, double v, bool add_dot_0);
void py_repr_utf8(PyOut* o, const char* s, u32 n, bool py2_unicode);
void py_repr_bytes(PyOut* o, const u8* s, u32 n, bool py2_str);

// ---- line and exception tables ----

struct PyLineStart {
    u32 offset;                 // code offset (bytes)
    i32 line;                   // -1: no line (3.13+ reports these)
};
// dis.findlinestarts of the version (lnotab / 3.10 linetable / 3.11+ location table). Returns the count (may exceed
// cap: then only cap were written).
u32 py_line_starts(const PyMarshal* m, const PyCode* c, u32 ver, PyLineStart* out, u32 cap);

struct PyExcEntry {
    u32 start, end, target;     // bytes
    u32 depth;
    bool lasti;
};
u32 py_exc_table(const PyMarshal* m, const PyCode* c, PyExcEntry* out, u32 cap);

// ---- instructions (dis _unpack_opargs semantics) ----

struct PyIns {
    u32 offset;                 // of the opcode (EXTENDED_ARG prefixes are their own instructions)
    u32 size;                   // bytes incl. hidden inline caches
    u8 op;
    bool has_arg;
    i64 arg;                    // incl. EXTENDED_ARG prefixes (signed wrap like dis 3.11+)
    const PyOpRow* row;
};

bool py_wordcode(u32 ver);                      // 3.6+: 2-byte code units
// Decodes the instruction at `off` of `code` given the pending EXTENDED_ARG value (the previous instruction's
// `next_ext`). False when truncated.
bool py_decode(const PyOpTable* t, u32 ver, const u8* code, u32 n, u32 off, i64 ext, PyIns* out, i64* next_ext);
// Jump target offset (dis argval) of a jump instruction, or -1.
i64 py_jump_target(const PyOpTable* t, u32 ver, const PyIns* in);

// varname_from_oparg / cells lookup of the version: the name object of a local / free variable operand.
u32 py_local_name(const PyMarshal* m, const PyCode* c, u32 ver, bool free_var, i64 arg);

// dis argrepr of an instruction. `label_of(target)` gives the 3.13+ label number of an offset (0 = none); null =
// the "to N" form of older versions is used whatever the version.
typedef u32 (*PyLabelFn)(void* user, u32 offset);
void py_argrepr(PyOut* o, const PyOpTable* t, u32 ver, const PyMarshal* m, const PyCode* c, const PyIns* in,
                PyLabelFn label_of, void* user);

// dis labels of a code object: jump targets (findlabels) plus exception targets (3.11 / 3.12) or exception start /
// end / target (3.13+), sorted and unique. Heap memory: py_labels_free.
struct PyLabels {
    u32* offs;
    u32 count;
};
// `exc` = with the exception table entries (Bytecode.dis); dis.get_instructions numbers jump targets only.
bool py_labels_build(const PyMarshal* m, const PyCode* c, u32 ver, bool exc, PyLabels* out);
void py_labels_free(PyLabels* l);
u32 py_label_of(void* labels /* PyLabels* */, u32 offset);     // 1-based label number, 0 = none (a PyLabelFn)

// Full dis text of one code object (see py_dis_text).
void py_dis_code(PyOut* o, const PyMarshal* m, u32 code_index, u32 ver);

// ---- loaded files (VmModule.user) ----

struct PyExt { Rva rva; i64 ext; };             // instruction at rva has a pending EXTENDED_ARG value
struct PyLine { Rva rva; i32 line; };
struct PyImp { Rva rva; u32 ref; };              // IMPORT_NAME / IMPORT_FROM at rva -> VmRef id

struct PyFile {
    PyMarshal m;                // offsets relative to the member's first byte; m.data is stale after the load
                                // (vm_module_finish reallocates Image.mem): use py_file_marshal
    u32 ver;                    // 0x030C
    u16 magic;
    bool exact;                 // magic is a final release of a supported version
    const PyOpTable* ops;
    Rva base;                   // Rva of the member's byte 0
    u32 hdr_size;
    u32 pyc_flags;              // 3.7+ header flags (PEP 552)
    u32 member;                 // bundle member index
    const char* module;         // module name ("pkg.mod", from the member path or co_filename)
    u32 first_method;           // VmMethod id of codes[0]
    u32* method_of;             // code index -> VmMethod id (VM_NONE when the code is not a method)
    PyExt* ext; u32 ext_count;
    PyLine* lines; u32 line_count;
    PyImp* imps; u32 imp_count;
};

struct PyModuleInfo {
    PyFile** files;
    u32 file_count, file_cap;
};

// The file's marshal tables with `data` pointing at the member inside the image as it is now.
PyMarshal py_file_marshal(const PyFile* f, const Image* img);

// The file and code index of a module method (null when the module isn't Python).
const PyFile* py_file_of_method(const VmModule* mod, u32 method, u32* code_index);
