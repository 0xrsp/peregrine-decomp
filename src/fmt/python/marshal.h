#pragma once
// CPython `marshal` reader (docs/MANAGED.md §3.8 T3): every type code of Python/marshal.c (format versions 0 - 5,
// Python 2.x and 3.x), FLAG_REF / TYPE_REF back references, Python 2 interned-string refs, small tuples, short
// ASCII / interned strings, code objects with the field layout of the Python version that wrote them.
//
// The result is a flat object table (ids, no pointers): containers point into one shared `items` array, strings /
// bytes / long digits point back into the input (offsets), code objects into a PyCode table. Shared references
// (`r`) resolve to the same id, so a string interned once is one object however often it is referenced.
//
// Untrusted input: every size is checked against the remaining bytes, recursion is capped (PY_MARSHAL_MAX_DEPTH),
// a reference to an object still being read (cycles) is allowed in the table and every consumer caps its own
// recursion. A malformed stream stops the read with an error; objects read so far stay valid.
#include "core/arena.h"
#include "core/types.h"

constexpr u32 PY_NO_OBJ = 0xFFFFFFFFu;
constexpr u32 PY_MARSHAL_MAX_DEPTH = 1000;      // CPython: MAX_MARSHAL_STACK_DEPTH 2000 (we keep C stack use small)

enum PyObjKind : u8 {
    PYT_NULL,           // '0' (dict terminator; never a value)
    PYT_NONE, PYT_TRUE, PYT_FALSE, PYT_ELLIPSIS, PYT_STOPITER,
    PYT_INT,            // 'i' / 'I': value in i
    PYT_LONG,           // 'l': n digits of 15 bits (LE u16) at `at`, PYF_NEG
    PYT_FLOAT,          // 'f' / 'g': f[0]
    PYT_COMPLEX,        // 'x' / 'y': f[0] + f[1] j
    PYT_BYTES,          // 's' (3.x bytes; 2.x str): n bytes at `at`
    PYT_STR,            // 'u' 't' 'a' 'A' 'z' 'Z' (UTF-8 / ASCII text): n bytes at `at`
    PYT_TUPLE, PYT_LIST, PYT_SET, PYT_FROZENSET,    // n items from items[at]
    PYT_DICT,           // n pairs: items[at + 2k] = key, items[at + 2k + 1] = value
    PYT_CODE,           // code object: PyMarshal.codes[at]
    PYT_SLICE,          // 3.14 ':': items[at .. at + 3) = start, stop, step
    PYT_UNKNOWN,        // '?'
};

enum PyObjFlags : u8 {
    PYF_NEG = 1,        // PYT_LONG: negative
    PYF_ASCII = 2,      // PYT_STR: written as ASCII ('a' 'A' 'z' 'Z')
    PYF_INTERNED = 4,   // PYT_STR / Python 2 str: interned ('t' 'A' 'Z')
    PYF_PY2 = 8,        // written by Python 2: PYT_BYTES is `str`, PYT_STR is `unicode`
    PYF_BUSY = 16,      // container / code object still being read (reference cycle guard for consumers)
};

struct PyObj {
    u8 kind;            // PyObjKind
    u8 flags;           // PyObjFlags
    u16 pad;
    u32 n;              // length / count / digits
    u32 at;             // input offset (bytes / str / long digits), first item index, code index
    u32 pad2;
    union {
        i64 i;
        double f[2];
    };
};

// One code object as written (object ids; PY_NO_OBJ = absent in this version). For 3.11+ the varnames / cellvars /
// freevars tuples are synthesized from co_localsplusnames / co_localspluskinds (like CPython's accessors).
struct PyCode {
    u32 obj;                    // the PYT_CODE object; PY_NO_OBJ = incomplete (the read failed inside it): skip it
    u32 parent;                 // enclosing code index (the code whose co_consts holds this one), PY_NO_OBJ = root
    i32 argcount, posonlyargcount, kwonlyargcount, nlocals, stacksize, firstlineno;
    u32 flags;
    u32 code;                   // PYT_BYTES: co_code (offset / size in the input)
    u32 consts, names, varnames, freevars, cellvars;      // tuples
    u32 localsplusnames, localspluskinds;                  // 3.11+
    u32 filename, name, qualname;                          // PYT_STR (qualname: 3.11+)
    u32 linetable;              // co_lnotab (<= 3.9) / co_linetable (3.10+), PYT_BYTES
    u32 exceptiontable;         // 3.11+
    u32 depth;                  // nesting depth (root 0)
};

struct PyMarshal {
    const u8* data;             // the input buffer (offsets in PyObj.at are relative to it)
    u32 size;
    u32 start;                  // where the marshal stream starts (after a pyc header)
    u32 end;                    // where reading stopped
    u32 ver;                    // Python version 0xMMmm used for code object layouts
    PyObj* objs; u32 obj_count;
    u32* items; u32 item_count;
    PyCode* codes; u32 code_count;
    u32 root;                   // the first object read, PY_NO_OBJ on failure
    bool truncated;             // stopped on an error (err set)
    char err[160];
};

// Reads one marshal object at data[start ..) with code objects laid out as Python `ver` writes them. Tables go into
// `arena`. Returns false when not even the root object could be read (err set); a partial read returns true with
// `truncated` set. `max_objs` caps the object count (0 = input size bound).
bool py_marshal_read(const u8* data, u32 size, u32 start, u32 ver, Arena* arena, PyMarshal* out, u32 max_objs = 0);

inline const PyObj* py_obj(const PyMarshal* m, u32 id) { return id < m->obj_count ? &m->objs[id] : nullptr; }
// Item k of a tuple / list / set / frozenset (PY_NO_OBJ when out of range or not a sequence).
u32 py_item(const PyMarshal* m, u32 seq, u32 k);
u32 py_len(const PyMarshal* m, u32 seq);            // items of a sequence, 0 otherwise
bool py_is_str(const PyMarshal* m, u32 id);
// Text of a PYT_STR / PYT_BYTES (not NUL-terminated); "" for anything else.
const char* py_str(const PyMarshal* m, u32 id, u32* len);
// Copies a string object as a NUL-terminated C string (truncated to cap - 1). Returns the copied length.
u32 py_str_copy(const PyMarshal* m, u32 id, char* buf, u32 cap);
bool py_str_eq(const PyMarshal* m, u32 id, const char* s);
