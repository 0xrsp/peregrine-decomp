#pragma once
// WebAssembly (docs/MANAGED.md §3.1, M17): module reader (wasm_load.cpp), instruction decoder + text-format style
// formatter (wasm_ops.cpp, the ISA_WASM row), manifest / metadata providers (wasm_mf.cpp) and wasm modules embedded
// in JS / HTML (wasm_js.cpp, CT_JS_EMBED).
//
// Address model (flat layout, MANAGED.md §2.3): Rva = file offset for the module bytes; then a ".memory" segment
// holding linear memory 0 (active data segments with constant offsets copied in at mem_base + offset), a ".globals"
// segment (8 or 16 bytes per defined global, holding its constant initial value) and the generic ".extern" segment
// (one slot per import). i32.const / i64.const values inside the mapped linear memory become data xrefs.
//
// Everything parsed lives in the program arena; WasmInfo hangs off VmModule.user. Function ids: the wasm function
// index space (imports first); a defined function's VmMethod id is `func index - func_imports`.
#include "core/vec.h"
#include "fmt/vm/module.h"

struct Arena;
struct DwarfSections;

enum WasmSecId : u8 {
    WSEC_CUSTOM, WSEC_TYPE, WSEC_IMPORT, WSEC_FUNCTION, WSEC_TABLE, WSEC_MEMORY, WSEC_GLOBAL, WSEC_EXPORT, WSEC_START,
    WSEC_ELEMENT, WSEC_CODE, WSEC_DATA, WSEC_DATACOUNT, WSEC_TAG, WSEC_COUNT
};
const char* wasm_section_name(u8 id);

enum WasmExtKind : u8 { WEXT_FUNC, WEXT_TABLE, WEXT_MEMORY, WEXT_GLOBAL, WEXT_TAG, WEXT_COUNT };
const char* wasm_ext_kind_name(u8 kind);

// Value types: low byte = the type code (0x7F i32 ... 0x63 / 0x64 (ref null ht) / (ref ht)); for the two reference
// constructors bits 32..63 hold the heap type (abstract heap types as their (negative) code, else a type index).
typedef u64 WasmVal;
inline u8 wv_code(WasmVal v) { return (u8)v; }
inline i32 wv_heap(WasmVal v) { return (i32)(u32)(v >> 32); }
// "i32", "funcref", "(ref null 3)", "(ref func)" into buf.
const char* wasm_val_name(WasmVal v, char* buf, u32 cap);
const char* wasm_heap_name(i32 heap, char* buf, u32 cap);

struct WasmSection {
    u32 hdr;                    // file offset of the id byte
    u32 off, size;              // payload (custom: after the name)
    u32 count;                  // vector count of a known section, 0 otherwise
    u32 name;                   // custom: string id of the name
    u8 id;                      // WasmSecId
};

enum WasmTypeForm : u8 { WTF_FUNC = 0x60, WTF_STRUCT = 0x5F, WTF_ARRAY = 0x5E, WTF_CONT = 0x5D };

struct WasmType {
    u32 first;                  // func: params then results in WasmInfo.vals; struct / array: fields there
    u16 params, results;        // struct / array: params = field count
    u8 form;                    // WasmTypeForm
    u8 final_;                  // GC: sub final (or no sub)
    u32 name;                   // string id (name section), 0
};

struct WasmFunc {
    u32 type;                   // type index (VM_NONE when out of range)
    u32 ref;                    // VmRef id of an imported function, VM_NONE
    u32 method;                 // VmMethod id of a defined function, VM_NONE
    u32 name;                   // string id: name section, else export / import field name (0 = none)
    u32 body;                   // file offset of the body (its size LEB), defined functions
    u32 body_size;              // bytes after the size LEB
    u32 local_decl;             // file offset of the locals declaration vector
    u32 local_count;            // declared locals (params not included)
    u32 first_blk, blk_count;   // WasmInfo.blks (structured blocks, by start)
    u32 first_lname, lname_count;   // WasmInfo.local_names of this function
    u32 first_label, label_count;   // WasmInfo.label_names
    u32 export_name;            // string id of the first export naming it, 0
};

enum WasmInitKind : u8 { WINIT_NONE, WINIT_CONST, WINIT_GLOBAL /* global.get of an import */, WINIT_REF_NULL,
                         WINIT_REF_FUNC, WINIT_EXPR /* anything else */ };

struct WasmGlobal {
    WasmVal type;
    u32 ref;                    // VmRef id (imported), VM_NONE
    u32 name;
    u64 init;                   // WINIT_CONST: value bits (f32 / f64 as bits); WINIT_GLOBAL / REF_FUNC: index
    u64 init_hi;                // v128 const: upper 8 bytes
    Rva slot;                   // defined: its slot in .globals; imported: the .extern slot (after finish)
    u8 mut;
    u8 init_kind;               // WasmInitKind
};

struct WasmLimits { u64 min, max; u8 flags; /* bit0 max, bit1 shared, bit2 64-bit, bit3 custom page size */ u8 page_log2; };

struct WasmTable { WasmVal type; WasmLimits lim; u32 ref; u32 name; };
struct WasmMemory { WasmLimits lim; u32 ref; u32 name; };
struct WasmTag { u32 type; u32 ref; u32 name; u8 attr; };
struct WasmExport { u32 name; u32 index; u8 kind; };
struct WasmImport { u32 module, field; u32 index; /* in its kind's index space */ u32 ref; u8 kind; };

enum WasmSegMode : u8 { WSEG_ACTIVE, WSEG_PASSIVE, WSEG_DECLARATIVE };

struct WasmElem {
    WasmVal type;               // element type (funcref for the MVP form)
    u32 table;
    u32 off;                    // file offset of the items vector
    u32 count;
    u32 name;
    u64 offset;                 // active, constant offset
    u32 first_func;             // WasmInfo.elem_funcs (function indices of ref.func / index items), elem_func_count
    u32 func_count;
    u8 mode;                    // WasmSegMode
    u8 off_kind;                // WasmInitKind of the offset expression
    u8 exprs;                   // items are expressions (else function indices)
};

struct WasmData {
    u32 memory;
    u32 off, size;              // file offset / size of the bytes
    u32 name;
    u64 offset;                 // active, constant offset (linear address), or global index when WINIT_GLOBAL
    u64 off_addend;             // WINIT_GLOBAL: constant addend (e.g. __memory_base + K)
    Rva rva;                    // where the bytes were placed in .memory* / .passive_data, RVA_NONE (listed only)
    u8 mode;                    // WasmSegMode
    u8 off_kind;                // WasmInitKind
    u8 init_placed;             // passive, placed by a constant `memory.init` in start / init function
};

// Materialized dense (table, slot) -> func_index slice (capped at 64K slots total across tables).
struct WasmTableMap {
    u32 first;                  // start index in WasmInfo.table_funcs
    u32 count;                  // number of materialized slots [0 .. count)
};

// Per-memory linear address mapping (memory 0 is also aliased on WasmInfo.mem_base / mem_mapped / data_by_off).
struct WasmMemMap {
    Rva base;                   // Rva of linear address 0 of this memory, RVA_NONE when not mapped
    u64 mapped;                 // bytes of linear memory mapped at base
    u64 data_low;               // lowest placed data offset (~0 when none)
    u32* data_by_off;           // placed data segment indices of this memory, sorted by offset
    u32 data_by_off_count;
    u8 addr64;                  // this memory is 64-bit (memory64)
};

// A structured control block inside a function: block / loop / if / try / try_table (and the function body itself,
// kind 0, as the outermost entry). Built once at load; branch targets and nesting depth come from it.
struct WasmBlk {
    Rva start;                  // the block instruction (function body: first instruction)
    Rva mid;                    // `else` of an if / first `catch` / `catch_all` / `delegate` of a try, RVA_NONE
    Rva end;                    // the matching `end` (or `delegate`) instruction; RVA_NONE when unterminated
    u32 parent;                 // enclosing WasmBlk (absolute index), VM_NONE for the function body
    u16 depth;                  // nesting depth (function body = 0)
    u8 op;                      // opcode (0 for the function body)
};

struct WasmName { u32 func, index, name; };  // local / label names: (function index, local / label index, string id)

struct WasmProducer { u32 field, name, version; };      // string ids
struct WasmFeature { u32 name; u8 prefix; };             // '+' / '-' / '='

struct WasmInfo {
    u32 version;                // 1
    u8 addr64;                  // memory 0 is 64-bit (memory64)
    WasmSection* secs; u32 sec_count;
    WasmType* types; u32 type_count;
    WasmVal* vals; u32 val_count;
    WasmImport* imports; u32 import_count;
    WasmFunc* funcs; u32 func_count; u32 func_imports;
    WasmTable* tables; u32 table_count; u32 table_imports;
    WasmMemory* mems; u32 mem_count; u32 mem_imports;
    WasmGlobal* globals; u32 global_count; u32 global_imports;
    WasmTag* tags; u32 tag_count; u32 tag_imports;
    WasmExport* exports; u32 export_count;
    WasmElem* elems; u32 elem_count;
    u32* elem_funcs; u32 elem_func_count;
    WasmData* datas; u32 data_count;
    u32* data_by_off; u32 data_by_off_count;        // placed data segments of memory 0, by offset
    u64 data_low;                                   // lowest placed data offset (~0 when none)
    u32 datacount;              // DataCount section value, VM_NONE when absent
    u32 start;                  // start function index, VM_NONE
    u32 sp_global;              // detected __stack_pointer global index (named or heuristic), VM_NONE
    WasmTableMap* table_maps;   // table_count entries (active constant-offset element segments), null if none
    u32* table_funcs; u32 table_func_count;          // dense slot -> func index (VM_NONE = empty/null)
    WasmMemMap* mem_maps;       // mem_count entries (per-memory mappings; memory 0 aliased below)
    WasmBlk* blks; u32 blk_count;
    WasmName* local_names; u32 local_name_count;    // sorted by (func, index)
    WasmName* label_names; u32 label_name_count;
    WasmProducer* producers; u32 producer_count;
    WasmFeature* features; u32 feature_count;
    u32 module_name;            // string id (name section)
    u32 source_map_url, external_debug_info;        // string ids (custom sections), 0
    u32 code_off;               // file offset of the code section payload (DWARF code addresses are relative to it)
    Rva mem_base;               // Rva of linear address 0 of memory 0, RVA_NONE when not mapped
    u64 mem_mapped;             // bytes of linear memory mapped at mem_base
    Rva passive_rva;            // .passive_data segment for unplaced passive data segments, RVA_NONE
    u32 passive_size;
    Rva globals_rva;            // .globals segment, RVA_NONE
    u32 dwarf_sections;         // number of .debug_* custom sections
    u32 bad_funcs;              // bodies whose instructions don't decode / nest
    u8 relocatable;             // has a "linking" section (object file): only relocated constants are addresses
    Rva* addr_sites; u32 addr_site_count;           // sorted: immediates with a memory-address relocation (reloc.CODE)
};

inline const WasmInfo* wasm_info(const VmModule* m) {
    return m && m->format == FMT_WASM ? (const WasmInfo*)m->user : nullptr;
}
const WasmInfo* wasm_info_of(const Image* img);

// ---- decoder (wasm_ops.cpp) ----

enum WasmImm : u8 {
    WI_NONE, WI_BLOCK, WI_LABEL, WI_BR_TABLE, WI_FUNC, WI_CALL_IND, WI_TYPE, WI_LOCAL, WI_GLOBAL, WI_TABLE,
    WI_MEMARG, WI_MEM, WI_I32, WI_I64, WI_F32, WI_F64, WI_SELECT_T, WI_HEAP, WI_TAG, WI_TRY_TABLE,
    WI_DATA, WI_ELEM, WI_MEM_INIT, WI_MEM_COPY, WI_TABLE_INIT, WI_TABLE_COPY, WI_V128, WI_SHUFFLE, WI_LANE,
    WI_MEMARG_LANE, WI_FENCE, WI_TYPE_FIELD, WI_TYPE_U32, WI_TYPE_TYPE, WI_TYPE_DATA, WI_TYPE_ELEM, WI_BR_CAST,
    WI_COUNT
};

// Opcode ids (VmInsn.op / Insn.mnemonic): one byte ops as themselves; prefixed ops at a base + the sub-opcode.
constexpr u16 WOP_FC = 0x100, WOP_FD = 0x200, WOP_FE = 0x400, WOP_FB = 0x500, WOP_END_ID = 0x530;
constexpr u32 WOP_FD_MAX = 0x114, WOP_FC_MAX = 0x17, WOP_FE_MAX = 0x4F, WOP_FB_MAX = 0x26;

// One decoded instruction with its immediates (re-decoded on demand; nothing stored).
struct WasmOp {
    u16 op;                     // opcode id
    u8 imm;                     // WasmImm
    u8 len_ok;
    u32 len;
    u64 a, b, c;                // immediates (meaning per WasmImm; memarg: a = align, b = offset, c = memory)
    i64 bt;                     // block type: -64 (0x40) empty, negative value type code, >= 0 type index
    WasmVal bt_val;             // block type as a value type (when not empty / type index)
    u32 vec_off;                // br_table / try_table / select t: offset of the vector after its count (from insn start)
    u32 vec_count;
};

// Decodes the instruction at p (avail bytes). False when truncated / unknown / malformed.
bool wasm_decode_op(const u8* p, u32 avail, WasmOp* out);
const char* wasm_op_name(u16 op);
// Reads a value type / heap type at r (bounded); false on bad encodings.
struct VmReader;
bool wasm_read_val(VmReader* r, WasmVal* out);
bool wasm_read_heap(VmReader* r, i32* out);
// Block type: s33. Returns the raw value (-64 empty) and the value type when it is one.
bool wasm_read_blocktype(VmReader* r, i64* bt, WasmVal* val);

// Builds the structured-block table of one function body ([code, end) = its instructions). Appends to `out`; returns
// false when the nesting is broken (the blocks found so far stay).
bool wasm_scan_blocks(const u8* mem, Rva code, Rva end, Vec<WasmBlk>* out, u32* unbalanced);

// Innermost WasmBlk of function `f` containing the instruction at rva (blocks whose start < rva < end, or the body),
// VM_NONE when none.
u32 wasm_blk_at(const WasmInfo* w, const WasmFunc* f, Rva rva);
// Target of `br depth` at rva: loop -> its start, others -> their `end`; RVA_NONE when out of range.
Rva wasm_branch_target(const WasmInfo* w, const WasmFunc* f, Rva rva, u64 depth);
// Function of a method / of an rva (VM_NONE).
u32 wasm_func_of_method(const WasmInfo* w, u32 method);

// Text of a function type "(i32, i32) -> i32" into buf.
const char* wasm_type_text(const WasmInfo* w, u32 type, char* buf, u32 cap);
// Display name of function index i ("$name", "env.log", "func[3]") into buf.
const char* wasm_func_name(const VmModule* m, u32 func, char* buf, u32 cap);
// Name of local `index` of function `func` (0 when unnamed: string id).
u32 wasm_local_name(const WasmInfo* w, u32 func, u32 index);
// Name of label `index` (the index-th block / loop / if / try of the function, name section subsection 3), or 0.
u32 wasm_label_name(const WasmInfo* w, u32 func, u32 index);

// Resolved function index at (table, slot) from active constant-offset element segments, or VM_NONE.
u32 wasm_table_func(const WasmInfo* w, u32 table, u64 slot);
// Structural equality of two function types (for call_indirect target filtering).
bool wasm_types_equal(const WasmInfo* w, u32 t1, u32 t2);

// DWARF custom sections of a loaded wasm module (empty / false when there are none). Code addresses in them are
// relative to WasmInfo.code_off.
bool wasm_dwarf_sections(const Image* img, DwarfSections* out);
// DWARF custom sections from a standalone wasm buffer (e.g. external_debug_info .wasm file).
bool wasm_dwarf_sections_from_buf(const u8* data, u64 size, DwarfSections* out, Arena* a);
// Bias to add to a DWARF address to get an Rva (code_off), 0 for other images.
u64 wasm_dwarf_bias(const Image* img);
// Rva of a DWARF code address; a function's low_pc (its body start: size + locals) snaps to the first instruction.
Rva wasm_dwarf_rva(const Image* img, u64 addr);

// ---- JS embedding (wasm_js.cpp) ----

// Finds wasm modules embedded in text (base64 "AGFzbQ..." strings, Uint8Array / array literals, hex strings, escaped strings).
struct WasmJsHit { u64 off, len; u8 kind; /* 0 base64, 1 decimal array, 2 hex array, 3 hex string, 4 escaped string */ };
u32 wasm_js_scan(const u8* d, u64 n, WasmJsHit* out, u32 cap);
// Decodes one hit into `out` (at most cap bytes). Returns the decoded size, 0 on failure.
u64 wasm_js_decode(const u8* d, u64 n, const WasmJsHit* h, u8* out, u64 cap);
