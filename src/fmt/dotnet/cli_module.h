#pragma once
// Loaded .NET module state (VmModule.user of a PE with a CLR header): parsed metadata plus the maps the CIL decoder /
// formatter and the manifest / metadata / resource providers use. Built by the image hook in cli_load.cpp, lives in
// the program arena, read-only after the load (decoders and formatters never allocate).
#include "fmt/dotnet/cli_meta.h"
#include "fmt/vm/module.h"

struct CliBody {                // per MethodDef (index rid - 1)
    Rva hdr;                    // method header, RVA_NONE when the method has no IL body
    Rva code;                   // first IL byte
    u32 code_size;
    u32 body_size;              // header + code + EH sections
    u32 locals_tok;             // StandAloneSig token of the locals, 0
    u16 max_stack;
    u8 fat, init_locals;
    u16 eh_count;               // clauses (the VmEh rows of the method's VmMethod)
    u32 first_eh;
};

struct CliEhClause {            // raw clause (handler lengths and filters are not in VmEh)
    u32 flags;                  // 0 catch, 1 filter, 2 finally, 4 fault
    u32 try_off, try_len, handler_off, handler_len;
    u32 class_or_filter;        // catch type token / filter offset
};

enum CliRefOrigin : u8 { CRO_TYPEREF, CRO_MEMBERREF, CRO_PINVOKE };

struct Arena;
struct CliOut;

struct CliR2rMethod {
    u32 method_rid;
    Rva begin, end;             // first RUNTIME_FUNCTION of the body
    u32 funcs;                  // RUNTIME_FUNCTIONs of the method (main body + funclets / cold parts)
    u32 rf_index;               // first RUNTIME_FUNCTION
    const char* name;           // instantiated display name (InstanceMethodEntryPoints), null for MethodDefEntryPoints
    bool shared_generic;        // instantiated with __Canon (shared generic code)
    bool needs_generic_ctx;     // takes hidden `void* __generic_ctx` argument (arg 0 static, arg 1 instance)
};

struct CliModule {
    CliMeta meta;
    CliHeader hdr;
    const Image* img;
    VmModule* mod;
    Arena* arena;               // program arena (for post-load external PDB attachment)
    Rva md_rva;                 // metadata root
    Rva us_rva;                 // #US heap

    // Per row maps (index rid - 1).
    u32* method_vm;             // MethodDef -> VmMethod id
    u32* vm_method_rid;         // VmMethod id -> MethodDef rid
    u32* method_type;           // MethodDef -> owning TypeDef rid (0 none)
    u32* field_type;            // Field -> owning TypeDef rid
    Rva* method_addr;           // MethodDef -> call target: IL code, P/Invoke import slot (via method_ref), slot
    u32* method_ref;            // MethodDef -> VmRef id of its P/Invoke import, VM_NONE
    Rva* field_addr;            // Field -> RVA data or its slot in .meta
    Rva* typedef_addr;          // TypeDef -> slot in .meta
    u32* typeref_ref;           // TypeRef -> VmRef id
    u32* memberref_ref;         // MemberRef -> VmRef id, VM_NONE when it resolved to a local definition
    u32* memberref_local;       // MemberRef -> local MethodDef / Field token it resolves to, 0
    CliBody* bodies;            // MethodDef
    CliEhClause* clauses;       // in VmEh order
    u32 clause_count;
    u32* ref_tok;               // VmRef id -> TypeRef / MemberRef / MethodDef (P/Invoke) token
    u8* ref_origin;             // VmRef id -> CliRefOrigin
    Rva meta_seg; u32 meta_seg_size;    // .meta slot segment

    // Portable PDB (embedded MPDB or external <stem>.pdb, copied into the arena)
    bool has_pdb;
    bool pdb_external;          // true when loaded from an external .pdb file
    CliMeta pdb;
    const u8* pdb_data; u32 pdb_size;
    const char** pdb_docs;      // pre-interned CLT_DOCUMENT names (index doc_rid - 1), read-only after load
    u32 pdb_doc_count;
    char pdb_path[260];         // CodeView path from the debug directory

    // ReadyToRun
    bool r2r;
    u16 r2r_major, r2r_minor;
    u32 r2r_flags;
    CliR2rMethod* r2r_methods; u32 r2r_count;
    Rva r2r_rf; u32 r2r_rf_count;       // RuntimeFunctions section (x64 RUNTIME_FUNCTIONs)
    Rva r2r_imports; u32 r2r_imports_size;  // ImportSections (READYTORUN_IMPORT_SECTION array)
    Rva r2r_thunks; u32 r2r_thunks_size;    // DelayLoadMethodCallThunks section (106)
    bool has_r2r_manifest;
    CliMeta r2r_manifest;       // ManifestMetadata section (112) for ModuleOverride / UpdateContext
    const char* r2r_compiler;   // CompilerIdentifier section

    // Manifest facts
    char framework[128];        // TargetFrameworkAttribute
    const char* obfuscators[8]; u32 obfuscator_count;
    bool mixed;                 // native method bodies (C++/CLI)
    u32 native_methods;
};

const CliModule* cli_module_of(const Image* img);  // the image's CliModule, or null
CliModule* cli_module_mut(Image* img);             // mutable accessor for post-load attachment (external PDB)

// One ReadyToRun import cell named from its fixup signature (cli_r2r.cpp): "System.String::Concat" (method entry,
// call = true), "R2R_DelayLoad_MethodCall" (helper), "System.Console::$TypeHandle", "aPeregrineHelloFixture" (string).
struct CliR2rCell {
    Rva rva;
    bool call;                  // the code calls through it (method / virtual entries, P/Invoke targets, helpers)
    const char* name;
};
// Every cell of the ImportSections with a signature, in the arena; 0 when the module has none.
u32 cli_r2r_cells(const CliModule* c, Arena* arena, CliR2rCell** out);

// One ReadyToRun delay-load / import thunk stub in section 106 (or a unique per-cell stub), named "<CellName>$thunk".
struct CliR2rThunk {
    Rva rva;
    u32 size;
    const char* name;
};
u32 cli_r2r_thunks(const CliModule* c, const CliR2rCell* cells, u32 ncells, Arena* arena, CliR2rThunk** out);

// Portable PDB sequence point (MethodDebugInformation table 0x31).
struct CliSeqPoint {
    u32 method;                 // MethodDef rid (1-based)
    u32 il;                     // IL byte offset within the method
    u32 doc;                    // Document rid (1-based)
    u32 sl, sc, el, ec;         // start/end line and column
    bool hidden;                // 0xFEEFEE hidden sequence point
};
// Decodes a portable PDB Document Name blob into `o`.
void cli_pdb_doc_name(const CliMeta* pdb, u32 blob, CliOut* o);
// Pre-interns all CLT_DOCUMENT names of `c->pdb` into `c->arena` (called on load and on external PDB attach).
void cli_pdb_intern_docs(CliModule* c);
// Decodes sequence points of MethodDef `rid` (1-based) from `pdb` into `out[0..max_pts)`. Returns count written.
u32 cli_pdb_decode_method_seq(const CliMeta* pdb, u32 rid, CliSeqPoint* out, u32 max_pts);
// Source file & line for an IL instruction at `rva` (skips 0xFEEFEE hidden points). Thread-safe.
bool cli_line_at(const CliModule* c, Rva rva, const char** file, u32* line);
// Loads external `<stem>.pdb` beside `pe_path` if `c` has no portable PDB yet (copies into `c->arena`, unmaps
// immediately, pre-interns documents). Returns true if an external portable PDB was newly attached.
bool cli_attach_external_pdb(CliModule* c, const char* pe_path);

// Portable PDB local variable name of `slot` in a method at IL offset `off` (any scope when off = 0xFFFFFFFF).
const char* cli_local_name(const CliModule* c, u32 method_rid, u32 slot, u32 off);
// Parameter name by sequence (1-based) of a MethodDef, null when unnamed.
const char* cli_param_name(const CliMeta* m, u32 method_rid, u32 seq);
// Address of a token for operands / xrefs (method code, import slot, field / type slot), RVA_NONE.
Rva cli_token_addr(const CliModule* c, u32 tok);
// Function types of the ReadyToRun bodies (C prototypes from the method signatures) into `t`, keyed by the native
// body addresses in out->funcs (sorted). False when the image has none. cli_types.cpp; used by db/db_types.cpp.
struct TypeTable;
struct DebugTypes;
bool cli_r2r_types(TypeTable* t, const Image* img, DebugTypes* out);

// Generic context of the code of a MethodDef (its type + itself).
inline void cli_gen_ctx(const CliModule* c, u32 method_rid, u32* type_rid) {
    *type_rid = method_rid && method_rid <= cli_rows(&c->meta, CLT_METHODDEF) ? c->method_type[method_rid - 1] : 0;
}
