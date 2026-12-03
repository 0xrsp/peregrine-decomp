#pragma once
// First-class language presentation for managed and bytecode formats (Java, Dalvik, .NET C#, WebAssembly, Python).
// Provides:
//   - ViewLang / ViewLangInfo: display labels for disassembly / decompiler views, panel titles, search hints
//   - CfDoc: DcTok-colored formatted lines (same token model as DecompOut) for:
//       * Java / Dalvik / .NET class headers (package/namespace, annotations/attributes, modifiers, kind, generics,
//         extends/implements, fields with constant/static initializers, .NET properties/events, enum members, and
//         abstract/native/extern method declarations) and footers
//       * Class-contextual method signature lines (modifiers, constructors, static initializers, destructors, operators,
//         throws clauses) replacing DecompOut line 0 inside a class view
//       * WebAssembly module headers (imports, memories, tables, globals, start) and export prefixes
//       * Python code-object summaries (signature, source file/line, locals, freevars, constants)
//   - Type / RVA navigation helpers and readable short member labels for the Symbols tree.
// Pure core (no ImGui): shared by the GUI (clisting_view, decomp_ui, mg_symtree), CLI and unit tests.
#include "decomp/decomp.h"

struct VmModule;

enum ViewLang : u8 {
    VLANG_NATIVE,       // x86 / x64: Disassembly | C
    VLANG_JAVA,         // JVM (.class / .jar): JVM Bytecode | Java
    VLANG_DALVIK,       // Android Dalvik (.dex / .apk): Dalvik | Java
    VLANG_CSHARP,       // .NET CIL (.dll / .exe): CIL | C#
    VLANG_WASM,         // WebAssembly (.wasm): Wasm | C
    VLANG_PYTHON,       // Python bytecode (.pyc / .pyz): Python Bytecode (disassembly only)
    VLANG_COUNT
};

struct ViewLangInfo {
    u8 lang;
    const char* disasm_name;        // toolbar / menu label for disassembly mode
    const char* decomp_name;        // toolbar / menu label for decompiler mode (null for Python)
    const char* panel_title;        // ImGui title for PANEL_DECOMP (preserves ###Decompiler docking id)
    const char* find_hint;          // Ctrl+F placeholder in decompiled mode
    const char* find_tip;           // Ctrl+F mode toggle tooltip
    bool has_decomp;
    bool has_decomp_panel;          // standalone PANEL_DECOMP tab (false for Java: Listing already has Java view)
    bool has_classes;               // Java, Dalvik, C# (class-structured decompiler view)
    bool has_module_header;         // WebAssembly (module declarations header)
};

u8 view_lang_program(const Program* p);
u8 view_lang_func(const Analysis* a, u32 func);
const ViewLangInfo* view_lang_info(u8 lang);

struct CfLine {
    u32 first_tok, tok_count;       // range in CfDoc.toks (no trailing DTK_NEWLINE)
    Rva rva;                        // address for gutter / click / listing sync, RVA_NONE when none
    u8 indent;                      // extra leading spaces when rendered (0 or 4)
};

struct CfDoc {
    Vec<CfLine> lines;
    Vec<DcTok> toks;
    Vec<char> pool;
};

void cf_doc_reset(CfDoc* d);
void cf_doc_free(CfDoc* d);
// Plain text join of a CfDoc (CLI / tests / copy).
void cf_doc_join(const CfDoc* d, Vec<char>* out);
// Text of a single line into `out` (appends, without newline).
void cf_line_text(const CfDoc* d, u32 line, Vec<char>* out);

// Class header (package/namespace, annotations, declaration, fields, properties/events, abstract/native methods) and
// closing brace for VmType `type_id`. `has_code_methods`: whether code-bearing methods will follow inside the class.
bool cf_class_header(const Analysis* a, u32 type_id, bool has_code_methods, CfDoc* out);
bool cf_class_footer(const Analysis* a, u32 type_id, CfDoc* out);

// True when VmType `type_id` should be skipped in the class view (e.g. empty .NET `<Module>`).
bool cf_skip_type(const Analysis* a, u32 type_id);

// Class-contextual method signature (replaces DecompOut line 0 inside a class): modifiers, return type (omitted for
// constructors), short method / constructor / operator name, parameters taken from `o` (preserving user renames and
// debug names), throws clause. When `o` is null (method not decompiled yet), synthesizes parameters from metadata.
bool cf_method_signature(const Analysis* a, u32 func, const DecompOut* o, CfDoc* out);

// WebAssembly module header (module name, producer, memories, tables, imports, globals) and per-function export prefix.
bool cf_wasm_module_header(const Analysis* a, CfDoc* out);
bool cf_wasm_func_prefix(const Analysis* a, u32 func, CfDoc* out);

// Python code-object summary (for the Decompiler panel when viewing .pyc).
bool cf_python_summary(const Analysis* a, u32 func, CfDoc* out);

// Enclosing VmType of `rva` (by method, class bytes, .NET .meta slot, field data), or VM_NONE.
u32 cf_type_of_rva(const Analysis* a, Rva rva);
// Canonical navigation RVA of a VmType (first method with code, else class base / .meta slot), or RVA_NONE.
Rva cf_type_rva(const Analysis* a, u32 type_id);
// Canonical RVA of a VmField (data / .meta slot / class base), or RVA_NONE.
Rva cf_field_rva(const Analysis* a, u32 field_id);

// Readable short member labels for the Symbols / Java hierarchy trees (e.g. "Point(int, int)", "dot(Point) : int", "x : int").
u32 cf_method_tree_label(const VmModule* m, u32 method_id, char* buf, u32 cap);
u32 cf_field_tree_label(const VmModule* m, u32 field_id, char* buf, u32 cap);
u32 cf_ref_tree_label(const VmModule* m, u32 ref_id, char* buf, u32 cap);
