#pragma once
// Exports (DESIGN.md §6.14): listing text, C header / pseudo-C (hooks for the types and decompiler areas), project
// JSON and BinExport2 (BinDiff). Everything is written into an OutBuf the caller saves or streams.
#include "analysis/analysis.h"
#include "core/vec.h"

// Growable output buffer (text or binary).
struct OutBuf {
    Vec<char> v;
    bool failed;        // out of memory: the content is truncated
};

void out_write(OutBuf* o, const void* data, u32 len);
void out_str(OutBuf* o, const char* s);
void out_printf(OutBuf* o, const char* fmt, ...);
void out_free(OutBuf* o);
// Writes the buffer to `path` (via path.tmp + rename).
bool out_save(const OutBuf* o, const wchar_t* path, char* err, u32 err_cap);

// User comments come from the database (M3) through this callback; null = none.
enum ExportCommentKind : u8 { EC_EOL, EC_PRE, EC_FUNC };
typedef const char* (*CommentFn)(void* user, Rva rva, u8 kind);
// User names come from the database (M3) through these hooks; null hooks (or a null ExportNames) = analysis names.
struct ExportNames {
    const char* (*name_at)(void* user, Rva rva, char* buf, u32 cap);
    const char* (*func_name)(void* user, u32 func, char* buf, u32 cap);
    u32 (*format_insn)(void* user, Rva rva, char* buf, u32 cap);
    void* user;
};
const char* ex_name_at(const ExportNames* n, const Analysis* a, Rva rva, char* buf, u32 cap);
const char* ex_func_name(const ExportNames* n, const Analysis* a, u32 func, char* buf, u32 cap);
u32 ex_format_insn(const ExportNames* n, const Analysis* a, Rva rva, char* buf, u32 cap);

// ---- listing ----

struct ListingOpts {
    Rva from = 0, to = RVA_NONE;    // address range; whole program by default
    bool bytes = true;              // instruction bytes column
    bool xrefs = true;              // "; XREF" lines above functions and labels (first few)
    CommentFn comment = nullptr;
    void* user = nullptr;
    const ExportNames* names = nullptr;
    // `comment` and `names` may be called from several threads at once: pieces of a large range are formatted on
    // jobs. Without callbacks that is always the case.
    bool parallel = false;
};

// Segment headers, function banners, labels, instructions (with analysis names), strings and data bytes
// (identical runs collapsed to "N dup(X)").
bool export_listing(const Analysis* a, const ListingOpts* o, OutBuf* out);

// ---- hooks for other areas ----

// C header of the project types (types area, M6). Writes the declarations; false + err on failure.
typedef bool (*CHeaderFn)(void* user, OutBuf* out, char* err, u32 err_cap);
// Pseudo-C of one function (decompiler, M7).
typedef bool (*PseudoCFn)(void* user, const Analysis* a, u32 func, OutBuf* out, char* err, u32 err_cap);

// Header banner + the hook's declarations. Fails with a message while no provider exists.
bool export_c_header(const Analysis* a, CHeaderFn fn, void* user, OutBuf* out, char* err, u32 err_cap);
// Banner + one block per function (funcs = null: all). Functions the hook fails on get an error comment.
bool export_pseudo_c(const Analysis* a, const u32* funcs, u32 count, PseudoCFn fn, void* user, OutBuf* out,
                     char* err, u32 err_cap, const ExportNames* names = nullptr);

// ---- project JSON ----

struct JsonExportOpts {
    bool segments = true, functions = true, imports = true, exports = true, strings = true, xrefs = true;
    u32 max_strings = 0xFFFFFFFFu;
    u32 top_referenced = 25;        // "most_referenced" list length in the xref summary
    CommentFn comment = nullptr;    // function comments (EC_FUNC) and instruction comments (EC_EOL / EC_PRE)
    void* user = nullptr;
    const ExportNames* names = nullptr;
};

bool export_json(const Analysis* a, const JsonExportOpts* o, OutBuf* out);

// ---- BinExport2 ----

// Writes a BinExport2 protobuf (google/binexport binexport2.proto field numbers): meta, sections, mnemonics,
// expressions / operands, instructions, basic blocks, flow graphs and the call graph (functions + imports).
bool export_binexport(const Analysis* a, OutBuf* out, char* err, u32 err_cap);

// ---- shared helpers ----

struct ExportCallEdge {
    u32 from_func;      // caller function id
    Rva to;             // callee: function start, or the import slot (IAT / GOT) for calls through it
};
// Direct and import calls, sorted by (from_func, to), de-duplicated.
void export_call_edges(const Analysis* a, Vec<ExportCallEdge>* out);
// Import at an IAT slot rva, or null.
const Import* export_import_at(const Image* img, Rva slot);
