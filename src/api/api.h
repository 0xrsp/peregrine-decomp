#pragma once
// Command table (DESIGN.md §9): every operation is one function + one CmdDesc row. CLI subcommands, MCP tools
// (with their JSON Schema) and the GUI command palette are all generated from the registered rows.
//
// Adding a command (any .cpp under src/, no other file to edit):
//     static const ArgDesc s_args[] = { { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Address or name" } };
//     static bool cmd_frob(CmdCtx* ctx, const CmdArgs* args, CmdOut* out) { ... }
//     static const CmdDesc s_frob = { "frob_thing", "frob", "One-line help", CG_CODE, CMD_ARGS(s_args), 0, cmd_frob };
//     CMD_REGISTER(s_frob);
// Output goes through CmdOut: the out_* field writers render text (CLI, MCP default) and JSON (--json) from one code
// path; list commands page with Pager (cursor / limit, size cap).
#include "analysis/names.h"
#include "zc/json.h"
#include "db/db.h"
#include "db/project.h"
#include "db/workspace.h"

// ---- arguments ----

enum ArgType : u8 {
    ARG_ADDR,       // hex VA (0x optional) or a name; resolved with arg_addr
    ARG_STRING,
    ARG_U32,        // decimal or 0x hex
    ARG_BOOL,       // CLI: a flag (--func); MCP: boolean
};

enum ArgFlags : u8 {
    ARGF_REQUIRED = 1,
    ARGF_POSITIONAL = 2,    // CLI: may be given without --name, in table order
    ARGF_REST = 4,          // CLI: a positional ARG_STRING that takes all following positional words (arg_list)
};

struct ArgDesc {
    const char* name;       // MCP property / CLI --name ('_' and '-' are interchangeable)
    u8 type;                // ArgType
    u8 flags;               // ArgFlags
    const char* help;
    const char* alias;      // optional extra CLI spelling (--at for disasm's address)
};

constexpr u32 MAX_ARGS = 16;

struct ArgVal {
    bool set;
    u64 num;                // ARG_U32 / ARG_BOOL
    const char* str;        // ARG_ADDR / ARG_STRING (owned by the caller of the parser)
    char** list;            // ARGF_REST from argv: `count` words starting with str
    u32 count;
};

struct CmdDesc;
struct CmdArgs {
    const CmdDesc* cmd;
    ArgVal v[MAX_ARGS];
};

// ---- output ----

struct CmdOut {
    Vec<char> buf;          // text, or the JSON document
    JsonWriter jw;
    bool json;
    u32 cap;                // soft size cap in bytes (0 = none): pagers stop when it is reached
    bool error;
    char err[512];
};

void out_init(CmdOut* o, bool json, u32 cap);
void out_free(CmdOut* o);
void out_finish(CmdOut* o);                             // closes the JSON document (cmd_invoke calls it)
bool out_error(CmdOut* o, const char* fmt, ...);        // records an error message; returns false
void out_text(CmdOut* o, const char* fmt, ...);         // text mode only (labels, separators, newlines)
// Fields: in text mode the value is printed with printf-style width (negative = left-aligned); in JSON mode they
// are "key": value members of the current object.
void out_str(CmdOut* o, const char* key, const char* s, int width = 0);
void out_u64(CmdOut* o, const char* key, u64 v, int width = 0);
void out_hex(CmdOut* o, const char* key, u64 va);       // text: %016llX; JSON: "0x..." string
void out_bool(CmdOut* o, const char* key, bool v);      // JSON only
void out_json_str(CmdOut* o, const char* key, const char* s);   // JSON only
void out_json_u64(CmdOut* o, const char* key, u64 v);           // JSON only
void out_list_begin(CmdOut* o, const char* key);        // JSON: "key": [
void out_list_end(CmdOut* o);
void out_obj_begin(CmdOut* o, const char* key);         // JSON: "key": { (key null inside a list)
void out_obj_end(CmdOut* o);
inline bool out_full(const CmdOut* o) { return o->cap && o->buf.count >= o->cap; }

// ---- context ----

enum CmdGroup : u8 { CG_PROGRAM, CG_LISTS, CG_CODE, CG_EDIT, CG_DATABASE, CG_PROJECT, CG_COUNT };

struct CmdUi;               // api/ui_hooks.h

struct CmdCtx {
    Program* prog;          // null while nothing is open
    Analysis* an;
    Database* db;
    u8 source;              // OpSource of edits made through this context
    u32 default_limit;      // list paging when no limit is given (0 = everything)
    u32 out_cap;            // CmdOut size cap (0 = none)
    bool deterministic;     // no timings / dates in outputs (golden tests)
    char db_path[1024];     // where `save` writes (UTF-8)
    // Re-analysis after function / define edits (db->analysis_dirty). Null: ctx_reanalyze (synchronous).
    // The GUI hooks this to restart its worker.
    bool (*reanalyze)(CmdCtx* ctx);
    void* user;             // front end data
    // Name index for list_names, rebuilt when the analysis or the user names change.
    NameIndex names;
    const Analysis* names_an;
    u32 names_version;
    bool names_ok;
    // Storage when the context owns the program (CLI / MCP: ctx_open).
    bool owned;
    Program own_prog;
    Analysis own_an;
    Database own_db;
    // Project (.pgproj or implicit: the binary + its dependencies next to it): other programs for cross-program
    // navigation. ws_prog = the open program's id in it.
    Workspace* ws;
    u32 ws_prog;
    // How ctx_open loads binaries (CLI --format / --arch / --base / --entry / --member / --no-debug-info, MCP
    // open_binary arguments). Zero = detect everything.
    LoadOptions load;
    char load_member[512];
    char load_pdb[1024];            // --pdb <path>
    char load_metadata[1024];       // --metadata <path> (Unity IL2CPP global-metadata.dat)
    // Library signatures for the analysis (CLI --sigs <file|none>, apply_sigs): extra .pgsig files on top of the
    // bundled sets; no_default_sigs drops the bundled ones.
    char sig_files[8][520];
    u32 sig_file_count;
    bool no_default_sigs;
    // Owned contexts: the UT_PATCH records written into the image (ctx_sync_patches restores / rewrites them).
    Vec<UserRec> patched;
    u32 patch_version;
    // Owned contexts: the memory map edits and the patch history version the image was built with (ctx_sync_image
    // reopens the program and replays them when they change).
    Vec<UserRec> memmap_applied;
    u32 vcs_version;
    // Front-end hooks (api/ui_hooks.h): set only by the GUI, for the commands that read or drive what the user sees
    // (cursor, navigation, tabs). Null in the CLI / MCP stdio server.
    CmdUi* ui;
    // Compiler settings for recompile_function (the GUI points them at its Settings; null / 0 = auto-detect).
    const char* compiler_path;      // explicit compiler executable (UTF-8)
    const char* compiler_dirs;      // extra compiler folders, ';'-separated
    u8 compiler_backend;            // RecompileBackend (export/crecompile.h)
};
// Adds a .pgsig file for the following analyses ("none": no signatures at all). False when the list is full.
bool ctx_add_sigs(CmdCtx* ctx, const char* path);

// Sets one load option by its CLI name ("format", "arch", "base", "entry", "member", "pdb", "no-debug-info", "no-pdb",
// "sigs"; '_' and '-' are interchangeable) for the next ctx_open. False with a message for unknown names / bad values. cmds_formats.cpp.
bool ctx_load_option(CmdCtx* ctx, const char* name, const char* value, char* err, u32 err_cap);
// Format-specific part of `info` (ELF / Mach-O side data, archive member, DWARF / Go): text lines or JSON members.
void info_format_details(CmdCtx* ctx, CmdOut* o);
// NativeAOT / GraalVM native-image part of `info` (cmds_aot.cpp).
void info_aot_details(CmdCtx* ctx, CmdOut* o);
// PDB line(s) of `info`: loaded file and match status (matched / mismatch / not found / disabled / none). cmds_pdb.cpp.
void info_pdb_status(CmdCtx* ctx, CmdOut* o);
// Takes the load options out of a CLI argv (in place); returns the remaining count, or -1 with a message.
int ctx_take_load_options(CmdCtx* ctx, int argc, char** argv, char* err, u32 err_cap);

void ctx_init(CmdCtx* ctx, u8 source);
// Opens a binary, a .pgdb (its input binary + the database) or a .pgproj (`program` picks one: name / path / index,
// null = the first). With use_db the database next to the binary (<file>.pgdb) is loaded when it exists.
bool ctx_open(CmdCtx* ctx, const char* path, const char* program, bool use_db, char* err, u32 err_cap);
void ctx_close(CmdCtx* ctx);
void ctx_free(CmdCtx* ctx);
bool ctx_reanalyze(CmdCtx* ctx);                        // owned contexts: analysis_run with the user edits
// Drops the process-wide caches built for an analysis that is about to be freed (the decompile commands'
// interprocedural type cache): the next analysis may live at the same address (cmds_decomp.cpp).
void decomp_cmd_forget(const Analysis* a);
void* decomp_cmd_detach(const Analysis* a);             // detaches without freeing (caller frees via decomp_cmd_free_detached)
void decomp_cmd_free_detached(void* detached);
// Attaches a project to the open program (CLI --project, MCP open_binary { project }): the program joins it (in
// memory) if it isn't listed. Replaces an implicit workspace.
bool ctx_attach_project(CmdCtx* ctx, const char* project_path, char* err, u32 err_cap);
// The context's workspace; with `create`, an implicit one (the open program + its dependencies found next to it,
// not saved) when no project is attached. Null without an open program.
Workspace* ctx_workspace(CmdCtx* ctx, bool create);
// Owned contexts: after patch edits (or their undo / redo) writes the database's patched bytes into the image and
// re-runs the analysis. Returns true when the image changed. cmd_invoke calls it after every command.
bool ctx_sync_patches(CmdCtx* ctx);
// Owned contexts: after memory map edits or patch history (db->vcs) changes, or their undo / redo, reopens the program
// and replays every image edit (db_apply_image_edits); otherwise ctx_sync_patches. Returns true when the image changed
// (the caller re-runs the analysis). cmd_invoke calls it after every command.
bool ctx_sync_image(CmdCtx* ctx);
NameIndex* ctx_names(CmdCtx* ctx);

// ---- commands ----

typedef bool (*CmdFn)(CmdCtx* ctx, const CmdArgs* args, CmdOut* out);

enum CmdFlags : u32 {
    CMD_MUTATES = 1,        // edits the database (undoable unless the help says otherwise); MCP readOnlyHint = false
    CMD_NO_PROGRAM = 2,     // runs without an open program (open_binary, project files); CLI takes no <file>
    CMD_SLOW = 4,
    CMD_CLI_HIDDEN = 8,     // not a CLI subcommand (MCP / GUI only)
    CMD_MCP_HIDDEN = 16,    // not an MCP tool
    CMD_PAGED = 32,         // has cursor / limit arguments (PAGING_ARGS)
    CMD_WRITES = 64,        // writes files or switches the open program (save, open, projects): not read-only
};

struct CmdDesc {
    const char* name;       // MCP tool name ("list_functions")
    const char* cli;        // CLI subcommand ("funcs"); null = same as name
    const char* help;
    u8 group;               // CmdGroup: ordering in help / tools/list / palette
    const ArgDesc* args;
    u32 arg_count;
    u32 flags;              // CmdFlags
    CmdFn fn;
};
#define CMD_ARGS(a) a, (u32)ARRAY_COUNT(a)
#define CMD_NO_ARGS nullptr, 0u
#define PAGING_ARGS                                                                                       \
    { "cursor", ARG_U32, 0, "Index of the first item to return (from next_cursor of a previous call)" }, \
    { "limit", ARG_U32, 0, "Maximum number of items to return" }

struct CmdReg {
    const CmdDesc* desc;
    CmdReg* next;
};
void cmd_register(CmdReg* r);
struct CmdAutoReg {
    CmdAutoReg(CmdReg* r) { cmd_register(r); }
};
// Registers a row at static-init time. peregrine_core is linked with /WHOLEARCHIVE (cmake/api.cmake) so rows in
// otherwise unreferenced object files are kept.
#define CMD_REGISTER(desc)                                   \
    static CmdReg desc##_reg = { &desc, nullptr };           \
    static CmdAutoReg desc##_auto(&desc##_reg)

u32 cmd_count();
const CmdDesc* cmd_at(u32 i);                           // sorted by group, then CLI name
const CmdDesc* cmd_find(const char* name);              // MCP name or CLI name
const char* cmd_cli_name(const CmdDesc* c);
const char* cmd_group_name(u8 group);

// Argument parsing. Strings in `args` point into argv / the JSON document, which must outlive the call.
bool cmd_parse_argv(const CmdDesc* c, int argc, char** argv, CmdArgs* args, char* err, u32 err_cap);
bool cmd_parse_json(const CmdDesc* c, const JsonDoc* d, u32 obj, CmdArgs* args, char* err, u32 err_cap);
// Runs a command: checks required arguments and the open program, calls it, re-runs the analysis after function /
// define edits, closes the output. False on error (message in out->err).
bool cmd_invoke(CmdCtx* ctx, const CmdDesc* c, const CmdArgs* args, CmdOut* out);
// Parses and runs one CLI-style line ("rename 0x140001000 main --json"); the GUI palette and scripts use it.
bool cmd_run_line(CmdCtx* ctx, const char* line, CmdOut* out);
// Usage line of a command ("disasm <address> [--count N] [--func]").
void cmd_usage(const CmdDesc* c, Vec<char>* out);

// Argument accessors (by name).
bool arg_has(const CmdArgs* a, const char* name);
const char* arg_str(const CmdArgs* a, const char* name, const char* def = nullptr);
u32 arg_u32(const CmdArgs* a, const char* name, u32 def);
bool arg_bool(const CmdArgs* a, const char* name);
// Words of a string argument: the argv words of an ARGF_REST argument as they are (paths may contain spaces), or
// one string (MCP / --name=value) split at whitespace. Calls fn(word, len) for each; returns the number of words.
u32 arg_words(const CmdArgs* a, const char* name, void (*fn)(void* user, const char* word, u32 len), void* user);
// Resolves an address argument (VA or name) to an RVA; writes the error and returns false if it doesn't resolve.
bool arg_addr(CmdCtx* ctx, const CmdArgs* a, const char* name, Rva* out_rva, CmdOut* o);

// ---- paging ----

struct Pager {
    u32 cursor;             // first item to output
    u32 limit;              // max items (0 = no limit)
    u32 index;              // items seen so far (matching the filter)
    u32 shown;
    bool more;              // stopped early: next_cursor = first item not shown
    u32 next;
};
void pager_init(Pager* pg, CmdCtx* ctx, const CmdArgs* args);
bool pager_take(Pager* pg, const CmdOut* o);            // call per matching item: true = output it
// Text: "shown of total <what>" plus a "more: --cursor N" hint; JSON: total / shown / next_cursor members.
void pager_end(Pager* pg, CmdOut* o, const char* what, const char* extra = nullptr);

// ---- helpers for command implementations ----

inline u64 ctx_va(const CmdCtx* ctx, Rva rva) { return program_va(ctx->prog, rva); }
bool text_matches(const char* text, const char* filter);   // case-insensitive substring; null filter matches
