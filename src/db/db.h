#pragma once
// Program database: the user's work on one program (DESIGN.md §6.2, §6.3). User tables are never touched by
// re-analysis; the effective view is the user overlay over the auto-analysis (db_name_at, db_comment_at, ...).
// Every edit is an Op in an undo log with its source (GUI / CLI / agent), so agent edits are reviewable and
// undoable. Not thread-safe: the owner serializes access (the GUI runs MCP commands on its UI thread).
#include "analysis/analysis.h"
#include "zc/crypto.h"
#include "zc/strpool.h"
#include "zc/vec.h"
#include "db/patch_vcs.h"

enum UserTableId : u8 { UT_NAME, UT_COMMENT, UT_BOOKMARK, UT_TAG, UT_FUNC, UT_DEFINE, UT_PROTO, UT_PATCH, UT_MEMMAP,
                        UT_TYPE, UT_DATATYPE, UT_EQUATE, UT_VARNAME, UT_STACKVAR, UT_INLINE, UT_COUNT };
enum CommentKind : u8 { CMT_EOL, CMT_PRE, CMT_FUNC, CMT_DECOMP, CMT_KIND_COUNT };
enum OpSource : u8 { SRC_GUI, SRC_CLI, SRC_AGENT, SRC_COUNT };
enum UserFuncOp : u8 { UF_CREATE = 1, UF_DELETE = 2 };
enum InlineChoice : u8 { INLC_ON = 1, INLC_OFF = 2 };      // UT_INLINE v0 (decomp.h DecompInlineFn answers)
enum DefineKind : u8 { DEF_CODE, DEF_DATA, DEF_STRING, DEF_UNDEFINE, DEF_KIND_COUNT };

// One record shape for every user table, sorted by (rva, sub). Meaning per table:
//   UT_NAME      sub 0                  v0 name
//   UT_COMMENT   sub CommentKind        v0 text
//   UT_BOOKMARK  sub 0                  v0 description (may be 0)
//   UT_TAG       sub tag (interned)     -
//   UT_FUNC      sub 0                  v0 UserFuncOp, v1 end (RVA_NONE: by flow)
//   UT_DEFINE    sub 0                  v0 DefineKind | element size << 8, v1 size in bytes
//   UT_PROTO     sub 0                  v0 prototype: C declaration or function type text (db/db_types.h)
//   UT_PATCH     sub 0                  v0 patched byte, v1 original byte (one record per patched byte)
//   UT_MEMMAP    rva = sequence number  v0 edit text ("add <va> <size> <flags> <name>", "rebase <base>", ...)
//   UT_TYPE      rva = sequence number  v0 C type definitions (declarations / a header's text), parsed in order;
//                                       v1 the header's path (relative #includes) or 0
//   UT_DATATYPE  sub 0                  v0 type text applied to the data at rva, v1 its size in bytes
//   UT_EQUATE    sub operand index      v0 enum (or constant) name chosen for an instruction operand
//   UT_VARNAME   rva = function start, sub = decompiler variable key (string), v0 the user name of the variable
//   UT_STACKVAR  rva function start, sub frame offset (i32, entry-sp relative)
//                                       v0 variable name (may be 0), v1 C type text (may be 0)
//   UT_INLINE    rva call instruction (sub 0) or function start (sub 1)
//                                       v0 InlineChoice: decompiler inlining of that call / of every call to it
// Strings are StrPool offsets.
struct UserRec {
    Rva rva;
    u32 sub;
    u32 v0, v1;
};

enum DbOpFlags : u8 { OP_HAD_OLD = 1, OP_HAS_NEW = 2 };

struct Op {                 // 40 bytes, saved as is
    u64 time;               // FILETIME (UTC)
    u32 group;              // ops of one edit share a group and undo together
    Rva rva;
    u32 sub;
    u32 old_v0, old_v1;
    u32 new_v0, new_v1;
    u8 table;               // UserTableId
    u8 source;              // OpSource
    u8 flags;               // DbOpFlags
    u8 pad;
};
static_assert(sizeof(Op) == 40, "Op is a file format record");

struct Database {
    StrPool pool;
    Vec<UserRec> tables[UT_COUNT];
    Vec<Op> ops;
    u32 undo_pos;           // ops[0 .. undo_pos) are applied; the rest can be redone
    u32 next_group;
    u32 version;            // bumped on every change (views cache on it)
    bool dirty;             // changed since load / save
    bool analysis_dirty;    // functions / defines changed: re-run the analysis with db_analysis_options
    bool name_map_ok;
    HashMap name_map;       // hash64(user name) -> rva
    // Identity of the input binary (set by db_bind / db_load)
    u8 input_sha256[32];
    u64 input_size;
    char input_path[1024];  // UTF-8
    char warning[256];      // non-fatal problems from db_load (input changed, tables skipped)
    // Address layout the user records are keyed to (ImageLayout << 16 | layout_version, docs/MANAGED.md §2.3): 0 for
    // real images; bytecode flat / bundle images are placed by our code, so a layout change must be noticed.
    u32 layout_stamp;
    u32 types_version;      // bumped when UT_TYPE / UT_PROTO change (the type table is rebuilt from them)
    struct DbTypes* types;  // type table, libraries and caches of the program (db/db_types.cpp), null until used
    // Names / prototypes from other programs of a project (db/workspace.h ws_install_hooks), consulted for addresses
    // without a user name here (import slots). Kept across db_load.
    const char* (*xname)(void* user, u32 prog, Rva rva, char* buf, u32 cap);
    const char* (*xproto)(void* user, u32 prog, Rva rva);
    bool (*xtable)(void* user, u32 prog, Rva target, u32 off, char* name, u32 cap);     // db_decomp_table
    void* xuser;
    u32 xprog;
    u32 xcount;             // programs in that project when the hooks were installed (decompiler caches key on it)
    // The analysis generation db_save caches next to the .pgdb (<file>.pgcache, db/an_cache.h), null = none. Set by the owner after every
    // analysis (db_set_analysis) and cleared before that generation is freed. Kept across db_load.
    const Analysis* cache_an;
    u8 types_key[32];       // an_cache_types_key of the bound program: stamps the cached type tables in the .pgdb
    PatchVcs vcs;           // structured patch history + grown .pgpatch state (db/patch_vcs.h)
};

// db_types.cpp: binds the program whose debug info / ABI the type table uses; frees the type state.
void db_types_bind(Database* db, const Program* p);
void db_types_free(Database* db);

bool db_init(Database* db);
inline u32 db_layout_stamp(const Image* img) { return img->layout == LAYOUT_REAL ? 0 : (u32)img->layout << 16 | img->layout_version; }
void db_free(Database* db);
// Records the input's path, size and SHA-256 (for .pgdb identity checks).
void db_bind(Database* db, const Program* p);

const char* table_name(u8 table);
const char* comment_kind_name(u8 kind);
const char* source_name(u8 source);
const char* define_kind_name(u8 kind);
bool comment_kind_parse(const char* s, u8* kind);
bool define_kind_parse(const char* s, u8* kind);

// ---- raw table access ----
u32 db_lower_bound(const Database* db, u8 table, Rva rva, u32 sub = 0);    // first record >= (rva, sub)
const UserRec* db_find(const Database* db, u8 table, Rva rva, u32 sub = 0);
inline const char* db_str(const Database* db, u32 off) { return strpool_get(&db->pool, off); }

// ---- edits: each call is one undo step. False on invalid input or out of memory ----
bool db_set_name(Database* db, Rva rva, const char* name, u8 src);         // empty / null: remove the user name
bool db_set_comment(Database* db, Rva rva, u8 kind, const char* text, u8 src);   // empty: remove
bool db_set_bookmark(Database* db, Rva rva, const char* text, u8 src);
bool db_remove_bookmark(Database* db, Rva rva, u8 src);
bool db_add_tag(Database* db, Rva rva, const char* tag, u8 src);
bool db_remove_tag(Database* db, Rva rva, const char* tag, u8 src);
bool db_create_function(Database* db, Rva start, Rva end, u8 src);        // end RVA_NONE: by flow
bool db_delete_function(Database* db, Rva start, u8 src);
bool db_define(Database* db, Rva rva, u32 size, u8 kind, u8 elem_size, u8 src);   // replaces overlapping defines
bool db_set_proto(Database* db, Rva func, const char* proto, u8 src);     // empty: remove
// Several edits as one undo step: take a group, then call the *_in variants / db_record with it.
u32 db_begin_edit(Database* db);
// Records and applies one change (no-op changes are not logged). False when out of memory.
bool db_record(Database* db, u32 group, u8 table, Rva rva, u32 sub, bool has, u32 v0, u32 v1, u8 src);
bool db_define_in(Database* db, u32 group, Rva rva, u32 size, u8 kind, u8 elem_size, u8 src);
// Byte patches (one undo step): data[i] goes to rva + i; `orig` are the file's original bytes there. Bytes equal to
// their original drop their record. Front ends write the effective bytes into their image (export/patch.h exports).
bool db_patch_bytes(Database* db, Rva rva, const u8* data, const u8* orig, u32 len, u8 src);
bool db_revert_patch(Database* db, Rva rva, u32 len, u8 src);              // back to the original bytes
// Original byte at rva when it is patched (true), for the caller to tell patched bytes apart.
bool db_patch_original(const Database* db, Rva rva, u8* orig);
// A string-valued record (one undo step); empty text removes it.
bool db_set_record(Database* db, u8 table, Rva rva, u32 sub, const char* text, u8 src);

// ---- image edits (image_edits.cpp) ----
// Memory map edits, replayed in order on every open (hex numbers):
//   add <va> <size> <flags> <name> | file <va> <flags> <name> <path> | split <va> <name|-> | rebase <base> |
//   flags <seg> <flags> | rename <seg> <name> | remove <seg>
bool db_add_memmap_edit(Database* db, const char* spec, u8 src);
bool db_apply_memmap_edit(Image* img, Arena* arena, const char* spec, char* err, u32 err_cap);
// Replays the memory map edits and writes the patched bytes into the program's image (before the analysis).
// Returns how many edits failed (first message in `warn`).
u32 db_apply_image_edits(const Database* db, Program* p, char* warn, u32 warn_cap);

// Name / type of a stack frame slot of the function starting at `func` (one undo step); both empty: remove.
bool db_set_stack_var(Database* db, Rva func, i32 offset, const char* name, const char* type, u8 src);
const UserRec* db_stack_var(const Database* db, Rva func, i32 offset);
// Decompiler inlining of the call at `at` (func false) or of every call to the function starting at `at` (func true):
// INLC_ON / INLC_OFF, 0 removes the choice (one undo step).
bool db_set_inline(Database* db, Rva at, bool func, u8 choice, u8 src);
u8 db_inline_choice(const Database* db, Rva at, bool func);

// Several names in one undo step (symbol-map import); skips invalid names. Returns how many were set.
u32 db_set_names(Database* db, const Rva* rvas, const char* const* names, u32 count, u8 src);
// Several text annotations in one undo step (annotation porting, op-log import). table: UT_NAME, UT_COMMENT
// (sub = CommentKind), UT_PROTO, UT_BOOKMARK. text null removes; empty removes too except for bookmarks (= no
// description). Invalid entries are skipped. Returns how many were applied.
struct TextEdit {
    Rva rva;
    u8 table;
    u8 sub;
    const char* text;
};
u32 db_set_texts(Database* db, const TextEdit* edits, u32 count, u8 src);
// Undo / redo one group. Return the number of ops reverted / reapplied (0: nothing to do).
u32 db_undo(Database* db);
u32 db_redo(Database* db);

// ---- effective view (user overlay over the auto-analysis) ----
const char* db_user_name(const Database* db, Rva rva);                     // null if none
const char* db_name_at(const Database* db, const Analysis* a, Rva rva, char* buf, u32 cap);
const char* db_func_name(const Database* db, const Analysis* a, u32 func, char* buf, u32 cap);
const char* db_comment_at(const Database* db, Rva rva, u8 kind);           // null if none
// Decompiler variable names, keyed by function start + the variable key the decompiler reports (DecompOut.var_keys:
// "p0" parameter, "s-18" stack slot, "r<def rva>" register value; stable with or without debug info).
bool db_set_var_name(Database* db, Rva func, const char* key, const char* name, u8 src);    // empty: remove
const char* db_var_name(const Database* db, Rva func, const char* key);       // null if none
// Prototype of a function (user) or of an import slot (from the library's database through the xproto hook).
const char* db_proto_at(const Database* db, Rva rva);
// Hex VA, user name, or anything an_resolve understands. RVA_NONE if unknown.
Rva db_resolve(Database* db, const Analysis* a, const char* text);
// Instruction text with user names for addresses.
u32 db_format_insn(const Database* db, const Analysis* a, Rva rva, char* buf, u32 cap);

// ---- re-analysis input ----
struct DbAnalysisOpts {
    AnalysisOptions opts;   // points into the vectors below
    Vec<UserFuncHint> funcs;
    Vec<Rva> deleted, code;
    Vec<AnalysisRange> data, strings;
};
void db_analysis_options(const Database* db, DbAnalysisOpts* out);
void db_analysis_options_free(DbAnalysisOpts* o);

// ---- .pgdb files (pgdb.cpp) ----
// Atomic: writes <path>.tmp and renames it over <path>. Paths are UTF-8.
bool db_save(Database* db, const char* path, char* err, u32 err_cap);
// Replaces db's contents with the file's. `p` (may be null) is checked against the stored input hash; a mismatch
// loads anyway with a warning in db->warning.
bool db_load(Database* db, const Program* p, const char* path, char* err, u32 err_cap);
// The analysis to cache on the next save (an Analysis with input_key set, i.e. from analysis_run_cached), or null.
inline void db_set_analysis(Database* db, const Analysis* a) { db->cache_an = a; }
// Reads only the input path stored in a .pgdb (to open the binary first).
bool db_peek_input(const char* path, char* input, u32 cap);
// Database path next to an input file: "<input>.pgdb". Where it really is: store_db_path (db/store.h).
void db_default_path(const char* input, char* out, u32 cap);
// Database path of a container member: "<input>#<member>.pgdb" (path characters in the member replaced by '_'),
// or db_default_path when `member` is null / empty. Used by the CLI, projects and the GUI alike.
void db_member_path(const char* input, const char* member, char* out, u32 cap);
inline bool sha256(const u8* data, u64 size, u8 out[32]) { return bcr_sha256(data, size, out); }
