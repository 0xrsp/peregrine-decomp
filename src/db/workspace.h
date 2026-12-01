#pragma once
// Several programs of a project at once (DESIGN.md §6.15): imports resolved to exports across programs, callers of an
// export from every program, names and prototypes flowing from a library to its callers. Addresses across programs
// are ProgAddr { program id, rva }; a program id is the program's index in the project.
//
// Programs load lazily: image + database on first use (exports, user names), the analysis only when callers are
// asked for. A front end that already has a program open lends its live tables (ws_attach) so nothing is loaded
// twice. Not thread-safe: the owner serializes access (CLI / MCP: one thread; GUI: the UI thread).
#include "db/db.h"
#include "db/project.h"

constexpr u32 WS_NONE = 0xFFFFFFFFu;

struct ProgAddr {
    u32 prog;
    Rva rva;
};

struct WsProgram {
    Program* prog;          // null until loaded
    Analysis* an;           // null until analysed
    Database* db;
    bool owned;             // allocated here (else lent by a front end through ws_attach)
    bool tried;             // a load was attempted (failures aren't retried)
    bool an_tried;
    HashMap exports;        // hash64(export name) -> export index, built on first lookup
    bool exports_ok;
    char err[200];          // why loading failed
};

enum XLinkKind : u8 { XL_NAME, XL_ORDINAL, XL_FORWARDED /* through an export forwarder */ };

struct XLink {              // an import slot of `from` bound to an export of `to`
    u32 from;
    Rva slot;               // IAT / GOT / stub slot in `from`
    u32 import;             // index into from's image imports
    u32 to;
    Rva target;             // export address in `to`
    u32 export_index;       // index into to's image exports
    u8 kind;                // XLinkKind
};

struct Workspace {
    Project project;
    Vec<WsProgram> progs;   // parallel to project.programs
    Vec<XLink> links;       // sorted by (from, slot)
    Vec<u32> by_target;     // indices into links, sorted by (to, target)
    bool links_ok;
};

bool ws_open(Workspace* ws, const char* project_path, char* err, u32 err_cap);   // loads a .pgproj
bool ws_init(Workspace* ws, const char* project_path);    // empty (implicit or new) project at that path
void ws_free(Workspace* ws);                              // frees the programs it owns (not lent ones)
// Adds a program to the project (not saved: project_save(&ws->project) for that). Returns its id; an already
// listed file returns the existing id.
u32 ws_add(Workspace* ws, const char* path, const char* member);
// Adds the dependencies of `id` found next to it (see project_add_dependencies). Returns how many were added.
u32 ws_add_dependencies(Workspace* ws, u32 id, u32 max);
inline u32 ws_count(const Workspace* ws) { return ws->progs.count; }
const char* ws_name(const Workspace* ws, u32 id);
void ws_paths(const Workspace* ws, u32 id, char* bin, u32 bin_cap, char* db, u32 db_cap);
u32 ws_find(const Workspace* ws, const char* key);                        // name, path or index
u32 ws_find_file(const Workspace* ws, const char* path, const char* member);   // by file (full path compare)

// Lends a front end's live program / analysis / database for `id` (call again after every new analysis
// generation); ws_detach before freeing them. Lent tables are never freed or saved by the workspace.
void ws_attach(Workspace* ws, u32 id, Program* p, Analysis* a, Database* db);
void ws_detach(Workspace* ws, u32 id);
Program* ws_program(Workspace* ws, u32 id);              // loads image + database lazily; null on failure
Database* ws_database(Workspace* ws, u32 id);
const Analysis* ws_analysis(Workspace* ws, u32 id);      // loads and analyses lazily (with the user edits)
// Saves the databases of loaded, owned programs that have unsaved edits. Returns how many were saved.
u32 ws_save_dirty(Workspace* ws, char* err, u32 err_cap);

// ---- libraries ----
// Library names an image depends on: PE imports (incl. delay-load), ELF DT_NEEDED, Mach-O LC_*_DYLIB install names.
u32 image_dependencies(const Image* img, const char** out, u32 max);
// The program providing a library: file name, ELF DT_SONAME or Mach-O install name (case-insensitive leaf match).
u32 ws_find_library(Workspace* ws, const char* lib);
struct WsDep {
    const char* lib;        // as written in the importing image
    u32 prog;               // providing program or WS_NONE
    u32 imports;            // import slots resolved through it
};
u32 ws_dependencies(Workspace* ws, u32 id, WsDep* out, u32 max);

// ---- resolution ----
// Builds the links of every program (loads every image once). Returns them sorted by (from, slot).
const XLink* ws_links(Workspace* ws, u32* count);
const XLink* ws_link_at(Workspace* ws, u32 from, Rva slot);             // link of an import slot, or null
// Links whose target is `t`: returns the count; *first = index into ws->by_target.
u32 ws_links_to(Workspace* ws, ProgAddr t, u32* first);
// "Go to" across programs: an import slot, a thunk jumping through one, or an instruction calling / jumping through
// one (in program `prog` at `rva`) -> the export it resolves to. False when nothing resolves.
bool ws_resolve(Workspace* ws, u32 prog, Rva rva, ProgAddr* out);
// Import of `prog` by name ("name", "lib!name", "#7" / "lib!#7") or slot VA text; WS_NONE if not found.
u32 ws_find_import(Workspace* ws, u32 prog, const char* text);

struct ProgCaller {
    ProgAddr site;          // instruction (or data) referencing the slot or a thunk of it
    Rva func;               // function containing the site (RVA_NONE if none)
    Rva slot;               // the import slot in site.prog
    u8 kind;                // XrefKind
    bool via_thunk;
};
// References to an exported address from the other programs of the workspace (through their import slots and
// j_ thunks). Analyses the importing programs. Returns the total; writes up to `max`.
u32 ws_callers(Workspace* ws, ProgAddr target, ProgCaller* out, u32 max);

// Name of an export as the library's user sees it: user name in the library's database, else the export name.
const char* ws_export_name(Workspace* ws, ProgAddr target, char* buf, u32 cap);
const char* ws_export_proto(Workspace* ws, ProgAddr target);    // the library's prototype for it, or null
// Installs the library -> caller flow on program `id`'s database: db_name_at / db_proto_at of its import slots show
// the user name / prototype the library's database gives the export.
void ws_install_hooks(Workspace* ws, u32 id, Database* db);
