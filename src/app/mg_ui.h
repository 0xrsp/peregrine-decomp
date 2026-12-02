#pragma once
// GUI of the managed / bytecode / packaged formats (docs/MANAGED.md §2.7): the Members tree (nested containers,
// extract, open a member as a program), the Manifest panel (MfDoc tree of the manifest providers), the Metadata panel
// (generic sortable / filterable table view over the table providers' column descriptors) and the Types category of
// the symbol tree (namespaces / packages -> types -> methods of a bytecode module). Everything is generic over
// fmt/ct.h, fmt/mf.h and fmt/vm/module.h: a format that registers providers lights these panels up without GUI code.
#include "core/types.h"

struct MfDoc;
struct Session;

// ---- panels (members_view.cpp, manifest_view.cpp, metadata_view.cpp) ----
void mg_manifest_view_draw();
void mg_metadata_view_draw();
// The manifest of a session's program (built once per analysis generation; shared by the Manifest panel and the
// Summary). Null while nothing is loaded / analysed.
const MfDoc* mg_manifest_doc(Session* s);
// Summary panel: the manifest's sections with their first values (a few lines per section).
void mg_summary_manifest(Session* s);

// Keys from the hotkey table while a Members / Manifest / Metadata panel has the focus (selection, expand / collapse,
// open, copy, filter). True when the command belongs to the panel (also when it did nothing there).
bool mg_ui_command(u8 panel, u8 cmd);
bool mg_ui_panel(u8 panel);                // a panel mg_ui_command serves

// File dialogs of the Members panel (FD_EXTRACT_MEMBER / FD_EXTRACT_ALL): initial file name and the result.
void mg_members_dialog_initial(u8 kind, wchar_t* path, u32 cap);
void mg_members_file_chosen(u8 kind, const wchar_t* path);
// Dev scripts / tests: selects the member with this path (expanding the levels above it); false when not found.
bool mg_members_reveal(const char* member_path);

// ---- symbol tree (mg_symtree.cpp): the Types category for bytecode modules ----
// Draws "Types (N)" (namespaces -> types -> methods) inside the Symbols tree when the program has module tables.
void mg_symtree_types_draw(const Session* s, const char* filter);

// Dev: one state line ("members: ... manifest: ... metadata: ...") for --state-out.
const char* mg_ui_state();
// Dev scripts: shows the Metadata table with this name ("provider.table" or the table name); false when none.
bool mg_metadata_select(const char* name);

// ---- shared by the mg_* files ----
u64 mg_prog_key(const Session* s);         // changes whenever the session's program is (re)loaded
bool mg_members_command(u8 cmd);
bool mg_manifest_command(u8 cmd);
bool mg_metadata_command(u8 cmd);
const char* mg_members_state(char* buf, u32 cap);
const char* mg_manifest_state(char* buf, u32 cap);
const char* mg_metadata_state(char* buf, u32 cap);
