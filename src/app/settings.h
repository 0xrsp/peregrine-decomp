#pragma once
// GUI settings in one ini file together with ImGui's own window / docking layout: a custom ImGui settings handler
// adds [Peregrine][Settings] (theme, view options, main window placement) and [Peregrine][Recent] (recent files).
// File: peregrine.ini next to the exe when that file exists (portable), else %APPDATA%\peregrine\peregrine.ini.
// Dev runs (--keys) use no file unless --ini <path> is given, so tests never touch the user's settings.
#include "core/types.h"

constexpr u32 RECENT_MAX = 10;
// Bumped when a layout saved by an older build must be repaired (panels it left floating / scattered get re-docked once).
constexpr u32 LAYOUT_VERSION = 4;

struct Settings {
    char theme[32];             // theme id ("system", "dark", ...)
    bool show_bytes;            // opcode bytes column in the listing
    bool region_colors;         // listing row backgrounds by region (function, padding, data, ...)
    bool listing_c;             // listings open as C (the C mode, Ctrl+F5), else as disassembly
    bool central_store;         // databases / caches in the user folders, not next to the binary (db/store.h)
    f32 zoom;
    bool has_placement;         // main window: normal rect (workspace coordinates) + maximized
    i32 x, y, w, h;
    bool maximized;
    bool layout_saved;          // the ini held a layout: don't build the default one
    u32 layout_version;         // LAYOUT_VERSION of the saved layout (older: floating panels are docked once)
    u32 listings;               // bit i: listing instance i open
    u64 closed_panels;          // bit p: panel p (Panel enum, below PANEL_LISTING) closed with its tab's x
    char recent[RECENT_MAX][1024];     // UTF-8 paths, most recent first
    u32 recent_count;
    // Decompiler output (decomp.h DecompOptions; the Options menu of the Decompiler panel and the C listing)
    u32 dc_fold_off;            // DecompFold bits turned off
    u8 dc_decls;                // DecompDecls
    u8 dc_inline;               // DecompInlineMode
    bool find_c, find_case;     // find bar toggles: C code, match case
    u32 ram_limit_gb;           // global RAM budget in GiB (RAM_LIMIT_MIN_GB..RAM_LIMIT_MAX_GB)
    bool unload_distant;        // unload decompiled functions outside near listing views to stay at RAM limit
    u8 compiler_backend;        // RecompileBackend (export/crecompile.h): 0 = RECOMP_AUTO
    char compiler_path[512];    // optional custom compiler executable path (UTF-8)
    char compiler_dirs[2048];   // extra compiler folders, ';'-separated (UTF-8), searched before PATH
    bool check_updates;         // check GitHub releases on GUI startup (opt-out)
    char skip_tag[64];          // release tag skipped by the user (e.g. "v0.5.0")
};
extern Settings g_settings;

// After ImGui::CreateContext: registers the handler and loads the file. `path` overrides the location (dev);
// `disabled` = no file at all. Sets io.IniFilename so ImGui saves layout + settings (periodically and on exit).
void settings_init(const wchar_t* path, bool disabled);
const char* settings_path();                // UTF-8, empty when disabled
void settings_add_recent(const char* path8);
void settings_remove_recent(const char* path8);
void settings_clear_recent();
void settings_reset_defaults();             // reset user preferences without wiping placement, layout, or recent files
void settings_dirty();                      // something in g_settings changed: save soon
void settings_add_compiler_dir(const char* dir8);   // appends a compiler search folder (skips duplicates)
void settings_save();                       // write now (on exit, before ImGui shuts down)
