#pragma once
// Where databases and analysis caches live (DESIGN.md §6.3). Central (the default of the GUI and the CLI): databases in
// %LOCALAPPDATA%\peregrine\db, caches (only a speed-up, safe to lose) in %TEMP%\peregrine, named
// "<file name>-<hash of the full path>", so nothing is written next to the binaries. Otherwise both sit next to the
// binary. Until store_init is called (tests, scripted GUI runs) everything stays next to the binary.
// Environment PEREGRINE_DATA_DIR replaces both folders (its db\ and cache\).
#include "core/types.h"

void store_init(bool central);
void store_reset();                         // back to "next to the binary" only (tests)
void store_set_central(bool on);            // new databases and caches from now on; open files keep their path

// The database of `input` (a container member when `member` is set): an existing one next to the binary, else an
// existing central one, else where the option puts a new one. So switching the option never hides saved work.
void store_db_path(const char* input, const char* member, char* out, u32 cap);
// Central cache file of a database; false when caches belong next to it.
bool store_cache_path(const char* pgdb_path, char* out, u32 cap);
// Creates the central folder `path` is in (nothing for other paths). Called before writing.
void store_make_dir(const wchar_t* path);
bool store_file_exists(const char* path8);

// peregrine.ini (shared by the GUI and the CLI): next to the exe when it exists there, else %APPDATA%\peregrine.
// Empty when there is no such folder.
void store_ini_path(wchar_t* out, u32 cap);
// The CentralStore setting in peregrine.ini, true when missing.
bool store_ini_central();
