#pragma once
// Locations of the managed / bytecode fixtures (docs/MANAGED.md section 5, tests/fixtures/managed/README.md):
// committed files under <source>/tests/fixtures/managed/, large ones in the uncommitted corpus named by the
// PEREGRINE_CORPUS environment variable (tests skip them with a printed note when it is unset or missing), and the
// ones built by the build (dotnet_*, wasm_*) in the fixture directory (fixture_path, tests/test.h).
#include "core/types.h"

// <source>/tests/fixtures/managed/<rel> ('/' separators are fine).
const char* mgfx_path(const char* rel, char* buf, u32 cap);
// %PEREGRINE_CORPUS%/<rel>, or null when PEREGRINE_CORPUS is not set.
const char* mgfx_corpus_path(const char* rel, char* buf, u32 cap);
// Whole file, malloc'd (free() it); null when missing. *size gets the length.
u8* mgfx_read(const char* path, u64* size);
