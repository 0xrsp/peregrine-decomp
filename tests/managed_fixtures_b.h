#pragma once
// Wrapper / container / installer / AOT fixtures generated offline (tools/gen_managed_fixtures_b.ps1,
// gen_managed_fixtures.ps1, gen_aot_fixtures.ps1; tests/fixtures/managed/README_b.md, index_b.tsv, slim.tsv). A
// fixture is named by its path relative to tests/fixtures/managed and to the corpus, e.g.
// "nsis/nsis311u_lzma_solid.exe" or "pyinstaller/pyi6_onefile.exe". Small ones are committed as they are; large ones
// are committed as `<rel>.zst` (whole file or a "slim" copy, tools/slim_fixtures.py) and inflated on first use into
// the fixture directory (build/<preset>/fixtures/mfz/<rel>, shared by the test processes, written atomically); the
// full builds live in %PEREGRINE_CORPUS% under the same relative path.
#include "core/types.h"

// Full path of a fixture: the committed copy, else the inflated `<rel>.zst`, else the corpus copy, else null (after
// printing a one-line skip note naming the fixture, so a test can just `if (!p) return;`).
const char* mfb_fixture_path(const char* rel, char* buf, u32 cap);
// The same without the skip note (optional fixtures).
const char* mfb_fixture_find(const char* rel, char* buf, u32 cap);
// Only the corpus copy (the full build), or null without a note.
const char* mfb_corpus_fixture(const char* rel, char* buf, u32 cap);
// Full path of a committed ground-truth / source file, e.g. "nsis/nsis311u_lzma_solid.files.txt".
const char* mfb_truth_path(const char* rel, char* buf, u32 cap);
