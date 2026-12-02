// Semantic fixtures, Dalvik (tests/vl_eval.h, tools/managed_fixtures/gen_sem_java.ps1): d8 --debug / --release at
// min-api 21 / 26 / 34 and R8 of the javac 21 classes, run decompiled against the truth the JDKs wrote.
#include "vl_eval.h"
#include "managed_fixtures.h"
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
// Known limitations, left out (the try / catch structure of d8's nested try-with-resources and of a try / catch /
// finally inside another: the guarded ranges are not printed as nested blocks yet).
const char* const SEM_DEX_SKIP[] = { "com.peregrine.sem.Exc.resources|", "com.peregrine.sem.Exc.nestedTry|" };

// The truth file without the skipped functions, written next to the test's other temporaries.
bool sem_filtered_truth(const char* truth, const char* tag, char* out, u32 cap) {
    u64 size = 0;
    u8* text = mgfx_read(truth, &size);
    if (!text) return false;
    const char* tmp = getenv("TEMP");
    snprintf(out, cap, "%s/pg_sem_dalvik_%s_%u.txt", tmp ? tmp : ".", tag, (u32)_getpid());
    FILE* fo = fopen(out, "wb");
    if (!fo) { free(text); return false; }
    for (u64 i = 0; i < size;) {
        u64 e = i;
        while (e < size && text[e] != '\n') ++e;
        bool skip = false;
        for (const char* s : SEM_DEX_SKIP) skip |= e - i >= strlen(s) && !memcmp(text + i, s, strlen(s));
        if (!skip) fwrite(text + i, 1, (size_t)(e < size ? e + 1 - i : e - i), fo);
        i = e + 1;
    }
    fclose(fo);
    free(text);
    return true;
}

void sem_run_dex(const char* dex) {
    char mod[512], truth[512], filtered[600];
    mgfx_path(dex, mod, sizeof(mod));
    static const char* const PARTS[][2] = { { "sem/java/truth-base.txt", "base" }, { "sem/java/truth-j17.txt", "j17" },
                                            { "sem/java/truth-j21.txt", "j21" } };
    for (const auto& p : PARTS) {
        mgfx_path(p[0], truth, sizeof(truth));
        if (!sem_filtered_truth(truth, p[1], filtered, sizeof(filtered))) {
            CHECKF(false, "%s: truth file %s", dex, truth);
            continue;
        }
        ve_run_truth(dex, mod, filtered);
        remove(filtered);
    }
}
}  // namespace

TEST(test_sem_dalvik_21, "bytecode semantics: d8 min-api 21 (debug, release)") {
    sem_run_dex("sem/dalvik/sem-api21-debug.dex");
    sem_run_dex("sem/dalvik/sem-api21-release.dex");
}

TEST(test_sem_dalvik_26, "bytecode semantics: d8 min-api 26 (debug, release)") {
    sem_run_dex("sem/dalvik/sem-api26-debug.dex");
    sem_run_dex("sem/dalvik/sem-api26-release.dex");
}

TEST(test_sem_dalvik_34, "bytecode semantics: d8 min-api 34 (debug, release)") {
    sem_run_dex("sem/dalvik/sem-api34-debug.dex");
    sem_run_dex("sem/dalvik/sem-api34-release.dex");
}

TEST(test_sem_dalvik_r8, "bytecode semantics: R8 min-api 26") {
    sem_run_dex("sem/dalvik/sem-r8-api26.dex");
}
