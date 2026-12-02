// Semantic fixtures, Dalvik (tests/vl_eval.h, tools/managed_fixtures/gen_sem_java.ps1): d8 --debug / --release at
// min-api 21 / 26 / 34 and R8 of the javac 21 classes, run decompiled against the truth the JDKs wrote.
#include "vl_eval.h"
#include "managed_fixtures.h"

namespace {
void sem_run_dex(const char* dex) {
    char mod[512], truth[512];
    mgfx_path(dex, mod, sizeof(mod));
    ve_run_truth(dex, mod, mgfx_path("sem/java/truth-base.txt", truth, sizeof(truth)));
    ve_run_truth(dex, mod, mgfx_path("sem/java/truth-j17.txt", truth, sizeof(truth)));
    ve_run_truth(dex, mod, mgfx_path("sem/java/truth-j21.txt", truth, sizeof(truth)));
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
