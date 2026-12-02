// Semantic fixtures, JVM (tests/vl_eval.h, tools/managed_fixtures/gen_sem_java.ps1): the com.peregrine.sem functions
// compiled by javac 8 / 17 / 21 / 25 (-g and -g:none) run decompiled against the truth the JDKs wrote.
#include "vl_eval.h"
#include "managed_fixtures.h"

namespace {
void sem_run_jar(const char* jar, int level) {
    char mod[512], truth[512];
    mgfx_path(jar, mod, sizeof(mod));
    ve_run_truth(jar, mod, mgfx_path("sem/java/truth-base.txt", truth, sizeof(truth)));
    if (level >= 17) ve_run_truth(jar, mod, mgfx_path("sem/java/truth-j17.txt", truth, sizeof(truth)));
    if (level >= 21) ve_run_truth(jar, mod, mgfx_path("sem/java/truth-j21.txt", truth, sizeof(truth)));
}
}  // namespace

TEST(test_sem_jvm_8, "bytecode semantics: javac 8 jars (-g, -g:none)") {
    sem_run_jar("sem/java/sem-jdk8.jar", 8);
    sem_run_jar("sem/java/sem-jdk8-g-none.jar", 8);
}

TEST(test_sem_jvm_17, "bytecode semantics: javac 17 jars (-g, -g:none)") {
    sem_run_jar("sem/java/sem-jdk17.jar", 17);
    sem_run_jar("sem/java/sem-jdk17-g-none.jar", 17);
}

TEST(test_sem_jvm_21, "bytecode semantics: javac 21 jars (-g, -g:none)") {
    sem_run_jar("sem/java/sem-jdk21.jar", 21);
    sem_run_jar("sem/java/sem-jdk21-g-none.jar", 21);
}

TEST(test_sem_jvm_25, "bytecode semantics: javac 25 jars (-g, -g:none)") {
    sem_run_jar("sem/java/sem-jdk25.jar", 25);
    sem_run_jar("sem/java/sem-jdk25-g-none.jar", 25);
}
