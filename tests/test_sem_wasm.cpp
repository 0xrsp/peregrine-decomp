// Semantic wasm fixtures (docs/MANAGED.md §5): sem_wasm.c built by clang for wasm32 at -O0 .. -O3 / -Os / -Oz / -g /
// -mcpu=mvp / -msimd128 and for wasm64 (tools/managed_fixtures/gen_sem_wasm.ps1, committed); every exported function
// decompiled and its C output executed on the truth file the same source wrote natively.
#include "vl_eval.h"
#include "managed_fixtures.h"
#include <stdio.h>

TEST(test_sem_wasm, "bytecode semantics: wasm (clang -O0..-Oz, mvp, simd, wasm64) vs native truth") {
    static const char* const MODS[] = { "sem_wasm_o0", "sem_wasm_o1", "sem_wasm_o2", "sem_wasm_o3", "sem_wasm_os", "sem_wasm_oz",
                                        "sem_wasm_o2_g", "sem_wasm_o2_mvp", "sem_wasm_o3_simd", "sem_wasm64_o2" };
    char truth[512];
    mgfx_path("sem/wasm/sem_wasm.truth.txt", truth, sizeof(truth));
    for (const char* m : MODS) {
        char rel[128], path[512];
        snprintf(rel, sizeof(rel), "sem/wasm/%s.wasm", m);
        ve_run_truth(m, mgfx_path(rel, path, sizeof(path)), truth);
    }
}
