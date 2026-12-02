// Smoke test of the decompiler-output evaluator (tests/vl_eval.h) on the older fixtures, with truth written by hand
// from their sources (tests/fixtures/managed/sem/smoke_*.truth.txt). The generated semantic fixtures (sem/<lang>/)
// carry truth written by the runtimes themselves (tests/test_sem_*.cpp).
#include "vl_eval.h"
#include "managed_fixtures.h"

TEST(test_vl_eval_smoke, "bytecode semantics: smoke cases on the older JVM / Dalvik / wasm fixtures") {
    char mod[512], truth[512];
    mgfx_path("sem/smoke_fx.truth.txt", truth, sizeof(truth));
    ve_run_truth("jvm app.jar", mgfx_path("java/jars/app.jar", mod, sizeof(mod)), truth);
    ve_run_truth("dalvik fx-api28", mgfx_path("android/dex/fx-api28.dex", mod, sizeof(mod)), truth);
    ve_run_truth("wasm basic", fixture_path("wasm_basic_o2.wasm", mod, sizeof(mod)), mgfx_path("sem/smoke_wasm.truth.txt", truth, sizeof(truth)));
    ve_run_truth("wasm basic -O0", fixture_path("wasm_basic_o0.wasm", mod, sizeof(mod)), truth);
}
