// libFuzzer harness: format loaders, auto-analysis, and container listing/extraction.
#include "analysis/analysis.h"
#include "analysis/program.h"
#include "arch/x86.h"
#include "core/arena.h"
#include "fmt/container.h"
#include "fmt/ct.h"

namespace {
constexpr u64 FUZZ_BUDGET_CAP = 32 * MiB;
constexpr u64 FUZZ_ARENA_RESERVE = 64 * MiB;
constexpr u64 FUZZ_EXTRACT_CAP = 4 * MiB;
constexpr u32 FUZZ_MAX_LISTS = 8;
constexpr u32 FUZZ_MAX_EXTRACTS = 16;
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const u8* data, size_t size) {
    static const bool s_init = (x86_init(), true);
    (void)s_init;
    if (!data || size == 0) return 0;

    CtBudget budget = {};
    budget.cap = FUZZ_BUDGET_CAP;
    budget.ratio = CT_RATIO_DEFAULT;
    const bool own_budget = ct_budget_begin(&budget);

    char err[256] = {};

    // 1. Load as a program image (PE, ELF, Mach-O, COFF, DEX, JVM, WASM, PYC, bundles, ...) and run auto-analysis.
    Program prog = {};
    if (program_open_buffer(&prog, data, (u64)size, "fuzz", err, (u32)sizeof(err))) {
        Analysis an = {};
        AnalysisOptions aopts = {};
        aopts.no_default_sigs = true;
        if (analysis_run(&prog, &an, nullptr, &aopts)) {
            analysis_free(&an);
        }
        program_close(&prog);
    }

    // 2. List containers (whole-file or embedded payloads) and extract a bounded number of members.
    Arena arena = {};
    if (arena_init(&arena, FUZZ_ARENA_RESERVE)) {
        ContainerList lists[FUZZ_MAX_LISTS] = {};
        const u32 nlists = ct_lists_of(data, (u64)size, &arena, lists, FUZZ_MAX_LISTS);
        for (u32 i = 0; i < nlists && !budget.exceeded; ++i) {
            const u32 limit = lists[i].count < FUZZ_MAX_EXTRACTS ? lists[i].count : FUZZ_MAX_EXTRACTS;
            for (u32 j = 0; j < limit && !budget.exceeded; ++j) {
                if (lists[i].entries[j].flags & CE_DIR) continue;
                const u8* out = nullptr;
                u64 out_size = 0;
                (void)container_extract(&lists[i], j, &arena, FUZZ_EXTRACT_CAP, &out, &out_size, err,
                                        (u32)sizeof(err));
            }
        }
        arena_free(&arena);
    }

    if (own_budget) ct_budget_end(&budget);
    return 0;
}
