// libFuzzer harness: MSF / PDB reader + PDB->Types vs DWARF section extraction / reader + DWARF->Types.
#include "core/arena.h"
#include "dbg/dwarf/dwarf.h"
#include "dbg/dwarf/elf_sections.h"
#include "dbg/pdb/msf.h"
#include "dbg/pdb/pdb.h"
#include "fmt/ct.h"
#include "types/convert.h"
#include "types/types.h"

namespace {
constexpr u64 FUZZ_ARENA_RESERVE = 64 * MiB;
constexpr u64 FUZZ_BUDGET_CAP = 32 * MiB;
constexpr u32 FUZZ_MAX_STREAMS = 16;
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const u8* data, size_t size) {
    if (!data || size < 2) return 0;

    const u8 sel = data[0] & 1u;
    const u8* buf = data + 1;
    const u64 n = (u64)(size - 1);

    if (sel == 0) {
        char err[256] = {};

        Arena arena = {};
        if (arena_init(&arena, FUZZ_ARENA_RESERVE)) {
            Msf msf = {};
            if (msf_open(&msf, buf, n, &arena, err, (u32)sizeof(err))) {
                const u32 limit = msf.stream_count < FUZZ_MAX_STREAMS ? msf.stream_count : FUZZ_MAX_STREAMS;
                for (u32 i = 0; i < limit; ++i) {
                    u32 sz = 0;
                    (void)msf_stream(&msf, i, &arena, &sz);
                }
            }
            arena_free(&arena);
        }

        Pdb pdb = {};
        if (pdb_open_buffer(&pdb, buf, n, PDB_LOAD_ALL, err, (u32)sizeof(err))) {
            TypeTable tt = {};
            types_init(&tt, ABI_WIN64);
            DebugTypes dt = {};
            (void)types_from_pdb(&tt, &pdb, &dt);
            debug_types_free(&dt);
            types_free(&tt);
            pdb_close(&pdb);
        }
    } else {
        CtBudget budget = {};
        budget.cap = FUZZ_BUDGET_CAP;
        budget.ratio = CT_RATIO_DEFAULT;
        const bool own_budget = ct_budget_begin(&budget);

        Arena arena = {};
        if (arena_init(&arena, FUZZ_ARENA_RESERVE)) {
            DwarfSections secs = {};
            if (dwarf_sections_from_file(&secs, buf, n, &arena)) {
                Dwarf dw = {};
                if (dwarf_open(&dw, &secs)) {
                    TypeTable tt = {};
                    types_init(&tt, secs.addr_size == 4 ? ABI_SYSV32 : ABI_SYSV64);
                    DebugTypes dt = {};
                    (void)types_from_dwarf(&tt, &dw, secs.image_base, 0x10000000u, &dt);
                    debug_types_free(&dt);
                    types_free(&tt);
                    dwarf_free(&dw);
                }
            }
            arena_free(&arena);
        }

        if (own_budget) ct_budget_end(&budget);
    }

    return 0;
}
