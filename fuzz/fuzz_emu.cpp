// libFuzzer harness: x86-64 emulator core (emu_run) and target PE dumper (tg_dump_pe).
#include "arch/x86.h"
#include "emu/emu.h"
#include "target/target.h"
#include "target/tg_dump.h"

namespace {
constexpr u64 FUZZ_CODE_VA = 0x10000ull;   // 64 KiB aligned (exercises both PE-image and wrapped dump paths)
constexpr u64 FUZZ_DATA_VA = 0x80000ull;
constexpr u64 FUZZ_STACK_VA = 0x100000ull;
constexpr u64 FUZZ_MAX_CODE = 256 * KiB;
constexpr u64 FUZZ_MEM_LIMIT = 4 * MiB;
constexpr u64 FUZZ_MAX_INSNS = 2048;
constexpr u32 FUZZ_TIME_MS = 20;

u64 emu_tg_read(TgTarget* t, u64 va, void* out, u64 sz) {
    return emu_mem_peek((EmuMem*)t->impl, va, out, sz);
}

const TgOps s_emu_tg_ops = {
    "fuzz_mem",
    emu_tg_read,
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const u8* data, size_t size) {
    static const bool s_init = (x86_init(), true);
    (void)s_init;
    if (!data || size == 0) return 0;

    const u64 code_size = size > FUZZ_MAX_CODE ? FUZZ_MAX_CODE : (u64)size;
    const u64 code_pages = emu_page_up(code_size);

    EmuConfig cfg = {};
    cfg.mem_limit = FUZZ_MEM_LIMIT;
    cfg.max_insns = FUZZ_MAX_INSNS;
    cfg.time_ms = FUZZ_TIME_MS;

    Emu e;
    if (!emu_init(&e, &cfg)) return 0;

    if (emu_mem_map(&e.mem, FUZZ_CODE_VA, code_pages, EMU_PROT_RWX) == EMU_MEM_OK &&
        emu_mem_map(&e.mem, FUZZ_DATA_VA, 0x4000, EMU_PROT_RW) == EMU_MEM_OK &&
        emu_mem_map(&e.mem, FUZZ_STACK_VA, 0x10000, EMU_PROT_RW) == EMU_MEM_OK) {
        (void)emu_mem_poke(&e.mem, FUZZ_CODE_VA, data, code_size);

        // 1. Dump mapped fuzz bytes via tg_dump_pe (exercises both PE32+ header parsing and wrapped shellcode path).
        TgTarget tg = {};
        tg_init(&tg, &s_emu_tg_ops, &e.mem, TG_EMU_FUNC);
        Vec<u8> pe_out = {};
        TgDumpInfo dinfo = {};
        char err[256] = {};
        (void)tg_dump_pe(&tg, FUZZ_CODE_VA, code_size, FUZZ_CODE_VA, &pe_out, &dinfo, err, (u32)sizeof(err));
        vec_free(&pe_out);
        tg_close(&tg);

        // 2. Execute fuzz bytes in the x86-64 emulator under tight instruction / wall-clock / memory budgets.
        e.cpu.rip = FUZZ_CODE_VA;
        e.cpu.gpr[EMU_RSP] = FUZZ_STACK_VA + 0xF000;
        e.cpu.gpr[EMU_RBP] = FUZZ_STACK_VA + 0xF800;
        e.cpu.gpr[EMU_RDI] = FUZZ_DATA_VA;
        e.cpu.gpr[EMU_RSI] = FUZZ_DATA_VA + 0x1000;

        EmuRunOpts ro = {};
        ro.max_insns = FUZZ_MAX_INSNS;
        ro.time_ms = FUZZ_TIME_MS;
        ro.until = EMU_NO_ADDR;
        (void)emu_run(&e, &ro);
    }

    emu_free(&e);
    return 0;
}
