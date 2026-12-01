// Raw / firmware loading (fmt/raw.*, fmt/memmap.*) and x86-16 analysis on the fixtures from tests/fixtures/raw.cmake:
// a flat 32-bit image as binary / Intel HEX / S-records (llvm-nm ground truth), a boot sector and an option ROM.
#include "test.h"
#include "fmt/memmap.h"
#include "fmt/raw.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

u8* test_read_fixture(const char* name, u64* size);     // test_decompress.cpp

namespace {
struct NmSym {
    u64 addr;
    char type;
    char name[64];
};
}  // namespace

// llvm-nm output: "00100040 t emit". Returns the symbol count.
static u32 read_nm(const char* file, NmSym* out, u32 max) {
    u64 n = 0;
    u8* d = test_read_fixture(file, &n);
    if (!d) return 0;
    u32 count = 0;
    char* text = (char*)realloc(d, n + 1);
    text[n] = 0;
    for (char* line = strtok(text, "\r\n"); line && count < max; line = strtok(nullptr, "\r\n")) {
        NmSym s = {};
        if (sscanf(line, "%llx %c %63s", &s.addr, &s.type, s.name) == 3) out[count++] = s;
    }
    free(text);
    return count;
}

static bool open_fixture(Program* p, u8** data, const char* file, const LoadOptions* opts) {
    u64 n = 0;
    *data = test_read_fixture(file, &n);
    if (!*data) return false;
    char err[256];
    if (!program_open_buffer(p, *data, n, file, err, sizeof(err), opts)) {
        printf("  %s: %s\n", file, err);
        free(*data);
        *data = nullptr;
        return false;
    }
    return true;
}

// Every function symbol of the nm list (type t / T) must be a function start of the analysis.
static u32 missing_funcs(const Analysis* a, const NmSym* syms, u32 n, const char* skip = nullptr, u64 bias = 0) {
    u32 missing = 0;
    for (u32 i = 0; i < n; ++i) {
        if (syms[i].type != 't' && syms[i].type != 'T') continue;
        if (skip && strstr(skip, syms[i].name)) continue;
        const Rva r = program_rva(a->prog, syms[i].addr + bias);
        if (r == RVA_NONE || an_func_at(a, r) == NONE) {
            printf("  missing function %s at 0x%llX\n", syms[i].name, (unsigned long long)syms[i].addr);
            ++missing;
        }
    }
    return missing;
}

TEST(test_raw_flat32, "raw flat / hex / srec") {
    NmSym syms[64];
    const u32 nsyms = read_nm("raw32.nm.txt", syms, 64);
    CHECK(nsyms >= 6);
    u64 bin_size = 0;
    u8* bin = test_read_fixture("raw32.bin", &bin_size);
    CHECK(bin != nullptr);
    if (!bin) return;

    // Flat binary: base / arch / entry from the options.
    LoadOptions o = {};
    o.format = FMT_RAW;
    o.arch = ARCH_X86;
    o.has_base = true;
    o.base = 0x100000;
    Program p;
    u8* data = nullptr;
    if (open_fixture(&p, &data, "raw32.bin", &o)) {
        CHECK(p.img.format == FMT_RAW && p.img.arch == ARCH_X86 && p.img.base == 0x100000 && p.img.entry == 0);
        Analysis a;
        CHECK(analysis_run(&p, &a, nullptr));
        CHECK(missing_funcs(&a, syms, nsyms) == 0);
        analysis_free(&a);
        program_close(&p);
        free(data);
    }

    // Intel HEX and S-records: detected by content, same bytes at the same addresses, entry from the start record.
    static const char* const TEXT_FILES[] = { "raw32.hex", "raw32.srec" };
    for (const char* file : TEXT_FILES) {
        LoadOptions h = {};
        h.arch = ARCH_X86;
        if (!open_fixture(&p, &data, file, &h)) { CHECKF(false, "can't open %s", file); continue; }
        CHECKF(p.img.base == 0x100000 && p.img.mem_size >= bin_size && !memcmp(p.img.mem, bin, bin_size), "%s bytes", file);
        CHECKF(p.img.entry == 0, "%s entry", file);
        Analysis a;
        CHECK(analysis_run(&p, &a, nullptr));
        CHECKF(missing_funcs(&a, syms, nsyms) == 0, "%s functions", file);
        analysis_free(&a);
        program_close(&p);
        free(data);
    }
    CHECK(raw_detect(bin, bin_size) == RAW_FLAT);

    // Base-address detection finds the link address from the string pointers.
    BaseCandidate c[8];
    const u32 nc = raw_guess_base(bin, bin_size, ARCH_X86, c, 8);
    CHECKF(nc > 0 && c[0].base == 0x100000, "guessed base 0x%llX (%u candidates)", nc ? (unsigned long long)c[0].base : 0ull, nc);
    CHECK(nc > 0 && c[0].string_hits >= 6);
    free(bin);
}

TEST(test_raw_hex_parse, "intel hex / srec parsing") {
    Arena arena;
    CHECK(arena_init(&arena, 64 * MiB));
    char err[128];
    // Two records with a gap, an extended segment address, a bad checksum, an overlapping later record, a start record.
    const char* hex =
        ":0400000001020304F2\n"
        ":02000004FFFFFD\n"              // extended linear address with a bad checksum (kept, counted)
        ":020000021000EC\n"             // segment 0x1000 -> base 0x10000
        ":0300100011223387\n"
        ":010011009955\n"               // overlaps 0x10011: the later record wins
        ":0400000500001234B1\n"
        ":00000001FF\n";
    RawBlocks rb;
    CHECK(ihex_parse((const u8*)hex, strlen(hex), &arena, &rb, err, sizeof(err)));
    CHECK(rb.count == 2);
    if (rb.count == 2) {
        CHECK(rb.blocks[0].addr == 0 && rb.blocks[0].size == 4 && rb.blocks[0].data[3] == 4);
        CHECK(rb.blocks[1].addr == 0x10010 && rb.blocks[1].size == 3 && rb.blocks[1].data[1] == 0x99);
    }
    CHECK(rb.has_entry && rb.entry == 0x1234);
    CHECK(rb.bad_checksums >= 1);
    const char* srec = "S00600004844521B\nS1070000AABBCCDDEA\nS9030000FC\n";
    CHECK(srec_parse((const u8*)srec, strlen(srec), &arena, &rb, err, sizeof(err)));
    CHECK(rb.count == 1 && rb.blocks[0].size == 4 && rb.blocks[0].data[0] == 0xAA && rb.bad_checksums == 0);
    CHECK(rb.has_entry && rb.entry == 0);
    CHECK(raw_detect((const u8*)hex, strlen(hex)) == RAW_IHEX);
    CHECK(raw_detect((const u8*)srec, strlen(srec)) == RAW_SREC);
    CHECK(!ihex_parse((const u8*)"hello", 5, &arena, &rb, err, sizeof(err)));
    arena_free(&arena);
}

TEST(test_raw_boot16, "x86-16 boot sector") {
    NmSym syms[32];
    const u32 nsyms = read_nm("boot16.nm.txt", syms, 32);
    Program p;
    u8* data = nullptr;
    if (!open_fixture(&p, &data, "boot16.bin", nullptr)) { CHECK(false); return; }
    CHECK(p.img.format == FMT_RAW && p.img.arch == ARCH_X86_16 && p.img.base == 0x7C00 && p.img.entry == 0);
    Analysis a;
    CHECK(analysis_run(&p, &a, nullptr));
    // main is reached through the far jump (part of the entry function); print / wait_key are call targets.
    CHECK(missing_funcs(&a, syms, nsyms, "main msg") == 0);
    Rva main_rva = RVA_NONE;
    for (u32 i = 0; i < nsyms; ++i) if (!strcmp(syms[i].name, "main")) main_rva = program_rva(&p, syms[i].addr);
    CHECK(main_rva != RVA_NONE && an_insn_at(&a, main_rva) != NONE);
    // The far jump: jmp 0000:7C12 -> linear 0x7C12, a direct jump.
    bool far_ok = false;
    for (u32 i = 0; i < a.insn_count; ++i)
        if (a.insns[i].target == main_rva && a.insns[i].flow == FLOW_JMP) far_ok = true;
    CHECK(far_ok);
    char buf[128];
    const u32 call = an_insn_at(&a, main_rva + 3);       // mov si, msg (3 bytes) then call print
    CHECK(call != NONE && an_format_insn(&a, a.insns[call].rva, buf, sizeof(buf)) && strstr(buf, "call"));
    analysis_free(&a);
    program_close(&p);
    free(data);
}

TEST(test_raw_optrom16, "x86-16 option ROM") {
    NmSym syms[32];
    const u32 nsyms = read_nm("optrom16.nm.txt", syms, 32);
    Program p;
    u8* data = nullptr;
    if (!open_fixture(&p, &data, "optrom16.bin", nullptr)) { CHECK(false); return; }
    CHECK(p.img.arch == ARCH_X86_16 && p.img.base == 0xC0000 && p.img.entry == 3);
    CHECK(strstr(p.img.warnings, "checksum") != nullptr);
    Analysis a;
    CHECK(analysis_run(&p, &a, nullptr));
    // init is the jump target of the entry stub; int_handler is only stored to the IVT (not reachable by flow).
    CHECK(missing_funcs(&a, syms, nsyms, "_start init int_handler pcir scratch", 0xC0000) == 0);
    for (u32 i = 0; i < nsyms; ++i) {
        if (strcmp(syms[i].name, "setup")) continue;
        const u32 f = an_func_at(&a, (Rva)syms[i].addr);
        char buf[64];
        CHECK(f != NONE && !strcmp(an_func_name(&a, f, buf, sizeof(buf)), "sub_C002D"));
    }
    // `call setup` prints with the linear target.
    bool printed = false;
    for (u32 i = 0; i < a.insn_count && !printed; ++i) {
        char buf[128];
        an_format_insn(&a, a.insns[i].rva, buf, sizeof(buf));
        printed = strstr(buf, "call") && strstr(buf, "C002D");
    }
    CHECK(printed);
    analysis_free(&a);
    program_close(&p);
    free(data);
}

TEST(test_raw_layouts, "raw detection + layouts") {
    static u8 img[128 * 1024];
    memset(img, 0, sizeof(img));
    img[sizeof(img) - 16] = 0xEA;                                   // jmp far F000:E05B at the reset vector
    img[sizeof(img) - 15] = 0x5B; img[sizeof(img) - 14] = 0xE0; img[sizeof(img) - 13] = 0x00; img[sizeof(img) - 12] = 0xF0;
    CHECK(raw_detect(img, sizeof(img)) == RAW_BIOS);
    RawLayout lay;
    CHECK(raw_default_layout(RAW_BIOS, img, sizeof(img), &lay) && lay.base == 0xE0000 && lay.entry == 0xFFFF0);
    Program p;
    char err[256];
    CHECK(program_open_buffer(&p, img, sizeof(img), "bios", err, sizeof(err)));
    if (p.img.mem) {
        CHECK(p.img.arch == ARCH_X86_16 && p.img.base == 0xE0000 && p.img.entry == 0x1FFF0);
        Analysis a;
        CHECK(analysis_run(&p, &a, nullptr));
        const u32 rv = an_insn_at(&a, 0x1FFF0);
        CHECK(rv != NONE && a.insns[rv].flow == FLOW_JMP && a.insns[rv].target == 0x1E05B);   // F000:E05B
        analysis_free(&a);
        program_close(&p);
    }
    // Explicit options win over detection.
    LoadOptions o = {};
    o.format = FMT_RAW;
    o.arch = ARCH_X64;
    o.has_base = true;
    o.base = 0x140000000ull;
    CHECK(program_open_buffer(&p, img, 4096, "flat", err, sizeof(err), &o));
    CHECK(p.img.arch == ARCH_X64 && p.img.base == 0x140000000ull && p.img.seg_count == 1);
    program_close(&p);
    LoadOptions none = {};
    none.format = FMT_RAW;
    CHECK(program_open_buffer(&p, img, 4096, "flat", err, sizeof(err), &none));
    CHECK(p.img.arch == ARCH_X86 && strstr(p.img.warnings, "assuming"));
    program_close(&p);
}

TEST(test_memmap, "memory map editing") {
    static u8 code[0x2000];
    for (u32 i = 0; i < sizeof(code); ++i) code[i] = (u8)(i * 7);
    LoadOptions o = {};
    o.format = FMT_RAW;
    o.arch = ARCH_X86;
    o.has_base = true;
    o.base = 0x100000;
    o.has_entry = true;
    o.entry = 0x100010;
    Program p;
    char err[256];
    CHECK(program_open_buffer(&p, code, sizeof(code), "mm", err, sizeof(err), &o));
    Image* img = &p.img;
    // A zero-filled block below the base moves the base down and every Rva up.
    CHECK(memmap_add_block(img, &p.arena, 0xF0000, 0x800, nullptr, 0, SEG_READ | SEG_WRITE, "ram", err, sizeof(err)));
    CHECK(img->base == 0xF0000 && img->seg_count == 2 && img->segs[0].rva == 0 && img->segs[1].rva == 0x10000);
    CHECK(img->entry == 0x10010 && !memcmp(img->mem + 0x10000, code, sizeof(code)));
    // A block from bytes above the end grows the span.
    const u8 extra[4] = { 1, 2, 3, 4 };
    CHECK(memmap_add_block(img, &p.arena, 0x200000, 0x1000, extra, 4, SEG_READ, "hi", err, sizeof(err)));
    CHECK(img->seg_count == 3 && img->mem_size >= 0x111000 && img->mem[0x110000 + 3] == 4);
    CHECK(!memmap_add_block(img, &p.arena, 0x100800, 0x10, nullptr, 0, 0, "x", err, sizeof(err)));    // overlap
    // Split, permissions, rename, rebase, remove.
    CHECK(memmap_split(img, &p.arena, 0x101000, "upper", err, sizeof(err)));
    CHECK(img->seg_count == 4 && img->segs[1].vsize == 0x1000 && img->segs[2].rva == 0x11000 && !strcmp(img->segs[2].name, "upper"));
    CHECK(img->segs[2].file_size == 0x1000);
    CHECK(memmap_set_flags(img, 2, SEG_READ) && img->segs[2].flags == SEG_READ);
    CHECK(memmap_rename(img, 0, "sram") && !strcmp(img->segs[0].name, "sram"));
    CHECK(memmap_rebase(img, 0x10000000, err, sizeof(err)) && program_va(&p, img->entry) == 0x10010010);
    CHECK(memmap_remove(img, 3) && img->seg_count == 3);
    Analysis a;
    CHECK(analysis_run(&p, &a, nullptr));
    analysis_free(&a);
    program_close(&p);
}

static u64 next_rand(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

static bool load_one(const u8* d, u64 n, const LoadOptions* o, u32* funcs) {
    __try {
        Program p;
        char err[256];
        if (program_open_buffer(&p, d, n, "fuzz", err, sizeof(err), o)) {
            Analysis a;
            if (analysis_run(&p, &a, nullptr)) {
                *funcs += a.func_count;
                char buf[256];
                for (u32 i = 0; i < a.insn_count; i += 7) an_format_insn(&a, a.insns[i].rva, buf, sizeof(buf));
                analysis_free(&a);
            }
            program_close(&p);
        }
        BaseCandidate c[4];
        raw_guess_base(d, n, ARCH_X86, c, 4);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Mutated HEX / S-record text, boot sectors and option ROMs through load + analysis: no crashes, no hangs.
TEST(test_raw_fuzz, "raw fuzz") {
    u32 crashes = 0, funcs = 0;
    u64 rng = 0x7C00;
    static const char* const FILES[] = { "raw32.hex", "raw32.srec", "boot16.bin", "optrom16.bin", "raw32.bin" };
    static const char ALPHABET[] = "0123456789ABCDEF:S\n\r ";
    for (const char* file : FILES) {
        u64 n = 0;
        u8* src = test_read_fixture(file, &n);
        if (!src) { ++crashes; continue; }
        const bool text = file[strlen(file) - 1] != 'n';
        u8* buf = (u8*)malloc(n);
        for (u32 it = 0; it < 150; ++it) {
            memcpy(buf, src, n);
            u64 len = n;
            const u32 k = 1 + (u32)(next_rand(&rng) % 8);
            for (u32 i = 0; i < k; ++i)
                buf[next_rand(&rng) % n] = text ? (u8)ALPHABET[next_rand(&rng) % (sizeof(ALPHABET) - 1)] : (u8)next_rand(&rng);
            if (next_rand(&rng) % 4 == 0) len = 1 + next_rand(&rng) % n;
            LoadOptions o = {};
            if (next_rand(&rng) % 2) { o.format = FMT_RAW; o.arch = ARCH_X86_16; }
            if (!load_one(buf, len, &o, &funcs)) {
                ++crashes;
                printf("  raw fuzz crash: %s iteration %u\n", file, it);
            }
        }
        free(buf);
        free(src);
    }
    CHECKF(crashes == 0, "%u raw loader crashes", crashes);
}

TEST(test_x86_16_decode, "x86-16 decode rules") {
    Insn in;
    const u8 jmp_back[] = { 0xEB, 0xDE };                           // jmp short -0x22
    CHECK(x86_decode(ARCH_X86_16, jmp_back, 2, 0, 0x10010, &in) == 2 && in.flow == FLOW_JMP && in.target == 0xFFF0);
    CHECK(x86_decode_cs(ARCH_X86_16, jmp_back, 2, 0, 0x10010, 0x10000, &in) == 2 && in.target == 0x1FFF0);   // IP wraps
    const u8 far_call[] = { 0x9A, 0x34, 0x12, 0x00, 0xF0 };        // call far F000:1234
    CHECK(x86_decode(ARCH_X86_16, far_call, 5, 0, 0x100, &in) == 5 && in.flow == FLOW_CALL && in.target == 0xF1234);
    u16 seg = 0;
    u32 off = 0;
    CHECK(x86_far_target(ARCH_X86_16, far_call, 5, &seg, &off) && seg == 0xF000 && off == 0x1234);
    const u8 retf[] = { 0xCB }, iret[] = { 0xCF }, int19[] = { 0xCD, 0x19 }, int10[] = { 0xCD, 0x10 };
    CHECK(x86_decode(ARCH_X86_16, retf, 1, 0, 0, &in) == 1 && in.flow == FLOW_RET);
    CHECK(x86_decode(ARCH_X86_16, iret, 1, 0, 0, &in) == 1 && in.flow == FLOW_RET);
    CHECK(x86_decode(ARCH_X86_16, int19, 2, 0, 0, &in) == 2 && in.flow == FLOW_TRAP);
    CHECK(x86_decode(ARCH_X86_16, int10, 2, 0, 0, &in) == 2 && in.flow == FLOW_NONE);
    CHECK(x86_decode(ARCH_X86, int19, 2, 0, 0, &in) == 2 && in.flow == FLOW_NONE);       // 32-bit: just an interrupt
    const u8 mov_abs[] = { 0xA1, 0x00, 0x01 };                      // mov ax, [0x100] (DS = the 64 KiB window)
    CHECK(x86_decode(ARCH_X86_16, mov_abs, 3, 0xC0000, 0x20, &in) == 3);
    const u8 mov_modrm[] = { 0x8B, 0x1E, 0x00, 0x01 };              // mov bx, [0x100]: modrm rm=6 disp16
    CHECK(x86_decode(ARCH_X86_16, mov_modrm, 4, 0xC0000, 0x20, &in) == 4 && in.target == 0x100);
    char buf[64];
    CHECK(x86_format(ARCH_X86_16, jmp_back, 2, 0x10010, buf, sizeof(buf), nullptr, nullptr) == 2 && strstr(buf, "0xFFF0"));
}

// Handcrafted real-mode image at 1000:0000: far call into segment 1100 (not 64 KiB aligned), far call through a
// seg:off slot into segment 1200, a near jump whose 16-bit IP wraps inside segment 1100, a near jump table.
TEST(test_x86_16_segments, "x86-16 segment tracking") {
    static u8 img[0x11000];
    memset(img, 0x90, sizeof(img));
    const u8 entry[] = {
        0x9A, 0x10, 0x00, 0x00, 0x11,           // 00 call far 1100:0010 (linear 0x11010)
        0x2E, 0xFF, 0x1E, 0x40, 0x00,           // 05 call far [cs:0x40] -> 1200:0020 (linear 0x12020)
        0x83, 0xFB, 0x02,                       // 0A cmp bx, 2
        0x77, 0x08,                             // 0D ja 0x17
        0xD1, 0xE3,                             // 0F shl bx, 1
        0x2E, 0xFF, 0xA7, 0x60, 0x00,           // 11 jmp [cs:bx+0x60]
        0x90, 0xF4,                             // 16 nop / 17 hlt
    };
    memcpy(img, entry, sizeof(entry));
    const u8 slot[] = { 0x20, 0x00, 0x00, 0x12 };                       // 0x40: far pointer 1200:0020
    memcpy(img + 0x40, slot, sizeof(slot));
    const u8 table[] = { 0x70, 0x00, 0x72, 0x00, 0x74, 0x00 };          // 0x60: case targets 0070 / 0072 / 0074
    memcpy(img + 0x60, table, sizeof(table));
    const u8 cases[] = { 0xF4, 0x90, 0xF4, 0x90, 0xF4 };
    memcpy(img + 0x70, cases, sizeof(cases));
    const u8 seg1100[] = {
        0xE8, 0x1D, 0x00,                       // 1100:0010 call 0x0030
        0xE9, 0xE0, 0xFF,                       // 1100:0013 jmp 0xFFF6 (IP wraps: linear 0x20FF6)
    };
    memcpy(img + 0x1010, seg1100, sizeof(seg1100));
    img[0x1030] = 0xCB;                         // 1100:0030 retf
    img[0x10FF6] = 0xCB;                        // 1100:FFF6 retf
    const u8 seg1200[] = { 0xB8, 0x34, 0x12, 0xCB };                    // 1200:0020 mov ax, 0x1234 / retf
    memcpy(img + 0x2020, seg1200, sizeof(seg1200));

    LoadOptions o = {};
    o.format = FMT_RAW;
    o.arch = ARCH_X86_16;
    o.has_base = true;
    o.base = 0x10000;
    Program p;
    char err[256];
    CHECK(program_open_buffer(&p, img, sizeof(img), "segs", err, sizeof(err), &o));
    Analysis a;
    CHECK(analysis_run(&p, &a, nullptr));
    CHECK(an_func_at(&a, 0x1010) != NONE && an_func_at(&a, 0x2020) != NONE && an_func_at(&a, 0x1030) != NONE);
    CHECK(an_cs_base(&a, 0) == 0x10000 && an_cs_base(&a, 0x1013) == 0x11000 && an_cs_base(&a, 0x2023) == 0x12000);
    const u32 j = an_insn_at(&a, 0x1013);
    CHECK(j != NONE && a.insns[j].target == 0x10FF6 && an_insn_at(&a, 0x10FF6) != NONE);
    const u32 fc = an_insn_at(&a, 0x05);
    CHECK(fc != NONE && a.insns[fc].flow == FLOW_CALL && a.insns[fc].target == 0x2020);
    CHECK(a.stats.switches == 1 && an_insn_at(&a, 0x70) != NONE && an_insn_at(&a, 0x72) != NONE && an_insn_at(&a, 0x74) != NONE);
    CHECK((a.bytes[0x60] & BF_DATA) && (a.bytes[0x65] & BF_DATA));
    char buf[128];
    an_format_insn(&a, 0x1013, buf, sizeof(buf));
    CHECKF(strstr(buf, "20FF6") != nullptr, "%s", buf);
    an_format_insn(&a, 0x1010, buf, sizeof(buf));
    CHECKF(strstr(buf, "11030") != nullptr, "%s", buf);
    u64 v = 0;
    CHECK(image_read_ptr(&p.img, 0x60, &v) && v == 0x70 && image_read_far_ptr(&p.img, 0x40, &v) && v == 0x12020);
    analysis_free(&a);
    program_close(&p);
}
