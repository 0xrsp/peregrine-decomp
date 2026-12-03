// Regression tests for .pdata function boundary isolation, loop-hoisted jump-table bases, and PE IAT directory
// slots not being constant-folded by the decompiler (DESIGN.md §12).
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct MiniPe {
    u8 buf[0x3000];
    u32 size;
};

// Minimal valid 64-bit PE with .text (RVA 0x1000, file 0x400), .rdata (RVA 0x2000, file 0x1400),
// and optional .pdata (RVA 0x2800 inside .rdata, file 0x1C00) and IAT directory range.
void build_mini_pe(MiniPe* pe, Rva entry, const u8* text, u32 text_len, const u8* rdata, u32 rdata_len,
                   const u32* pdata_triples, u32 pdata_count, Rva iat_rva, u32 iat_size) {
    memset(pe, 0, sizeof(*pe));
    pe->size = 0x2400;
    u8* b = pe->buf;

    IMAGE_DOS_HEADER dos = {};
    dos.e_magic = IMAGE_DOS_SIGNATURE;
    dos.e_lfanew = 0x80;
    memcpy(b, &dos, sizeof(dos));

    const u32 pe_sig = IMAGE_NT_SIGNATURE;
    memcpy(b + 0x80, &pe_sig, 4);

    IMAGE_FILE_HEADER fh = {};
    fh.Machine = IMAGE_FILE_MACHINE_AMD64;
    fh.NumberOfSections = 2;
    fh.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    fh.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    memcpy(b + 0x84, &fh, sizeof(fh));

    IMAGE_OPTIONAL_HEADER64 oh = {};
    oh.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    oh.AddressOfEntryPoint = entry;
    oh.ImageBase = 0x140000000ull;
    oh.SectionAlignment = 0x1000;
    oh.FileAlignment = 0x200;
    oh.MajorSubsystemVersion = 6;
    oh.SizeOfImage = 0x3000;
    oh.SizeOfHeaders = 0x400;
    oh.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    oh.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    if (pdata_count) {
        oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = 0x2800;
        oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size = pdata_count * 12;
    }
    if (iat_size) {
        oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress = iat_rva;
        oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size = iat_size;
    }
    memcpy(b + 0x84 + sizeof(fh), &oh, sizeof(oh));

    IMAGE_SECTION_HEADER sec[2] = {};
    memcpy(sec[0].Name, ".text", 5);
    sec[0].Misc.VirtualSize = 0x1000;
    sec[0].VirtualAddress = 0x1000;
    sec[0].SizeOfRawData = 0x1000;
    sec[0].PointerToRawData = 0x400;
    sec[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    memcpy(sec[1].Name, ".rdata", 6);
    sec[1].Misc.VirtualSize = 0x1000;
    sec[1].VirtualAddress = 0x2000;
    sec[1].SizeOfRawData = 0x1000;
    sec[1].PointerToRawData = 0x1400;
    sec[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    memcpy(b + 0x84 + sizeof(fh) + sizeof(oh), sec, sizeof(sec));

    if (text && text_len) memcpy(b + 0x400, text, text_len);
    if (rdata && rdata_len) memcpy(b + 0x1400, rdata, rdata_len);
    if (pdata_count) {
        // Minimal valid UNWIND_INFO (version 1, 0 codes) at RVA 0x2F00 (file 0x2300).
        b[0x2300] = 0x01;
        for (u32 i = 0; i < pdata_count; ++i) {
            u32 rec[3] = { pdata_triples[i * 3 + 0], pdata_triples[i * 3 + 1], 0x2F00 };
            memcpy(b + 0x1C00 + i * 12, rec, 12);
        }
    }
}

void put_rel32(u8* code, u32 site, u32 target) {
    const i32 rel = (i32)target - (i32)(site + 4);
    memcpy(code + site, &rel, 4);
}

}  // namespace

TEST(test_pdata_boundary_isolation, "pdata boundary isolation (no cross-func stealing or interior call split)") {
    // fnA [0x1000, 0x1020): jumps into interior of fnB (0x1027) and calls interior of fnB (0x102C).
    // fnB [0x1020, 0x1040): computes (ecx != 0 ? ecx + 10 : ecx + 7) and returns.
    u8 code[0x40];
    memset(code, 0xCC, sizeof(code));
    // fnA at +0x00 (RVA 0x1000):
    //   test ecx, ecx; jz +0x27; call +0x2C; xor eax, eax; ret
    u32 p = 0;
    code[p++] = 0x85; code[p++] = 0xC9;                                     // test ecx, ecx
    code[p++] = 0x0F; code[p++] = 0x84; put_rel32(code, p, 0x27); p += 4;   // jz 0x1027 (inside fnB)
    code[p++] = 0xE8; put_rel32(code, p, 0x2C); p += 4;                     // call 0x102C (inside fnB)
    code[p++] = 0x31; code[p++] = 0xC0;                                     // xor eax, eax
    code[p++] = 0xC3;                                                       // ret

    // fnB at +0x20 (RVA 0x1020):
    //   +0x20: lea eax, [rcx+7]      (8D 41 07)
    //   +0x23: test ecx, ecx         (85 C9)
    //   +0x25: jz +0x2C              (74 05)
    //   +0x27: add eax, 3            (83 C0 03)   <-- bogus jump target from fnA
    //   +0x2A: nop; nop              (90 90)
    //   +0x2C: ret                   (C3)         <-- bogus call target from fnA
    p = 0x20;
    code[p++] = 0x8D; code[p++] = 0x41; code[p++] = 0x07;
    code[p++] = 0x85; code[p++] = 0xC9;
    code[p++] = 0x74; code[p++] = 0x05;
    code[p++] = 0x83; code[p++] = 0xC0; code[p++] = 0x03;
    code[p++] = 0x90; code[p++] = 0x90;
    code[p++] = 0xC3;

    const u32 pdata[] = {
        0x1000, 0x1020, 0,
        0x1020, 0x1040, 0,
    };
    MiniPe pe;
    build_mini_pe(&pe, 0x1000, code, sizeof(code), nullptr, 0, pdata, 2, 0, 0);

    Program prog = {};
    char err[256] = "";
    LoadOptions lo = {};
    lo.no_debug_info = true;
    CHECKF(program_open_buffer(&prog, pe.buf, pe.size, "pdata_iso.exe", err, sizeof(err), &lo), "open: %s", err);
    Analysis a = {};
    CHECK(analysis_run(&prog, &a, nullptr));
    CHECKF(a.func_count == 2, "expected 2 functions (no interior split), got %u", a.func_count);
    const u32 fb = an_func_at(&a, 0x1020);
    CHECK(fb != NONE && an_func_at(&a, 0x102C) == NONE);
    if (fb != NONE) {
        CHECKF(a.funcs[fb].block_count >= 3, "fnB lost blocks to fnA: %u blocks", a.funcs[fb].block_count);
        Decompiler d;
        decomp_init(&d, &a, nullptr);
        DecompOut out = {};
        Vec<char> txt = {};
        CHECK(decomp_function(&d, fb, 0, &out));
        decomp_join(&out, &txt);
        CHECKF(txt.data && strstr(txt.data, "return") && (strstr(txt.data, "10") || strstr(txt.data, "7")),
               "fnB decompiled poorly:\n%s", txt.data ? txt.data : "");
        vec_free(&txt);
        decomp_out_free(&out);
        decomp_free(&d);
    }
    analysis_free(&a);
    program_close(&prog);
}

TEST(test_switch_hoisted_base, "switch with loop-hoisted jump-table base") {
    // Entry: lea rbx, [rip + 0x2000]; jmp loop_head
    // back_blk: dec ecx; fall into loop_head
    // loop_head (merge point): cmp ecx, 2; ja back_blk; movsxd rax, [rbx+rcx*4]; add rax, rbx; jmp rax
    // cases 0..2 return 11, 22, 33.
    u8 code[0x80];
    memset(code, 0xCC, sizeof(code));
    u32 p = 0;
    // +0x00: push rbx; lea rbx, [rip + table(0x2000)]; jmp loop_head(+0x12)
    code[p++] = 0x53;                                                       // push rbx
    code[p++] = 0x48; code[p++] = 0x8D; code[p++] = 0x1D;
    put_rel32(code, p, 0x1000); p += 4;                                     // RVA 0x1008 + 0x0FF8 = 0x2000 -> wait: relative to 0x1000!
    // Fix RIP-relative disp for lea rbx, [0x2000]: next RVA = 0x1000 + 8 = 0x1008, disp = 0x2000 - 0x1008 = 0x0FF8.
    {
        const i32 disp = (i32)0x2000 - (i32)(0x1000 + p);
        memcpy(code + p - 4, &disp, 4);
    }
    code[p++] = 0xEB; code[p++] = 0x08;                                     // jmp +0x12 (0x0A + 8 = 0x12)
    // +0x0A: back_blk (reached by `ja` from loop_head): sub ecx, 1; jmp loop_head(+0x12)
    while (p < 0x0A) code[p++] = 0x90;
    code[p++] = 0x83; code[p++] = 0xE9; code[p++] = 0x01;                   // sub ecx, 1
    code[p++] = 0xEB; code[p++] = 0x03;                                     // jmp +0x12 (0x0F + 3 = 0x12)
    while (p < 0x12) code[p++] = 0x90;
    // +0x12: loop_head
    code[p++] = 0x83; code[p++] = 0xF9; code[p++] = 0x02;                   // cmp ecx, 2
    code[p++] = 0x77; code[p++] = (u8)(0x0A - (p + 1));                     // ja back_blk (+0x0A)
    code[p++] = 0x89; code[p++] = 0xC8;                                     // mov eax, ecx (zero-extend index)
    code[p++] = 0x48; code[p++] = 0x63; code[p++] = 0x04; code[p++] = 0x83; // movsxd rax, dword ptr [rbx+rax*4]
    code[p++] = 0x48; code[p++] = 0x01; code[p++] = 0xD8;                   // add rax, rbx
    code[p++] = 0xFF; code[p++] = 0xE0;                                     // jmp rax
    // +0x30: case 0 (return 11)
    p = 0x30;
    code[p++] = 0xB8; code[p++] = 11; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0x5B; code[p++] = 0xC3;
    // +0x40: case 1 (return 22)
    p = 0x40;
    code[p++] = 0xB8; code[p++] = 22; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0x5B; code[p++] = 0xC3;
    // +0x50: case 2 (return 33)
    p = 0x50;
    code[p++] = 0xB8; code[p++] = 33; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0x5B; code[p++] = 0xC3;

    // Table at RVA 0x2000: 3 valid relative entries + 1 sentinel pointing outside .pdata
    i32 tbl[4] = { 0x1030 - 0x2000, 0x1040 - 0x2000, 0x1050 - 0x2000, 0x1078 - 0x2000 };
    const u32 pdata[] = { 0x1000, 0x1060, 0 };
    MiniPe pe;
    build_mini_pe(&pe, 0x1000, code, sizeof(code), (const u8*)tbl, sizeof(tbl), pdata, 1, 0, 0);

    Program prog = {};
    char err[256] = "";
    LoadOptions lo = {};
    lo.no_debug_info = true;
    CHECKF(program_open_buffer(&prog, pe.buf, pe.size, "hoisted_sw.exe", err, sizeof(err), &lo), "open: %s", err);
    Analysis a = {};
    CHECK(analysis_run(&prog, &a, nullptr));
    CHECKF(a.switch_count == 1 && a.switches[0].count == 3, "expected 1 switch of 3 cases, got %u", a.switch_count);
    const u32 fn = an_func_at(&a, 0x1000);
    CHECK(fn != NONE);
    if (fn != NONE) {
        Decompiler d;
        decomp_init(&d, &a, nullptr);
        DecompOut out = {};
        Vec<char> txt = {};
        CHECK(decomp_function(&d, fn, 0, &out));
        decomp_join(&out, &txt);
        CHECKF(txt.data && strstr(txt.data, "switch") && strstr(txt.data, "11") && strstr(txt.data, "22") &&
                   strstr(txt.data, "33"),
               "hoisted switch failed:\n%s", txt.data ? txt.data : "");
        vec_free(&txt);
        decomp_out_free(&out);
        decomp_free(&d);
    }
    analysis_free(&a);
    program_close(&prog);
}

TEST(test_iat_dir_not_folded, "PE IAT data directory slots are not constant-folded") {
    // sub rsp, 0x28; call [rip + iat(0x2000)]; add rsp, 0x28; ret
    u8 code[0x20];
    memset(code, 0xCC, sizeof(code));
    u32 p = 0;
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xEC; code[p++] = 0x28;
    code[p++] = 0xFF; code[p++] = 0x15;
    {
        const i32 disp = (i32)0x2000 - (i32)(0x1000 + p + 4);
        memcpy(code + p, &disp, 4);
        p += 4;
    }
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xC4; code[p++] = 0x28;
    code[p++] = 0xC3;

    // On-disk IAT slot holds a raw hint/name RVA (0x1234), with no Import directory descriptor for it.
    u64 slot = 0x1234ull;
    const u32 pdata[] = { 0x1000, 0x1010, 0 };
    MiniPe pe;
    build_mini_pe(&pe, 0x1000, code, sizeof(code), (const u8*)&slot, sizeof(slot), pdata, 1, 0x2000, 8);

    Program prog = {};
    char err[256] = "";
    LoadOptions lo = {};
    lo.no_debug_info = true;
    CHECKF(program_open_buffer(&prog, pe.buf, pe.size, "iat_dir.exe", err, sizeof(err), &lo), "open: %s", err);
    CHECK(prog.img.iat_rva == 0x2000 && prog.img.iat_size == 8);
    Analysis a = {};
    CHECK(analysis_run(&prog, &a, nullptr));
    const u32 fn = an_func_at(&a, 0x1000);
    CHECK(fn != NONE);
    if (fn != NONE) {
        Decompiler d;
        decomp_init(&d, &a, nullptr);
        DecompOut out = {};
        Vec<char> txt = {};
        CHECK(decomp_function(&d, fn, 0, &out));
        decomp_join(&out, &txt);
        CHECKF(txt.data && !strstr(txt.data, "0x1234") && strstr(txt.data, "140002000"),
               "IAT slot was constant-folded:\n%s", txt.data ? txt.data : "");
        vec_free(&txt);
        decomp_out_free(&out);
        decomp_free(&d);
    }
    analysis_free(&a);
    program_close(&prog);
}
