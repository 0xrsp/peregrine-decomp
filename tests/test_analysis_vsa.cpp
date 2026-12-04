// Regression tests for VSA feedback into analysis (indirect jumps & calls), jump-reached cold fragment
// attachment to parent functions, and x86 two-level switches (jbe guard, high-bit disp32, dec/sub bias, SIB scale=1).
#include "test.h"
#include <windows.h>
#include <string.h>

namespace {

struct VsaMiniPe {
    u8 buf[0x3000];
    u32 size;
};

void build_mini_pe64(VsaMiniPe* pe, Rva entry, const u8* text, u32 text_len, const u8* rdata, u32 rdata_len,
                     const u32* pdata_pairs, u32 pdata_count) {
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
        b[0x2300] = 0x01;       // minimal UNWIND_INFO at RVA 0x2F00
        for (u32 i = 0; i < pdata_count; ++i) {
            u32 rec[3] = { pdata_pairs[i * 2 + 0], pdata_pairs[i * 2 + 1], 0x2F00 };
            memcpy(b + 0x1C00 + i * 12, rec, 12);
        }
    }
}

void build_mini_pe32(VsaMiniPe* pe, u32 image_base, Rva entry, const u8* text, u32 text_len, const u8* rdata, u32 rdata_len) {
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
    fh.Machine = IMAGE_FILE_MACHINE_I386;
    fh.NumberOfSections = 2;
    fh.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    fh.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE;
    memcpy(b + 0x84, &fh, sizeof(fh));

    IMAGE_OPTIONAL_HEADER32 oh = {};
    oh.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    oh.AddressOfEntryPoint = entry;
    oh.ImageBase = image_base;
    oh.SectionAlignment = 0x1000;
    oh.FileAlignment = 0x200;
    oh.MajorSubsystemVersion = 6;
    oh.SizeOfImage = 0x3000;
    oh.SizeOfHeaders = 0x400;
    oh.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    oh.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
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
}

void put_u32(u8* p, u32 v) { memcpy(p, &v, 4); }
void put_i32(u8* p, i32 v) { memcpy(p, &v, 4); }

bool has_xref_entry(const Analysis* a, Rva from, Rva to, u8 kind) {
    u32 first = 0;
    const u32 n = an_xrefs_from(a, from, &first);
    for (u32 i = 0; i < n; ++i) {
        const Xref& x = a->xrefs[a->xrefs_by_from[first + i]];
        if (x.from == from && x.to == to && x.kind == kind) return true;
    }
    return false;
}

}  // namespace

TEST(test_vsa_feedback_switch, "VSA resolves indirect jump missed by pattern switch matcher and feeds CFG/xrefs") {
    // Entry at 0x1000 uses `imul rax, rax, 8` before indexing an absolute pointer table at 0x2000.
    // switch.cpp cannot track `imul`, so discovery leaves `jmp rax` (0x1016) unresolved; VSA resolves all 3 cases
    // and feeds them back into discovery / CFG / xrefs.
    u8 code[0x90];
    memset(code, 0xCC, sizeof(code));
    u32 p = 0;
    code[p++] = 0x89; code[p++] = 0xC8;                                     // +0x00: mov eax, ecx
    code[p++] = 0x83; code[p++] = 0xF9; code[p++] = 0x02;                   // +0x02: cmp ecx, 2
    code[p++] = 0x77; code[p++] = 0x49;                                     // +0x05: ja +0x50 (0x50 - 0x07 = 0x49)
    code[p++] = 0x48; code[p++] = 0x6B; code[p++] = 0xC0; code[p++] = 0x08; // +0x07: imul rax, rax, 8
    code[p++] = 0x48; code[p++] = 0x8D; code[p++] = 0x15;
    put_i32(code + p, (i32)0x2000 - (i32)(0x1000 + p + 4)); p += 4;         // +0x0B: lea rdx, [rip + 0x2000]
    code[p++] = 0x48; code[p++] = 0x8B; code[p++] = 0x04; code[p++] = 0x02; // +0x12: mov rax, [rdx + rax]
    const Rva jmp_rva = 0x1000 + p;                                         // +0x16
    code[p++] = 0xFF; code[p++] = 0xE0;                                     // +0x16: jmp rax

    // +0x50: default
    p = 0x50;
    code[p++] = 0x31; code[p++] = 0xC0; code[p++] = 0xC3;                   // xor eax, eax; ret
    // +0x60: case 0
    p = 0x60;
    code[p++] = 0xB8; put_u32(code + p, 11); p += 4; code[p++] = 0xC3;
    // +0x70: case 1
    p = 0x70;
    code[p++] = 0xB8; put_u32(code + p, 22); p += 4; code[p++] = 0xC3;
    // +0x80: case 2
    p = 0x80;
    code[p++] = 0xB8; put_u32(code + p, 33); p += 4; code[p++] = 0xC3;

    const u64 tbl[3] = { 0x140001060ull, 0x140001070ull, 0x140001080ull };
    const u32 pdata[] = { 0x1000, 0x1090 };
    VsaMiniPe pe;
    build_mini_pe64(&pe, 0x1000, code, sizeof(code), (const u8*)tbl, sizeof(tbl), pdata, 1);

    Program prog = {};
    char err[256] = "";
    LoadOptions lo = {};
    lo.no_debug_info = true;
    CHECKF(program_open_buffer(&prog, pe.buf, pe.size, "vsa_sw.exe", err, sizeof(err), &lo), "open: %s", err);
    Analysis a = {};
    CHECK(analysis_run(&prog, &a, nullptr));

    const SwitchTable* st = an_switch_at(&a, jmp_rva);
    CHECKF(st != nullptr && st->count == 3, "expected VSA switch of 3 cases at 0x%X", jmp_rva);
    const u32 fn = an_func_at(&a, 0x1000);
    CHECK(fn != NONE);
    CHECK(an_insn_at(&a, 0x1060) != NONE && an_func_containing(&a, 0x1060) == fn);
    CHECK(an_insn_at(&a, 0x1070) != NONE && an_func_containing(&a, 0x1070) == fn);
    CHECK(an_insn_at(&a, 0x1080) != NONE && an_func_containing(&a, 0x1080) == fn);
    CHECK(has_xref_entry(&a, jmp_rva, 0x1060, XREF_JUMP));
    CHECK(has_xref_entry(&a, jmp_rva, 0x1070, XREF_JUMP));
    CHECK(has_xref_entry(&a, jmp_rva, 0x1080, XREF_JUMP));

    analysis_free(&a);
    program_close(&prog);
}

TEST(test_vsa_feedback_call, "VSA resolves constant indirect call and feeds XREF_CALL + FN_CALL without clobbering target") {
    // Entry computes `lea rax, [rip + 0x103E]; add rax, 2; call rax` so seed_data_pointers skips 0x103E (0xCC),
    // while VSA folds 0x103E + 2 == 0x1040, adds XREF_CALL + FN_CALL seed, and decodes the hidden callee.
    u8 code[0x60];
    memset(code, 0xCC, sizeof(code));
    u32 p = 0;
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xEC; code[p++] = 0x28; // +0x00: sub rsp, 0x28
    code[p++] = 0x48; code[p++] = 0x8D; code[p++] = 0x05;
    put_i32(code + p, (i32)0x103E - (i32)(0x1000 + p + 4)); p += 4;         // +0x04: lea rax, [rip + 0x103E]
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xC0; code[p++] = 0x02; // +0x0B: add rax, 2
    const Rva call_rva = 0x1000 + p;                                        // +0x0F
    code[p++] = 0xFF; code[p++] = 0xD0;                                     // +0x0F: call rax
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xC4; code[p++] = 0x28; // +0x11: add rsp, 0x28
    code[p++] = 0xC3;                                                       // +0x15: ret

    // +0x40: hidden leaf callee (no .pdata, only reached via VSA)
    p = 0x40;
    code[p++] = 0xB8; put_u32(code + p, 42); p += 4;                        // mov eax, 42
    code[p++] = 0xC3;                                                       // ret

    const u32 pdata[] = { 0x1000, 0x1020 };
    VsaMiniPe pe;
    build_mini_pe64(&pe, 0x1000, code, sizeof(code), nullptr, 0, pdata, 1);

    Program prog = {};
    char err[256] = "";
    LoadOptions lo = {};
    lo.no_debug_info = true;
    CHECKF(program_open_buffer(&prog, pe.buf, pe.size, "vsa_call.exe", err, sizeof(err), &lo), "open: %s", err);
    Analysis a = {};
    CHECK(analysis_run(&prog, &a, nullptr));

    const u32 callee = an_func_at(&a, 0x1040);
    CHECKF(callee != NONE && (a.funcs[callee].flags & FN_CALL) != 0, "expected VSA-discovered FN_CALL at 0x1040");
    CHECK(an_insn_at(&a, 0x1040) != NONE);
    CHECK(has_xref_entry(&a, call_rva, 0x1040, XREF_CALL));
    const u32 ci = an_insn_at(&a, call_rva);
    CHECKF(ci != NONE && a.insns[ci].flow == FLOW_CALL_IND && a.insns[ci].target == RVA_NONE,
           "register FLOW_CALL_IND target must remain RVA_NONE");

    analysis_free(&a);
    program_close(&prog);
}

TEST(test_cold_fragment_attach, "0xCC-padded jump-reached cold fragments attach to parent function") {
    // Parent fn [0x1000, 0x1028) (.pdata, `sub rsp, 0x28` frame):
    //   - jz 0x1030 (aligned after 0xCC padding, no .pdata, jumps back to parent) -> demoted & attached to parent
    //   - jmp 0x1040 (aligned after 0xCC padding, no .pdata, tears down parent frame `add rsp, 0x28; ret`) -> attached
    //   - jmp 0x1050 (aligned after 0xCC padding, no .pdata, HAS own frame prologue) -> kept as separate tail-called func
    u8 code[0x70];
    memset(code, 0xCC, sizeof(code));
    u32 p = 0;
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xEC; code[p++] = 0x28; // +0x00: sub rsp, 0x28
    code[p++] = 0x85; code[p++] = 0xC9;                                     // +0x04: test ecx, ecx
    code[p++] = 0x74; code[p++] = 0x28;                                     // +0x06: jz 0x1030 (0x30 - 0x08 = 0x28)
    code[p++] = 0x85; code[p++] = 0xD2;                                     // +0x08: test edx, edx
    code[p++] = 0x75; code[p++] = 0x02;                                     // +0x0A: jnz 0x100E
    code[p++] = 0xEB; code[p++] = 0x32;                                     // +0x0C: jmp 0x1040 (0x40 - 0x0E = 0x32)
    code[p++] = 0x83; code[p++] = 0xF9; code[p++] = 0x01;                   // +0x0E: cmp ecx, 1
    code[p++] = 0x74; code[p++] = 0x06;                                     // +0x11: je 0x1019
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xC4; code[p++] = 0x28; // +0x13: add rsp, 0x28
    code[p++] = 0xEB; code[p++] = 0x37;                                     // +0x17: jmp 0x1050 (0x50 - 0x19 = 0x37)
    // +0x19: join / epilogue
    code[p++] = 0xB8; put_u32(code + p, 1); p += 4;                         // +0x19: mov eax, 1
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xC4; code[p++] = 0x28; // +0x1E: add rsp, 0x28
    code[p++] = 0xC3;                                                       // +0x22: ret

    // +0x30: cold fragment 1 (reached by jcc, jumps back to parent join at 0x1019)
    p = 0x30;
    code[p++] = 0x31; code[p++] = 0xC0;                                     // +0x30: xor eax, eax
    code[p++] = 0xEB; code[p++] = (u8)(i8)(0x19 - 0x34);                    // +0x32: jmp 0x1019

    // +0x40: cold fragment 2 (reached by jmp, tears down parent frame)
    p = 0x40;
    code[p++] = 0xB8; put_u32(code + p, 3); p += 4;
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xC4; code[p++] = 0x28; // add rsp, 0x28
    code[p++] = 0xC3;

    // +0x50: real tail-called function (frame prologue)
    p = 0x50;
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xEC; code[p++] = 0x28; // sub rsp, 0x28
    code[p++] = 0xB8; put_u32(code + p, 4); p += 4;
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xC4; code[p++] = 0x28; // add rsp, 0x28
    code[p++] = 0xC3;

    const u32 pdata[] = { 0x1000, 0x1028 };
    VsaMiniPe pe;
    build_mini_pe64(&pe, 0x1000, code, sizeof(code), nullptr, 0, pdata, 1);

    Program prog = {};
    char err[256] = "";
    LoadOptions lo = {};
    lo.no_debug_info = true;
    CHECKF(program_open_buffer(&prog, pe.buf, pe.size, "cold_frag.exe", err, sizeof(err), &lo), "open: %s", err);
    Analysis a = {};
    CHECK(analysis_run(&prog, &a, nullptr));

    const u32 parent = an_func_at(&a, 0x1000);
    CHECK(parent != NONE);
    CHECKF(a.func_count == 2, "expected 2 functions (parent + prologued tail callee), got %u", a.func_count);
    CHECK(an_func_at(&a, 0x1030) == NONE && an_func_containing(&a, 0x1030) == parent);
    CHECK(an_func_at(&a, 0x1040) == NONE && an_func_containing(&a, 0x1040) == parent);
    CHECK(an_func_at(&a, 0x1050) != NONE);

    analysis_free(&a);
    program_close(&prog);
}

TEST(test_x86_two_level_jbe_switch, "x86 two-level byte-table switch via jbe guard and high-bit disp32 resolves all targets") {
    // 32-bit PE mapped at 0x80000000 (tests disp32 masking >= 0x80000000, sub bias, jbe guard to dispatch block,
    // deferred FLOW_JMP_TABLE resolution via sw_refs).
    const u32 base = 0x80000000u;
    u8 code[0x80];
    memset(code, 0xCC, sizeof(code));
    u32 p = 0;
    code[p++] = 0x8B; code[p++] = 0x44; code[p++] = 0x24; code[p++] = 0x04; // +0x00: mov eax, [esp+4]
    code[p++] = 0x83; code[p++] = 0xE8; code[p++] = 0x01;                   // +0x04: sub eax, 1
    code[p++] = 0x83; code[p++] = 0xF8; code[p++] = 0x05;                   // +0x07: cmp eax, 5
    code[p++] = 0x76; code[p++] = 0x06;                                     // +0x0A: jbe 0x1012
    code[p++] = 0x31; code[p++] = 0xC0; code[p++] = 0xC3;                   // +0x0C: xor eax, eax; ret
    code[p++] = 0x90; code[p++] = 0x90; code[p++] = 0x90;                   // +0x0F: nop padding
    // +0x12: movzx eax, byte ptr [eax + 0x80002000]
    code[p++] = 0x0F; code[p++] = 0xB6; code[p++] = 0x80; put_u32(code + p, base + 0x2000); p += 4;
    const Rva jmp_rva = 0x1000 + p;                                         // +0x19
    // +0x19: jmp dword ptr [eax*4 + 0x80002010]
    code[p++] = 0xFF; code[p++] = 0x24; code[p++] = 0x85; put_u32(code + p, base + 0x2010); p += 4;

    // Cases at 0x1030, 0x1040, 0x1050, 0x1060
    const Rva targets[4] = { 0x1030, 0x1040, 0x1050, 0x1060 };
    for (u32 i = 0; i < 4; ++i) {
        p = targets[i] - 0x1000;
        code[p++] = 0xB8; put_u32(code + p, (i + 1) * 10); p += 4;
        code[p++] = 0xC3;
    }

    u8 rdata[0x30];
    memset(rdata, 0, sizeof(rdata));
    const u8 idx_tbl[6] = { 0, 1, 2, 0, 3, 1 };
    memcpy(rdata, idx_tbl, sizeof(idx_tbl));
    for (u32 i = 0; i < 4; ++i) put_u32(rdata + 0x10 + i * 4, base + targets[i]);

    VsaMiniPe pe;
    build_mini_pe32(&pe, base, 0x1000, code, sizeof(code), rdata, sizeof(rdata));

    Program prog = {};
    char err[256] = "";
    LoadOptions lo = {};
    lo.no_debug_info = true;
    CHECKF(program_open_buffer(&prog, pe.buf, pe.size, "x86_2lvl.exe", err, sizeof(err), &lo), "open: %s", err);
    Analysis a = {};
    CHECK(analysis_run(&prog, &a, nullptr));

    const SwitchTable* st = an_switch_at(&a, jmp_rva);
    CHECKF(st != nullptr && st->count == 4 && st->bounded == 1, "expected bounded 4-case switch at 0x%X", jmp_rva);
    if (st) {
        CHECKF(st->index_table == 0x2000 && st->index_count == 6 && st->index_size == 1,
               "expected 6-byte index table at 0x2000, got 0x%X (%u x %u)", st->index_table, st->index_count, st->index_size);
    }
    const u32 fn = an_func_at(&a, 0x1000);
    CHECK(fn != NONE);
    for (u32 i = 0; i < 4; ++i) {
        CHECKF(an_insn_at(&a, targets[i]) != NONE && an_func_containing(&a, targets[i]) == fn,
               "case %u at 0x%X missing or wrong func", i, targets[i]);
    }

    analysis_free(&a);
    program_close(&prog);
}

TEST(test_x86_two_level_dec_sib1, "x86 two-level switch with cmp-then-dec bias and SIB scale=1 byte table") {
    // Tests bias propagation across `dec eax` AFTER `cmp eax, 4; ja default`, plus `[eax*1 + disp32]` SIB form.
    const u32 base = 0x00400000u;
    u8 code[0x70];
    memset(code, 0xCC, sizeof(code));
    u32 p = 0;
    code[p++] = 0x8B; code[p++] = 0x44; code[p++] = 0x24; code[p++] = 0x04; // +0x00: mov eax, [esp+4]
    code[p++] = 0x83; code[p++] = 0xF8; code[p++] = 0x04;                   // +0x04: cmp eax, 4
    code[p++] = 0x77; code[p++] = 0x12;                                     // +0x07: ja 0x101B (0x1B - 0x09 = 0x12)
    code[p++] = 0x48;                                                       // +0x09: dec eax
    // +0x0A: movzx eax, byte ptr [eax*1 + 0x00402000] (SIB: mod=00, rm=100, scale=1, index=eax, base=none)
    code[p++] = 0x0F; code[p++] = 0xB6; code[p++] = 0x04; code[p++] = 0x05; put_u32(code + p, base + 0x2000); p += 4;
    const Rva jmp_rva = 0x1000 + p;                                         // +0x12
    // +0x12: jmp dword ptr [eax*4 + 0x00402010]
    code[p++] = 0xFF; code[p++] = 0x24; code[p++] = 0x85; put_u32(code + p, base + 0x2010); p += 4;
    // +0x19: nop; nop -> +0x1B default
    code[p++] = 0x90; code[p++] = 0x90;
    code[p++] = 0x31; code[p++] = 0xC0; code[p++] = 0xC3;                   // +0x1B: xor eax, eax; ret

    const Rva targets[3] = { 0x1030, 0x1040, 0x1050 };
    for (u32 i = 0; i < 3; ++i) {
        p = targets[i] - 0x1000;
        code[p++] = 0xB8; put_u32(code + p, (i + 1) * 7); p += 4;
        code[p++] = 0xC3;
    }

    u8 rdata[0x30];
    memset(rdata, 0, sizeof(rdata));
    const u8 idx_tbl[4] = { 0, 1, 2, 1 };
    memcpy(rdata, idx_tbl, sizeof(idx_tbl));
    for (u32 i = 0; i < 3; ++i) put_u32(rdata + 0x10 + i * 4, base + targets[i]);

    VsaMiniPe pe;
    build_mini_pe32(&pe, base, 0x1000, code, sizeof(code), rdata, sizeof(rdata));

    Program prog = {};
    char err[256] = "";
    LoadOptions lo = {};
    lo.no_debug_info = true;
    CHECKF(program_open_buffer(&prog, pe.buf, pe.size, "x86_dec_sw.exe", err, sizeof(err), &lo), "open: %s", err);
    Analysis a = {};
    CHECK(analysis_run(&prog, &a, nullptr));

    const SwitchTable* st = an_switch_at(&a, jmp_rva);
    CHECKF(st != nullptr && st->count == 3 && st->bounded == 1, "expected bounded 3-case switch at 0x%X", jmp_rva);
    if (st) {
        CHECKF(st->index_table == 0x2000 && st->index_count == 4 && st->index_size == 1,
               "expected 4-byte index table at 0x2000, got 0x%X (%u x %u)", st->index_table, st->index_count, st->index_size);
    }
    const u32 fn = an_func_at(&a, 0x1000);
    CHECK(fn != NONE);
    for (u32 i = 0; i < 3; ++i) {
        CHECKF(an_insn_at(&a, targets[i]) != NONE && an_func_containing(&a, targets[i]) == fn,
               "case %u at 0x%X missing or wrong func", i, targets[i]);
    }

    analysis_free(&a);
    program_close(&prog);
}
