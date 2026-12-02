// Instruction table: rows registered by the ops_<group>.cpp files (EMU_OPS_REGISTER), indexed by mnemonic on first use.
#include "emu/emu_ops.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

namespace {

constexpr u32 MN_COUNT = ZYDIS_MNEMONIC_MAX_VALUE + 1;

EmuOpTableReg* s_first;
EmuOpTableReg* s_last;

// Rows per mnemonic: flat[start[m] .. start[m + 1]), predicate rows first (registration order), then catch-alls.
u32* s_start;
const EmuOpRow** s_flat;
INIT_ONCE s_once = INIT_ONCE_STATIC_INIT;

BOOL CALLBACK build(PINIT_ONCE, PVOID, PVOID*) {
    u32* count = (u32*)calloc(MN_COUNT + 1, sizeof(u32));
    s_start = (u32*)calloc(MN_COUNT + 1, sizeof(u32));
    if (!count || !s_start) return TRUE;
    u32 total = 0;
    for (EmuOpTableReg* r = s_first; r; r = r->next)
        for (u32 i = 0; i < r->count; ++i)
            if (r->rows[i].mnemonic < MN_COUNT && r->rows[i].fn) { ++count[r->rows[i].mnemonic]; ++total; }
    for (u32 m = 0; m < MN_COUNT; ++m) s_start[m + 1] = s_start[m] + count[m];
    s_flat = (const EmuOpRow**)calloc(total ? total : 1, sizeof(EmuOpRow*));
    if (!s_flat) return TRUE;
    memset(count, 0, (MN_COUNT + 1) * sizeof(u32));
    for (int pass = 0; pass < 2; ++pass)        // predicate rows, then rows without one
        for (EmuOpTableReg* r = s_first; r; r = r->next)
            for (u32 i = 0; i < r->count; ++i) {
                const EmuOpRow* row = &r->rows[i];
                if (row->mnemonic >= MN_COUNT || !row->fn || (pass == 0) != (row->match != nullptr)) continue;
                s_flat[s_start[row->mnemonic] + count[row->mnemonic]++] = row;
            }
    free(count);
    return TRUE;
}

void ensure_built() { InitOnceExecuteOnce(&s_once, build, nullptr, nullptr); }

}  // namespace

void emu_ops_register(EmuOpTableReg* r) {
    if (s_last) s_last->next = r;
    else s_first = r;
    s_last = r;
}

const EmuOpRow* emu_ops_lookup(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand* zo) {
    ensure_built();
    if (!s_flat || zi->mnemonic >= MN_COUNT) return nullptr;
    for (u32 i = s_start[zi->mnemonic]; i < s_start[zi->mnemonic + 1]; ++i) {
        const EmuOpRow* row = s_flat[i];
        if (!row->match || row->match(zi, zo)) return row;
    }
    return nullptr;
}

bool emu_ops_has(u16 mnemonic) {
    ensure_built();
    return s_flat && mnemonic < MN_COUNT && s_start[mnemonic + 1] > s_start[mnemonic];
}

u32 emu_ops_mnemonic_count() {
    ensure_built();
    u32 n = 0;
    if (s_flat)
        for (u32 m = 0; m < MN_COUNT; ++m) n += s_start[m + 1] > s_start[m];
    return n;
}

u32 emu_ops_duplicates(char* buf, u32 cap) {
    ensure_built();
    u32 dups = 0, len = 0;
    if (cap) buf[0] = 0;
    if (!s_flat) return 0;
    for (u32 m = 0; m < MN_COUNT; ++m) {
        const EmuOpRow* catch_all = nullptr;
        for (u32 i = s_start[m]; i < s_start[m + 1]; ++i) {
            if (s_flat[i]->match) continue;
            if (catch_all) {
                ++dups;
                if (len < cap) {
                    const int n = snprintf(buf + len, cap - len, "%s%s", len ? " " : "", ZydisMnemonicGetString((ZydisMnemonic)m));
                    if (n > 0) len += (u32)n;
                }
            }
            catch_all = s_flat[i];
        }
    }
    return dups;
}

u16 emu_mnemonic_find(const char* name) {
    if (!name) return 0;
    for (u32 m = 1; m < MN_COUNT; ++m) {
        const char* s = ZydisMnemonicGetString((ZydisMnemonic)m);
        if (s && !_stricmp(s, name)) return (u16)m;
    }
    return 0;
}

const char* emu_mnemonic_name(u16 mnemonic) {
    const char* s = ZydisMnemonicGetString((ZydisMnemonic)mnemonic);
    return s ? s : "?";
}

int emu_cc_of(u16 mn) {
    switch (mn) {
        case ZYDIS_MNEMONIC_JO: case ZYDIS_MNEMONIC_SETO: case ZYDIS_MNEMONIC_CMOVO: return 0x0;
        case ZYDIS_MNEMONIC_JNO: case ZYDIS_MNEMONIC_SETNO: case ZYDIS_MNEMONIC_CMOVNO: return 0x1;
        case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_SETB: case ZYDIS_MNEMONIC_CMOVB: return 0x2;
        case ZYDIS_MNEMONIC_JNB: case ZYDIS_MNEMONIC_SETNB: case ZYDIS_MNEMONIC_CMOVNB: return 0x3;
        case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_SETZ: case ZYDIS_MNEMONIC_CMOVZ: return 0x4;
        case ZYDIS_MNEMONIC_JNZ: case ZYDIS_MNEMONIC_SETNZ: case ZYDIS_MNEMONIC_CMOVNZ: return 0x5;
        case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_SETBE: case ZYDIS_MNEMONIC_CMOVBE: return 0x6;
        case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_SETNBE: case ZYDIS_MNEMONIC_CMOVNBE: return 0x7;
        case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_SETS: case ZYDIS_MNEMONIC_CMOVS: return 0x8;
        case ZYDIS_MNEMONIC_JNS: case ZYDIS_MNEMONIC_SETNS: case ZYDIS_MNEMONIC_CMOVNS: return 0x9;
        case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_SETP: case ZYDIS_MNEMONIC_CMOVP: return 0xA;
        case ZYDIS_MNEMONIC_JNP: case ZYDIS_MNEMONIC_SETNP: case ZYDIS_MNEMONIC_CMOVNP: return 0xB;
        case ZYDIS_MNEMONIC_JL: case ZYDIS_MNEMONIC_SETL: case ZYDIS_MNEMONIC_CMOVL: return 0xC;
        case ZYDIS_MNEMONIC_JNL: case ZYDIS_MNEMONIC_SETNL: case ZYDIS_MNEMONIC_CMOVNL: return 0xD;
        case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_SETLE: case ZYDIS_MNEMONIC_CMOVLE: return 0xE;
        case ZYDIS_MNEMONIC_JNLE: case ZYDIS_MNEMONIC_SETNLE: case ZYDIS_MNEMONIC_CMOVNLE: return 0xF;
    }
    return -1;
}
