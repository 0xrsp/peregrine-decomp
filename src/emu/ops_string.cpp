// String instructions (docs/notes/emu-flow.md): movs / stos / lods / cmps / scas in every element size, with rep /
// repe / repne, DF, the 0x67 address-size prefix (esi / edi / ecx, upper halves zeroed) and an fs / gs override on the
// rsi operand; xlat. ins / outs are privileged (ops_system.cpp).
//
// Long rep loops are interruptible: every iteration counts as one retired instruction, a handler call runs at most
// the run's remaining instruction budget (e->run_limit) and CHUNK iterations, then returns EMU_EX_REPEAT with rip
// still at the instruction and rcx / rsi / rdi updated, exactly as an interrupt or single-step trap leaves it on
// hardware. A fault mid-loop leaves the completed iterations done. With DF = 0, rep movs / stos / cmps / scas work on
// page-sized pieces at once (the element loop takes over for overlap, page crossings and faults: same results).
#include "emu/emu_ops.h"

namespace {

constexpr u64 CHUNK = 16384;    // iterations per handler call (the run loop checks stops / time between calls)

enum StrKind : u32 { S_MOVS, S_STOS, S_LODS, S_CMPS, S_SCAS };

u64 seg_base(const Emu* e, u8 seg) { return seg == EMU_FS ? e->cpu.fs_base : seg == EMU_GS ? e->cpu.gs_base : 0; }

// Address registers at the instruction's address size.
u64 areg(const Emu* e, u8 r, u32 asize) { return asize == 4 ? (u32)e->cpu.gpr[r] : e->cpu.gpr[r]; }
void aset(Emu* e, u8 r, u32 asize, u64 v) { e->cpu.gpr[r] = asize == 4 ? (u32)v : v; }

struct StrCtx {
    u32 kind, size, asize;
    i64 step;               // +size or -size (DF)
    u64 src_base;           // segment base for the rsi operand (fs / gs override)
};

// One iteration; false on a fault (e->mem.fault set, registers unchanged for this iteration).
bool str_step(Emu* e, const StrCtx& c) {
    const u32 as = c.asize, sz = c.size;
    switch (c.kind) {
        case S_MOVS: {
            u64 v;
            if (!emu_load(e, areg(e, EMU_RSI, as) + c.src_base, sz, &v)) return false;
            if (!emu_store(e, areg(e, EMU_RDI, as), sz, v)) return false;
            aset(e, EMU_RSI, as, areg(e, EMU_RSI, as) + c.step);
            aset(e, EMU_RDI, as, areg(e, EMU_RDI, as) + c.step);
            return true;
        }
        case S_STOS:
            if (!emu_store(e, areg(e, EMU_RDI, as), sz, e->cpu.gpr[EMU_RAX])) return false;
            aset(e, EMU_RDI, as, areg(e, EMU_RDI, as) + c.step);
            return true;
        case S_LODS: {
            u64 v;
            if (!emu_load(e, areg(e, EMU_RSI, as) + c.src_base, sz, &v)) return false;
            emu_gpr_set(&e->cpu, EMU_RAX, sz, v);
            aset(e, EMU_RSI, as, areg(e, EMU_RSI, as) + c.step);
            return true;
        }
        case S_CMPS: {
            u64 a, b;
            if (!emu_load(e, areg(e, EMU_RSI, as) + c.src_base, sz, &a)) return false;
            if (!emu_load(e, areg(e, EMU_RDI, as), sz, &b)) return false;
            emu_flags_sub(&e->cpu, a, b, a - b, sz);
            aset(e, EMU_RSI, as, areg(e, EMU_RSI, as) + c.step);
            aset(e, EMU_RDI, as, areg(e, EMU_RDI, as) + c.step);
            return true;
        }
        default: {
            const u64 a = e->cpu.gpr[EMU_RAX] & emu_mask(sz);
            u64 b;
            if (!emu_load(e, areg(e, EMU_RDI, as), sz, &b)) return false;
            emu_flags_sub(&e->cpu, a, b, a - b, sz);
            aset(e, EMU_RDI, as, areg(e, EMU_RDI, as) + c.step);
            return true;
        }
    }
}

// Elements from `va` to the end of its page.
u64 page_room(u64 va, u32 size) { return (EMU_PAGE - (va & (EMU_PAGE - 1))) / size; }

// Bulk paths (DF = 0, 64-bit addressing): up to `max` elements inside one page on each side, moved / compared on the
// host at once. Return the elements done; 0 when the element loop must do the next one (piece too small, overlap, a
// fault to locate); BULK_FAULT when a guard page fired (the guard bit is gone, so the fault is reported now: it is the
// first element's fault, same address, since the piece starts at the current element).
constexpr i64 BULK_FAULT = -1;

i64 bulk_failed(Emu* e) { return e->mem.fault.kind == EMU_FAULT_GUARD ? BULK_FAULT : 0; }

i64 str_bulk_move(Emu* e, const StrCtx& c, u64 max) {
    u8 buf[EMU_PAGE];
    const u64 dst = e->cpu.gpr[EMU_RDI];
    u64 n = page_room(dst, c.size);
    if (n > max) n = max;
    if (c.kind == S_STOS) {
        if (n < 2) return 0;
        const u64 v = e->cpu.gpr[EMU_RAX];
        for (u64 i = 0; i < n; ++i) memcpy(buf + i * c.size, &v, c.size);
        if (!emu_mem_write(&e->mem, dst, buf, n * c.size)) return bulk_failed(e);
        e->cpu.gpr[EMU_RDI] = dst + n * c.size;
        return (i64)n;
    }
    const u64 src = e->cpu.gpr[EMU_RSI] + c.src_base;
    const u64 rs = page_room(src, c.size);
    if (n > rs) n = rs;
    const u64 bytes = n * c.size;
    if (n < 2 || (dst > src && dst < src + bytes)) return 0;    // forward overlap repeats the pattern: element loop
    if (!emu_mem_read(&e->mem, src, buf, bytes) || !emu_mem_write(&e->mem, dst, buf, bytes)) return bulk_failed(e);
    e->cpu.gpr[EMU_RSI] += bytes;
    e->cpu.gpr[EMU_RDI] = dst + bytes;
    return (i64)n;
}

u64 elem(const u8* p, u32 size) {
    u64 v = 0;
    memcpy(&v, p, size);
    return v;
}

// repe / repne cmps / scas: reads the piece, finds the terminating element, sets the flags of its compare. *stop =
// the condition ended the loop. Memory read hooks see the whole piece (also bytes past the terminating element).
i64 str_bulk_scan(Emu* e, const StrCtx& c, u64 max, bool repne, bool* stop) {
    u8 dbuf[EMU_PAGE], sbuf[EMU_PAGE];
    const u64 dst = e->cpu.gpr[EMU_RDI];
    u64 n = page_room(dst, c.size);
    if (n > max) n = max;
    u64 src = 0;
    if (c.kind == S_CMPS) {
        src = e->cpu.gpr[EMU_RSI] + c.src_base;
        const u64 rs = page_room(src, c.size);
        if (n > rs) n = rs;
    }
    if (n < 2) return 0;
    const u64 bytes = n * c.size;
    // the element loop reads [rsi] before [rdi]: keep that order so the first fault is the same one
    if (c.kind == S_CMPS && !emu_mem_read(&e->mem, src, sbuf, bytes)) return bulk_failed(e);
    if (!emu_mem_read(&e->mem, dst, dbuf, bytes)) return bulk_failed(e);
    const u64 m = emu_mask(c.size), ax = e->cpu.gpr[EMU_RAX] & m;
    u64 k = 0, a = 0, b = 0;
    *stop = false;
    if (c.kind == S_SCAS && c.size == 1 && repne) {        // strlen / memchr loops
        const u8* hit = (const u8*)memchr(dbuf, (int)ax, n);
        k = hit ? (u64)(hit - dbuf) : n - 1;
    }
    while (k < n) {
        a = c.kind == S_CMPS ? elem(sbuf + k * c.size, c.size) : ax;
        b = elem(dbuf + k * c.size, c.size);
        ++k;
        if ((a == b) == repne) { *stop = true; break; }
    }
    emu_flags_sub(&e->cpu, a, b, a - b, c.size);
    e->cpu.gpr[EMU_RDI] = dst + k * c.size;
    if (c.kind == S_CMPS) e->cpu.gpr[EMU_RSI] += k * c.size;
    return (i64)k;
}

u32 op_string(Emu* e, const EmuInsn* in) {
    StrCtx c;
    c.kind = in->aux & 0xFF;
    c.size = in->aux >> 8;
    c.asize = in->asize == 4 ? 4 : 8;
    c.step = emu_flag(&e->cpu, EMU_DF) ? -(i64)c.size : (i64)c.size;
    c.src_base = seg_base(e, in->seg);
    if (!(in->prefix & (EMU_PFX_REP | EMU_PFX_REPNE))) {
        if (!str_step(e, c)) return emu_fault_mem(e);
        return EMU_EX_NEXT;
    }
    u64 count = areg(e, EMU_RCX, c.asize);
    if (!count) return EMU_EX_NEXT;
    u64 budget = e->run_limit > e->icount ? e->run_limit - e->icount : 1;
    if (budget > CHUNK) budget = CHUNK;
    const bool conditional = c.kind == S_CMPS || c.kind == S_SCAS;
    const bool repne = (in->prefix & EMU_PFX_REPNE) != 0;
    const bool bulk = c.kind != S_LODS && c.step > 0 && c.asize == 8;
    u64 n = 0;
    bool done = false;
    while (n < budget) {
        if (bulk) {
            const u64 max = count < budget - n ? count : budget - n;
            bool stop = false;
            const i64 k = conditional ? str_bulk_scan(e, c, max, repne, &stop) : str_bulk_move(e, c, max);
            if (k == BULK_FAULT) {
                e->icount += n;
                return emu_fault_mem(e);
            }
            if (k) {
                n += (u64)k;
                count -= (u64)k;
                e->cpu.gpr[EMU_RCX] = count;
                if (!count || stop) { done = true; break; }
                continue;
            }
        }
        if (!str_step(e, c)) {
            e->icount += n;                                 // completed iterations stay done
            return emu_fault_mem(e);
        }
        --count;
        aset(e, EMU_RCX, c.asize, count);
        ++n;
        if (!count || (conditional && emu_flag(&e->cpu, EMU_ZF) == repne)) { done = true; break; }
    }
    e->icount += n - 1;                                     // the run loop counts one
    return done ? EMU_EX_NEXT : EMU_EX_REPEAT;
}

// xlat: al = [seg: rbx + al] (ebx + al with 0x67).
u32 op_xlat(Emu* e, const EmuInsn* in) {
    u64 a = e->cpu.gpr[EMU_RBX] + (e->cpu.gpr[EMU_RAX] & 0xFF);
    if (in->asize == 4) a = (u32)a;
    u64 v;
    if (!emu_load(e, a + seg_base(e, in->seg), 1, &v)) return emu_fault_mem(e);
    emu_gpr_set(&e->cpu, EMU_RAX, 1, v);
    return EMU_EX_NEXT;
}

// movsd / cmpsd are also SSE mnemonics (0F map): the string forms are the one-byte opcodes.
bool legacy_map(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand*) {
    return zi->opcode_map == ZYDIS_OPCODE_MAP_DEFAULT;
}

#define STR_ROWS(name, kind)                                                                                  \
    { ZYDIS_MNEMONIC_##name##B, op_string, (kind) | 1u << 8, legacy_map },                                 \
    { ZYDIS_MNEMONIC_##name##W, op_string, (kind) | 2u << 8, legacy_map },                                 \
    { ZYDIS_MNEMONIC_##name##D, op_string, (kind) | 4u << 8, legacy_map },                                 \
    { ZYDIS_MNEMONIC_##name##Q, op_string, (kind) | 8u << 8, legacy_map }

const EmuOpRow s_string_rows[] = {
    STR_ROWS(MOVS, S_MOVS),
    STR_ROWS(STOS, S_STOS),
    STR_ROWS(LODS, S_LODS),
    STR_ROWS(CMPS, S_CMPS),
    STR_ROWS(SCAS, S_SCAS),
    { ZYDIS_MNEMONIC_XLAT, op_xlat },
};

}  // namespace

EMU_OPS_REGISTER(s_string_rows);
