// DWARF address ranges (.debug_ranges / .debug_rnglists), location lists (.debug_loc / .debug_loclists) and
// location expressions reduced to the common simple forms (register, frame-base offset, address, ...).
#include "dbg/dwarf/internal.h"
#include "dbg/dwarf/consts.h"
#include "arch/abi.h"

static constexpr u32 MAX_LIST = 1u << 20;      // entries per list: a corrupt list ends here

static u64 addr_max(u32 asz) { return asz >= 8 ? ~0ull : (1ull << (asz * 8)) - 1; }

// Offset of list `index` from the offsets table that follows a v5 list header (base = DW_AT_*_base).
static bool list_index(const DwSection* s, u64 base, u64 index, u32 osz, u64* off) {
    const u64 at = base + index * osz;
    if (!s->data || index > s->size || at < base || at > s->size || s->size - at < osz) return false;
    Cur c = cur_make(s->data + at, osz);
    *off = base + cur_uN(&c, osz);
    return !c.bad;
}

static void push_range(DwBuild* b, const Unit* u, u64 lo, u64 hi, u32* count, u64* mn, u64* mx) {
    if (hi <= lo || lo >= addr_max(u->addr_size) - 1 || (lo == 0 && u->secs->image_base != 0)) return;   // empty / dead
    if (!vec_push(&b->ranges, DwRange{ lo, hi })) { b->oom = true; return; }
    if (*count == 0 || lo < *mn) *mn = lo;
    if (*count == 0 || hi > *mx) *mx = hi;
    ++*count;
}

bool dw_read_ranges(DwBuild* b, const Unit* u, const Attr* a, u32* first, u32* count, u64* lo, u64* hi) {
    *first = b->ranges.count;
    *count = 0;
    *lo = *hi = 0;
    const u32 asz = u->addr_size;
    const u64 amax = addr_max(asz);
    if (u->version >= 5 || a->cls == AC_RNGLISTX) {
        const DwSection* s = &u->secs->sec[DWS_RNGLISTS];
        u64 off;
        if (a->cls == AC_RNGLISTX) {
            if (!list_index(s, u->rnglists_base, a->u, u->offset_size, &off)) return false;
        } else if (a->cls == AC_SECOFF || a->cls == AC_CONST) {
            off = a->u;
        } else return false;
        if (!s->data || off >= s->size) return false;
        Cur c = cur_make(s->data + off, s->size - off);
        u64 base = u->low_pc;
        for (u32 n = 0; n < MAX_LIST && !c.bad; ++n) {
            const u8 kind = cur_u8(&c);
            u64 x, y;
            switch (kind) {
            case DW_RLE_end_of_list: return !c.bad;
            case DW_RLE_base_addressx: if (!dw_addrx(u, cur_uleb(&c), &base)) return false; break;
            case DW_RLE_startx_endx:
                x = cur_uleb(&c); y = cur_uleb(&c);
                if (dw_addrx(u, x, &x) && dw_addrx(u, y, &y)) push_range(b, u, x, y, count, lo, hi);
                break;
            case DW_RLE_startx_length:
                x = cur_uleb(&c); y = cur_uleb(&c);
                if (dw_addrx(u, x, &x)) push_range(b, u, x, x + y, count, lo, hi);
                break;
            case DW_RLE_offset_pair:
                x = cur_uleb(&c); y = cur_uleb(&c);
                push_range(b, u, base + x, base + y, count, lo, hi);
                break;
            case DW_RLE_base_address: base = cur_uN(&c, asz); break;
            case DW_RLE_start_end: x = cur_uN(&c, asz); y = cur_uN(&c, asz); push_range(b, u, x, y, count, lo, hi); break;
            case DW_RLE_start_length: x = cur_uN(&c, asz); y = cur_uleb(&c); push_range(b, u, x, x + y, count, lo, hi); break;
            default: return false;
            }
        }
        return false;
    }
    // DWARF 2-4: (begin, end) pairs relative to the base; (max, addr) selects a new base; (0, 0) ends.
    const DwSection* s = &(u->split ? u->addr_secs : u->secs)->sec[DWS_RANGES];
    if (a->cls != AC_SECOFF && a->cls != AC_CONST) return false;
    const u64 off = a->u + u->ranges_base;
    if (!s->data || off < a->u || off >= s->size) return false;
    Cur c = cur_make(s->data + off, s->size - off);
    u64 base = u->low_pc;
    for (u32 n = 0; n < MAX_LIST && !c.bad; ++n) {
        const u64 x = cur_uN(&c, asz), y = cur_uN(&c, asz);
        if (c.bad) break;
        if (x == 0 && y == 0) return true;
        if (x == amax) { base = y; continue; }
        push_range(b, u, base + x, base + y, count, lo, hi);
    }
    return false;
}

// ---- expressions ---------------------------------------------------------------------------------------------

void dw_decode_expr(const Unit* u, const u8* p, u64 len, DwLoc* out) {
    out->kind = DWL_EXPR;
    out->reg = 0;
    out->value = 0;
    out->offset = 0;
    out->pieces = 0;
    if (len == 0) { out->kind = DWL_NONE; return; }
    Cur c = cur_make(p, len);
    const u8 op = cur_u8(&c);
    u8 kind = DWL_EXPR;
    u16 reg = 0;
    i64 val = 0;
    bool is_const = false;
    if (op >= DW_OP_reg0 && op <= DW_OP_reg31) { kind = DWL_REG; reg = (u16)(op - DW_OP_reg0); }
    else if (op == DW_OP_regx) { const u64 r = cur_uleb(&c); kind = DWL_REG; reg = r > 0xFFFFu ? 0xFFFFu : (u16)r; }
    else if (op >= DW_OP_breg0 && op <= DW_OP_breg31) { kind = DWL_BREG; reg = (u16)(op - DW_OP_breg0); val = cur_sleb(&c); }
    else if (op == DW_OP_bregx) { const u64 r = cur_uleb(&c); reg = r > 0xFFFFu ? 0xFFFFu : (u16)r; val = cur_sleb(&c); kind = DWL_BREG; }
    else if (op == DW_OP_fbreg) { kind = DWL_FBREG; val = cur_sleb(&c); }
    else if (op == DW_OP_call_frame_cfa) kind = DWL_CFA;
    else if (op == DW_OP_addr) { kind = DWL_ADDR; val = (i64)cur_uN(&c, u->addr_size); }
    else if (op == DW_OP_addrx || op == DW_OP_GNU_addr_index) {
        u64 a;
        if (dw_addrx(u, cur_uleb(&c), &a)) { kind = DWL_ADDR; val = (i64)a; }
    } else if (op == DW_OP_constx || op == DW_OP_GNU_const_index) {
        u64 a;
        if (dw_addrx(u, cur_uleb(&c), &a)) { is_const = true; val = (i64)a; }
    } else if (op == DW_OP_WASM_location) {
        const u8 wkind = cur_u8(&c);
        u64 idx = 0;
        if (wkind <= 2) idx = cur_uleb(&c);
        else if (wkind == 3) idx = cur_u32(&c);
        else c.bad = true;
        if (!c.bad) { kind = DWL_WASM_LOCAL; reg = wkind; val = (i64)idx; }
    } else if (op >= DW_OP_lit0 && op <= DW_OP_lit31) { is_const = true; val = op - DW_OP_lit0; }
    else {
        is_const = true;
        switch (op) {
        case DW_OP_const1u: val = cur_u8(&c); break;
        case DW_OP_const1s: val = (i8)cur_u8(&c); break;
        case DW_OP_const2u: val = cur_u16(&c); break;
        case DW_OP_const2s: val = (i16)cur_u16(&c); break;
        case DW_OP_const4u: val = cur_u32(&c); break;
        case DW_OP_const4s: val = (i32)cur_u32(&c); break;
        case DW_OP_const8u: case DW_OP_const8s: val = (i64)cur_u64(&c); break;
        case DW_OP_constu: val = (i64)cur_uleb(&c); break;
        case DW_OP_consts: val = cur_sleb(&c); break;
        default: is_const = false; break;
        }
    }
    if (c.bad) return;
    if (kind == DWL_WASM_LOCAL) {
        i64 add_off = 0;
        u8 pieces = 0;
        bool ok_tail = true;
        while (cur_left(&c) > 0 && !c.bad && ok_tail) {
            const u8 nop = cur_u8(&c);
            if (nop == DW_OP_plus_uconst) {
                add_off += (i64)cur_uleb(&c);
            } else if (nop == DW_OP_stack_value) {
                if (cur_left(&c) != 0) ok_tail = false;
                break;
            } else if (nop == DW_OP_piece) {
                cur_uleb(&c);
                if (!c.bad) pieces = cur_left(&c) ? 2 : 1;
                break;
            } else {
                ok_tail = false;
            }
        }
        if (!c.bad && ok_tail) {
            out->kind = DWL_WASM_LOCAL;
            out->reg = reg;
            out->value = val;
            out->offset = add_off;
            out->pieces = pieces;
        }
        return;
    }
    if (cur_left(&c) == 0) {
        if (is_const) kind = DWL_ADDR;                  // a lone constant is the address of the object
        out->kind = kind;
        out->reg = reg;
        out->value = val;
        return;
    }
    const u8 next = cur_u8(&c);
    if (next == DW_OP_plus_uconst && kind == DWL_ADDR) {
        val += (i64)cur_uleb(&c);
        if (!c.bad && cur_left(&c) == 0) { out->kind = DWL_ADDR; out->value = val; }
        return;
    }
    if (next == DW_OP_stack_value && is_const && cur_left(&c) == 0) { out->kind = DWL_IMPLICIT; out->value = val; return; }
    if ((next == DW_OP_GNU_push_tls_address || next == DW_OP_form_tls_address) && (is_const || kind == DWL_ADDR) &&
        cur_left(&c) == 0) {
        out->kind = DWL_TLS;
        out->value = val;
        return;
    }
    if (next == DW_OP_piece && kind != DWL_EXPR && !is_const) {
        cur_uleb(&c);
        if (c.bad) return;
        out->kind = kind;
        out->reg = reg;
        out->value = val;
        out->pieces = cur_left(&c) ? 2 : 1;
        return;
    }
    // Anything longer stays a raw expression (kind DWL_EXPR).
}

static void push_loc(DwBuild* b, const Unit* u, u8 sec, const u8* sec_data, const u8* expr, u64 len, u64 lo, u64 hi,
                     u32* count) {
    if (hi <= lo) return;
    DwLoc l = {};
    l.lo = lo;
    l.hi = hi;
    l.expr_sec = sec;
    l.expr_off = (u32)(expr - sec_data);
    l.expr_len = len > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)len;
    dw_decode_expr(u, expr, len, &l);
    if (!vec_push(&b->locs, l)) { b->oom = true; return; }
    ++*count;
}

void dw_read_location(DwBuild* b, const Unit* u, const Attr* a, u32* first, u32* count) {
    *first = b->locs.count;
    *count = 0;
    if (a->cls == AC_EXPRLOC || a->cls == AC_BLOCK) {
        push_loc(b, u, u->sec, u->base, a->ptr, a->len, 0, ~0ull, count);
        return;
    }
    const u32 asz = u->addr_size;
    const u64 amax = addr_max(asz);
    bool v5 = u->version >= 5 || a->cls == AC_LOCLISTX;
    u64 off;
    if (a->cls == AC_LOCLISTX) {
        if (!list_index(&u->secs->sec[DWS_LOCLISTS], u->loclists_base, a->u, u->offset_size, &off)) return;
    } else if (a->cls == AC_SECOFF || (a->cls == AC_CONST && (a->form == 0x06 || a->form == 0x07))) {
        off = a->u;
    } else return;
    if (v5) {
        const DwSection* s = &u->secs->sec[DWS_LOCLISTS];
        if (!s->data || off >= s->size) return;
        Cur c = cur_make(s->data + off, s->size - off);
        u64 base = u->low_pc;
        for (u32 n = 0; n < MAX_LIST && !c.bad; ++n) {
            const u8 kind = cur_u8(&c);
            u64 x = 0, y = 0;
            bool has_range = true;
            switch (kind) {
            case DW_LLE_end_of_list: return;
            case DW_LLE_base_addressx: if (!dw_addrx(u, cur_uleb(&c), &base)) return; continue;
            case DW_LLE_base_address: base = cur_uN(&c, asz); continue;
            case DW_LLE_startx_endx:
                x = cur_uleb(&c); y = cur_uleb(&c);
                has_range = dw_addrx(u, x, &x) && dw_addrx(u, y, &y);
                break;
            case DW_LLE_startx_length:
                x = cur_uleb(&c); y = cur_uleb(&c);
                has_range = dw_addrx(u, x, &x);
                y += x;
                break;
            case DW_LLE_offset_pair: x = base + cur_uleb(&c); y = base + cur_uleb(&c); break;
            case DW_LLE_default_location: x = 0; y = ~0ull; break;
            case DW_LLE_start_end: x = cur_uN(&c, asz); y = cur_uN(&c, asz); break;
            case DW_LLE_start_length: x = cur_uN(&c, asz); y = x + cur_uleb(&c); break;
            default: return;
            }
            const u64 len = cur_uleb(&c);
            const u8* expr = c.p;
            cur_skip(&c, len);
            if (c.bad) return;
            if (has_range) push_loc(b, u, DWS_LOCLISTS, s->data, expr, len, x, y, count);
        }
        return;
    }
    const DwSection* s = &u->secs->sec[DWS_LOC];
    if (!s->data || off >= s->size) return;
    Cur c = cur_make(s->data + off, s->size - off);
    u64 base = u->low_pc;
    for (u32 n = 0; n < MAX_LIST && !c.bad; ++n) {
        const u64 x = cur_uN(&c, asz), y = cur_uN(&c, asz);
        if (c.bad || (x == 0 && y == 0)) return;
        if (x == amax) { base = y; continue; }
        const u64 len = cur_u16(&c);
        const u8* expr = c.p;
        cur_skip(&c, len);
        if (c.bad) return;
        push_loc(b, u, DWS_LOC, s->data, expr, len, base + x, base + y, count);
    }
}

u8 dwarf_reg_abi(Arch arch, u16 r) {
    if (arch == ARCH_ARM64) {
        if (r <= 30) return (u8)r;                                     // X0..X30 (FP=29, LR=30)
        if (r == 31) return A64_SP;                                    // SP
        if (r >= 64 && r <= 95) return (u8)(A64_V0 + (r - 64));        // V0..V31
        return AR_NONE;
    }
    if (arch == ARCH_ARM32) {
        if (r <= 15) return (u8)r;                                     // R0..R15 (SP=13, LR=14, PC=15)
        if (r >= 64 && r <= 95) return (u8)(A32_D0 + (r - 64) / 2);    // S0..S31 -> D0..D15
        if (r >= 256 && r <= 287) return (u8)(A32_D0 + (r - 256));     // D0..D31
        return AR_NONE;
    }
    if (arch == ARCH_X64) {
        static const u8 x64_gpr[16] = { AR_AX, AR_DX, AR_CX, AR_BX, AR_SI, AR_DI, AR_BP, AR_SP,
                                        AR_R8, AR_R9, AR_R10, AR_R11, AR_R12, AR_R13, AR_R14, AR_R15 };
        if (r < 16) return x64_gpr[r];
        if (r >= 17 && r <= 32) return (u8)(AR_XMM0 + (r - 17));       // xmm0..15
        if (r >= 67 && r <= 82) return (u8)(AR_XMM0 + 16 + (r - 67));  // xmm16..31
        return AR_NONE;
    }
    if (arch == ARCH_X86 || arch == ARCH_X86_16) {
        static const u8 x86_gpr[8] = { AR_AX, AR_CX, AR_DX, AR_BX, AR_SP, AR_BP, AR_SI, AR_DI };
        if (r < 8) return x86_gpr[r];
        if (r >= 21 && r <= 28) return (u8)(AR_XMM0 + (r - 21));       // xmm0..7
        return AR_NONE;
    }
    return AR_NONE;
}
