// x64 call stacks through the exception directory of mapped PE images (tg_unwind.h). The unwind rules follow the
// documented x64 exception-handling format (UNWIND_INFO, UNWIND_CODE operations, chained entries, epilog form):
// every value is read from target memory and bounds-checked; a malformed table ends the walk.
#include "target/tg_unwind.h"
#include "target/tg_emu.h"
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_CHAIN = 32;
constexpr u32 MAX_MODULES = 64;

enum : u8 { RSP = 4, RBP = 5 };
const char* const s_gpr[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15" };

struct Ctx {
    u64 r[16];
    u64 rip;
};

struct PData {              // exception directory of one module (as mapped in the target)
    u64 base;
    u32 rva, size;          // 0 when the module has none / it is unreadable
    bool tried;
};

struct Walk {
    TgTarget* t;
    PData pd[MAX_MODULES];
};

template <typename T> bool rd(TgTarget* t, u64 va, T* out) { return tg_read(t, va, out, sizeof(T)) == sizeof(T); }

const PData* pdata_of(Walk* w, u32 module) {
    if (module >= MAX_MODULES || module >= w->t->modules.count) return nullptr;
    PData* p = &w->pd[module];
    if (p->tried) return p->size ? p : nullptr;
    p->tried = true;
    const TgModule& m = w->t->modules.data[module];
    p->base = m.base;
    u16 mz = 0;
    u32 lfanew = 0, sig = 0;
    u16 magic = 0;
    if (!rd(w->t, m.base, &mz) || mz != 0x5A4D || !rd(w->t, m.base + 0x3C, &lfanew) || lfanew > 0x10000) return nullptr;
    const u64 nt = m.base + lfanew;
    if (!rd(w->t, nt, &sig) || sig != 0x4550 || !rd(w->t, nt + 0x18, &magic) || magic != 0x20B) return nullptr;
    u32 ndirs = 0, dir[2] = {};
    if (!rd(w->t, nt + 0x18 + 0x6C, &ndirs) || ndirs <= 3 || tg_read(w->t, nt + 0x18 + 0x70 + 3 * 8, dir, 8) != 8) return nullptr;
    if (!dir[0] || !dir[1] || dir[0] >= m.size || dir[1] > m.size - dir[0]) return nullptr;
    p->rva = dir[0];
    p->size = dir[1] / 12 * 12;
    return p->size ? p : nullptr;
}

// RUNTIME_FUNCTION { begin, end, unwind } containing `rva` (binary search over the sorted table).
bool lookup(Walk* w, const PData* p, u32 rva, u32 rf[3]) {
    u32 lo = 0, hi = p->size / 12;
    while (lo < hi) {
        const u32 mid = lo + (hi - lo) / 2;
        u32 e[3];
        if (tg_read(w->t, p->base + p->rva + (u64)mid * 12, e, 12) != 12) return false;
        if (rva < e[0]) hi = mid;
        else if (rva >= e[1]) lo = mid + 1;
        else {
            memcpy(rf, e, 12);
            return true;
        }
    }
    return false;
}

// The documented epilog form: [add rsp, imm | lea rsp, [fp + disp]] pop* (ret | jmp). If pc starts such a sequence
// (at any of its instructions), executes the rest on `c` and returns true.
bool try_epilog(TgTarget* t, Ctx* c, u64 pc, u8 frame_reg) {
    u8 b[64];
    const u32 n = (u32)tg_read(t, pc, b, sizeof(b));
    Ctx v = *c;
    u32 i = 0;
    bool seen = false;
    // add rsp, imm8 / imm32
    if (i + 4 <= n && b[i] == 0x48 && b[i + 1] == 0x83 && b[i + 2] == 0xC4) {
        v.r[RSP] += (u64)(i64)(i8)b[i + 3];
        i += 4;
        seen = true;
    } else if (i + 7 <= n && b[i] == 0x48 && b[i + 1] == 0x81 && b[i + 2] == 0xC4) {
        i32 imm;
        memcpy(&imm, b + i + 3, 4);
        v.r[RSP] += (u64)(i64)imm;
        i += 7;
        seen = true;
    } else if (i + 4 <= n && (b[i] & 0xFB) == 0x48 && b[i + 1] == 0x8D && frame_reg) {
        // lea rsp, [frame + disp8 / disp32] (REX.W, REX.B for r8..r15)
        const u8 modrm = b[i + 2];
        const u8 rm = (u8)((modrm & 7) | ((b[i] & 1) << 3));
        if (((modrm >> 3) & 7) == RSP && rm == frame_reg && (modrm & 7) != 4) {
            if ((modrm >> 6) == 1) {
                v.r[RSP] = v.r[frame_reg] + (u64)(i64)(i8)b[i + 3];
                i += 4;
                seen = true;
            } else if ((modrm >> 6) == 2 && i + 7 <= n) {
                i32 d;
                memcpy(&d, b + i + 3, 4);
                v.r[RSP] = v.r[frame_reg] + (u64)(i64)d;
                i += 7;
                seen = true;
            } else {
                return false;
            }
        }
    }
    for (u32 pops = 0; pops < 16; ++pops) {    // pop r64 (41 for r8..r15)
        u32 reg;
        if (i < n && b[i] >= 0x58 && b[i] <= 0x5F) {
            reg = b[i] - 0x58u;
            i += 1;
        } else if (i + 1 < n && b[i] == 0x41 && b[i + 1] >= 0x58 && b[i + 1] <= 0x5F) {
            reg = 8 + b[i + 1] - 0x58u;
            i += 2;
        } else {
            break;
        }
        if (!rd(t, v.r[RSP], &v.r[reg])) return false;
        v.r[RSP] += 8;
        seen = true;
    }
    if (i >= n) return false;
    const bool ret = b[i] == 0xC3 || b[i] == 0xC2 || (b[i] == 0xF3 && i + 1 < n && b[i + 1] == 0xC3);
    const bool jmp = b[i] == 0xE9 || b[i] == 0xEB || (b[i] == 0xFF && i + 1 < n && b[i + 1] == 0x25) ||
                     (b[i] == 0x48 && i + 2 < n && b[i + 1] == 0xFF && b[i + 2] == 0x25);
    if (!ret && !(jmp && seen)) return false;  // a lone jmp is not an epilog
    if (!rd(t, v.r[RSP], &v.rip)) return false;
    v.r[RSP] += 8;
    *c = v;
    return true;
}

// Slots one unwind code occupies (its operation plus the following data slots).
u32 code_slots(u16 code) {
    const u8 op = (code >> 8) & 15, info = (u8)(code >> 12);
    switch (op) {
        case 1: return info ? 3 : 2;
        case 4: case 6: case 8: return 2;
        case 5: case 7: case 9: return 3;
        default: return 1;
    }
}

// Applies one UNWIND_INFO (and its chain). `off` = pc offset into the function (only codes of the prolog part that
// already ran apply). Sets *mach when a machine frame was popped (rip already restored). False: malformed / unreadable.
bool apply_unwind(TgTarget* t, Ctx* c, u64 base, u32 unwind_rva, u32 off, bool* mach) {
    for (u32 depth = 0; depth < MAX_CHAIN; ++depth) {
        u8 hdr[4];
        if (tg_read(t, base + unwind_rva, hdr, 4) != 4) return false;
        const u8 version = hdr[0] & 7, flags = hdr[0] >> 3, prolog = hdr[1], count = hdr[2];
        const u8 fr = hdr[3] & 15, fo = hdr[3] >> 4;
        if (version != 1 && version != 2) return false;
        u16 codes[256];
        if (count && tg_read(t, base + unwind_rva + 4, codes, count * 2u) != count * 2u) return false;
        // The frame register only holds the frame base once the prolog set it: find that code's offset.
        u64 frame_base = c->r[RSP];
        for (u32 i = 0; i < count; i += code_slots(codes[i])) {
            if (((codes[i] >> 8) & 15) == 3 && fr) {
                if (depth || off >= prolog || off >= (codes[i] & 0xFF)) frame_base = c->r[fr] - 16ull * fo;
                break;
            }
        }
        for (u32 i = 0; i < count;) {
            const u8 at = codes[i] & 0xFF, op = (codes[i] >> 8) & 15, info = (u8)(codes[i] >> 12);
            const bool applies = depth || off >= prolog || off >= at;
            u32 slots = 1;
            switch (op) {
                case 0:     // UWOP_PUSH_NONVOL
                    if (applies) {
                        if (!rd(t, c->r[RSP], &c->r[info])) return false;
                        c->r[RSP] += 8;
                    }
                    break;
                case 1: {   // UWOP_ALLOC_LARGE
                    u64 size;
                    if (info == 0) {
                        if (i + 1 >= count) return false;
                        size = codes[i + 1] * 8ull;
                        slots = 2;
                    } else {
                        if (i + 2 >= count) return false;
                        size = codes[i + 1] | (u64)codes[i + 2] << 16;
                        slots = 3;
                    }
                    if (applies) c->r[RSP] += size;
                    break;
                }
                case 2:     // UWOP_ALLOC_SMALL
                    if (applies) c->r[RSP] += info * 8ull + 8;
                    break;
                case 3:     // UWOP_SET_FPREG
                    if (applies) c->r[RSP] = frame_base;
                    break;
                case 4:     // UWOP_SAVE_NONVOL
                case 5: {   // UWOP_SAVE_NONVOL_FAR
                    u64 o;
                    if (op == 4) {
                        if (i + 1 >= count) return false;
                        o = codes[i + 1] * 8ull;
                        slots = 2;
                    } else {
                        if (i + 2 >= count) return false;
                        o = codes[i + 1] | (u64)codes[i + 2] << 16;
                        slots = 3;
                    }
                    if (applies && !rd(t, frame_base + o, &c->r[info])) return false;
                    break;
                }
                case 6: case 7: case 8: case 9:    // v2 UWOP_EPILOG / v1 SAVE_XMM(_FAR), SAVE_XMM128(_FAR): no GPRs
                    slots = code_slots(codes[i]);
                    break;
                case 10:    // UWOP_PUSH_MACHFRAME
                    if (applies) {
                        if (info) c->r[RSP] += 8;  // error code
                        u64 rip, rsp;
                        if (!rd(t, c->r[RSP], &rip) || !rd(t, c->r[RSP] + 24, &rsp)) return false;
                        c->rip = rip;
                        c->r[RSP] = rsp;
                        *mach = true;
                    }
                    break;
                default: return false;
            }
            i += slots;
        }
        if (!(flags & 4)) return true;     // UNW_FLAG_CHAININFO: the primary entry follows the (even) code array
        u32 rf[3];
        if (tg_read(t, base + unwind_rva + 4 + ((count + 1u) & ~1u) * 2u, rf, 12) != 12) return false;
        unwind_rva = rf[2];
    }
    return false;
}

}  // namespace

u32 tg_unwind(TgTarget* t, u32 tid, TgFrame* out, u32 max) {
    if (!max) return 0;
    Ctx c = {};
    for (u32 i = 0; i < 16; ++i)
        if (!tg_reg_get(t, tid, s_gpr[i], &c.r[i])) return 0;
    if (!tg_reg_get(t, tid, "rip", &c.rip)) return 0;
    const TgEmu* emu = tg_emu(t);
    const u64 sentinel = emu ? emu->f.sentinel : 0;
    Walk* w = (Walk*)calloc(1, sizeof(Walk));
    if (!w) return 0;
    w->t = t;
    u32 n = 0;
    u8 how = TG_UNW_TOP;
    while (n < max) {
        TgFrame& f = out[n++];
        f.pc = c.rip;
        f.sp = c.r[RSP];
        f.how = how;
        f.func = 0;
        f.module = tg_module_at(t, c.rip);
        const PData* pd = f.module != TG_NONE ? pdata_of(w, f.module) : nullptr;
        u32 rf[3];
        const bool have = pd && c.rip - pd->base < 0xFFFFFFFFull && lookup(w, pd, (u32)(c.rip - pd->base), rf);
        const u64 sp0 = c.r[RSP];
        bool mach = false;
        if (have) {
            f.func = pd->base + rf[0];
            // Chained entries describe a part of a function: its primary entry is the function start for display.
            u8 hdr[4];
            if (tg_read(t, pd->base + rf[2], hdr, 4) == 4 && (hdr[0] >> 3) & 4) {
                u32 root[3];
                if (tg_read(t, pd->base + rf[2] + 4 + ((hdr[2] + 1u) & ~1u) * 2u, root, 12) == 12) f.func = pd->base + root[0];
            }
            const u8 fr = tg_read(t, pd->base + rf[2], hdr, 4) == 4 ? hdr[3] & 15 : 0;
            if (try_epilog(t, &c, c.rip, fr)) {
                how = TG_UNW_EPILOG;
            } else {
                if (!apply_unwind(t, &c, pd->base, rf[2], (u32)(c.rip - pd->base) - rf[0], &mach)) break;
                if (!mach) {
                    if (!rd(t, c.r[RSP], &c.rip)) break;
                    c.r[RSP] += 8;
                }
                how = mach ? TG_UNW_MACHFRAME : TG_UNW_PDATA;
            }
        } else {
            if (!rd(t, c.r[RSP], &c.rip)) break;
            c.r[RSP] += 8;
            how = TG_UNW_LEAF;
        }
        if (!c.rip || c.rip == sentinel || c.r[RSP] <= sp0 || c.rip >= (1ull << 47)) break;
    }
    free(w);
    return n;
}
