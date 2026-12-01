// x86 position-independent code: after `call __x86.get_pc_thunk.<reg>` (mov reg, [esp]; ret) or `call 1f; 1: pop reg`
// and `add reg, _GLOBAL_OFFSET_TABLE_ - .`, [reg + disp] operands are absolute addresses. They get Insn.target like
// rip-relative operands on x64, so xrefs, strings and GOT slots resolve; PLT stubs (jmp [ebx + slot]) get their GOT
// slot so they become import thunks. Runs on the sorted instructions of every discovery round (build_cfg), before
// blocks are split.
#include "analysis/internal.h"
#include "core/sort.h"
#include "fmt/elf.h"
#include <stdlib.h>

static constexpr u32 MAX_TRACK = 8192;      // instructions followed after one base setup

// Register loaded by a get_pc_thunk at `t` (8B /r with [esp]: mov reg, [esp]; ret), or 0xFF.
static u8 thunk_reg(const Image* img, Rva t) {
    if (t == RVA_NONE || t >= img->mem_size || img->mem_size - t < 4) return 0xFF;
    const u8* p = img->mem + t;
    if (p[0] != 0x8B || (p[1] & 0xC7) != 0x04 || p[2] != 0x24 || p[3] != 0xC3) return 0xFF;
    const u8 reg = (p[1] >> 3) & 7;
    return reg == 4 ? 0xFF : reg;
}

static bool decode_use(const Image* img, Rva rva, X86RegUse* u) {
    const u32 avail = img->mem_size - rva < 15 ? img->mem_size - rva : 15;
    return x86_reg_use(img->arch, img->mem + rva, avail, u);
}

static bool contains(const Vec<Rva>& v, Rva rva) {
    u32 lo = 0, hi = v.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (v.data[mid] < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < v.count && v.data[lo] == rva;
}

// Is `rva` the jump of a PLT stub ("name@plt", possibly after endbr32)?
static bool in_plt_stub(const Program* p, Rva rva) {
    for (u32 back = 0; back <= 4 && back <= rva; back += 4) {
        const Symbol* s = program_symbol_at(p, rva - back);
        if (!s) continue;
        const size_t n = strlen(s->name);
        if (n > 4 && !strcmp(s->name + n - 4, "@plt")) return true;
    }
    return false;
}

static void track(Builder* b, const Vec<Rva>& starts, u32 from, u8 reg, u32 va) {
    const Image* img = b->img;
    Insn* insns = b->insns.data;
    const u32 n = b->insns.count;
    for (u32 k = from; k < n && k < from + MAX_TRACK; ++k) {
        Insn& x = insns[k];
        if (contains(starts, x.rva)) break;                 // next function
        if (x.flow == FLOW_CALL && thunk_reg(img, x.target) == reg) break;     // set up again: tracked from there
        X86RegUse u;
        if (!decode_use(img, x.rva, &u)) break;
        if (u.add_reg == reg && (u.written & (1u << reg))) { va += (u32)u.add_imm; continue; }
        if (u.mem_base == reg && x.target == RVA_NONE) {
            const Rva t = image_rva(img, (u64)(u32)(va + (u32)u.mem_disp));
            if (t != RVA_NONE) x.target = t;
        }
        if (u.written & (1u << reg)) {
            if (u.pop_reg == reg) continue;                  // epilogue: later blocks still use the base
            break;
        }
    }
}

void resolve_pic(Builder* b) {
    const Image* img = b->img;
    if (img->arch != ARCH_X86) return;
    Vec<Rva> starts = {};
    for (u32 i = 0; i < b->seeds.count; ++i) vec_push(&starts, b->seeds.data[i].rva);
    if (starts.count > 1) {
        Rva* tmp = (Rva*)malloc((size_t)starts.count * sizeof(Rva));
        if (tmp) radix_sort_u32(starts.data, tmp, starts.count);
        free(tmp);
        vec_unique(&starts);
    }
    const Rva got = img->elf ? img->elf->got : RVA_NONE;
    Insn* insns = b->insns.data;
    const u32 n = b->insns.count;
    for (u32 i = 0; i < n; ++i) {
        Insn& in = insns[i];
        if (in.flow == FLOW_JMP_IND && in.target == RVA_NONE && got != RVA_NONE && in_plt_stub(b->prog, in.rva)) {
            X86RegUse u;
            if (decode_use(img, in.rva, &u) && u.mem_base == 3) {             // jmp [ebx + slot]
                const Rva t = image_rva(img, (u64)(u32)(img->base + got + (u64)u.mem_disp));
                if (t != RVA_NONE) in.target = t;
            }
            continue;
        }
        const u32 next_va = (u32)(img->base + in.rva + in.len);
        const u8* code = img->mem + in.rva;
        if (in.len == 5 && code[0] == 0xE8 && !code[1] && !code[2] && !code[3] && !code[4] && i + 1 < n &&
            insns[i + 1].rva == in.rva + 5) {
            X86RegUse u;                                     // call 1f; 1: pop reg
            if (decode_use(img, insns[i + 1].rva, &u) && u.pop_reg != 0xFF && u.pop_reg != 4) track(b, starts, i + 2, u.pop_reg, next_va);
            continue;
        }
        if (in.flow != FLOW_CALL) continue;
        const u8 reg = thunk_reg(img, in.target);
        if (reg != 0xFF) track(b, starts, i + 1, reg, next_va);
    }
    vec_free(&starts);
}
