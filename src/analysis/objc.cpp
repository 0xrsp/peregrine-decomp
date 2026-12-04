// objc_msgSend selector resolution: inside each basic block, track which registers hold a selector loaded from
// __objc_selrefs (and which hold objc_msgSend itself), then label every send whose selector argument is known:
// rsi on x86-64, [esp+4] on i386 (with the call/pop PIC base clang emits for i386).
#include "analysis/objc.h"
#include "core/vec.h"
#include "fmt/macho.h"
#include <stdlib.h>
#include <string.h>

static bool in_sorted(const Rva* v, u32 n, Rva x) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (v[mid] < x) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && v[lo] == x;
}

static const char* sym_name_at(const Analysis* a, Rva r) {
    const Symbol* s = r == RVA_NONE ? nullptr : program_symbol_at(a->prog, r);
    return s ? s->name : nullptr;
}

static u32 rd32_le(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }

static bool is_super(const char* n) { return n && !strncmp(n, "objc_msgSendSuper", 17); }

namespace {
struct RegState {
    Rva sel[16];                    // selref slot held by the register, or RVA_NONE
    Rva msg[16];                    // objc_msgSend slot / stub held by the register, or RVA_NONE
    Rva pic[16];                    // i386: the register holds the address of this rva (call / pop), or RVA_NONE
    Rva stack_sel;                  // i386: selref stored to [esp+4]
    Rva pushed[8]; u32 npush;       // i386: selrefs (or RVA_NONE) of the arguments pushed since the last call
};
}  // namespace

static void clear_regs(RegState* st, u16 mask) {
    for (u32 r = 0; r < 16; ++r)
        if (mask & (1u << r)) { st->sel[r] = RVA_NONE; st->msg[r] = RVA_NONE; st->pic[r] = RVA_NONE; }
}

static int cmp_send(const void* x, const void* y) {
    const Rva a = ((const ObjcSend*)x)->call, b = ((const ObjcSend*)y)->call;
    return a < b ? -1 : a > b;
}

bool objc_resolve_sends(Analysis* a) {
    const Image* img = &a->prog->img;
    const MachoInfo* mi = img->macho;
    if (!arch_is_x86(img->arch) || !mi || (!mi->objc_ref_count && !mi->objc_msgsend_count)) return true;
    const bool x64 = img->arch == ARCH_X64;
    const u16 caller_saved = x64 ? (u16)(0x0F07 | 0xC0) : (u16)0x0007;   // rax rcx rdx rsi rdi r8-r11 / eax ecx edx
    Vec<ObjcSend> out = {};
    for (u32 bi = 0; bi < a->block_count; ++bi) {
        const Block& blk = a->blocks[bi];
        RegState st;
        clear_regs(&st, 0xFFFF);
        st.stack_sel = RVA_NONE;
        st.npush = 0;
        Rva call_next = RVA_NONE;                   // rva right after a `call $+5` (i386 PIC base)
        for (u32 k = 0; k < blk.insn_count; ++k) {
            const Insn& in = a->insns[blk.first_insn + k];
            if (in.rva >= img->mem_size) break;
            const u32 left = img->mem_size - in.rva;
            X86RegOps ops;
            if (!x86_reg_ops(img->arch, img->mem + in.rva, left < 15 ? left : 15, &ops)) { clear_regs(&st, 0xFFFF); continue; }
            const bool call = in.flow == FLOW_CALL || in.flow == FLOW_CALL_IND || in.flow == FLOW_CALL_NORET;
            const bool jump = in.flow == FLOW_JMP || in.flow == FLOW_JMP_IND;
            if (!x64 && in.len == 5 && left >= 5 && img->mem[in.rva] == 0xE8 && rd32_le(img->mem + in.rva + 1) == 0) {
                call_next = in.rva + 5;             // call $+5; pop reg (discovery keeps it as a plain instruction)
                continue;
            }
            if (call || jump) {
                Rva via = RVA_NONE;                 // msgSend stub / slot used, or the selector stub
                const char* stub_sel = nullptr;
                if (in.target != RVA_NONE && in_sorted(mi->objc_msgsend, mi->objc_msgsend_count, in.target)) via = in.target;
                else if (ops.call_reg != 0xFF) via = st.msg[ops.call_reg];
                else if (in.target != RVA_NONE) {
                    const char* n = sym_name_at(a, in.target);
                    if (n && !strncmp(n, "objc_msgSend$", 13) && n[13]) { via = in.target; stub_sel = n + 13; }
                }
                if (via != RVA_NONE) {
                    ObjcSend s = { in.rva, RVA_NONE, nullptr, 0 };
                    if (stub_sel) {
                        s.sel = stub_sel;
                        s.flags |= OBJC_SEND_STUB;
                    } else {
                        // i386: `push sel; push self; call` (cdecl, right to left) or `mov [esp+4], sel`
                        s.selref = x64 ? st.sel[6] : st.npush >= 2 ? st.pushed[st.npush - 2] : st.stack_sel;
                        const ObjcRef* ref = s.selref != RVA_NONE ? macho_objc_ref_at(mi, s.selref) : nullptr;
                        s.sel = ref ? ref->name : nullptr;
                    }
                    if (is_super(sym_name_at(a, via))) s.flags |= OBJC_SEND_SUPER;
                    if (jump) s.flags |= OBJC_SEND_TAIL;
                    if (s.sel) vec_push(&out, s);
                }
                if (call) { clear_regs(&st, caller_saved | ops.written); st.stack_sel = RVA_NONE; st.npush = 0; }
                continue;
            }
            // Data flow of plain moves; everything else written is forgotten.
            Rva sel = RVA_NONE, msg = RVA_NONE, pic = RVA_NONE;
            Rva slot = RVA_NONE;                    // memory operand: [rip + X] / [abs] / [picbase + X]
            if (in.target != RVA_NONE && ops.mem_base == 0xFF) slot = in.target;
            else if (ops.mem_base != 0xFF && ops.mem_index == 0xFF && st.pic[ops.mem_base] != RVA_NONE)
                slot = st.pic[ops.mem_base] + (Rva)(i32)ops.mem_disp;
            if (ops.push) {
                Rva v = RVA_NONE;
                if (ops.push == 1 && ops.src != 0xFF) v = st.sel[ops.src];
                else if (ops.push == 2 && slot != RVA_NONE) {
                    const ObjcRef* ref = macho_objc_ref_at(mi, slot);
                    if (ref && ref->kind == OBJC_SELREF) v = slot;
                }
                if (st.npush == ARRAY_COUNT(st.pushed)) {
                    memmove(st.pushed, st.pushed + 1, sizeof(st.pushed) - sizeof(Rva));
                    --st.npush;
                }
                st.pushed[st.npush++] = v;
            } else if (ops.dst != 0xFF) {
                if (ops.src != 0xFF) {
                    sel = st.sel[ops.src]; msg = st.msg[ops.src]; pic = st.pic[ops.src];
                } else if (slot != RVA_NONE && x86_mnemonic_name(in.mnemonic)[0] == 'm') {   // a load (mov*, not lea)
                    const ObjcRef* ref = macho_objc_ref_at(mi, slot);
                    if (ref && ref->kind == OBJC_SELREF) sel = slot;
                    if (in_sorted(mi->objc_msgsend, mi->objc_msgsend_count, slot)) msg = slot;
                } else if (call_next == in.rva) {
                    pic = call_next;                                                         // pop reg after call $+5
                }
            } else if (!x64 && ops.store_src != 0xFF && ops.mem_base == 4 && ops.mem_disp == 4) {
                st.stack_sel = st.sel[ops.store_src];                                        // mov [esp+4], reg
            }
            call_next = RVA_NONE;
            clear_regs(&st, ops.written);
            if (ops.dst != 0xFF) { st.sel[ops.dst] = sel; st.msg[ops.dst] = msg; st.pic[ops.dst] = pic; }
        }
    }
    if (out.count > 1) qsort(out.data, out.count, sizeof(ObjcSend), cmp_send);
    a->objc_send_count = 0;
    if (out.count) {
        a->objc_sends = arena_push_array<ObjcSend>(&a->arena, out.count);
        if (!a->objc_sends) { vec_free(&out); return false; }
        memcpy(a->objc_sends, out.data, (size_t)out.count * sizeof(ObjcSend));
        a->objc_send_count = out.count;
    }
    vec_free(&out);
    return true;
}

const ObjcSend* an_objc_send_at(const Analysis* a, Rva call) {
    u32 lo = 0, hi = a->objc_send_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->objc_sends[mid].call < call) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->objc_send_count && a->objc_sends[lo].call == call ? &a->objc_sends[lo] : nullptr;
}
