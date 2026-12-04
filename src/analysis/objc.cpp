// objc_msgSend selector resolution: inside each basic block, track which registers hold a selector loaded from
// __objc_selrefs (and which hold objc_msgSend itself), then label every send whose selector argument is known:
// rsi on x86-64, [esp+4] on i386 (with the call/pop PIC base clang emits for i386), x1 on ARM64 (ADRP+LDR /
// resolved Insn.target into __objc_selrefs), and __objc_stubs thunks (`objc_msgSend$<sel>`).
#include "analysis/objc.h"
#include "arch/arm64.h"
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

static bool is_super(const char* n) {
    if (!n) return false;
    if (n[0] == '_') ++n;
    return !strncmp(n, "objc_msgSendSuper", 17);
}

static const char* stub_selector_at(const Analysis* a, Rva target) {
    if (target == RVA_NONE) return nullptr;
    const char* n = sym_name_at(a, target);
    if (!n) {
        const u32 f = an_func_at(a, target);
        if (f != NONE) n = a->funcs[f].name;
    }
    if (!n) return nullptr;
    if (n[0] == '_') ++n;
    if (!strncmp(n, "objc_msgSend$", 13) && n[13]) return n + 13;
    return nullptr;
}

static bool is_msgsend_name(const char* n) {
    if (!n) return false;
    if (n[0] == '_') ++n;
    return !strncmp(n, "objc_msgSend", 12) && n[12] != '$';
}

namespace {
struct RegState {
    Rva sel[16];                    // selref slot held by the register, or RVA_NONE
    Rva msg[16];                    // objc_msgSend slot / stub held by the register, or RVA_NONE
    Rva pic[16];                    // i386: the register holds the address of this rva (call / pop), or RVA_NONE
    Rva stack_sel;                  // i386: selref stored to [esp+4]
    Rva pushed[8]; u32 npush;       // i386: selrefs (or RVA_NONE) of the arguments pushed since the last call
};

struct Arm64ObjcState {
    u64 page[31];
    u8 has_page[31];
    Rva sel[31];                    // selref slot held by X0..X30, or RVA_NONE
    Rva msg[31];                    // objc_msgSend slot / stub held by X0..X30, or RVA_NONE
};
}  // namespace

static void clear_arm64_reg(Arm64ObjcState* st, u8 r) {
    if (r < 31) { st->has_page[r] = 0; st->page[r] = 0; st->sel[r] = RVA_NONE; st->msg[r] = RVA_NONE; }
}

static void reset_arm64_state(Arm64ObjcState* st) {
    for (u8 r = 0; r < 31; ++r) clear_arm64_reg(st, r);
}

static void objc_resolve_arm64(const Analysis* a, const MachoInfo* mi, Vec<ObjcSend>* out) {
    const Image* img = &a->prog->img;
    for (u32 bi = 0; bi < a->block_count; ++bi) {
        const Block& blk = a->blocks[bi];
        Arm64ObjcState st;
        reset_arm64_state(&st);
        for (u32 k = 0; k < blk.insn_count; ++k) {
            const Insn& in = a->insns[blk.first_insn + k];
            if (in.rva >= img->mem_size) break;
            const u32 left = img->mem_size - in.rva;
            Arm64Insn ai;
            if (!arm64_decode_full(img->mem + in.rva, left < 4 ? left : 4, img->base + in.rva, &ai)) {
                reset_arm64_state(&st);
                continue;
            }
            const bool call = in.flow == FLOW_CALL || in.flow == FLOW_CALL_IND || in.flow == FLOW_CALL_NORET;
            const bool jump = in.flow == FLOW_JMP || in.flow == FLOW_JMP_IND;
            if (call || jump) {
                Rva target = in.target;
                if (target == RVA_NONE && ai.target != ~0ull) target = image_rva(img, ai.target);
                Rva via = RVA_NONE;
                const char* stub_sel = nullptr;
                if (target != RVA_NONE && in_sorted(mi->objc_msgsend, mi->objc_msgsend_count, target)) {
                    via = target;
                } else if (target != RVA_NONE) {
                    if ((stub_sel = stub_selector_at(a, target)) != nullptr) {
                        via = target;
                    } else if (is_msgsend_name(sym_name_at(a, target))) {
                        via = target;
                    } else {
                        const u32 fi = an_func_at(a, target);
                        if (fi != NONE && is_msgsend_name(a->funcs[fi].name)) via = target;
                    }
                }
                if (via == RVA_NONE && (in.flow == FLOW_CALL_IND || in.flow == FLOW_JMP_IND) &&
                    ai.nops >= 1 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg < 31) {
                    via = st.msg[ai.ops[0].reg];
                }
                if (via != RVA_NONE) {
                    ObjcSend s = { in.rva, RVA_NONE, nullptr, 0 };
                    if (stub_sel) {
                        s.sel = stub_sel;
                        s.flags |= OBJC_SEND_STUB;
                    } else {
                        s.selref = st.sel[1];       // X1 = selector argument in ARM64 ObjC ABI
                        const ObjcRef* ref = s.selref != RVA_NONE ? macho_objc_ref_at(mi, s.selref) : nullptr;
                        s.sel = ref ? ref->name : nullptr;
                    }
                    if (is_super(sym_name_at(a, via))) s.flags |= OBJC_SEND_SUPER;
                    if (jump) s.flags |= OBJC_SEND_TAIL;
                    if (s.sel) vec_push(out, s);
                }
                if (call) {
                    for (u8 r = 0; r <= 18; ++r) clear_arm64_reg(&st, r);
                    clear_arm64_reg(&st, 30);
                }
                continue;
            }
            if (ai.op == A64_ADRP && ai.nops >= 2 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg < 31) {
                const u8 rd = ai.ops[0].reg;
                clear_arm64_reg(&st, rd);
                const u64 pva = ai.target != ~0ull ? ai.target
                              : (ai.ops[1].kind == A64O_ADDR ? (u64)ai.ops[1].imm : ~0ull);
                if (pva != ~0ull) { st.page[rd] = pva; st.has_page[rd] = 1; }
                continue;
            }
            if ((ai.op == A64_LDR || ai.op == A64_LDUR) && ai.nops >= 2 &&
                ai.ops[0].kind == A64O_REG && (ai.ops[0].reg_class == A64R_X || ai.ops[0].reg_class == A64R_W) &&
                ai.ops[0].reg < 31) {
                const u8 rd = ai.ops[0].reg;
                Rva slot = in.target;
                if (slot == RVA_NONE && ai.ops[1].kind == A64O_MEM) {
                    const Arm64Operand& m = ai.ops[1];
                    if (m.addr_mode == A64M_LITERAL) {
                        slot = image_rva(img, (u64)m.imm);
                    } else if (m.idx_reg == 0xFF && (m.reg_class == A64R_X || m.reg_class == A64R_W) &&
                               m.reg < 31 && st.has_page[m.reg]) {
                        slot = image_rva(img, st.page[m.reg] + (u64)m.imm);
                    }
                }
                clear_arm64_reg(&st, rd);
                if (slot != RVA_NONE) {
                    const ObjcRef* ref = macho_objc_ref_at(mi, slot);
                    if (ref && ref->kind == OBJC_SELREF) st.sel[rd] = slot;
                    if (in_sorted(mi->objc_msgsend, mi->objc_msgsend_count, slot)) st.msg[rd] = slot;
                }
                continue;
            }
            if (ai.op == A64_MOV && ai.nops >= 2 && ai.ops[0].kind == A64O_REG &&
                (ai.ops[0].reg_class == A64R_X || ai.ops[0].reg_class == A64R_W) && ai.ops[0].reg < 31) {
                const u8 rd = ai.ops[0].reg;
                if (ai.ops[1].kind == A64O_REG && (ai.ops[1].reg_class == A64R_X || ai.ops[1].reg_class == A64R_W) &&
                    ai.ops[1].reg < 31) {
                    const u8 rs = ai.ops[1].reg;
                    st.page[rd] = st.page[rs];
                    st.has_page[rd] = st.has_page[rs];
                    st.sel[rd] = st.sel[rs];
                    st.msg[rd] = st.msg[rs];
                } else {
                    clear_arm64_reg(&st, rd);
                }
                continue;
            }
            if (ai.op == A64_ADD && ai.nops >= 3 && ai.ops[0].kind == A64O_REG &&
                (ai.ops[0].reg_class == A64R_X || ai.ops[0].reg_class == A64R_W) && ai.ops[0].reg < 31) {
                const u8 rd = ai.ops[0].reg;
                if (ai.ops[1].kind == A64O_REG && (ai.ops[1].reg_class == A64R_X || ai.ops[1].reg_class == A64R_W) &&
                    ai.ops[1].reg < 31 && ai.ops[2].kind == A64O_IMM && ai.ops[2].imm == 0) {
                    const u8 rs = ai.ops[1].reg;
                    st.page[rd] = st.page[rs];
                    st.has_page[rd] = st.has_page[rs];
                    st.sel[rd] = st.sel[rs];
                    st.msg[rd] = st.msg[rs];
                } else {
                    clear_arm64_reg(&st, rd);
                }
                continue;
            }
            // Any other write to GPRs clears their tracked state.
            if (ai.mem_access != MEM_WRITE &&
                ai.op != A64_CMP && ai.op != A64_CMN && ai.op != A64_TST &&
                ai.op != A64_CBZ && ai.op != A64_CBNZ && ai.op != A64_TBZ && ai.op != A64_TBNZ) {
                if (ai.nops >= 1 && ai.ops[0].kind == A64O_REG &&
                    (ai.ops[0].reg_class == A64R_X || ai.ops[0].reg_class == A64R_W) && ai.ops[0].reg < 31)
                    clear_arm64_reg(&st, ai.ops[0].reg);
                if ((ai.op == A64_LDP || ai.op == A64_LDPSW || ai.op == A64_LDNP) && ai.nops >= 2 &&
                    ai.ops[1].kind == A64O_REG && (ai.ops[1].reg_class == A64R_X || ai.ops[1].reg_class == A64R_W) &&
                    ai.ops[1].reg < 31)
                    clear_arm64_reg(&st, ai.ops[1].reg);
            }
        }
    }
}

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
    if (!mi) return true;
    if (img->arch == ARCH_ARM64) {
        if (!mi->objc_ref_count && !mi->objc_msgsend_count && !mi->objc_class_count) return true;
        Vec<ObjcSend> out = {};
        objc_resolve_arm64(a, mi, &out);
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
    if (!arch_is_x86(img->arch) || (!mi->objc_ref_count && !mi->objc_msgsend_count)) return true;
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
