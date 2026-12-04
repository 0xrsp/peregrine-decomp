// IL text: one op per line, blocks with their predecessors / successors. Used for the three PIR levels (lifted,
// SSA + optimized, final) in the CLI / MCP `il` output and in tests.
#include "ir/pir.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

void pir_text_reset(PirText* t) { t->buf.count = 0; }

void pir_textf(PirText* t, const char* fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((u32)n >= sizeof(tmp)) n = sizeof(tmp) - 1;
    if (!vec_reserve(&t->buf, t->buf.count + (u32)n + 1)) return;
    memcpy(t->buf.data + t->buf.count, tmp, (size_t)n);
    t->buf.count += (u32)n;
    t->buf.data[t->buf.count] = 0;
}

static void loc_name(const PirFunc* f, u32 loc, char* buf, u32 cap) {
    const PirLoc& l = f->locs.data[loc];
    switch (l.space) {
        case LS_REG:
            if (arch_is_arm(f->arch)) {
                if (l.reg < 64) snprintf(buf, cap, "%s", abi_reg_name(f->arch, (u8)l.reg, (u8)(l.size > 255 ? 0 : l.size)));
                else snprintf(buf, cap, "reg%u", l.reg);
            } else if (l.reg < 48) {
                snprintf(buf, cap, "%s", abi_reg_name(f->arch, (u8)l.reg, f->ptr == 4 && l.reg < 16 ? 4 : 8));
            } else if (l.reg < PR_MM0) snprintf(buf, cap, "fp%u", l.reg - PR_ST0);
            else if (l.reg < PR_K0) snprintf(buf, cap, "mm%u", l.reg - PR_MM0);
            else if (l.reg < PR_SEG) snprintf(buf, cap, "k%u", l.reg - PR_K0);
            else snprintf(buf, cap, "seg%u", l.reg - PR_SEG);
            break;
        case LS_STACK:
            if (l.off < 0) snprintf(buf, cap, "stk_m%X", (u32)-l.off);
            else snprintf(buf, cap, "stk_%X", (u32)l.off);
            break;
        case LS_FLAGS: snprintf(buf, cap, "flags"); break;
        case LS_VAR:
            if (f->vm && (u32)l.off < f->vm->nvars && f->vm->names && f->vm->names[l.off]) snprintf(buf, cap, "%s", f->vm->names[l.off]);
            else snprintf(buf, cap, "l%d", l.off);
            break;
        default: snprintf(buf, cap, "mem"); break;
    }
}

void pir_print_val(const PirFunc* f, u32 v, PirText* t) {
    if (v == NONE) { pir_textf(t, "_"); return; }
    const PirVal& x = f->vals.data[v];
    char name[32];
    switch (x.kind) {
        case V_CONST:
            if (x.vf & VF_STACK) {
                const i64 o = (i64)x.c;
                pir_textf(t, o < 0 ? "&stk[-0x%llX]" : "&stk[0x%llX]", (unsigned long long)(o < 0 ? -o : o));
            } else if (x.c < 10) {
                pir_textf(t, "%llu", (unsigned long long)x.c);
            } else {
                pir_textf(t, "0x%llX", (unsigned long long)x.c);
            }
            if (x.size != f->ptr && !(x.vf & VF_STACK)) pir_textf(t, ":%u", x.size);
            return;
        case V_LOC:
            loc_name(f, x.loc, name, sizeof(name));
            pir_textf(t, "%s", name);
            return;
        default:
            if (x.loc != NONE) {
                loc_name(f, x.loc, name, sizeof(name));
                pir_textf(t, "%s_%u", name, x.ver);
            } else {
                pir_textf(t, "t%u", v);
            }
            return;
    }
}

static void args(const PirFunc* f, const PirOp* op, u32 from, PirText* t) {
    const u32* s = pir_srcs(f, op);
    for (u32 i = from; i < op->nsrc; ++i) {
        if (i > from) pir_textf(t, ", ");
        pir_print_val(f, s[i], t);
    }
}

void pir_print_op(const PirFunc* f, u32 oi, PirText* t) {
    const PirOp* op = &f->ops.data[oi];
    if (op->addr != RVA_NONE) pir_textf(t, "  %08X  ", op->addr);
    else pir_textf(t, "            ");
    if (op->dst != NONE && op->kind != P_STORE && !pir_is_call(op->kind) && op->kind != P_FSTORE && op->kind != P_ASTORE &&
        op->kind != P_MONITOR && !(op->kind == P_INTRIN && (op->flags & OPF_SIDE) && op->size == 0)) {
        pir_print_val(f, op->dst, t);
        pir_textf(t, " = ");
    }
    const u32* s = pir_srcs(f, op);
    switch (op->kind) {
        case P_COPY: pir_print_val(f, s[0], t); break;
        case P_LOAD:
            pir_textf(t, "load.%u %s[", op->size, op->aux == 'g' ? "gs:" : op->aux == 'f' ? "fs:" : "");
            pir_print_val(f, s[0], t);
            pir_textf(t, "]");
            break;
        case P_STORE:
            pir_textf(t, "store.%u %s[", op->size, op->aux == 'g' ? "gs:" : op->aux == 'f' ? "fs:" : "");
            pir_print_val(f, s[0], t);
            pir_textf(t, "] = ");
            pir_print_val(f, s[1], t);
            break;
        case P_TRUNC: case P_INSERT:
            pir_textf(t, "%s.%u ", pir_kind_name(op->kind), op->size);
            args(f, op, 0, t);
            pir_textf(t, " @%u", op->aux2);
            break;
        case P_FLAGS: pir_textf(t, "flags.%s ", pir_flag_name(op->aux)); args(f, op, 0, t); break;
        case P_COND: pir_textf(t, "cond.%s ", pir_cond_name(op->aux)); args(f, op, 0, t); break;
        case P_CALLOUT: pir_textf(t, "callout.%u ", op->aux); args(f, op, 0, t); break;
        case P_MCALL: case P_NEW:
            pir_textf(t, "%s.%u ", pir_kind_name(op->kind), op->aux);
            pir_print_val(f, s[0], t);
            pir_textf(t, "(");
            if (op->nsrc > 2) args(f, op, 2, t);
            pir_textf(t, ")");
            break;
        case P_CALL:
            pir_textf(t, "call%s ", op->flags & OPF_TAIL ? ".tail" : op->flags & OPF_NORET ? ".noret" : "");
            pir_print_val(f, s[0], t);
            pir_textf(t, "(");
            if (op->nsrc > 2) args(f, op, 2, t);
            pir_textf(t, ")");
            break;
        case P_INTRIN:
            pir_textf(t, "%s(", op->aux2 < f->names.count ? f->names.data[op->aux2] : "?");
            args(f, op, 0, t);
            pir_textf(t, ")");
            break;
        default:
            pir_textf(t, "%s", pir_kind_name(op->kind));
            if (op->size && !pir_is_terminator(op->kind)) pir_textf(t, ".%u", op->size);
            if (op->nsrc) pir_textf(t, " ");
            args(f, op, 0, t);
            break;
    }
    pir_textf(t, "\n");
}

void pir_print(const PirFunc* f, PirText* t) {
    for (u32 b = 0; b < f->blocks.count; ++b) {
        const PirBlock& B = f->blocks.data[b];
        if (f->ssa && B.rpo == NONE) continue;
        if (B.start != RVA_NONE) pir_textf(t, "block %u @%08X", b, B.start);
        else pir_textf(t, "block %u (stub)", b);
        if (B.npred) {
            pir_textf(t, "  preds");
            for (u32 i = 0; i < B.npred; ++i) pir_textf(t, " %u", f->preds.data[B.pred + i]);
        }
        if (B.nsucc) {
            pir_textf(t, "  succs");
            for (u32 i = 0; i < B.nsucc; ++i) pir_textf(t, " %u", f->succs.data[B.succ + i]);
        }
        pir_textf(t, "\n");
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            if (f->ops.data[oi].flags & OPF_DEAD) continue;
            pir_print_op(f, oi, t);
        }
    }
}
