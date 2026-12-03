// JVM bytecode ISA row (docs/MANAGED.md §2.4, §3.4 T3; JVMS chapter 6): decoder for every opcode incl. `wide` and the
// 4-byte-aligned tableswitch / lookupswitch (padding relative to the method's code start), javap-style formatter with
// resolved constant-pool operands (methods / fields / classes of the module by address, everything else by name),
// invokedynamic shown with what its bootstrap method makes (lambda, string concatenation, ...).
//
// VmInsn.ops: [0] = main operand (cp index, local slot, branch target pc, immediate, atype), [1] = second operand
// (iinc constant, invokeinterface count, multianewarray dimensions), switches: [0] default pc, [1] low / npairs,
// [2] high, [3] padding. Op ids are the opcodes; the `wide` forms are 0x100 | opcode ("iload_w", "iinc_w").
#include "fmt/java/jvm_module.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/java_desc.h"
#include "fmt/vm/reader.h"
#include <stdio.h>
#include <string.h>

namespace {

enum JvmOpForm : u8 {
    JF_NONE,        // no operands
    JF_S1,          // bipush
    JF_S2,          // sipush
    JF_CP1,         // ldc
    JF_CP2,         // u2 constant-pool index
    JF_LOCAL,       // u1 local slot
    JF_IINC,        // u1 slot, s1 const
    JF_BR2,         // s2 branch offset
    JF_BR4,         // s4 branch offset
    JF_TABLE,       // tableswitch
    JF_LOOKUP,      // lookupswitch
    JF_IFACE,       // invokeinterface u2, u1 count, 0
    JF_INDY,        // invokedynamic u2, 0, 0
    JF_NEWARRAY,    // u1 atype
    JF_MULTI,       // u2, u1 dims
    JF_WIDE,        // prefix
    JF_BAD,
};

struct JvmOpInfo {
    const char* name;
    u8 form;
};

#define O(n, f) { n, f }
const JvmOpInfo OPS[256] = {
    O("nop", JF_NONE), O("aconst_null", JF_NONE), O("iconst_m1", JF_NONE), O("iconst_0", JF_NONE),
    O("iconst_1", JF_NONE), O("iconst_2", JF_NONE), O("iconst_3", JF_NONE), O("iconst_4", JF_NONE),
    O("iconst_5", JF_NONE), O("lconst_0", JF_NONE), O("lconst_1", JF_NONE), O("fconst_0", JF_NONE),
    O("fconst_1", JF_NONE), O("fconst_2", JF_NONE), O("dconst_0", JF_NONE), O("dconst_1", JF_NONE),
    O("bipush", JF_S1), O("sipush", JF_S2), O("ldc", JF_CP1), O("ldc_w", JF_CP2),                       // 0x10
    O("ldc2_w", JF_CP2), O("iload", JF_LOCAL), O("lload", JF_LOCAL), O("fload", JF_LOCAL),
    O("dload", JF_LOCAL), O("aload", JF_LOCAL), O("iload_0", JF_NONE), O("iload_1", JF_NONE),
    O("iload_2", JF_NONE), O("iload_3", JF_NONE), O("lload_0", JF_NONE), O("lload_1", JF_NONE),
    O("lload_2", JF_NONE), O("lload_3", JF_NONE), O("fload_0", JF_NONE), O("fload_1", JF_NONE),          // 0x20
    O("fload_2", JF_NONE), O("fload_3", JF_NONE), O("dload_0", JF_NONE), O("dload_1", JF_NONE),
    O("dload_2", JF_NONE), O("dload_3", JF_NONE), O("aload_0", JF_NONE), O("aload_1", JF_NONE),
    O("aload_2", JF_NONE), O("aload_3", JF_NONE), O("iaload", JF_NONE), O("laload", JF_NONE),
    O("faload", JF_NONE), O("daload", JF_NONE), O("aaload", JF_NONE), O("baload", JF_NONE),              // 0x30
    O("caload", JF_NONE), O("saload", JF_NONE), O("istore", JF_LOCAL), O("lstore", JF_LOCAL),
    O("fstore", JF_LOCAL), O("dstore", JF_LOCAL), O("astore", JF_LOCAL), O("istore_0", JF_NONE),
    O("istore_1", JF_NONE), O("istore_2", JF_NONE), O("istore_3", JF_NONE), O("lstore_0", JF_NONE),
    O("lstore_1", JF_NONE), O("lstore_2", JF_NONE), O("lstore_3", JF_NONE), O("fstore_0", JF_NONE),      // 0x40
    O("fstore_1", JF_NONE), O("fstore_2", JF_NONE), O("fstore_3", JF_NONE), O("dstore_0", JF_NONE),
    O("dstore_1", JF_NONE), O("dstore_2", JF_NONE), O("dstore_3", JF_NONE), O("astore_0", JF_NONE),
    O("astore_1", JF_NONE), O("astore_2", JF_NONE), O("astore_3", JF_NONE), O("iastore", JF_NONE),
    O("lastore", JF_NONE), O("fastore", JF_NONE), O("dastore", JF_NONE), O("aastore", JF_NONE),          // 0x50
    O("bastore", JF_NONE), O("castore", JF_NONE), O("sastore", JF_NONE), O("pop", JF_NONE),
    O("pop2", JF_NONE), O("dup", JF_NONE), O("dup_x1", JF_NONE), O("dup_x2", JF_NONE),
    O("dup2", JF_NONE), O("dup2_x1", JF_NONE), O("dup2_x2", JF_NONE), O("swap", JF_NONE),
    O("iadd", JF_NONE), O("ladd", JF_NONE), O("fadd", JF_NONE), O("dadd", JF_NONE),                      // 0x60
    O("isub", JF_NONE), O("lsub", JF_NONE), O("fsub", JF_NONE), O("dsub", JF_NONE),
    O("imul", JF_NONE), O("lmul", JF_NONE), O("fmul", JF_NONE), O("dmul", JF_NONE),
    O("idiv", JF_NONE), O("ldiv", JF_NONE), O("fdiv", JF_NONE), O("ddiv", JF_NONE),
    O("irem", JF_NONE), O("lrem", JF_NONE), O("frem", JF_NONE), O("drem", JF_NONE),                      // 0x70
    O("ineg", JF_NONE), O("lneg", JF_NONE), O("fneg", JF_NONE), O("dneg", JF_NONE),
    O("ishl", JF_NONE), O("lshl", JF_NONE), O("ishr", JF_NONE), O("lshr", JF_NONE),
    O("iushr", JF_NONE), O("lushr", JF_NONE), O("iand", JF_NONE), O("land", JF_NONE),
    O("ior", JF_NONE), O("lor", JF_NONE), O("ixor", JF_NONE), O("lxor", JF_NONE),                        // 0x80
    O("iinc", JF_IINC), O("i2l", JF_NONE), O("i2f", JF_NONE), O("i2d", JF_NONE),
    O("l2i", JF_NONE), O("l2f", JF_NONE), O("l2d", JF_NONE), O("f2i", JF_NONE),
    O("f2l", JF_NONE), O("f2d", JF_NONE), O("d2i", JF_NONE), O("d2l", JF_NONE),
    O("d2f", JF_NONE), O("i2b", JF_NONE), O("i2c", JF_NONE), O("i2s", JF_NONE),                          // 0x90
    O("lcmp", JF_NONE), O("fcmpl", JF_NONE), O("fcmpg", JF_NONE), O("dcmpl", JF_NONE),
    O("dcmpg", JF_NONE), O("ifeq", JF_BR2), O("ifne", JF_BR2), O("iflt", JF_BR2),
    O("ifge", JF_BR2), O("ifgt", JF_BR2), O("ifle", JF_BR2), O("if_icmpeq", JF_BR2),
    O("if_icmpne", JF_BR2), O("if_icmplt", JF_BR2), O("if_icmpge", JF_BR2), O("if_icmpgt", JF_BR2),      // 0xA0
    O("if_icmple", JF_BR2), O("if_acmpeq", JF_BR2), O("if_acmpne", JF_BR2), O("goto", JF_BR2),
    O("jsr", JF_BR2), O("ret", JF_LOCAL), O("tableswitch", JF_TABLE), O("lookupswitch", JF_LOOKUP),
    O("ireturn", JF_NONE), O("lreturn", JF_NONE), O("freturn", JF_NONE), O("dreturn", JF_NONE),
    O("areturn", JF_NONE), O("return", JF_NONE), O("getstatic", JF_CP2), O("putstatic", JF_CP2),         // 0xB0
    O("getfield", JF_CP2), O("putfield", JF_CP2), O("invokevirtual", JF_CP2), O("invokespecial", JF_CP2),
    O("invokestatic", JF_CP2), O("invokeinterface", JF_IFACE), O("invokedynamic", JF_INDY), O("new", JF_CP2),
    O("newarray", JF_NEWARRAY), O("anewarray", JF_CP2), O("arraylength", JF_NONE), O("athrow", JF_NONE),
    O("checkcast", JF_CP2), O("instanceof", JF_CP2), O("monitorenter", JF_NONE), O("monitorexit", JF_NONE), // 0xC0
    O("wide", JF_WIDE), O("multianewarray", JF_MULTI), O("ifnull", JF_BR2), O("ifnonnull", JF_BR2),
    O("goto_w", JF_BR4), O("jsr_w", JF_BR4), O("breakpoint", JF_NONE),
};
#undef O

enum : u8 {
    OP_LDC = 0x12, OP_LDC_W = 0x13, OP_LDC2_W = 0x14, OP_ILOAD = 0x15, OP_ALOAD = 0x19, OP_ISTORE = 0x36,
    OP_ASTORE = 0x3A, OP_IINC = 0x84, OP_GOTO = 0xA7, OP_JSR = 0xA8, OP_RET = 0xA9, OP_IRETURN = 0xAC,
    OP_RETURN = 0xB1, OP_GETSTATIC = 0xB2, OP_PUTSTATIC = 0xB3, OP_GETFIELD = 0xB4, OP_PUTFIELD = 0xB5,
    OP_INVOKEVIRTUAL = 0xB6, OP_INVOKEDYNAMIC = 0xBA, OP_NEW = 0xBB, OP_ANEWARRAY = 0xBD, OP_ATHROW = 0xBF,
    OP_CHECKCAST = 0xC0, OP_INSTANCEOF = 0xC1, OP_WIDE = 0xC4, OP_MULTIANEWARRAY = 0xC5, OP_GOTO_W = 0xC8,
    OP_JSR_W = 0xC9, OP_IMPDEP1 = 0xFE, OP_IMPDEP2 = 0xFF,
};

const char* op_info_name(u16 op) {
    if (op == OP_IMPDEP1) return "impdep1";
    if (op == OP_IMPDEP2) return "impdep2";
    if (op >= 0x100) {                              // wide forms
        static char names[256][16];
        static bool init = false;
        if (!init) {
            for (u32 i = 0; i < 256; ++i)
                if (OPS[i].name) snprintf(names[i], sizeof(names[i]), "%s_w", OPS[i].name);
            init = true;
        }
        const u8 base = (u8)op;
        return (op >> 8) == 1 && OPS[base].name ? names[base] : nullptr;
    }
    return OPS[op & 0xFF].name;
}

const char* jvm_op_name(u16 op) { return op_info_name(op); }

i32 s16(const u8* p) { return (i16)jvm_be16(p); }
i32 s32(const u8* p) { return (i32)jvm_be32(p); }

// Code start of the method being decoded (switch padding is relative to it).
Rva code_start(const IsaCtx* c, Rva rva) { return c->func != RVA_NONE && c->func <= rva ? c->func : rva; }

// A branch target pc -> rva inside the method; RVA_NONE when it leaves the method.
Rva branch_rva(const IsaCtx* c, Rva rva, i64 off) {
    const Rva start = code_start(c, rva);
    const i64 pc = (i64)(rva - start) + off;
    if (pc < 0) return RVA_NONE;
    if (c->func != RVA_NONE && c->func_size && pc >= c->func_size) return RVA_NONE;
    return (Rva)(start + pc);
}

// Resolved constant-pool entry of the class being decoded.
struct Cp {
    const JvmClassInfo* ci;
    const u8* d;
};

Cp cp_of(const IsaCtx* c) {
    Cp cp = {};
    if (!c->mod) return cp;
    cp.ci = c->method != 0xFFFFFFFFu ? jvm_class_of_method(c->mod, c->method) : nullptr;
    if (cp.ci) cp.d = c->img->mem + cp.ci->base;
    return cp;
}

JvmRes res_of(const Cp& cp, u32 idx) {
    if (!cp.ci || !cp.ci->res || !idx || idx >= cp.ci->cf.cp_count) return JvmRes{ 0, JR_NONE };
    return cp.ci->res[idx];
}

// Operand rvas of a resolved member: method -> its code (call target) or import slot; field -> field_info / slot.
void set_member_operand(const IsaCtx* c, const Cp& cp, u16 idx, VmInsn* out, bool call) {
    const JvmRes r = res_of(cp, idx);
    const VmModule* m = c->mod;
    if (!m) return;
    if (call) {
        if (r.kind == JR_METHOD && r.id < m->method_count) out->target = m->methods[r.id].code;
        else if (r.kind == JR_REF && r.id < m->ref_count) { out->target = m->refs[r.id].slot; out->flags |= VMI_CALL_IMPORT; }
    } else {
        if (r.kind == JR_FIELD && r.id < m->field_count) out->ref = m->fields[r.id].data;
        else if (r.kind == JR_REF && r.id < m->ref_count) out->ref = m->refs[r.id].slot;
    }
}

void set_class_operand(const IsaCtx* c, const Cp& cp, u16 idx, VmInsn* out) {
    const JvmRes r = res_of(cp, idx);
    const VmModule* m = c->mod;
    if (!m) return;
    const JvmClassInfo* t = r.kind == JR_TYPE ? jvm_class_of_type(m, r.id) : nullptr;
    if (t) out->ref = t->base;
    else if (r.kind == JR_REF && r.id < m->ref_count) out->ref = m->refs[r.id].slot;
    out->ref_kind = VACC_OFFSET;
}

// invokedynamic / condy: for LambdaMetafactory the implementation method (handle argument 1) is referenced.
Rva indy_impl(const IsaCtx* c, const Cp& cp, u16 idx) {
    if (!cp.ci) return RVA_NONE;
    u16 bsm, nat;
    if (!jvm_cp_pair(&cp.ci->cf, cp.d, idx, &bsm, &nat)) return RVA_NONE;
    u16 handle, nargs;
    u32 args;
    if (!jvm_bootstrap(&cp.ci->cf, cp.d, bsm, &handle, &nargs, &args) || nargs < 2) return RVA_NONE;
    const u16 impl = jvm_be16(cp.d + args + 2);
    if (jvm_cp_tag(&cp.ci->cf, impl) != JCP_METHOD_HANDLE) return RVA_NONE;
    const JvmRes r = res_of(cp, impl);
    if (r.kind == JR_METHOD && r.id < c->mod->method_count) return c->mod->methods[r.id].code;
    return RVA_NONE;
}

bool jvm_decode(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) {
    const u8 op = p[0];
    const JvmOpInfo& info = OPS[op];
    out->op = op;
    out->len = 1;
    auto need = [&](u32 n) { return n <= avail; };
    const Cp cp = cp_of(c);
    if (op == OP_IMPDEP1 || op == OP_IMPDEP2) return true;
    if (!info.name) return false;
    switch (info.form) {
        case JF_NONE:
            if (op >= OP_IRETURN && op <= OP_RETURN) out->flow = FLOW_RET;
            else if (op == OP_ATHROW) out->flow = FLOW_TRAP;
            break;
        case JF_S1:
            if (!need(2)) return false;
            out->len = 2;
            out->ops[0] = (u32)(i32)(i8)p[1];
            out->nops = 1;
            break;
        case JF_S2:
            if (!need(3)) return false;
            out->len = 3;
            out->ops[0] = (u32)s16(p + 1);
            out->nops = 1;
            break;
        case JF_CP1: case JF_CP2: {
            const u32 len = info.form == JF_CP1 ? 2 : 3;
            if (!need(len)) return false;
            out->len = len;
            const u16 idx = len == 2 ? p[1] : jvm_be16(p + 1);
            out->ops[0] = idx;
            out->nops = 1;
            if (op == OP_LDC || op == OP_LDC_W || op == OP_LDC2_W) {
                if (cp.ci && jvm_cp_tag(&cp.ci->cf, idx) == JCP_STRING) {
                    const u16 u = jvm_cp_name_index(&cp.ci->cf, cp.d, idx);
                    if (jvm_cp_tag(&cp.ci->cf, u) == JCP_UTF8) { out->ref = cp.ci->base + cp.ci->cf.cp[u].off + 3; out->ref_kind = VACC_READ; }
                } else if (cp.ci && jvm_cp_tag(&cp.ci->cf, idx) == JCP_CLASS) {
                    set_class_operand(c, cp, idx, out);
                } else if (cp.ci && jvm_cp_tag(&cp.ci->cf, idx) == JCP_METHOD_HANDLE) {
                    const JvmRes r = res_of(cp, idx);
                    if (r.kind == JR_METHOD && r.id < c->mod->method_count) out->ref = c->mod->methods[r.id].code;
                    else if (r.kind == JR_FIELD && r.id < c->mod->field_count) out->ref = c->mod->fields[r.id].data;
                    else if (r.kind == JR_REF && r.id < c->mod->ref_count) out->ref = c->mod->refs[r.id].slot;
                    out->ref_kind = VACC_OFFSET;
                } else if (cp.ci && jvm_cp_tag(&cp.ci->cf, idx) == JCP_DYNAMIC) {
                    u16 bsm, nt, mh, na;
                    u32 args;
                    jvm_cp_pair(&cp.ci->cf, cp.d, idx, &bsm, &nt);
                    if (jvm_bootstrap(&cp.ci->cf, cp.d, bsm, &mh, &na, &args)) {
                        const JvmRes r = res_of(cp, mh);
                        if (r.kind == JR_METHOD && r.id < c->mod->method_count) out->ref = c->mod->methods[r.id].code;
                        else if (r.kind == JR_REF && r.id < c->mod->ref_count) out->ref = c->mod->refs[r.id].slot;
                        out->ref_kind = VACC_OFFSET;
                    }
                }
            } else if (op >= OP_GETSTATIC && op <= OP_PUTFIELD) {
                set_member_operand(c, cp, idx, out, false);
                out->ref_kind = op == OP_PUTSTATIC || op == OP_PUTFIELD ? VACC_WRITE : VACC_READ;
            } else if (op >= OP_INVOKEVIRTUAL && op < OP_INVOKEDYNAMIC) {
                out->flow = FLOW_CALL;
                set_member_operand(c, cp, idx, out, true);
            } else if (op == OP_NEW || op == OP_ANEWARRAY || op == OP_CHECKCAST || op == OP_INSTANCEOF) {
                set_class_operand(c, cp, idx, out);
            }
            break;
        }
        case JF_LOCAL:
            if (!need(2)) return false;
            out->len = 2;
            out->ops[0] = p[1];
            out->nops = 1;
            if (op == OP_RET) out->flow = FLOW_JMP_IND;
            break;
        case JF_IINC:
            if (!need(3)) return false;
            out->len = 3;
            out->ops[0] = p[1];
            out->ops[1] = (u32)(i32)(i8)p[2];
            out->nops = 2;
            break;
        case JF_BR2: case JF_BR4: {
            const u32 len = info.form == JF_BR2 ? 3 : 5;
            if (!need(len)) return false;
            out->len = len;
            const i32 off = len == 3 ? s16(p + 1) : s32(p + 1);
            out->target = branch_rva(c, rva, off);
            out->ops[0] = (u32)((i64)(rva - code_start(c, rva)) + off);
            out->nops = 1;
            out->flow = op == OP_GOTO || op == OP_GOTO_W ? FLOW_JMP : FLOW_JCC;     // jsr: target + fall-through
            if (out->target == RVA_NONE) out->flow = op == OP_GOTO || op == OP_GOTO_W ? FLOW_JMP_IND : FLOW_NONE;
            break;
        }
        case JF_TABLE: case JF_LOOKUP: {
            const u32 pc = rva - code_start(c, rva);
            const u32 pad = (4 - ((pc + 1) & 3)) & 3;
            const u32 head = 1 + pad;
            if (!need(head + 12 - (info.form == JF_LOOKUP ? 4 : 0))) return false;
            for (u32 i = 1; i <= pad; ++i)
                if (p[i]) return false;             // padding must be zero (JVMS §6.5 tableswitch)
            const i32 def = s32(p + head);
            u64 len;
            if (info.form == JF_TABLE) {
                const i32 lo = s32(p + head + 4), hi = s32(p + head + 8);
                if (lo > hi) return false;
                len = head + 12 + ((u64)((i64)hi - lo) + 1) * 4;
                out->ops[1] = (u32)lo;
                out->ops[2] = (u32)hi;
            } else {
                const i32 npairs = s32(p + head + 4);
                if (npairs < 0) return false;
                len = head + 8 + (u64)npairs * 8;
                out->ops[1] = (u32)npairs;
            }
            if (len > avail) return false;
            out->len = (u32)len;
            out->ops[0] = (u32)((i64)pc + def);
            out->ops[3] = pad;
            out->nops = 4;
            out->target = branch_rva(c, rva, def);
            out->flow = FLOW_JMP_TABLE;
            out->flags |= VMI_SWITCH;
            break;
        }
        case JF_IFACE: case JF_INDY: {
            if (!need(5)) return false;
            out->len = 5;
            const u16 idx = jvm_be16(p + 1);
            out->ops[0] = idx;
            out->ops[1] = p[3];
            out->nops = 2;
            out->flow = FLOW_CALL;
            if (info.form == JF_IFACE) set_member_operand(c, cp, idx, out, true);
            else if (c->mod) {
                const Rva impl = indy_impl(c, cp, idx);
                if (impl != RVA_NONE) { out->ref = impl; out->ref_kind = VACC_OFFSET; }
            }
            break;
        }
        case JF_NEWARRAY:
            if (!need(2)) return false;
            out->len = 2;
            out->ops[0] = p[1];
            out->nops = 1;
            break;
        case JF_MULTI:
            if (!need(4)) return false;
            out->len = 4;
            out->ops[0] = jvm_be16(p + 1);
            out->ops[1] = p[3];
            out->nops = 2;
            set_class_operand(c, cp, (u16)out->ops[0], out);
            break;
        case JF_WIDE: {
            if (!need(2)) return false;
            const u8 sub = p[1];
            const bool load_store = (sub >= OP_ILOAD && sub <= OP_ALOAD) || (sub >= OP_ISTORE && sub <= OP_ASTORE) || sub == OP_RET;
            if (sub == OP_IINC) {
                if (!need(6)) return false;
                out->len = 6;
                out->ops[0] = jvm_be16(p + 2);
                out->ops[1] = (u32)s16(p + 4);
                out->nops = 2;
            } else if (load_store) {
                if (!need(4)) return false;
                out->len = 4;
                out->ops[0] = jvm_be16(p + 2);
                out->nops = 1;
                if (sub == OP_RET) out->flow = FLOW_JMP_IND;
            } else {
                return false;
            }
            out->op = (u16)(0x100 | sub);
            break;
        }
        default: return false;
    }
    return true;
}

u32 jvm_targets(const IsaCtx* c, const VmInsn* in, Rva* out, u32 cap) {
    if (!(in->flags & VMI_SWITCH) || in->rva >= c->img->mem_size) return 0;
    const u8* p = c->img->mem + in->rva;
    const u32 head = 1 + in->ops[3];
    u32 n = 0;
    auto add = [&](Rva t) {
        if (n < cap) out[n] = t;
        ++n;
    };
    if (in->op == 0xAA) {                           // tableswitch
        const u64 count = (u64)((i64)(i32)in->ops[2] - (i32)in->ops[1]) + 1;
        for (u64 i = 0; i < count && head + 12 + (i + 1) * 4 <= in->len; ++i)
            add(branch_rva(c, in->rva, s32(p + head + 12 + i * 4)));
    } else {
        for (u64 i = 0; i < in->ops[1] && head + 8 + (i + 1) * 8 <= in->len; ++i)
            add(branch_rva(c, in->rva, s32(p + head + 8 + i * 8 + 4)));
    }
    add(in->target);
    return n;
}

// ---- formatter ----

// "pkg.Owner.name" of a member reference as written in the class.
void member_text(const Cp& cp, u16 idx, bool method, char* buf, u32 cap) {
    buf[0] = 0;
    if (!cp.ci) return;
    u16 cls, nm, ds;
    if (!jvm_cp_member(&cp.ci->cf, cp.d, idx, &cls, &nm, &ds)) { snprintf(buf, cap, "#%u", idx); return; }
    char owner[384], disp[384], name[256], desc[512], params[512];
    jvm_cp_str(&cp.ci->cf, cp.d, cls, owner, sizeof(owner));
    if (!jd_type_display(owner, (u32)strlen(owner), disp, sizeof(disp))) snprintf(disp, sizeof(disp), "%s", owner);
    jvm_cp_str(&cp.ci->cf, cp.d, nm, name, sizeof(name));
    jvm_cp_str(&cp.ci->cf, cp.d, ds, desc, sizeof(desc));
    if (method) {
        if (!jvm_params_text(desc, params, sizeof(params))) snprintf(params, sizeof(params), "%s", desc);
        snprintf(buf, cap, "%s.%s(%s)", disp, name, params);
    } else {
        char type[384];
        u32 used;
        if (!jd_field_desc(desc, (u32)strlen(desc), type, sizeof(type), &used)) snprintf(type, sizeof(type), "%s", desc);
        snprintf(buf, cap, "%s.%s : %s", disp, name, type);
    }
}

void class_text(const Cp& cp, u16 idx, char* buf, u32 cap) {
    buf[0] = 0;
    if (!cp.ci) return;
    char raw[512];
    jvm_cp_str(&cp.ci->cf, cp.d, jvm_cp_name_index(&cp.ci->cf, cp.d, idx), raw, sizeof(raw));
    if (!raw[0]) { snprintf(buf, cap, "#%u", idx); return; }
    if (!jd_type_display(raw, (u32)strlen(raw), buf, cap)) snprintf(buf, cap, "%s", raw);
}

// Local variable name for slot `slot` live at pc (LocalVariableTable of the method), or null.
const char* local_name(const IsaCtx* c, const Cp& cp, u32 slot, u32 pc, char* buf, u32 cap) {
    if (!cp.ci || c->method >= c->mod->method_count) return nullptr;
    const u32 mi = jvm_method_index(cp.ci, c->method);
    if (mi >= cp.ci->cf.method_count) return nullptr;
    const JvmMember& mm = cp.ci->cf.methods[mi];
    const JvmAttr* a = jvm_attr_find(&cp.ci->cf, mm.code_attr_first, mm.code_attr_count, JATTR_LOCAL_VARIABLE_TABLE);
    if (!a || a->len < 2) return nullptr;
    const u16 n = jvm_be16(cp.d + a->off);
    // Pass 0: the variable is live at pc. Pass 1: a store right before the range starts it (javac's start_pc is the
    // pc after the store).
    for (u32 pass = 0; pass < 2; ++pass)
        for (u32 i = 0; i < n && 2 + (i + 1) * 10 <= a->len; ++i) {
            const u8* e = cp.d + a->off + 2 + i * 10;
            const u32 start = jvm_be16(e), len = jvm_be16(e + 2);
            if (jvm_be16(e + 8) != slot) continue;
            const bool hit = pass == 0 ? pc >= start && pc < start + len : pc < start && start - pc <= 4;
            if (hit) return jvm_cp_str(&cp.ci->cf, cp.d, jvm_be16(e + 4), buf, cap);
        }
    return nullptr;
}

void put_local(const IsaCtx* c, const Cp& cp, const VmInsn* in, u32 slot, VmTokBuf* t, bool with_number) {
    if (with_number) vt_put(t, VT_REG, "%u", slot);
    char name[128];
    const u32 pc = in->rva - code_start(c, in->rva);
    if (local_name(c, cp, slot, pc, name, sizeof(name)) && name[0])
        vt_put(t, VT_COMMENT, "%s// %s", t->count == 1 ? " " : "  ", name);     // a space follows the mnemonic already
}

// Short text of a bootstrap argument.
void bsm_arg_text(const Cp& cp, u16 idx, char* buf, u32 cap) {
    const u8 tag = jvm_cp_tag(&cp.ci->cf, idx);
    char tmp[512];
    if (tag == JCP_CLASS) { class_text(cp, idx, tmp, sizeof(tmp)); snprintf(buf, cap, "%s.class", tmp); }
    else if (tag == JCP_METHOD_HANDLE) {
        u16 kind, ref;
        jvm_cp_pair(&cp.ci->cf, cp.d, idx, &kind, &ref);
        member_text(cp, ref, jvm_cp_tag(&cp.ci->cf, ref) != JCP_FIELDREF, tmp, sizeof(tmp));
        snprintf(buf, cap, "%s", tmp);
    } else if (tag == JCP_METHOD_TYPE) {
        jvm_cp_str(&cp.ci->cf, cp.d, jvm_cp_name_index(&cp.ci->cf, cp.d, idx), tmp, sizeof(tmp));
        snprintf(buf, cap, "%s", tmp);
    } else jvm_cp_text(&cp.ci->cf, cp.d, idx, buf, cap);
}

void format_indy(const IsaCtx* c, const Cp& cp, const VmInsn* in, VmTokBuf* t, bool condy) {
    const u16 idx = (u16)in->ops[0];
    u16 bsm = 0, nat = 0, name = 0, desc = 0, handle = 0, nargs = 0, cls, kind, ref;
    u32 args = 0;
    char nm[256], ds[512], owner[384], bname[256], tmp[512];
    if (!jvm_cp_pair(&cp.ci->cf, cp.d, idx, &bsm, &nat) || !jvm_cp_member(&cp.ci->cf, cp.d, idx, &cls, &name, &desc)) {
        vt_put(t, VT_NUM, "#%u", idx);
        return;
    }
    jvm_cp_str(&cp.ci->cf, cp.d, name, nm, sizeof(nm));
    jvm_cp_str(&cp.ci->cf, cp.d, desc, ds, sizeof(ds));
    owner[0] = bname[0] = 0;
    if (jvm_bootstrap(&cp.ci->cf, cp.d, bsm, &handle, &nargs, &args) && jvm_cp_pair(&cp.ci->cf, cp.d, handle, &kind, &ref)) {
        u16 bc, bn, bd;
        if (jvm_cp_member(&cp.ci->cf, cp.d, ref, &bc, &bn, &bd)) {
            jvm_cp_str(&cp.ci->cf, cp.d, bc, owner, sizeof(owner));
            jvm_cp_str(&cp.ci->cf, cp.d, bn, bname, sizeof(bname));
        }
    }
    const bool lambda = !strcmp(owner, "java/lang/invoke/LambdaMetafactory");
    const bool concat = !strcmp(owner, "java/lang/invoke/StringConcatFactory");
    if (lambda && nargs >= 2) {
        // Functional interface = return type of the call-site descriptor; the implementation is argument 1.
        const char* ret = strchr(ds, ')');
        char iface[384] = "?";
        if (ret) jd_type_display(ret + 1, (u32)strlen(ret + 1), iface, sizeof(iface));
        vt_put(t, VT_TEXT, "lambda %s.%s -> ", iface, nm);
        const u16 impl = jvm_be16(cp.d + args + 2);
        if (in->ref != RVA_NONE) vt_addr(t, in->ref);
        else { bsm_arg_text(cp, impl, tmp, sizeof(tmp)); vt_text(t, VT_NAME, tmp, (u32)strlen(tmp)); }
        return;
    }
    if (concat) {
        // Recipe (makeConcatWithConstants): \1 = next argument, \2 = next constant argument.
        char params[512];
        if (!jvm_params_text(ds, params, sizeof(params))) params[0] = 0;
        vt_put(t, VT_TEXT, "concat ");
        const char* pnext = params;
        u32 cst = 1;
        bool any = false;
        auto next_param = [&](char* out, u32 cap) {
            u32 k = 0;
            while (*pnext == ' ') ++pnext;
            while (*pnext && *pnext != ',' && k + 1 < cap) out[k++] = *pnext++;
            if (*pnext == ',') ++pnext;
            out[k] = 0;
        };
        if (!strcmp(bname, "makeConcatWithConstants") && nargs >= 1) {
            u32 len;
            const u8* r = jvm_cp_utf8(&cp.ci->cf, cp.d, jvm_cp_name_index(&cp.ci->cf, cp.d, jvm_be16(cp.d + args)), &len);
            u32 i = 0;
            while (r && i < len) {
                if (any) vt_put(t, VT_TEXT, " + ");
                any = true;
                if (r[i] == 1) { next_param(tmp, sizeof(tmp)); vt_put(t, VT_NAME, "(%s)", tmp[0] ? tmp : "?"); ++i; continue; }
                if (r[i] == 2) {
                    if (cst < nargs) bsm_arg_text(cp, jvm_be16(cp.d + args + cst * 2), tmp, sizeof(tmp));
                    else snprintf(tmp, sizeof(tmp), "?");
                    ++cst;
                    vt_text(t, VT_STRING, tmp, (u32)strlen(tmp));
                    ++i;
                    continue;
                }
                u32 j = i;
                while (j < len && r[j] != 1 && r[j] != 2) ++j;
                char esc[400];
                jvm_escape(r + i, j - i, esc, sizeof(esc), 160);
                vt_put(t, VT_STRING, "\"%s\"", esc);
                i = j;
            }
        } else {
            while (*pnext) {
                next_param(tmp, sizeof(tmp));
                if (!tmp[0]) break;
                if (any) vt_put(t, VT_TEXT, " + ");
                any = true;
                vt_put(t, VT_NAME, "(%s)", tmp);
            }
        }
        if (!any) vt_put(t, VT_STRING, "\"\"");
        return;
    }
    if (!strcmp(owner, "java/lang/runtime/SwitchBootstraps")) {
        // Pattern / enum switch: the case labels (classes without their package, strings, ints, enum constants).
        vt_put(t, VT_TEXT, "%s { ", nm);
        for (u32 i = 0; i < nargs && !t->full; ++i) {
            bsm_arg_text(cp, jvm_be16(cp.d + args + i * 2), tmp, sizeof(tmp));
            const char* label = tmp;
            if (const char* cls = strstr(tmp, ".class")) {
                const char* dot = nullptr;
                for (const char* q = tmp; q < cls; ++q) if (*q == '.') dot = q;
                if (dot) label = dot + 1;
            }
            vt_put(t, VT_NAME, "%s%s", i ? ", " : "", label);
        }
        vt_put(t, VT_TEXT, " }");
        return;
    }
    if (!strcmp(owner, "java/lang/runtime/ObjectMethods") && nargs >= 2) {
        // Record toString / equals / hashCode: the component names ("left;right").
        u32 len;
        const u8* names = jvm_cp_utf8(&cp.ci->cf, cp.d, jvm_cp_name_index(&cp.ci->cf, cp.d, jvm_be16(cp.d + args + 2)), &len);
        char esc[400] = "";
        if (names) jvm_escape(names, len, esc, sizeof(esc), 200);
        for (char* q = esc; *q; ++q) if (*q == ';') *q = ',';
        vt_put(t, VT_TEXT, "record %s (%s)", nm, esc);
        return;
    }
    // Generic: name + call-site type, bootstrap method and its static arguments.
    char sig[512];
    if (!condy && jvm_params_text(ds, sig, sizeof(sig))) vt_put(t, VT_TEXT, "%s(%s)", nm, sig);
    else vt_put(t, VT_TEXT, "%s : %s", nm, ds);
    char bdisp[384];
    if (!jd_type_display(owner, (u32)strlen(owner), bdisp, sizeof(bdisp))) snprintf(bdisp, sizeof(bdisp), "%s", owner);
    vt_put(t, VT_COMMENT, "  // %s.%s", bdisp, bname);
    for (u32 i = 0; i < nargs && i < 8; ++i) {
        bsm_arg_text(cp, jvm_be16(cp.d + args + i * 2), tmp, sizeof(tmp));
        vt_put(t, VT_COMMENT, "%s%s", i ? ", " : " ", tmp);
    }
    if (nargs > 8) vt_put(t, VT_COMMENT, ", ...");
}

void format_ldc(const IsaCtx* c, const Cp& cp, const VmInsn* in, VmTokBuf* t) {
    const u16 idx = (u16)in->ops[0];
    const u8 tag = jvm_cp_tag(&cp.ci->cf, idx);
    char tmp[512];
    switch (tag) {
        case JCP_STRING: {
            u32 len;
            const u8* s = jvm_cp_utf8(&cp.ci->cf, cp.d, jvm_cp_name_index(&cp.ci->cf, cp.d, idx), &len);
            char esc[400];
            jvm_escape(s, len, esc, sizeof(esc), 160);
            vt_put(t, VT_STRING, "\"%s\"", esc);
            return;
        }
        case JCP_INTEGER: vt_put(t, VT_NUM, "%d", (i32)jvm_cp_u32(&cp.ci->cf, cp.d, idx)); return;
        case JCP_FLOAT: jvm_float_text(jvm_cp_u32(&cp.ci->cf, cp.d, idx), tmp, sizeof(tmp)); vt_put(t, VT_NUM, "%sf", tmp); return;
        case JCP_LONG: vt_put(t, VT_NUM, "%lldL", (long long)jvm_cp_u64(&cp.ci->cf, cp.d, idx)); return;
        case JCP_DOUBLE: jvm_double_text(jvm_cp_u64(&cp.ci->cf, cp.d, idx), tmp, sizeof(tmp)); vt_put(t, VT_NUM, "%sd", tmp); return;
        case JCP_CLASS:
            vt_put(t, VT_TEXT, "class ");
            class_text(cp, idx, tmp, sizeof(tmp));
            vt_text(t, VT_NAME, tmp, (u32)strlen(tmp));
            return;
        case JCP_METHOD_TYPE:
            jvm_cp_str(&cp.ci->cf, cp.d, jvm_cp_name_index(&cp.ci->cf, cp.d, idx), tmp, sizeof(tmp));
            vt_put(t, VT_TEXT, "methodtype %s", tmp);
            return;
        case JCP_METHOD_HANDLE: {
            u16 kind, ref;
            jvm_cp_pair(&cp.ci->cf, cp.d, idx, &kind, &ref);
            vt_put(t, VT_TEXT, "methodhandle %s ", jvm_ref_kind_name((u8)kind));
            if (in->ref != RVA_NONE) vt_addr(t, in->ref);
            else { member_text(cp, ref, jvm_cp_tag(&cp.ci->cf, ref) != JCP_FIELDREF, tmp, sizeof(tmp)); vt_text(t, VT_NAME, tmp, (u32)strlen(tmp)); }
            return;
        }
        case JCP_DYNAMIC:
            vt_put(t, VT_TEXT, "dynamic ");
            format_indy(c, cp, in, t, true);
            return;
        default: vt_put(t, VT_NUM, "#%u", idx); return;
    }
}

const char* atype_name(u32 a) {
    static const char* const names[] = { "boolean", "char", "float", "double", "byte", "short", "int", "long" };
    return a >= 4 && a <= 11 ? names[a - 4] : nullptr;
}

u32 jvm_format(const IsaCtx* c, const VmInsn* in, VmTokBuf* t) {
    const char* mn = op_info_name(in->op);
    vt_put(t, VT_MNEMONIC, "%s", mn ? mn : "?");
    const u8 op = (u8)in->op;
    const u8 form = in->op >= 0x100 ? (u8)(op == OP_IINC ? JF_IINC : JF_LOCAL) : OPS[op].form;
    const Cp cp = cp_of(c);
    char tmp[768];
    switch (form) {
        case JF_NONE:                               // xload_N / xstore_N: the local's name when known
            if (op >= 0x1A && op <= 0x2D) put_local(c, cp, in, (op - 0x1A) & 3, t, false);
            else if (op >= 0x3B && op <= 0x4E) put_local(c, cp, in, (op - 0x3B) & 3, t, false);
            break;
        case JF_S1: case JF_S2: vt_put(t, VT_NUM, "%d", (i32)in->ops[0]); break;
        case JF_LOCAL: put_local(c, cp, in, in->ops[0], t, true); break;
        case JF_IINC:
            vt_put(t, VT_REG, "%u", in->ops[0]);
            vt_put(t, VT_TEXT, ", ");
            vt_put(t, VT_NUM, "%d", (i32)in->ops[1]);
            put_local(c, cp, in, in->ops[0], t, false);
            break;
        case JF_NEWARRAY: {
            const char* a = atype_name(in->ops[0]);
            if (a) vt_put(t, VT_NAME, "%s", a);
            else vt_put(t, VT_NUM, "%u", in->ops[0]);
            break;
        }
        case JF_BR2: case JF_BR4:
            if (in->target != RVA_NONE) vt_addr(t, in->target);
            else vt_put(t, VT_NUM, "%d", (i32)in->ops[0]);
            break;
        case JF_TABLE: case JF_LOOKUP: {
            if (!c->img || in->rva >= c->img->mem_size || in->len > c->img->mem_size - in->rva) break;
            Rva tg[64];
            const u32 n = jvm_targets(c, in, tg, ARRAY_COUNT(tg));
            const u8* p = c->img->mem + in->rva;
            const u32 head = 1 + in->ops[3];
            vt_put(t, VT_TEXT, "{ ");
            for (u32 i = 0; i + 1 < n && i + 1 < ARRAY_COUNT(tg) && !t->full; ++i) {
                if (form == JF_LOOKUP && (u64)head + 8 + (u64)i * 8 + 4 > in->len) break;
                const i32 key = form == JF_TABLE ? (i32)in->ops[1] + (i32)i : s32(p + head + 8 + i * 8);
                vt_put(t, VT_NUM, "%d", key);
                vt_put(t, VT_TEXT, ": ");
                if (tg[i] != RVA_NONE) vt_addr(t, tg[i]);
                else vt_put(t, VT_TEXT, "?");
                vt_put(t, VT_TEXT, ", ");
            }
            vt_put(t, VT_TEXT, "default: ");
            if (in->target != RVA_NONE) vt_addr(t, in->target);
            else vt_put(t, VT_TEXT, "?");
            vt_put(t, VT_TEXT, " }");
            break;
        }
        case JF_CP1: case JF_CP2: case JF_IFACE: case JF_INDY: case JF_MULTI: {
            if (!cp.ci) { vt_put(t, VT_NUM, "#%u", in->ops[0]); break; }
            const u16 idx = (u16)in->ops[0];
            if (op == OP_LDC || op == OP_LDC_W || op == OP_LDC2_W) { format_ldc(c, cp, in, t); break; }
            if (op == OP_INVOKEDYNAMIC) { format_indy(c, cp, in, t, false); break; }
            const u8 tag = jvm_cp_tag(&cp.ci->cf, idx);
            if (tag == JCP_CLASS) {
                if (in->ref != RVA_NONE) vt_addr(t, in->ref);
                else { class_text(cp, idx, tmp, sizeof(tmp)); vt_text(t, VT_NAME, tmp, (u32)strlen(tmp)); }
                if (form == JF_MULTI) { vt_put(t, VT_TEXT, ", "); vt_put(t, VT_NUM, "%u", in->ops[1]); }
                break;
            }
            const bool method = tag == JCP_METHODREF || tag == JCP_IMETHODREF;
            const Rva at = method ? in->target : in->ref;
            if (at != RVA_NONE) vt_addr(t, at);
            else { member_text(cp, idx, method, tmp, sizeof(tmp)); vt_text(t, VT_NAME, tmp, (u32)strlen(tmp)); }
            break;
        }
        default: break;
    }
    return t->count;
}

const IsaDesc s_jvm_isa = { ISA_JVM, "JVM", 6, jvm_decode, jvm_format, jvm_targets, jvm_op_name, nullptr, nullptr };
ISA_REGISTER(s_jvm_isa);

}  // namespace
