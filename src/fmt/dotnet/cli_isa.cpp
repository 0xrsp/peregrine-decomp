// CIL decoder + ildasm-style formatter: the ISA_CIL row (docs/MANAGED.md §2.4, §3.2; ECMA-335 partition III).
// Every one-byte and 0xFE-prefixed opcode, `switch` tables (targets relative to the end of the instruction, the
// fall-through as the last "default" target), prefixes as instructions of their own (as ildasm / ILSpy list them).
// Tokens resolve through the CliModule: calls / field accesses / type operands target method code, import slots or
// the `.meta` definition slots (xrefs), `ldstr` points at the #US literal. Opcode ids: one-byte = the byte, two-byte =
// 0x100 | second byte.
#include "fmt/dotnet/cli_module.h"
#include "fmt/dotnet/cli_sig.h"
#include "fmt/vm/isa.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

enum CilOperand : u8 {
    O_NONE, O_SVAR, O_VAR, O_SARG, O_ARG, O_I1, O_I4, O_I8, O_R4, O_R8, O_BR1, O_BR4, O_METHOD, O_FIELD, O_TYPE, O_TOK,
    O_STRING, O_SIG, O_SWITCH, O_U1,
};

struct CilOp {
    u16 code;
    const char* name;
    u8 operand;                 // CilOperand
    u8 flow;                    // InsnFlow
    u8 access;                  // VmAccess for field / type / method-handle operands
};

const CilOp OPS[] = {
    { 0x00, "nop", O_NONE, FLOW_NONE, 0 }, { 0x01, "break", O_NONE, FLOW_NONE, 0 },
    { 0x02, "ldarg.0", O_NONE, FLOW_NONE, 0 }, { 0x03, "ldarg.1", O_NONE, FLOW_NONE, 0 },
    { 0x04, "ldarg.2", O_NONE, FLOW_NONE, 0 }, { 0x05, "ldarg.3", O_NONE, FLOW_NONE, 0 },
    { 0x06, "ldloc.0", O_NONE, FLOW_NONE, 0 }, { 0x07, "ldloc.1", O_NONE, FLOW_NONE, 0 },
    { 0x08, "ldloc.2", O_NONE, FLOW_NONE, 0 }, { 0x09, "ldloc.3", O_NONE, FLOW_NONE, 0 },
    { 0x0A, "stloc.0", O_NONE, FLOW_NONE, 0 }, { 0x0B, "stloc.1", O_NONE, FLOW_NONE, 0 },
    { 0x0C, "stloc.2", O_NONE, FLOW_NONE, 0 }, { 0x0D, "stloc.3", O_NONE, FLOW_NONE, 0 },
    { 0x0E, "ldarg.s", O_SARG, FLOW_NONE, 0 }, { 0x0F, "ldarga.s", O_SARG, FLOW_NONE, 0 },
    { 0x10, "starg.s", O_SARG, FLOW_NONE, 0 }, { 0x11, "ldloc.s", O_SVAR, FLOW_NONE, 0 },
    { 0x12, "ldloca.s", O_SVAR, FLOW_NONE, 0 }, { 0x13, "stloc.s", O_SVAR, FLOW_NONE, 0 },
    { 0x14, "ldnull", O_NONE, FLOW_NONE, 0 }, { 0x15, "ldc.i4.m1", O_NONE, FLOW_NONE, 0 },
    { 0x16, "ldc.i4.0", O_NONE, FLOW_NONE, 0 }, { 0x17, "ldc.i4.1", O_NONE, FLOW_NONE, 0 },
    { 0x18, "ldc.i4.2", O_NONE, FLOW_NONE, 0 }, { 0x19, "ldc.i4.3", O_NONE, FLOW_NONE, 0 },
    { 0x1A, "ldc.i4.4", O_NONE, FLOW_NONE, 0 }, { 0x1B, "ldc.i4.5", O_NONE, FLOW_NONE, 0 },
    { 0x1C, "ldc.i4.6", O_NONE, FLOW_NONE, 0 }, { 0x1D, "ldc.i4.7", O_NONE, FLOW_NONE, 0 },
    { 0x1E, "ldc.i4.8", O_NONE, FLOW_NONE, 0 }, { 0x1F, "ldc.i4.s", O_I1, FLOW_NONE, 0 },
    { 0x20, "ldc.i4", O_I4, FLOW_NONE, 0 }, { 0x21, "ldc.i8", O_I8, FLOW_NONE, 0 },
    { 0x22, "ldc.r4", O_R4, FLOW_NONE, 0 }, { 0x23, "ldc.r8", O_R8, FLOW_NONE, 0 },
    { 0x25, "dup", O_NONE, FLOW_NONE, 0 }, { 0x26, "pop", O_NONE, FLOW_NONE, 0 },
    { 0x27, "jmp", O_METHOD, FLOW_JMP, 0 }, { 0x28, "call", O_METHOD, FLOW_CALL, 0 },
    { 0x29, "calli", O_SIG, FLOW_CALL_IND, 0 }, { 0x2A, "ret", O_NONE, FLOW_RET, 0 },
    { 0x2B, "br.s", O_BR1, FLOW_JMP, 0 }, { 0x2C, "brfalse.s", O_BR1, FLOW_JCC, 0 },
    { 0x2D, "brtrue.s", O_BR1, FLOW_JCC, 0 }, { 0x2E, "beq.s", O_BR1, FLOW_JCC, 0 },
    { 0x2F, "bge.s", O_BR1, FLOW_JCC, 0 }, { 0x30, "bgt.s", O_BR1, FLOW_JCC, 0 },
    { 0x31, "ble.s", O_BR1, FLOW_JCC, 0 }, { 0x32, "blt.s", O_BR1, FLOW_JCC, 0 },
    { 0x33, "bne.un.s", O_BR1, FLOW_JCC, 0 }, { 0x34, "bge.un.s", O_BR1, FLOW_JCC, 0 },
    { 0x35, "bgt.un.s", O_BR1, FLOW_JCC, 0 }, { 0x36, "ble.un.s", O_BR1, FLOW_JCC, 0 },
    { 0x37, "blt.un.s", O_BR1, FLOW_JCC, 0 }, { 0x38, "br", O_BR4, FLOW_JMP, 0 },
    { 0x39, "brfalse", O_BR4, FLOW_JCC, 0 }, { 0x3A, "brtrue", O_BR4, FLOW_JCC, 0 },
    { 0x3B, "beq", O_BR4, FLOW_JCC, 0 }, { 0x3C, "bge", O_BR4, FLOW_JCC, 0 },
    { 0x3D, "bgt", O_BR4, FLOW_JCC, 0 }, { 0x3E, "ble", O_BR4, FLOW_JCC, 0 },
    { 0x3F, "blt", O_BR4, FLOW_JCC, 0 }, { 0x40, "bne.un", O_BR4, FLOW_JCC, 0 },
    { 0x41, "bge.un", O_BR4, FLOW_JCC, 0 }, { 0x42, "bgt.un", O_BR4, FLOW_JCC, 0 },
    { 0x43, "ble.un", O_BR4, FLOW_JCC, 0 }, { 0x44, "blt.un", O_BR4, FLOW_JCC, 0 },
    { 0x45, "switch", O_SWITCH, FLOW_JMP_TABLE, 0 },
    { 0x46, "ldind.i1", O_NONE, FLOW_NONE, 0 }, { 0x47, "ldind.u1", O_NONE, FLOW_NONE, 0 },
    { 0x48, "ldind.i2", O_NONE, FLOW_NONE, 0 }, { 0x49, "ldind.u2", O_NONE, FLOW_NONE, 0 },
    { 0x4A, "ldind.i4", O_NONE, FLOW_NONE, 0 }, { 0x4B, "ldind.u4", O_NONE, FLOW_NONE, 0 },
    { 0x4C, "ldind.i8", O_NONE, FLOW_NONE, 0 }, { 0x4D, "ldind.i", O_NONE, FLOW_NONE, 0 },
    { 0x4E, "ldind.r4", O_NONE, FLOW_NONE, 0 }, { 0x4F, "ldind.r8", O_NONE, FLOW_NONE, 0 },
    { 0x50, "ldind.ref", O_NONE, FLOW_NONE, 0 }, { 0x51, "stind.ref", O_NONE, FLOW_NONE, 0 },
    { 0x52, "stind.i1", O_NONE, FLOW_NONE, 0 }, { 0x53, "stind.i2", O_NONE, FLOW_NONE, 0 },
    { 0x54, "stind.i4", O_NONE, FLOW_NONE, 0 }, { 0x55, "stind.i8", O_NONE, FLOW_NONE, 0 },
    { 0x56, "stind.r4", O_NONE, FLOW_NONE, 0 }, { 0x57, "stind.r8", O_NONE, FLOW_NONE, 0 },
    { 0x58, "add", O_NONE, FLOW_NONE, 0 }, { 0x59, "sub", O_NONE, FLOW_NONE, 0 },
    { 0x5A, "mul", O_NONE, FLOW_NONE, 0 }, { 0x5B, "div", O_NONE, FLOW_NONE, 0 },
    { 0x5C, "div.un", O_NONE, FLOW_NONE, 0 }, { 0x5D, "rem", O_NONE, FLOW_NONE, 0 },
    { 0x5E, "rem.un", O_NONE, FLOW_NONE, 0 }, { 0x5F, "and", O_NONE, FLOW_NONE, 0 },
    { 0x60, "or", O_NONE, FLOW_NONE, 0 }, { 0x61, "xor", O_NONE, FLOW_NONE, 0 },
    { 0x62, "shl", O_NONE, FLOW_NONE, 0 }, { 0x63, "shr", O_NONE, FLOW_NONE, 0 },
    { 0x64, "shr.un", O_NONE, FLOW_NONE, 0 }, { 0x65, "neg", O_NONE, FLOW_NONE, 0 },
    { 0x66, "not", O_NONE, FLOW_NONE, 0 }, { 0x67, "conv.i1", O_NONE, FLOW_NONE, 0 },
    { 0x68, "conv.i2", O_NONE, FLOW_NONE, 0 }, { 0x69, "conv.i4", O_NONE, FLOW_NONE, 0 },
    { 0x6A, "conv.i8", O_NONE, FLOW_NONE, 0 }, { 0x6B, "conv.r4", O_NONE, FLOW_NONE, 0 },
    { 0x6C, "conv.r8", O_NONE, FLOW_NONE, 0 }, { 0x6D, "conv.u4", O_NONE, FLOW_NONE, 0 },
    { 0x6E, "conv.u8", O_NONE, FLOW_NONE, 0 }, { 0x6F, "callvirt", O_METHOD, FLOW_CALL, 0 },
    { 0x70, "cpobj", O_TYPE, FLOW_NONE, VACC_READ }, { 0x71, "ldobj", O_TYPE, FLOW_NONE, VACC_READ },
    { 0x72, "ldstr", O_STRING, FLOW_NONE, VACC_READ }, { 0x73, "newobj", O_METHOD, FLOW_CALL, 0 },
    { 0x74, "castclass", O_TYPE, FLOW_NONE, VACC_READ }, { 0x75, "isinst", O_TYPE, FLOW_NONE, VACC_READ },
    { 0x76, "conv.r.un", O_NONE, FLOW_NONE, 0 }, { 0x79, "unbox", O_TYPE, FLOW_NONE, VACC_READ },
    { 0x7A, "throw", O_NONE, FLOW_TRAP, 0 }, { 0x7B, "ldfld", O_FIELD, FLOW_NONE, VACC_READ },
    { 0x7C, "ldflda", O_FIELD, FLOW_NONE, VACC_OFFSET }, { 0x7D, "stfld", O_FIELD, FLOW_NONE, VACC_WRITE },
    { 0x7E, "ldsfld", O_FIELD, FLOW_NONE, VACC_READ }, { 0x7F, "ldsflda", O_FIELD, FLOW_NONE, VACC_OFFSET },
    { 0x80, "stsfld", O_FIELD, FLOW_NONE, VACC_WRITE }, { 0x81, "stobj", O_TYPE, FLOW_NONE, VACC_READ },
    { 0x82, "conv.ovf.i1.un", O_NONE, FLOW_NONE, 0 }, { 0x83, "conv.ovf.i2.un", O_NONE, FLOW_NONE, 0 },
    { 0x84, "conv.ovf.i4.un", O_NONE, FLOW_NONE, 0 }, { 0x85, "conv.ovf.i8.un", O_NONE, FLOW_NONE, 0 },
    { 0x86, "conv.ovf.u1.un", O_NONE, FLOW_NONE, 0 }, { 0x87, "conv.ovf.u2.un", O_NONE, FLOW_NONE, 0 },
    { 0x88, "conv.ovf.u4.un", O_NONE, FLOW_NONE, 0 }, { 0x89, "conv.ovf.u8.un", O_NONE, FLOW_NONE, 0 },
    { 0x8A, "conv.ovf.i.un", O_NONE, FLOW_NONE, 0 }, { 0x8B, "conv.ovf.u.un", O_NONE, FLOW_NONE, 0 },
    { 0x8C, "box", O_TYPE, FLOW_NONE, VACC_READ }, { 0x8D, "newarr", O_TYPE, FLOW_NONE, VACC_READ },
    { 0x8E, "ldlen", O_NONE, FLOW_NONE, 0 }, { 0x8F, "ldelema", O_TYPE, FLOW_NONE, VACC_READ },
    { 0x90, "ldelem.i1", O_NONE, FLOW_NONE, 0 }, { 0x91, "ldelem.u1", O_NONE, FLOW_NONE, 0 },
    { 0x92, "ldelem.i2", O_NONE, FLOW_NONE, 0 }, { 0x93, "ldelem.u2", O_NONE, FLOW_NONE, 0 },
    { 0x94, "ldelem.i4", O_NONE, FLOW_NONE, 0 }, { 0x95, "ldelem.u4", O_NONE, FLOW_NONE, 0 },
    { 0x96, "ldelem.i8", O_NONE, FLOW_NONE, 0 }, { 0x97, "ldelem.i", O_NONE, FLOW_NONE, 0 },
    { 0x98, "ldelem.r4", O_NONE, FLOW_NONE, 0 }, { 0x99, "ldelem.r8", O_NONE, FLOW_NONE, 0 },
    { 0x9A, "ldelem.ref", O_NONE, FLOW_NONE, 0 }, { 0x9B, "stelem.i", O_NONE, FLOW_NONE, 0 },
    { 0x9C, "stelem.i1", O_NONE, FLOW_NONE, 0 }, { 0x9D, "stelem.i2", O_NONE, FLOW_NONE, 0 },
    { 0x9E, "stelem.i4", O_NONE, FLOW_NONE, 0 }, { 0x9F, "stelem.i8", O_NONE, FLOW_NONE, 0 },
    { 0xA0, "stelem.r4", O_NONE, FLOW_NONE, 0 }, { 0xA1, "stelem.r8", O_NONE, FLOW_NONE, 0 },
    { 0xA2, "stelem.ref", O_NONE, FLOW_NONE, 0 }, { 0xA3, "ldelem", O_TYPE, FLOW_NONE, VACC_READ },
    { 0xA4, "stelem", O_TYPE, FLOW_NONE, VACC_READ }, { 0xA5, "unbox.any", O_TYPE, FLOW_NONE, VACC_READ },
    { 0xB3, "conv.ovf.i1", O_NONE, FLOW_NONE, 0 }, { 0xB4, "conv.ovf.u1", O_NONE, FLOW_NONE, 0 },
    { 0xB5, "conv.ovf.i2", O_NONE, FLOW_NONE, 0 }, { 0xB6, "conv.ovf.u2", O_NONE, FLOW_NONE, 0 },
    { 0xB7, "conv.ovf.i4", O_NONE, FLOW_NONE, 0 }, { 0xB8, "conv.ovf.u4", O_NONE, FLOW_NONE, 0 },
    { 0xB9, "conv.ovf.i8", O_NONE, FLOW_NONE, 0 }, { 0xBA, "conv.ovf.u8", O_NONE, FLOW_NONE, 0 },
    { 0xC2, "refanyval", O_TYPE, FLOW_NONE, VACC_READ }, { 0xC3, "ckfinite", O_NONE, FLOW_NONE, 0 },
    { 0xC6, "mkrefany", O_TYPE, FLOW_NONE, VACC_READ }, { 0xD0, "ldtoken", O_TOK, FLOW_NONE, VACC_OFFSET },
    { 0xD1, "conv.u2", O_NONE, FLOW_NONE, 0 }, { 0xD2, "conv.u1", O_NONE, FLOW_NONE, 0 },
    { 0xD3, "conv.i", O_NONE, FLOW_NONE, 0 }, { 0xD4, "conv.ovf.i", O_NONE, FLOW_NONE, 0 },
    { 0xD5, "conv.ovf.u", O_NONE, FLOW_NONE, 0 }, { 0xD6, "add.ovf", O_NONE, FLOW_NONE, 0 },
    { 0xD7, "add.ovf.un", O_NONE, FLOW_NONE, 0 }, { 0xD8, "mul.ovf", O_NONE, FLOW_NONE, 0 },
    { 0xD9, "mul.ovf.un", O_NONE, FLOW_NONE, 0 }, { 0xDA, "sub.ovf", O_NONE, FLOW_NONE, 0 },
    { 0xDB, "sub.ovf.un", O_NONE, FLOW_NONE, 0 }, { 0xDC, "endfinally", O_NONE, FLOW_RET, 0 },
    { 0xDD, "leave", O_BR4, FLOW_JMP, 0 }, { 0xDE, "leave.s", O_BR1, FLOW_JMP, 0 },
    { 0xDF, "stind.i", O_NONE, FLOW_NONE, 0 }, { 0xE0, "conv.u", O_NONE, FLOW_NONE, 0 },
    // 0xFE prefix
    { 0x100, "arglist", O_NONE, FLOW_NONE, 0 }, { 0x101, "ceq", O_NONE, FLOW_NONE, 0 },
    { 0x102, "cgt", O_NONE, FLOW_NONE, 0 }, { 0x103, "cgt.un", O_NONE, FLOW_NONE, 0 },
    { 0x104, "clt", O_NONE, FLOW_NONE, 0 }, { 0x105, "clt.un", O_NONE, FLOW_NONE, 0 },
    { 0x106, "ldftn", O_METHOD, FLOW_NONE, VACC_OFFSET }, { 0x107, "ldvirtftn", O_METHOD, FLOW_NONE, VACC_OFFSET },
    { 0x109, "ldarg", O_ARG, FLOW_NONE, 0 }, { 0x10A, "ldarga", O_ARG, FLOW_NONE, 0 },
    { 0x10B, "starg", O_ARG, FLOW_NONE, 0 }, { 0x10C, "ldloc", O_VAR, FLOW_NONE, 0 },
    { 0x10D, "ldloca", O_VAR, FLOW_NONE, 0 }, { 0x10E, "stloc", O_VAR, FLOW_NONE, 0 },
    { 0x10F, "localloc", O_NONE, FLOW_NONE, 0 }, { 0x111, "endfilter", O_NONE, FLOW_RET, 0 },
    { 0x112, "unaligned.", O_U1, FLOW_NONE, 0 }, { 0x113, "volatile.", O_NONE, FLOW_NONE, 0 },
    { 0x114, "tail.", O_NONE, FLOW_NONE, 0 }, { 0x115, "initobj", O_TYPE, FLOW_NONE, VACC_READ },
    { 0x116, "constrained.", O_TYPE, FLOW_NONE, VACC_READ }, { 0x117, "cpblk", O_NONE, FLOW_NONE, 0 },
    { 0x118, "initblk", O_NONE, FLOW_NONE, 0 }, { 0x119, "no.", O_U1, FLOW_NONE, 0 },
    { 0x11A, "rethrow", O_NONE, FLOW_TRAP, 0 }, { 0x11C, "sizeof", O_TYPE, FLOW_NONE, VACC_READ },
    { 0x11D, "refanytype", O_NONE, FLOW_NONE, 0 }, { 0x11E, "readonly.", O_NONE, FLOW_NONE, 0 },
};

constexpr u32 OP_SPACE = 0x120;

const CilOp* op_info(u16 id) {
    static const CilOp* table[OP_SPACE];
    static const bool init = [] {
        for (const CilOp& o : OPS) table[o.code] = &o;
        return true;
    }();
    (void)init;
    return id < OP_SPACE ? table[id] : nullptr;
}

u32 operand_size(u8 k) {
    switch (k) {
        case O_SVAR: case O_SARG: case O_I1: case O_BR1: case O_U1: return 1;
        case O_VAR: case O_ARG: return 2;
        case O_I8: case O_R8: return 8;
        case O_NONE: return 0;
        default: return 4;
    }
}

u32 rd32(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }

const CliModule* module_of(const IsaCtx* c) { return c->img ? cli_module_of(c->img) : nullptr; }

// Rva of the characters of a #US entry (ldstr token), RVA_NONE.
Rva us_rva(const CliModule* m, u32 tok, u32* units) {
    *units = 0;
    if (!m || m->us_rva == RVA_NONE || (tok >> 24) != 0x70) return RVA_NONE;
    const u32 off = tok & 0xFFFFFF;
    const u8* p;
    if (!cli_us(&m->meta, off, &p, units)) return RVA_NONE;
    return m->us_rva + (u32)(p - m->meta.us.p);
}

bool cil_decode(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) {
    if (!avail) return false;
    u16 id = p[0];
    u32 n = 1;
    if (p[0] == 0xFE) {
        if (avail < 2) return false;
        id = (u16)(0x100 | p[1]);
        n = 2;
    }
    const CilOp* op = op_info(id);
    if (!op) return false;
    const u32 os = operand_size(op->operand);
    if (avail < n + os) return false;
    const u8* q = p + n;
    out->op = id;
    out->len = n + os;
    out->flow = op->flow;
    out->nops = 0;
    switch (op->operand) {
        case O_SVAR: case O_SARG: case O_U1: out->ops[0] = q[0]; out->nops = 1; break;
        case O_I1: out->ops[0] = (u32)(i32)(i8)q[0]; out->nops = 1; break;
        case O_VAR: case O_ARG: out->ops[0] = (u32)q[0] | (u32)q[1] << 8; out->nops = 1; break;
        case O_I8: case O_R8: out->ops[0] = rd32(q); out->ops[1] = rd32(q + 4); out->nops = 2; break;
        case O_BR1: case O_BR4: {
            const i32 delta = op->operand == O_BR1 ? (i32)(i8)q[0] : (i32)rd32(q);
            out->ops[0] = (u32)delta;
            out->nops = 1;
            const i64 tgt = (i64)rva + out->len + delta;
            const bool in_bounds = c->func != RVA_NONE && c->func_size
                ? (tgt >= (i64)c->func && tgt < (i64)c->func + c->func_size)
                : (c->img && tgt >= 0 && tgt < (i64)c->img->mem_size);
            out->target = in_bounds ? (Rva)tgt : RVA_NONE;
            break;
        }
        case O_SWITCH: {
            const u32 count = rd32(q);
            if (count > (avail - n - 4) / 4) return false;
            out->ops[0] = count;
            out->nops = 1;
            out->len = n + 4 + count * 4;
            out->flags = VMI_SWITCH;
            break;
        }
        case O_NONE: break;
        default: out->ops[0] = rd32(q); out->nops = 1; break;
    }
    const CliModule* m = module_of(c);
    if (!m) return true;
    const u32 tok = out->ops[0];
    switch (op->operand) {
        case O_METHOD: {
            const Rva a = cli_token_addr(m, tok);
            if (op->flow == FLOW_CALL || op->flow == FLOW_JMP) {
                out->target = a;
                if (a != RVA_NONE && m->mod->extern_rva != RVA_NONE && a - m->mod->extern_rva < m->mod->extern_size)
                    out->flags |= VMI_CALL_IMPORT;
            } else {
                out->ref = a;
                out->ref_kind = op->access;
            }
            break;
        }
        case O_FIELD: case O_TYPE: case O_TOK:
            out->ref = cli_token_addr(m, tok);
            out->ref_kind = op->access;
            break;
        case O_STRING: {
            u32 units;
            out->ref = us_rva(m, tok, &units);
            out->ref_kind = VACC_READ;
            break;
        }
        default: break;
    }
    return true;
}

u32 cil_targets(const IsaCtx* c, const VmInsn* in, Rva* out, u32 cap) {
    if (in->op != 0x45 || in->rva >= c->img->mem_size) return 0;
    const u8* p = c->img->mem + in->rva;
    const u32 count = in->ops[0];
    if ((u64)in->len < 5 + (u64)count * 4 || in->len > c->img->mem_size - in->rva) return 0;
    const Rva base = in->rva + in->len;
    u32 n = 0;
    auto valid_tgt = [&](i64 t) {
        return c->func != RVA_NONE && c->func_size
            ? (t >= (i64)c->func && t < (i64)c->func + c->func_size)
            : (t >= 0 && t < (i64)c->img->mem_size);
    };
    for (u32 k = 0; k < count; ++k) {
        const i64 t = (i64)base + (i32)rd32(p + 5 + k * 4);
        if (!valid_tgt(t)) continue;
        if (n < cap) out[n] = (Rva)t;
        ++n;
    }
    if (valid_tgt(base)) {
        if (n < cap) out[n] = base;                 // fall-through = default
        ++n;
    }
    return n;
}

const char* cil_op_name(u16 op) {
    const CilOp* o = op_info(op);
    return o ? o->name : nullptr;
}

// ---- formatter ----

void put_text(VmTokBuf* t, u8 kind, const CliOut& o) { if (o.n) vt_text(t, kind, o.buf, o.n); }

// Owner + name of a method / field token as an address token when it has one in the image, else as text.
void member_name(VmTokBuf* t, const CliModule* m, u32 tok, Rva addr, const CliGenCtx* g) {
    const CliMeta* md = &m->meta;
    char buf[512];
    CliOut o = cli_out(buf, sizeof(buf));
    const u8 table = cli_tok_table(tok);
    const u32 rid = cli_tok_rid(tok);
    if (table == CLT_MEMBERREF) {
        const u32 parent = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(md, CLT_MEMBERREF, rid, 0));
        const u32 local = m->memberref_local[rid - 1];
        if (local && cli_tok_table(parent) != CLT_TYPESPEC) { member_name(t, m, local, addr, g); return; }
        // Import slot ("[asm]Ns.T::Name"); instantiated owners are printed in the code's generic context instead.
        if (!local && addr != RVA_NONE && cli_tok_table(parent) != CLT_TYPESPEC) { vt_addr(t, addr); return; }
        if (cli_tok_table(parent) == CLT_MODULEREF) cli_putf(&o, "[.module %s]", cli_string(md, cli_cell(md, CLT_MODULEREF, cli_tok_rid(parent), 0)));
        else cli_type_tok(&o, md, parent, g);     // TypeSpec parents use the code's generic context
        cli_put(&o, "::");
        cli_put(&o, cli_string(md, cli_cell(md, CLT_MEMBERREF, rid, 1)));
        put_text(t, VT_NAME, o);
        return;
    }
    const bool pinvoke = table == CLT_METHODDEF && m->method_ref[rid - 1] != VM_NONE;
    if (addr != RVA_NONE && !pinvoke) { vt_addr(t, addr); return; }
    const u32 owner = table == CLT_METHODDEF ? m->method_type[rid - 1] : table == CLT_FIELD ? m->field_type[rid - 1] : 0;
    if (owner) { cli_type_tok(&o, md, cli_tok(CLT_TYPEDEF, owner), nullptr); cli_put(&o, "::"); }
    cli_put(&o, cli_string(md, cli_cell(md, table == CLT_METHODDEF ? CLT_METHODDEF : CLT_FIELD, rid, table == CLT_METHODDEF ? 3 : 1)));
    put_text(t, VT_NAME, o);
}

// Signature blob of a method-ish token (MethodDef / MemberRef), 0.
u32 sig_of(const CliMeta* md, u32 tok) {
    if (cli_tok_table(tok) == CLT_METHODDEF) return cli_cell(md, CLT_METHODDEF, cli_tok_rid(tok), 4);
    if (cli_tok_table(tok) == CLT_MEMBERREF) return cli_cell(md, CLT_MEMBERREF, cli_tok_rid(tok), 2);
    if (cli_tok_table(tok) == CLT_FIELD) return cli_cell(md, CLT_FIELD, cli_tok_rid(tok), 2);
    return 0;
}

void format_method(VmTokBuf* t, const CliModule* m, u32 tok, const CliGenCtx* g) {
    const CliMeta* md = &m->meta;
    u32 inst_blob = 0;
    if (cli_tok_table(tok) == CLT_METHODSPEC && cli_tok_valid(md, tok)) {
        inst_blob = cli_cell(md, CLT_METHODSPEC, cli_tok_rid(tok), 1);
        tok = cli_coded_token(CLC_METHODDEFORREF, cli_cell(md, CLT_METHODSPEC, cli_tok_rid(tok), 0));
    }
    if (!cli_tok_valid(md, tok) || (cli_tok_table(tok) != CLT_METHODDEF && cli_tok_table(tok) != CLT_MEMBERREF)) {
        vt_put(t, VT_NUM, "0x%08X", tok);
        return;
    }
    char buf[640];
    const u8* sp;
    u32 sn;
    CliMethodSig s;
    const bool sig_ok = cli_blob(md, sig_of(md, tok), &sp, &sn) && cli_method_sig(sp, sn, &s);
    if (sig_ok) {
        CliOut o = cli_out(buf, sizeof(buf));
        cli_sig_prefix(&o, md, &s, nullptr);
        put_text(t, VT_TEXT, o);
    }
    member_name(t, m, tok, cli_token_addr(m, tok), g);
    if (inst_blob) {
        CliOut o = cli_out(buf, sizeof(buf));
        cli_sig_blob(&o, md, inst_blob, nullptr, g);
        put_text(t, VT_TEXT, o);
    }
    if (sig_ok) {
        CliOut o = cli_out(buf, sizeof(buf));
        cli_sig_params(&o, md, &s, nullptr);
        put_text(t, VT_TEXT, o);
    }
}

void format_field(VmTokBuf* t, const CliModule* m, u32 tok, const CliGenCtx* g) {
    const CliMeta* md = &m->meta;
    if (!cli_tok_valid(md, tok) || (cli_tok_table(tok) != CLT_FIELD && cli_tok_table(tok) != CLT_MEMBERREF)) {
        vt_put(t, VT_NUM, "0x%08X", tok);
        return;
    }
    const u8* p;
    u32 n;
    char buf[512];
    if (cli_blob(md, sig_of(md, tok), &p, &n) && n > 1 && p[0] == CLI_CC_FIELD) {
        CliOut o = cli_out(buf, sizeof(buf));
        const u8* q = p + 1;
        cli_sig_type(&o, md, &q, p + n, nullptr);
        cli_put(&o, " ");
        put_text(t, VT_TEXT, o);
    }
    member_name(t, m, tok, cli_token_addr(m, tok), g);
}

void format_type(VmTokBuf* t, const CliModule* m, u32 tok, const CliGenCtx* g) {
    const u8 table = cli_tok_table(tok);
    const Rva a = cli_token_addr(m, tok);
    if ((table == CLT_TYPEDEF || table == CLT_TYPEREF) && a != RVA_NONE) { vt_addr(t, a); return; }
    char buf[512];
    CliOut o = cli_out(buf, sizeof(buf));
    cli_type_tok(&o, &m->meta, tok, g);
    put_text(t, VT_NAME, o);
}

void put_double(VmTokBuf* t, double v) {
    char b[48];
    snprintf(b, sizeof(b), "%.15g", v);
    if (strtod(b, nullptr) != v) snprintf(b, sizeof(b), "%.17g", v);
    vt_put(t, VT_NUM, "%s", b);
}

u32 cil_format(const IsaCtx* c, const VmInsn* in, VmTokBuf* t) {
    const CilOp* op = op_info(in->op);
    if (!op) { vt_put(t, VT_MNEMONIC, "db"); return t->count; }
    vt_put(t, VT_MNEMONIC, "%s", op->name);
    const CliModule* m = module_of(c);
    const u32 v = in->ops[0];
    const u32 rid = m && c->mod && c->method < c->mod->method_count ? m->vm_method_rid[c->method] : 0;
    CliGenCtx g = { 0, rid };
    if (m && rid) cli_gen_ctx(m, rid, &g.type_rid);
    switch (op->operand) {
        case O_NONE: break;
        case O_SVAR: case O_VAR: {
            const char* name = m && rid ? cli_local_name(m, rid, v, in->rva - c->func) : nullptr;
            if (name) vt_put(t, VT_REG, "%s", name);
            else vt_put(t, VT_REG, "V_%u", v);
            break;
        }
        case O_SARG: case O_ARG: {
            const char* name = nullptr;
            if (m && rid) {
                const bool inst = c->mod->methods[c->method].flags & 0x10 ? false : true;     // not static
                if (!inst) name = cli_param_name(&m->meta, rid, v + 1);
                else if (v) name = cli_param_name(&m->meta, rid, v);
                else name = "this";
            }
            if (name) vt_put(t, VT_REG, "%s", name);
            else vt_put(t, VT_NUM, "%u", v);
            break;
        }
        case O_I1: case O_I4: vt_put(t, VT_NUM, "%d", (i32)v); break;
        case O_U1: vt_put(t, VT_NUM, "%u", v); break;
        case O_I8: vt_put(t, VT_NUM, "%lld", (long long)((u64)in->ops[1] << 32 | v)); break;
        case O_R4: { f32 f; memcpy(&f, &v, 4); put_double(t, f); break; }
        case O_R8: { const u64 b = (u64)in->ops[1] << 32 | v; double d; memcpy(&d, &b, 8); put_double(t, d); break; }
        case O_BR1: case O_BR4: vt_addr(t, in->target); break;
        case O_SWITCH: {
            Rva targets[64];
            const u32 n = cil_targets(c, in, targets, ARRAY_COUNT(targets));
            vt_put(t, VT_TEXT, "(");
            for (u32 k = 0; k + 1 < n && k + 1 < ARRAY_COUNT(targets); ++k) {
                if (k) vt_put(t, VT_TEXT, ", ");
                if (t->count + 3 >= ARRAY_COUNT(t->toks)) { vt_put(t, VT_TEXT, "..."); break; }
                vt_addr(t, targets[k]);
            }
            if (n > ARRAY_COUNT(targets)) vt_put(t, VT_TEXT, ", ...");
            vt_put(t, VT_TEXT, ")");
            break;
        }
        case O_STRING: {
            u32 units;
            const Rva r = us_rva(m, v, &units);
            if (r == RVA_NONE || units * 2ull > c->img->mem_size - r) { vt_put(t, VT_NUM, "0x%08X", v); break; }
            char buf[640];
            CliOut o = cli_out(buf, sizeof(buf));
            cli_put_utf16(&o, c->img->mem + r, units, 160);
            put_text(t, VT_STRING, o);
            break;
        }
        case O_METHOD:
            if (m) format_method(t, m, v, &g);
            else vt_put(t, VT_NUM, "0x%08X", v);
            break;
        case O_FIELD:
            if (m) format_field(t, m, v, &g);
            else vt_put(t, VT_NUM, "0x%08X", v);
            break;
        case O_TYPE:
            if (m) format_type(t, m, v, &g);
            else vt_put(t, VT_NUM, "0x%08X", v);
            break;
        case O_TOK: {
            if (!m) { vt_put(t, VT_NUM, "0x%08X", v); break; }
            const u8 table = cli_tok_table(v);
            bool field = table == CLT_FIELD;
            if (table == CLT_MEMBERREF) {
                const u8* p;
                u32 n;
                field = cli_blob(&m->meta, sig_of(&m->meta, v), &p, &n) && n && p[0] == CLI_CC_FIELD;
            }
            if (field) { vt_put(t, VT_TEXT, "field "); format_field(t, m, v, &g); }
            else if (table == CLT_METHODDEF || table == CLT_MEMBERREF || table == CLT_METHODSPEC) { vt_put(t, VT_TEXT, "method "); format_method(t, m, v, &g); }
            else format_type(t, m, v, &g);
            break;
        }
        case O_SIG: {
            if (!m) { vt_put(t, VT_NUM, "0x%08X", v); break; }
            const u8* p;
            u32 n;
            CliMethodSig s;
            char buf[512];
            CliOut o = cli_out(buf, sizeof(buf));
            if (cli_tok_table(v) == CLT_STANDALONESIG && cli_blob(&m->meta, cli_cell(&m->meta, CLT_STANDALONESIG, cli_tok_rid(v), 0), &p, &n) &&
                cli_method_sig(p, n, &s)) {
                cli_sig_prefix(&o, &m->meta, &s, &g);
                if (o.n && buf[o.n - 1] == ' ') buf[--o.n] = 0;
                cli_sig_params(&o, &m->meta, &s, &g);
            } else {
                cli_putf(&o, "0x%08X", v);
            }
            put_text(t, VT_TEXT, o);
            break;
        }
    }
    return t->count;
}

const IsaDesc s_cil = { ISA_CIL, "CIL", 10, cil_decode, cil_format, cil_targets, cil_op_name, nullptr, nullptr };
ISA_REGISTER(s_cil);

}  // namespace
