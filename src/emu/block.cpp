// Decoded-block cache: decode a basic block once with Zydis into EmuInsn records, keyed by its start address; drop the
// blocks of a page when code there is written (self-modifying code, unpackers) or loses execute permission.
#include "arch/x86.h"
#include "emu/emu_ops.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 MAX_BLOCK_INSNS = 64;

u32 op_invalid(Emu* e, const EmuInsn*) { return emu_raise(e, EMU_EXC_UD); }

u32 op_unimplemented(Emu* e, const EmuInsn* in) {
    if (e->ud_on_unimplemented) return emu_raise(e, EMU_EXC_UD);
    emu_stop_set(e, EMU_STOP_UNIMPLEMENTED, "unimplemented instruction %s at 0x%llX", emu_mnemonic_name(in->mnemonic),
                 (unsigned long long)in->va);
    e->stop.mnemonic = in->mnemonic;
    return EMU_EX_STOP_HERE;
}

// GPR operand: kind / number / size from a Zydis register; false for other classes.
bool gpr_of(ZydisRegister r, u8* kind, u8* idx, u8* size) {
    *kind = EMU_OPK_GPR;
    if (r >= ZYDIS_REGISTER_AL && r <= ZYDIS_REGISTER_BL) { *idx = (u8)(r - ZYDIS_REGISTER_AL); *size = 1; return true; }
    if (r >= ZYDIS_REGISTER_AH && r <= ZYDIS_REGISTER_BH) {
        *kind = EMU_OPK_GPR8H;
        *idx = (u8)(r - ZYDIS_REGISTER_AH);
        *size = 1;
        return true;
    }
    if (r >= ZYDIS_REGISTER_SPL && r <= ZYDIS_REGISTER_DIL) { *idx = (u8)(4 + r - ZYDIS_REGISTER_SPL); *size = 1; return true; }
    if (r >= ZYDIS_REGISTER_R8B && r <= ZYDIS_REGISTER_R15B) { *idx = (u8)(8 + r - ZYDIS_REGISTER_R8B); *size = 1; return true; }
    if (r >= ZYDIS_REGISTER_AX && r <= ZYDIS_REGISTER_R15W) { *idx = (u8)(r - ZYDIS_REGISTER_AX); *size = 2; return true; }
    if (r >= ZYDIS_REGISTER_EAX && r <= ZYDIS_REGISTER_R15D) { *idx = (u8)(r - ZYDIS_REGISTER_EAX); *size = 4; return true; }
    if (r >= ZYDIS_REGISTER_RAX && r <= ZYDIS_REGISTER_R15) { *idx = (u8)(r - ZYDIS_REGISTER_RAX); *size = 8; return true; }
    return false;
}

u8 addr_reg(ZydisRegister r) {
    u8 kind, idx, size;
    if (r == ZYDIS_REGISTER_NONE || !gpr_of(r, &kind, &idx, &size) || kind != EMU_OPK_GPR) return EMU_NOREG;
    return idx;
}

// Vector register number (0..31) and width of an xmm / ymm / zmm register, or false.
bool vec_of(ZydisRegister r, u8* idx, u8* size) {
    if (r >= ZYDIS_REGISTER_XMM0 && r <= ZYDIS_REGISTER_XMM31) { *idx = (u8)(r - ZYDIS_REGISTER_XMM0); *size = 16; return true; }
    if (r >= ZYDIS_REGISTER_YMM0 && r <= ZYDIS_REGISTER_YMM31) { *idx = (u8)(r - ZYDIS_REGISTER_YMM0); *size = 32; return true; }
    if (r >= ZYDIS_REGISTER_ZMM0 && r <= ZYDIS_REGISTER_ZMM31) { *idx = (u8)(r - ZYDIS_REGISTER_ZMM0); *size = 64; return true; }
    return false;
}

// The EVEX {k} decoration operand (not copied into op[]: EmuInsn.evex holds it).
bool is_mask_decoration(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand& z) {
    return zi->encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX && z.encoding == ZYDIS_OPERAND_ENCODING_MASK &&
           z.type == ZYDIS_OPERAND_TYPE_REGISTER;
}

bool has_bcst(const ZydisDecodedInstruction* zi) {
    return zi->encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX && !zi->avx.broadcast.is_static &&
           zi->avx.broadcast.mode != ZYDIS_BROADCAST_MODE_INVALID;
}

// Encoding, vector length and EVEX decorations.
void fill_vector_info(EmuInsn* in, const ZydisDecodedInstruction* zi) {
    switch (zi->encoding) {
        case ZYDIS_INSTRUCTION_ENCODING_LEGACY: in->enc = EMU_ENC_LEGACY; break;
        case ZYDIS_INSTRUCTION_ENCODING_VEX: in->enc = EMU_ENC_VEX; break;
        case ZYDIS_INSTRUCTION_ENCODING_EVEX: in->enc = EMU_ENC_EVEX; break;
        default: in->enc = EMU_ENC_OTHER; break;
    }
    const u32 vl = zi->avx.vector_length;
    in->vl = vl == 512 ? 4 : vl == 256 ? 2 : 1;
    if (in->enc != EMU_ENC_EVEX) return;
    u8 ev = 0;
    if (zi->avx.mask.reg >= ZYDIS_REGISTER_K0 && zi->avx.mask.reg <= ZYDIS_REGISTER_K7)
        ev |= (u8)(zi->avx.mask.reg - ZYDIS_REGISTER_K0);
    if (zi->avx.mask.mode == ZYDIS_MASK_MODE_ZEROING || zi->avx.mask.mode == ZYDIS_MASK_MODE_CONTROL_ZEROING)
        ev |= EMU_EVEX_ZERO;
    switch (zi->avx.rounding.mode) {
        case ZYDIS_ROUNDING_MODE_RN: ev |= EMU_EVEX_RC | EMU_EVEX_SAE | (0 << EMU_EVEX_RC_SHIFT); break;
        case ZYDIS_ROUNDING_MODE_RD: ev |= EMU_EVEX_RC | EMU_EVEX_SAE | (1 << EMU_EVEX_RC_SHIFT); break;
        case ZYDIS_ROUNDING_MODE_RU: ev |= EMU_EVEX_RC | EMU_EVEX_SAE | (2 << EMU_EVEX_RC_SHIFT); break;
        case ZYDIS_ROUNDING_MODE_RZ: ev |= EMU_EVEX_RC | EMU_EVEX_SAE | (3 << EMU_EVEX_RC_SHIFT); break;
        default: break;
    }
    if (zi->avx.has_sae) ev |= EMU_EVEX_SAE;
    in->evex = ev;
}

// Fills the visible operands. False when an operand can't be represented (then the instruction is unimplemented).
bool fill_ops(EmuInsn* in, const ZydisDecodedInstruction* zi, const ZydisDecodedOperand* zo) {
    fill_vector_info(in, zi);
    in->opcount = 0;
    const u64 next = in->va + in->len;
    const bool bcst = has_bcst(zi);
    for (u32 zidx = 0; zidx < zi->operand_count_visible; ++zidx) {
        const ZydisDecodedOperand& z = zo[zidx];
        if (is_mask_decoration(zi, z)) continue;
        if (in->opcount >= 4) return false;
        EmuOp& o = in->op[in->opcount++];
        o = {};
        o.base = o.index = EMU_NOREG;
        o.seg = EMU_NOSEG;
        o.size = (u8)(z.size / 8 > 255 ? 255 : z.size / 8);
        switch (z.type) {
            case ZYDIS_OPERAND_TYPE_REGISTER: {
                const ZydisRegister r = z.reg.value;
                u8 kind, idx, size;
                if (gpr_of(r, &kind, &idx, &size)) {
                    o.kind = kind;
                    o.reg = idx;
                    o.size = size;
                } else if (vec_of(r, &idx, &size)) {
                    o.kind = EMU_OPK_XMM;
                    o.reg = idx;
                    o.size = size;
                } else if (r >= ZYDIS_REGISTER_K0 && r <= ZYDIS_REGISTER_K7) {
                    o.kind = EMU_OPK_KMASK;
                    o.reg = (u8)(r - ZYDIS_REGISTER_K0);
                    o.size = 8;
                } else if (r >= ZYDIS_REGISTER_MM0 && r <= ZYDIS_REGISTER_MM7) {
                    o.kind = EMU_OPK_MMX;
                    o.reg = (u8)(r - ZYDIS_REGISTER_MM0);
                    o.size = 8;
                } else if (r >= ZYDIS_REGISTER_ES && r <= ZYDIS_REGISTER_GS) {
                    o.kind = EMU_OPK_SEG;
                    o.reg = (u8)(r - ZYDIS_REGISTER_ES);
                    o.size = 2;
                } else {
                    o.kind = EMU_OPK_OTHER;
                    o.val = r;
                }
                break;
            }
            case ZYDIS_OPERAND_TYPE_MEMORY: {
                o.kind = EMU_OPK_MEM;
                if (z.mem.type == ZYDIS_MEMOP_TYPE_MIB) return false;
                const bool vsib = z.mem.type == ZYDIS_MEMOP_TYPE_VSIB;
                if (z.mem.type == ZYDIS_MEMOP_TYPE_AGEN) o.flags |= EMU_OPF_AGEN;
                if ((z.actions & ZYDIS_OPERAND_ACTION_MASK_READ) && (z.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE))
                    o.flags |= EMU_OPF_RMW;
                if (zi->address_width == 32) o.flags |= EMU_OPF_ADDR32;
                i64 disp = z.mem.disp.has_displacement ? z.mem.disp.value : 0;
                if (z.mem.base == ZYDIS_REGISTER_RIP || z.mem.base == ZYDIS_REGISTER_EIP) {
                    disp += (i64)next;
                    if (o.flags & EMU_OPF_ADDR32) disp = (u32)disp;
                    o.flags |= EMU_OPF_RIPREL;
                } else {
                    o.base = addr_reg(z.mem.base);
                    if (z.mem.base != ZYDIS_REGISTER_NONE && o.base == EMU_NOREG) return false;
                }
                if (vsib) {
                    u8 vsize;
                    if (!vec_of(z.mem.index, &o.index, &vsize)) return false;
                    o.flags |= EMU_OPF_VSIB;
                    o.scale = z.mem.scale ? z.mem.scale : 1;
                    o.size = (u8)(z.element_size / 8);
                } else if (z.mem.index != ZYDIS_REGISTER_NONE) {
                    o.index = addr_reg(z.mem.index);
                    if (o.index == EMU_NOREG) return false;
                    o.scale = z.mem.scale ? z.mem.scale : 1;
                }
                if (bcst && !vsib) {
                    o.flags |= EMU_OPF_BCST;
                    o.size = (u8)(z.element_size / 8);
                }
                o.val = disp;
                if (!(o.flags & EMU_OPF_AGEN)) {
                    if (z.mem.segment == ZYDIS_REGISTER_FS) o.seg = EMU_FS;
                    else if (z.mem.segment == ZYDIS_REGISTER_GS) o.seg = EMU_GS;
                }
                break;
            }
            case ZYDIS_OPERAND_TYPE_IMMEDIATE:
                o.kind = EMU_OPK_IMM;
                if (z.imm.is_relative) {
                    o.val = (i64)(next + (u64)z.imm.value.s);
                    o.size = 8;
                } else {
                    o.val = (i64)z.imm.value.u;
                    if (z.imm.is_signed) {
                        o.flags |= EMU_OPF_IMM_SIGNED;
                        if (o.size < zi->operand_width / 8) o.size = (u8)(zi->operand_width / 8);
                    }
                }
                break;
            default:
                o.kind = EMU_OPK_OTHER;
                break;
        }
    }
    return true;
}

bool writes_rip(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand* zo) {
    for (u32 i = 0; i < zi->operand_count; ++i)
        if (zo[i].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            (zo[i].reg.value == ZYDIS_REGISTER_RIP || zo[i].reg.value == ZYDIS_REGISTER_EIP) &&
            (zo[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE))
            return true;
    switch (zi->mnemonic) {
        case ZYDIS_MNEMONIC_SYSCALL: case ZYDIS_MNEMONIC_SYSENTER: case ZYDIS_MNEMONIC_INT: case ZYDIS_MNEMONIC_INT1:
        case ZYDIS_MNEMONIC_INT3: case ZYDIS_MNEMONIC_INTO: case ZYDIS_MNEMONIC_HLT: case ZYDIS_MNEMONIC_UD0:
        case ZYDIS_MNEMONIC_UD1: case ZYDIS_MNEMONIC_UD2: case ZYDIS_MNEMONIC_IRETQ: case ZYDIS_MNEMONIC_IRETD:
        case ZYDIS_MNEMONIC_IRET: case ZYDIS_MNEMONIC_SYSRET: case ZYDIS_MNEMONIC_SYSEXIT:
            return true;
        default:
            return false;
    }
}

// The handler row of a decoded instruction (operands already filled), or null when unimplemented.
const EmuOpRow* select_row(const EmuInsn* in, const ZydisDecodedInstruction* zi, const ZydisDecodedOperand* zo) {
    const EmuOpRow* row = emu_ops_lookup(zi, zo);
    if (row && !row->match)         // catch-all rows never see register classes they don't model
        for (u32 i = 0; i < in->opcount; ++i)
            if (in->op[i].kind == EMU_OPK_OTHER || in->op[i].kind == EMU_OPK_MMX) return nullptr;
    return row;
}

bool hooked(const Emu* e, u64 va) {
    for (u32 i = 0; i < e->code_hooks.count; ++i)
        if (va >= e->code_hooks.data[i].lo && va < e->code_hooks.data[i].hi) return true;
    return false;
}

void page_link(EmuBlockCache* bc, u32 id, u32 slot, u64 pn) {
    u32 head = 0;
    hm_get(&bc->by_page, pn, &head);
    bc->blocks.data[id].page_next[slot] = head;
    hm_put(&bc->by_page, pn, id * 2 + slot + 1);
}

}  // namespace

void emu_blocks_flush(Emu* e) {
    EmuBlockCache* bc = &e->bc;
    arena_reset(&bc->arena);
    bc->blocks.count = 0;
    hm_clear(&bc->by_va);
    hm_clear(&bc->by_page);
    bc->flush_pending = false;
    for (u32 i = 0; i < EMU_JC_SIZE; ++i) bc->jc[i].va = EMU_NO_ADDR;
    ++bc->flushes;
    e->attention = 1;
}

void emu_blocks_invalidate_page(Emu* e, u64 page_va) {
    EmuBlockCache* bc = &e->bc;
    const u64 pn = page_va >> 12;
    u32 link = 0;
    if (!hm_get(&bc->by_page, pn, &link)) return;
    while (link) {
        const u32 id = (link - 1) / 2, slot = (link - 1) & 1;
        EmuBlock* b = &bc->blocks.data[id];
        link = b->page_next[slot];
        if (b->dead) continue;
        b->dead = 1;
        u32 cur;
        if (hm_get(&bc->by_va, b->va, &cur) && cur == id) hm_remove(&bc->by_va, b->va);
        ++bc->invalidated;
    }
    hm_remove(&bc->by_page, pn);
    e->attention = 1;
}

const EmuInsn* emu_block_insns(const Emu*, const EmuBlock* b) { return b->insns; }

const EmuBlock* emu_block_get(Emu* e, u64 va) {
    EmuBlockCache* bc = &e->bc;
    if (bc->flush_pending) emu_blocks_flush(e);
    EmuJcEntry* j = &bc->jc[(va ^ (va >> 12)) & (EMU_JC_SIZE - 1)];
    if (j->va == va && !bc->blocks.data[j->id].dead) return &bc->blocks.data[j->id];
    u32 id;
    if (hm_get(&bc->by_va, va, &id)) {
        j->va = va;
        j->id = id;
        return &bc->blocks.data[id];
    }

    ZydisDecoder dec;
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    EmuInsn tmp[MAX_BLOCK_INSNS];
    u32 n = 0;
    u64 cur = va;
    const u64 page = va >> 12;
    while (n < MAX_BLOCK_INSNS && (cur >> 12) == page) {
        u8 bytes[ZYDIS_MAX_INSTRUCTION_LENGTH];
        const u32 avail = emu_mem_fetch(&e->mem, cur, bytes, sizeof(bytes));
        if (!avail) {
            if (n) break;               // the next block starts here and reports the fault
            e->cpu.rip = va;
            emu_fault_mem(e);
            return nullptr;
        }
        ZydisDecodedInstruction zi;
        ZydisDecodedOperand zo[ZYDIS_MAX_OPERAND_COUNT];
        const ZyanStatus st = ZydisDecoderDecodeFull(&dec, bytes, avail, &zi, zo);
        EmuInsn* in = &tmp[n];
        memset(in, 0, sizeof(*in));
        in->va = cur;
        if (!ZYAN_SUCCESS(st)) {
            if (st == ZYDIS_STATUS_NO_MORE_DATA && avail < sizeof(bytes)) {
                if (n) break;
                u8 b;
                emu_mem_fetch(&e->mem, cur + avail, &b, 1);     // sets the fault of the next page
                e->cpu.rip = va;
                emu_fault_mem(e);
                return nullptr;
            }
            in->fn = op_invalid;
            in->len = 1;
            in->flags = EMU_IF_ENDS_BLOCK;
            ++n;
            break;
        }
        in->len = zi.length;
        in->mnemonic = (u16)zi.mnemonic;
        in->osize = zi.operand_width / 8;
        in->asize = zi.address_width / 8;
        if (zi.attributes & ZYDIS_ATTRIB_HAS_LOCK) in->prefix |= EMU_PFX_LOCK;
        if (zi.attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE)) in->prefix |= EMU_PFX_REP;
        if (zi.attributes & ZYDIS_ATTRIB_HAS_REPNE) in->prefix |= EMU_PFX_REPNE;
        in->seg = (zi.attributes & ZYDIS_ATTRIB_HAS_SEGMENT_FS) ? EMU_FS
                : (zi.attributes & ZYDIS_ATTRIB_HAS_SEGMENT_GS) ? EMU_GS : EMU_NOSEG;
        const bool ops_ok = fill_ops(in, &zi, zo);
        const EmuOpRow* row = ops_ok ? select_row(in, &zi, zo) : nullptr;
        if (!emu_isa_allowed(e, &zi)) {
            in->fn = op_invalid;            // the model doesn't report the feature (or the OS didn't enable its state)
        } else if (row) {
            in->fn = row->fn;
            in->aux = row->aux;
            if (row->setup) row->setup(in, &zi, zo);
            if (!row->match && !e->no_fast_paths)
                if (const EmuOpFn f = emu_fast_pick(in)) in->fn = f;      // ops_fast.cpp: fixed-form handlers
        } else {
            in->fn = op_unimplemented;
        }
        if (hooked(e, cur)) in->flags |= EMU_IF_HOOK;
        ++n;
        cur += in->len;
        if (!row || in->fn == op_invalid || writes_rip(&zi, zo)) {
            in->flags |= EMU_IF_ENDS_BLOCK;
            break;
        }
    }

    EmuInsn* store = (EmuInsn*)arena_push(&bc->arena, n * sizeof(EmuInsn), 16);
    if (!store) {
        emu_blocks_flush(e);
        store = (EmuInsn*)arena_push(&bc->arena, n * sizeof(EmuInsn), 16);
        if (!store) {
            emu_stop_set(e, EMU_STOP_ERROR, "block cache: out of host memory");
            return nullptr;
        }
    }
    memcpy(store, tmp, n * sizeof(EmuInsn));
    EmuBlock* b = vec_push(&bc->blocks);
    if (!b || !hm_put(&bc->by_va, va, bc->blocks.count - 1)) {
        emu_stop_set(e, EMU_STOP_ERROR, "block cache: out of host memory");
        return nullptr;
    }
    id = bc->blocks.count - 1;
    b->va = va;
    b->end = cur;
    b->insns = store;
    b->count = (u16)n;
    for (u32 i = 0; i < n; ++i) b->hooks |= store[i].flags & EMU_IF_HOOK;
    page_link(bc, id, 0, va >> 12);
    emu_mem_mark_code(&e->mem, va);
    if (((cur - 1) >> 12) != (va >> 12)) {
        page_link(bc, id, 1, (cur - 1) >> 12);
        emu_mem_mark_code(&e->mem, cur - 1);
    }
    ++bc->decoded;
    j->va = va;
    j->id = id;
    return &bc->blocks.data[id];
}

bool emu_insn_info(const u8* code, u32 len, u64 va, EmuInsnInfo* out) {
    memset(out, 0, sizeof(*out));
    ZydisDecoder dec;
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisDecodedInstruction zi;
    ZydisDecodedOperand zo[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, code, len, &zi, zo))) return false;
    out->mnemonic = (u16)zi.mnemonic;
    out->len = zi.length;
    out->writes_rip = writes_rip(&zi, zo);
    out->vex = zi.encoding != ZYDIS_INSTRUCTION_ENCODING_LEGACY;
    out->isa_set = (u16)zi.meta.isa_set;
    EmuInsn tmp = {};
    tmp.va = va;
    tmp.len = zi.length;
    out->handled = fill_ops(&tmp, &zi, zo) && select_row(&tmp, &zi, zo) != nullptr;
    out->enc = tmp.enc;
    // gathers / scatters: the index element size is in the mnemonic (v[p]gather / v[p]scatter + d or q)
    u8 vsib_bytes = 4;
    if (const char* name = ZydisMnemonicGetString(zi.mnemonic)) {
        const char* g = strstr(name, "gather");
        const char* sc = strstr(name, "scatter");
        const char* t = g ? g + 6 : sc ? sc + 7 : nullptr;
        if (t && *t == 'q') vsib_bytes = 8;
    }
    const bool bcst = has_bcst(&zi);
    if (zi.cpu_flags) {
        out->flags_tested = zi.cpu_flags->tested;
        out->flags_modified = zi.cpu_flags->modified | zi.cpu_flags->set_0 | zi.cpu_flags->set_1;
        out->flags_undefined = zi.cpu_flags->undefined;
    }
    for (u32 i = 0; i < zi.operand_count && out->mem_count < 4; ++i) {
        const ZydisDecodedOperand& z = zo[i];
        if (z.type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
        EmuMemOpInfo& m = out->mem[out->mem_count++];
        m.riprel = z.mem.base == ZYDIS_REGISTER_RIP || z.mem.base == ZYDIS_REGISTER_EIP;
        m.base = m.riprel ? EMU_NOREG : addr_reg(z.mem.base);
        m.index = addr_reg(z.mem.index);
        m.scale = z.mem.index != ZYDIS_REGISTER_NONE ? (z.mem.scale ? z.mem.scale : 1) : 0;
        m.size = (u8)(z.size / 8 > 255 ? 255 : z.size / 8);
        if (z.mem.type == ZYDIS_MEMOP_TYPE_VSIB) {
            u8 vsize;
            m.vsib = vec_of(z.mem.index, &m.index, &vsize);
            m.vsib_bytes = vsib_bytes;
            m.size = (u8)(z.element_size / 8);
        } else if (bcst) {
            m.bcst = 1;
            m.size = (u8)(z.element_size / 8);
        }
        m.seg = z.mem.segment == ZYDIS_REGISTER_FS ? EMU_FS : z.mem.segment == ZYDIS_REGISTER_GS ? EMU_GS : EMU_NOSEG;
        if (z.mem.type != ZYDIS_MEMOP_TYPE_AGEN) {
            if (z.actions & ZYDIS_OPERAND_ACTION_MASK_READ) m.access |= EMU_ACC_READ;
            if (z.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) m.access |= EMU_ACC_WRITE;
        }
        m.addr32 = zi.address_width == 32;
        m.hidden = z.visibility != ZYDIS_OPERAND_VISIBILITY_EXPLICIT;
        m.disp = z.mem.disp.has_displacement ? z.mem.disp.value : 0;
        if (m.riprel) m.disp += (i64)(va + zi.length);
    }
    return true;
}

bool emu_format_insn(Emu* e, u64 va, char* buf, u32 cap) {
    u8 bytes[16];
    const u64 n = emu_mem_peek(&e->mem, va, bytes, sizeof(bytes));
    if (!n) {
        if (cap) buf[0] = 0;
        return false;
    }
    x86_format(ARCH_X64, bytes, (u32)n, va, buf, cap, nullptr, nullptr);
    return true;
}
