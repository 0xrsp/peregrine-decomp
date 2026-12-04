// The program's own entry function behind the runtime's startup code (DESIGN.md §6.5, "Program main"): main / wmain /
// WinMain / wWinMain / DllMain, found from how the startup code calls it, then named when nothing else named it.
//
// PE EXEs (MSVC CRT 2015+, older __tmainCRTStartup, MinGW): the entry stub tail-jumps (or calls) the CRT's common main
// function. In there, the main call is the one direct call that
//   - gets WinMain's arguments: hInstance = the image base (`lea rcx, [__ImageBase]` / `push 0x400000`), hPrevInstance
//     = 0 (x64: and r8 / r9 set); or main's: x64 ecx, rdx and r8 set since the previous call, x86 `add esp, 0Ch` after;
//   - and whose result is kept for exit: moved to a callee-saved register or a global (or straight into exit's argument).
// Narrow or wide: names of the CRT helpers that produced the arguments (imports with /MD, signature names of what they
// call with /MT, the __wgetmainargs call that fills an argv global in older CRTs), else for WinMain the command-line
// helper's code (byte or word reads); narrow when nothing says.
// PE DLLs (MSVC dllmain_dispatch, Windows OS __DllMainCRTStartup, MinGW): the entry stub (_DllMainCRTStartup) calls or
// tail-jumps the dispatch function, where DllMain is the single 3-argument stdcall/Win64 direct call immediately
// followed along a short conditional path (reason == 1 && !result) by a rollback call to the same target with reason 0.
// Fallback when the entry stub only initializes the PE security cookie on reason == 1 and tail-jumps/calls a single
// target (e.g. ucrtbase.dll): that target is DllMain.
// ELF: `_start` passes main as the first argument of __libc_start_main (rdi / the last push).
#include "analysis/internal.h"
#include "arch/zyd.h"
#include <string.h>

namespace {

struct EmDec {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand op[ZYDIS_MAX_OPERAND_COUNT];
};

struct EmScan {
    const Analysis* a;
    const Image* img;
    ZydisDecoder dec;
    bool x64;
};

bool decode(const EmScan* S, Rva rva, EmDec* d) {
    if (rva >= S->img->mem_size) return false;
    const u32 left = S->img->mem_size - rva;
    return ZYAN_SUCCESS(ZydisDecoderDecodeFull(&S->dec, S->img->mem + rva, left < 15 ? left : 15, &d->in, d->op));
}

ZydisRegister family(const EmScan* S, ZydisRegister r) {
    return r == ZYDIS_REGISTER_NONE ? r : ZydisRegisterGetLargestEnclosing(S->dec.machine_mode, r);
}

bool is_call_flow(u8 flow) { return flow == FLOW_CALL || flow == FLOW_CALL_IND || flow == FLOW_CALL_NORET; }

// Register written by an explicit first operand, else NONE.
ZydisRegister dst_reg(const EmScan* S, const EmDec& d) {
    if (!d.in.operand_count_visible || d.op[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return ZYDIS_REGISTER_NONE;
    if (!(d.op[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) return ZYDIS_REGISTER_NONE;
    return family(S, d.op[0].reg.value);
}

bool zeroes(const EmDec& d) {           // xor r, r / sub r, r / mov r, 0 / and r, 0
    if (d.in.operand_count_visible < 2) return false;
    const ZydisDecodedOperand& b = d.op[1];
    if ((d.in.mnemonic == ZYDIS_MNEMONIC_XOR || d.in.mnemonic == ZYDIS_MNEMONIC_SUB) && b.type == ZYDIS_OPERAND_TYPE_REGISTER)
        return b.reg.value == d.op[0].reg.value;
    return (d.in.mnemonic == ZYDIS_MNEMONIC_MOV || d.in.mnemonic == ZYDIS_MNEMONIC_AND) &&
           b.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && b.imm.value.u == 0;
}

// The image base as a value: `lea r, [rip - x]` to RVA 0, or an immediate equal to the base.
bool is_image_base(const EmScan* S, const Insn& in, const EmDec& d) {
    if (d.in.mnemonic == ZYDIS_MNEMONIC_LEA) return in.target == 0;
    for (u32 i = 0; i < d.in.operand_count_visible; ++i)
        if (d.op[i].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const u64 v = S->x64 ? d.op[i].imm.value.u : (u64)(u32)d.op[i].imm.value.u;
            return v == S->img->base;
        }
    return false;
}

bool callee_saved(const EmScan* S, ZydisRegister r) {
    switch (r) {
        case ZYDIS_REGISTER_RBX: case ZYDIS_REGISTER_RBP: case ZYDIS_REGISTER_RSI: case ZYDIS_REGISTER_RDI:
        case ZYDIS_REGISTER_R12: case ZYDIS_REGISTER_R13: case ZYDIS_REGISTER_R14: case ZYDIS_REGISTER_R15:
        case ZYDIS_REGISTER_EBX: case ZYDIS_REGISTER_EBP: case ZYDIS_REGISTER_ESI: case ZYDIS_REGISTER_EDI:
            return true;
        default: (void)S; return false;
    }
}

const Insn* insn_at(const Analysis* a, u32 i) { return i < a->insn_count ? &a->insns[i] : nullptr; }

// Name of what a call reaches: an import (through its slot or a j_ thunk) or a named function; null when unknown.
const char* call_target_name(const Analysis* a, const Insn& in) {
    if (in.target == RVA_NONE) return nullptr;
    if (const Symbol* s = program_symbol_at(a->prog, in.target))
        if (s->kind == SYM_IMPORT || s->kind == SYM_EXPORT || s->kind == SYM_FILE || s->kind == SYM_DEBUG) return s->display;
    const u32 f = an_func_at(a, in.target);
    if (f == NONE || !a->funcs[f].name) return nullptr;
    const char* n = a->funcs[f].name;
    return strncmp(n, "j_", 2) ? n : n + 2;
}

bool is_call_insn(const EmDec& d) { return d.in.meta.category == ZYDIS_CATEGORY_CALL; }

// The result of the call at `rva` is kept for exit(): the next instruction (after the x86 argument cleanup) moves eax
// into a callee-saved register or a global, or hands it straight to the next call. Decoded from the bytes: when the
// analysis found main noreturn (it ends in exit), nothing after the call was decoded.
bool result_kept(const EmScan* S, const Insn& call) {
    Rva at = call.rva + call.len;
    for (u32 n = 0; n < 3; ++n) {
        EmDec d;
        if (!decode(S, at, &d)) return false;
        const Rva next = at + d.in.length;
        at = next;
        if (!S->x64 && d.in.mnemonic == ZYDIS_MNEMONIC_ADD && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            d.op[0].reg.value == ZYDIS_REGISTER_ESP)
            continue;
        const bool from_eax = d.in.operand_count_visible >= 2 && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                              family(S, d.op[1].reg.value) == family(S, ZYDIS_REGISTER_EAX);
        EmDec nx;
        if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && from_eax) {
            if (d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY) return true;
            if (callee_saved(S, d.op[0].reg.value)) return true;
            // exit(main(...))
            return S->x64 && family(S, d.op[0].reg.value) == ZYDIS_REGISTER_RCX && decode(S, next, &nx) && is_call_insn(nx);
        }
        if (!S->x64 && d.in.mnemonic == ZYDIS_MNEMONIC_PUSH && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            d.op[0].reg.value == ZYDIS_REGISTER_EAX)
            return decode(S, next, &nx) && is_call_insn(nx);
        // MinGW: `mov ecx, [managedapp]` before `mov [mainret], eax`: anything that leaves eax alone may come first.
        if (dst_reg(S, d) == family(S, ZYDIS_REGISTER_EAX) || d.in.meta.category == ZYDIS_CATEGORY_CALL ||
            d.in.meta.category == ZYDIS_CATEGORY_UNCOND_BR || d.in.meta.category == ZYDIS_CATEGORY_COND_BR ||
            d.in.meta.category == ZYDIS_CATEGORY_RET)
            return false;
    }
    return false;
}

struct EmHit {
    u32 call;           // insns index of the call
    u8 kind;            // EM_MAIN / EM_WINMAIN (narrow; widened later)
    u32 provider;       // WinMain: insns index of the call that made the command line, NONE if not seen
};

// Arguments of the call at insns[ci]: EM_WINMAIN, EM_MAIN or EM_NONE.
u8 call_shape(const EmScan* S, u32 ci, u32* provider) {
    const Analysis* a = S->a;
    const u32 blk = a->insns[ci].block;
    *provider = NONE;
    if (S->x64) {
        enum { W_NONE, W_ZERO, W_BASE, W_OTHER };
        u8 rcx = W_NONE, rdx = W_NONE, r8 = W_NONE, r9 = W_NONE;
        bool r8_from_rax = false;
        u32 i = ci, steps = 0;
        while (i > 0 && steps < 12) {
            const Insn* in = insn_at(a, i - 1);
            if (!in || in->block != blk || is_call_flow(in->flow)) break;
            --i;
            ++steps;
            EmDec d;
            if (!decode(S, in->rva, &d)) return EM_NONE;
            const ZydisRegister r = dst_reg(S, d);
            u8* slot = r == ZYDIS_REGISTER_RCX ? &rcx : r == ZYDIS_REGISTER_RDX ? &rdx : r == ZYDIS_REGISTER_R8 ? &r8 :
                       r == ZYDIS_REGISTER_R9 ? &r9 : nullptr;
            if (!slot || *slot != W_NONE) continue;          // walking backwards: the last write wins
            *slot = zeroes(d) ? W_ZERO : is_image_base(S, *in, d) ? W_BASE : W_OTHER;
            if (r == ZYDIS_REGISTER_R8 && d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                d.op[1].reg.value == ZYDIS_REGISTER_RAX)
                r8_from_rax = true;
        }
        if (rcx == W_BASE && rdx == W_ZERO && r8 != W_NONE && r9 != W_NONE) {
            if (r8_from_rax && i > 0) {
                const Insn* p = insn_at(a, i - 1);
                if (p && p->block == blk && is_call_flow(p->flow)) *provider = i - 1;
            }
            return EM_WINMAIN;
        }
        if (rcx == W_OTHER && rdx == W_OTHER && r8 == W_OTHER) return EM_MAIN;
        return EM_NONE;
    }
    // x86: WinMain is stdcall (pushes right before the call: image base, then 0); main is cdecl with 3 arguments.
    EmDec d;
    if (decode(S, a->insns[ci].rva + a->insns[ci].len, &d) && d.in.mnemonic == ZYDIS_MNEMONIC_ADD &&
        d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[0].reg.value == ZYDIS_REGISTER_ESP &&
        d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && d.op[1].imm.value.u == 12)
        return EM_MAIN;
    u32 pushes = 0;
    for (u32 i = ci, steps = 0; i > 0 && steps < 8 && pushes < 3; ++steps) {
        const Insn* in = insn_at(a, --i);
        if (!in || in->block != blk || is_call_flow(in->flow) || !decode(S, in->rva, &d)) return EM_NONE;
        if (d.in.mnemonic != ZYDIS_MNEMONIC_PUSH) {
            if (dst_reg(S, d) == ZYDIS_REGISTER_ESP) return EM_NONE;
            continue;
        }
        const bool imm = d.op[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
        if (pushes == 0 && !(imm && is_image_base(S, *in, d))) return EM_NONE;
        if (pushes == 1 && !(imm && d.op[0].imm.value.u == 0)) return EM_NONE;
        if (pushes == 2 && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[0].reg.value == ZYDIS_REGISTER_EAX) {
            for (u32 k = i, back = 0; k > 0 && back < 4; ++back) {     // the call before it (nShowCmd may be pushed first)
                const Insn* p = insn_at(a, --k);
                if (!p || p->block != blk) break;
                if (is_call_flow(p->flow)) { *provider = k; break; }
                if (p->mnemonic != ZYDIS_MNEMONIC_PUSH) break;
            }
        }
        ++pushes;
    }
    return pushes >= 2 ? EM_WINMAIN : EM_NONE;
}

// Wide (1) / narrow (0) CRT helper by its name (imports, signature names), -1 when the name doesn't say.
int name_width(const char* n) {
    if (!n) return -1;
    if (strstr(n, "wide") || strstr(n, "wargv") || strstr(n, "wenviron") || strstr(n, "wcmdln") || strstr(n, "wgetmainargs") ||
        strstr(n, "<wchar_t>"))
        return 1;
    if (strstr(n, "narrow") || strstr(n, "__p___argv") || strstr(n, "acmdln") || strstr(n, "__getmainargs") || strstr(n, "<char>"))
        return 0;
    return -1;
}

// Width from the names of the calls before the main call in its function, and (static CRT, where the argument helpers
// themselves have no signature names) of what the helpers called in the main call's block call. -1 when nothing says.
int width_from_names(const EmScan* S, u32 func, u32 ci) {
    const Analysis* a = S->a;
    const Func& f = a->funcs[func];
    int w = -1;
    for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count && i < ci; ++i) {
            if (!is_call_flow(a->insns[i].flow)) continue;
            const int nw = name_width(call_target_name(a, a->insns[i]));
            if (nw == 1) return 1;
            if (nw == 0) w = 0;
        }
    }
    if (w >= 0) return w;
    const Block& mb = a->blocks[a->insns[ci].block];
    for (u32 i = mb.first_insn; i < ci; ++i) {
        const Insn& in = a->insns[i];
        if (in.flow != FLOW_CALL || in.target == RVA_NONE) continue;
        const u32 h = an_func_at(a, in.target);
        if (h == NONE || a->funcs[h].insn_count > 64) continue;
        const Func& hf = a->funcs[h];
        for (u32 b = hf.first_block; b < hf.first_block + hf.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 k = blk.first_insn; k < blk.first_insn + blk.insn_count; ++k) {
                const Insn& c = a->insns[k];
                if (!is_call_flow(c.flow) && !(c.flow == FLOW_JMP && (blk.flags & BLK_TAILCALL))) continue;
                const int nw = name_width(call_target_name(a, c));
                if (nw == 1) return 1;
                if (nw == 0) w = 0;
            }
        }
    }
    return w;
}

// main's argv loaded from a global (older CRTs: `mov rdx, [argv]` / `push [argv]`): that global, else RVA_NONE.
Rva argv_global(const EmScan* S, u32 ci) {
    const Analysis* a = S->a;
    const u32 blk = a->insns[ci].block;
    u32 pushes = 0;
    for (u32 i = ci, steps = 0; i > 0 && steps < 12; ++steps) {
        const Insn* in = insn_at(a, --i);
        EmDec d;
        if (!in || in->block != blk || is_call_flow(in->flow) || !decode(S, in->rva, &d)) return RVA_NONE;
        if (S->x64) {
            if (dst_reg(S, d) != ZYDIS_REGISTER_RDX) continue;
            return d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY ? in->target : RVA_NONE;
        }
        if (d.in.mnemonic != ZYDIS_MNEMONIC_PUSH) continue;
        if (++pushes == 2) return d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY ? in->target : RVA_NONE;
    }
    return RVA_NONE;
}

// Width from the code that fills main's argv global: the CRT calls __getmainargs / __wgetmainargs with its address.
int width_from_global(const EmScan* S, Rva g) {
    const Analysis* a = S->a;
    u32 first;
    const u32 n = an_xrefs_to(a, g, &first);
    int w = -1;
    for (u32 x = 0; x < n && x < 16; ++x) {
        const u32 f = an_func_containing(a, a->xrefs[first + x].from);
        if (f == NONE || a->funcs[f].insn_count > 400) continue;
        const Func& fn = a->funcs[f];
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                if (!is_call_flow(a->insns[i].flow)) continue;
                const int nw = name_width(call_target_name(a, a->insns[i]));
                if (nw == 1) return 1;
                if (nw == 0) w = 0;
            }
        }
    }
    return w;
}

// Wide when the command-line helper reads its string by words rather than bytes (skipping the program name).
bool provider_reads_words(const EmScan* S, Rva target) {
    const Analysis* a = S->a;
    const u32 f = an_func_at(a, target);
    if (f == NONE) return false;
    u32 bytes = 0, words = 0;
    const Func& fn = a->funcs[f];
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            EmDec d;
            if (!decode(S, a->insns[i].rva, &d)) continue;
            for (u32 k = 0; k < d.in.operand_count_visible; ++k) {
                const ZydisDecodedOperand& o = d.op[k];
                if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || !(o.actions & ZYDIS_OPERAND_ACTION_MASK_READ)) continue;
                const ZydisRegister base = family(S, o.mem.base);
                if (base == ZYDIS_REGISTER_NONE || base == ZYDIS_REGISTER_RIP || base == family(S, ZYDIS_REGISTER_ESP) ||
                    base == family(S, ZYDIS_REGISTER_EBP))
                    continue;
                bytes += o.size == 8;
                words += o.size == 16;
            }
        }
    }
    return words > bytes;
}

// The main call inside one function of the startup code: exactly one call with a main shape, or none.
bool scan_function(const EmScan* S, u32 func, EmHit* out) {
    const Analysis* a = S->a;
    const Func& f = a->funcs[func];
    u32 hits = 0;
    for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if ((in.flow != FLOW_CALL && in.flow != FLOW_CALL_NORET) || in.target == RVA_NONE) continue;
            const u32 callee = an_func_at(a, in.target);
            if (callee == NONE || callee == func) continue;
            u32 provider;
            const u8 kind = call_shape(S, i, &provider);
            if (kind == EM_NONE || !result_kept(S, in)) continue;
            if (++hits > 1) return false;
            *out = { i, kind, provider };
        }
    }
    return hits == 1;
}

bool find_pe_main(const EmScan* S, EntryMain* out) {
    const Analysis* a = S->a;
    const u32 e = an_func_at(a, S->img->entry);
    if (e == NONE) return false;
    // Where to look: the CRT's common main by signature name, the entry stub's tail-jump targets, the entry function,
    // and (small stubs: MinGW) the functions it calls.
    u32 cand[16], n = 0;
    auto add = [&](u32 f) {
        if (f == NONE || n == ARRAY_COUNT(cand)) return;
        for (u32 k = 0; k < n; ++k)
            if (cand[k] == f) return;
        cand[n++] = f;
    };
    for (u32 f = 0; f < a->func_count; ++f) {
        const char* nm = a->funcs[f].name;
        if (nm && (a->funcs[f].flags & FN_SIG) &&
            (!strcmp(nm, "__scrt_common_main_seh") || !strcmp(nm, "__tmainCRTStartup") || !strcmp(nm, "__scrt_common_main")))
            add(f);
    }
    const Func& ef = a->funcs[e];
    for (u32 b = ef.first_block; b < ef.first_block + ef.block_count; ++b) {
        const Block& blk = a->blocks[b];
        const Insn& last = a->insns[blk.first_insn + blk.insn_count - 1];
        if ((blk.flags & BLK_TAILCALL) && last.flow == FLOW_JMP && last.target != RVA_NONE) add(an_func_at(a, last.target));
    }
    add(e);
    if (ef.insn_count <= 16)
        for (u32 b = ef.first_block; b < ef.first_block + ef.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i)
                if (a->insns[i].flow == FLOW_CALL && a->insns[i].target != RVA_NONE) add(an_func_at(a, a->insns[i].target));
        }
    for (u32 k = 0; k < n; ++k) {
        EmHit h;
        if (!scan_function(S, cand[k], &h)) continue;
        int wide = width_from_names(S, cand[k], h.call);
        if (wide < 0 && h.kind == EM_MAIN) {
            const Rva g = argv_global(S, h.call);
            if (g != RVA_NONE) wide = width_from_global(S, g);
        }
        if (wide < 0 && h.kind == EM_WINMAIN && h.provider != NONE) {
            const Insn& p = a->insns[h.provider];
            const char* pn = call_target_name(a, p);
            wide = pn ? (strstr(pn, "wide") || strstr(pn, "wcmdln"))
                      : p.flow != FLOW_CALL_IND && provider_reads_words(S, p.target);
        }
        out->rva = a->insns[h.call].target;
        out->call = a->insns[h.call].rva;
        out->kind = (u8)(h.kind == EM_WINMAIN ? (wide > 0 ? EM_WWINMAIN : EM_WINMAIN) : (wide > 0 ? EM_WMAIN : EM_MAIN));
        return true;
    }
    return false;
}

// Value of the main argument of `call __libc_start_main`: rdi (x64) / the last push (x86), as a function start.
Rva libc_main_arg(const EmScan* S, u32 ci) {
    const Analysis* a = S->a;
    const u32 blk = a->insns[ci].block;
    for (u32 i = ci, steps = 0; i > 0 && steps < 16; ++steps) {
        const Insn* in = insn_at(a, --i);
        EmDec d;
        if (!in || in->block != blk || is_call_flow(in->flow) || !decode(S, in->rva, &d)) return RVA_NONE;
        Rva v = RVA_NONE;
        if (S->x64) {
            if (dst_reg(S, d) != ZYDIS_REGISTER_RDI) continue;
            if (d.in.mnemonic == ZYDIS_MNEMONIC_LEA) v = in->target;
            else if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                v = image_rva(S->img, d.op[1].imm.value.u);
        } else {
            if (d.in.mnemonic != ZYDIS_MNEMONIC_PUSH) continue;
            if (d.op[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) v = image_rva(S->img, (u32)d.op[0].imm.value.u);
            else if (d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY && in->target != RVA_NONE &&
                     (u64)in->target + 4 <= S->img->mem_size) {     // PIE: push [ebx + main@GOT]
                u32 p;
                memcpy(&p, S->img->mem + in->target, 4);
                v = image_rva(S->img, p);
            }
        }
        return v != RVA_NONE && an_func_at(a, v) != NONE ? v : RVA_NONE;
    }
    return RVA_NONE;
}

bool find_elf_main(const EmScan* S, EntryMain* out) {
    const Analysis* a = S->a;
    const u32 e = an_func_at(a, S->img->entry);
    if (e == NONE) return false;
    const Func& f = a->funcs[e];
    for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (!is_call_flow(in.flow) && in.flow != FLOW_JMP && in.flow != FLOW_JMP_IND) continue;
            const char* n = call_target_name(a, in);
            if (!n || (strncmp(n, "__libc_start_main", 17) && strncmp(n, "__uClibc_main", 13))) continue;
            const Rva m = libc_main_arg(S, i);
            if (m == RVA_NONE) return false;
            *out = { m, in.rva, EM_MAIN };
            return true;
        }
    }
    return false;
}

// 3-argument DllMain call shape at insns[ci]: x64 rcx/rdx/r8 set (rdx zero iff want_zero_reason), x86 3 stdcall pushes.
bool dll_call_shape(const EmScan* S, u32 ci, bool want_zero_reason) {
    const Analysis* a = S->a;
    const u32 blk = a->insns[ci].block;
    if (S->x64) {
        enum { W_NONE, W_ZERO, W_OTHER };
        u8 rcx = W_NONE, rdx = W_NONE, r8 = W_NONE;
        for (u32 i = ci, steps = 0; i > 0 && steps < 16; ++steps) {
            const Insn* in = insn_at(a, --i);
            if (!in || in->block != blk || is_call_flow(in->flow)) break;
            EmDec d;
            if (!decode(S, in->rva, &d)) return false;
            const ZydisRegister r = dst_reg(S, d);
            u8* slot = r == ZYDIS_REGISTER_RCX ? &rcx : r == ZYDIS_REGISTER_RDX ? &rdx : r == ZYDIS_REGISTER_R8 ? &r8 : nullptr;
            if (!slot || *slot != W_NONE) continue;
            *slot = zeroes(d) ? W_ZERO : W_OTHER;
        }
        if (rcx == W_NONE || rdx == W_NONE || r8 == W_NONE) return false;
        return want_zero_reason ? rdx == W_ZERO : rdx != W_ZERO;
    }
    EmDec d;
    if (decode(S, a->insns[ci].rva + a->insns[ci].len, &d) && d.in.mnemonic == ZYDIS_MNEMONIC_ADD &&
        d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[0].reg.value == ZYDIS_REGISTER_ESP &&
        d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && d.op[1].imm.value.u >= 8)
        return false;                                   // cdecl, not stdcall DllMain
    u32 pushes = 0;
    for (u32 i = ci, steps = 0; i > 0 && steps < 12 && pushes < 3; ++steps) {
        const Insn* in = insn_at(a, --i);
        if (!in || in->block != blk || is_call_flow(in->flow) || !decode(S, in->rva, &d)) return false;
        if (d.in.mnemonic == ZYDIS_MNEMONIC_PUSH) ++pushes;
        else if (dst_reg(S, d) == ZYDIS_REGISTER_ESP) return false;
    }
    return pushes == 3;
}

// Immediately after `call DllMain(inst, reason, reserved)`, CRT dispatch checks `reason == 1 && !result` and invokes
// `DllMain(inst, 0, reserved)` on the failure rollback path with no other call in between.
bool has_dllmain_rollback(const EmScan* S, u32 func, u32 ci) {
    const Analysis* a = S->a;
    const Rva target = a->insns[ci].target;
    const u32 b0 = a->insns[ci].block;
    const Block& blk0 = a->blocks[b0];
    for (u32 k = ci + 1; k < blk0.first_insn + blk0.insn_count; ++k)
        if (is_call_flow(a->insns[k].flow)) return false;
    struct Node { u32 blk; u8 depth; bool cond; };
    Node q[16];
    u32 head = 0, tail = 0;
    u32 seen[16], nseen = 0;
    auto push = [&](u32 nb, u8 depth, bool cond) {
        if (tail == ARRAY_COUNT(q) || nb >= a->block_count || a->blocks[nb].func != func) return;
        for (u32 s = 0; s < nseen; ++s)
            if (seen[s] == nb) return;
        if (nseen < ARRAY_COUNT(seen)) seen[nseen++] = nb;
        q[tail++] = { nb, depth, cond };
    };
    for (u32 e = blk0.first_edge; e < blk0.first_edge + blk0.edge_count; ++e) {
        const Edge& ed = a->edges[e];
        if (ed.kind == EDGE_SWITCH || ed.kind == EDGE_EH) continue;
        push(ed.to, 1, ed.kind == EDGE_COND_TAKEN || ed.kind == EDGE_COND_FALL);
    }
    while (head < tail) {
        const Node cur = q[head++];
        const Block& blk = a->blocks[cur.blk];
        bool had_call = false;
        for (u32 k = blk.first_insn; k < blk.first_insn + blk.insn_count; ++k) {
            const Insn& in = a->insns[k];
            if (!is_call_flow(in.flow)) continue;
            had_call = true;
            if (cur.cond && in.flow == FLOW_CALL && in.target == target && dll_call_shape(S, k, true)) return true;
            break;
        }
        if (had_call || cur.depth >= 4) continue;
        for (u32 e = blk.first_edge; e < blk.first_edge + blk.edge_count; ++e) {
            const Edge& ed = a->edges[e];
            if (ed.kind == EDGE_SWITCH || ed.kind == EDGE_EH) continue;
            push(ed.to, (u8)(cur.depth + 1), cur.cond || ed.kind == EDGE_COND_TAKEN || ed.kind == EDGE_COND_FALL);
        }
    }
    return false;
}

bool scan_dll_dispatch(const EmScan* S, u32 func, u32* call_idx) {
    const Analysis* a = S->a;
    const Func& f = a->funcs[func];
    Rva found_target = RVA_NONE;
    u32 best_ci = NONE;
    for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (in.flow != FLOW_CALL || in.target == RVA_NONE) continue;
            const u32 callee = an_func_at(a, in.target);
            if (callee == NONE || callee == func) continue;
            if (!dll_call_shape(S, i, false) || !has_dllmain_rollback(S, func, i)) continue;
            if (found_target != RVA_NONE && found_target != in.target) return false;
            found_target = in.target;
            best_ci = i;
        }
    }
    if (best_ci == NONE) return false;
    *call_idx = best_ci;
    return true;
}

bool is_cookie_init(const EmScan* S, u32 func) {
    const Analysis* a = S->a;
    const Func& f = a->funcs[func];
    if (f.name && !strcmp(f.name, "__security_init_cookie")) return true;
    if (S->img->security_cookie == RVA_NONE || f.insn_count > 64) return false;
    for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i)
            if (a->insns[i].target == S->img->security_cookie) return true;
    }
    return false;
}

bool find_pe_dllmain(const EmScan* S, EntryMain* out) {
    const Analysis* a = S->a;
    const u32 e = an_func_at(a, S->img->entry);
    if (e == NONE) return false;
    u32 cand[16], n = 0;
    auto add = [&](u32 f) {
        if (f == NONE || n == ARRAY_COUNT(cand)) return;
        for (u32 k = 0; k < n; ++k)
            if (cand[k] == f) return;
        cand[n++] = f;
    };
    for (u32 f = 0; f < a->func_count; ++f) {
        const char* nm = a->funcs[f].name;
        if (nm && (a->funcs[f].flags & FN_SIG) &&
            (!strcmp(nm, "dllmain_dispatch") || !strcmp(nm, "__DllMainCRTStartup") ||
             !strcmp(nm, "_DllMainCRTStartup") || !strcmp(nm, "DllMainCRTStartup")))
            add(f);
    }
    const Func& ef = a->funcs[e];
    for (u32 b = ef.first_block; b < ef.first_block + ef.block_count; ++b) {
        const Block& blk = a->blocks[b];
        const Insn& last = a->insns[blk.first_insn + blk.insn_count - 1];
        if ((blk.flags & BLK_TAILCALL) && last.flow == FLOW_JMP && last.target != RVA_NONE) add(an_func_at(a, last.target));
    }
    if (ef.insn_count <= 32)
        for (u32 b = ef.first_block; b < ef.first_block + ef.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i)
                if (a->insns[i].flow == FLOW_CALL && a->insns[i].target != RVA_NONE) add(an_func_at(a, a->insns[i].target));
        }
    add(e);
    for (u32 k = 0; k < n; ++k) {
        u32 ci = NONE;
        if (!scan_dll_dispatch(S, cand[k], &ci)) continue;
        *out = { a->insns[ci].target, a->insns[ci].rva, EM_DLLMAIN };
        return true;
    }
    // Direct cookie-init wrapper (`if (reason == 1) __security_init_cookie(); return DllMain(...);`, e.g. ucrtbase.dll).
    if (ef.insn_count <= 32) {
        bool has_cookie = false;
        u32 target_ci = NONE;
        u32 other_targets = 0;
        for (u32 b = ef.first_block; b < ef.first_block + ef.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const Insn& in = a->insns[i];
                const bool is_tail = (i + 1 == blk.first_insn + blk.insn_count) && (blk.flags & BLK_TAILCALL) && in.flow == FLOW_JMP;
                if ((in.flow != FLOW_CALL && !is_tail) || in.target == RVA_NONE) continue;
                const u32 callee = an_func_at(a, in.target);
                if (callee == NONE || callee == e) continue;
                if (is_cookie_init(S, callee)) { has_cookie = true; continue; }
                target_ci = i;
                ++other_targets;
            }
        }
        if (has_cookie && other_targets == 1) {
            *out = { a->insns[target_ci].target, a->insns[target_ci].rva, EM_DLLMAIN };
            return true;
        }
    }
    return false;
}

bool has_real_symbol_at(const Program* p, Rva rva) {
    for (const Symbol* s = program_symbol_at(p, rva); s && s < p->syms + p->sym_count && s->rva == rva; ++s)
        if (s->kind != SYM_ENTRY) return true;
    return false;
}

void try_name_func(Analysis* a, Rva rva, const char* name) {
    const u32 f = an_func_at(a, rva);
    if (f == NONE || a->funcs[f].name || has_real_symbol_at(a->prog, rva)) return;
    for (u32 k = 0; k < a->func_count; ++k)             // never a second function of that name
        if (a->funcs[k].name && !strcmp(a->funcs[k].name, name)) return;
    if (program_symbol_named(a->prog, name)) return;
    a->funcs[f].name = name;
}

}  // namespace

const char* entry_main_name(u8 kind) {
    static const char* const names[] = { "", "main", "wmain", "WinMain", "wWinMain", "DllMain" };
    return kind < ARRAY_COUNT(names) ? names[kind] : "";
}

bool an_find_main(const Analysis* a, EntryMain* out) {
    *out = { RVA_NONE, RVA_NONE, EM_NONE };
    const Image* img = &a->prog->img;
    if (img->entry == RVA_NONE || !a->insn_count || (img->arch != ARCH_X86 && img->arch != ARCH_X64)) return false;
    EmScan S;
    S.a = a;
    S.img = img;
    S.x64 = img->arch == ARCH_X64;
    zyd_decoder(&S.dec, img->arch);
    if (img->format == FMT_PE) return img->is_dll ? find_pe_dllmain(&S, out) : find_pe_main(&S, out);
    if (img->format == FMT_ELF && !img->is_dll) return find_elf_main(&S, out);
    return false;
}

void name_entry_main(Analysis* a) {
    EntryMain m;
    if (!an_find_main(a, &m)) return;
    try_name_func(a, m.rva, entry_main_name(m.kind));
    if (m.kind == EM_DLLMAIN && m.rva != a->prog->img.entry)
        try_name_func(a, a->prog->img.entry, "_DllMainCRTStartup");
}
