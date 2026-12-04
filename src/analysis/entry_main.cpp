// The program's own entry function behind the runtime's startup code (DESIGN.md §6.5, "Program main"): main / wmain /
// WinMain / wWinMain / DllMain, found from how the startup code calls it, then named when nothing else named it.
//
// PE EXEs (MSVC CRT 2015+, older __tmainCRTStartup, MinGW): the entry stub tail-jumps (or calls) the CRT's common main
// function. In there, the main call is the one direct call that
//   - gets WinMain's arguments: hInstance = the image base (`lea rcx, [__ImageBase]` / `push 0x400000`), hPrevInstance
//     = 0 (x64: and r8 / r9 set); or main's: x64 ecx, rdx and r8 set since the previous call, x86 `add esp, 0Ch` after;
//   - and whose result is kept for exit: moved to a callee-saved register or a global (or straight into exit's argument).
// Narrow or wide: names of the CRT helpers that produced the arguments (imports with /MD, signature names of what they
// call with /MT, the __wgetmainargs call that fills an argv global in older CRTs), else code inspection (argv global
// xrefs, producer call-graph walk, main's argv use, or WinMain's command-line helper byte vs word reads); narrow when
// nothing says.
// PE DLLs (MSVC dllmain_dispatch, Windows OS __DllMainCRTStartup, MinGW, ARM64): the entry stub (_DllMainCRTStartup)
// calls or tail-jumps the dispatch function, where DllMain is the single 3-argument stdcall/Win64/ARM64 direct call
// immediately followed along a short conditional path (reason == 1 && !result) by a rollback call to the same target
// with reason 0, with scored-dispatch and cookie-init wrapper (e.g. ucrtbase.dll) fallbacks.
// Delphi: PE entry point with Delphi sections / resources / `@InitExe` / classic `add esp, -N; mov eax, imm; call`.
// Go: `main.main` symbol across PE / ELF / Mach-O (keeps its `main.main` name).
// Rust: small C `main` wrapper calling `*lang_start*` with user `fn main()` as arg 0.
// ELF: `_start` passes main as the first argument of __libc_start_main (x64 rdi, x86 push/PIE, ARM64 x0, ARM32 r0).
#include "analysis/internal.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include "arch/zyd.h"
#include "fmt/elf.h"
#include "fmt/pe_extra.h"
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

u8 gpr_index(const EmScan* S, ZydisRegister r) {
    if (r == ZYDIS_REGISTER_NONE) return 0xFF;
    const ZydisRegister e = family(S, r);
    const ZydisRegisterClass c = ZydisRegisterGetClass(e);
    if (c != ZYDIS_REGCLASS_GPR64 && c != ZYDIS_REGCLASS_GPR32 && c != ZYDIS_REGCLASS_GPR16) return 0xFF;
    const ZyanI8 id = ZydisRegisterGetId(e);
    return id >= 0 && id < 16 ? (u8)id : 0xFF;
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

// True when any raw or display symbol (or function name) at `rva` contains `needle`.
bool target_name_contains(const Analysis* a, Rva rva, const char* needle) {
    if (rva == RVA_NONE) return false;
    const Program* p = a->prog;
    u32 lo = 0, hi = p->sym_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (p->syms[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    for (u32 k = lo; k < p->sym_count && p->syms[k].rva == rva; ++k) {
        const Symbol& s = p->syms[k];
        if ((s.name && strstr(s.name, needle)) || (s.display && strstr(s.display, needle))) return true;
    }
    const u32 f = an_func_at(a, rva);
    return f != NONE && a->funcs[f].name && strstr(a->funcs[f].name, needle) != nullptr;
}

bool is_call_insn(const EmDec& d) { return d.in.meta.category == ZYDIS_CATEGORY_CALL; }

// Register loaded by an x86 get_pc_thunk (`mov reg, [esp]; ret`), or 0xFF.
u8 get_pc_thunk_reg(const Image* img, Rva t) {
    if (t == RVA_NONE || t >= img->mem_size || img->mem_size - t < 4) return 0xFF;
    const u8* p = img->mem + t;
    if (p[0] != 0x8B || (p[1] & 0xC7) != 0x04 || p[2] != 0x24 || p[3] != 0xC3) return 0xFF;
    const u8 reg = (p[1] >> 3) & 7;
    return reg == 4 ? 0xFF : reg;
}

// Reads a 32-bit x86 GOT slot at `slot_rva`, accepting a full VA, an unrelocated RVA in executable memory,
// a data-pointer xref (reloc) from the slot, or a symbol at `slot_rva` matching a defined function.
Rva read_x86_got_target(const EmScan* S, Rva slot_rva) {
    const Analysis* a = S->a;
    const Image* img = S->img;
    if (slot_rva == RVA_NONE || (u64)slot_rva + 4 > img->mem_size) return RVA_NONE;
    u32 p = 0;
    memcpy(&p, img->mem + slot_rva, 4);
    const Rva v = image_rva(img, (u64)p);
    if (v != RVA_NONE && an_func_at(a, v) != NONE) return v;
    if (p > 0 && p < img->mem_size && image_is_exec(img, (Rva)p) && an_func_at(a, (Rva)p) != NONE) return (Rva)p;
    u32 first = 0;
    const u32 nx = an_xrefs_from(a, slot_rva, &first);
    for (u32 k = 0; k < nx; ++k) {
        const Xref& x = a->xrefs[a->xrefs_by_from[first + k]];
        if (x.kind == XREF_DATA_PTR && an_func_at(a, x.to) != NONE) return x.to;
    }
    if (const Symbol* s = program_symbol_at(a->prog, slot_rva)) {
        if (s->name) {
            for (u32 i = 0; i < a->prog->sym_count; ++i) {
                const Symbol& t = a->prog->syms[i];
                if (t.rva != slot_rva && t.name && !strcmp(t.name, s->name) && an_func_at(a, t.rva) != NONE) return t.rva;
            }
        }
    }
    return RVA_NONE;
}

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

// Counts non-stack, non-RIP byte (8-bit) and word (16-bit) memory reads in `f` (character scanning loops).
void count_char_reads(const EmScan* S, u32 f, u32* bytes, u32* words) {
    const Analysis* a = S->a;
    const Func& fn = a->funcs[f];
    const ZydisRegister sp = family(S, ZYDIS_REGISTER_ESP), bp = family(S, ZYDIS_REGISTER_EBP);
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            EmDec d;
            if (!decode(S, a->insns[i].rva, &d)) continue;
            for (u32 k = 0; k < d.in.operand_count_visible; ++k) {
                const ZydisDecodedOperand& o = d.op[k];
                if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || !(o.actions & ZYDIS_OPERAND_ACTION_MASK_READ)) continue;
                const ZydisRegister base = family(S, o.mem.base);
                if (base == ZYDIS_REGISTER_NONE || base == ZYDIS_REGISTER_RIP || base == sp || base == bp) continue;
                *bytes += o.size == 8;
                *words += o.size == 16;
            }
        }
    }
}

// Wide when the command-line helper reads its string by words rather than bytes (skipping the program name).
bool provider_reads_words(const EmScan* S, Rva target) {
    const u32 f = an_func_at(S->a, target);
    if (f == NONE) return false;
    u32 bytes = 0, words = 0;
    count_char_reads(S, f, &bytes, &words);
    return words > bytes;
}

// Data global returned by a tiny getter (`__p___argv` / `__p___wargv`: `lea rax, [g]; ret` or `mov eax, g; ret`).
Rva getter_global(const EmScan* S, u32 f) {
    const Analysis* a = S->a;
    if (f == NONE || a->funcs[f].insn_count > 8) return RVA_NONE;
    const Func& fn = a->funcs[f];
    const ZydisRegister ax = family(S, ZYDIS_REGISTER_EAX);
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            EmDec d;
            if (!decode(S, in.rva, &d) || dst_reg(S, d) != ax) continue;
            Rva g = RVA_NONE;
            if ((d.in.mnemonic == ZYDIS_MNEMONIC_LEA || d.in.mnemonic == ZYDIS_MNEMONIC_MOV) && in.target != RVA_NONE)
                g = in.target;
            else if (!S->x64 && d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                g = image_rva(S->img, (u32)d.op[1].imm.value.u);
            if (g != RVA_NONE && !image_is_exec(S->img, g)) return g;
        }
    }
    return RVA_NONE;
}

struct WidthProbe {
    bool name_w, name_a;
    bool cmd_w, cmd_a;
    bool env_w, env_a;
    bool wc2mb;
    u32 bytes, words;
};

void probe_walk_bfs(const EmScan* S, const u32* roots, u32 root_count, u32 max_depth, u32 max_funcs, WidthProbe* wp) {
    const Analysis* a = S->a;
    u32 qf[40], qd[40], head = 0, tail = 0;
    u32 seen[40], seen_n = 0;
    auto push = [&](u32 f, u32 depth) {
        if (f == NONE || depth > max_depth || tail >= ARRAY_COUNT(qf) || seen_n >= max_funcs || seen_n >= ARRAY_COUNT(seen))
            return;
        if (a->funcs[f].insn_count > 600) return;
        for (u32 k = 0; k < seen_n; ++k)
            if (seen[k] == f) return;
        seen[seen_n++] = f;
        qf[tail] = f;
        qd[tail] = depth;
        ++tail;
    };
    for (u32 i = 0; i < root_count; ++i) push(roots[i], 0);
    while (head < tail) {
        const u32 f = qf[head], dep = qd[head];
        ++head;
        count_char_reads(S, f, &wp->bytes, &wp->words);
        const Func& fn = a->funcs[f];
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const Insn& c = a->insns[i];
                const bool tailcall = c.flow == FLOW_JMP && (blk.flags & BLK_TAILCALL);
                if (!is_call_flow(c.flow) && !tailcall) continue;
                const char* n = call_target_name(a, c);
                if (n) {
                    const int nw = name_width(n);
                    if (nw == 1) wp->name_w = true;
                    else if (nw == 0) wp->name_a = true;
                    if (!strcmp(n, "GetCommandLineW") || !strcmp(n, "CommandLineToArgvW")) wp->cmd_w = true;
                    else if (!strcmp(n, "GetCommandLineA")) wp->cmd_a = true;
                    else if (!strcmp(n, "GetEnvironmentStringsW") || !strcmp(n, "FreeEnvironmentStringsW")) wp->env_w = true;
                    else if (!strcmp(n, "GetEnvironmentStringsA") || !strcmp(n, "FreeEnvironmentStringsA")) wp->env_a = true;
                    else if (!strcmp(n, "WideCharToMultiByte")) wp->wc2mb = true;
                }
                if (dep < max_depth && (c.flow == FLOW_CALL || tailcall) && c.target != RVA_NONE)
                    push(an_func_at(a, c.target), dep + 1);
            }
        }
    }
}

int decide_probe_width(const WidthProbe& wp) {
    if (wp.name_w && !wp.name_a) return 1;
    if (wp.name_a && !wp.name_w) return 0;
    if (wp.cmd_w && !wp.cmd_a && !wp.wc2mb) return 1;
    if (wp.cmd_a && !wp.cmd_w) return 0;
    if (wp.env_a && !wp.env_w) return 0;
    if (wp.env_w && wp.wc2mb) return 0;     // narrow UCRT converts wide OS env via WideCharToMultiByte
    if (wp.env_w && !wp.wc2mb && wp.words >= 2) return 1;
    if (wp.words >= 4 && wp.words > wp.bytes) return 1;
    if (wp.bytes >= 4 && wp.bytes > wp.words * 2) return 0;
    return -1;
}

bool is_wide_main_callee(const char* n) {
    if (!n) return false;
    if (!strncmp(n, "wcs", 3) || !strncmp(n, "_wcs", 4)) return true;
    static const char* const wide_fns[] = {
        "wprintf", "fwprintf", "swprintf", "vfwprintf", "vwprintf", "wscanf", "fwscanf", "swscanf",
        "_wtoi", "_wtol", "_wtoll", "_wtof", "_wfopen", "_wgetenv", "_wstat", "_waccess",
        "fputws", "putws", "fgetws", "lstrlenW", "lstrcmpW", "lstrcmpiW", "CommandLineToArgvW",
    };
    for (const char* w : wide_fns)
        if (!strcmp(n, w)) return true;
    return false;
}

// Inspects main's own calls (wcslen / wprintf / wcs*) and 16-bit vs 8-bit character loads through `*argv`.
int width_from_main_body(const EmScan* S, u32 main_f) {
    const Analysis* a = S->a;
    if (main_f == NONE || a->funcs[main_f].insn_count > 512) return -1;
    const Func& fn = a->funcs[main_f];
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            if (!is_call_flow(a->insns[i].flow)) continue;
            if (is_wide_main_callee(call_target_name(a, a->insns[i]))) return 1;
        }
    }
    // Lightweight 2-level forward taint: argv (char**/wchar_t**) -> str (*argv) -> char/wchar_t load size.
    u16 argv_mask = S->x64 ? (u16)(1u << 2) : 0;        // x64 Win64: rdx = argv
    u16 str_mask = 0;
    u32 wide_loads = 0, narrow_loads = 0, inspected = 0;
    bool has_ebp = false;
    const u32 ptr_bits = S->x64 ? 64 : 32;
    const u32 max_blk = fn.block_count < 4 ? fn.block_count : 4;
    for (u32 bi = 0; bi < max_blk && inspected < 64; ++bi) {
        const Block& blk = a->blocks[fn.first_block + bi];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count && inspected < 64; ++i, ++inspected) {
            EmDec d;
            if (!decode(S, a->insns[i].rva, &d)) continue;
            if (is_call_flow(a->insns[i].flow)) {
                // Caller-saved regs clobbered by a call.
                const u16 clobber = S->x64 ? (u16)((1u << 0) | (1u << 1) | (1u << 2) | (1u << 8) | (1u << 9) | (1u << 10) | (1u << 11))
                                           : (u16)((1u << 0) | (1u << 1) | (1u << 2));
                argv_mask &= (u16)~clobber;
                str_mask &= (u16)~clobber;
                continue;
            }
            if (!S->x64 && d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.in.operand_count_visible >= 2 &&
                d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[0].reg.value == ZYDIS_REGISTER_EBP &&
                d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].reg.value == ZYDIS_REGISTER_ESP) {
                has_ebp = true;
                continue;
            }
            // Check reads from str_mask (*argv) for 8-bit vs 16-bit element width.
            for (u32 k = 0; k < d.in.operand_count_visible; ++k) {
                const ZydisDecodedOperand& o = d.op[k];
                if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || !(o.actions & ZYDIS_OPERAND_ACTION_MASK_READ)) continue;
                const u8 base = gpr_index(S, o.mem.base);
                if (base < 16 && (str_mask & (1u << base))) {
                    if (o.size == 16) ++wide_loads;
                    else if (o.size == 8) ++narrow_loads;
                }
            }
            const u8 dst = d.in.operand_count_visible >= 1 && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                           (d.op[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) ? gpr_index(S, d.op[0].reg.value) : 0xFF;
            if (dst >= 16) continue;
            bool next_argv = false, next_str = false;
            if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.in.operand_count_visible >= 2) {
                if (d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const u8 src = gpr_index(S, d.op[1].reg.value);
                    if (src < 16) {
                        next_argv = (argv_mask & (1u << src)) != 0;
                        next_str = (str_mask & (1u << src)) != 0;
                    }
                } else if (d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[1].size == ptr_bits) {
                    const u8 base = gpr_index(S, d.op[1].mem.base);
                    if (!S->x64 && ((has_ebp && base == 5 && d.op[1].mem.disp.value == 12) ||
                                    (!has_ebp && base == 4 && d.op[1].mem.disp.value == 8)))
                        next_argv = true;
                    else if (base < 16 && (argv_mask & (1u << base)))
                        next_str = true;
                }
            }
            argv_mask = (u16)((argv_mask & ~(1u << dst)) | (next_argv ? (1u << dst) : 0));
            str_mask = (u16)((str_mask & ~(1u << dst)) | (next_str ? (1u << dst) : 0));
        }
    }
    if (wide_loads > 0 && narrow_loads == 0) return 1;
    if (narrow_loads > 0 && wide_loads == 0) return 0;
    return -1;
}

// Static-CRT wide vs narrow `main` without signature names:
// (a) argv global xrefs -> _configure_*_argv / parser functions checking byte vs word reads,
// (b) bounded depth-3 call-graph walk from argv/envp producer callees before main,
// (c) main's own use of argv (wcslen/wprintf/wcs* calls or 16-bit loads from *argv).
int width_from_main_code(const EmScan* S, u32 func, u32 ci) {
    const Analysis* a = S->a;
    const u32 main_f = an_func_at(a, a->insns[ci].target);
    const Block& mb = a->blocks[a->insns[ci].block];

    // (a) argv global xrefs (direct load or tiny __p___*argv getter called in main's block).
    Rva globals[6];
    u32 gn = 0;
    auto add_glob = [&](Rva g) {
        if (g == RVA_NONE || gn >= ARRAY_COUNT(globals)) return;
        for (u32 k = 0; k < gn; ++k)
            if (globals[k] == g) return;
        globals[gn++] = g;
    };
    add_glob(argv_global(S, ci));
    u32 producers[8];
    u32 pn = 0;
    for (u32 i = mb.first_insn; i < ci; ++i) {
        const Insn& in = a->insns[i];
        if (in.flow != FLOW_CALL || in.target == RVA_NONE) continue;
        const u32 cf = an_func_at(a, in.target);
        if (cf == NONE || cf == main_f) continue;
        if (pn < ARRAY_COUNT(producers)) producers[pn++] = cf;
        add_glob(getter_global(S, cf));
    }
    for (u32 gi = 0; gi < gn; ++gi) {
        u32 first = 0;
        const u32 nx = an_xrefs_to(a, globals[gi], &first);
        u32 roots[16];
        u32 rn = 0;
        for (u32 pass = 0; pass < 2 && !rn; ++pass) {
            for (u32 x = 0; x < nx && x < 24 && rn < ARRAY_COUNT(roots); ++x) {
                const Xref& xr = a->xrefs[first + x];
                if (pass == 0 && xr.kind != XREF_WRITE) continue;
                const u32 xf = an_func_containing(a, xr.from);
                if (xf == NONE || xf == func || xf == main_f || a->funcs[xf].insn_count <= 6 || a->funcs[xf].insn_count > 512)
                    continue;
                roots[rn++] = xf;
            }
        }
        if (!rn) continue;
        WidthProbe wp = {};
        probe_walk_bfs(S, roots, rn, 2, 16, &wp);
        const int w = decide_probe_width(wp);
        if (w >= 0) return w;
    }

    // (b) Bounded depth-3 call-graph walk from argv/envp producer callees before main.
    if (pn) {
        WidthProbe wp = {};
        probe_walk_bfs(S, producers, pn, 3, 32, &wp);
        const int w = decide_probe_width(wp);
        if (w >= 0) return w;
    }

    // (c) main's own use of argv.
    return width_from_main_body(S, main_f);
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

// ---- Delphi PE entry detection ----------------------------------------------------------------------------

bool delphi_entry_prologue(const EmScan* S, u32 entry_func) {
    const Analysis* a = S->a;
    const Func& f = a->funcs[entry_func];
    if (!f.block_count) return false;
    const Block& blk = a->blocks[f.entry_block];
    if (S->x64 || blk.insn_count < 5) return false;
    // Classic x86 Delphi entry: `push ebp; mov ebp, esp; add esp, -N; ...; mov eax, imm_in_img; call InitExe`
    EmDec d0, d1;
    if (!decode(S, a->insns[blk.first_insn].rva, &d0) || !decode(S, a->insns[blk.first_insn + 1].rva, &d1)) return false;
    if (d0.in.mnemonic != ZYDIS_MNEMONIC_PUSH || d0.op[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
        d0.op[0].reg.value != ZYDIS_REGISTER_EBP)
        return false;
    if (d1.in.mnemonic != ZYDIS_MNEMONIC_MOV || d1.op[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
        d1.op[0].reg.value != ZYDIS_REGISTER_EBP || d1.op[1].type != ZYDIS_OPERAND_TYPE_REGISTER ||
        d1.op[1].reg.value != ZYDIS_REGISTER_ESP)
        return false;
    bool has_add_neg_esp = false;
    u32 mov_eax_idx = NONE;
    const u32 lim = blk.insn_count < 14 ? blk.insn_count : 14;
    for (u32 k = 2; k < lim; ++k) {
        const Insn& in = a->insns[blk.first_insn + k];
        EmDec d;
        if (!decode(S, in.rva, &d)) break;
        if (!has_add_neg_esp && k <= 5 && d.in.mnemonic == ZYDIS_MNEMONIC_ADD &&
            d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[0].reg.value == ZYDIS_REGISTER_ESP &&
            d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && (i32)(u32)d.op[1].imm.value.u < 0) {
            has_add_neg_esp = true;
            continue;
        }
        if (has_add_neg_esp && d.in.mnemonic == ZYDIS_MNEMONIC_MOV &&
            d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[0].reg.value == ZYDIS_REGISTER_EAX &&
            d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && image_rva(S->img, (u32)d.op[1].imm.value.u) != RVA_NONE) {
            mov_eax_idx = k;
            continue;
        }
        if (mov_eax_idx != NONE && k <= mov_eax_idx + 2 && (in.flow == FLOW_CALL || in.flow == FLOW_CALL_NORET) &&
            in.target != RVA_NONE)
            return true;
    }
    return false;
}

bool find_pe_delphi(const EmScan* S, EntryMain* out) {
    const Analysis* a = S->a;
    const Image* img = S->img;
    const u32 e = an_func_at(a, img->entry);
    if (e == NONE) return false;
    bool has_code = false, has_data = false, has_bss = false;
    for (u32 i = 0; i < img->seg_count; ++i) {
        const char* sn = img->segs[i].name;
        if (!strcmp(sn, "CODE")) has_code = true;
        else if (!strcmp(sn, "DATA")) has_data = true;
        else if (!strcmp(sn, "BSS")) has_bss = true;
    }
    bool matched = has_code && (has_data || has_bss);
    if (!matched) {
        const Func& ef = a->funcs[e];
        for (u32 b = ef.first_block; b < ef.first_block + ef.block_count && !matched; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                if (is_call_flow(a->insns[i].flow) && target_name_contains(a, a->insns[i].target, "@InitExe")) {
                    matched = true;
                    break;
                }
            }
        }
    }
    if (!matched) {
        for (u32 i = 0; i < a->prog->sym_count; ++i) {
            const Symbol& s = a->prog->syms[i];
            if ((s.name && strstr(s.name, "@InitExe")) || (s.display && strstr(s.display, "@InitExe"))) {
                matched = true;
                break;
            }
        }
    }
    if (!matched) matched = delphi_entry_prologue(S, e);
    if (!matched) {
        Arena tmp = {};
        PeExtra extra = {};
        if (pe_extra_parse(img, &tmp, &extra)) {
            for (u32 i = 0; i < extra.res_count; ++i) {
                const char* rn = extra.res[i].name;
                if (rn && (!strcmp(rn, "DVCLAL") || !strcmp(rn, "PACKAGEINFO"))) {
                    matched = true;
                    break;
                }
            }
        }
        arena_free(&tmp);
    }
    if (!matched) return false;
    *out = { img->entry, RVA_NONE, EM_MAIN };
    return true;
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
        if (wide < 0 && h.kind == EM_MAIN) wide = width_from_main_code(S, cand[k], h.call);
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
    return find_pe_delphi(S, out);
}

// ---- PE DllMain behind _DllMainCRTStartup / dllmain_dispatch ----------------------------------------------

bool is_crt_dll_name(const char* n) {
    if (!n) return false;
    if (!strcmp(n, "DllMain") || !strcmp(n, "_DllMain@12") || !strcmp(n, "DllMain@12")) return false;
    static const char* const crt_parts[] = {
        "dllmain_crt", "dllmain_raw", "dllmain_dispatch", "DllMainCRTStartup",
        "_CRT_INIT", "CRT_INIT", "__scrt_", "__security_", "_security_",
        "_initterm", "_cexit", "_c_exit", "_RTC_", "atexit", "_cinit", "pre_c_init", "mingw_init",
    };
    for (const char* p : crt_parts)
        if (strstr(n, p)) return true;
    return false;
}

bool is_dllmain_dispatch_name(const char* n) {
    if (!n) return false;
    return strstr(n, "dllmain_dispatch") || strstr(n, "DllMainCRTStartup");
}

bool is_crt_dllmain_helper(const Analysis* a, u32 f) {
    const Func& fn = a->funcs[f];
    if (is_crt_dll_name(fn.name)) return true;
    if (const Symbol* s = program_symbol_at(a->prog, fn.start))
        if (is_crt_dll_name(s->name) || is_crt_dll_name(s->display)) return true;
    // Unnamed dllmain_crt_dispatch / _CRT_INIT calls known CRT attach/detach helpers.
    if (fn.insn_count <= 256) {
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const Insn& in = a->insns[i];
                if (!is_call_flow(in.flow) && !(in.flow == FLOW_JMP && (blk.flags & BLK_TAILCALL))) continue;
                const char* cn = call_target_name(a, in);
                if (cn && (strstr(cn, "dllmain_crt_") || strstr(cn, "__scrt_dllmain_") || strstr(cn, "_scrt_dllmain_") ||
                           strstr(cn, "__scrt_initialize_crt") || strstr(cn, "__scrt_uninitialize_crt") ||
                           strstr(cn, "_initterm") || strstr(cn, "_CRT_INIT")))
                    return true;
            }
        }
    }
    return false;
}

// True if the call at insns[ci] passes 3 arguments matching DllMain(hinstDLL, fdwReason, lpvReserved):
// x64: rcx, rdx, r8 written (and not r9); x86 stdcall: 3 pushes before the call and NO `add esp, imm` after.
bool dllmain_call_shape(const EmScan* S, u32 ci) {
    const Analysis* a = S->a;
    const u32 blk = a->insns[ci].block;
    if (S->x64) {
        bool rcx = false, rdx = false, r8 = false, r9 = false;
        for (u32 i = ci, steps = 0; i > 0 && steps < 14; ++steps) {
            const Insn* in = insn_at(a, --i);
            if (!in || in->block != blk || is_call_flow(in->flow)) break;
            EmDec d;
            if (!decode(S, in->rva, &d)) return false;
            const ZydisRegister r = dst_reg(S, d);
            if (r == ZYDIS_REGISTER_RCX) rcx = true;
            else if (r == ZYDIS_REGISTER_RDX) rdx = true;
            else if (r == ZYDIS_REGISTER_R8) r8 = true;
            else if (r == ZYDIS_REGISTER_R9) r9 = true;
        }
        return rcx && rdx && r8 && !r9;
    }
    EmDec after;
    if (decode(S, a->insns[ci].rva + a->insns[ci].len, &after) && after.in.mnemonic == ZYDIS_MNEMONIC_ADD &&
        after.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && after.op[0].reg.value == ZYDIS_REGISTER_ESP)
        return false;   // cdecl cleanup, not WINAPI (__stdcall)
    u32 pushes = 0;
    for (u32 i = ci, steps = 0; i > 0 && steps < 12 && pushes < 4; ++steps) {
        const Insn* in = insn_at(a, --i);
        EmDec d;
        if (!in || in->block != blk || is_call_flow(in->flow) || !decode(S, in->rva, &d)) break;
        if (d.in.mnemonic == ZYDIS_MNEMONIC_PUSH) {
            ++pushes;
            continue;
        }
        if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.in.operand_count_visible >= 2 &&
            d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[0].reg.value == ZYDIS_REGISTER_EBP &&
            d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].reg.value == ZYDIS_REGISTER_ESP)
            break;      // frame prologue boundary
        if (dst_reg(S, d) == ZYDIS_REGISTER_ESP) break;
    }
    return pushes == 3;
}

bool is_ret_test_insn(const EmScan* S, const EmDec& d, ZydisRegister ret_reg) {
    const ZydisRegister ax = family(S, ZYDIS_REGISTER_EAX);
    if (d.in.mnemonic == ZYDIS_MNEMONIC_TEST && d.in.operand_count_visible >= 2 &&
        d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        d.op[0].reg.value == d.op[1].reg.value) {
        const ZydisRegister r = family(S, d.op[0].reg.value);
        return r == ax || (ret_reg != ZYDIS_REGISTER_NONE && r == ret_reg);
    }
    if (d.in.mnemonic == ZYDIS_MNEMONIC_CMP && d.in.operand_count_visible >= 2 &&
        d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
        d.op[1].imm.value.u == 0) {
        const ZydisRegister r = family(S, d.op[0].reg.value);
        return r == ax || (ret_reg != ZYDIS_REGISTER_NONE && r == ret_reg);
    }
    return false;
}

struct DmCand {
    u32 callee;
    u32 first_call;
    u32 call_count;
    bool has_cmp1;
    bool has_ret_test;
    bool has_rollback;
    bool addr_taken;
};

bool scan_dllmain_func(const EmScan* S, u32 func, bool trusted_crt, Rva* out_rva, Rva* out_call) {
    const Analysis* a = S->a;
    const Func& f = a->funcs[func];
    DmCand cands[16];
    u32 cn = 0;
    auto find_or_add = [&](u32 callee, u32 ci) -> DmCand* {
        for (u32 k = 0; k < cn; ++k)
            if (cands[k].callee == callee) return &cands[k];
        if (cn == ARRAY_COUNT(cands)) return nullptr;
        cands[cn] = { callee, ci, 0, false, false, false, false };
        return &cands[cn++];
    };
    const ZydisRegister ax = family(S, ZYDIS_REGISTER_EAX);
    for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if ((in.flow != FLOW_CALL && in.flow != FLOW_CALL_NORET) || in.target == RVA_NONE) continue;
            const u32 callee = an_func_at(a, in.target);
            if (callee == NONE || callee == func || a->funcs[callee].start == S->img->entry || is_crt_dllmain_helper(a, callee))
                continue;
            if (!dllmain_call_shape(S, i)) continue;
            DmCand* c = find_or_add(callee, i);
            if (!c) continue;
            ++c->call_count;

            // Inspect post-call instructions in this block for `cmp ..., 1` (DLL_PROCESS_ATTACH) and return test.
            ZydisRegister ret_reg = ZYDIS_REGISTER_NONE;
            bool cmp1 = false, ret_test = false;
            const u32 end_i = blk.first_insn + blk.insn_count;
            for (u32 k = i + 1; k < end_i && k <= i + 8; ++k) {
                EmDec d;
                if (!decode(S, a->insns[k].rva, &d)) break;
                if (is_call_flow(a->insns[k].flow)) break;
                if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.in.operand_count_visible >= 2 &&
                    d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    family(S, d.op[1].reg.value) == ax)
                    ret_reg = family(S, d.op[0].reg.value);
                if (d.in.mnemonic == ZYDIS_MNEMONIC_CMP && d.in.operand_count_visible >= 2 &&
                    d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && d.op[1].imm.value.u == 1)
                    cmp1 = true;
                if (is_ret_test_insn(S, d, ret_reg)) ret_test = true;
                if (d.in.meta.category == ZYDIS_CATEGORY_RET) ret_test = true;
            }
            if (cmp1) c->has_cmp1 = true;
            if (ret_test) c->has_ret_test = true;

            // Check up to 2 block hops after `blk` for ret_test and the classic attach-failure rollback call to `callee`.
            u32 q_blk[8], q_dep[8], qh = 0, qt = 0;
            for (u32 e = 0; e < blk.edge_count && qt < ARRAY_COUNT(q_blk); ++e) {
                const u32 to = a->edges[blk.first_edge + e].to;
                if (to != b) { q_blk[qt] = to; q_dep[qt] = 1; ++qt; }
            }
            while (qh < qt) {
                const u32 nb = q_blk[qh], dep = q_dep[qh];
                ++qh;
                const Block& nblk = a->blocks[nb];
                bool saw_call = false;
                for (u32 k = nblk.first_insn; k < nblk.first_insn + nblk.insn_count; ++k) {
                    const Insn& ni = a->insns[k];
                    if (is_call_flow(ni.flow)) {
                        if (!saw_call && cmp1 && ni.target == a->funcs[callee].start && dllmain_call_shape(S, k))
                            c->has_rollback = true;
                        saw_call = true;
                        break;
                    }
                    if (dep == 1 && !c->has_ret_test) {
                        EmDec d;
                        if (decode(S, ni.rva, &d) && is_ret_test_insn(S, d, ret_reg)) c->has_ret_test = true;
                    }
                }
                if (dep < 2 && !saw_call) {
                    for (u32 e = 0; e < nblk.edge_count && qt < ARRAY_COUNT(q_blk); ++e) {
                        const u32 to = a->edges[nblk.first_edge + e].to;
                        bool dup = (to == b);
                        for (u32 z = 0; z < qt; ++z)
                            if (q_blk[z] == to) dup = true;
                        if (!dup) { q_blk[qt] = to; q_dep[qt] = dep + 1; ++qt; }
                    }
                }
            }
        }
    }
    if (!cn) return false;
    // Mark candidates whose address is taken inside `func` (e.g. dllmain_crt_dispatch passed to exception filter).
    for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (is_call_flow(in.flow)) continue;
            Rva ref = in.target;
            if (ref == RVA_NONE && !S->x64) {
                EmDec d;
                if (decode(S, in.rva, &d) && (d.in.mnemonic == ZYDIS_MNEMONIC_PUSH || d.in.mnemonic == ZYDIS_MNEMONIC_MOV)) {
                    for (u32 op = 0; op < d.in.operand_count_visible; ++op)
                        if (d.op[op].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) ref = image_rva(S->img, (u32)d.op[op].imm.value.u);
                }
            }
            if (ref == RVA_NONE) continue;
            for (u32 k = 0; k < cn; ++k)
                if (a->funcs[cands[k].callee].start == ref) cands[k].addr_taken = true;
        }
    }
    int best_score = -1000;
    u32 best = NONE;
    bool tie = false;
    for (u32 k = 0; k < cn; ++k) {
        const DmCand& c = cands[k];
        if (!trusted_crt && !c.has_rollback && !(c.has_cmp1 && cn == 1)) continue;
        int score = 0;
        if (c.has_rollback) score += 100;
        if (c.has_cmp1) score += 20;
        if (c.has_ret_test) score += 10;
        if (c.call_count >= 3) score -= 30;
        if (c.addr_taken) score -= 50;
        if (score < 10) continue;
        if (score > best_score) { best_score = score; best = k; tie = false; }
        else if (score == best_score) tie = true;
    }
    if (best == NONE || tie) return false;
    *out_rva = a->funcs[cands[best].callee].start;
    *out_call = a->insns[cands[best].first_call].rva;
    return true;
}

bool func_calls_security_cookie(const Analysis* a, u32 f) {
    const Func& fn = a->funcs[f];
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            if (!is_call_flow(a->insns[i].flow)) continue;
            const char* n = call_target_name(a, a->insns[i]);
            if (n && strstr(n, "security_init_cookie")) return true;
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
    u32 cand[24];
    bool trusted[24];
    u32 n = 0;
    auto add = [&](u32 f, bool tr) {
        if (f == NONE) return;
        for (u32 k = 0; k < n; ++k) {
            if (cand[k] == f) { if (tr) trusted[k] = true; return; }
        }
        if (n < ARRAY_COUNT(cand)) { cand[n] = f; trusted[n] = tr; ++n; }
    };
    // Priority 1: CRT functions named dllmain_dispatch / _DllMainCRTStartup / DllMainCRTStartup.
    for (u32 f = 0; f < a->func_count; ++f) {
        const char* nm = a->funcs[f].name;
        if (nm && strstr(nm, "dllmain_dispatch")) add(f, true);
    }
    for (u32 f = 0; f < a->func_count; ++f) {
        const char* nm = a->funcs[f].name;
        if (nm && strstr(nm, "DllMainCRTStartup")) add(f, true);
    }
    // Priority 2: direct callees and tail-jump targets of img->entry (depth 1 and depth 2).
    const bool entry_trusted = is_dllmain_dispatch_name(a->funcs[e].name) || func_calls_security_cookie(a, e);
    auto add_callees = [&](u32 src, bool tr) {
        const Func& sf = a->funcs[src];
        for (u32 b = sf.first_block; b < sf.first_block + sf.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const Insn& in = a->insns[i];
                const bool tail = (i + 1 == blk.first_insn + blk.insn_count) && (blk.flags & BLK_TAILCALL) && in.flow == FLOW_JMP;
                if ((in.flow == FLOW_CALL || tail) && in.target != RVA_NONE) {
                    const u32 cf = an_func_at(a, in.target);
                    if (cf != NONE && cf != src)
                        add(cf, tr || is_dllmain_dispatch_name(a->funcs[cf].name));
                }
            }
        }
    };
    const u32 before_d1 = n;
    add_callees(e, entry_trusted);
    const u32 after_d1 = n;
    for (u32 k = before_d1; k < after_d1; ++k)
        if (a->funcs[cand[k]].insn_count <= 48) add_callees(cand[k], trusted[k]);
    add(e, entry_trusted);

    // 1. Exact CRT dispatch rollback pattern (`DllMain(h, reason, r)` followed on conditional failure by `DllMain(h, 0, r)`).
    for (u32 k = 0; k < n; ++k) {
        u32 ci = NONE;
        if (!scan_dll_dispatch(S, cand[k], &ci)) continue;
        *out = { a->insns[ci].target, a->insns[ci].rva, EM_DLLMAIN };
        return true;
    }
    // 2. Direct cookie-init wrapper (`if (reason == 1) __security_init_cookie(); return DllMain(...);`, e.g. ucrtbase.dll).
    u32 cookie_target_ci = NONE;
    const Func& ef = a->funcs[e];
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
            cookie_target_ci = target_ci;
            const u32 target_fn = an_func_at(a, a->insns[target_ci].target);
            if (target_fn == NONE || !is_crt_dllmain_helper(a, target_fn)) {
                *out = { a->insns[target_ci].target, a->insns[target_ci].rva, EM_DLLMAIN };
                return true;
            }
        }
    }
    // 3. Fallback scored scan for CRT dispatchers without a visible attach-failure rollback call.
    for (u32 k = 0; k < n; ++k) {
        Rva rva = RVA_NONE, call = RVA_NONE;
        if (scan_dllmain_func(S, cand[k], trusted[k], &rva, &call)) {
            *out = { rva, call, EM_DLLMAIN };
            return true;
        }
    }
    if (cookie_target_ci != NONE) {
        *out = { a->insns[cookie_target_ci].target, a->insns[cookie_target_ci].rva, EM_DLLMAIN };
        return true;
    }
    return false;
}

// ---- ELF _start -> __libc_start_main ----------------------------------------------------------------------

bool is_libc_start_name(const char* n) {
    return n && (!strncmp(n, "__libc_start_main", 17) || !strncmp(n, "__uClibc_main", 13));
}

// x64: value of the main argument of `call __libc_start_main` in rdi, as a function start.
Rva libc_main_arg_x64(const EmScan* S, u32 ci) {
    const Analysis* a = S->a;
    const u32 blk = a->insns[ci].block;
    for (u32 i = ci, steps = 0; i > 0 && steps < 16; ++steps) {
        const Insn* in = insn_at(a, --i);
        EmDec d;
        if (!in || in->block != blk || is_call_flow(in->flow) || !decode(S, in->rva, &d)) return RVA_NONE;
        if (dst_reg(S, d) != ZYDIS_REGISTER_RDI) continue;
        Rva v = RVA_NONE;
        if (d.in.mnemonic == ZYDIS_MNEMONIC_LEA) v = in->target;
        else if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
            v = image_rva(S->img, d.op[1].imm.value.u);
        else if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && in->target != RVA_NONE) {
            u64 ptr = 0;
            if (image_read_ptr(S->img, in->target, &ptr)) v = image_rva(S->img, ptr);
        }
        return v != RVA_NONE && an_func_at(a, v) != NONE ? v : RVA_NONE;
    }
    return RVA_NONE;
}

bool find_elf_main_x86(const EmScan* S, u32 e, EntryMain* out) {
    const Analysis* a = S->a;
    const Image* img = S->img;
    const Func& f = a->funcs[e];
    u32 reg_val[8] = {};
    bool reg_valid[8] = {};
    if (img->elf && img->elf->got != RVA_NONE) {
        reg_val[3] = (u32)(img->base + img->elf->got);
        reg_valid[3] = true;
    }
    bool pending_call5 = false;
    u32 call5_va = 0;
    Rva last_push = RVA_NONE;

    for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (in.len == 5 && (u64)in.rva + 5 <= img->mem_size && img->mem[in.rva] == 0xE8 && !img->mem[in.rva + 1] &&
                !img->mem[in.rva + 2] && !img->mem[in.rva + 3] && !img->mem[in.rva + 4]) {
                pending_call5 = true;
                call5_va = (u32)(img->base + in.rva + 5);
                continue;
            }
            EmDec d;
            if (!decode(S, in.rva, &d)) continue;
            if (pending_call5) {
                pending_call5 = false;
                if (d.in.mnemonic == ZYDIS_MNEMONIC_POP && d.in.operand_count_visible >= 1 &&
                    d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const u8 r = gpr_index(S, d.op[0].reg.value);
                    if (r < 8 && r != 4) {
                        reg_val[r] = call5_va;
                        reg_valid[r] = true;
                        continue;
                    }
                }
            }
            if (in.flow == FLOW_CALL && in.target != RVA_NONE) {
                const u8 tr = get_pc_thunk_reg(img, in.target);
                if (tr < 8) {
                    reg_val[tr] = (u32)(img->base + in.rva + in.len);
                    reg_valid[tr] = true;
                    continue;
                }
            }
            if (is_call_flow(in.flow) || in.flow == FLOW_JMP || in.flow == FLOW_JMP_IND) {
                const char* n = call_target_name(a, in);
                if (!n && (in.flow == FLOW_CALL_IND || in.flow == FLOW_JMP_IND) &&
                    d.in.operand_count_visible >= 1 && d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                    d.op[0].mem.index == ZYDIS_REGISTER_NONE) {
                    const u8 base = gpr_index(S, d.op[0].mem.base);
                    if (base < 8 && reg_valid[base]) {
                        const Rva slot = image_rva(img, (u64)(u32)(reg_val[base] + (u32)d.op[0].mem.disp.value));
                        if (slot != RVA_NONE) {
                            if (const Symbol* s = program_symbol_at(a->prog, slot)) n = s->display;
                        }
                    }
                }
                if (is_libc_start_name(n)) {
                    if (last_push == RVA_NONE || an_func_at(a, last_push) == NONE) return false;
                    *out = { last_push, in.rva, EM_MAIN };
                    return true;
                }
                if (is_call_flow(in.flow)) {
                    reg_valid[0] = reg_valid[1] = reg_valid[2] = false;
                    continue;
                }
            }
            if (d.in.mnemonic == ZYDIS_MNEMONIC_ADD && d.in.operand_count_visible >= 2 &&
                d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                const u8 r = gpr_index(S, d.op[0].reg.value);
                if (r < 8 && reg_valid[r]) reg_val[r] = (u32)(reg_val[r] + (u32)d.op[1].imm.value.s);
                continue;
            }
            if (d.in.mnemonic == ZYDIS_MNEMONIC_LEA && d.in.operand_count_visible >= 2 &&
                d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                d.op[1].mem.index == ZYDIS_REGISTER_NONE) {
                const u8 dst = gpr_index(S, d.op[0].reg.value);
                const u8 base = gpr_index(S, d.op[1].mem.base);
                if (dst < 8) {
                    if (in.target != RVA_NONE) {
                        reg_val[dst] = (u32)(img->base + in.target);
                        reg_valid[dst] = true;
                    } else if (base < 8 && reg_valid[base]) {
                        reg_val[dst] = (u32)(reg_val[base] + (u32)d.op[1].mem.disp.value);
                        reg_valid[dst] = true;
                    } else {
                        reg_valid[dst] = false;
                    }
                }
                continue;
            }
            if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.in.operand_count_visible >= 2 &&
                d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                const u8 dst = gpr_index(S, d.op[0].reg.value);
                if (dst < 8) {
                    if (d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                        reg_val[dst] = (u32)d.op[1].imm.value.u;
                        reg_valid[dst] = true;
                    } else if (d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        const u8 src = gpr_index(S, d.op[1].reg.value);
                        if (src < 8) { reg_val[dst] = reg_val[src]; reg_valid[dst] = reg_valid[src]; }
                        else reg_valid[dst] = false;
                    } else if (d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[1].mem.index == ZYDIS_REGISTER_NONE) {
                        Rva slot = in.target;
                        if (slot == RVA_NONE) {
                            const u8 base = gpr_index(S, d.op[1].mem.base);
                            if (base < 8 && reg_valid[base])
                                slot = image_rva(img, (u64)(u32)(reg_val[base] + (u32)d.op[1].mem.disp.value));
                        }
                        const Rva code = read_x86_got_target(S, slot);
                        if (code != RVA_NONE) {
                            reg_val[dst] = (u32)(img->base + code);
                            reg_valid[dst] = true;
                        } else {
                            reg_valid[dst] = false;
                        }
                    } else {
                        reg_valid[dst] = false;
                    }
                }
                continue;
            }
            if (d.in.mnemonic == ZYDIS_MNEMONIC_PUSH && d.in.operand_count_visible >= 1) {
                if (d.op[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    const Rva v = image_rva(img, (u32)d.op[0].imm.value.u);
                    last_push = (v != RVA_NONE && an_func_at(a, v) != NONE) ? v : RVA_NONE;
                } else if (d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const u8 r = gpr_index(S, d.op[0].reg.value);
                    Rva v = RVA_NONE;
                    if (r < 8 && reg_valid[r]) {
                        v = image_rva(img, (u64)reg_val[r]);
                        if (v == RVA_NONE && reg_val[r] > 0 && reg_val[r] < img->mem_size) v = (Rva)reg_val[r];
                    }
                    last_push = (v != RVA_NONE && an_func_at(a, v) != NONE) ? v : RVA_NONE;
                } else if (d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    Rva slot = in.target;
                    if (slot == RVA_NONE && d.op[0].mem.index == ZYDIS_REGISTER_NONE) {
                        const u8 base = gpr_index(S, d.op[0].mem.base);
                        if (base < 8 && reg_valid[base])
                            slot = image_rva(img, (u64)(u32)(reg_val[base] + (u32)d.op[0].mem.disp.value));
                    }
                    last_push = read_x86_got_target(S, slot);
                } else {
                    last_push = RVA_NONE;
                }
                continue;
            }
            for (u32 k = 0; k < d.in.operand_count_visible; ++k) {
                if (d.op[k].type == ZYDIS_OPERAND_TYPE_REGISTER && (d.op[k].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                    const u8 r = gpr_index(S, d.op[k].reg.value);
                    if (r < 8 && r != 4) reg_valid[r] = false;
                }
            }
        }
    }
    return false;
}

bool find_elf_main(const EmScan* S, EntryMain* out) {
    const Analysis* a = S->a;
    const u32 e = an_func_at(a, S->img->entry);
    if (e == NONE) return false;
    if (!S->x64) return find_elf_main_x86(S, e, out);
    const Func& f = a->funcs[e];
    for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (!is_call_flow(in.flow) && in.flow != FLOW_JMP && in.flow != FLOW_JMP_IND) continue;
            if (!is_libc_start_name(call_target_name(a, in))) continue;
            const Rva m = libc_main_arg_x64(S, i);
            if (m == RVA_NONE) return false;
            *out = { m, in.rva, EM_MAIN };
            return true;
        }
    }
    return false;
}

// ---- Go (`main.main`) and Rust (`std::rt::lang_start`) ----------------------------------------------------

bool find_go_main(const Analysis* a, EntryMain* out) {
    if (const Symbol* s = program_symbol_named(a->prog, "main.main")) {
        if (an_func_at(a, s->rva) != NONE) {
            *out = { s->rva, RVA_NONE, EM_MAIN };
            return true;
        }
    }
    for (u32 f = 0; f < a->func_count; ++f) {
        if (a->funcs[f].name && !strcmp(a->funcs[f].name, "main.main")) {
            *out = { a->funcs[f].start, RVA_NONE, EM_MAIN };
            return true;
        }
    }
    return false;
}

Rva find_named_main_func(const Analysis* a) {
    static const char* const names[] = { "main", "_main" };
    for (const char* nm : names) {
        if (const Symbol* s = program_symbol_named(a->prog, nm))
            if (an_func_at(a, s->rva) != NONE) return s->rva;
    }
    for (u32 f = 0; f < a->func_count; ++f) {
        const char* nm = a->funcs[f].name;
        if (nm && (!strcmp(nm, "main") || !strcmp(nm, "_main"))) return a->funcs[f].start;
    }
    return RVA_NONE;
}

// Extracts the code pointer passed as arg 0 to `lang_start` inside a small Rust C `main` shim.
Rva rust_lang_start_arg0(const EmScan* S, u32 ci) {
    const Analysis* a = S->a;
    const Image* img = S->img;
    const u32 blk = a->insns[ci].block;
    if (S->x64) {
        const bool win64 = img->abi == ABI_WIN64 || img->format == FMT_PE;
        const ZydisRegister arg0 = win64 ? ZYDIS_REGISTER_RCX : ZYDIS_REGISTER_RDI;
        for (u32 i = ci, steps = 0; i > 0 && steps < 16; ++steps) {
            const Insn* in = insn_at(a, --i);
            EmDec d;
            if (!in || in->block != blk || is_call_flow(in->flow) || !decode(S, in->rva, &d)) return RVA_NONE;
            if (dst_reg(S, d) != arg0) continue;
            Rva v = RVA_NONE;
            if (d.in.mnemonic == ZYDIS_MNEMONIC_LEA) v = in->target;
            else if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                v = image_rva(img, d.op[1].imm.value.u);
            else if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && in->target != RVA_NONE) {
                u64 ptr = 0;
                if (image_read_ptr(img, in->target, &ptr)) v = image_rva(img, ptr);
            }
            return v;
        }
        return RVA_NONE;
    }
    // x86: last push before `call lang_start` (or `mov [esp], imm/reg`), resolving a pushed reg backwards in the block.
    ZydisRegister track_reg = ZYDIS_REGISTER_NONE;
    for (u32 i = ci, steps = 0; i > 0 && steps < 16; ++steps) {
        const Insn* in = insn_at(a, --i);
        EmDec d;
        if (!in || in->block != blk || is_call_flow(in->flow) || !decode(S, in->rva, &d)) return RVA_NONE;
        if (track_reg != ZYDIS_REGISTER_NONE) {
            if (dst_reg(S, d) != track_reg) continue;
            if (d.in.mnemonic == ZYDIS_MNEMONIC_LEA) return in->target;
            if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                return image_rva(img, (u32)d.op[1].imm.value.u);
            if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && in->target != RVA_NONE)
                return read_x86_got_target(S, in->target);
            return RVA_NONE;
        }
        if (d.in.mnemonic == ZYDIS_MNEMONIC_PUSH && d.in.operand_count_visible >= 1) {
            if (d.op[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) return image_rva(img, (u32)d.op[0].imm.value.u);
            if (d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY && in->target != RVA_NONE) return read_x86_got_target(S, in->target);
            if (d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                track_reg = family(S, d.op[0].reg.value);
                continue;
            }
            return RVA_NONE;
        }
        if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.in.operand_count_visible >= 2 &&
            d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[0].mem.base == ZYDIS_REGISTER_ESP &&
            d.op[0].mem.index == ZYDIS_REGISTER_NONE && d.op[0].mem.disp.value == 0) {
            if (d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) return image_rva(img, (u32)d.op[1].imm.value.u);
            if (d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                track_reg = family(S, d.op[1].reg.value);
                continue;
            }
            return RVA_NONE;
        }
    }
    return RVA_NONE;
}

bool unwrap_rust_lang_start(const EmScan* S, Rva c_main, Rva* user_main, Rva* call_rva) {
    const Analysis* a = S->a;
    const u32 f = an_func_at(a, c_main);
    if (f == NONE || a->funcs[f].insn_count > 24) return false;
    const Func& fn = a->funcs[f];
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (!is_call_flow(in.flow) && in.flow != FLOW_JMP && in.flow != FLOW_JMP_IND) continue;
            if (!target_name_contains(a, in.target, "lang_start")) continue;
            const Rva target = rust_lang_start_arg0(S, i);
            if (target != RVA_NONE && target != c_main && an_func_at(a, target) != NONE) {
                *user_main = target;
                *call_rva = in.rva;
                return true;
            }
        }
    }
    return false;
}

// ---- ARM64 & ARM32 ELF `_start` and ARM64 PE CRT recognizers ----------------------------------------------

bool a64_dec(const Image* img, Rva rva, Arm64Insn* out) {
    if (rva >= img->mem_size) return false;
    const u32 left = img->mem_size - rva;
    return arm64_decode_full(img->mem + rva, left < 4 ? left : 4, img->base + rva, out) != 0;
}

bool a64_writes_gpr(const Arm64Insn& ai, u8* out_reg) {
    if (ai.nops == 0 || ai.mem_access == MEM_WRITE) return false;
    if (ai.op == A64_CMP || ai.op == A64_CMN || ai.op == A64_TST ||
        ai.op == A64_CBZ || ai.op == A64_CBNZ || ai.op == A64_TBZ || ai.op == A64_TBNZ ||
        ai.op == A64_BR || ai.op == A64_BLR || ai.op == A64_RET)
        return false;
    const Arm64Operand& d = ai.ops[0];
    if (d.kind != A64O_REG || (d.reg_class != A64R_X && d.reg_class != A64R_W) || d.reg >= 31) return false;
    *out_reg = d.reg;
    return true;
}

Rva read_arm_slot_func(const Analysis* a, Rva slot) {
    const Image* img = &a->prog->img;
    if (slot == RVA_NONE) return RVA_NONE;
    u64 ptr = 0;
    if (image_read_ptr(img, slot, &ptr)) {
        if (img->arch == ARCH_ARM32) ptr &= ~1ull;
        const Rva v = image_rva(img, ptr);
        if (v != RVA_NONE && an_func_at(a, v) != NONE) return v;
    }
    u32 first = 0;
    const u32 nx = an_xrefs_from(a, slot, &first);
    for (u32 k = 0; k < nx; ++k) {
        const Xref& x = a->xrefs[a->xrefs_by_from[first + k]];
        if (x.kind == XREF_DATA_PTR && an_func_at(a, x.to) != NONE) return x.to;
    }
    return RVA_NONE;
}

bool find_elf_main_arm64(const Analysis* a, EntryMain* out) {
    const Image* img = &a->prog->img;
    const u32 e = an_func_at(a, img->entry);
    if (e == NONE) return false;
    const Func& f = a->funcs[e];
    u64 page[31] = {};
    bool has_page[31] = {};
    Rva val[31];
    for (u32 r = 0; r < 31; ++r) val[r] = RVA_NONE;

    for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (is_call_flow(in.flow) || in.flow == FLOW_JMP || in.flow == FLOW_JMP_IND) {
                if (is_libc_start_name(call_target_name(a, in))) {
                    if (val[0] != RVA_NONE && an_func_at(a, val[0]) != NONE) {
                        *out = { val[0], in.rva, EM_MAIN };
                        return true;
                    }
                    return false;
                }
                if (is_call_flow(in.flow)) {
                    for (u32 r = 0; r <= 18; ++r) { has_page[r] = false; val[r] = RVA_NONE; }
                }
                continue;
            }
            Arm64Insn ai;
            if (!a64_dec(img, in.rva, &ai)) continue;
            u8 rd = 0;
            if (!a64_writes_gpr(ai, &rd)) continue;
            if (ai.op == A64_ADRP) {
                const u64 pva = ai.target != ~0ull ? ai.target
                              : (ai.nops >= 2 && ai.ops[1].kind == A64O_ADDR ? (u64)ai.ops[1].imm : ~0ull);
                page[rd] = pva;
                has_page[rd] = pva != ~0ull;
                val[rd] = RVA_NONE;
            } else if (ai.op == A64_ADR) {
                const u64 tva = ai.target != ~0ull ? ai.target
                              : (ai.nops >= 2 && ai.ops[1].kind == A64O_ADDR ? (u64)ai.ops[1].imm : ~0ull);
                has_page[rd] = false;
                val[rd] = in.target != RVA_NONE ? in.target : (tva != ~0ull ? image_rva(img, tva) : RVA_NONE);
            } else if (ai.op == A64_ADD && ai.nops >= 3 && ai.ops[1].kind == A64O_REG && ai.ops[1].reg < 31 &&
                       ai.ops[2].kind == A64O_IMM) {
                const u8 rs = ai.ops[1].reg;
                Rva v = in.target;
                if (v == RVA_NONE && has_page[rs]) {
                    const u64 off = (ai.ops[2].shift == A64SH_LSL && ai.ops[2].shift_amt == 12 && ai.ops[2].imm < 0x1000)
                                  ? ((u64)ai.ops[2].imm << 12) : (u64)ai.ops[2].imm;
                    v = image_rva(img, page[rs] + off);
                }
                has_page[rd] = false;
                val[rd] = v;
            } else if ((ai.op == A64_LDR || ai.op == A64_LDUR) && ai.nops >= 2 && ai.ops[1].kind == A64O_MEM) {
                Rva slot = in.target;
                if (slot == RVA_NONE) {
                    const Arm64Operand& m = ai.ops[1];
                    if (m.addr_mode == A64M_LITERAL) slot = image_rva(img, (u64)m.imm);
                    else if (m.idx_reg == 0xFF && m.reg < 31 && has_page[m.reg])
                        slot = image_rva(img, page[m.reg] + (u64)m.imm);
                }
                has_page[rd] = false;
                val[rd] = read_arm_slot_func(a, slot);
            } else if (ai.op == A64_MOV && ai.nops >= 2 && ai.ops[1].kind == A64O_REG && ai.ops[1].reg < 31) {
                const u8 rs = ai.ops[1].reg;
                page[rd] = page[rs];
                has_page[rd] = has_page[rs];
                val[rd] = val[rs];
            } else {
                has_page[rd] = false;
                val[rd] = RVA_NONE;
            }
        }
    }
    return false;
}

bool find_elf_main_arm32(const Analysis* a, EntryMain* out) {
    const Image* img = &a->prog->img;
    const u32 e = an_func_at(a, img->entry);
    if (e == NONE) return false;
    const Func& f = a->funcs[e];
    u32 rval[16] = {};
    bool rok[16] = {};
    Rva rrva[16];
    for (u32 r = 0; r < 16; ++r) rrva[r] = RVA_NONE;

    for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
        const Block& blk = a->blocks[b];
        const bool thumb = an_isa_at(a, blk.start) == ISA_THUMB;
        u8 it_state = 0;
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (is_call_flow(in.flow) || in.flow == FLOW_JMP || in.flow == FLOW_JMP_IND) {
                if (is_libc_start_name(call_target_name(a, in))) {
                    Rva m = rrva[0];
                    if (m == RVA_NONE && rok[0]) m = image_rva(img, (u64)(rval[0] & ~1u));
                    if (m != RVA_NONE && an_func_at(a, m) != NONE) {
                        *out = { m, in.rva, EM_MAIN };
                        return true;
                    }
                    return false;
                }
                if (is_call_flow(in.flow)) {
                    for (u32 r = 0; r < 4; ++r) { rok[r] = false; rrva[r] = RVA_NONE; }
                }
                continue;
            }
            if (in.rva >= img->mem_size) continue;
            const u32 left = img->mem_size - in.rva;
            Arm32Insn ai;
            if (!arm32_decode_full(img->mem + in.rva, left < 4 ? left : 4, img->base + in.rva, thumb, &ai, &it_state))
                continue;
            if (ai.nops == 0 || ai.mem_access == MEM_WRITE || ai.ops[0].kind != A32O_REG ||
                ai.ops[0].reg_class != A32R_GPR || ai.ops[0].reg >= 15)
                continue;
            const u8 rd = ai.ops[0].reg;
            if (ai.op == A32_LDR && ai.nops >= 2 && ai.ops[1].kind == A32O_MEM) {
                const Arm32Operand& m = ai.ops[1];
                if (m.addr_mode == A32M_LITERAL) {
                    const Rva lit = in.target != RVA_NONE ? in.target : image_rva(img, (u64)m.imm);
                    rok[rd] = false;
                    rrva[rd] = RVA_NONE;
                    if (lit != RVA_NONE && (u64)lit + 4 <= img->mem_size) {
                        u32 w = 0;
                        memcpy(&w, img->mem + lit, 4);
                        rval[rd] = w;
                        rok[rd] = true;
                        rrva[rd] = read_arm_slot_func(a, lit);
                    }
                } else if (m.reg_class == A32R_GPR && m.reg < 15 && rok[m.reg]) {
                    u32 addr = rval[m.reg];
                    bool ok_addr = true;
                    if (m.idx_reg != 0xFF) {
                        if (m.idx_reg < 15 && rok[m.idx_reg])
                            addr = m.neg_idx ? (addr - rval[m.idx_reg]) : (addr + rval[m.idx_reg]);
                        else ok_addr = false;
                    } else {
                        addr += (u32)(i32)m.imm;
                    }
                    rok[rd] = false;
                    rrva[rd] = ok_addr ? read_arm_slot_func(a, image_rva(img, (u64)addr)) : RVA_NONE;
                } else {
                    rok[rd] = false;
                    rrva[rd] = RVA_NONE;
                }
            } else if (ai.op == A32_MOVW && ai.nops >= 2 && ai.ops[1].kind == A32O_IMM) {
                rval[rd] = (u32)ai.ops[1].imm & 0xFFFFu;
                rok[rd] = true;
                rrva[rd] = RVA_NONE;
            } else if (ai.op == A32_MOVT && ai.nops >= 2 && ai.ops[1].kind == A32O_IMM && rok[rd]) {
                rval[rd] = (rval[rd] & 0xFFFFu) | (((u32)ai.ops[1].imm & 0xFFFFu) << 16);
                rrva[rd] = RVA_NONE;
            } else if (ai.op == A32_ADR && ai.target != ~0ull) {
                rval[rd] = (u32)ai.target;
                rok[rd] = true;
                rrva[rd] = image_rva(img, ai.target & ~1ull);
            } else if (ai.op == A32_ADD && ai.nops >= 2) {
                // PIC `add rd, pc, rn` or `add rd, rd, pc`
                const u32 pc_va = (u32)(img->base + in.rva + (thumb ? 4u : 8u));
                const Arm32Operand& s1 = ai.nops >= 3 ? ai.ops[1] : ai.ops[0];
                const Arm32Operand& s2 = ai.nops >= 3 ? ai.ops[2] : ai.ops[1];
                if (s1.kind == A32O_REG && s1.reg_class == A32R_GPR && s2.kind == A32O_REG && s2.reg_class == A32R_GPR) {
                    if (s1.reg == 15 && s2.reg < 15 && rok[s2.reg]) {
                        rval[rd] = pc_va + rval[s2.reg];
                        rok[rd] = true;
                        rrva[rd] = RVA_NONE;
                    } else if (s2.reg == 15 && s1.reg < 15 && rok[s1.reg]) {
                        rval[rd] = pc_va + rval[s1.reg];
                        rok[rd] = true;
                        rrva[rd] = RVA_NONE;
                    } else if (s1.reg < 15 && s2.reg < 15 && rok[s1.reg] && rok[s2.reg]) {
                        rval[rd] = rval[s1.reg] + rval[s2.reg];
                        rok[rd] = true;
                        rrva[rd] = RVA_NONE;
                    } else {
                        rok[rd] = false;
                        rrva[rd] = RVA_NONE;
                    }
                } else if (s1.kind == A32O_REG && s1.reg_class == A32R_GPR && s1.reg < 15 && rok[s1.reg] &&
                           s2.kind == A32O_IMM) {
                    rval[rd] = rval[s1.reg] + (u32)(i32)s2.imm;
                    rok[rd] = true;
                    rrva[rd] = RVA_NONE;
                } else {
                    rok[rd] = false;
                    rrva[rd] = RVA_NONE;
                }
            } else if (ai.op == A32_MOV && ai.nops >= 2 && ai.ops[1].kind == A32O_REG && ai.ops[1].reg_class == A32R_GPR &&
                       ai.ops[1].reg < 15) {
                const u8 rs = ai.ops[1].reg;
                rval[rd] = rval[rs];
                rok[rd] = rok[rs];
                rrva[rd] = rrva[rs];
            } else {
                rok[rd] = false;
                rrva[rd] = RVA_NONE;
            }
        }
    }
    return false;
}

bool a64_zeroes(const Arm64Insn& ai) {
    if ((ai.op == A64_MOV || ai.op == A64_MOVZ) && ai.nops >= 2) {
        if (ai.ops[1].kind == A64O_IMM && ai.ops[1].imm == 0) return true;
        if (ai.ops[1].kind == A64O_REG && (ai.ops[1].reg_class == A64R_X || ai.ops[1].reg_class == A64R_W) &&
            ai.ops[1].reg == 31)
            return true;
    }
    if ((ai.op == A64_EOR || ai.op == A64_SUB) && ai.nops >= 3 && ai.ops[1].kind == A64O_REG &&
        ai.ops[2].kind == A64O_REG && ai.ops[1].reg == ai.ops[2].reg)
        return true;
    return false;
}

bool a64_result_kept(const Analysis* a, const Insn& call) {
    const Image* img = &a->prog->img;
    Rva at = call.rva + call.len;
    for (u32 n = 0; n < 4; ++n) {
        Arm64Insn ai;
        if (!a64_dec(img, at, &ai)) return false;
        at += 4;
        if (ai.op == A64_STR || ai.op == A64_STUR || ai.op == A64_STP) {
            if (ai.nops >= 1 && ai.ops[0].kind == A64O_REG &&
                (ai.ops[0].reg_class == A64R_X || ai.ops[0].reg_class == A64R_W) && ai.ops[0].reg == 0)
                return true;
        }
        if (ai.op == A64_MOV && ai.nops >= 2 && ai.ops[0].kind == A64O_REG && ai.ops[1].kind == A64O_REG &&
            (ai.ops[1].reg_class == A64R_X || ai.ops[1].reg_class == A64R_W) && ai.ops[1].reg == 0) {
            if (ai.ops[0].reg >= 19 && ai.ops[0].reg <= 28) return true;    // saved to callee-saved reg
        }
        if (ai.flow == FLOW_CALL || ai.flow == FLOW_CALL_NORET) return true; // exit(main(...)) with X0 intact
        u8 rd = 0;
        if ((a64_writes_gpr(ai, &rd) && rd == 0) || ai.flow == FLOW_RET || ai.flow == FLOW_JMP || ai.flow == FLOW_JCC)
            return false;
    }
    return false;
}

u8 a64_call_shape(const Analysis* a, u32 ci, u32* provider) {
    const Image* img = &a->prog->img;
    const u32 blk = a->insns[ci].block;
    *provider = NONE;
    enum { W_NONE, W_ZERO, W_BASE, W_OTHER };
    u8 x[4] = { W_NONE, W_NONE, W_NONE, W_NONE };
    bool x2_from_x0 = false;
    u32 i = ci, steps = 0;
    while (i > 0 && steps < 16) {
        const Insn* in = insn_at(a, i - 1);
        if (!in || in->block != blk || is_call_flow(in->flow)) break;
        --i;
        ++steps;
        Arm64Insn ai;
        if (!a64_dec(img, in->rva, &ai)) return EM_NONE;
        u8 rd = 0;
        if (!a64_writes_gpr(ai, &rd) || rd >= 4 || x[rd] != W_NONE) continue;
        if (a64_zeroes(ai)) x[rd] = W_ZERO;
        else if ((ai.op == A64_ADR || ai.op == A64_ADRP || ai.op == A64_ADD) && in->target == 0) x[rd] = W_BASE;
        else if (ai.op == A64_ADRP && ai.target == img->base) x[rd] = W_BASE;
        else x[rd] = W_OTHER;
        if (rd == 2 && ai.op == A64_MOV && ai.nops >= 2 && ai.ops[1].kind == A64O_REG && ai.ops[1].reg == 0)
            x2_from_x0 = true;
    }
    if (x[0] == W_BASE && x[1] == W_ZERO && x[2] != W_NONE && x[3] != W_NONE) {
        if (x2_from_x0 && i > 0) {
            const Insn* p = insn_at(a, i - 1);
            if (p && p->block == blk && is_call_flow(p->flow)) *provider = i - 1;
        }
        return EM_WINMAIN;
    }
    if (x[0] == W_OTHER && x[1] == W_OTHER && x[2] == W_OTHER && x[3] == W_NONE) return EM_MAIN;
    return EM_NONE;
}

int width_from_names_an(const Analysis* a, u32 func, u32 ci) {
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

bool find_pe_main_arm64(const Analysis* a, EntryMain* out) {
    const Image* img = &a->prog->img;
    const u32 e = an_func_at(a, img->entry);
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
        if (nm && (!strcmp(nm, "__scrt_common_main_seh") || !strcmp(nm, "__tmainCRTStartup") ||
                   !strcmp(nm, "__scrt_common_main")))
            add(f);
    }
    const Func& ef = a->funcs[e];
    for (u32 b = ef.first_block; b < ef.first_block + ef.block_count; ++b) {
        const Block& blk = a->blocks[b];
        if (!blk.insn_count) continue;
        const Insn& last = a->insns[blk.first_insn + blk.insn_count - 1];
        if ((blk.flags & BLK_TAILCALL) && last.flow == FLOW_JMP && last.target != RVA_NONE) add(an_func_at(a, last.target));
    }
    add(e);
    if (ef.insn_count <= 24) {
        for (u32 b = ef.first_block; b < ef.first_block + ef.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i)
                if (a->insns[i].flow == FLOW_CALL && a->insns[i].target != RVA_NONE) add(an_func_at(a, a->insns[i].target));
        }
    }
    for (u32 k = 0; k < n; ++k) {
        const Func& f = a->funcs[cand[k]];
        u32 hits = 0;
        EmHit h = {};
        for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const Insn& in = a->insns[i];
                if ((in.flow != FLOW_CALL && in.flow != FLOW_CALL_NORET) || in.target == RVA_NONE) continue;
                const u32 callee = an_func_at(a, in.target);
                if (callee == NONE || callee == cand[k]) continue;
                u32 provider = NONE;
                const u8 kind = a64_call_shape(a, i, &provider);
                if (kind == EM_NONE || !a64_result_kept(a, in)) continue;
                if (++hits > 1) { hits = 2; break; }
                h = { i, kind, provider };
            }
            if (hits > 1) break;
        }
        if (hits != 1) continue;
        int wide = width_from_names_an(a, cand[k], h.call);
        if (wide < 0 && h.kind == EM_WINMAIN && h.provider != NONE) {
            const char* pn = call_target_name(a, a->insns[h.provider]);
            if (pn) wide = (strstr(pn, "wide") || strstr(pn, "wcmdln")) ? 1 : 0;
        }
        out->rva = a->insns[h.call].target;
        out->call = a->insns[h.call].rva;
        out->kind = (u8)(h.kind == EM_WINMAIN ? (wide > 0 ? EM_WWINMAIN : EM_WINMAIN) : (wide > 0 ? EM_WMAIN : EM_MAIN));
        return true;
    }
    return false;
}

bool a64_dllmain_call_shape(const Analysis* a, u32 ci) {
    const Image* img = &a->prog->img;
    const u32 blk = a->insns[ci].block;
    bool x0 = false, x1 = false, x2 = false, x3 = false;
    for (u32 i = ci, steps = 0; i > 0 && steps < 14; ++steps) {
        const Insn* in = insn_at(a, --i);
        if (!in || in->block != blk || is_call_flow(in->flow)) break;
        Arm64Insn ai;
        if (!a64_dec(img, in->rva, &ai)) return false;
        u8 rd = 0;
        if (!a64_writes_gpr(ai, &rd)) continue;
        if (rd == 0) x0 = true;
        else if (rd == 1) x1 = true;
        else if (rd == 2) x2 = true;
        else if (rd == 3) x3 = true;
    }
    return x0 && x1 && x2 && !x3;
}

bool find_pe_dllmain_arm64(const Analysis* a, EntryMain* out) {
    const Image* img = &a->prog->img;
    const u32 e = an_func_at(a, img->entry);
    if (e == NONE) return false;
    u32 cand[24];
    bool trusted[24];
    u32 n = 0;
    auto add = [&](u32 f, bool tr) {
        if (f == NONE) return;
        for (u32 k = 0; k < n; ++k)
            if (cand[k] == f) { if (tr) trusted[k] = true; return; }
        if (n < ARRAY_COUNT(cand)) { cand[n] = f; trusted[n] = tr; ++n; }
    };
    for (u32 f = 0; f < a->func_count; ++f)
        if (a->funcs[f].name && strstr(a->funcs[f].name, "dllmain_dispatch")) add(f, true);
    for (u32 f = 0; f < a->func_count; ++f)
        if (a->funcs[f].name && strstr(a->funcs[f].name, "DllMainCRTStartup")) add(f, true);
    const bool entry_trusted = is_dllmain_dispatch_name(a->funcs[e].name) || func_calls_security_cookie(a, e);
    auto add_callees = [&](u32 src, bool tr) {
        const Func& sf = a->funcs[src];
        for (u32 b = sf.first_block; b < sf.first_block + sf.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const Insn& in = a->insns[i];
                const bool tail = (blk.flags & BLK_TAILCALL) && in.flow == FLOW_JMP;
                if ((in.flow == FLOW_CALL || tail) && in.target != RVA_NONE) {
                    const u32 cf = an_func_at(a, in.target);
                    if (cf != NONE && cf != src) add(cf, tr || is_dllmain_dispatch_name(a->funcs[cf].name));
                }
            }
        }
    };
    const u32 d1 = n;
    add_callees(e, entry_trusted);
    const u32 d2 = n;
    for (u32 k = d1; k < d2; ++k)
        if (a->funcs[cand[k]].insn_count <= 48) add_callees(cand[k], trusted[k]);
    add(e, entry_trusted);

    for (u32 ci_idx = 0; ci_idx < n; ++ci_idx) {
        const u32 func = cand[ci_idx];
        const bool tr = trusted[ci_idx];
        const Func& f = a->funcs[func];
        DmCand cands[16];
        u32 cn = 0;
        auto find_or_add = [&](u32 callee, u32 ci) -> DmCand* {
            for (u32 k = 0; k < cn; ++k)
                if (cands[k].callee == callee) return &cands[k];
            if (cn == ARRAY_COUNT(cands)) return nullptr;
            cands[cn] = { callee, ci, 0, false, false, false, false };
            return &cands[cn++];
        };
        for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const Insn& in = a->insns[i];
                if ((in.flow != FLOW_CALL && in.flow != FLOW_CALL_NORET) || in.target == RVA_NONE) continue;
                const u32 callee = an_func_at(a, in.target);
                if (callee == NONE || callee == func || a->funcs[callee].start == img->entry || is_crt_dllmain_helper(a, callee))
                    continue;
                if (!a64_dllmain_call_shape(a, i)) continue;
                DmCand* c = find_or_add(callee, i);
                if (!c) continue;
                ++c->call_count;
                u8 ret_reg = 0;
                const u32 end_i = blk.first_insn + blk.insn_count;
                for (u32 k = i + 1; k < end_i && k <= i + 8; ++k) {
                    if (is_call_flow(a->insns[k].flow)) break;
                    Arm64Insn ai;
                    if (!a64_dec(img, a->insns[k].rva, &ai)) break;
                    if (ai.op == A64_MOV && ai.nops >= 2 && ai.ops[0].kind == A64O_REG && ai.ops[1].kind == A64O_REG &&
                        ai.ops[1].reg == 0 && ai.ops[0].reg < 31)
                        ret_reg = ai.ops[0].reg;
                    if (ai.op == A64_CMP && ai.nops >= 2 && ai.ops[1].kind == A64O_IMM && ai.ops[1].imm == 1)
                        c->has_cmp1 = true;
                    if ((ai.op == A64_CBZ || ai.op == A64_CBNZ) && ai.nops >= 1 && ai.ops[0].kind == A64O_REG &&
                        (ai.ops[0].reg == 0 || ai.ops[0].reg == ret_reg))
                        c->has_ret_test = true;
                    if (ai.op == A64_CMP && ai.nops >= 2 && ai.ops[0].kind == A64O_REG &&
                        (ai.ops[0].reg == 0 || ai.ops[0].reg == ret_reg) && ai.ops[1].kind == A64O_IMM && ai.ops[1].imm == 0)
                        c->has_ret_test = true;
                    if (ai.flow == FLOW_RET) c->has_ret_test = true;
                }
            }
        }
        int best_score = -1000;
        u32 best = NONE;
        bool tie = false;
        for (u32 k = 0; k < cn; ++k) {
            const DmCand& c = cands[k];
            if (!tr && !c.has_rollback && !(c.has_cmp1 && cn == 1)) continue;
            int score = 0;
            if (c.has_rollback) score += 100;
            if (c.has_cmp1) score += 20;
            if (c.has_ret_test) score += 10;
            if (c.call_count >= 3) score -= 30;
            if (score < 10) continue;
            if (score > best_score) { best_score = score; best = k; tie = false; }
            else if (score == best_score) tie = true;
        }
        if (best != NONE && !tie) {
            *out = { a->funcs[cands[best].callee].start, a->insns[cands[best].first_call].rva, EM_DLLMAIN };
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
    if (!a->insn_count) return false;
    if (arch_is_arm(img->arch)) {
        if (img->is_dll) {
            if (img->arch == ARCH_ARM64 && img->format == FMT_PE && img->entry != RVA_NONE)
                return find_pe_dllmain_arm64(a, out);
            return false;
        }
        if ((img->format == FMT_PE || img->format == FMT_ELF || img->format == FMT_MACHO) && find_go_main(a, out))
            return true;
        if (img->entry != RVA_NONE) {
            if (img->arch == ARCH_ARM64 && img->format == FMT_PE) return find_pe_main_arm64(a, out);
            if (img->arch == ARCH_ARM64 && img->format == FMT_ELF) return find_elf_main_arm64(a, out);
            if (img->arch == ARCH_ARM32 && img->format == FMT_ELF) return find_elf_main_arm32(a, out);
        }
        return false;
    }
    if (img->arch != ARCH_X86 && img->arch != ARCH_X64) return false;
    EmScan S;
    S.a = a;
    S.img = img;
    S.x64 = img->arch == ARCH_X64;
    zyd_decoder(&S.dec, img->arch);
    if (img->is_dll) {
        if (img->format == FMT_PE && img->entry != RVA_NONE) return find_pe_dllmain(&S, out);
        return false;
    }
    if ((img->format == FMT_PE || img->format == FMT_ELF || img->format == FMT_MACHO) && find_go_main(a, out))
        return true;
    bool found = false;
    if (img->entry != RVA_NONE) {
        if (img->format == FMT_PE) found = find_pe_main(&S, out);
        else if (img->format == FMT_ELF) found = find_elf_main(&S, out);
    }
    if (found && out->kind == EM_MAIN) {
        Rva user_main = RVA_NONE, call_rva = RVA_NONE;
        if (unwrap_rust_lang_start(&S, out->rva, &user_main, &call_rva)) {
            out->rva = user_main;
            out->call = call_rva;
        }
        return true;
    }
    if (!found && (img->format == FMT_PE || img->format == FMT_ELF || img->format == FMT_MACHO)) {
        const Rva c_main = find_named_main_func(a);
        Rva user_main = RVA_NONE, call_rva = RVA_NONE;
        if (c_main != RVA_NONE && unwrap_rust_lang_start(&S, c_main, &user_main, &call_rva)) {
            *out = { user_main, call_rva, EM_MAIN };
            return true;
        }
    }
    return found;
}

void name_entry_main(Analysis* a) {
    EntryMain m;
    if (!an_find_main(a, &m)) return;
    try_name_func(a, m.rva, entry_main_name(m.kind));
    if (m.kind == EM_DLLMAIN && m.rva != a->prog->img.entry)
        try_name_func(a, a->prog->img.entry, "_DllMainCRTStartup");
}
