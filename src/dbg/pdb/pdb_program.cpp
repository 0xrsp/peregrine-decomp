// Program integration: load the image's matching PDB and turn its procedures / publics / data into program symbols
// (SYM_PDB) plus analysis seeds (procedure starts, function publics) and known never-returning procedures.
#include "analysis/program.h"
#include "core/sort.h"
#include "dbg/dwarf/dwarf.h"
#include "dbg/pdb/pdb.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct Cand {
    Rva rva;
    u32 prio;          // lower wins per address: procedure, data, thunk, public
    const char* name;
};
}

// x86 C decoration: "_name", "_name@8" (stdcall), "@name@8" (fastcall) -> "name". C++ ("?...") names stay decorated:
// their display form comes from the demangler (program_demangle_symbols).
static const char* undecorate_c(Arena* a, const char* name, bool x86) {
    if (!x86 || !name[0] || name[0] == '?') return name;
    if (name[0] != '_' && name[0] != '@') return name;
    const char* s = name + 1;
    size_t n = strlen(s);
    const char* at = strrchr(s, '@');
    if (at && at[1]) {
        bool digits = true;
        for (const char* c = at + 1; *c; ++c) digits &= *c >= '0' && *c <= '9';
        if (digits) n = (size_t)(at - s);
    } else if (name[0] == '@') {
        return name;
    }
    if (!n) return name;
    const char* out = arena_strdup(a, s, n);
    return out ? out : name;
}

static bool in_image(const Program* p, Rva rva) { return rva != RVA_NONE && rva < p->img.mem_size; }

static void sort_unique_rvas(Rva* v, u32* n) {
    if (*n < 2) return;
    Rva* tmp = (Rva*)malloc((size_t)*n * sizeof(Rva));
    if (tmp) radix_sort_u32(v, tmp, *n);
    free(tmp);
    u32 k = 0;
    for (u32 i = 0; i < *n; ++i)
        if (!k || v[k - 1] != v[i]) v[k++] = v[i];
    *n = k;
}

static void add_pdb_symbols(Program* p) {
    const Pdb* pdb = p->pdb;
    const bool x86 = p->img.arch == ARCH_X86;
    const u32 cap = pdb->proc_count + pdb->data_count + pdb->thunk_count + pdb->public_count;
    Cand* c = (Cand*)malloc(((size_t)cap + 1) * sizeof(Cand) * 2);
    if (!c) return;
    u32 n = 0;
    for (u32 i = 0; i < pdb->proc_count; ++i)
        if (in_image(p, pdb->procs[i].rva) && pdb->procs[i].name[0]) c[n++] = { pdb->procs[i].rva, 0, pdb->procs[i].name };
    for (u32 i = 0; i < pdb->data_count; ++i) {
        const PdbData& d = pdb->data[i];
        if ((d.kind == S_GDATA32 || d.kind == S_LDATA32) && in_image(p, d.rva) && d.name[0]) c[n++] = { d.rva, 1, d.name };
    }
    for (u32 i = 0; i < pdb->thunk_count; ++i)
        if (in_image(p, pdb->thunks[i].rva) && pdb->thunks[i].name[0]) c[n++] = { pdb->thunks[i].rva, 2, pdb->thunks[i].name };
    for (u32 i = 0; i < pdb->public_count; ++i)
        if (in_image(p, pdb->publics[i].rva) && pdb->publics[i].name[0])
            c[n++] = { pdb->publics[i].rva, 3, pdb->publics[i].name };
    radix_sort(c, c + n, n, [](const Cand& x) { return ((u64)x.rva << 8) | x.prio; });

    u32 unique = 0;
    for (u32 i = 0; i < n; ++i)
        if (!unique || c[unique - 1].rva != c[i].rva) c[unique++] = c[i];
    Symbol* syms = arena_push_array<Symbol>(&p->arena, (u64)p->sym_count + unique + 1);
    if (!syms) { free(c); return; }
    // Merge the (rva, kind)-sorted program symbols with the rva-sorted PDB names (SYM_PDB sorts last per address).
    u32 a = 0, b = 0, k = 0;
    while (a < p->sym_count || b < unique) {
        if (b == unique || (a < p->sym_count && p->syms[a].rva <= c[b].rva)) syms[k++] = p->syms[a++];
        else {
            const Cand& x = c[b++];
            syms[k++] = { x.rva, SYM_PDB, x.prio == 3 ? undecorate_c(&p->arena, x.name, x86) : x.name };
        }
    }
    p->syms = syms;
    p->sym_count = k;
    program_demangle_symbols(p);

    // Seeds: procedure starts and function publics (asm routines without procedure records).
    p->pdb_funcs = arena_push_array<Rva>(&p->arena, (u64)pdb->proc_count + pdb->public_count + 1);
    p->pdb_noreturn = arena_push_array<Rva>(&p->arena, (u64)pdb->proc_count + 1);
    if (p->pdb_funcs && p->pdb_noreturn) {
        for (u32 i = 0; i < pdb->proc_count; ++i) {
            const PdbProc& pr = pdb->procs[i];
            if (!in_image(p, pr.rva)) continue;
            p->pdb_funcs[p->pdb_func_count++] = pr.rva;
            if (pr.flags & PROC_NEVER_RETURNS) p->pdb_noreturn[p->pdb_noreturn_count++] = pr.rva;
        }
        for (u32 i = 0; i < pdb->public_count; ++i)
            if ((pdb->publics[i].flags & PUB_FUNCTION) && in_image(p, pdb->publics[i].rva))
                p->pdb_funcs[p->pdb_func_count++] = pdb->publics[i].rva;
        sort_unique_rvas(p->pdb_funcs, &p->pdb_func_count);
        sort_unique_rvas(p->pdb_noreturn, &p->pdb_noreturn_count);
    }
    free(c);
}

bool program_attach_pdb(Program* p, const wchar_t* pdb_path, char* err, u32 err_cap) {
    if (p->pdb) return true;
    wchar_t found[1024];
    if (!pdb_path) {
        if (p->img.format != FMT_PE || !p->img.debug.present) {
            snprintf(err, err_cap, "the image names no PDB");
            return false;
        }
        if (!pdb_find(&p->img.debug, p->path, found, ARRAY_COUNT(found))) {
            snprintf(err, err_cap, "no matching PDB found for %s", p->img.debug.pdb_path);
            return false;
        }
        pdb_path = found;
    }
    Pdb* pdb = (Pdb*)malloc(sizeof(Pdb));
    if (!pdb) { snprintf(err, err_cap, "out of memory"); return false; }
    if (!pdb_open(pdb, pdb_path, PDB_LOAD_ALL, err, err_cap)) {
        free(pdb);
        return false;
    }
    p->pdb = pdb;
    add_pdb_symbols(p);
    return true;
}

void program_detach_pdb(Program* p) {
    if (!p->pdb) return;
    pdb_close(p->pdb);
    free(p->pdb);
    p->pdb = nullptr;
}

// ---- frames ---------------------------------------------------------------------------------------------------

static constexpr u16 CV_EBP = 22, CV_EBX = 20, CV_RSP = 335, CV_RBP = 334, CV_R13 = 341, CV_VFRAME = 30006;
static constexpr u16 CV_ARM64_FP = 79, CV_ARM64_SP = 81;
static constexpr u16 CV_ARM_R11 = 21, CV_ARM_SP = 23;

u16 pdb_frame_reg(const Pdb* pdb, u32 proc, bool param) {
    if (proc >= pdb->proc_count) return 0;
    const u32 enc = (pdb->procs[proc].frame_flags >> (param ? 16 : 14)) & 3;    // 1 SP, 2 FP, 3 base pointer
    const Arch arch = pdb_machine_arch(pdb->machine);
    if (arch == ARCH_ARM64) {
        static const u16 arm64_regs[] = { 0, CV_ARM64_SP, CV_ARM64_FP, 0 };
        return arm64_regs[enc];
    }
    if (arch == ARCH_ARM32) {
        static const u16 arm32_regs[] = { 0, CV_ARM_SP, CV_ARM_R11, 0 };
        return arm32_regs[enc];
    }
    const bool x64 = arch == ARCH_X64;
    static const u16 x64_regs[] = { 0, CV_RSP, CV_RBP, CV_R13 };
    static const u16 x86_regs[] = { 0, CV_VFRAME, CV_EBP, CV_EBX };
    return x64 ? x64_regs[enc] : x86_regs[enc];
}

bool pdb_frame_offset(const Pdb* pdb, u32 proc, u16 cv_reg, i32 off, i32* out) {
    if (proc >= pdb->proc_count) return false;
    const PdbProc& p = pdb->procs[proc];
    const Arch arch = pdb_machine_arch(pdb->machine);
    if (arch == ARCH_ARM64) {
        if (cv_reg == CV_ARM64_SP) { *out = off - (i32)(p.frame_size + p.frame_saved_regs); return true; }
        return false;
    }
    if (arch == ARCH_ARM32) {
        if (cv_reg == CV_ARM_SP) { *out = off - (i32)(p.frame_size + p.frame_saved_regs); return true; }
        return false;
    }
    const bool x64 = arch == ARCH_X64;
    if (x64 && cv_reg == CV_RSP) {                     // rsp after the prologue: pushes, then sub rsp, frame
        *out = off - (i32)(p.frame_size + p.frame_saved_regs);
        return true;
    }
    if (!x64 && cv_reg == CV_VFRAME) { *out = off; return true; }     // the entry stack pointer
    if (!x64 && cv_reg == CV_EBP) { *out = off - 4; return true; }    // push ebp; mov ebp, esp
    return false;
}

bool pdb_fp_frame_offset(const Pdb* pdb, u32 proc, bool param, i32 off, i32* out) {
    const u16 reg = pdb_frame_reg(pdb, proc, param);
    return reg && pdb_frame_offset(pdb, proc, reg, off, out);
}

// ---- debug variables for the decompiler -------------------------------------------------------------------------

// Procedure starting exactly at `rva` (identical-code folding may put several there: any of them describes the code).
static u32 proc_starting_at(const Pdb* pdb, Rva rva) {
    const u32 id = pdb_proc_at(pdb, rva);
    if (id != PDB_NONE && pdb->procs[id].rva == rva) return id;
    for (u32 i = 0; i < pdb->proc_count; ++i)
        if (pdb->procs[i].rva == rva) return i;
    return PDB_NONE;
}

// Parameter count from the procedure's type (TPI function type, or the IPI func id of *_ID procedures).
static u32 proc_param_count(const Pdb* pdb, const PdbProc& p) {
    u32 ti = p.type;
    if (p.kind == S_GPROC32_ID || p.kind == S_LPROC32_ID || p.kind == S_LPROC32_DPC_ID) {
        const PdbType* id = pdb_type(&pdb->ipi, ti);
        ti = id && (id->leaf == LF_FUNC_ID || id->leaf == LF_MFUNC_ID) ? id->ref : 0;
    }
    const PdbType* t = pdb_type(&pdb->tpi, ti);
    return t && (t->leaf == LF_PROCEDURE || t->leaf == LF_MFUNCTION) ? t->count : 0;
}

u32 program_debug_vars(const Program* prog, Rva func, DebugVar* out, u32 cap) {
    const Pdb* pdb = prog->pdb;
    if (!pdb) return prog->dwarf ? dwarf_debug_vars(prog, func, out, cap) : 0;
    const u32 proc = proc_starting_at(pdb, func);
    if (proc == PDB_NONE) return 0;
    const PdbProc& p = pdb->procs[proc];
    const Arch arch = prog->img.arch != ARCH_NONE ? prog->img.arch : pdb_machine_arch(pdb->machine);
    const u16 bprel_reg = arch == ARCH_ARM64 ? CV_ARM64_FP
                        : arch == ARCH_ARM32 ? CV_ARM_R11
                        : arch == ARCH_X64   ? CV_RBP
                                             : CV_EBP;
    // S_REGREL32 / S_BPREL32 records carry no parameter flag: the first ones (declaration order) are the parameters,
    // `this` included.
    u32 untagged_params = proc_param_count(pdb, p);
    for (u32 i = 0; i < p.local_count; ++i)
        if (pdb->locals[p.first_local + i].flags & LOCAL_PARAM) untagged_params = 0;     // S_LOCAL says which
    u32 n = 0;
    for (u32 i = 0; i < p.local_count; ++i) {
        const PdbLocal& l = pdb->locals[p.first_local + i];
        if (l.block != PDB_NONE || l.inline_site != PDB_NONE || l.kind == PLOC_FILESTATIC) continue;
        DebugVar v = {};
        v.name = l.name;
        v.type = l.type;
        v.size = (u32)pdb_type_size(pdb, l.type);
        v.reg = 0xFF;
        bool param = (l.flags & LOCAL_PARAM) != 0;
        i32 fo;
        switch (l.kind) {
            case PLOC_REGREL: case PLOC_BPREL:
                if (!strcmp(l.name, "this") || (untagged_params && untagged_params--)) param = true;
                if (l.kind == PLOC_BPREL ? pdb_frame_offset(pdb, proc, bprel_reg, l.offset, &fo)
                                         : pdb_frame_offset(pdb, proc, l.reg, l.offset, &fo)) {
                    v.frame_off = fo;
                    v.flags |= DV_STACK;
                }
                break;
            case PLOC_REGISTER:
                v.reg = pdb_reg_abi(arch, l.reg);
                if (v.reg != 0xFF) v.flags |= DV_REG;
                break;
            case PLOC_LOCAL:
                for (u32 k = 0; k < l.range_count; ++k) {
                    const PdbDefRange& d = pdb->ranges[l.first_range + k];
                    if (d.parent_offset) continue;                     // a piece of an aggregate
                    if (!(v.flags & DV_STACK)) {
                        bool ok = false;
                        if (d.kind == S_DEFRANGE_FRAMEPOINTER_REL || d.kind == S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE)
                            ok = pdb_fp_frame_offset(pdb, proc, param, d.offset, &fo);
                        else if (d.kind == S_DEFRANGE_REGISTER_REL && !d.attr)
                            ok = pdb_frame_offset(pdb, proc, d.reg, d.offset, &fo);
                        if (ok) { v.frame_off = fo; v.flags |= DV_STACK; }
                    }
                    // Register: the one live at the function entry for parameters, else the first.
                    if (d.kind == S_DEFRANGE_REGISTER && (!(v.flags & DV_REG) || (param && d.rva == p.rva))) {
                        const u8 r = pdb_reg_abi(arch, d.reg);
                        if (r != 0xFF && (!param || !(v.flags & DV_REG) || d.rva == p.rva)) { v.reg = r; v.flags |= DV_REG; }
                    }
                }
                break;
            default:
                break;
        }
        if (param) v.flags |= DV_PARAM;
        if (n < cap) out[n] = v;
        ++n;
    }
    // Parameters first, keeping declaration order (stable partition).
    const u32 m = n < cap ? n : cap;
    u32 w = 0;
    for (u32 i = 0; i < m; ++i) {
        if (!(out[i].flags & DV_PARAM)) continue;
        const DebugVar t = out[i];
        for (u32 k = i; k > w; --k) out[k] = out[k - 1];
        out[w++] = t;
    }
    return n;
}
