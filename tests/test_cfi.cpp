// CFI (.eh_frame / .debug_frame / .eh_frame_hdr) and LSDA parsing vs llvm-dwarfdump --eh-frame / llvm-nm.
#include "test.h"
#include "dwarf_dump.h"
#include "dbg/dwarf/cfi.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* const CFI_FIXTURES[] = {
    "dwarf_c_x64_o2_d5.elf", "dwarf_c_x64_o0_d4.elf", "dwarf_c_x64_o1_d3.elf", "dwarf_c_x86_o2_d4.elf",
    "dwarf_c_x86_o0_d5.elf", "dwarf_cpp_x64_o2_d5.elf", "dwarf_cpp_x86_o0_d4.elf", "dwarf_cpp_x64_o0_d4_tu.elf",
    "dwarf_c_macho.o",
};

struct FileView { const u8* data; u64 size; };

static bool read_va(void* user, u64 va, u8* out, u32 n) {
    const FileView* f = (const FileView*)user;
    return dwarf_file_read_va(f->data, f->size, va, out, n);
}

static const char* reg_name(u32 r, bool x64) {
    static const char* const r64[] = { "RAX", "RDX", "RCX", "RBX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11",
                                       "R12", "R13", "R14", "R15", "RIP" };
    static const char* const r32[] = { "EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI", "EIP" };
    if (x64) return r < 17 ? r64[r] : "?";
    return r < 9 ? r32[r] : "?";
}

TEST(test_cfi_fixtures, "cfi fixtures vs llvm-dwarfdump") {
    for (const char* name : CFI_FIXTURES) {
        char path[512], dpath[600];
        fixture_path(name, path, sizeof(path));
        u64 size;
        u8* file = slurp(path, &size);
        DwarfSections secs;
        if (!file || !dwarf_sections_from_file(&secs, file, size, nullptr)) { CHECKF(false, "%s: not loadable", name); free(file); continue; }
        FileView fv = { file, size };
        Cfi cfi;
        if (!cfi_parse(&cfi, &secs, read_va, &fv)) { CHECKF(false, "%s: no CFI", name); free(file); continue; }
        Dump dp = {};
        snprintf(dpath, sizeof(dpath), "%s.frame.txt", path);
        CHECKF(dump_frames(&dp, dpath), "%s: no dump", dpath);
        snprintf(dpath, sizeof(dpath), "%s.nm.txt", path);
        dump_nm(&dp, dpath);
        const bool x64 = secs.addr_size == 8;

        // FDE ranges.
        u32 live = 0, bad = 0;
        for (u32 i = 0; i < dp.fde_count; ++i) {
            const DumpFde* f = &dp.fdes[i];
            if ((f->lo == 0 && secs.image_base != 0) || f->hi <= f->lo) continue;
            ++live;
            const CfiFde* ours = cfi_fde_at(&cfi, f->lo);
            if (!ours || ours->lo != f->lo || ours->hi != f->hi) ++bad;
        }
        CHECKF(live > 5 && bad == 0 && cfi.fde_count == live, "%s: %u FDEs (dump %u), %u differ", name, cfi.fde_count, live, bad);

        // CFA rule at every row address the dump prints.
        u32 rows = 0, rbad = 0;
        for (u32 i = 0; i < dp.cfa_count; ++i) {
            const DumpCfa* r = &dp.cfas[i];
            CfiRow row;
            ++rows;
            if (!cfi_row_at(&cfi, r->addr, &row) || row.cfa_kind != CFA_REG_OFF || strcmp(reg_name(row.cfa_reg, x64), r->reg) != 0 ||
                row.cfa_off != r->off || row.loc != r->addr) {
                ++rbad;
                if (g_verbose) printf("    %s: row 0x%llx CFA=%s%+lld differs\n", name, (unsigned long long)r->addr, r->reg, (long long)r->off);
            }
        }
        CHECKF(rows > 10 && rbad == 0, "%s: %u of %u CFA rows differ", name, rbad, rows);

        // The return address is saved at CFA - ptr in every row of a plain function entry.
        CfiRow row0;
        if (cfi.fde_count && cfi_row_at(&cfi, cfi.fdes[0].lo, &row0)) {
            const u32 ra = row0.ra_reg;
            CHECKF(ra < CFI_MAX_REGS && row0.regs[ra].kind == CFR_OFFSET && row0.regs[ra].off == -(i64)secs.addr_size,
                   "%s: return address rule", name);
        }

        // .eh_frame_hdr lists every .eh_frame FDE.
        if (secs.sec[DWS_EH_FRAME_HDR].data) {
            u32 hbad = 0;
            for (u32 i = 0; i < cfi.hdr_count; ++i) {
                const CfiFde* f = cfi_fde_at(&cfi, cfi.hdr[i].lo);
                if (!f || f->lo != cfi.hdr[i].lo || secs.sec[DWS_EH_FRAME].addr + f->offset != cfi.hdr[i].fde_addr) ++hbad;
            }
            CHECKF(cfi.hdr_count == cfi.fde_count && hbad == 0, "%s: eh_frame_hdr %u entries, %u bad", name, cfi.hdr_count, hbad);
        }

        // Function starts cover every code symbol except the asm stubs (no CFI).
        u64 starts[512];
        const u32 ns = eh_frame_function_starts(&cfi, starts, 512);
        u32 missing = 0;
        for (u32 i = 0; i < dp.sym_count; ++i) {
            const DumpSym* s = &dp.syms[i];
            if ((s->type != 'T' && s->type != 't') || strstr(s->name, "cxa") || strstr(s->name, "Unwind") ||
                strstr(s->name, "personality") || strstr(s->name, "_ZdlPv") || s->name[0] == 'l' || s->name[0] == '.')
                continue;
            bool found = false;
            for (u32 k = 0; k < ns && k < 512; ++k) found |= starts[k] == s->addr;
            if (!found) {
                ++missing;
                if (g_verbose) printf("    %s: no FDE for %s\n", name, s->name);
            }
        }
        CHECKF(ns == cfi.fde_count && missing == 0, "%s: %u function symbols without FDE", name, missing);
        CHECKF(cfi.warnings[0] == 0, "%s: warnings: %s", name, cfi.warnings);

        // C++: personality routine and the LSDA of guarded().
        if (strstr(name, "cpp")) {
            const DumpSym* pers = dump_sym(&dp, "__gxx_personality_v0");
            const DumpSym* guarded = dump_sym(&dp, "_Z7guardedi");
            const DumpSym* ti_int = dump_sym(&dp, "_ZTIi");
            const DumpSym* ti_err = dump_sym(&dp, "_ZTI5Error");
            const CfiFde* f = guarded ? cfi_fde_at(&cfi, guarded->addr) : nullptr;
            CHECKF(f && f->cie < cfi.cie_count && (cfi.cies[f->cie].flags & CIEF_HAS_PERSONALITY) && pers &&
                   cfi.cies[f->cie].personality == pers->addr, "%s: personality", name);
            const Lsda* l = f && f->lsda_id != CFI_NONE ? &cfi.lsdas[f->lsda_id] : nullptr;
            CHECKF(l && l->site_count >= 1, "%s: guarded() LSDA", name);
            bool lp_inside = false, catch_int = false, catch_err = false;
            for (u32 i = 0; l && i < l->site_count; ++i) {
                const LsdaSite* s = &cfi.lsda_sites[l->first_site + i];
                if (s->landing_pad >= f->lo && s->landing_pad < f->hi && s->start >= f->lo && s->end <= f->hi) lp_inside = true;
                for (u32 a = s->action, guard = 0; a != CFI_NONE && a < cfi.lsda_action_count && guard < 16; ++guard) {
                    const LsdaAction* act = &cfi.lsda_actions[a];
                    if (act->filter > 0 && act->type != CFI_NONE) {
                        const u64 ti = cfi.lsda_types[act->type];
                        catch_int |= ti_int && ti == ti_int->addr;
                        catch_err |= ti_err && ti == ti_err->addr;
                    }
                    a = act->next;
                }
            }
            CHECKF(lp_inside, "%s: landing pad inside guarded()", name);
            CHECKF(catch_int && catch_err, "%s: catch clauses (int %d, Error %d)", name, catch_int, catch_err);
        }
        if (g_verbose) printf("  %s: %u FDEs, %u CIEs, %u LSDAs, %.3f ms\n", name, cfi.fde_count, cfi.cie_count, cfi.lsda_count, cfi.parse_ms);
        dump_free(&dp);
        cfi_free(&cfi);
        free(file);
    }
}
