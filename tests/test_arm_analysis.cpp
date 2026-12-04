// ARM64 / ARM32 / Thumb-2 analysis accuracy & subsystem verification tests (Wave 4B-3 / Phase B.4):
//   - Function discovery recall & precision >= 99% vs llvm-nm / llvm-pdbutil ground truth
//   - Dense switch recovery (`arm_switch_dense`) across ARM64 ELF, ARM32 ELF, Thumb-2 (TBB), ARM64 PE, ARM64 Mach-O
//   - PC-relative string & global xrefs (`"peregrine arm fixture"`, `g_arm_counter`, `g_arm_ops`)
//   - ARM32/Thumb interworking (`arm32_interwork.elf`: both ISA_ARM32 & ISA_THUMB + BLX cross-mode calls)
//   - Stack frame recovery (`arm_frame_heavy` across ELF/PE/Mach-O + PE .xdata / Mach-O compact unwind)
//   - ObjC selector send resolution (`arm64_macho_objc` & `.stripped`)
//   - Synthetic Linux ARM64, Linux ARM32, Darwin ARM64, and Windows ARM64 SVC syscall recovery
//   - Synthetic PE ARM64 unpacked .xdata exception handler (`__C_specific_handler`)
//   - BinExport2 ("AArch64"/"ARM"), scalar search, listing formatting, stack var naming, and diff features
#include "test.h"
#include "analysis/depth.h"
#include "analysis/lowlevel.h"
#include "analysis/objc.h"
#include "app/listing.h"
#include "app/stack_names.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include "core/sort.h"
#include "core/vec.h"
#include "db/db.h"
#include "diff/diff.h"
#include "export/export.h"
#include "fmt/macho.h"
#include "search/search.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct ArmNmSym {
    u64 value;
    char type;
    u32 name;
};

struct ArmNmFile {
    Vec<ArmNmSym> syms;
    Vec<char> names;
};

struct ArmFx {
    const char* file;
    Program p;
    Analysis a;
    bool ok;
};

bool arm_nm_is_mapping(const char* n) {
    if (!n || n[0] != '$') return false;
    return (n[1] == 'a' || n[1] == 't' || n[1] == 'd' || n[1] == 'x') && (n[2] == 0 || n[2] == '.');
}

bool arm_nm_load(ArmNmFile* nm, const char* path) {
    *nm = {};
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    char line[4096];
    while (fgets(line, sizeof(line), f)) {
        char* tok[4];
        u32 n = 0;
        for (char* p = strtok(line, " \t\r\n"); p && n < 4; p = strtok(nullptr, " \t\r\n")) tok[n++] = p;
        if (n < 3) continue;
        ArmNmSym s = {};
        s.value = _strtoui64(tok[0], nullptr, 16);
        const u32 t = n == 4 ? 2 : 1;
        s.type = tok[t][0];
        const char* name = tok[t + 1];
        if (arm_nm_is_mapping(name)) continue;
        s.name = nm->names.count;
        for (const char* c = name;; ++c) {
            vec_push(&nm->names, *c);
            if (!*c) break;
        }
        vec_push(&nm->syms, s);
    }
    fclose(f);
    return true;
}

void arm_nm_free(ArmNmFile* nm) {
    vec_free(&nm->syms);
    vec_free(&nm->names);
}

bool arm_nm_is_func(char t) {
    return t == 'T' || t == 't' || t == 'W' || t == 'w' || t == 'i';
}

bool arm_fx_open(ArmFx* fx, const char* rel, bool no_debug = true) {
    *fx = {};
    fx->file = rel;
    char path[1024];
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, fixture_path(rel, path, sizeof(path)));
    LoadOptions o = {};
    o.no_debug_info = no_debug;
    char err[256] = "";
    if (!program_open(&fx->p, wpath, err, sizeof(err), &o)) {
        CHECKF(false, "%s: program_open failed: %s", rel, err);
        return false;
    }
    fx->ok = analysis_run(&fx->p, &fx->a, nullptr);
    CHECKF(fx->ok, "%s: analysis_run failed", rel);
    if (!fx->ok) program_close(&fx->p);
    return fx->ok;
}

void arm_fx_close(ArmFx* fx) {
    if (!fx->ok) return;
    analysis_free(&fx->a);
    program_close(&fx->p);
    *fx = {};
}

bool arm_in_sorted(const Rva* v, u32 n, Rva x) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (v[mid] < x) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && v[lo] == x;
}

Rva arm_find_sym_rva(const Program* p, const char* name) {
    if (const Symbol* s = program_symbol_named(p, name)) return s->rva;
    // Try with leading underscore (Mach-O raw / nm names).
    char alt[256];
    snprintf(alt, sizeof(alt), "_%s", name);
    if (const Symbol* s = program_symbol_named(p, alt)) return s->rva;
    return RVA_NONE;
}

void check_nm_accuracy(const char* bin_rel, const char* nm_rel, f32 min_recall = 0.99f, f32 min_prec = 0.99f) {
    ArmFx fx;
    if (!arm_fx_open(&fx, bin_rel, true)) return;
    char nm_path[1024];
    ArmNmFile nm;
    const bool nm_ok = arm_nm_load(&nm, fixture_path(nm_rel, nm_path, sizeof(nm_path)));
    CHECKF(nm_ok, "%s: cannot read %s", bin_rel, nm_rel);
    if (!nm_ok) { arm_fx_close(&fx); return; }

    const Image* img = &fx.p.img;
    Vec<Rva> truth = {};
    for (u32 i = 0; i < nm.syms.count; ++i) {
        const ArmNmSym& s = nm.syms.data[i];
        if (!arm_nm_is_func(s.type)) continue;
        u64 val = s.value;
        if (img->arch == ARCH_ARM32) val &= ~1ull;
        const Rva rva = image_rva(img, val);
        if (rva != RVA_NONE && image_is_exec(img, rva)) vec_push(&truth, rva);
    }
    if (truth.count > 1) {
        Rva* tmp = (Rva*)malloc((size_t)truth.count * sizeof(Rva));
        if (tmp) radix_sort_u32(truth.data, tmp, truth.count);
        free(tmp);
        vec_unique(&truth);
    }

    u32 hit = 0;
    for (u32 i = 0; i < truth.count; ++i)
        if (an_func_at(&fx.a, truth.data[i]) != NONE) ++hit;

    u32 found_non_thunk = 0, prec_hit = 0;
    for (u32 i = 0; i < fx.a.func_count; ++i) {
        const Func& fn = fx.a.funcs[i];
        if (fn.flags & FN_THUNK) continue;
        // Skip PLT stubs (named *@plt) which aren't defined symbols in nm.
        if (fn.name && strstr(fn.name, "@plt")) continue;
        ++found_non_thunk;
        if (arm_in_sorted(truth.data, truth.count, fn.start)) ++prec_hit;
    }

    const f32 recall = truth.count ? (f32)hit / (f32)truth.count : 1.0f;
    const f32 prec = found_non_thunk ? (f32)prec_hit / (f32)found_non_thunk : 1.0f;
    CHECKF(truth.count > 0, "%s: empty nm ground truth", bin_rel);
    CHECKF(recall >= min_recall, "%s: recall %.4f (%u/%u) < %.2f", bin_rel, recall, hit, truth.count, min_recall);
    CHECKF(prec >= min_prec, "%s: precision %.4f (%u/%u) < %.2f", bin_rel, prec, prec_hit, found_non_thunk, min_prec);

    vec_free(&truth);
    arm_nm_free(&nm);
    arm_fx_close(&fx);
}

void check_pdb_accuracy(const char* bin_rel, const char* syms_rel, f32 min_recall = 0.99f, f32 min_prec = 0.99f) {
    ArmFx fx;
    if (!arm_fx_open(&fx, bin_rel, false)) return;
    char spath[1024];
    ProcFile pf = {};
    const bool ok = procs_load(&pf, fixture_path(syms_rel, spath, sizeof(spath)), &fx.p.img);
    CHECKF(ok, "%s: procs_load(%s) failed", bin_rel, syms_rel);
    if (!ok) { arm_fx_close(&fx); return; }

    Vec<Rva> truth = {};
    for (u32 i = 0; i < pf.count; ++i) {
        Rva r = pf.procs[i].rva;
        if (fx.p.img.arch == ARCH_ARM32) r &= ~1u;
        if (r < fx.p.img.mem_size && image_is_exec(&fx.p.img, r)) vec_push(&truth, r);
    }
    if (truth.count > 1) {
        Rva* tmp = (Rva*)malloc((size_t)truth.count * sizeof(Rva));
        if (tmp) radix_sort_u32(truth.data, tmp, truth.count);
        free(tmp);
        vec_unique(&truth);
    }

    u32 hit = 0;
    for (u32 i = 0; i < truth.count; ++i)
        if (an_func_at(&fx.a, truth.data[i]) != NONE) ++hit;

    u32 found = 0, prec_hit = 0;
    for (u32 i = 0; i < fx.a.func_count; ++i) {
        if (fx.a.funcs[i].flags & FN_THUNK) continue;
        ++found;
        if (arm_in_sorted(truth.data, truth.count, fx.a.funcs[i].start)) ++prec_hit;
    }

    const f32 recall = truth.count ? (f32)hit / (f32)truth.count : 1.0f;
    const f32 prec = found ? (f32)prec_hit / (f32)found : 1.0f;
    CHECKF(truth.count > 0, "%s: empty PDB procs", bin_rel);
    CHECKF(recall >= min_recall, "%s: recall %.4f (%u/%u) < %.2f", bin_rel, recall, hit, truth.count, min_recall);
    CHECKF(prec >= min_prec, "%s: precision %.4f (%u/%u) < %.2f", bin_rel, prec, prec_hit, found, min_prec);

    vec_free(&truth);
    procs_free(&pf);
    arm_fx_close(&fx);
}

bool func_has_switch(const Analysis* a, Rva func_rva, u32 min_cases) {
    const u32 fi = an_func_at(a, func_rva);
    if (fi == NONE) return false;
    for (u32 i = 0; i < a->switch_count; ++i) {
        const SwitchTable& sw = a->switches[i];
        if (an_func_containing(a, sw.jmp) == fi) {
            const u32 n = sw.index_count ? sw.index_count : sw.count;
            if (n >= min_cases) return true;
        }
    }
    return false;
}

u32 find_string_exact(const Analysis* a, const char* text) {
    char buf[512];
    for (u32 i = 0; i < a->string_count; ++i) {
        an_string_text(a, i, buf, sizeof(buf));
        if (!strcmp(buf, text)) return i;
    }
    return NONE;
}

void put_u16(u8* p, u16 v) { memcpy(p, &v, 2); }
void put_u32(u8* p, u32 v) { memcpy(p, &v, 4); }
void put_u64(u8* p, u64 v) { memcpy(p, &v, 8); }

}  // namespace

// ---- 1. Function discovery accuracy (>= 99% recall & precision) across all ARM fixtures -----------------

TEST(test_arm_func_accuracy, "arm function discovery recall & precision >= 99%") {
    // ARM64 ELF
    check_nm_accuracy("arm/arm64_static.elf", "arm/arm64_static.elf.nm.txt");
    check_nm_accuracy("arm/arm64_pie.elf", "arm/arm64_pie.elf.nm.txt");
    check_nm_accuracy("arm/arm64_stripped.elf", "arm/arm64_static.elf.nm.txt");
    check_nm_accuracy("arm/arm64_shared.so", "arm/arm64_shared.so.nm.txt");
    check_nm_accuracy("arm/arm64_dyn.elf", "arm/arm64_dyn.elf.nm.txt");
    // ARM32 / Thumb-2 / Interworking ELF
    check_nm_accuracy("arm/arm32_arm.elf", "arm/arm32_arm.elf.nm.txt");
    check_nm_accuracy("arm/arm32_thumb.elf", "arm/arm32_thumb.elf.nm.txt");
    check_nm_accuracy("arm/arm32_interwork.elf", "arm/arm32_interwork.elf.nm.txt");
    // PE ARM64 & ARMNT (with PDB ground truth)
    check_pdb_accuracy("arm/arm64_pe.exe", "arm/arm64_pe.syms.txt");
    check_pdb_accuracy("arm/armnt_pe.exe", "arm/armnt_pe.syms.txt");
    // Mach-O ARM64
    check_nm_accuracy("arm/arm64_macho", "arm/arm64_macho.nm.txt");

    // Mach-O ARM64 ObjC (verify all ObjC method IMPs & defined function symbols are discovered)
    ArmFx objc;
    if (arm_fx_open(&objc, "arm/arm64_macho_objc", true)) {
        const Image* img = &objc.p.img;
        u32 total_imp = 0, hit_imp = 0;
        if (img->macho) {
            for (u32 i = 0; i < img->macho->objc_method_count; ++i) {
                const Rva imp = img->macho->objc_methods[i].imp;
                if (imp == RVA_NONE) continue;
                ++total_imp;
                if (an_func_at(&objc.a, imp) != NONE) ++hit_imp;
            }
        }
        CHECKF(total_imp >= 9 && hit_imp == total_imp, "arm64_macho_objc: %u/%u ObjC method IMPs discovered", hit_imp, total_imp);
        arm_fx_close(&objc);
    }
}

// ---- 2. Dense switch recovery (`arm_switch_dense`) across all ARM formats & ISAs ------------------------

TEST(test_arm_switch_recovery, "arm dense switch recovery (ARM64/ARM32/Thumb-2/PE/Mach-O)") {
    struct SwCase { const char* file; bool load_pdb; };
    const SwCase cases[] = {
        { "arm/arm64_static.elf", false },
        { "arm/arm64_pie.elf", false },
        { "arm/arm32_arm.elf", false },
        { "arm/arm32_thumb.elf", false },
        { "arm/arm64_pe.exe", true },
        { "arm/arm64_macho", false },
    };
    for (const SwCase& c : cases) {
        ArmFx fx;
        if (!arm_fx_open(&fx, c.file, !c.load_pdb)) continue;
        const Rva sw_fn = arm_find_sym_rva(&fx.p, "arm_switch_dense");
        CHECKF(sw_fn != RVA_NONE, "%s: arm_switch_dense symbol not found", c.file);
        if (sw_fn != RVA_NONE) {
            CHECKF(func_has_switch(&fx.a, sw_fn, 9), "%s: dense switch (>= 9 cases) not recovered in arm_switch_dense (total switches=%u)",
                   c.file, fx.a.switch_count);
        }
        arm_fx_close(&fx);
    }
}

// ---- 3. PC-relative string & global xrefs on ARM64 and ARM32/Thumb -------------------------------------

TEST(test_arm_pcrel_xrefs, "arm pc-relative string & global xrefs") {
    struct XrCase { const char* file; bool load_pdb; };
    const XrCase cases[] = {
        { "arm/arm64_static.elf", false },
        { "arm/arm64_pie.elf", false },
        { "arm/arm32_arm.elf", false },
        { "arm/arm32_thumb.elf", false },
        { "arm/arm64_pe.exe", true },
        { "arm/armnt_pe.exe", true },
        { "arm/arm64_macho", false },
    };
    for (const XrCase& c : cases) {
        ArmFx fx;
        if (!arm_fx_open(&fx, c.file, !c.load_pdb)) continue;
        const u32 si = find_string_exact(&fx.a, "peregrine arm fixture");
        CHECKF(si != NONE, "%s: 'peregrine arm fixture' string missing", c.file);
        if (si != NONE) {
            u32 first = 0;
            const u32 nx = an_xrefs_to(&fx.a, fx.a.strings[si].rva, &first);
            CHECKF(nx >= 1, "%s: no xref to 'peregrine arm fixture'", c.file);
        }
        const Rva ctr = arm_find_sym_rva(&fx.p, "g_arm_counter");
        if (ctr != RVA_NONE) {
            u32 first = 0;
            const u32 nx = an_xrefs_to(&fx.a, ctr, &first);
            CHECKF(nx >= 1, "%s: no xref to g_arm_counter", c.file);
        }
        const Rva ops = arm_find_sym_rva(&fx.p, "g_arm_ops");
        if (ops != RVA_NONE) {
            u32 first = 0;
            const u32 nx = an_xrefs_to(&fx.a, ops, &first);
            CHECKF(nx >= 1, "%s: no xref to g_arm_ops", c.file);
        }
        arm_fx_close(&fx);
    }
}

// ---- 4. ARM32/Thumb interworking (`arm32_interwork.elf`) ------------------------------------------------

TEST(test_arm32_interworking_analysis, "arm32 & thumb interworking + BLX cross-mode calls") {
    ArmFx fx;
    if (!arm_fx_open(&fx, "arm/arm32_interwork.elf", true)) return;
    const Rva arm_fn = arm_find_sym_rva(&fx.p, "iw_arm_helper");
    const Rva thm_leaf = arm_find_sym_rva(&fx.p, "iw_thumb_leaf");
    const Rva thm_call = arm_find_sym_rva(&fx.p, "iw_thumb_caller");
    CHECK(arm_fn != RVA_NONE && thm_leaf != RVA_NONE && thm_call != RVA_NONE);
    if (arm_fn != RVA_NONE && thm_leaf != RVA_NONE && thm_call != RVA_NONE) {
        CHECK(an_func_at(&fx.a, arm_fn) != NONE);
        CHECK(an_func_at(&fx.a, thm_leaf) != NONE);
        CHECK(an_func_at(&fx.a, thm_call) != NONE);
        CHECK(an_isa_at(&fx.a, arm_fn) == ISA_ARM32);
        CHECK(an_isa_at(&fx.a, thm_leaf) == ISA_THUMB);
        CHECK(an_isa_at(&fx.a, thm_call) == ISA_THUMB);

        // Verify both ISA_ARM32 and ISA_THUMB functions exist, plus BLX cross-mode calls.
        u32 n_arm = 0, n_thumb = 0, blx_arm_to_thumb = 0, blx_thumb_to_arm = 0;
        for (u32 i = 0; i < fx.a.func_count; ++i) {
            const u8 isa = an_isa_at(&fx.a, fx.a.funcs[i].start);
            if (isa == ISA_ARM32) ++n_arm;
            else if (isa == ISA_THUMB) ++n_thumb;
        }
        for (u32 i = 0; i < fx.a.insn_count; ++i) {
            const Insn& in = fx.a.insns[i];
            if (in.mnemonic != A32_BLX || in.target == RVA_NONE) continue;
            const u8 src_isa = an_isa_at(&fx.a, in.rva);
            const u8 dst_isa = an_isa_at(&fx.a, in.target);
            if (src_isa == ISA_ARM32 && dst_isa == ISA_THUMB) ++blx_arm_to_thumb;
            if (src_isa == ISA_THUMB && dst_isa == ISA_ARM32) ++blx_thumb_to_arm;
        }
        CHECKF(n_arm >= 2 && n_thumb >= 3, "interwork funcs: arm=%u thumb=%u", n_arm, n_thumb);
        CHECKF(blx_arm_to_thumb >= 1, "expected ARM->Thumb BLX call, got %u", blx_arm_to_thumb);
        CHECKF(blx_thumb_to_arm >= 1, "expected Thumb->ARM BLX call, got %u", blx_thumb_to_arm);
    }
    arm_fx_close(&fx);
}

// ---- 5. Stack frames (`arm_frame_heavy`) + ObjC sends + Listing / Stack Names / Search / Diff / BinExport

TEST(test_arm_frames_and_subsystems, "arm stack frames, objc sends, listing, stack names, search, diff, binexport") {
    // Stack frames on arm_frame_heavy across ELF, PE (.xdata), Mach-O (compact unwind), ARM32, Thumb-2.
    struct FrCase { const char* file; bool load_pdb; bool expect_unwind; };
    const FrCase fcases[] = {
        { "arm/arm64_static.elf", false, false },
        { "arm/arm64_pe.exe", true, true },
        { "arm/armnt_pe.exe", true, true },
        { "arm/arm64_macho", false, true },
        { "arm/arm32_arm.elf", false, false },
        { "arm/arm32_thumb.elf", false, false },
    };
    for (const FrCase& c : fcases) {
        ArmFx fx;
        if (!arm_fx_open(&fx, c.file, !c.load_pdb)) continue;
        const Rva rva = arm_find_sym_rva(&fx.p, "arm_frame_heavy");
        CHECKF(rva != RVA_NONE, "%s: arm_frame_heavy missing", c.file);
        if (rva != RVA_NONE) {
            const u32 fi = an_func_at(&fx.a, rva);
            const Frame* fr = fi != NONE ? an_frame_of(&fx.a, fi) : nullptr;
            CHECKF(fr != nullptr, "%s: no frame for arm_frame_heavy", c.file);
            if (fr) {
                CHECKF(fr->min_offset <= -128, "%s: arm_frame_heavy min_offset=%d (expected <= -128)", c.file, fr->min_offset);
                CHECKF(fr->slot_count > 0, "%s: arm_frame_heavy has 0 tracked stack slots", c.file);
                if (c.expect_unwind) CHECKF((fr->flags & FRF_UNWIND) != 0, "%s: expected FRF_UNWIND", c.file);
            }
        }
        arm_fx_close(&fx);
    }

    // ObjC selector sends on ARM64 Mach-O (both unstripped and stripped with __objc_stubs).
    const char* objc_files[] = { "arm/arm64_macho_objc", "arm/arm64_macho_objc.stripped" };
    for (const char* of : objc_files) {
        ArmFx fx;
        if (!arm_fx_open(&fx, of, true)) continue;
        CHECKF(fx.a.objc_send_count >= 3, "%s: objc_send_count=%u", of, fx.a.objc_send_count);
        bool saw_alloc = false, saw_bump = false, saw_twice = false;
        for (u32 i = 0; i < fx.a.objc_send_count; ++i) {
            const char* sel = fx.a.objc_sends[i].sel;
            if (!sel) continue;
            if (!strcmp(sel, "alloc")) saw_alloc = true;
            if (!strcmp(sel, "bump:")) saw_bump = true;
            if (!strcmp(sel, "twice")) saw_twice = true;
        }
        CHECKF(saw_alloc && saw_bump && saw_twice, "%s: missing expected ObjC sends (alloc=%d bump=%d twice=%d)",
               of, saw_alloc, saw_bump, saw_twice);
        arm_fx_close(&fx);
    }

    // Listing, stack names, scalar search, BinExport2 ("AArch64" / "ARM"), and Diff features on ARM64 & ARM32.
    ArmFx a64, a64_pie, a32;
    if (arm_fx_open(&a64, "arm/arm64_static.elf", true)) {
        // Listing builds and produces colored ARM64 register tokens.
        ListingIndex ix;
        CHECK(listing_build(&ix, &a64.a, nullptr));
        if (ix.line_count > 0) {
            const Rva fn = arm_find_sym_rva(&a64.p, "arm_frame_heavy");
            const u32 ln = fn != RVA_NONE ? listing_line_of(&ix, fn) : NONE;
            CHECK(ln != NONE);
            if (ln != NONE) {
                const LsLine* l = listing_line(&ix, ln);
                LsLineText lt = {};
                ListingFormat fmt = {};
                if (l) listing_format(&ix, l, &fmt, &lt);
                CHECK(lt.len > 0 && lt.tok_count > 0);
                bool has_reg_tok = false;
                for (u32 t = 0; t < lt.tok_count; ++t)
                    if (lt.toks[t].kind == LT_REG) has_reg_tok = true;
                CHECK(has_reg_tok);
            }
            // Stack variable annotation via Database + stack_operand_name.
            const u32 fi = fn != RVA_NONE ? an_func_at(&a64.a, fn) : NONE;
            const Frame* fr = fi != NONE ? an_frame_of(&a64.a, fi) : nullptr;
            if (fr && fr->slot_count > 0) {
                Database db = {};
                if (db_init(&db)) {
                    db_bind(&db, &a64.p);
                    const FrameSlot& sl = a64.a.frames.slots[fr->first_slot];
                    db_set_stack_var(&db, a64.a.funcs[fi].start, sl.offset, "arm_local_buf", nullptr, SRC_CLI);
                    bool annotated = false;
                    const Func& f = a64.a.funcs[fi];
                    for (u32 b = f.first_block; b < f.first_block + f.block_count && !annotated; ++b) {
                        const Block& blk = a64.a.blocks[b];
                        for (u32 k = 0; k < blk.insn_count && !annotated; ++k) {
                            char nb[64];
                            for (u8 op = 0; op < 3; ++op) {
                                const char* nm = stack_operand_name(&db, &a64.a, a64.a.insns[blk.first_insn + k].rva, op, nb, sizeof(nb));
                                if (nm && !strcmp(nm, "arm_local_buf")) annotated = true;
                            }
                        }
                    }
                    CHECK(annotated);
                    db_free(&db);
                }
            }
        }
        listing_free(&ix);

        // Scalar search for constant 1000 (`case 1000:` in arm_switch_sparse).
        ScalarQuery sq = {};
        sq.lo = 1000;
        sq.hi = 1000;
        sq.what = SCALAR_IMM;
        SearchOpts so = {};
        so.max_hits = 64;
        SearchResult sr = {};
        CHECK(search_scalar(&a64.a, &sq, &so, &sr));
        CHECKF(sr.hits.count >= 1, "arm64 scalar search for 1000 found 0 hits");
        search_result_free(&sr);

        // BinExport2 emits "AArch64".
        OutBuf ob = {};
        char err[256] = "";
        CHECK(export_binexport(&a64.a, &ob, err, sizeof(err)));
        bool has_aarch64 = false;
        for (u32 i = 0; i + 7 <= ob.v.count; ++i)
            if (!memcmp(ob.v.data + i, "AArch64", 7)) { has_aarch64 = true; break; }
        CHECK(has_aarch64);
        out_free(&ob);

        // Diff feature extraction on ARM64 static vs PIE.
        if (arm_fx_open(&a64_pie, "arm/arm64_pie.elf", true)) {
            FeatSet fs1 = {}, fs2 = {};
            CHECK(feat_build(&fs1, &a64.a) && feat_build(&fs2, &a64_pie.a));
            CHECK(fs1.count > 0 && fs2.count > 0);
            feat_free(&fs1);
            feat_free(&fs2);
            arm_fx_close(&a64_pie);
        }
        arm_fx_close(&a64);
    }

    if (arm_fx_open(&a32, "arm/arm32_arm.elf", true)) {
        OutBuf ob = {};
        char err[256] = "";
        CHECK(export_binexport(&a32.a, &ob, err, sizeof(err)));
        bool has_arm = false;
        for (u32 i = 0; i + 3 <= ob.v.count; ++i)
            if (!memcmp(ob.v.data + i, "ARM", 3)) { has_arm = true; break; }
        CHECK(has_arm);
        out_free(&ob);
        arm_fx_close(&a32);
    }
}

// ---- 6. Synthetic Linux ARM64, Linux ARM32, Darwin ARM64, and Windows ARM64 SVC syscalls ----------------

TEST(test_arm_syscalls_synthetic, "synthetic ARM64/ARM32/Darwin/Windows SVC syscalls") {
    // (a) Synthetic Linux ARM64 ELF: movz x8, #64; svc #0; movz x8, #93; svc #0; ret
    {
        u8 buf[0x2000] = {};
        const u64 base = 0x400000ull;
        memcpy(buf, "\x7F" "ELF", 4);
        buf[4] = 2; buf[5] = 1; buf[6] = 1;
        put_u16(buf + 16, 2); put_u16(buf + 18, 183); put_u32(buf + 20, 1);
        put_u64(buf + 24, base + 0x1000);
        put_u64(buf + 32, 64);
        put_u16(buf + 52, 64); put_u16(buf + 54, 56); put_u16(buf + 56, 1);
        u8* ph = buf + 64;
        put_u32(ph + 0, 1); put_u32(ph + 4, 5); put_u64(ph + 8, 0); put_u64(ph + 16, base);
        put_u64(ph + 24, base); put_u64(ph + 32, 0x2000); put_u64(ph + 40, 0x2000); put_u64(ph + 48, 0x1000);
        put_u32(buf + 0x1000, 0xD2800808u);         // movz x8, #64 (write)
        put_u32(buf + 0x1004, 0xD4000001u);         // svc #0
        put_u32(buf + 0x1008, 0xD2800BA8u);         // movz x8, #93 (exit)
        put_u32(buf + 0x100C, 0xD4000001u);         // svc #0
        put_u32(buf + 0x1010, 0xD65F03C0u);         // ret

        Program p = {};
        char err[256] = "";
        const bool opened = program_open_buffer(&p, buf, sizeof(buf), "synth_arm64_sc.elf", err, sizeof(err));
        CHECKF(opened, "%s", err);
        if (opened) {
            Analysis a = {};
            const bool ran = analysis_run(&p, &a, nullptr);
            CHECK(ran);
            if (ran) {
                CHECKF(a.syscall_count == 2, "linux-arm64 syscalls=%u", a.syscall_count);
                if (a.syscall_count == 2) {
                    CHECK(a.syscalls[0].number == 64 && a.syscalls[0].name && !strcmp(a.syscalls[0].name, "write"));
                    CHECK(a.syscalls[1].number == 93 && a.syscalls[1].name && !strcmp(a.syscalls[1].name, "exit"));
                    CHECK(!strcmp(syscall_abi_name(a.syscalls[0].abi), "linux-arm64"));
                    CHECK(!strcmp(syscall_kind_name(a.syscalls[0].kind), "svc"));
                    char cb[128];
                    const char* ac = an_auto_comment(&a, a.syscalls[0].insn, cb, sizeof(cb));
                    CHECK(ac && strstr(ac, "sys_write"));
                }
                analysis_free(&a);
            }
            program_close(&p);
        }
    }

    // (b) Synthetic Linux ARM32 ELF: mov r7, #4; svc #0; mov r7, #1; svc #0; bx lr
    {
        u8 buf[0x2000] = {};
        const u32 base = 0x10000u;
        memcpy(buf, "\x7F" "ELF", 4);
        buf[4] = 1; buf[5] = 1; buf[6] = 1;
        put_u16(buf + 16, 2); put_u16(buf + 18, 40); put_u32(buf + 20, 1);
        put_u32(buf + 24, base + 0x1000);
        put_u32(buf + 28, 52);
        put_u16(buf + 40, 52); put_u16(buf + 42, 32); put_u16(buf + 44, 1);
        u8* ph = buf + 52;
        put_u32(ph + 0, 1); put_u32(ph + 4, 0); put_u32(ph + 8, base); put_u32(ph + 12, base);
        put_u32(ph + 16, 0x2000); put_u32(ph + 20, 0x2000); put_u32(ph + 24, 5); put_u32(ph + 28, 0x1000);
        put_u32(buf + 0x1000, 0xE3A07004u);         // mov r7, #4 (write)
        put_u32(buf + 0x1004, 0xEF000000u);         // svc #0
        put_u32(buf + 0x1008, 0xE3A07001u);         // mov r7, #1 (exit)
        put_u32(buf + 0x100C, 0xEF000000u);         // svc #0
        put_u32(buf + 0x1010, 0xE12FFF1Eu);         // bx lr

        Program p = {};
        char err[256] = "";
        const bool opened = program_open_buffer(&p, buf, sizeof(buf), "synth_arm32_sc.elf", err, sizeof(err));
        CHECKF(opened, "%s", err);
        if (opened) {
            Analysis a = {};
            const bool ran = analysis_run(&p, &a, nullptr);
            CHECK(ran);
            if (ran) {
                CHECKF(a.syscall_count == 2, "linux-arm32 syscalls=%u", a.syscall_count);
                if (a.syscall_count == 2) {
                    CHECK(a.syscalls[0].number == 4 && a.syscalls[0].name && !strcmp(a.syscalls[0].name, "write"));
                    CHECK(a.syscalls[1].number == 1 && a.syscalls[1].name && !strcmp(a.syscalls[1].name, "exit"));
                    CHECK(!strcmp(syscall_abi_name(a.syscalls[0].abi), "linux-arm32"));
                    CHECK(!strcmp(syscall_kind_name(a.syscalls[0].kind), "svc"));
                }
                analysis_free(&a);
            }
            program_close(&p);
        }
    }

    // (c) Synthetic Darwin ARM64 Mach-O: movz x16, #4; movk x16, #0x200, lsl #16; svc #0x80; movz x16, #1; svc #0x80; ret
    {
        u8 buf[0x2000] = {};
        const u64 va = 0x100000000ull;
        u32 at = 32;
        auto w32 = [&](u32 v) { put_u32(buf + at, v); at += 4; };
        auto w64 = [&](u64 v) { put_u64(buf + at, v); at += 8; };
        auto n16 = [&](const char* s) { memset(buf + at, 0, 16); memcpy(buf + at, s, strlen(s)); at += 16; };
        w32(0x19); w32(72 + 80); n16("__TEXT"); w64(va); w64(0x2000); w64(0); w64(0x2000); w32(5); w32(5); w32(1); w32(0);
        n16("__text"); n16("__TEXT"); w64(va + 0x1000); w64(0x40); w32(0x1000); w32(2); w32(0); w32(0);
        w32(0x80000400u); w32(0); w32(0); w32(0);
        // LC_MAIN: entryoff = 0x1000
        w32(0x80000028u); w32(24); w64(0x1000); w64(0);
        const u32 hdr[8] = { 0xFEEDFACFu, 0x0100000Cu, 0, 2, 2, at - 32, 0, 0 };
        memcpy(buf, hdr, sizeof(hdr));
        put_u32(buf + 0x1000, 0xD2800090u);         // movz x16, #4
        put_u32(buf + 0x1004, 0xF2A04010u);         // movk x16, #0x200, lsl #16 (0x02000004)
        put_u32(buf + 0x1008, 0xD4001001u);         // svc #0x80
        put_u32(buf + 0x100C, 0xD2800030u);         // movz x16, #1
        put_u32(buf + 0x1010, 0xD4001001u);         // svc #0x80
        put_u32(buf + 0x1014, 0xD65F03C0u);         // ret

        Program p = {};
        char err[256] = "";
        const bool opened = program_open_buffer(&p, buf, sizeof(buf), "synth_darwin_arm64", err, sizeof(err));
        CHECKF(opened, "%s", err);
        if (opened) {
            Analysis a = {};
            const bool ran = analysis_run(&p, &a, nullptr);
            CHECK(ran);
            if (ran) {
                CHECKF(a.syscall_count == 2, "darwin-arm64 syscalls=%u", a.syscall_count);
                if (a.syscall_count == 2) {
                    CHECK(a.syscalls[0].number == 4 && a.syscalls[0].name && !strcmp(a.syscalls[0].name, "write"));
                    CHECK(a.syscalls[1].number == 1 && a.syscalls[1].name && !strcmp(a.syscalls[1].name, "exit"));
                    CHECK(!strcmp(syscall_abi_name(a.syscalls[0].abi), "darwin-arm64"));
                    CHECK(!strcmp(syscall_kind_name(a.syscalls[0].kind), "svc"));
                }
                analysis_free(&a);
            }
            program_close(&p);
        }
    }

    // (d) Synthetic Windows ARM64 PE: svc #0x0F; ret + unpacked .xdata with X == 1 (__C_specific_handler scope table)
    {
        u8 buf[0x3000] = {};
        const u64 base = 0x140000000ull;
        buf[0] = 'M'; buf[1] = 'Z';
        put_u32(buf + 0x3C, 0x80);
        u8* pe = buf + 0x80;
        memcpy(pe, "PE\0\0", 4);
        put_u16(pe + 4, 0xAA64);                    // IMAGE_FILE_MACHINE_ARM64
        put_u16(pe + 6, 2);
        put_u16(pe + 20, 240);
        put_u16(pe + 22, 0x0022);
        u8* opt = pe + 24;
        put_u16(opt + 0, 0x20B);
        put_u32(opt + 16, 0x1000);                  // entry
        put_u64(opt + 24, base);
        put_u32(opt + 32, 0x1000); put_u32(opt + 36, 0x1000);
        put_u32(opt + 56, 0x3000); put_u32(opt + 60, 0x1000);
        put_u16(opt + 68, 3);
        put_u32(opt + 108, 16);
        put_u32(opt + 112 + 3 * 8, 0x2000); put_u32(opt + 112 + 3 * 8 + 4, 8);  // .pdata
        u8* s0 = opt + 240;
        memcpy(s0, ".text", 5);
        put_u32(s0 + 8, 0x1000); put_u32(s0 + 12, 0x1000); put_u32(s0 + 16, 0x1000); put_u32(s0 + 20, 0x1000);
        put_u32(s0 + 36, 0x60000020u);
        u8* s1 = s0 + 40;
        memcpy(s1, ".rdata", 6);
        put_u32(s1 + 8, 0x1000); put_u32(s1 + 12, 0x2000); put_u32(s1 + 16, 0x1000); put_u32(s1 + 20, 0x2000);
        put_u32(s1 + 36, 0x40000040u);

        // Code at 0x1000 (16 bytes): svc #0x0F; ret; except handler body at 0x1008: ret; C_specific_handler at 0x1020: ret
        put_u32(buf + 0x1000, 0xD40001E1u);         // svc #0x0F
        put_u32(buf + 0x1004, 0xD65F03C0u);         // ret
        put_u32(buf + 0x1008, 0xD65F03C0u);         // __except body: ret
        put_u32(buf + 0x1020, 0xD65F03C0u);         // __C_specific_handler stub: ret

        // .pdata at 0x2000: begin=0x1000, unwind=.xdata at 0x2040 (flag 0)
        put_u32(buf + 0x2000, 0x1000);
        put_u32(buf + 0x2004, 0x2040);
        // .xdata at 0x2040: func_len=4 words (16 bytes -> [0x1000, 0x1010)), vers=0, X=1 (bit 20), E=1 (bit 21), epilog=0, code_words=1
        put_u32(buf + 0x2040, 4u | (1u << 20) | (1u << 21) | (1u << 27));
        put_u32(buf + 0x2044, 0xE4E3E302u);         // alloc_s 32 (0x02), nop, nop, end (0xE4)
        put_u32(buf + 0x2048, 0x1020);              // ExceptionHandlerRva
        // Scope table at 0x204C: Count=1, { Begin=0x1000, End=0x1008, Filter=1 (EXCEPTION_EXECUTE_HANDLER), JumpTarget=0x1008 }
        put_u32(buf + 0x204C, 1);
        put_u32(buf + 0x2050, 0x1000);
        put_u32(buf + 0x2054, 0x1008);
        put_u32(buf + 0x2058, 1);
        put_u32(buf + 0x205C, 0x1008);

        Program p = {};
        char err[256] = "";
        const bool opened = program_open_buffer(&p, buf, sizeof(buf), "synth_win_arm64.exe", err, sizeof(err));
        CHECKF(opened, "%s", err);
        if (opened) {
            Analysis a = {};
            const bool ran = analysis_run(&p, &a, nullptr);
            CHECK(ran);
            if (ran) {
                CHECKF(a.syscall_count == 1, "win-arm64 syscalls=%u", a.syscall_count);
                if (a.syscall_count == 1) {
                    CHECK(a.syscalls[0].abi == SCABI_NT && a.syscalls[0].number == 0x0F);
                    CHECK(!strcmp(syscall_kind_name(a.syscalls[0].kind), "svc"));
                }
                CHECKF(a.eh.func_count == 1 && a.eh.scope_count == 1, "win-arm64 EH funcs=%u scopes=%u",
                       a.eh.func_count, a.eh.scope_count);
                if (a.eh.func_count == 1) {
                    CHECK(a.eh.funcs[0].kind == EHK_CSPECIFIC && a.eh.funcs[0].handler == 0x1020);
                }
                const u32 fi = an_func_at(&a, 0x1000);
                const Frame* fr = fi != NONE ? an_frame_of(&a, fi) : nullptr;
                CHECK(fr != nullptr && (fr->flags & FRF_UNWIND) && fr->alloc == 32);
                analysis_free(&a);
            }
            program_close(&p);
        }
    }
}
