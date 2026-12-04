// Program integration of the non-PDB debug sources (like dbg/pdb/pdb_program.cpp for PDBs): DWARF of the image or a
// separate debug file, Go pclntab and Mach-O __eh_frame. Their functions become SYM_DEBUG names and analysis seeds
// (FN_DEBUG), DW_AT_noreturn functions join the noreturn set, and program_line_at answers source-line queries.
#include "analysis/program.h"
#include "analysis/gopclntab.h"
#include "arch/abi.h"
#include "core/sort.h"
#include "core/vec.h"
#include "dbg/dwarf/debugfile.h"
#include "dbg/dwarf/dwarf.h"
#include "dbg/pdb/pdb.h"
#include "fmt/dotnet/cli_module.h"
#include "fmt/elf.h"
#include "fmt/ldutil.h"
#include "fmt/macho.h"
#include "fmt/vm/wasm.h"
#include "fmt/vm/wasm_sourcemap.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct DbgName {
    Rva rva;
    const char* name;
};
}  // namespace

static void sort_unique(Vec<Rva>* v) {
    v->count = ld_sort_unique(v->data, v->count);
}

// Adds SYM_DEBUG symbols (first name per address wins) to the (rva, kind)-sorted program symbols.
static void merge_symbols(Program* p, Vec<DbgName>* c) {
    if (!c->count) return;
    DbgName* tmp = (DbgName*)malloc((size_t)c->count * sizeof(DbgName));
    if (!tmp) return;
    radix_sort(c->data, tmp, c->count, [](const DbgName& x) { return x.rva; });      // stable: source order per address
    free(tmp);
    u32 unique = 0;
    for (u32 i = 0; i < c->count; ++i)
        if (!unique || c->data[unique - 1].rva != c->data[i].rva) c->data[unique++] = c->data[i];
    Symbol* syms = arena_push_array<Symbol>(&p->arena, (u64)p->sym_count + unique + 1);
    if (!syms) return;
    u32 a = 0, b = 0, k = 0;
    while (a < p->sym_count || b < unique) {        // SYM_DEBUG sorts after every other kind at one address
        if (b == unique || (a < p->sym_count && p->syms[a].rva <= c->data[b].rva)) syms[k++] = p->syms[a++];
        else { syms[k++] = { c->data[b].rva, SYM_DEBUG, c->data[b].name }; ++b; }
    }
    p->syms = syms;
    p->sym_count = k;
    program_demangle_symbols(p);        // display names for the new SYM_DEBUG entries (Itanium / Rust linkage names)
}

static Rva* freeze(Program* p, Vec<Rva>* v, u32* count) {
    sort_unique(v);
    *count = 0;
    Rva* out = v->count ? arena_push_array<Rva>(&p->arena, v->count) : nullptr;
    if (out) {
        memcpy(out, v->data, (size_t)v->count * sizeof(Rva));
        *count = v->count;
    }
    vec_free(v);
    return out;
}

static bool exec_rva(const Image* img, u64 va, Rva* out) {
    if (img->format == FMT_WASM) {          // code addresses relative to the code section (fmt/vm/wasm.h)
        *out = wasm_dwarf_rva(img, va);
        return *out != RVA_NONE && image_is_exec(img, *out);
    }
    *out = image_rva(img, va);
    return va && *out != RVA_NONE && image_is_exec(img, *out);
}

// Formats whose debug info uses final addresses (objects keep section-relative, unrelocated DWARF).
static bool linked_image(const Image* img) {
    return img->format == FMT_ELF || img->format == FMT_MACHO || img->format == FMT_PE || img->format == FMT_WASM;
}

static bool load_sections(Program* p, const u8* data, u64 size) {
    DwarfSections* secs = arena_push_array<DwarfSections>(&p->arena, 1);
    const bool wasm = p->img.format == FMT_WASM && data == p->img.file;    // .debug_* custom sections
    if (!secs || !(wasm ? wasm_dwarf_sections(&p->img, secs) : dwarf_sections_from_file(secs, data, size, &p->arena))) return false;
    if (!secs->sec[DWS_INFO].data && !secs->sec[DWS_LINE].data) return false;
    p->dwarf_secs = secs;
    return true;
}

// Mach-O: the dSYM bundle next to the binary (<bin>.dSYM/Contents/Resources/DWARF/<bin>), used only when one of its
// slices has the image's LC_UUID (a stale dSYM from another build would attach wrong addresses).
static bool attach_dsym(Program* p) {
    const MachoInfo* mi = p->img.macho;
    char path[1024];
    if (!mi->has_uuid || !dsym_debug_path(p->path, path, sizeof(path))) return false;
    wchar_t w[1024];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path) || !file_map(&p->debug_file, w)) return false;
    u64 off = 0, len = 0;
    if (macho_uuid_slice(p->debug_file.data, p->debug_file.size, mi->uuid, &off, &len) &&
        load_sections(p, p->debug_file.data + off, len)) {
        strncpy_s(p->debug_path, path, _TRUNCATE);
        return true;
    }
    file_unmap(&p->debug_file);
    p->debug_file = {};
    return false;
}

static void attach_dwarf(Program* p, bool separate, Vec<DbgName>* names, Vec<Rva>* seeds, Vec<Rva>* noret) {
    const Image* img = &p->img;
    if (!linked_image(img) || (img->format == FMT_PE && p->pdb)) return;
    bool ok = load_sections(p, img->file, img->file_size);
    if (!ok && separate && img->macho) {
        ok = attach_dsym(p);
    } else if (!ok && separate && img->format == FMT_WASM) {
        const WasmInfo* w = wasm_info_of(img);
        const char* ext = w && w->external_debug_info && img->vm ? vm_str(img->vm, w->external_debug_info) : nullptr;
        char path[1024];
        if (ext && ext[0] && wasm_resolve_rel_path(p->path, ext, path, sizeof(path))) {
            wchar_t wp[1024];
            if (wide_from_utf8(wp, ARRAY_COUNT(wp), path) && file_map(&p->debug_file, wp)) {
                DwarfSections* secs = arena_push_array<DwarfSections>(&p->arena, 1);
                if (secs && wasm_dwarf_sections_from_buf(p->debug_file.data, p->debug_file.size, secs, &p->arena) &&
                    (secs->sec[DWS_INFO].data || secs->sec[DWS_LINE].data)) {
                    p->dwarf_secs = secs;
                    strncpy_s(p->debug_path, path, _TRUNCATE);
                    ok = true;
                } else {
                    file_unmap(&p->debug_file);
                    p->debug_file = {};
                }
            }
        }
    } else if (!ok && separate) {
        char root[1024] = {};
        GetEnvironmentVariableA("PEREGRINE_DEBUG_ROOT", root, sizeof(root));
        char path[1024];
        if (debug_file_find(p->path, img->file, img->file_size, root[0] ? root : nullptr, path, sizeof(path))) {
            wchar_t w[1024];
            wide_from_utf8(w, ARRAY_COUNT(w), path);
            if (file_map(&p->debug_file, w)) {
                ok = load_sections(p, p->debug_file.data, p->debug_file.size);
                if (ok) strncpy_s(p->debug_path, path, _TRUNCATE);
            }
        }
    }
    if (!ok) return;
    Dwarf* d = (Dwarf*)calloc(1, sizeof(Dwarf));
    if (!d) return;
    if (!dwarf_open(d, p->dwarf_secs)) { free(d); return; }
    p->dwarf = d;
    for (u32 i = 0; i < d->func_count; ++i) {
        const DwFunc& f = d->funcs[i];
        if (!(f.flags & DWF_HAS_PC) || (f.flags & (DWF_INLINED | DWF_DECLARATION))) continue;
        Rva rva;
        if (!exec_rva(img, f.low, &rva)) continue;
        vec_push(seeds, rva);
        if (f.flags & DWF_NORETURN) vec_push(noret, rva);
        const char* name = dwarf_str(d, f.name);
        if (!name[0]) name = dwarf_str(d, f.linkage);
        if (name[0]) vec_push(names, DbgName{ rva, name });
    }
    const WasmInfo* wi = img->format == FMT_WASM ? wasm_info_of(img) : nullptr;
    for (u32 i = 0; i < d->global_count; ++i) {
        const DwGlobal& g = d->globals[i];
        const char* name = dwarf_str(d, g.name);
        if (!name[0]) continue;
        Rva rva = RVA_NONE;
        if (wi) {
            if (wi->mem_base != RVA_NONE && g.addr < wi->mem_mapped && (u64)wi->mem_base + g.addr < img->mem_size)
                rva = wi->mem_base + (Rva)g.addr;
        } else {
            if (g.addr) rva = image_rva(img, g.addr);
        }
        if (rva != RVA_NONE) vec_push(names, DbgName{ rva, name });
    }
}

// Go binaries only: the full-file magic scan of gopcln_open_file is skipped unless Go build info is present.
static bool looks_like_go(const u8* d, u64 n) {
    static const char k[] = "Go build";
    for (const u8* p = d; n >= 8;) {
        const u8* g = (const u8*)memchr(p, 'G', n - 7);
        if (!g) return false;
        if (!memcmp(g, k, 8)) return true;
        n -= (u64)(g + 1 - p);
        p = g + 1;
    }
    return false;
}

static bool has_go_section(const Image* img) {
    if (img->elf) {
        for (u32 i = 0; i < img->elf->section_count; ++i)
            if (!strcmp(img->elf->sections[i].name, ".gopclntab")) return true;
    }
    if (img->macho) {
        for (u32 i = 0; i < img->macho->sect_count; ++i)
            if (!strcmp(img->macho->sects[i].sectname, "__gopclntab")) return true;
    }
    for (u32 i = 0; i < img->seg_count; ++i)
        if (!strcmp(img->segs[i].name, ".gopclntab") || !strcmp(img->segs[i].name, "__gopclntab")) return true;
    return false;
}

static void attach_go(Program* p, Vec<DbgName>* names, Vec<Rva>* seeds) {
    const Image* img = &p->img;
    if (img->format != FMT_ELF && img->format != FMT_MACHO && img->format != FMT_PE) return;
    if (!has_go_section(img) && !looks_like_go(img->file, img->file_size)) return;
    GoPcln* g = (GoPcln*)calloc(1, sizeof(GoPcln));
    if (!g) return;
    if (!gopcln_open_file(g, img->file, img->file_size)) { free(g); return; }
    p->go = g;
    for (u32 i = 0; i < g->func_count; ++i) {
        Rva rva;
        if (!exec_rva(img, g->funcs[i].entry, &rva)) continue;
        vec_push(seeds, rva);
        const char* name = gopcln_str(g, g->funcs[i].name);
        if (name[0]) vec_push(names, DbgName{ rva, name });
    }
}

static bool is_data_url(const char* s) {
    return s && (s[0] == 'd' || s[0] == 'D') && (s[1] == 'a' || s[1] == 'A') &&
           (s[2] == 't' || s[2] == 'T') && (s[3] == 'a' || s[3] == 'A') && s[4] == ':';
}

bool program_attach_dwarf(Program* p, bool dwarf, bool separate_files, char* err, u32 err_cap) {
    err[0] = 0;
    Vec<DbgName> names = {};
    Vec<Rva> seeds = {}, noret = {};
    bool cli_pdb = false;
    if (dwarf) {
        attach_dwarf(p, separate_files, &names, &seeds, &noret);
        if (p->img.format == FMT_WASM) {
            const WasmInfo* w = wasm_info_of(&p->img);
            const char* url = w && w->source_map_url && p->img.vm ? vm_str(p->img.vm, w->source_map_url) : nullptr;
            if (url && url[0] && (separate_files || is_data_url(url))) {
                WasmSourceMap* sm = arena_push_array<WasmSourceMap>(&p->arena, 1);
                if (sm && wasm_sourcemap_load(p->path, url, sm, &p->arena)) p->wasm_sm = sm;
            }
        }
        if (separate_files) {
            if (CliModule* cli = cli_module_mut(&p->img)) cli_pdb = cli_attach_external_pdb(cli, p->path);
        }
    }
    attach_go(p, &names, &seeds);
    const MachoInfo* mi = p->img.macho;
    if (mi && mi->eh_frame != RVA_NONE && mi->eh_frame_size) ld_eh_frame_starts(&p->img, mi->eh_frame, mi->eh_frame_size, &seeds);
    merge_symbols(p, &names);
    vec_free(&names);
    p->dbg_funcs = freeze(p, &seeds, &p->dbg_func_count);
    p->dbg_noreturn = freeze(p, &noret, &p->dbg_noreturn_count);
    if (!p->dwarf && !p->go && !p->dbg_func_count && !p->wasm_sm && !cli_pdb) {
        snprintf(err, err_cap, "no DWARF / Go / unwind function data");
        return false;
    }
    return true;
}

void program_detach_dwarf(Program* p) {
    if (p->dwarf) { dwarf_free(p->dwarf); free(p->dwarf); }
    if (p->go) { gopcln_free(p->go); free(p->go); }
    file_unmap(&p->debug_file);
    p->dwarf = nullptr;
    p->go = nullptr;
    p->dwarf_secs = nullptr;
    p->wasm_sm = nullptr;
    p->debug_path[0] = 0;
    p->dbg_funcs = nullptr;
    p->dbg_func_count = 0;
    p->dbg_noreturn = nullptr;
    p->dbg_noreturn_count = 0;
}

bool program_line_at(const Program* p, Rva rva, const char** file, u32* line) {
    *file = nullptr;
    *line = 0;
    if (p->pdb) {
        PdbLineInfo li;
        if (pdb_line_at(p->pdb, rva, &li)) {
            *file = li.file_name ? li.file_name : "";
            *line = li.line;
            return true;
        }
    }
    const u64 va = p->img.base + rva - wasm_dwarf_bias(&p->img);
    if (p->dwarf) {
        DwLine l;
        if (dwarf_line_at(p->dwarf, va, &l)) {
            *file = l.file < p->dwarf->file_count ? dwarf_str(p->dwarf, p->dwarf->files[l.file].path) : "";
            *line = l.line;
            return true;
        }
    }
    if (p->go && gopcln_line_at(p->go, va, file, line)) return true;
    if (p->wasm_sm && wasm_sourcemap_line_at(p->wasm_sm, rva, file, line)) return true;
    if (const CliModule* cli = cli_module_of(&p->img); cli && cli_line_at(cli, rva, file, line)) return true;
    return false;
}

static u32 dwarf_type_byte_size(const Dwarf* d, u32 ti) {
    for (u32 hop = 0; hop < 8 && ti < d->type_count; ++hop) {
        const DwType& t = d->types[ti];
        if (t.kind == DWT_TYPEDEF || t.kind == DWT_CONST || t.kind == DWT_VOLATILE || t.kind == DWT_RESTRICT ||
            t.kind == DWT_ATOMIC) {
            if (t.target == DW_NONE || t.target == ti) break;
            ti = t.target;
            continue;
        }
        if ((t.flags & DWTF_SIZE_KNOWN) && t.size <= 0xFFFFFFFFull) return (u32)t.size;
        break;
    }
    return 0;
}

u32 dwarf_debug_vars(const Program* p, Rva func, DebugVar* out, u32 cap) {
    const Dwarf* dw = p ? p->dwarf : nullptr;
    if (!dw || p->img.format == FMT_WASM) return 0;
    const u64 va = p->img.base + func;
    const u32 fi = dwarf_func_at(dw, va);
    if (fi == DW_NONE || fi >= dw->func_count) return 0;
    const DwFunc& df = dw->funcs[fi];
    if (df.low != va) return 0;
    const Arch arch = p->img.arch;
    const CallConvDesc* cc = abi_cc(abi_default_cc(p->img.abi, arch));
    const u32 ptr = image_ptr_size(&p->img);
    bool have_fb = false;
    i64 fb_bias = 0;
    if (df.frame_base_count && df.frame_base < dw->loc_count) {
        const DwLoc& fb = dw->locs[df.frame_base];
        if (fb.kind == DWL_CFA) {
            have_fb = true;
            fb_bias = arch_is_x86(arch) ? (i64)ptr : 0;
        } else if (fb.kind == DWL_REG && dwarf_reg_abi(arch, fb.reg) == cc->sp_reg) {
            have_fb = true;
            fb_bias = 0;
        } else if (fb.kind == DWL_BREG && dwarf_reg_abi(arch, fb.reg) == cc->sp_reg) {
            have_fb = true;
            fb_bias = fb.value;
        }
    }
    u32 n = 0;
    for (u32 i = 0; i < df.var_count; ++i) {
        const u32 vi = df.first_var + i;
        if (vi >= dw->var_count) break;
        const DwVar& dv = dw->vars[vi];
        if (dv.func != fi || (dv.kind != DWV_PARAM && dv.kind != DWV_LOCAL)) continue;
        const char* name = dwarf_str(dw, dv.name);
        if (!name[0]) continue;
        const bool param = dv.kind == DWV_PARAM;
        DebugVar v = {};
        v.name = name;
        v.size = dwarf_type_byte_size(dw, dv.type);
        v.reg = AR_NONE;
        for (u32 k = 0; k < dv.loc_count; ++k) {
            const u32 li = dv.first_loc + k;
            if (li >= dw->loc_count) break;
            const DwLoc& l = dw->locs[li];
            if (l.pieces > 1) continue;
            if (l.kind == DWL_FBREG && have_fb && !(v.flags & DV_STACK)) {
                const i64 fo = l.value + fb_bias;
                if (fo >= -0x1000000 && fo <= 0x1000000) {
                    v.frame_off = (i32)fo;
                    v.flags |= DV_STACK;
                }
            }
            if (l.kind == DWL_REG && (!(v.flags & DV_REG) || (param && l.lo <= df.low && df.low < l.hi))) {
                const u8 r = dwarf_reg_abi(arch, l.reg);
                if (r != AR_NONE) {
                    v.reg = r;
                    v.flags |= DV_REG;
                }
            }
        }
        if (param) v.flags |= DV_PARAM;
        if (n < cap) out[n] = v;
        ++n;
    }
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
