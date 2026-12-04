// Format-aware commands and load options (M9): --format / --arch / --base / --entry / --member / --no-debug-info for
// every command, the non-PE part of `info` (ELF, COFF objects / archive members, Mach-O, DWARF / Go debug data),
// `members` (archive / container / fat members) and `lines` (source lines from PDB / DWARF / Go).
#include "api/api.h"
#include "analysis/gopclntab.h"
#include "dbg/dwarf/dwarf.h"
#include "fmt/container.h"
#include "api/cmds_il2cpp.h"
#include "fmt/ct.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/module.h"
#include "fmt/elf.h"
#include "fmt/macho.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- load options ----

static bool name_is(const char* a, const char* b) {         // '-' and '_' are interchangeable
    for (; *a && *b; ++a, ++b)
        if (*a != *b && !((*a == '-' || *a == '_') && (*b == '-' || *b == '_'))) return false;
    return *a == *b;
}

static bool parse_u64(const char* s, u64* out) {
    if (!s || !*s) return false;
    char* end = nullptr;
    *out = _strtoui64(s, &end, 16);                             // addresses are hex (0x optional)
    return end && !*end;
}

bool ctx_load_option(CmdCtx* ctx, const char* name, const char* value, char* err, u32 err_cap) {
    LoadOptions* o = &ctx->load;
    if (name_is(name, "no-debug-info")) { o->no_debug_info = true; return true; }
    if (name_is(name, "no-pdb")) { o->no_pdb = true; return true; }
    if (!value) { snprintf(err, err_cap, "--%s needs a value", name); return false; }
    if (name_is(name, "format")) {
        static const struct { const char* n; Format f; } fmts[] = {
            { "pe", FMT_PE }, { "te", FMT_TE }, { "elf", FMT_ELF }, { "macho", FMT_MACHO }, { "mach-o", FMT_MACHO },
            { "coff", FMT_COFF_OBJ }, { "obj", FMT_COFF_OBJ }, { "lib", FMT_COFF_OBJ }, { "ar", FMT_COFF_OBJ },
            { "raw", FMT_RAW }, { "bin", FMT_RAW },
        };
        for (const auto& f : fmts)
            if (!_stricmp(value, f.n)) { o->format = f.f; return true; }
        snprintf(err, err_cap, "unknown --format '%s' (pe, te, elf, macho, coff, raw)", value);
        return false;
    }
    if (name_is(name, "arch")) {
        if (!_stricmp(value, "x86-16") || !_stricmp(value, "x86_16") || !_stricmp(value, "16")) o->arch = ARCH_X86_16;
        else if (!_stricmp(value, "x86") || !_stricmp(value, "i386") || !_stricmp(value, "32")) o->arch = ARCH_X86;
        else if (!_stricmp(value, "x64") || !_stricmp(value, "x86-64") || !_stricmp(value, "amd64") || !_stricmp(value, "64"))
            o->arch = ARCH_X64;
        else if (!_stricmp(value, "arm") || !_stricmp(value, "arm32") || !_stricmp(value, "thumb")) o->arch = ARCH_ARM32;
        else if (!_stricmp(value, "arm64") || !_stricmp(value, "aarch64")) o->arch = ARCH_ARM64;
        else { snprintf(err, err_cap, "unknown --arch '%s' (x86-16, x86, x64, arm32, thumb, arm64)", value); return false; }
        return true;
    }
    if (name_is(name, "base") || name_is(name, "entry")) {
        u64 v;
        if (!parse_u64(value, &v)) { snprintf(err, err_cap, "--%s: '%s' is not a hex address", name, value); return false; }
        if (name_is(name, "base")) { o->has_base = true; o->base = v; }
        else { o->has_entry = true; o->entry = v; }
        return true;
    }
    if (name_is(name, "pdb")) {
        strncpy_s(ctx->load_pdb, value, _TRUNCATE);
        o->pdb_path = ctx->load_pdb;
        return true;
    }
    if (name_is(name, "metadata")) {
        strncpy_s(ctx->load_metadata, value, _TRUNCATE);
        o->il2cpp_metadata = ctx->load_metadata;
        return true;
    }
    if (name_is(name, "sigs")) {
        if (!ctx_add_sigs(ctx, value)) { snprintf(err, err_cap, "too many --sigs files"); return false; }
        return true;
    }
    if (name_is(name, "member")) {
        strncpy_s(ctx->load_member, value, _TRUNCATE);
        o->member = ctx->load_member;
        return true;
    }
    snprintf(err, err_cap, "unknown load option --%s", name);
    return false;
}

int ctx_take_load_options(CmdCtx* ctx, int argc, char** argv, char* err, u32 err_cap) {
    static const char* const names[] = { "format", "arch", "base", "entry", "member", "pdb", "metadata", "sigs" };
    int n = 0;
    for (int i = 0; i < argc; ++i) {
        const char* s = argv[i];
        if (!strcmp(s, "--no-debug-info")) { ctx->load.no_debug_info = true; continue; }
        if (!strcmp(s, "--no-pdb")) { ctx->load.no_pdb = true; continue; }
        bool taken = false;
        for (const char* name : names) {
            const size_t len = strlen(name);
            if (s[0] != '-' || s[1] != '-' || strncmp(s + 2, name, len)) continue;
            const char* v = nullptr;
            if (s[2 + len] == '=') v = s + 3 + len;
            else if (!s[2 + len]) v = i + 1 < argc ? argv[++i] : nullptr;
            else continue;
            // Output formats of the graph commands (cfg / callgraph --format text|json|dot) stay with the command.
            if (!strcmp(name, "format") && v && (!_stricmp(v, "text") || !_stricmp(v, "json") || !_stricmp(v, "dot"))) {
                if (s[2 + len] != '=') --i;
                break;
            }
            if (!ctx_load_option(ctx, name, v, err, err_cap)) return -1;
            taken = true;
            break;
        }
        if (!taken) argv[n++] = argv[i];
    }
    return n;
}

// ---- info details ----

static void hex_bytes(const u8* p, u32 n, char* out, u32 cap) {
    u32 k = 0;
    for (u32 i = 0; i < n && k + 3 < cap; ++i) k += (u32)snprintf(out + k, cap - k, "%02x", p[i]);
    out[k] = 0;
}

static const char* elf_type_name(const ElfInfo* e, const Image* img) {
    if (e->type == 1) return "relocatable object";
    if (e->type == 2) return "executable";
    return img->is_dll ? "shared object" : e->pie ? "PIE executable" : "shared object (with entry)";
}

static void elf_details(const CmdCtx* ctx, CmdOut* o) {
    const Image* img = &ctx->prog->img;
    const ElfInfo* e = img->elf;
    if (o->json) {
        JsonWriter* w = &o->jw;
        jw_key(w, "elf"); jw_obj_begin(w);
        jw_key(w, "type"); jw_str(w, elf_type_name(e, img));
        jw_key(w, "class"); jw_u64(w, e->elf_class == 2 ? 64 : 32);
        jw_key(w, "osabi"); jw_u64(w, e->osabi);
        if (e->interp) { jw_key(w, "interpreter"); jw_str(w, e->interp); }
        if (e->soname) { jw_key(w, "soname"); jw_str(w, e->soname); }
        if (e->runpath) { jw_key(w, "runpath"); jw_str(w, e->runpath); }
        jw_key(w, "needed"); jw_arr_begin(w);
        for (u32 i = 0; i < e->needed_count; ++i) jw_str(w, e->needed[i]);
        jw_arr_end(w);
        if (img->build_id_len) {
            char id[80];
            hex_bytes(img->build_id, img->build_id_len, id, sizeof(id));
            jw_key(w, "build_id"); jw_str(w, id);
        }
        if (e->debuglink) { jw_key(w, "debuglink"); jw_str(w, e->debuglink); }
        jw_key(w, "sections"); jw_u64(w, e->section_count);
        jw_key(w, "compressed_sections"); jw_u64(w, e->compressed_count);
        jw_key(w, "symtab"); jw_u64(w, e->symtab_count);
        jw_key(w, "dynsym"); jw_u64(w, e->dynsym_count);
        jw_key(w, "plt_stubs"); jw_u64(w, e->plt_count);
        jw_key(w, "relocations"); jw_u64(w, e->reloc_count);
        jw_key(w, "relocations_unsupported"); jw_u64(w, e->reloc_unsupported);
        jw_obj_end(w);
        return;
    }
    out_text(o, "elf         %s, ELF%u, OS/ABI %u\n", elf_type_name(e, img), e->elf_class == 2 ? 64 : 32, e->osabi);
    if (e->interp) out_text(o, "interpreter %s\n", e->interp);
    if (e->soname) out_text(o, "soname      %s\n", e->soname);
    if (e->needed_count) {
        out_text(o, "needed      ");
        for (u32 i = 0; i < e->needed_count; ++i) out_text(o, "%s%s", i ? ", " : "", e->needed[i]);
        out_text(o, "\n");
    }
    if (e->runpath) out_text(o, "runpath     %s\n", e->runpath);
    if (img->build_id_len) {
        char id[80];
        hex_bytes(img->build_id, img->build_id_len, id, sizeof(id));
        out_text(o, "build-id    %s\n", id);
    }
    if (e->debuglink) out_text(o, "debuglink   %s (crc %08X)\n", e->debuglink, e->debuglink_crc);
    out_text(o, "tables      symtab %u, dynsym %u, %u PLT stubs, %u relocations (%u not applied)\n", e->symtab_count,
             e->dynsym_count, e->plt_count, e->reloc_count, e->reloc_unsupported);
    out_text(o, "sections    %u (%u compressed)\n", e->section_count, e->compressed_count);
}

static void macho_details(const CmdCtx* ctx, CmdOut* o) {
    const MachoInfo* m = ctx->prog->img.macho;
    static const char* const types[] = { "?", "object", "executable", "fvmlib", "core", "preload", "dylib", "dylinker",
                                         "bundle", "dylib stub", "dSYM", "kext" };
    const char* type = m->filetype < ARRAY_COUNT(types) ? types[m->filetype] : "?";
    char uuid[40] = {};
    if (m->has_uuid) hex_bytes(m->uuid, 16, uuid, sizeof(uuid));
    if (o->json) {
        JsonWriter* w = &o->jw;
        jw_key(w, "macho"); jw_obj_begin(w);
        jw_key(w, "type"); jw_str(w, type);
        jw_key(w, "cpu"); jw_str(w, macho_cpu_name(m->cputype, m->cpusubtype));
        if (m->dylinker) { jw_key(w, "dylinker"); jw_str(w, m->dylinker); }
        if (m->id_dylib) { jw_key(w, "install_name"); jw_str(w, m->id_dylib); }
        jw_key(w, "dylibs"); jw_arr_begin(w);
        for (u32 i = 0; i < m->dylib_count; ++i) jw_str(w, m->dylibs[i].path ? m->dylibs[i].path : "");
        jw_arr_end(w);
        if (m->has_uuid) { jw_key(w, "uuid"); jw_str(w, uuid); }
        jw_key(w, "chained_fixups"); jw_bool(w, m->chained_fixups);
        jw_key(w, "load_commands"); jw_u64(w, m->cmd_count);
        jw_obj_end(w);
        return;
    }
    out_text(o, "mach-o      %s, %s, %u load commands%s\n", type, macho_cpu_name(m->cputype, m->cpusubtype), m->cmd_count,
             m->chained_fixups ? ", chained fixups" : "");
    if (m->dylinker) out_text(o, "dylinker    %s\n", m->dylinker);
    if (m->id_dylib) out_text(o, "install     %s\n", m->id_dylib);
    if (m->dylib_count) {
        out_text(o, "dylibs      ");
        for (u32 i = 0; i < m->dylib_count; ++i) out_text(o, "%s%s", i ? ", " : "", m->dylibs[i].leaf ? m->dylibs[i].leaf : "?");
        out_text(o, "\n");
    }
    if (m->has_uuid) out_text(o, "uuid        %s\n", uuid);
}

static void debug_details(const CmdCtx* ctx, CmdOut* o) {
    const Program* p = ctx->prog;
    if (o->json) {
        JsonWriter* w = &o->jw;
        if (p->img.member) { jw_key(w, "member"); jw_str(w, p->img.member); }
        if (p->dwarf) {
            jw_key(w, "dwarf"); jw_obj_begin(w);
            jw_key(w, "units"); jw_u64(w, p->dwarf->cu_count);
            jw_key(w, "functions"); jw_u64(w, p->dwarf->func_count);
            jw_key(w, "lines"); jw_u64(w, p->dwarf->line_count);
            if (p->debug_path[0]) { jw_key(w, "debug_file"); jw_str(w, p->debug_path); }
            jw_obj_end(w);
        }
        if (p->go) {
            jw_key(w, "go"); jw_obj_begin(w);
            jw_key(w, "pclntab_version"); jw_u64(w, p->go->version);
            jw_key(w, "functions"); jw_u64(w, p->go->func_count);
            jw_obj_end(w);
        }
        il2_info_lines(p, o);
        jw_key(w, "debug_seeds"); jw_u64(w, p->dbg_func_count);
        return;
    }
    if (p->img.member) out_text(o, "member      %s\n", p->img.member);
    if (p->dwarf)
        out_text(o, "dwarf       %u units, %u functions, %u line rows%s%s\n", p->dwarf->cu_count, p->dwarf->func_count,
                 p->dwarf->line_count, p->debug_path[0] ? " from " : "", p->debug_path);
    il2_info_lines(p, o);
    if (p->go) {
        static const char* const vers[] = { "?", "1.2", "1.16", "1.18", "1.20+" };
        out_text(o, "go          pclntab %s, %u functions\n", p->go->version < ARRAY_COUNT(vers) ? vers[p->go->version] : "?",
                 p->go->func_count);
    }
}

// Bytecode modules (ISA, layout, module table counts) and the containers in the file ("Contains:" lines).
static void vm_details(const CmdCtx* ctx, CmdOut* o) {
    const Program* p = ctx->prog;
    const Image* img = &p->img;
    const VmModule* m = img->vm;
    static const char* const layouts[] = { "image", "flat file", "bundle image" };
    const char* layout = img->layout < 3 ? layouts[img->layout] : "?";
    if (o->json) {
        JsonWriter* w = &o->jw;
        jw_key(w, "isa"); jw_str(w, isa_name(img->isa));
        if (img->layout != LAYOUT_REAL) { jw_key(w, "layout"); jw_str(w, layout); jw_key(w, "layout_version"); jw_u64(w, img->layout_version); }
        if (img->isa_range_count) { jw_key(w, "isa_ranges"); jw_u64(w, img->isa_range_count); }
        if (m) {
            jw_key(w, "module"); jw_obj_begin(w);
            jw_key(w, "isa"); jw_str(w, isa_name(m->isa));
            jw_key(w, "types"); jw_u64(w, m->type_count);
            jw_key(w, "methods"); jw_u64(w, m->method_count);
            jw_key(w, "methods_with_code"); jw_u64(w, m->by_code_count);
            jw_key(w, "fields"); jw_u64(w, m->field_count);
            jw_key(w, "refs"); jw_u64(w, m->ref_count);
            jw_key(w, "literals"); jw_u64(w, m->string_count);
            jw_key(w, "resources"); jw_u64(w, m->res_count);
            if (m->producer) { jw_key(w, "producer"); jw_str(w, m->producer); }
            jw_obj_end(w);
        }
        if (p->payload_count) {
            jw_key(w, "contains"); jw_arr_begin(w);
            for (u32 i = 0; i < p->payload_count; ++i) {
                const ContainerList& l = p->payloads[i];
                jw_obj_begin(w);
                jw_key(w, "kind"); jw_str(w, container_kind_name(l.kind));
                if (l.subkind) { jw_key(w, "holds"); jw_str(w, container_subkind_name(l.subkind)); }
                if (l.version[0]) { jw_key(w, "version"); jw_str(w, l.version); }
                jw_key(w, "offset"); jw_u64(w, l.offset);
                jw_key(w, "members"); jw_u64(w, l.count);
                jw_obj_end(w);
            }
            jw_arr_end(w);
        }
        return;
    }
    if (!isa_is_native(img->isa) || img->isa_range_count || img->layout != LAYOUT_REAL)
        out_text(o, "isa         %s%s%s, %s layout v%u\n", isa_name(img->isa), img->isa_range_count ? " + " : "",
                 img->isa_range_count ? (img->vm ? "bytecode ranges" : "mixed ISA ranges") : "", layout, img->layout_version);
    if (m)
        out_text(o, "module      %s: %u types, %u methods (%u with code), %u fields, %u refs, %u literals%s%s\n", isa_name(m->isa),
                 m->type_count, m->method_count, m->by_code_count, m->field_count, m->ref_count, m->string_count,
                 m->producer ? ", " : "", m->producer ? m->producer : "");
    for (u32 i = 0; i < p->payload_count; ++i) {
        char what[200];
        ct_describe(&p->payloads[i], what, sizeof(what));
        out_text(o, "contains    %s (at 0x%llX)\n", what, (unsigned long long)p->payloads[i].offset);
    }
}

void info_format_details(CmdCtx* ctx, CmdOut* o) {
    const Image* img = &ctx->prog->img;
    vm_details(ctx, o);
    if (img->elf) elf_details(ctx, o);
    if (img->macho) macho_details(ctx, o);
    debug_details(ctx, o);
    info_aot_details(ctx, o);       // NativeAOT / GraalVM runtime metadata (cmds_aot.cpp)
}

// ---- members ----

static const ArgDesc s_members_args[] = {
    { "path", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL,
      "Archive (.a / .lib), fat Mach-O, zip, firmware file, installer or wrapped program" },
    { "member", ARG_STRING, 0, "List the members of this nested container ('!' between levels: a.xapk!base.apk)" },
    PAGING_ARGS,
};

static bool cmd_members(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* path = arg_str(args, "path");
    const char* member = arg_str(args, "member");
    if ((!member || !*member) && ctx->load.member && ctx->load.member[0]) member = ctx->load.member;   // CLI --member
    wchar_t w[1024];
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    MappedFile f = {};
    if (!file_map(&f, w)) return out_error(o, "%s: can't open the file", path);
    Arena arena;
    if (!arena_init(&arena, 64 * GiB)) { file_unmap(&f); return out_error(o, "out of address space"); }
    ContainerList lists[8];
    char err[512];
    const u32 nl = ct_lists_at(f.data, f.size, member, &arena, lists, ARRAY_COUNT(lists), err, sizeof(err));
    const bool ok = nl != 0;
    if (!ok) {
        out_error(o, "%s: %s", path, err);
    } else {
        out_json_str(o, "kind", container_kind_name(lists[0].kind));
        u32 total = 0;
        out_list_begin(o, "containers");
        for (u32 li = 0; li < nl; ++li) {
            const ContainerList& l = lists[li];
            char what[200];
            ct_describe(&l, what, sizeof(what));
            if (nl == 1 && !l.offset && !l.version[0] && !l.subkind) out_text(o, "%s: %s, %u entries\n", path, container_kind_name(l.kind), l.count);
            else out_text(o, "%s%s%s: %s (at 0x%llX)\n", path, member ? "!" : "", member ? member : "", what, (unsigned long long)l.offset);
            out_obj_begin(o, nullptr);
            out_json_str(o, "kind", container_kind_name(l.kind));
            if (l.subkind) out_json_str(o, "holds", container_subkind_name(l.subkind));
            if (l.version[0]) out_json_str(o, "version", l.version);
            out_json_u64(o, "offset", l.offset);
            out_json_u64(o, "count", l.count);
            out_obj_end(o);
            total += l.count;
        }
        out_list_end(o);
        Pager pg;
        pager_init(&pg, ctx, args);
        out_list_begin(o, "members");
        for (u32 li = 0; li < nl; ++li) {
            const ContainerList& list = lists[li];
            for (u32 i = 0; i < list.count; ++i) {
                const ContainerEntry& e = list.entries[i];
                if (!pager_take(&pg, o)) continue;
                out_obj_begin(o, nullptr);
                out_text(o, "  #");
                out_u64(o, "index", i, -4);
                if (nl > 1) out_json_u64(o, "container", li);
                out_text(o, "  ");
                out_u64(o, "size", e.size, 10);
                const char* tag = (e.flags & CE_IMAGE) ? "image" : (e.flags & CE_VM) ? "code " : (e.flags & CE_CONTAINER) ? "cont " :
                                  (e.flags & CE_DIR) ? "dir  " : (e.flags & CE_ENCRYPTED) ? "encr " : "     ";
                out_text(o, "  %s  ", tag);
                out_bool(o, "image", (e.flags & CE_IMAGE) != 0);
                if (e.flags & CE_ENCRYPTED) out_bool(o, "encrypted", true);
                out_text(o, "%*s", (int)e.depth * 2, "");
                out_str(o, "path", e.path ? e.path : "");
                if (e.label) {
                    out_text(o, "  (");
                    out_str(o, "label", e.label);
                    out_text(o, ")");
                }
                out_text(o, "\n");
                out_obj_end(o);
            }
        }
        out_list_end(o);
        pager_end(&pg, o, "members", "open one with --member <path | #index> ('!' for nested containers)");
        for (u32 li = 0; li < nl; ++li)
            if (lists[li].warnings[0]) {
                out_text(o, "warning: %s\n", lists[li].warnings);
                out_json_str(o, "warning", lists[li].warnings);
            }
        (void)total;
    }
    arena_free(&arena);
    file_unmap(&f);
    return ok;
}

static const CmdDesc s_members = { "list_members", "members",
                                   "Members of an archive, fat Mach-O, zip, firmware container, installer or wrapped program "
                                   "(payloads in PE / ELF / Mach-O files too)", CG_PROGRAM,
                                   CMD_ARGS(s_members_args), CMD_NO_PROGRAM | CMD_PAGED, cmd_members };
CMD_REGISTER(s_members);

// ---- lines ----

static const ArgDesc s_lines_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Address or function (VA or name)" },
    PAGING_ARGS,
};

static void line_row(CmdCtx* ctx, CmdOut* o, Rva rva, const char* file, u32 line) {
    out_obj_begin(o, nullptr);
    out_hex(o, "address", ctx_va(ctx, rva));
    out_text(o, "  ");
    out_str(o, "file", file);
    out_text(o, ":");
    out_u64(o, "line", line);
    out_text(o, "\n");
    out_obj_end(o);
}

// The source line of an address, or for a function start every line change over its instructions.
static bool cmd_lines(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const Program* p = ctx->prog;
    if (!p->pdb && !p->dwarf && !p->go) return out_error(o, "no line information (no PDB, DWARF or Go pclntab)");
    const Analysis* a = ctx->an;
    const u32 f = an_func_at(a, rva);
    const char* file = nullptr;
    u32 line = 0;
    out_list_begin(o, "lines");
    if (f == NONE) {
        if (!program_line_at(p, rva, &file, &line)) { out_list_end(o); return out_error(o, "no line information at this address"); }
        line_row(ctx, o, rva, file, line);
        out_list_end(o);
        return true;
    }
    Pager pg;
    pager_init(&pg, ctx, args);
    const Func& fn = a->funcs[f];
    const char* last_file = nullptr;
    u32 last_line = 0;
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            if (!program_line_at(p, a->insns[i].rva, &file, &line)) continue;
            if (line == last_line && last_file && !strcmp(file, last_file)) continue;
            last_file = file;
            last_line = line;
            if (pager_take(&pg, o)) line_row(ctx, o, a->insns[i].rva, file, line);
        }
    }
    out_list_end(o);
    pager_end(&pg, o, "line changes");
    return true;
}

static const CmdDesc s_lines = { "source_lines", "lines", "Source file:line of an address, or every line of a function",
                                 CG_CODE, CMD_ARGS(s_lines_args), CMD_PAGED, cmd_lines };
CMD_REGISTER(s_lines);
