// Format detection and loader dispatch (DESIGN.md §6.10), member paths through containers and bytecode modules
// (docs/MANAGED.md §2.2-2.3).
#include "fmt/image.h"
#include "fmt/ct.h"
#include "fmt/raw.h"
#include "fmt/vm/vm_format.h"
#include "core/arena.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }

Format image_detect(const u8* data, u64 size) {
    if (size >= 2 && data[0] == 'M' && data[1] == 'Z') return FMT_PE;
    if (size >= 40 && data[0] == 'V' && data[1] == 'Z') {
        const u16 m = rd16(data + 2), stripped = rd16(data + 6);
        if ((m == 0x14C || m == 0x8664 || m == 0x01C4 || m == 0xAA64 || m == 0xA641) && stripped >= 40) return FMT_TE;
    }
    if (size >= 4 && !memcmp(data, "\x7F" "ELF", 4)) {
        const u16 type = size >= 18 ? rd16(data + 16) : 0;
        return type == 1 ? FMT_ELF_REL : FMT_ELF;                  // ET_REL
    }
    // Bytecode modules (fmt/vm): before Mach-O, whose fat magic CAFEBABE is also the class-file magic (the class row
    // requires a major version >= 45 where a fat header has a small architecture count).
    if (const VmFormatDesc* v = vm_format_detect(data, size)) return (Format)v->format;
    if (size >= 4) {
        const u32 m = rd32(data);
        if (m == 0xFEEDFACE || m == 0xFEEDFACF) {
            const u32 filetype = size >= 16 ? rd32(data + 12) : 0;
            return filetype == 1 ? FMT_MACHO_OBJ : FMT_MACHO;     // MH_OBJECT
        }
        if (m == 0xBEBAFECA || m == 0xBFBAFECA) return FMT_MACHO; // fat header (big-endian CAFEBABE / CAFEBABF)
        if (size >= 16 && !memcmp(data, "dyld_v1", 7)) return FMT_MACHO;     // dyld shared cache
    }
    if (size >= 8 && (!memcmp(data, "!<arch>\n", 8) || !memcmp(data, "!<thin>\n", 8))) return FMT_COFF_OBJ;   // ar archive (.lib / .a): coff_load
    if (size >= 20) {
        const u16 machine = rd16(data);
        if ((machine == 0x14C || machine == 0x8664 || machine == 0x01C4 || machine == 0xAA64 || machine == 0xA641) &&
            rd16(data + 16) == 0 && rd16(data + 2) > 0 && 20 + (u64)rd16(data + 2) * 40 <= size)
            return FMT_COFF_OBJ;
        if (rd16(data) == 0 && rd16(data + 2) == 0xFFFF) return FMT_COFF_OBJ;  // bigobj / import object header
    }
    // Intel HEX, S-records, boot sectors, option ROMs, flash images, zip, UEFI volumes / capsules (fmt/raw.cpp).
    if (raw_detect(data, size) != RAW_FLAT) return FMT_RAW;
    return FMT_UNKNOWN;
}

static bool is_native(Format f) { return f != FMT_UNKNOWN && f < FMT_JAVA_CLASS; }

static thread_local u32 t_depth;        // nested image_load calls (members of members)

// A member path that goes through the container plumbing (fmt/ct.h) instead of the format's own member handling
// (ar members, fat slices, zip / UEFI members by name keep their loaders): '!' paths, and payloads of native programs.
static bool member_via_ct(const u8* data, u64 size, const char* member) {
    if (strchr(member, '!')) return true;
    // Registry rows (fmt/ct.h) have no member loader of their own, and neither do whole-file containers no loader
    // opens (MSI, cabinet ...); zip / UEFI / ar / fat keep theirs.
    const u8 kind = container_detect(data, size);
    if (kind != CT_NONE) return kind > CT_FAT || image_detect(data, size) == FMT_UNKNOWN;
    if (size >= 16 && !memcmp(data, "dyld_v1", 7)) return false;          // dyld shared cache images: macho_load
    const Format f = image_detect(data, size);
    if (f == FMT_MACHO && size >= 4 && (rd32(data) == 0xBEBAFECA || rd32(data) == 0xBFBAFECA)) return false;
    return f == FMT_PE || f == FMT_ELF || f == FMT_MACHO;
}

static bool load_member_path(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    const u8* m = nullptr;
    u64 msize = 0;
    if (!ct_open_member(data, size, opts->member, arena, &m, &msize, err, err_cap)) return false;
    LoadOptions sub = *opts;
    sub.member = nullptr;
    sub.format = image_detect(m, msize) == FMT_UNKNOWN && container_detect(m, msize) == CT_NONE ? FMT_RAW : FMT_UNKNOWN;
    if (!image_load(img, arena, m, msize, &sub, err, err_cap)) return false;
    img->member = arena_strdup(arena, opts->member, strlen(opts->member));
    return true;
}

// A whole-file container that is not a program and has no loader of its own (MSI / compound file, cabinet ...): one
// read-only data segment over the file (hex view, strings), no entry point; its members are the program's payloads
// (members / extract / manifest) and open with --member.
static bool load_container_data(Image* img, const u8* data, u64 size, Arena* arena, char* err, u32 err_cap) {
    constexpr u64 MAX_MAP = 1 * GiB;
    const u64 map = size < MAX_MAP ? size : MAX_MAP;
    *img = {};
    img->file = data;
    img->file_size = size;
    img->entry = RVA_NONE;
    img->security_cookie = RVA_NONE;
    img->format = FMT_RAW;
    img->arch = ARCH_X86;
    img->abi = ABI_NONE;
    img->mem_size = (u32)((map + 0xFFF) & ~0xFFFull);
    img->mem = (u8*)VirtualAlloc(nullptr, img->mem_size ? img->mem_size : 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    img->segs = arena_push_array<Segment>(arena, 1);
    if (!img->mem || !img->segs) {
        image_free(img);
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    memcpy(img->mem, data, (size_t)map);
    Segment* s = &img->segs[0];
    s->vsize = s->file_size = (u32)map;
    s->flags = SEG_READ | SEG_IDATA;
    strncpy_s(s->name, "file", _TRUNCATE);
    img->seg_count = 1;
    char what[64];
    snprintf(what, sizeof(what), "%s", container_kind_name(container_detect(data, size)));
    snprintf(img->warnings, sizeof(img->warnings), "%s opened as data: list its members with `members`, open one with --member%s",
             what, size > map ? " (only the first 1 GiB is mapped)" : "");
    return true;
}

// A container (jar, apk, PYZ ...) whose members are bytecode modules opens as one bundle image.
static u8 detect_bundle_container(const u8* d, u64 n) {
    for (u32 i = 0; i < ct_format_count(); ++i) {
        const CtFormatDesc* f = ct_format_at(i);
        if (!f->detect || !f->list) continue;
        if (f->kind == CT_AR || f->kind == CT_FAT || f->kind == CT_UEFI || f->kind == CT_OPTION_ROM) continue;
        if (f->detect(d, n)) return f->kind;
    }
    return CT_NONE;
}

static bool try_bundle(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, bool* handled, char* err,
                       u32 err_cap) {
    *handled = false;
    const u8 kind = detect_bundle_container(data, size);
    if (kind == CT_NONE) return false;
    ContainerList list;
    char lerr[160];
    if (!container_list(data, size, arena, &list, lerr, sizeof(lerr)) || !vm_bundle_count(&list)) return false;
    *handled = true;
    return vm_load_bundle(img, arena, &list, opts, err, err_cap);
}

static bool load_dispatch(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    if (opts->member && opts->member[0] && member_via_ct(data, size, opts->member))
        return load_member_path(img, arena, data, size, opts, err, err_cap);
    const Format f = opts->format != FMT_UNKNOWN ? opts->format : image_detect(data, size);
    if (!is_native(f) && f != FMT_UNKNOWN) {
        const VmFormatDesc* row = vm_format_of(f);
        if (!row || (row->detect && !row->detect(data, size))) {
            snprintf(err, err_cap, "not a %s file", format_name(f));
            return false;
        }
        return vm_load_flat(row, img, arena, data, size, opts, err, err_cap);
    }
    if (!opts->member && opts->format == FMT_UNKNOWN) {
        bool handled;
        const bool ok = try_bundle(img, arena, data, size, opts, &handled, err, err_cap);
        if (handled) return ok;
    }
    bool ok;
    switch (f) {
        case FMT_PE: ok = pe_load(img, arena, data, size, err, err_cap); break;
        case FMT_ELF: case FMT_ELF_REL: ok = elf_load(img, arena, data, size, opts, err, err_cap); break;
        case FMT_MACHO: case FMT_MACHO_OBJ: ok = macho_load(img, arena, data, size, opts, err, err_cap); break;
        case FMT_COFF_OBJ: ok = coff_load(img, arena, data, size, opts, err, err_cap); break;
        case FMT_TE: case FMT_RAW: ok = raw_load(img, arena, data, size, opts, err, err_cap); break;
        default:
            if (f == FMT_UNKNOWN && container_detect(data, size) != CT_NONE) {
                ok = load_container_data(img, data, size, arena, err, err_cap);
                break;
            }
            snprintf(err, err_cap, "unknown file format (load it as raw with --format raw --arch <x86-16|x86|x64|arm32|arm64>)");
            return false;
    }
    if (!ok) return false;
    if (is_native(img->format) && !img->vm) {       // a member loader may have produced a bytecode image already
        if (!(img->arch == ARCH_ARM32 && img->isa == ISA_THUMB))
            img->isa = isa_of_arch(img->arch);
        img->layout = LAYOUT_REAL;
        vm_run_image_hooks(img, arena, opts);
    }
    return true;
}

bool image_detach_mem_strings(Image* img, Arena* arena) {
    if (!img->mem) return true;
    const u8* lo = img->mem;
    const u8* hi = img->mem + img->mem_size;
    auto fix = [&](const char** s) {
        if (!*s || (const u8*)*s < lo || (const u8*)*s >= hi) return true;
        *s = arena_strdup(arena, *s, strnlen(*s, (size_t)(hi - (const u8*)*s)));
        return *s != nullptr;
    };
    for (u32 i = 0; i < img->import_count; ++i)
        if (!fix(&img->imports[i].dll) || !fix(&img->imports[i].name) || !fix(&img->imports[i].version) ||
            !fix(&img->imports[i].display))
            return false;
    for (u32 i = 0; i < img->export_count; ++i)
        if (!fix(&img->exports[i].name) || !fix(&img->exports[i].forward) || !fix(&img->exports[i].display)) return false;
    for (u32 i = 0; i < img->sym_count; ++i)
        if (!fix(&img->syms[i].name) || !fix(&img->syms[i].display)) return false;
    for (u32 i = 0; i < img->seg_count; ++i)
        if (!fix(&img->segs[i].long_name)) return false;
    return fix(&img->member);
}

bool image_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    LoadOptions none = {};
    if (!opts) opts = &none;
    if (t_depth > CT_MAX_DEPTH + 4) {
        snprintf(err, err_cap, "containers nested too deeply");
        return false;
    }
    // One decompression budget for everything this load unpacks (all nesting levels).
    CtBudget budget = {};
    const bool mine = ct_budget_begin(&budget);
    ++t_depth;
    bool ok = load_dispatch(img, arena, data, size, opts, err, err_cap);
    --t_depth;
    if (mine) ct_budget_end(&budget);
    if (ok && !image_detach_mem_strings(img, arena)) {
        snprintf(err, err_cap, "out of memory");
        image_free(img);
        ok = false;
    }
    return ok;
}

const char* arch_name(Arch a) {
    switch (a) {
        case ARCH_X86: return "x86";
        case ARCH_X64: return "x86-64";
        case ARCH_X86_16: return "x86-16";
        case ARCH_ARM32: return "arm32";
        case ARCH_ARM64: return "arm64";
        default: return "unknown";
    }
}

const char* format_name(Format f) {
    static const char* names[FMT_COUNT] = { "unknown", "PE", "TE", "ELF", "Mach-O", "COFF object", "ELF object",
                                            "Mach-O object", "raw", "Java class", "dex", "WebAssembly", "Python bytecode",
                                            "bundle", "bytecode (test)", "bytecode" };
    return f < FMT_COUNT && names[f] ? names[f] : "unknown";
}

const char* abi_name(Abi a) {
    switch (a) {
        case ABI_NONE:         return "none";
        case ABI_WIN64:        return "Win64";
        case ABI_WIN32:        return "Win32";
        case ABI_SYSV64:       return "SysV x86-64";
        case ABI_SYSV32:       return "SysV i386";
        case ABI_DARWIN64:     return "Darwin x86-64";
        case ABI_DARWIN32:     return "Darwin i386";
        case ABI_UEFI:         return "UEFI";
        case ABI_WIN64_ARM64:  return "win64-arm64";
        case ABI_WIN32_ARM:    return "win32-arm";
        case ABI_AAPCS64:      return "aapcs64";
        case ABI_AAPCS32:      return "aapcs32";
        case ABI_DARWIN_ARM64: return "darwin-arm64";
        case ABI_DARWIN_ARM32: return "darwin-arm32";
        case ABI_UEFI_ARM64:   return "uefi-arm64";
        case ABI_UEFI_ARM32:   return "uefi-arm32";
        default:               return "none";
    }
}
