// Format detection and loader dispatch (DESIGN.md §6.10).
#include "fmt/image.h"
#include "fmt/raw.h"
#include <stdio.h>
#include <string.h>

static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }

Format image_detect(const u8* data, u64 size) {
    if (size >= 2 && data[0] == 'M' && data[1] == 'Z') return FMT_PE;
    if (size >= 2 && data[0] == 'V' && data[1] == 'Z') return FMT_TE;
    if (size >= 4 && !memcmp(data, "\x7F" "ELF", 4)) {
        const u16 type = size >= 18 ? rd16(data + 16) : 0;
        return type == 1 ? FMT_ELF_REL : FMT_ELF;                  // ET_REL
    }
    if (size >= 4) {
        const u32 m = rd32(data);
        if (m == 0xFEEDFACE || m == 0xFEEDFACF) {
            const u32 filetype = size >= 16 ? rd32(data + 12) : 0;
            return filetype == 1 ? FMT_MACHO_OBJ : FMT_MACHO;     // MH_OBJECT
        }
        if (m == 0xBEBAFECA || m == 0xBFBAFECA) return FMT_MACHO; // fat header (big-endian CAFEBABE / CAFEBABF)
        if (size >= 16 && !memcmp(data, "dyld_v1", 7)) return FMT_MACHO;     // dyld shared cache
    }
    if (size >= 8 && !memcmp(data, "!<arch>\n", 8)) return FMT_COFF_OBJ;   // ar archive (.lib / .a): coff_load
    if (size >= 20) {
        const u16 machine = rd16(data);
        if (machine == 0x14C || machine == 0x8664) return FMT_COFF_OBJ;
        if (rd16(data) == 0 && rd16(data + 2) == 0xFFFF) return FMT_COFF_OBJ;  // bigobj / import object header
    }
    // Intel HEX, S-records, boot sectors, option ROMs, flash images, zip, UEFI volumes / capsules (fmt/raw.cpp).
    if (raw_detect(data, size) != RAW_FLAT) return FMT_RAW;
    return FMT_UNKNOWN;
}

bool image_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    LoadOptions none = {};
    if (!opts) opts = &none;
    const Format f = opts->format != FMT_UNKNOWN ? opts->format : image_detect(data, size);
    switch (f) {
        case FMT_PE: return pe_load(img, arena, data, size, err, err_cap);
        case FMT_ELF: case FMT_ELF_REL: return elf_load(img, arena, data, size, opts, err, err_cap);
        case FMT_MACHO: case FMT_MACHO_OBJ: return macho_load(img, arena, data, size, opts, err, err_cap);
        case FMT_COFF_OBJ: return coff_load(img, arena, data, size, opts, err, err_cap);
        case FMT_TE: case FMT_RAW: return raw_load(img, arena, data, size, opts, err, err_cap);
        default:
            snprintf(err, err_cap, "unknown file format (load it as raw with --format raw --arch <x86-16|x86|x64>)");
            return false;
    }
}

const char* arch_name(Arch a) {
    switch (a) {
        case ARCH_X86: return "x86";
        case ARCH_X64: return "x86-64";
        case ARCH_X86_16: return "x86-16";
        default: return "unknown";
    }
}

const char* format_name(Format f) {
    static const char* names[FMT_COUNT] = { "unknown", "PE", "TE", "ELF", "Mach-O", "COFF object", "ELF object",
                                            "Mach-O object", "raw" };
    return f < FMT_COUNT ? names[f] : "unknown";
}

const char* abi_name(Abi a) {
    static const char* names[] = { "none", "Win64", "Win32", "SysV x86-64", "SysV i386", "Darwin x86-64",
                                   "Darwin i386", "UEFI" };
    return a < ARRAY_COUNT(names) ? names[a] : "none";
}
