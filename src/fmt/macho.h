#pragma once
// Mach-O side tables (DESIGN.md §6.1, §6.10): what the format-neutral Image doesn't hold — load commands, the
// segment / section layout, dylibs, compact unwind entries and the ObjC runtime metadata. Built by macho_load
// into the program arena; `Image.macho` points at it (null for other formats).
#include "fmt/image.h"

struct MachoSlice {                 // one architecture of a fat / universal file
    u32 cputype, cpusubtype;
    u64 offset, size;
    const char* name;               // "x86_64", "i386", "arm64", ... (static string)
};

// Architectures of a fat file (or the single one of a thin file). Returns the total count, fills up to `cap`.
u32 macho_list_slices(const u8* data, u64 size, MachoSlice* out, u32 cap);

// LC_UUID of a thin Mach-O; the slice of a (fat or thin) file whose LC_UUID is `uuid` (dSYM matching).
bool macho_thin_uuid(const u8* data, u64 size, u8 out[16]);
bool macho_uuid_slice(const u8* data, u64 size, const u8 uuid[16], u64* off, u64* len);

struct DyldCacheImage {             // one image of a dyld shared cache
    u64 address;                    // mach header address
    u64 file_offset;                // of the mach header inside the main cache file, ~0 when it is in a sub-cache
    const char* path;               // install name (points into the cache data)
};

// Images of a dyld shared cache ("dyld_v1" magic, x86-64 / i386). Returns the total count, fills up to `cap`;
// 0 when the data isn't a cache. A cache image opens with LoadOptions.member = its path (or leaf name).
u32 macho_list_cache_images(const u8* data, u64 size, DyldCacheImage* out, u32 cap);
// File-name suffixes of a split cache's companion files (".01", ".02", ... or ".1", ".2" for older caches, then
// ".symbols"), to open next to the main file and pass as LoadOptions.subfiles. Returns the count (0: not split).
u32 macho_cache_subfile_suffixes(const u8* data, u64 size, char (*out)[32], u32 cap);

struct MachoLoadCmd {
    u32 cmd, size;
    u32 offset;                     // file offset (inside the slice)
};

struct MachoSegment {
    char name[17];
    u64 vmaddr, vmsize, fileoff, filesize;
    u32 maxprot, initprot, flags;
    u32 first_sect, sect_count;     // into MachoInfo.sects
    bool mapped;                    // part of Image.mem (not __PAGEZERO / outside the 4 GiB span)
};

struct MachoSection {
    char segname[17], sectname[17];
    u64 addr, size;
    u32 offset, align, reloff, nreloc, flags, reserved1, reserved2;
    Rva rva;                        // RVA_NONE when not mapped
    u32 seg;                        // owning MachoSegment
};

enum MachoDylibKind : u8 { DYLIB_LOAD, DYLIB_WEAK, DYLIB_REEXPORT, DYLIB_LAZY, DYLIB_UPWARD };
struct MachoDylib {
    const char* path;               // install name as written
    const char* leaf;               // "libSystem.B.dylib", "Foundation"
    u32 current_version, compat_version;
    u8 kind;                        // MachoDylibKind
};

struct MachoUnwind {                // __unwind_info entry: function start + compact unwind encoding
    Rva rva;
    u32 encoding;
};

struct MachoDataInCode {
    Rva rva;
    u16 length, kind;               // DICE_KIND_DATA = 1, JUMP_TABLE8 / 16 / 32 = 2 / 3 / 4, ABS_JUMP_TABLE32 = 5
};

// ---- ObjC (objc2 ABI) ----

enum ObjcClassFlags : u8 { OBJC_CATEGORY = 1, OBJC_EXTERNAL = 2 /* category on a class from another image */ };
struct ObjcClass {
    const char* name;               // class name, or "Class(Category)" for categories
    const char* super_name;         // null for root classes / unknown
    Rva rva;                        // class_t (category_t for categories)
    u32 first_method, method_count; // into MachoInfo.objc_methods
    u32 first_ivar, ivar_count;
    u32 first_prop, prop_count;
    u8 flags;                       // ObjcClassFlags
};

struct ObjcMethod {
    Rva imp;                        // RVA_NONE when the method has no implementation in this image
    const char* name;               // "-[Class sel]" / "+[Class sel]"
    const char* sel;
    const char* types;              // type encoding, may be null
    u32 cls;                        // into objc_classes
    u8 is_class;                    // + method (from the metaclass / category class methods)
};

struct ObjcIvar {
    const char* name;
    const char* type;
    u32 offset;                     // value of the ivar offset variable
    u32 size;
    u32 cls;
};

struct ObjcProp {
    const char* name;
    const char* attrs;
    u32 cls;
};

enum ObjcRefKind : u8 { OBJC_SELREF, OBJC_CLASSREF, OBJC_SUPERREF };
struct ObjcRef {                    // slot in __objc_selrefs / __objc_classrefs / __objc_superrefs
    Rva slot;
    const char* name;               // selector, or class name
    u8 kind;                        // ObjcRefKind
};

struct MachoInfo {
    u32 cputype, cpusubtype, filetype, flags;
    bool is64;
    u64 slice_offset;               // offset of this architecture inside a fat file (0 for thin files)
    u64 header_offset;              // file offset of the mach header (dyld shared cache images; else 0)
    const char* cache_image;        // install name when loaded out of a dyld shared cache, else null
    u64 header_vmaddr;              // address of the mach header (segment with fileoff 0)

    MachoLoadCmd* cmds; u32 cmd_count;
    MachoSegment* segs; u32 seg_count;
    MachoSection* sects; u32 sect_count;
    MachoDylib* dylibs; u32 dylib_count;    // library ordinals 1..N
    const char* id_dylib;           // LC_ID_DYLIB install name (dylibs)
    const char* dylinker;           // LC_LOAD_DYLINKER
    const char** rpaths; u32 rpath_count;
    u8 uuid[16]; bool has_uuid;
    u32 platform, minos, sdk;       // LC_BUILD_VERSION / LC_VERSION_MIN_*
    u32 codesig_off, codesig_size;  // LC_CODE_SIGNATURE (listed, not verified)
    bool chained_fixups;            // LC_DYLD_CHAINED_FIXUPS present
    u16 chained_format;             // pointer format of the first segment with fixups

    MachoUnwind* unwind; u32 unwind_count;          // sorted by rva
    MachoDataInCode* dice; u32 dice_count;
    Rva eh_frame; u32 eh_frame_size;                // __eh_frame (FDE parsing: dbg/dwarf), RVA_NONE if absent

    // Raw (mangled, with the leading '_') name of each Image.syms entry; Image.syms names drop one leading '_'.
    const char** raw_names;

    ObjcClass* objc_classes; u32 objc_class_count;  // classes, then categories
    ObjcMethod* objc_methods; u32 objc_method_count;
    ObjcIvar* objc_ivars; u32 objc_ivar_count;
    ObjcProp* objc_props; u32 objc_prop_count;
    ObjcRef* objc_refs; u32 objc_ref_count;         // sorted by slot
    Rva* objc_msgsend; u32 objc_msgsend_count;      // sorted: stubs / import slots of objc_msgSend*
};

const char* macho_cmd_name(u32 cmd);                // "LC_SEGMENT_64", ... or null
const char* macho_cpu_name(u32 cputype, u32 cpusubtype);
const ObjcRef* macho_objc_ref_at(const MachoInfo* mi, Rva slot);   // binary search, null if none
