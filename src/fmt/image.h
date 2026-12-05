#pragma once
// Format-neutral loaded image: what a loader (PE now, ELF later) produces. Read-only after load.
// Names point into `mem` or the program arena (they become string-pool offsets with the database, DESIGN.md §6.2).
#include "core/types.h"

struct Arena;

enum Arch : u8 { ARCH_NONE, ARCH_X86, ARCH_X64, ARCH_X86_16, ARCH_ARM32, ARCH_ARM64 };
inline bool arch_is_x86(Arch a) { return a == ARCH_X86 || a == ARCH_X64 || a == ARCH_X86_16; }
inline bool arch_is_arm(Arch a) { return a == ARCH_ARM32 || a == ARCH_ARM64; }
inline bool arch_is_64(Arch a) { return a == ARCH_X64 || a == ARCH_ARM64; }

enum Format : u8 {
    FMT_UNKNOWN, FMT_PE, FMT_TE, FMT_ELF, FMT_MACHO, FMT_COFF_OBJ, FMT_ELF_REL, FMT_MACHO_OBJ, FMT_RAW,
    // Managed / bytecode modules (docs/MANAGED.md §2.3, fmt/vm/vm_format.h): flat-file layout (Rva = file offset) or
    // bundle image (members of a jar / apk / PYZ back to back). .NET assemblies stay FMT_PE (real image layout).
    FMT_JAVA_CLASS, FMT_DEX, FMT_WASM, FMT_PYC,
    FMT_BUNDLE,                     // bundle image: Image.vm holds the members' module tables
    FMT_VM_TEST,                    // tests/ only (the toy ISA_TEST format)
    FMT_VM_RESERVED,
    FMT_COUNT
};

// Instruction set of a code range (docs/MANAGED.md §2.4, fmt/vm/isa.h). The x86 rows wrap arch/x86 (Zydis); the VM
// rows are registered by the format code (ISA_REGISTER). Image.isa is the default for the whole image, IsaRange
// marks code whose ISA differs (IL bodies inside a mixed-mode .NET image).
enum Isa : u8 { ISA_X86_16, ISA_X86, ISA_X64, ISA_ARM32, ISA_THUMB, ISA_ARM64,
                ISA_WASM, ISA_CIL, ISA_DALVIK, ISA_JVM, ISA_PYC,
                ISA_TEST,           // tests/ only: proves the seam with a toy bytecode
                ISA_COUNT };
inline bool isa_is_x86(u8 isa) { return isa <= ISA_X64; }
inline bool isa_is_arm(u8 isa) { return isa >= ISA_ARM32 && isa <= ISA_ARM64; }
inline bool isa_is_native(u8 isa) { return isa <= ISA_ARM64; }
inline bool isa_is_vm(u8 isa) { return isa > ISA_ARM64 && isa < ISA_COUNT; }
struct IsaRange { Rva rva; u32 size; u8 isa; };

// How the image's addresses relate to the file (MANAGED.md §2.3). Saved in the .pgdb with LAYOUT_VERSION: a layout
// change would move user records (bundle members are placed by this code, not by the file).
enum ImageLayout : u8 { LAYOUT_REAL, LAYOUT_FLAT, LAYOUT_BUNDLE };

enum Abi : u8 {
    ABI_NONE, ABI_WIN64, ABI_WIN32, ABI_SYSV64, ABI_SYSV32, ABI_DARWIN64, ABI_DARWIN32, ABI_UEFI,
    ABI_WIN64_ARM64, ABI_WIN32_ARM, ABI_AAPCS64, ABI_AAPCS32, ABI_DARWIN_ARM64, ABI_DARWIN_ARM32,
    ABI_UEFI_ARM64, ABI_UEFI_ARM32,
};

// Symbol provided by the file itself (ELF symtab / dynsym, Mach-O nlist, COFF symbol table, ...). PE exports and
// imports keep their own tables; this one is for everything else.
enum ImgSymKind : u8 { ISYM_FUNC, ISYM_DATA, ISYM_LABEL, ISYM_IMPORT /* rva = slot (GOT / stub / IAT) */ };
struct ImgSym {
    Rva rva;
    u32 size;                       // 0 = unknown
    const char* name;
    u8 kind;                        // ImgSymKind
    u8 global;                      // visible outside the object (else local / static)
    const char* display;            // display form (managed names: "java.lang.String.valueOf"), null = demangle `name`
};

// How to load a file. Zero-initialized = detect everything from the file.
struct LoadOptions {
    Format format;                  // FMT_UNKNOWN = detect
    Arch arch;                      // ARCH_NONE = from the file (raw: required)
    bool has_base; u64 base;        // override / raw base address
    bool has_entry; u64 entry;      // raw entry point (VA)
    const char* member;             // archive member / fat slice / container path, null = first / ask
    bool no_debug_info;             // don't look for / load separate debug info (PDB, DWARF files)
    bool no_pdb;                    // don't look for / load a PDB (DWARF still loads)
    const char* pdb_path;           // UTF-8: load this PDB instead of searching (even when its GUID / age differ)
    const char* il2cpp_metadata;    // UTF-8: Unity global-metadata.dat to use instead of searching next to the binary
    // Companion files of a container, any order (split dyld shared cache: the .01 / .02 ... sub-caches and
    // .symbols, matched by UUID). program_open maps them next to the main file (macho_cache_subfile_suffixes).
    const u8* const* subfiles; const u64* subfile_sizes; u32 subfile_count;
};

enum SegFlags : u32 {
    SEG_READ = 1, SEG_WRITE = 2, SEG_EXEC = 4,
    SEG_CODE = 8, SEG_IDATA = 16, SEG_UDATA = 32,
};

struct Segment {
    Rva rva; u32 vsize;             // in memory
    u32 file_off, file_size;        // on disk; file_size < vsize means a zero-filled tail
    u32 flags;                      // SegFlags
    char name[12];                  // NUL-terminated (PE names are up to 8 chars)
    const char* long_name;          // full name when `name` is too short (bundle members: the member path), or null
};
// Name to show for a segment: the long name when there is one.
inline const char* seg_display_name(const Segment* s) { return s->long_name ? s->long_name : s->name; }

struct Import {
    Rva iat;                        // IAT slot the loader fills with the function address
    const char* dll;
    const char* name;               // null for ordinal-only imports
    u16 ordinal;                    // hint for named imports
    u8 by_ordinal;
    u8 delayed;                     // from the delay-load directory (the slot holds a stub until first call)
    const char* version;            // ELF symbol version ("GLIBC_2.2.5"), null otherwise
    const char* display;            // demangled name for display (DEM_NAME_ONLY); == name when not mangled, null if unnamed
};
inline const char* import_display_name(const Import* im) { return im->display ? im->display : im->name; }

struct Export {
    Rva rva;                        // RVA_NONE for forwarders
    const char* name;               // null for ordinal-only exports
    const char* forward;            // "DLL.Function" or null
    u16 ordinal;
    const char* display;            // demangled name for display (DEM_NAME_ONLY); == name when not mangled, null if unnamed
};
inline const char* export_display_name(const Export* e) { return e->display ? e->display : e->name; }

// x64 exception directory entry (.pdata). Chained entries (UNW_FLAG_CHAININFO) describe a chunk of the function
// whose primary entry starts at `root`; for primary entries root == begin.
struct RtFunc {
    Rva begin, end;                 // [begin, end)
    Rva unwind;                     // UNWIND_INFO
    Rva root;
};

struct DataRange {
    Rva rva;
    u32 size;
};

// A relocation applied while laying out an object file (COFF .obj, ELF .o, Mach-O .o): the patched field and the
// symbol it refers to. Signature generation (sig/) wildcards these bytes and uses the targets' names.
struct ObjFixup {
    Rva site;                       // first byte of the patched field
    Rva target;                     // address of the referenced symbol (without addend), RVA_NONE if unknown
    u8 width;                       // field size in bytes
    u8 pcrel;
};

struct MachoInfo;
struct VmModule;

struct DebugInfo {                  // CodeView RSDS record (PDB identity)
    bool present;
    u8 guid[16];
    u32 age;
    char pdb_path[260];
};

struct Image {
    const u8* file; u64 file_size;  // mapped input
    u8* mem; u32 mem_size;          // laid out as the Windows loader maps it (zero-filled, VirtualAlloc)
    u64 base;                       // preferred image base
    Rva entry;                      // RVA_NONE when there is none (e.g. resource DLL)
    Arch arch;
    Format format;
    Abi abi;
    bool is_dll;
    u16 subsystem;
    u32 timestamp;

    Segment* segs; u32 seg_count;
    Import* imports; u32 import_count;      // normal imports first, then delay-load imports
    Rva iat_rva; u32 iat_size;              // PE IAT data directory range (runtime-patched slots, never read-only)
    Export* exports; u32 export_count;
    RtFunc* rtfuncs; u32 rtfunc_count;      // sorted by begin
    Rva* relocs; u32 reloc_count;           // sorted sites of absolute pointers (DIR64 / HIGHLOW)
    Rva* tls_callbacks; u32 tls_count;
    Rva* guard_funcs; u32 guard_count;      // load config: CFG valid call targets
    Rva* seh_handlers; u32 seh_count;       // load config (x86): SafeSEH handlers
    Rva security_cookie;                    // load config, RVA_NONE if absent
    // Load config, Control Flow Guard: the pointer slots of __guard_check_icall_fptr (validates the target in ecx /
    // rcx) and __guard_dispatch_icall_fptr (x64: calls the target in rax). 0 = absent (rva 0 is the header).
    Rva guard_check_slot, guard_dispatch_slot;
    Rva guard_xfg_check_slot, guard_xfg_dispatch_slot;     // the XFG variants (x64, type hash in r10)
    DebugInfo debug;

    ImgSym* syms; u32 sym_count;            // file symbol tables (non-PE formats; PE COFF symbols if present)
    Rva* func_starts; u32 func_start_count; // known function starts (LC_FUNCTION_STARTS, .eh_frame FDEs, ...)
    DataRange* data_ranges; u32 data_range_count;   // known data inside code (LC_DATA_IN_CODE): never decoded
    ObjFixup* fixups; u32 fixup_count;      // object files only: every applied relocation, sorted by site
    MachoInfo* macho;                       // Mach-O side tables (fmt/macho.h), null for other formats

    const struct ElfInfo* elf;              // ELF side data (fmt/elf.h), null for other formats
    const char* member;                     // archive member this image was loaded from, or null
    u8 build_id[32]; u32 build_id_len;      // GNU build-id note (ELF)

    // Managed / bytecode code (docs/MANAGED.md §2.3-2.5)
    u8 isa;                                 // default Isa of the image's code (x86 rows follow `arch`)
    u8 layout;                              // ImageLayout
    u16 layout_version;                     // bundle / flat layout version (VM_LAYOUT_VERSION), 0 for real images
    IsaRange* isa_ranges; u32 isa_range_count;  // sorted, non-overlapping: code whose ISA differs from `isa`
    VmModule* vm;                           // module tables of managed code (fmt/vm/module.h), null for native images

    char warnings[512];            // non-fatal problems found while loading ("; "-separated)
};
// ISA of the code at `rva`: the IsaRange covering it, else the image default.
u8 image_isa_at(const Image* img, Rva rva);
// Default ISA for a native arch.
inline u8 isa_of_arch(Arch a) {
    switch (a) {
        case ARCH_X86_16: return ISA_X86_16;
        case ARCH_X86:    return ISA_X86;
        case ARCH_X64:    return ISA_X64;
        case ARCH_ARM32:  return ISA_ARM32;
        case ARCH_ARM64:  return ISA_ARM64;
        default:          return ISA_X64;
    }
}

// Detects the format (or uses opts->format) and calls the matching loader (fmt/load.cpp). `opts` may be null.
bool image_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap);
Format image_detect(const u8* data, u64 size);

// Per-format loaders. Each returns false with a message in `err` when the input isn't loadable as that format.
bool pe_load(Image* img, Arena* arena, const u8* data, u64 size, char* err, u32 err_cap);
bool elf_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap);
bool macho_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap);
bool coff_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap);
bool raw_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap);
void image_free(Image* img);       // releases `mem` (the rest lives in the arena)
// Copies import / export / symbol / segment names that point into `mem` into the arena: `mem` is reallocated when
// segments are appended (patch growth, memory map edits, VM modules). image_load does it before returning.
bool image_detach_mem_strings(Image* img, Arena* arena);

const char* arch_name(Arch a);
const char* format_name(Format f);
const char* abi_name(Abi a);
const Segment* image_segment_at(const Image* img, Rva rva);    // null if outside every segment
inline bool image_contains(const Image* img, Rva rva) { return rva < img->mem_size; }
inline bool image_is_exec(const Image* img, Rva rva) {
    const Segment* s = image_segment_at(img, rva);
    return s && (s->flags & (SEG_EXEC | SEG_CODE));
}
// Pointer-sized value stored at `rva` (8 bytes on x64, 4 on x86, 2 on x86-16: a near offset in its segment); false if
// it doesn't fit in the image.
inline u32 image_ptr_size(const Image* img) { return arch_is_64(img->arch) ? 8 : img->arch == ARCH_X86_16 ? 2 : 4; }
bool image_read_ptr(const Image* img, Rva rva, u64* out);
// x86-16 far pointer (offset, segment) at `rva` as a linear address (seg * 16 + off).
bool image_read_far_ptr(const Image* img, Rva rva, u64* linear);
// RVA of a VA, or RVA_NONE outside the image.
inline Rva image_rva(const Image* img, u64 va) {
    return va >= img->base && va - img->base < img->mem_size ? (Rva)(va - img->base) : RVA_NONE;
}
const RtFunc* image_rtfunc_at(const Image* img, Rva rva);       // .pdata entry containing rva, or null
