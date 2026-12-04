#pragma once
// ELF loader internals shared by elf.cpp (headers, layout, notes), elf_dyn.cpp (dynamic section, symbols,
// relocations, PLT, seeds) and elf_rel.cpp (relocatable objects).
#include "fmt/elf.h"
#include "fmt/ldutil.h"
#include "core/arena.h"
#include "core/vec.h"

enum : u32 {
    ET_REL = 1, ET_EXEC = 2, ET_DYN = 3, ET_CORE = 4,
    EM_386 = 3, EM_ARM = 40, EM_X86_64 = 62, EM_AARCH64 = 183,
    PT_LOAD = 1, PT_DYNAMIC = 2, PT_INTERP = 3, PT_NOTE = 4, PT_GNU_EH_FRAME = 0x6474E550,
    PT_ARM_EXIDX = 0x70000001,
    PF_X = 1, PF_W = 2, PF_R = 4,
    SHT_NULL = 0, SHT_PROGBITS = 1, SHT_SYMTAB = 2, SHT_STRTAB = 3, SHT_RELA = 4, SHT_HASH = 5, SHT_DYNAMIC = 6,
    SHT_NOTE = 7, SHT_NOBITS = 8, SHT_REL = 9, SHT_DYNSYM = 11, SHT_INIT_ARRAY = 14, SHT_FINI_ARRAY = 15,
    SHT_PREINIT_ARRAY = 16, SHT_GROUP = 17, SHT_SYMTAB_SHNDX = 18, SHT_RELR = 19,
    SHT_GNU_VERDEF = 0x6FFFFFFD, SHT_GNU_VERNEED = 0x6FFFFFFE, SHT_GNU_VERSYM = 0x6FFFFFFF,
    SHT_ARM_EXIDX = 0x70000001,
    SHF_WRITE = 1, SHF_ALLOC = 2, SHF_EXECINSTR = 4, SHF_TLS = 0x400, SHF_COMPRESSED = 0x800,
    SHN_UNDEF = 0, SHN_LORESERVE = 0xFF00, SHN_ABS = 0xFFF1, SHN_COMMON = 0xFFF2, SHN_XINDEX = 0xFFFF,
    STB_LOCAL = 0, STB_GLOBAL = 1, STB_WEAK = 2, STB_GNU_UNIQUE = 10,
    STT_NOTYPE = 0, STT_OBJECT = 1, STT_FUNC = 2, STT_SECTION = 3, STT_FILE = 4, STT_COMMON = 5, STT_TLS = 6,
    STT_GNU_IFUNC = 10,
};

enum : u8 { ELF_MAP_NONE = 0, ELF_MAP_ARM32 = 1, ELF_MAP_THUMB = 2, ELF_MAP_ARM64 = 3, ELF_MAP_DATA = 4 };

struct ElfPh { u32 type, flags; u64 offset, vaddr, filesz, memsz, align; };
struct ElfSh { u32 name, type; u64 flags, addr, offset, size; u32 link, info; u64 align, entsize; };
struct ElfSym { u32 name; u8 info, other; u32 shndx; u64 value, size; };
struct ElfRel { u64 offset; u32 type, sym; i64 addend; };

struct ElfCtx {
    Image* img;
    Arena* arena;
    const LoadOptions* opts;
    View file;
    bool is64;
    u16 type, machine;
    u32 ptr;                        // pointer size (4 / 8)
    ElfPh* ph; u32 phnum;
    ElfSh* sh; u32 shnum;
    View shstr;
    ElfInfo* info;

    // Dynamic linking (exec / dyn): symbol table used by the dynamic relocations, its versions.
    View dynsym, dynstr, versym;
    u32 dynsym_count;
    const char** ver_names;         // version index -> name (verneed / verdef), null when absent
    const char** ver_files;         // version index -> library (verneed), null for verdef entries
    u32 ver_count;

    Vec<Rva> relocs;                // pointer sites
    Vec<Rva> starts;                // function starts
    Vec<Import> imports;
    Vec<ImgSym> syms;
    Vec<Export> exports;
    Vec<u64> irelative;             // (slot << 32) | resolver RVA of IRELATIVE relocations
    Vec<IsaRange> isa_ranges;       // ARM mapping symbols ($a / $t / $x)
    Vec<IsaRange> thumb_hints;      // fallback Thumb STT_FUNC ranges when mapping symbols are absent
    Vec<DataRange> data_ranges;     // ARM $d data inside executable sections
};

// elf.cpp
bool elf_read_sym(const ElfCtx* c, View tab, u64 i, ElfSym* out);
u64 elf_sym_size(const ElfCtx* c);
View elf_section_view(const ElfCtx* c, u32 idx);              // file bytes of section idx (empty for NOBITS)
const char* elf_sec_name(const ElfCtx* c, u32 idx);
bool elf_read_rel(const ElfCtx* c, View tab, u64 i, bool rela, ElfRel* out);
u64 elf_rel_size(const ElfCtx* c, bool rela);
void elf_add_sym(ElfCtx* c, Rva rva, u32 size, const char* name, u8 kind, bool global);
// Writes a pointer-sized (or 4 / 8 byte) value into the image; false when it doesn't fit.
bool elf_write(Image* img, u64 rva, u64 value, u32 size);
void elf_eh_frame_starts(ElfCtx* c, Rva start, u64 size);     // FDE initial locations -> starts
bool elf_is_arm_mapping_sym(Arch arch, const char* name, u8* out_kind);
void elf_parse_arm_mapping_syms(ElfCtx* c, View symtab, View strtab, View shndx_tab, const Rva* sec_rva);
void elf_load_arm_exidx(ElfCtx* c, const Rva* sec_rva);
Rva elf_code_rva(const ElfCtx* c, u64 va, bool* is_thumb = nullptr);

// elf_dyn.cpp: exec / dyn images after layout.
void elf_load_dynamic(ElfCtx* c);
void elf_load_symtabs(ElfCtx* c);
void elf_find_main(ElfCtx* c);

// elf_rel.cpp: relocatable objects (layout + relocations + symbols).
bool elf_load_rel(ElfCtx* c, char* err, u32 err_cap);
