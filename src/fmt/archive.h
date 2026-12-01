#pragma once
// ar archives (DESIGN.md §6.10): GNU / SysV and BSD `ar` (.a) and MSVC .lib (linker members, long names, short import
// objects). Members are listed for the member browser and opened one at a time through LoadOptions.member.
#include "fmt/image.h"

struct Arena;

enum ArMemberKind : u8 {
    ARM_OTHER,                      // unknown / unsupported content (bitcode, text, thin archive member)
    ARM_SYMTAB,                     // symbol index ("/", "/SYM64/", "__.SYMDEF"), MSVC linker members
    ARM_NAMES,                      // long name table ("//")
    ARM_COFF,                       // COFF object (incl. bigobj)
    ARM_COFF_IMPORT,                // short import object (import library entry)
    ARM_ELF,
    ARM_MACHO,
};

struct ArMember {
    const char* name;               // resolved member name (arena or file bytes), never null
    u64 offset, size;               // member data inside the archive file (0 / 0 for thin archives)
    u8 kind;                        // ArMemberKind
    u16 machine;                    // COFF machine / ELF e_machine, 0 if unknown
    // Short import objects:
    const char* imp_dll;
    const char* imp_name;           // exported name (after the name-type rules), null for ordinal imports
    const char* imp_symbol;         // the object's symbol ("__imp_" prefix not included)
    u16 imp_ordinal;                // ordinal or hint
    u8 imp_type;                    // 0 code, 1 data, 2 const
    u8 imp_name_type;               // 0 ordinal, 1 name, 2 no prefix, 3 undecorate, 4 export-as
    u8 imp_by_ordinal;
};

struct Archive {
    ArMember* members; u32 count;
    u32 symbol_count;               // entries in the symbol index
    bool thin;                      // "!<thin>": members live in separate files
};

bool archive_detect(const u8* data, u64 size);
// Lists every member (including the index / name tables). False with a message when the header is wrong; damaged
// member headers end the list with a warning in `err` (the call still succeeds when at least the header was read).
bool archive_list(const u8* data, u64 size, Arena* arena, Archive* out, char* err, u32 err_cap);
// Member index for a LoadOptions.member string: exact name, file name without directories, or "#<index>"; with
// a null / empty name the first object member. NONE (0xFFFFFFFF) if nothing matches.
u32 archive_find(const Archive* ar, const char* name);
// Loads an archive: the selected member (ELF / Mach-O / COFF object) as the image, or for an import library
// without objects a synthetic image whose imports are all short import members.
bool archive_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap);

// Container-table rows (fmt/container.cpp, CT_AR / CT_FAT), in ar_container.cpp.
struct ContainerList;
bool ar_container_detect(const u8* d, u64 n);
bool ar_container_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap);
bool fat_container_detect(const u8* d, u64 n);
bool fat_container_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap);

// Short import object header ("Sig1 = 0, Sig2 = 0xFFFF, Version = 0"): fills the imp_* fields and machine.
bool coff_parse_import(const u8* data, u64 size, ArMember* out);
// COFF object (normal or bigobj) / short import object loaders behind coff_load.
bool coff_obj_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap);
bool coff_import_image(Image* img, Arena* arena, const ArMember* imps, u32 count, u16 machine, char* err, u32 err_cap);
