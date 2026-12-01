#pragma once
// UEFI firmware (DESIGN.md §6.10): firmware volumes (FFS v2 / v3 files and sections, compressed and GUID-defined
// sections decoded, nested volumes), capsules, TE images, and the GUID name database. Each PE / TE module found can
// be opened as a program with program_open_buffer(module.data, module.size, ..., {format = module.format}); the bytes
// live in the arena passed to uefi_parse.
#include "fmt/image.h"

struct UefiGuid {
    u8 b[16];           // in memory order (Data1..3 little-endian)
};

enum UefiNodeKind : u8 { UN_CAPSULE, UN_VOLUME, UN_FILE, UN_SECTION };

enum UefiNodeFlags : u16 {
    UF_BAD_HEADER_CHECKSUM = 1,     // volume header / file header checksum mismatch
    UF_BAD_DATA_CHECKSUM = 2,       // file data checksum or CRC32 GUID-defined section mismatch
    UF_DECODE_FAILED = 4,           // compressed / GUID-defined section that didn't decode
    UF_UNSUPPORTED = 8,             // unknown compression type or GUID-defined section GUID (body kept as is)
    UF_TRUNCATED = 16,              // size runs past the parent: clipped
    UF_DECODED = 32,                // body was produced by a decompressor
    UF_LARGE = 64,                  // FFS v3 large file / extended section size
};

struct UefiNode {
    u32 parent;                     // index of the parent node, NONE (0xFFFFFFFF) at top level
    u32 file;                       // owning file node (or itself for files), NONE above file level
    u8 kind;                        // UefiNodeKind
    u8 type;                        // file type (EFI_FV_FILETYPE_*) or section type (EFI_SECTION_*)
    u16 flags;                      // UefiNodeFlags
    u8 depth;
    UefiGuid guid;                  // capsule GUID / volume file system GUID / file name / GUID-defined section GUID
    u64 offset;                     // offset of the node in its parent's body (top level: in the input)
    const u8* data; u64 size;       // the whole node, header included (inside the parent's body)
    const u8* body; u64 body_size;  // contents after the header; decoded for compression / GUID-defined sections
    const char* name;               // files: user interface section text (UTF-8); volumes: FvName GUID if any
};

struct UefiModule {
    u32 node;                       // the PE32 / TE / PIC section
    u32 file;                       // its file node
    const char* name;               // UI name, else the GUID database name, else the GUID text
    UefiGuid guid;                  // file name GUID
    u8 file_type;
    Format format;                  // FMT_PE or FMT_TE
    const u8* data; u64 size;       // the image bytes (arena or input)
};

struct UefiTree {
    UefiNode* nodes; u32 count;     // pre-order: children follow their parent
    UefiModule* modules; u32 module_count;
    char warnings[512];
};

// Finds capsules and firmware volumes anywhere in `data` (a volume / capsule file, a full flash image, an option
// ROM payload) and parses them recursively. `cap` bounds the total decompressed bytes. False only if nothing was
// found; malformed parts are skipped or flagged, never fatal.
bool uefi_parse(const u8* data, u64 size, Arena* arena, UefiTree* out, u64 cap = 1ull << 30);
// The PE / TE modules of the volumes in `data` (convenience over uefi_parse).
u32 uefi_list_modules(const u8* data, u64 size, Arena* arena, UefiModule** out);
bool uefi_is_volume(const u8* data, u64 size);          // EFI_FIRMWARE_VOLUME_HEADER at offset 0
bool uefi_is_capsule(const u8* data, u64 size);         // known capsule GUID + sane sizes at offset 0

const char* uefi_file_type_name(u8 type);
const char* uefi_section_type_name(u8 type);

// GUID database (EDK2 MdePkg / MdeModulePkg / UefiCpuPkg / SecurityPkg / NetworkPkg .dec files, fmt/uefi_guids.inc).
enum UefiGuidKind : u8 { UGK_GUID, UGK_PROTOCOL, UGK_PPI };
const char* uefi_guid_name(const UefiGuid* g, u8* kind = nullptr);     // EDK2 name ("gEfiLoadedImageProtocolGuid") or null
bool uefi_guid_lookup(const char* name, UefiGuid* out);                // reverse lookup by EDK2 name
u32 uefi_guid_count();
void uefi_guid_format(const UefiGuid* g, char out[37]);                // 8-4-4-4-12, upper case
bool uefi_guid_parse(const char* s, UefiGuid* out);

// TE image (EFI_TE_IMAGE_HEADER, "VZ"): PE sections behind a stripped header. Called by raw_load for FMT_TE.
bool te_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap);
