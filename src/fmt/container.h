#pragma once
// Containers (DESIGN.md §6.10, docs/MANAGED.md §2.2): files that hold other files — zip archives, UEFI firmware
// volumes / capsules, PCI option ROMs with several images; `ar` archives and fat Mach-O files plug into the same table
// (fmt/container.cpp). Wrappers / installers / packers (PyInstaller, NSIS, Inno, MSI ...) are rows added with
// CT_REGISTER from their own files (fmt/ct.h: registry, payload probing in PE / ELF / Mach-O files, '!' member paths,
// the decompression budget, path sanitizing). One flat entry list per container (with parent links for trees);
// members open as programs through program_open_buffer or LoadOptions.member ("a.xapk!base.apk!classes.dex").
#include "fmt/image.h"

// Every kind the managed / packaged formats need is reserved here, so format code only adds files.
enum ContainerKind : u8 {
    CT_NONE, CT_ZIP, CT_UEFI, CT_OPTION_ROM, CT_AR, CT_FAT,
    CT_DOTNET_BUNDLE,           // .NET single-file bundle (apphost + bundle manifest)
    CT_DOTNET_RESOURCES,        // .resources file (ResourceReader) / embedded manifest resources
    CT_PYINSTALLER,             // CArchive (MEI cookie)
    CT_PYZ,                     // PyInstaller PYZ archive (zlib'd marshal TOC)
    CT_PY2EXE,
    CT_CX_FREEZE,
    CT_NUITKA,                  // Nuitka onefile payload
    CT_PYOXIDIZER,
    CT_NSIS,
    CT_INNO,
    CT_CFB,                     // compound file (MSI, MSM, MSP, MST)
    CT_CAB,
    CT_ASAR,                    // Electron
    CT_NODE_SEA,
    CT_PKG,                     // vercel / yao-pkg
    CT_NEXE,
    CT_BUN,
    CT_DENO,
    CT_PAR,                     // Perl PAR::Packer
    CT_OCRA,                    // Ruby OCRA / OCRAN
    CT_JAR_EXE,                 // jar in an exe overlay / resource (Launch4j, exe4j, JSmooth, WinRun4J)
    CT_JS_EMBED,                // modules embedded in JS / HTML (base64 / Uint8Array wasm)
    CT_RESERVED1, CT_RESERVED2, CT_RESERVED3, CT_RESERVED4,
    CT_COUNT
};

// What a CT_ZIP holds (ContainerList.subkind): tells the manifest code what to look for.
enum ContainerSubkind : u8 {
    CTS_NONE, CTS_JAR, CTS_WAR, CTS_EAR, CTS_APK, CTS_APKS, CTS_XAPK, CTS_AAR, CTS_MSIX, CTS_PYZ /* zipapp */,
    CTS_NUPKG, CTS_SPRING_BOOT, CTS_RESERVED1, CTS_RESERVED2, CTS_COUNT
};
const char* container_subkind_name(u8 subkind);

constexpr u32 CE_NONE = 0xFFFFFFFFu;    // "no entry" for entry indices / parent links

enum ContainerEntryFlags : u8 {
    CE_DIR = 1,                 // directory / volume / file node with children, no bytes of its own to open
    CE_ENCRYPTED = 2,
    CE_UNSUPPORTED = 4,         // stored with a method we can't decode
    CE_IMAGE = 8,               // a program image (PE, TE, ELF, Mach-O, raw option ROM code): openable
    CE_CONTAINER = 16,          // itself a container (nested: open its members with "outer!inner")
    CE_VM = 32,                 // a bytecode module (class, dex, wasm, pyc): openable
};

struct ContainerEntry {
    const char* path;           // '/'-separated name inside the container (UEFI: volume / file / section)
    const char* label;          // secondary name or null (UEFI: file / capsule / GUID-defined section GUID text)
    u64 size;                   // unpacked size (0 if unknown)
    u64 packed;                 // stored size
    u64 offset;                 // where the entry's stored bytes start in the container
    u32 parent;                 // parent entry or NONE (0xFFFFFFFF)
    u16 method;                 // zip compression method; UEFI: section / file type
    u8 flags;                   // ContainerEntryFlags
    u8 depth;
    const u8* data;             // decoded bytes when listing already produced them (UEFI, option ROM), else null
};

struct ContainerList {
    u8 kind;                    // ContainerKind
    u8 subkind;                 // ContainerSubkind (CT_ZIP)
    const u8* src; u64 src_size;
    ContainerEntry* entries; u32 count;
    char version[48];           // "6.x (Python 3.12)" for the Summary "Contains:" line, or ""
    u64 offset;                 // where src starts in the outer file (embedded payloads), 0 for whole files
    void* user;                 // format data for extract (arena), set by the list function
    char warnings[256];
};

u8 container_detect(const u8* data, u64 size);
const char* container_kind_name(u8 kind);

// Lists the entries (memory from `arena`). False if `data` isn't a container this table knows.
bool container_list(const u8* data, u64 size, Arena* arena, ContainerList* out, char* err, u32 err_cap);
// Bytes of entry `index`, decompressed (at most `cap` bytes). They point into the container or the arena.
bool container_extract(const ContainerList* list, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size,
                       char* err, u32 err_cap);
// Entry for a --member argument: exact path, "#<index>", or (UEFI) a file's UI name / GUID, resolved to the image
// section inside it. NONE if nothing matches.
u32 container_find(const ContainerList* list, const char* member);
u32 container_default_member(const ContainerList* list);   // first CE_IMAGE entry (else first file), or NONE
// PCI option ROM whose first image is an EFI driver (raw_load opens it as a member instead of 16-bit code).
bool optrom_first_image_is_efi(const u8* data, u64 size);

// zip (central directory; stored, deflate, LZMA (14), zstd (93)); zip64 sizes / offsets supported.
bool zip_list(const u8* data, u64 size, Arena* arena, ContainerList* out, char* err, u32 err_cap);
bool zip_extract(const ContainerList* list, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size,
                 char* err, u32 err_cap);
