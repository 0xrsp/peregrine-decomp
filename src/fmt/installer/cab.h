#pragma once
// Microsoft cabinet files (MS-CAB; docs/MANAGED.md §3.11): header, folders, files, CFDATA blocks. Folders are decoded
// with core/lzx.h (stored / MSZIP / LZX); Quantum folders and files that span cabinets are listed as unsupported.
// Standalone .cab files, cabinets embedded in MSI streams, IExpress (RCDATA "CABINET") and SFX stubs (cabinet at the
// overlay start) all go through the CT_CAB container row (cab.cpp).
#include "fmt/container.h"

struct Arena;

struct CabFolder {
    u32 data_off;               // first CFDATA block
    u16 blocks;                 // CFDATA count
    u16 type;                   // raw typeCompress (method | window << 8)
    u64 packed, unpacked;       // sums over the CFDATA blocks that are inside the file
    bool continued;             // a block continues in the next cabinet (cbUncomp = 0) or blocks are missing
};

struct CabFile {
    const char* name;           // as stored ('\' separators), UTF-8
    u32 size;
    u32 offset;                 // in the uncompressed folder
    u16 folder;                 // raw iFolder (0xFFFD..0xFFFF: continued from / to another cabinet)
    u16 date, time, attribs;
};

struct CabInfo {
    u16 version;                // major << 8 | minor
    u16 flags;                  // 1 previous cabinet, 2 next cabinet, 4 reserve present
    u16 set_id, index;
    u32 size;                   // cbCabinet
    const char* prev_cab; const char* next_cab;
    CabFolder* folders; u32 folder_count;
    CabFile* files; u32 file_count;
    u8 data_reserve;            // cbCFData
    char warnings[160];
};

bool cab_detect(const u8* d, u64 n);
// Parses the cabinet (memory from `arena`). False when the header is unusable.
bool cab_parse(const u8* d, u64 n, Arena* arena, CabInfo* out, char* err, u32 err_cap);
// "MSZIP", "LZX:21", "none", "Quantum:4"
const char* cab_method_text(u16 type, char* buf, u32 cap);

// Container rows (also used by the MSI reader for embedded cabinets).
bool cab_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap);
bool cab_extract(const ContainerList* list, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                 u32 err_cap);
// The parsed cabinet behind a list made by cab_list (null for other lists).
const CabInfo* cab_info_of(const ContainerList* list);
