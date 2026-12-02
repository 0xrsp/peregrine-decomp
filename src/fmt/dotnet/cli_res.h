#pragma once
// .resources files (System.Resources.ResourceReader format, docs/MANAGED.md §3.2 T1): resource manager header,
// RuntimeResourceSet header (versions 1 and 2), names (UTF-16) and typed values (ResourceTypeCode primitives, strings,
// byte arrays, streams; serialized user types listed with their type name and raw bytes). Also the PE-side container
// rows: CT_DOTNET_RESOURCES (manifest resources of an assembly, and the entries of a .resources file) — cli_res.cpp.
#include "core/types.h"

struct Arena;

constexpr u32 CLI_RES_MAGIC = 0xBEEFCACEu;

enum CliResCode : u8 {
    CRC_NULL = 0, CRC_STRING = 1, CRC_BOOL = 2, CRC_CHAR = 3, CRC_BYTE = 4, CRC_SBYTE = 5, CRC_INT16 = 6, CRC_UINT16 = 7,
    CRC_INT32 = 8, CRC_UINT32 = 9, CRC_INT64 = 0x0A, CRC_UINT64 = 0x0B, CRC_SINGLE = 0x0C, CRC_DOUBLE = 0x0D,
    CRC_DECIMAL = 0x0E, CRC_DATETIME = 0x0F, CRC_TIMESPAN = 0x10, CRC_BYTES = 0x20, CRC_STREAM = 0x21, CRC_USER = 0x40,
};

struct CliResEntry {
    const char* name;           // UTF-8 (arena)
    u32 code;                   // CliResCode (>= CRC_USER: user type, type_name says which)
    const char* type_name;      // "ResourceTypeCode.String" style or the serialized type's name
    const u8* raw;              // value bytes after the type code (strings: length prefix included)
    u32 raw_size;
    const u8* data;             // payload: string UTF-8 bytes, byte array / stream bytes, primitive bytes
    u32 size;
};

struct CliResFile {
    u32 version;                // RuntimeResourceSet version (1 / 2)
    const char* reader_type;    // from the resource manager header, or null
    CliResEntry* entries;
    u32 count;
    char warnings[160];
};

bool cli_res_is(const u8* p, u64 n);
// Parses a .resources blob (entries point into p; names in the arena). False when it isn't one.
bool cli_res_parse(const u8* p, u64 n, Arena* arena, CliResFile* out, char* err, u32 err_cap);
// Value as text: "\"Hello\"", "1.5f", "12345.6789", "bytes:0001...", "datetime:2026-01-02T03:04:05.0000000Z" ...
void cli_res_value(const CliResEntry* e, char* buf, u32 cap);
// "ResourceTypeCode.String" for a primitive code, else null.
const char* cli_res_code_name(u32 code);
