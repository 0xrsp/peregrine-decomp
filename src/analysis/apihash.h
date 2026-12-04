#pragma once
// API hashing (DESIGN.md §6.5 "Run-time imports"): code that finds exports by walking the PEB and comparing a hash of
// each export / module name against a constant instead of importing them (lazy_importer, Metasploit block_api,
// ReflectiveLoader, SysWhispers, Hell's Gate and its successors, inline_syscall, obfusheader.h, and the schemes of
// OALabs HashDB). This file: the catalog of hash algorithms, the dictionary of local System32 names, and cracking a set
// of candidate constants. Finding the hash functions and their constants is the dynimports pass (dynimports.cpp).
//
//   - Each row of the catalog is one algorithm with its standard seed, the byte fold it applies itself (case tricks
//     like `c | 0x20`, `c >= 'a' ? c - 0x20 : c`) and hints: the rotate counts, shifts and constants its code
//     contains. Only rows hinted by the features of a program's hash functions are tried.
//   - A scheme is a row x a name form (NUL included, case folded, UTF-16, Nt -> Zw, first two characters skipped) x a
//     seed (the standard one, or for seeded rows any 32 / 64-bit constant of the hash function: lazy_importer's
//     per-site FNV basis, the SysWhispers seed, Metasploit's IV) x an XOR key (none, or such a constant:
//     RecycledGate). Every tried scheme hashes the dictionary once against the candidate set.
//   - A scheme is believed when it cracks two candidates, or one compared inside a hash function (no XOR key). Each
//     candidate takes the name of the believed scheme with the most cracks.
#include "core/types.h"

enum ApiHashForm : u8 {
    AHN_NUL = 1,            // the terminating NUL is hashed too (two zero bytes for UTF-16)
    AHN_UPPER = 2,          // a-z folded to upper case
    AHN_LOWER = 4,          // A-Z folded to lower case
    AHN_WIDE = 8,           // UTF-16LE (module names from BaseDllName)
    AHN_SKIP2 = 16,         // the first two characters skipped (inline_syscall: Nt* / Zw* hash alike)
    AHN_STRIP_NT = 32,      // a leading "Nt" / "Zw" skipped, other names whole (shr2_shl5_xor)
};

struct ApiHashScheme {
    u8 algo;                // catalog row, 0 = none
    u8 form;                // ApiHashForm
    u64 seed;               // seed / basis / IV / salt input the row starts from
    u32 key;                // XOR applied to the hash before the compare (RecycledGate), 0 = none
};

u32 apihash_algo_count();                               // rows, row 0 is "none"
const char* apihash_algo_name(u8 algo);                 // "fnv1a", "ror13_add", "metasploit", ...
u8 apihash_algo_find(const char* name);                 // 0 when unknown
u8 apihash_algo_width(u8 algo);                         // 32 or 64 (21 / 31 for masked ones count as 32)
u64 apihash_algo_seed(u8 algo);                         // standard seed
bool apihash_algo_module(u8 algo);                      // the hash covers module + function (Metasploit)
// Hash of a name under a scheme. Rows covering module + function use `mod` (a BaseDllName spelling, "kernel32.dll");
// the others ignore it. A module name alone (LI_MODULE, ReflectiveLoader's KERNEL32DLL_HASH) is hashed as a name.
u64 apihash_name(const ApiHashScheme* s, const char* name, const char* mod = nullptr);
// Hash of raw bytes with a row's own fold, seed and finish (no form applied).
u64 apihash_bytes(u8 algo, const u8* p, u32 n, u64 seed);
// The bytes `name` hashes as in `form` into out; returns the count, 0 when it doesn't fit.
u32 apihash_form(const char* name, u8 form, u8* out, u32 cap);
// "fnv1a", "ror13_add +nul", "djb2 upper seed 0x5381 key 0x41424344" into buf.
const char* apihash_scheme_text(const ApiHashScheme* s, char* buf, u32 cap);
// obfusheader.h 2.0: the build salt of a __TIME__ digit-character sum (288..326) and its multiplier k (1 seed, 2 mul,
// 3 salt multiplier).
u32 apihash_obf2_salt(u32 time_sum);
u32 apihash_obf2_mul(u32 salt, u32 k);
// Donut (d0nut): Maru-SPECK64/128 combined API + module hash `maru(name, iv) ^ maru(mod, iv)`.
u64 apihash_donut(const char* name, const char* mod, u64 iv);

// ---- what a hash function's code shows -------------------------------------------------------------------

struct ApiHashFeatures {
    u64 imms[256]; u32 imm_count;   // immediates (any size, deduplicated)
    u64 rot;                        // bit r: a 32-bit rotate right by r (rol n counts as ror 32 - n)
    u64 shl, shr;                   // bit n: a shift by n
    bool crc32_insn;                // the crc32 instruction (CRC-32C)
    u8 crc_table;                   // CRC tables read (crypto constants): 1 CRC-32, 2 CRC-32C, 4 CRC-32 MSB-first
};
void apihash_features_add_imm(ApiHashFeatures* f, u64 v);
// The rows a set of features points at (into out, at most max); returns the count.
u32 apihash_rows_for(const ApiHashFeatures* f, u8* out, u32 max);

// ---- dictionary --------------------------------------------------------------------------------------------

struct ApiDictName {
    const char* name;       // export name
    const char* lib;        // the first System32 DLL exporting it ("kernel32.dll" before its kernelbase forwards)
};
struct ApiDict {
    const ApiDictName* names; u32 name_count;
    const char* const* mods; u32 mod_count;     // module spellings: "kernel32.dll", "KERNEL32.DLL", "kernel32"
};
// Built once per process from the local System32 DLLs (never the network): analysis results depend on them.
const ApiDict* apihash_dict();

// ---- cracking ------------------------------------------------------------------------------------------------

struct ApiHashCand {
    u64 value;              // the constant (32-bit ones zero-extended)
    u32 group;              // the hash function it belongs to: seeds / keys of that group apply
    bool strong;            // compared inside a hash function (one crack is enough to believe the scheme)
    bool wide;              // a 64-bit constant (only 64-bit rows), else 32-bit rows
};
struct ApiHashSeed {        // a constant of a hash function: a seed for the seeded rows it hints, or an XOR key
    u64 value;
    u32 group;              // NONE: every group
    bool key;               // an XOR key (`xor reg, imm32`), tried with every row's standard seed
    u64 rows[2];            // seed: the rows the features of its own function point at (bit = row id)
};
// The row bitmask of a set of features (ApiHashSeed.rows).
void apihash_row_mask(const ApiHashFeatures* f, u64 out[2]);
struct ApiHashResult {
    const char* name;       // export name, or null (a module hash: lib only; nothing: not cracked)
    const char* lib;
    ApiHashScheme scheme;   // the scheme that cracked it; for candidates left over: the program's best one
    bool module;            // the hash of a module name
};
// Tries every scheme the features point at (rows x forms x seeds / keys) against the dictionary. A seed or key counts
// only for candidates of its group (lazy_importer: one basis per call site). Fills res[0..n). Returns the number of
// candidates cracked.
u32 apihash_crack(const ApiHashFeatures* f, const ApiHashSeed* seeds, u32 seed_count, const ApiHashCand* c, u32 n,
                  ApiHashResult* res);
// One name under one scheme against one value (the workspace cracks leftovers against a project's exports).
bool apihash_match(const ApiHashScheme* s, u64 value, bool wide, const char* name, const char* mod);
