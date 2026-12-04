// API hash catalog, dictionary and cracking (apihash.h). Rows follow the libraries' sources and OALabs HashDB's
// algorithm files (DESIGN.md §6.5 "Run-time imports" lists them); arithmetic is 32 / 64-bit wrapping like the
// compiled code (HashDB's Python leaves some adds unmasked, which differs only when an add carries out).
#include "analysis/apihash.h"
#include "analysis/analysis.h"
#include "core/arena.h"
#include "core/file.h"
#include "core/jobs.h"
#include "core/sort.h"
#include "core/vec.h"
#include "fmt/image.h"
#include <windows.h>
#include <atomic>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

enum Kind : u8 {
    K_NONE, K_ROT, K_MUL, K_CRC, K_CRC_PRE, K_CRC_MSB, K_PERM82, K_MURMUR2A, K_MURMUR3, K_JOAAT, K_ADLER,
    K_DARKSIDE, K_CARBANAK, K_ZLOADER, K_SMOKE, K_CHROL8, K_ADDROR4, K_SHIFTXOR, K_SMT, K_XORSHR8, K_SHR1SHL7,
    K_BRC4, K_BLISTER, K_BABBLE, K_DEEDRAT, K_LOCKBIT4, K_SW2, K_OBF2,
    K_MSF, K_MSF_IV, K_LOCKBIT3_MOD,    // module + function
    K_CHRYSALIS, K_MARU, K_DANABOT, K_SINGLE_CAMPER, K_MURMUR2, K_CRC64,
};
enum Op : u8 { OP_ADD, OP_XOR };
enum Fin : u8 { FIN_NONE, FIN_ROT, FIN_ADD, FIN_XOR, FIN_NOT, FIN_MASK, FIN_MUL };
// Byte folds the algorithms apply themselves (ported as written: `c >= 0x61 ? c - 0x20` also hits `{|}~`).
enum Fold : u8 {
    FO_NONE, FO_UP_GE61, FO_UP_AZ, FO_LOW_AZ, FO_OR20, FO_OR21, FO_OR23, FO_OR60, FO_AND_DF, FO_XOR2, FO_XORF4,
    FO_LOW_41_60, FO_LOW_41_5B, FO_LOW_LT61, FO_COUNT
};
enum HintType : u8 { HN_NONE, HN_IMM, HN_ROT, HN_SHL, HN_SHR, HN_CRC32I, HN_CRCTAB, HN_OBF2 };
enum RowFlags : u8 {
    RF_SEEDED = 1,          // seeds from the hash function's constants
    RF_STEPXOR = 2,         // K_MUL: h ^= fin_k after every byte (GuLoader)
};

struct Hint {
    u8 type;
    u64 v;
};

struct Row {
    const char* name;
    u8 kind, width, fold, flags;
    u8 order;               // K_ROT: 0 rotate then op, 1 op then rotate; K_MUL: 0 h*k op c, 1 (h op c)*k
    u8 op, fin, r;          // Op, Fin, rotate right count
    u8 form0;               // form bits always applied (lockbit3: NUL; inline_syscall: SKIP2)
    u64 k, init, fin_k;     // multiplier / polynomial, seed, finishing constant
    Hint hints[3];
};

constexpr u64 M32 = 0xFFFFFFFFull;

#define H_IMM(v) Hint{ HN_IMM, (u64)(v) }
#define H_ROT(r) Hint{ HN_ROT, (u64)(r) }
#define H_SHL(n) Hint{ HN_SHL, (u64)(n) }
#define H_SHR(n) Hint{ HN_SHR, (u64)(n) }

// name, kind, width, fold, flags, order, op, fin, r, form0, k, init, fin_k, hints
const Row ROWS[] = {
    { "none", K_NONE, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, {} },
    // ---- rotate + add / xor ----
    { "ror13_add", K_ROT, 32, FO_NONE, RF_SEEDED, 0, OP_ADD, FIN_NONE, 13, 0, 0, 0, 0, { H_ROT(13) } },
    { "add_ror13", K_ROT, 32, FO_NONE, 0, 1, OP_ADD, FIN_NONE, 13, 0, 0, 0, 0, { H_ROT(13) } },
    { "add_ror13_hash_again", K_ROT, 32, FO_NONE, 0, 1, OP_ADD, FIN_ROT, 13, 0, 0, 0, 0, { H_ROT(13) } },
    { "ror13_add_negative_seed", K_ROT, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 13, 0, 0, M32, 0, { H_ROT(13) } },
    { "ror13_add_sub1", K_ROT, 32, FO_NONE, 0, 0, OP_ADD, FIN_ADD, 13, 0, 0, 0, M32, { H_ROT(13) } },
    { "ror13_add_sub20", K_ROT, 32, FO_UP_GE61, 0, 0, OP_ADD, FIN_NONE, 13, 0, 0, 0, 0, { H_ROT(13) } },
    { "cryptbot_ror13_add_10", K_ROT, 32, FO_UP_GE61, 0, 0, OP_ADD, FIN_ADD, 13, 0, 0, 0, 10, { H_ROT(13) } },
    { "lockbit3_C8B32494_string", K_ROT, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 13, AHN_NUL, 0, 0xC8B32494, 0, { H_IMM(0xC8B32494) } },
    { "or20_xor_rol19", K_ROT, 32, FO_OR20, 0, 0, OP_XOR, FIN_NONE, 13, 0, 0, M32, 0, { H_ROT(13) } },
    { "ror7_add", K_ROT, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 7, 0, 0, 0, 0, { H_ROT(7) } },
    { "ror9_add", K_ROT, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 9, 0, 0, 0, 0, { H_ROT(9) } },
    { "ror11_add", K_ROT, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 11, 0, 0, 0, 0, { H_ROT(11) } },
    { "rol5_add", K_ROT, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 27, 0, 0, 0, 0, { H_ROT(27) } },
    { "rol7_add", K_ROT, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 25, 0, 0, 0, 0, { H_ROT(25) } },
    { "rol9_add", K_ROT, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 23, 0, 0, 0, 0, { H_ROT(23) } },
    { "rol6_add_sub20", K_ROT, 32, FO_UP_GE61, 0, 0, OP_ADD, FIN_NONE, 26, 0, 0, 0, 0, { H_ROT(26) } },
    { "rol7_add_xor2", K_ROT, 32, FO_XOR2, 0, 0, OP_ADD, FIN_NONE, 25, 0, 0, 0, 0, { H_ROT(25) } },
    { "add_rol5_hash_again", K_ROT, 32, FO_NONE, 0, 1, OP_ADD, FIN_ROT, 27, 0, 0, 0, 0, { H_ROT(27) } },
    { "rol3_xor", K_ROT, 32, FO_NONE, 0, 0, OP_XOR, FIN_NONE, 29, 0, 0, 0, 0, { H_ROT(29) } },
    { "rol5_xor", K_ROT, 32, FO_OR20, 0, 0, OP_XOR, FIN_NONE, 27, 0, 0, 0, 0, { H_ROT(27) } },
    { "rol5_xor_raw", K_ROT, 32, FO_NONE, 0, 0, OP_XOR, FIN_NONE, 27, 0, 0, 0, 0, { H_ROT(27) } },
    { "rol7_xor", K_ROT, 32, FO_NONE, 0, 0, OP_XOR, FIN_NONE, 25, 0, 0, 0, 0, { H_ROT(25) } },
    { "rol9_xor", K_ROT, 32, FO_NONE, 0, 0, OP_XOR, FIN_NONE, 23, 0, 0, 0, 0, { H_ROT(23) } },
    { "xor_rol9", K_ROT, 32, FO_NONE, 0, 1, OP_XOR, FIN_NONE, 23, 0, 0, 0, 0, { H_ROT(23) } },
    { "or21_xor_rol11", K_ROT, 32, FO_OR21, 0, 1, OP_XOR, FIN_NONE, 21, 0, 0, 0, 0, { H_ROT(21) } },
    { "or23_xor_rol17", K_ROT, 32, FO_OR23, 0, 1, OP_XOR, FIN_NONE, 15, 0, 0, 0, 0, { H_ROT(15) } },
    { "shl7_shr19_xor", K_ROT, 32, FO_XORF4, 0, 0, OP_XOR, FIN_NONE, 25, 0, 0, 0, 0, { H_ROT(25), H_SHL(7) } },
    // ---- module + function (ror13) ----
    { "metasploit", K_MSF, 32, FO_UP_GE61, 0, 0, OP_ADD, FIN_NONE, 13, 0, 0, 0, 0, { H_ROT(13) } },
    { "metasploit_iv", K_MSF_IV, 32, FO_UP_GE61, RF_SEEDED, 0, OP_ADD, FIN_NONE, 13, 0, 0, 0, 0, { H_ROT(13) } },
    { "lockbit3_C8B32494_s0", K_LOCKBIT3_MOD, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 13, 0, 0, 0xC8B32494, 0, { H_IMM(0xC8B32494) } },
    // ---- multiply + add / xor ----
    { "djb2", K_MUL, 32, FO_NONE, RF_SEEDED, 0, OP_ADD, FIN_NONE, 0, 0, 33, 5381, 0, { H_IMM(33), H_SHL(5) } },
    { "djb2_xor", K_MUL, 32, FO_NONE, RF_SEEDED, 0, OP_XOR, FIN_NONE, 0, 0, 33, 5381, 0, { H_IMM(33), H_SHL(5) } },
    { "djb2_64", K_MUL, 64, FO_NONE, RF_SEEDED, 0, OP_ADD, FIN_NONE, 0, 0, 33, 0x7734773477347734ull, 0, { H_IMM(33), H_SHL(5) } },
    { "mult21_add", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 33, 0, 0, { H_IMM(33), H_SHL(5) } },
    { "mult21_add_170f", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 33, 0x170F, 0, { H_IMM(0x170F) } },
    { "mul21_add", K_MUL, 32, FO_AND_DF, 0, 0, OP_ADD, FIN_NONE, 0, 0, 33, 5381, 0, { H_IMM(33), H_SHL(5) } },
    { "mul21_add_seed_8952", K_MUL, 32, FO_UP_GE61, 0, 0, OP_ADD, FIN_NONE, 0, 0, 33, 8952, 0, { H_IMM(8952) } },
    { "djb2_uppercase", K_MUL, 32, FO_UP_AZ, 0, 0, OP_ADD, FIN_NONE, 0, 0, 33, 0x1337, 0, { H_IMM(0x1337) } },
    { "djb2_lowercase", K_MUL, 32, FO_LOW_AZ, 0, 0, OP_ADD, FIN_NONE, 0, 0, 33, 0x624, 0, { H_IMM(0x624) } },
    { "DJB2_Upper_3698", K_MUL, 32, FO_UP_AZ, 0, 0, OP_ADD, FIN_NONE, 0, 0, 33, 3698, 0, { H_IMM(3698) } },
    { "djb2_nokoyawa", K_MUL, 32, FO_UP_GE61, 0, 0, OP_ADD, FIN_NONE, 0, 0, 33, 5381, 0, { H_IMM(33), H_SHL(5) } },
    { "djb2_seed5385_upper", K_MUL, 32, FO_UP_GE61, 0, 0, OP_ADD, FIN_NONE, 0, 0, 33, 5385, 0, { H_IMM(5385) } },
    { "djb2_vohuk_ransomware_dec_2022", K_MUL, 32, FO_LOW_41_60, 0, 0, OP_ADD, FIN_NONE, 0, 0, 33, 5381, 0, { H_IMM(33), H_SHL(5) } },
    { "mamon_hash", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 33, 0x42, 0, { H_IMM(0x42) } },
    { "guloader_3C389ABC", K_MUL, 32, FO_NONE, RF_STEPXOR, 0, OP_ADD, FIN_NONE, 0, 0, 33, 5381, 0x3C389ABC, { H_IMM(0x3C389ABC) } },
    { "mul7_add", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 7, 0, 0, { H_IMM(7), H_SHL(3) } },
    { "mul83_add", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 0x83, 0, 0, { H_IMM(0x83) } },
    { "mul_1459", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 9, 0x1459, 0, { H_IMM(0x1459) } },
    { "mult3_add_init_9C", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 3, 0x9C, 0, { H_IMM(0x9C) } },
    { "tonepipeshell", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 0xC85E31, 0, 0, { H_IMM(0xC85E31) } },
    { "tonepipeshell_1313", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 1313, 0, 0, { H_IMM(1313) } },
    { "tonepipeshell_alt", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 0x4E44CB31, 0, 0, { H_IMM(0x4E44CB31) } },
    { "tonepipeshell_feb_2025", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 0x14096B, 0, 0, { H_IMM(0x14096B) } },
    { "sdbm", K_MUL, 32, FO_NONE, RF_SEEDED, 0, OP_ADD, FIN_NONE, 0, 0, 65599, 0, 0, { H_IMM(65599), H_SHL(16) } },
    { "add_65599", K_MUL, 32, FO_LOW_41_5B, 0, 0, OP_ADD, FIN_NONE, 0, 0, 65599, 0, 0, { H_IMM(65599), H_SHL(16) } },
    { "emotet_mul_65599_xor_19ad760", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_XOR, 0, 0, 65599, 0, 0x019AD760, { H_IMM(0x019AD760) } },
    { "sdbm_65599_x64", K_MUL, 64, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 65599, 0, 0, { H_IMM(65599), H_SHL(16) } },
    { "revil_010F", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_MASK, 0, 0, 0x10F, 0x2B, 0x1FFFFF, { H_IMM(0x10F) } },
    { "shl7_sub", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_MUL, 0, 0, 127, 0, 127, { H_IMM(0x7F), H_SHL(7) } },
    { "shl1_add", K_MUL, 32, FO_OR60, 0, 1, OP_ADD, FIN_NONE, 0, 0, 2, 0, 0, { H_IMM(0x60) } },
    { "custom_shift_add", K_MUL, 32, FO_NONE, 0, 0, OP_ADD, FIN_NONE, 0, 0, 2, 0x0733E14F, 0, { H_IMM(0x0733E14F) } },
    // ---- FNV ----
    { "fnv1a", K_MUL, 32, FO_NONE, RF_SEEDED, 1, OP_XOR, FIN_NONE, 0, 0, 0x01000193, 0x811C9DC5, 0, { H_IMM(0x01000193) } },
    { "fnv1", K_MUL, 32, FO_NONE, RF_SEEDED, 0, OP_XOR, FIN_NONE, 0, 0, 0x01000193, 0x811C9DC5, 0, { H_IMM(0x01000193) } },
    { "fnv1_xor67f", K_MUL, 32, FO_NONE, 0, 1, OP_XOR, FIN_XOR, 0, 0, 0x01000193, 0x811C9DC5, 0x67F, { H_IMM(0x67F) } },
    { "lumma_fnv1a", K_MUL, 32, FO_NONE, 0, 1, OP_XOR, FIN_NONE, 0, 0, 0x01000193, 0x268C190A, 0, { H_IMM(0x268C190A) } },
    { "inline_syscall", K_MUL, 32, FO_NONE, 0, 1, OP_XOR, FIN_NONE, 0, AHN_SKIP2, 0x01000193, 0x811C9DC5, 0, { H_IMM(0x01000193) } },
    { "fnv1a_64", K_MUL, 64, FO_NONE, RF_SEEDED, 1, OP_XOR, FIN_NONE, 0, 0, 0x100000001B3ull, 0xCBF29CE484222325ull, 0, { H_IMM(0x100000001B3ull) } },
    { "fnv1_64", K_MUL, 64, FO_NONE, 0, 0, OP_XOR, FIN_NONE, 0, 0, 0x100000001B3ull, 0xCBF29CE484222325ull, 0, { H_IMM(0x100000001B3ull) } },
    // ---- CRC ----
    { "crc32", K_CRC, 32, FO_NONE, 0, 0, 0, FIN_NOT, 0, 0, 0xEDB88320, M32, 0, { H_IMM(0xEDB88320), Hint{ HN_CRCTAB, 1 } } },
    { "crc32_nofinal", K_CRC, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0xEDB88320, M32, 0, { H_IMM(0xEDB88320), Hint{ HN_CRCTAB, 1 } } },
    { "crc32c", K_CRC, 32, FO_NONE, 0, 0, 0, FIN_NOT, 0, 0, 0x82F63B78, M32, 0, { H_IMM(0x82F63B78), Hint{ HN_CRC32I, 0 }, Hint{ HN_CRCTAB, 2 } } },
    { "crc32c_raw", K_CRC, 32, FO_NONE, RF_SEEDED, 0, 0, FIN_NONE, 0, 0, 0x82F63B78, 0, 0, { H_IMM(0x82F63B78), Hint{ HN_CRC32I, 0 }, Hint{ HN_CRCTAB, 2 } } },
    { "lokibot", K_CRC_PRE, 32, FO_NONE, 0, 0, 0, FIN_NOT, 0, 0, 0x4358AD54, M32, 0, { H_IMM(0x4358AD54) } },
    { "permutations_e8677835", K_CRC_PRE, 32, FO_NONE, 0, 0, 0, FIN_NOT, 0, 0, 0xE8677835, M32, 0, { H_IMM(0xE8677835) } },
    { "crc32_bzip2", K_CRC_MSB, 32, FO_NONE, 0, 0, 0, FIN_NOT, 0, 0, 0x04C11DB7, M32, 0, { H_IMM(0x04C11DB7), Hint{ HN_CRCTAB, 4 } } },
    { "crc32_mpeg_2", K_CRC_MSB, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0x04C11DB7, M32, 0, { H_IMM(0x04C11DB7), Hint{ HN_CRCTAB, 4 } } },
    { "permutations_82f63b78", K_PERM82, 32, FO_OR20, 0, 0, 0, FIN_XOR, 0, 0, 0x82F63B78, 0, 0xBC, { H_IMM(0x82F63B78) } },
    // ---- Murmur ----
    { "murmur2a", K_MURMUR2A, 32, FO_NONE, RF_SEEDED, 0, 0, FIN_NONE, 0, 0, 0x5BD1E995, 0xFF889912, 0, { H_IMM(0x5BD1E995) } },
    { "murmur3", K_MURMUR3, 32, FO_NONE, RF_SEEDED, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { H_IMM(0xCC9E2D51), H_IMM(0x1B873593) } },
    { "blister2", K_BLISTER, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0x5BD1E995, 0x78F1E5BF, 0, { H_IMM(0x78F1E5BF) } },
    // ---- others ----
    { "brc4_joaat", K_JOAAT, 32, FO_NONE, RF_SEEDED, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { H_SHL(10) } },
    { "adler32_666", K_ADLER, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 666, 0, { H_IMM(666) } },
    { "dualacc_modfff1", K_ADLER, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 1, 0, { H_IMM(0xFFF1), H_IMM(0x80078071) } },
    { "add_hiword_add_lowword", K_DARKSIDE, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0xFFFF, 0, { H_IMM(0xFFF1), H_IMM(0x80078071) } },
    { "carbanak", K_CARBANAK, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { H_IMM(0xF0000000) } },
    { "zloader_bot", K_ZLOADER, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { H_IMM(0xF0000000), H_IMM(0x0FFFFFFF) } },
    { "smokeloader_rol8_xor", K_SMOKE, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { H_ROT(24) } },
    { "rol8_xor_b0d4d06", K_SMOKE, 32, FO_NONE, 0, 0, 0, FIN_XOR, 0, 0, 0, 0, 0x0B0D4D06, { H_IMM(0x0B0D4D06) } },
    { "ch_add_rol8", K_CHROL8, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { H_ROT(24) } },
    { "add_ror4", K_ADDROR4, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { H_ROT(4) } },
    { "shr2_shl5_xor", K_SHIFTXOR, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, AHN_STRIP_NT, 0, 0x4E67C6A7, 0, { H_IMM(0x4E67C6A7) } },
    { "shr2_shl5_xor_init_c4d5a97a_stealbit", K_SHIFTXOR, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0xC4D5A97A, 0, { H_IMM(0xC4D5A97A) } },
    { "smt_api_hashing", K_SMT, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0x02DBB955, 0, { H_IMM(0x02DBB955) } },
    { "xor_shr8", K_XORSHR8, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, M32, 0, { H_SHR(8) } },
    { "shr1_shl7_2326", K_SHR1SHL7, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0x2326, 0, { H_IMM(0x2326) } },
    { "brc4_1_4_5", K_BRC4, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { H_IMM(0x02800000) } },
    { "babbleloader", K_BABBLE, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0x4AF1E366, 0, 0, { H_IMM(0x4AF1E366) } },
    { "babbleloader_0125", K_BABBLE, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0x1C9943D2, 0, 0, { H_IMM(0x1C9943D2) } },
    { "deedrat", K_DEEDRAT, 32, FO_LOW_LT61, 0, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { H_SHL(9) } },
    { "deedrat_export_name", K_DEEDRAT, 32, FO_NONE, 0, 0, 0, FIN_MASK, 0, 0, 0, 0, 0x7FFFFFFF, { H_SHL(9) } },
    { "lockbit4_0225", K_LOCKBIT4, 32, FO_LOW_AZ, 0, 0, 0, FIN_NONE, 0, 0, 0, 0x14BF, 0, { H_IMM(0x14BF) } },
    // ---- libraries ----
    { "syswhispers", K_SW2, 32, FO_NONE, RF_SEEDED, 0, 0, FIN_NONE, 0, 0, 0, 0x832E83AB, 0, { H_ROT(8), H_ROT(24) } },
    { "obfusheader", K_OBF2, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { Hint{ HN_OBF2, 0 } } },
    // ---- appended HashDB rows (never reorder above: row ids are stored in .pgcache) ----
    { "chrysalis", K_CHRYSALIS, 32, FO_NONE, RF_SEEDED, 0, 0, FIN_NONE, 0, 0, 0x01000193, 0x811C9DC5, 0, { H_IMM(0x85EBCA6B), H_IMM(0xC2B2AE35) } },
    { "d0nut", K_MARU, 64, FO_NONE, RF_SEEDED, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { H_ROT(8), H_ROT(29), H_IMM(27) } },
    { "danabot", K_DANABOT, 32, FO_NONE, 0, 0, 0, FIN_NONE, 0, 0, 0, 0, 0, { H_IMM(0x20), H_SHL(5) } },
    { "single_camper", K_SINGLE_CAMPER, 32, FO_NONE, RF_SEEDED, 0, 0, FIN_NONE, 0, 0, 0, 0x5381, 0, { H_ROT(13), H_IMM(0x5381), H_IMM(0x9E3779B9) } },
    { "murmur2_lummas", K_MURMUR2, 32, FO_NONE, RF_SEEDED, 0, 0, FIN_NONE, 0, 0, 0x5BD1E995, 0x595462D8, 0, { H_IMM(0x5BD1E995) } },
    { "crc64", K_CRC64, 64, FO_NONE, 0, 0, 0, FIN_NOT, 0, 0, 0xC96C5795D7870F42ull, ~0ull, 0, { H_IMM(0xC96C5795D7870F42ull), H_IMM(0x42F0E1EBA9EA3693ull) } },
    { "crc64_iso", K_CRC64, 64, FO_NONE, 0, 0, 0, FIN_NOT, 0, 0, 0xD800000000000000ull, ~0ull, 0, { H_IMM(0xD800000000000000ull) } },
    { "crc64_jones", K_CRC64, 64, FO_NONE, 0, 0, 0, FIN_NOT, 0, 0, 0x95AC9329AC4BC9B5ull, ~0ull, 0, { H_IMM(0x95AC9329AC4BC9B5ull), H_IMM(0xAD93D23594C935A9ull) } },
};

#undef H_IMM
#undef H_ROT
#undef H_SHL
#undef H_SHR

constexpr u32 ROW_COUNT = ARRAY_COUNT(ROWS);
static_assert(ROW_COUNT <= 128, "rows are u8 ids and fit ApiHashSeed.rows");

inline u32 ror32(u32 v, u32 r) { r &= 31; return r ? (v >> r) | (v << (32 - r)) : v; }
inline u32 rol32(u32 v, u32 r) { r &= 31; return r ? (v << r) | (v >> (32 - r)) : v; }

constexpr u32 fold_byte(u8 f, u32 c) {
    switch (f) {
    case FO_UP_GE61: return c >= 0x61 ? c - 0x20 : c;
    case FO_UP_AZ: return c >= 'a' && c <= 'z' ? c - 32 : c;
    case FO_LOW_AZ: return c >= 'A' && c <= 'Z' ? c + 32 : c;
    case FO_OR20: return c | 0x20;
    case FO_OR21: return c | 0x21;
    case FO_OR23: return c | 0x23;
    case FO_OR60: return (c | 0x60) & 0xFF;
    case FO_AND_DF: return c & 0xDF;
    case FO_XOR2: return c ^ 2;
    case FO_XORF4: return (c ^ 0xF4) & 0xFF;
    case FO_LOW_41_60: return c - 0x41 < 0x20 ? c + 0x20 : c;
    case FO_LOW_41_5B: return ((c - 65) & 0xFFFF) <= 26 ? c + 32 : c;
    case FO_LOW_LT61: return c < 0x61 ? c + 0x20 : c;
    default: return c;
    }
}

// Every fold maps a byte to a byte: one table per fold (hash_bytes) instead of a switch per hashed byte.
struct FoldTables { u8 t[FO_COUNT][256]; };
constexpr FoldTables make_fold_tables() {
    FoldTables ft = {};
    for (u32 f = 0; f < FO_COUNT; ++f)
        for (u32 c = 0; c < 256; ++c) ft.t[f][c] = (u8)fold_byte((u8)f, c);
    return ft;
}
constexpr FoldTables FOLDS = make_fold_tables();
static_assert([] {
    for (u32 f = 0; f < FO_COUNT; ++f)
        for (u32 c = 0; c < 256; ++c)
            if (fold_byte((u8)f, c) > 0xFF) return false;
    return true;
}(), "folds stay bytes");

u32 crc_reflected(const u8* p, u32 n, u32 poly, u32 h) {
    for (u32 i = 0; i < n; ++i) {
        h ^= p[i];
        for (u32 b = 0; b < 8; ++b) h = (h & 1) ? (h >> 1) ^ poly : h >> 1;
    }
    return h;
}

u32 murmur3(const u8* p, u32 n, u32 seed) {
    const u32 c1 = 0xCC9E2D51, c2 = 0x1B873593;
    u32 h = seed;
    u32 i = 0;
    for (; i + 4 <= n; i += 4) {
        u32 k;
        memcpy(&k, p + i, 4);
        k *= c1; k = ror32(k, 17); k *= c2;
        h ^= k; h = ror32(h, 19); h = h * 5 + 0xE6546B64;
    }
    u32 k = 0;
    switch (n & 3) {
    case 3: k ^= (u32)p[i + 2] << 16; [[fallthrough]];
    case 2: k ^= (u32)p[i + 1] << 8; [[fallthrough]];
    case 1: k ^= p[i]; k *= c1; k = ror32(k, 17); k *= c2; h ^= k;
    }
    h ^= n;
    h ^= h >> 16; h *= 0x85EBCA6B; h ^= h >> 13; h *= 0xC2B2AE35; h ^= h >> 16;
    return h;
}

u32 murmur2a(const u8* p, u32 n, u32 seed) {
    const u32 m = 0x5BD1E995;
    auto mmix = [&](u32& h, u32 k) { k *= m; k ^= k >> 24; k *= m; h *= m; h ^= k; };
    u32 h = seed;
    u32 i = 0;
    for (; i + 4 <= n; i += 4) {
        u32 k;
        memcpy(&k, p + i, 4);
        mmix(h, k);
    }
    u32 t = 0;
    switch (n & 3) {
    case 3: t ^= (u32)p[i + 2] << 16; [[fallthrough]];
    case 2: t ^= (u32)p[i + 1] << 8; [[fallthrough]];
    case 1: t ^= p[i];
    }
    mmix(h, t);
    mmix(h, n);
    h ^= h >> 13; h *= m; h ^= h >> 15;
    return h;
}

u32 murmur2_32(const u8* p, u32 n, u32 seed) {
    const u32 m = 0x5BD1E995u;
    u32 h = seed ^ n;
    u32 i = 0;
    for (; i + 4 <= n; i += 4) {
        u32 k;
        memcpy(&k, p + i, 4);
        k *= m; k ^= k >> 24; k *= m;
        h *= m; h ^= k;
    }
    switch (n & 3) {
    case 3: h ^= (u32)p[i + 2] << 16; [[fallthrough]];
    case 2: h ^= (u32)p[i + 1] << 8; [[fallthrough]];
    case 1: h ^= p[i]; h *= m;
    }
    h ^= h >> 13; h *= m; h ^= h >> 15;
    return h;
}

// Speck 64/128 (27 rounds) + Davies-Meyer compression: Donut's Maru 64-bit string hash.
u64 speck64_128(const u32 mk[4], u64 p) {
    u32 x0 = (u32)p, x1 = (u32)(p >> 32);
    u32 k0 = mk[0], k1 = mk[1], k2 = mk[2], k3 = mk[3];
    for (u32 i = 0; i < 27; ++i) {
        x0 = (ror32(x0, 8) + x1) ^ k0;
        x1 = rol32(x1, 3) ^ x0;
        const u32 nl = (ror32(k1, 8) + k0) ^ i;
        k0 = rol32(k0, 3) ^ nl;
        k1 = k2;
        k2 = k3;
        k3 = nl;
    }
    return (u64)x0 | ((u64)x1 << 32);
}

u64 maru_hash(const u8* p, u32 n, u64 iv) {
    constexpr u32 BLK = 16;
    u8 m[BLK];
    u64 h = iv;
    u32 pos = 0;
    while (pos + BLK <= n) {
        u32 mk[4];
        memcpy(mk, p + pos, BLK);
        h ^= speck64_128(mk, h);
        pos += BLK;
    }
    const u32 rem = n - pos;
    memset(m, 0, BLK);
    if (rem) memcpy(m, p + pos, rem);
    m[rem] = 0x80;
    if (rem >= BLK - 4) {
        u32 mk[4];
        memcpy(mk, m, BLK);
        h ^= speck64_128(mk, h);
        memset(m, 0, BLK);
    }
    const u32 bits = n * 8u;
    memcpy(m + BLK - 4, &bits, 4);
    u32 mk[4];
    memcpy(mk, m, BLK);
    h ^= speck64_128(mk, h);
    return h;
}

u64 crc64_reflected(const u8* p, u32 n, u64 poly, u64 h) {
    for (u32 i = 0; i < n; ++i) {
        h ^= p[i];
        for (u32 b = 0; b < 8; ++b) h = (h & 1) ? (h >> 1) ^ poly : h >> 1;
    }
    return h;
}

// obfusheader.h 2.0 `draw(i)`: a splitmix-like 64-bit mix of the build salt and the key index.
u64 obf2_draw(u32 salt, u32 i) {
    u64 h = (u64)salt * 0xD1B54A32D192ED03ull + (u64)i * 0xA95317C4DEA7883Full;
    h ^= h >> 31;
    h *= 0x94D049BB133111EBull;
    return h ^ (h >> 29);
}

u32 rot_step(const Row& r, u32 h, u32 c) {
    if (r.order == 0) {
        h = ror32(h, r.r);
        return r.op == OP_ADD ? h + c : h ^ c;
    }
    h = r.op == OP_ADD ? h + c : h ^ c;
    return ror32(h, r.r);
}

u64 finish(const Row& r, u64 h) {
    switch (r.fin) {
    case FIN_ROT: return ror32((u32)h, r.r);
    case FIN_ADD: return h + r.fin_k;
    case FIN_XOR: return h ^ r.fin_k;
    case FIN_NOT: return ~h;
    case FIN_MASK: return h & r.fin_k;
    case FIN_MUL: return h * r.fin_k;
    default: return h;
    }
}

// The hash of bytes for rows of a single name (module + function rows hash their parts with this too).
u64 hash_bytes(const Row& r, const u8* p, u32 n, u64 seed) {
    u64 h = seed;
    const u8* fl = FOLDS.t[r.fold];         // the row's byte fold (identity for FO_NONE)
    switch (r.kind) {
    case K_ROT:
    case K_MSF:
    case K_MSF_IV:
    case K_LOCKBIT3_MOD: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) x = rot_step(r, x, fl[p[i]]);
        h = x;
        break;
    }
    case K_MUL: {
        if (r.width == 64) {
            for (u32 i = 0; i < n; ++i) {
                const u64 c = fl[p[i]];
                h = r.order == 0 ? (r.op == OP_ADD ? h * r.k + c : (h * r.k) ^ c) : (r.op == OP_ADD ? (h + c) * r.k : (h ^ c) * r.k);
            }
        } else {
            u32 x = (u32)h;
            const u32 k = (u32)r.k;
            for (u32 i = 0; i < n; ++i) {
                const u32 c = fl[p[i]];
                x = r.order == 0 ? (r.op == OP_ADD ? x * k + c : (x * k) ^ c) : (r.op == OP_ADD ? (x + c) * k : (x ^ c) * k);
                if (r.flags & RF_STEPXOR) x ^= (u32)r.fin_k;
            }
            h = x;
        }
        break;
    }
    case K_CRC: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) {
            const u8 c = (u8)fl[p[i]];
            x = crc_reflected(&c, 1, (u32)r.k, x);
        }
        h = x;
        break;
    }
    case K_CRC_PRE: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) {
            x ^= fl[p[i]];
            for (u32 b = 0; b < 8; ++b) {
                if (x & 1) x ^= (u32)r.k;
                x >>= 1;
            }
        }
        h = x;
        break;
    }
    case K_CRC_MSB: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) {
            x ^= (u32)fl[p[i]] << 24;
            for (u32 b = 0; b < 8; ++b) x = (x & 0x80000000u) ? (x << 1) ^ (u32)r.k : x << 1;
        }
        h = x;
        break;
    }
    case K_PERM82: {
        const u32 P = (u32)r.k;
        u32 v = (u32)h;
        auto same = [&](u32 a) { return (((a >> 1) ^ (P * (a & 1))) >> 1) ^ (P * (((a >> 1) ^ (0x78 * (a & 1))) & 1)); };
        for (u32 i = 0; i < n; ++i) {
            const u32 x = fl[p[i]] ^ v;
            const u32 v1 = (x >> 1) ^ (P * (x & 1));
            const u32 v4 = same(same(same(v1)));
            v = (v4 >> 1) ^ (P * (v4 & 1));
        }
        h = v;
        break;
    }
    case K_MURMUR2A: h = murmur2a(p, n, (u32)h); break;
    case K_MURMUR3: h = murmur3(p, n, (u32)h); break;
    case K_BLISTER: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) { x = (p[i] ^ x) * (u32)r.k; x ^= x >> 15; }
        h = x;
        break;
    }
    case K_JOAAT: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) { x += p[i]; x += x << 10; x ^= x >> 6; }
        x += x << 3; x ^= x >> 11; x += x << 15;
        h = x;
        break;
    }
    case K_ADLER: {
        u32 a = (u32)h, b = 0;
        for (u32 i = 0; i < n; ++i) { a = (a + p[i]) % 65521; b = (b + a) % 65521; }
        h = (b << 16) | a;
        break;
    }
    case K_DARKSIDE: {
        u32 lo = (u32)h, hi = (u32)h;
        for (u32 i = 0; i < n; ++i) { lo += p[i]; hi += lo; }
        h = (u32)(((hi % 0xFFF1) << 16) + (lo % 0xFFF1));
        break;
    }
    case K_CARBANAK: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) {
            x = (x << 4) + p[i];
            if (x & 0xF0000000u) x = (((x & 0xF0000000u) >> 24) ^ x) & 0x0FFFFFFFu;
        }
        h = x;
        break;
    }
    case K_ZLOADER: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) {
            const u32 t = p[i] + (x << 4);
            if (t & 0xF0000000u) {
                const u32 g = (t & 0xF0000000u) >> 24;
                x = (t & ~g) | (g & (t ^ 0x0FFFFFFFu));
            } else {
                x = t;
            }
        }
        h = x;
        break;
    }
    case K_SMOKE: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) { const u32 k = p[i] & 0xDF; x ^= k; x = ror32(x, 24); x += k; }
        h = x;
        break;
    }
    case K_CHROL8: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) { x ^= (u32)p[i] << 8; x = ror32(x, 24); x ^= (x >> 8) & 0xFF; }
        h = x;
        break;
    }
    case K_ADDROR4: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) { x = (x & 0xFFFFFF00u) + ((x + p[i]) & 0xFF); x = ror32(x, 4); }
        h = x;
        break;
    }
    case K_SHIFTXOR: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) x ^= p[i] + (x >> 2) + (x << 5);
        h = x;
        break;
    }
    case K_SMT: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) {
            const i32 s = (i8)p[i];
            const i32 xi = (i32)x;
            x ^= (u32)(s + (xi >> 2) + (i32)((u32)xi * 32));
        }
        h = x;
        break;
    }
    case K_XORSHR8: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) { const u32 t = (p[i] ^ x) * x; x = t ^ (x >> 8); }
        h = x;
        break;
    }
    case K_SHR1SHL7: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) x = x + p[i] + ((x >> 1) | (x << 7));
        h = x;
        break;
    }
    case K_BRC4: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) x = ((x * 2049) | 0x02800000u) + p[i];
        h = x;
        break;
    }
    case K_BABBLE: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) x = (x + p[i]) * (p[i] + (u32)r.k);
        h = x;
        break;
    }
    case K_DEEDRAT: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) {
            const u32 e = fl[p[i]];
            const u32 v = ((i + 1) & 1) ? (x << 5) ^ (x >> 1) ^ e : ~((x << 9) ^ (x >> 3) ^ e);
            x ^= v;
        }
        h = x;
        break;
    }
    case K_LOCKBIT4: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) {
            const u32 c = fl[p[i]];
            const u32 m = i == 0 ? 0 : (i ^ 0x14BFu);
            x = m * ((i + 0x14BFu) * c + (x ^ c)) + c;
        }
        h = x;
        break;
    }
    case K_SW2: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) {
            const u32 w = p[i] | (u32)(i + 1 < n ? p[i + 1] : 0) << 8;
            x ^= w + ror32(x, 8);
        }
        h = x;
        break;
    }
    case K_OBF2: {
        const u32 salt = apihash_obf2_salt((u32)h);
        const u32 mul = apihash_obf2_mul(salt, 2);
        u32 x = apihash_obf2_mul(salt, 1);
        for (u32 i = 0; i < n; ++i) x = (x ^ p[i]) * mul;
        h = (x ^ salt) * apihash_obf2_mul(salt, 3);
        break;
    }
    case K_CHRYSALIS: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) x = (x ^ fl[p[i]]) * (u32)r.k;
        x ^= x >> 16; x *= 0x85EBCA6Bu;
        x ^= x >> 13; x *= 0xC2B2AE35u;
        x ^= x >> 16;
        h = x;
        break;
    }
    case K_MARU: h = maru_hash(p, n, h); break;
    case K_DANABOT: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) {
            const u32 ch = p[i];
            const u32 ch1 = (i + 1 == n) ? p[0] : p[n - 2 - i];
            const u32 uc_ch = (ch >= 'a' && ch <= 'z') ? ch - 32 : ch;
            const u32 uc_ch1 = (ch1 >= 'a' && ch1 <= 'z') ? ch1 - 32 : ch1;
            x += ((ch ^ n) * (ch1 ^ n)) * (uc_ch ^ n);
            x ^= (uc_ch1 ^ n);
        }
        h = x;
        break;
    }
    case K_SINGLE_CAMPER: {
        u32 x = (u32)h;
        for (u32 i = 0; i < n; ++i) {
            x = ror32(x, 13) + (p[i] | 0x20u);
            x ^= x >> 7;
        }
        h = x;
        break;
    }
    case K_MURMUR2: h = murmur2_32(p, n, (u32)h); break;
    case K_CRC64: h = crc64_reflected(p, n, r.k, h); break;
    default: return 0;
    }
    h = finish(r, h);
    return r.width == 64 ? h : h & M32;
}

bool module_kind(u8 kind) { return kind == K_MSF || kind == K_MSF_IV || kind == K_LOCKBIT3_MOD; }

// Module part of the Metasploit hashes: the BaseDllName as UTF-16LE bytes, folded by the row.
u32 wide_bytes(const char* s, u8* out, u32 cap, bool nul) {
    u32 n = 0;
    for (; *s && n + 2 <= cap; ++s) { out[n++] = (u8)*s; out[n++] = 0; }
    if (*s) return 0;
    if (nul) {
        if (n + 2 > cap) return 0;
        out[n++] = 0;
        out[n++] = 0;
    }
    return n;
}

u64 module_hash(const Row& r, const char* name, const char* mod, u64 seed) {
    u8 mb[160], fb[300];
    const u32 nf = apihash_form(name, AHN_NUL, fb, sizeof(fb));
    if (!nf || !mod) return 0;
    Row plain = r;
    plain.fold = FO_NONE;
    if (r.kind == K_MSF) {      // ror13(module UTF-16 upper + NUL) + ror13(function + NUL)
        const u32 nm = wide_bytes(mod, mb, sizeof(mb), true);
        if (!nm) return 0;
        return (hash_bytes(r, mb, nm, 0) + hash_bytes(plain, fb, nf, 0)) & M32;
    }
    if (r.kind == K_MSF_IV) {   // function hash chained from ror13(iv, module UTF-16 upper)
        const u32 nm = wide_bytes(mod, mb, sizeof(mb), false);
        if (!nm) return 0;
        return hash_bytes(plain, fb, nf, hash_bytes(r, mb, nm, seed));
    }
    // LockBit 3: R(s, seed) = ror13 over s + NUL from 0xC8B32494 ^ seed; ~R(api, R(dll, 0)).
    u32 nm = apihash_form(mod, AHN_NUL | AHN_LOWER, mb, sizeof(mb));
    if (!nm) return 0;
    const u64 dh = hash_bytes(r, mb, nm, r.init);
    return ~hash_bytes(r, fb, nf, r.init ^ dh) & M32;
}

// ---- dictionary ----

struct Dict {
    Arena arena;
    ApiDict d;
    ApiDict decoy;          // every name spelled backwards: what it cracks is chance (apihash_crack)
};

Dict g_dict;
INIT_ONCE g_dict_once = INIT_ONCE_STATIC_INIT;

// System DLLs whose exports API hashing usually looks up (local System32 only; never the network).
const wchar_t* const DICT_DLLS[] = {
    L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"user32.dll", L"gdi32.dll", L"advapi32.dll", L"shell32.dll",
    L"ole32.dll", L"oleaut32.dll", L"combase.dll", L"ws2_32.dll", L"wininet.dll", L"winhttp.dll", L"crypt32.dll",
    L"bcrypt.dll", L"ncrypt.dll", L"msvcrt.dll", L"ucrtbase.dll", L"shlwapi.dll", L"psapi.dll", L"dbghelp.dll",
    L"iphlpapi.dll", L"secur32.dll", L"sechost.dll", L"rpcrt4.dll", L"urlmon.dll", L"version.dll", L"winmm.dll",
    L"netapi32.dll", L"userenv.dll", L"wtsapi32.dll", L"dnsapi.dll", L"mpr.dll", L"setupapi.dll", L"cfgmgr32.dll",
    L"win32u.dll", L"d3d11.dll", L"dxgi.dll", L"comctl32.dll", L"comdlg32.dll", L"imm32.dll", L"wintrust.dll",
    L"amsi.dll", L"wldap32.dll", L"samlib.dll", L"vaultcli.dll", L"winsta.dll", L"mswsock.dll",
};

BOOL CALLBACK dict_build(PINIT_ONCE, PVOID, PVOID*) {
    if (!arena_init(&g_dict.arena, 256 * MiB)) return TRUE;
    wchar_t dir[MAX_PATH];
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return TRUE;
    Vec<ApiDictName> v = {};
    Vec<const char*> mods = {};
    for (const wchar_t* dll : DICT_DLLS) {
        char lib8[64];
        utf8_from_wide(lib8, sizeof(lib8), dll);
        const char* lib = arena_strdup(&g_dict.arena, lib8, strlen(lib8));
        // Loader spellings: as listed, upper case (KERNEL32.DLL), and without ".dll" (lazy_importer's forwarded()).
        char up[64], stem[64];
        u32 n = 0;
        for (; lib8[n] && n + 1 < sizeof(up); ++n) up[n] = (char)(lib8[n] >= 'a' && lib8[n] <= 'z' ? lib8[n] - 32 : lib8[n]);
        up[n] = 0;
        const char* dot = strrchr(lib8, '.');
        snprintf(stem, sizeof(stem), "%.*s", dot ? (int)(dot - lib8) : (int)strlen(lib8), lib8);
        vec_push(&mods, lib);
        vec_push(&mods, (const char*)arena_strdup(&g_dict.arena, up, strlen(up)));
        vec_push(&mods, (const char*)arena_strdup(&g_dict.arena, stem, strlen(stem)));
        wchar_t path[MAX_PATH];
        _snwprintf_s(path, ARRAY_COUNT(path), _TRUNCATE, L"%s\\%s", dir, dll);
        MappedFile f = {};
        if (!file_map(&f, path)) continue;
        Image img;
        char err[256];
        if (image_load(&img, &g_dict.arena, f.data, f.size, nullptr, err, sizeof(err))) {
            for (u32 i = 0; i < img.export_count; ++i)
                if (img.exports[i].name && img.exports[i].name[0])
                    vec_push(&v, ApiDictName{ arena_strdup(&g_dict.arena, img.exports[i].name, strlen(img.exports[i].name)), lib });
            image_free(&img);
        }
        file_unmap(&f);
    }
    // One entry per name (the first DLL listing it wins: kernel32 before its kernelbase forwards).
    if (v.count) {
        qsort(v.data, v.count, sizeof(ApiDictName), [](const void* x, const void* y) {
            const int c = strcmp(((const ApiDictName*)x)->name, ((const ApiDictName*)y)->name);
            if (c) return c;
            return ((const ApiDictName*)x)->lib < ((const ApiDictName*)y)->lib ? -1 : 1;   // arena order = list order
        });
        u32 n = 0;
        for (u32 i = 0; i < v.count; ++i)
            if (!n || strcmp(v.data[n - 1].name, v.data[i].name)) v.data[n++] = v.data[i];
        ApiDictName* names = arena_push_array<ApiDictName>(&g_dict.arena, n);
        if (names) {
            memcpy(names, v.data, (size_t)n * sizeof(ApiDictName));
            g_dict.d.names = names;
            g_dict.d.name_count = n;
        }
    }
    const char** m = arena_push_array<const char*>(&g_dict.arena, mods.count ? mods.count : 1);
    if (m) {
        memcpy(m, mods.data, (size_t)mods.count * sizeof(const char*));
        g_dict.d.mods = m;
        g_dict.d.mod_count = mods.count;
    }
    vec_free(&v);
    vec_free(&mods);
    // The decoy: same lengths and letters, so a weak hash (shl1_add's small values) meets small constants as often.
    auto backwards = [](const char* t) -> const char* {
        const u64 len = strlen(t);
        char* r = arena_strdup(&g_dict.arena, t, len);
        for (u64 i = 0; r && i < len / 2; ++i) {
            const char x = r[i];
            r[i] = r[len - 1 - i];
            r[len - 1 - i] = x;
        }
        return r ? r : "";
    };
    ApiDictName* dn = arena_push_array<ApiDictName>(&g_dict.arena, g_dict.d.name_count ? g_dict.d.name_count : 1);
    const char** dm = arena_push_array<const char*>(&g_dict.arena, g_dict.d.mod_count ? g_dict.d.mod_count : 1);
    if (dn && dm) {
        for (u32 i = 0; i < g_dict.d.name_count; ++i) dn[i] = ApiDictName{ backwards(g_dict.d.names[i].name), backwards(g_dict.d.names[i].lib) };
        for (u32 i = 0; i < g_dict.d.mod_count; ++i) dm[i] = backwards(g_dict.d.mods[i]);
        g_dict.decoy = ApiDict{ dn, g_dict.d.name_count, dm, g_dict.d.mod_count };
    }
    return TRUE;
}

// ---- cracking ----

constexpr u32 OBF2_FIRST = 288, OBF2_LAST = 326;

// Candidate lookup: a filter on the low bits (64 Ki to 16 Mi bits, about 64 per candidate so that it stays sparse: most
// probes are misses), then a binary search.
struct Lookup {
    struct Ent { u64 v; u32 cand; };
    Vec<Ent> ents;
    u64* filter;
    u64 mask;                       // filter bits - 1
    bool build(const ApiHashCand* c, u32 n, bool wide) {
        u32 count = 0;
        for (u32 i = 0; i < n; ++i) count += c[i].wide == wide;
        u32 log2 = 16;
        while (log2 < 24 && (1ull << log2) < (u64)count * 64) ++log2;
        mask = (1ull << log2) - 1;
        filter = (u64*)calloc((size_t)1 << (log2 - 6), sizeof(u64));
        if (!filter) return false;
        for (u32 i = 0; i < n; ++i) {
            if (c[i].wide != wide) continue;
            vec_push(&ents, Ent{ c[i].value, i });
            const u64 b = c[i].value & mask;
            filter[b >> 6] |= 1ull << (b & 63);
        }
        if (ents.count > 1)
            qsort(ents.data, ents.count, sizeof(Ent), [](const void* x, const void* y) {
                const u64 a = ((const Ent*)x)->v, b = ((const Ent*)y)->v;
                return a < b ? -1 : a > b;
            });
        return true;
    }
    void free_all() {
        vec_free(&ents);
        free(filter);
        filter = nullptr;
    }
    // First entry with value v, NONE.
    u32 find(u64 v) const {
        const u64 b = v & mask;
        if (!(filter[b >> 6] & (1ull << (b & 63)))) return NONE;
        u32 lo = 0, hi = ents.count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (ents.data[mid].v < v) lo = mid + 1;
            else hi = mid;
        }
        return lo < ents.count && ents.data[lo].v == v ? lo : NONE;
    }
};

struct Hit {
    u64 value;              // the candidate's value
    u32 cand;
    u32 scheme;             // index into the scheme list
    const char* name;
    const char* lib;
    bool module;
};

// Dictionary names in one form (apihash_form), made once per crack and shared by every row / seed / key.
struct FormedNames {
    u8* bytes;
    u32* off;               // name d: bytes + off[d], len[d] bytes (0: empty or too long, skipped)
    u16* len;
};

bool formed_build(FormedNames* F, const ApiDict* D, u8 form) {
    F->off = (u32*)malloc((size_t)(D->name_count ? D->name_count : 1) * sizeof(u32));
    F->len = (u16*)malloc((size_t)(D->name_count ? D->name_count : 1) * sizeof(u16));
    if (!F->off || !F->len) return false;
    Vec<u8> b = {};
    u8 buf[600];
    for (u32 d = 0; d < D->name_count; ++d) {
        const u32 n = apihash_form(D->names[d].name, form, buf, sizeof(buf));
        F->off[d] = b.count;
        F->len[d] = (u16)n;
        if (!n) continue;
        if (!vec_reserve(&b, b.count + n)) { vec_free(&b); return false; }
        memcpy(b.data + b.count, buf, n);
        b.count += n;
    }
    F->bytes = b.data;
    return true;
}

void formed_free(FormedNames* F) {
    free(F->bytes);
    free(F->off);
    free(F->len);
    *F = FormedNames{};
}

// One piece of the search: a row x seed x form over the dictionary's names (or, `modules`, its module spellings
// alone), with schemes base .. base + nk - 1 (XOR key index k0 + j; 0 = no key, > 0 = keys[ki - 1]).
struct CrackUnit {
    u64 seed;
    u32 base, k0, nk;
    u8 row, form;
    bool modules, custom;
};

struct Cracker {
    const ApiHashCand* c;
    Lookup l32, l64;
    const ApiHashSeed* seeds; u32 seed_count;   // seeds, sorted by (value, group)
    const ApiHashSeed* kents; u32 kent_count;   // XOR keys, sorted by (value, group)
    const u32* keys; u32 key_count;             // distinct XOR keys (tried with the standard seed only)
    Vec<ApiHashScheme> schemes;
    Vec<Hit> hits;
    const ApiDict* dict;
    FormedNames formed[64];                     // by form (| the row's form0), the ones the units use

    // Is constant v one of group g's (or a constant of every group)?
    static bool applies(const ApiHashSeed* t, u32 n, u64 v, u32 g) {
        u32 lo = 0, hi = n;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (t[mid].value < v) lo = mid + 1;
            else hi = mid;
        }
        for (; lo < n && t[lo].value == v; ++lo)
            if (t[lo].group == NONE || t[lo].group == g) return true;
        return false;
    }

    // h under the schemes at scheme_base + [0..nk) (XOR key index k0 + j): candidates it equals, when the seed
    // (custom_seed) and the key belong to their group.
    void probe(Vec<Hit>* out, u64 h, u8 width, u32 scheme_base, const char* name, const char* lib, bool module, u32 k0, u32 nk,
               bool custom_seed, u64 seed) const {
        const Lookup& L = width == 64 ? l64 : l32;
        for (u32 j = 0; j < nk; ++j) {
            const u32 ki = k0 + j;
            const u64 v = ki ? h ^ keys[ki - 1] : h;
            for (u32 e = L.find(v); e != NONE && e < L.ents.count && L.ents.data[e].v == v; ++e) {
                const u32 ci = L.ents.data[e].cand;
                if (custom_seed && !applies(seeds, seed_count, seed, c[ci].group)) continue;
                if (ki && !applies(kents, kent_count, keys[ki - 1], c[ci].group)) continue;
                vec_push(out, Hit{ v, ci, scheme_base + j, name, lib, module });
            }
        }
    }

    void run(const CrackUnit& u, Vec<Hit>* out) const {
        const Row& r = ROWS[u.row];
        const ApiDict* D = dict;
        if (u.modules) {
            u8 buf[600];
            for (u32 m = 0; m < D->mod_count; ++m) {
                const u32 len = apihash_form(D->mods[m], u.form, buf, sizeof(buf));
                if (!len) continue;
                probe(out, hash_bytes(r, buf, len, u.seed), r.width, u.base, nullptr, D->mods[m], true, u.k0, u.nk, u.custom, u.seed);
            }
            return;
        }
        if (module_kind(r.kind)) {
            for (u32 d = 0; d < D->name_count; ++d)
                probe(out, module_hash(r, D->names[d].name, D->names[d].lib, u.seed), r.width, u.base, D->names[d].name,
                      D->names[d].lib, false, u.k0, u.nk, u.custom, u.seed);
            return;
        }
        const FormedNames& F = formed[(u.form | r.form0) & 63];
        for (u32 d = 0; d < D->name_count; ++d) {
            if (!F.len[d]) continue;
            probe(out, hash_bytes(r, F.bytes + F.off[d], F.len[d], u.seed), r.width, u.base, D->names[d].name, D->names[d].lib,
                  false, u.k0, u.nk, u.custom, u.seed);
        }
    }
};

// Workers take units in turn; each keeps its own hits (sorted together afterwards, so the order they come in is free).
struct CrackWork {
    const Cracker* K;
    const CrackUnit* units;
    u32 unit_count;
    std::atomic<u32>* next;
    Vec<Hit> hits;
};

void crack_worker(void* p) {
    CrackWork* w = (CrackWork*)p;
    for (u32 i; (i = w->next->fetch_add(1, std::memory_order_relaxed)) < w->unit_count;) w->K->run(w->units[i], &w->hits);
}

// Runs the units over dictionary D on workers (each unit hashes all of it); hits appended to *hits.
bool crack_units(Cracker* K, const ApiDict* D, const CrackUnit* units, u32 count, Vec<Hit>* hits) {
    K->dict = D;
    bool ok = true;
    for (u32 i = 0; i < count && ok; ++i) {
        const CrackUnit& u = units[i];
        if (u.modules || module_kind(ROWS[u.row].kind)) continue;
        FormedNames& F = K->formed[(u.form | ROWS[u.row].form0) & 63];
        if (!F.off) ok = formed_build(&F, D, (u8)(u.form | ROWS[u.row].form0));
    }
    std::atomic<u32> next{ 0 };
    const u32 nthreads = !ok ? 0 : count < 2 ? 1 : job_threads(count < 32 ? count : 32);
    CrackWork* work = (CrackWork*)calloc(nthreads ? nthreads : 1, sizeof(CrackWork));
    Job* jobs = (Job*)calloc(nthreads ? nthreads : 1, sizeof(Job));
    ok = ok && work && jobs;
    if (ok && nthreads) {
        for (u32 t = 0; t < nthreads; ++t) work[t] = CrackWork{ K, units, count, &next, {} };
        for (u32 t = 1; t < nthreads; ++t) job_start(&jobs[t], crack_worker, &work[t]);
        crack_worker(&work[0]);
        for (u32 t = 1; t < nthreads; ++t) job_wait(&jobs[t]);
        u32 total = hits->count;
        for (u32 t = 0; t < nthreads; ++t) total += work[t].hits.count;
        ok = vec_reserve(hits, total);
        for (u32 t = 0; t < nthreads; ++t) {
            if (ok && work[t].hits.count) {
                memcpy(hits->data + hits->count, work[t].hits.data, (size_t)work[t].hits.count * sizeof(Hit));
                hits->count += work[t].hits.count;
            }
            vec_free(&work[t].hits);
        }
    }
    free(work);
    free(jobs);
    for (FormedNames& F : K->formed) formed_free(&F);
    return ok;
}

// What a scheme cracked: distinct values (a hash used at many sites, or a name collision, counts once), and whether
// one of them was compared inside a hash function without an XOR key. Sorts the hits by (scheme, value, cand, name).
struct Score { u32 count; bool strong; };
void score_hits(Vec<Hit>* hits, const ApiHashCand* c, const ApiHashScheme* schemes, Score* sc) {
    if (hits->count > 1)
        qsort(hits->data, hits->count, sizeof(Hit), [](const void* x, const void* y) {
            const Hit &a = *(const Hit*)x, &b = *(const Hit*)y;
            if (a.scheme != b.scheme) return a.scheme < b.scheme ? -1 : 1;
            if (a.value != b.value) return a.value < b.value ? -1 : 1;
            if (a.cand != b.cand) return a.cand < b.cand ? -1 : 1;
            return a.name && b.name ? strcmp(a.name, b.name) : strcmp(a.lib ? a.lib : "", b.lib ? b.lib : "");
        });
    for (u32 i = 0; i < hits->count; ++i) {
        const Hit& h = hits->data[i];
        if (!i || hits->data[i - 1].scheme != h.scheme || hits->data[i - 1].value != h.value) ++sc[h.scheme].count;
        sc[h.scheme].strong |= c[h.cand].strong && !schemes[h.scheme].key;
    }
}

// A scheme's chance cracks under a uniform hash: names x the candidate values it may meet / 2^width (lam), and the
// same over strong values. A custom seed or an XOR key only meets the candidates of the hash functions it came from.
struct Odds { double lam, lam_strong; };
void scheme_odds(const Cracker* K, const CrackUnit* units, u32 unit_count, Odds* out) {
    struct GroupVals { u32 group; double vals[2], strong[2]; };
    double all[2] = {}, all_strong[2] = {};    // distinct values (and strong ones) by width (0: 32-bit, 1: 64-bit)
    for (u32 w = 0; w < 2; ++w) {
        const Lookup& L = w ? K->l64 : K->l32;
        for (u32 i = 0, j; i < L.ents.count; i = j) {
            bool st = false;
            for (j = i; j < L.ents.count && L.ents.data[j].v == L.ents.data[i].v; ++j) st |= K->c[L.ents.data[j].cand].strong;
            all[w] += 1;
            all_strong[w] += st;
        }
    }
    // Candidates per group (values repeated inside a group count again: a little high, so a little strict).
    Vec<GroupVals> gv = {};
    for (u32 w = 0; w < 2; ++w) {
        const Lookup& L = w ? K->l64 : K->l32;
        for (u32 i = 0; i < L.ents.count; ++i) {
            const ApiHashCand& cd = K->c[L.ents.data[i].cand];
            GroupVals g = { cd.group, {}, {} };
            g.vals[w] = 1;
            g.strong[w] = cd.strong;
            vec_push(&gv, g);
        }
    }
    if (gv.count > 1)
        qsort(gv.data, gv.count, sizeof(GroupVals), [](const void* x, const void* y) {
            const u32 a = ((const GroupVals*)x)->group, b = ((const GroupVals*)y)->group;
            return a < b ? -1 : a > b;
        });
    u32 ng = 0;
    for (u32 i = 0; i < gv.count; ++i) {
        if (ng && gv.data[ng - 1].group == gv.data[i].group) {
            for (u32 w = 0; w < 2; ++w) {
                gv.data[ng - 1].vals[w] += gv.data[i].vals[w];
                gv.data[ng - 1].strong[w] += gv.data[i].strong[w];
            }
        } else {
            gv.data[ng++] = gv.data[i];
        }
    }
    gv.count = ng;
    // Values the constant v of table t (seeds or keys, sorted by (value, group)) meets.
    auto meets = [&](const ApiHashSeed* t, u32 nt, u64 v, u32 w, double* st) {
        u32 lo = 0, hi = nt;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (t[mid].value < v) lo = mid + 1;
            else hi = mid;
        }
        double sum = 0;
        *st = 0;
        for (u32 i = lo; i < nt && t[i].value == v; ++i) {
            if (t[i].group == NONE) {
                *st = all_strong[w];
                return all[w];
            }
            if (i > lo && t[i - 1].group == t[i].group) continue;
            u32 a = 0, b = gv.count;
            while (a < b) {
                const u32 mid = (a + b) / 2;
                if (gv.data[mid].group < t[i].group) a = mid + 1;
                else b = mid;
            }
            if (a < gv.count && gv.data[a].group == t[i].group) {
                sum += gv.data[a].vals[w];
                *st += gv.data[a].strong[w];
            }
        }
        if (*st > all_strong[w]) *st = all_strong[w];
        return sum < all[w] ? sum : all[w];
    };
    for (u32 i = 0; i < unit_count; ++i) {
        const CrackUnit& u = units[i];
        const Row& r = ROWS[u.row];
        const u32 w = r.width == 64;
        const double scale = (u.modules ? K->dict->mod_count : K->dict->name_count) / (w ? 18446744073709551616.0 : 4294967296.0);
        for (u32 j = 0; j < u.nk; ++j) {
            const u32 ki = u.k0 + j;
            double v = all[w], st = all_strong[w];
            if (ki) v = meets(K->kents, K->kent_count, K->keys[ki - 1], w, &st);
            else if (u.custom) v = meets(K->seeds, K->seed_count, u.seed, w, &st);
            out[u.base + j] = Odds{ v * scale, st * scale };
        }
    }
    vec_free(&gv);
}

// The fewest distinct values (at least two) that chance gives fewer than one of `tries` schemes, each cracking
// Poisson(lam) values by chance.
u32 chance_need(double lam, double tries) {
    for (u32 k = 2; k < 64; ++k) {
        double t = exp(-lam), tail = 0;
        for (u32 i = 1; i <= k; ++i) t *= lam / i;
        for (u32 i = k; i < k + 64 && t > 0; ++i) {
            tail += t;
            t *= lam / (i + 1);
        }
        if (tail * tries < 1) return k;
    }
    return 64;
}

// Which schemes to believe: those whose cracks chance can't explain (DESIGN.md §6.5, API hashing). Under a uniform
// hash a scheme cracks Poisson(lam) values by chance (scheme_odds); it needs chance_need() distinct values over all
// the schemes tried, or one strong value while among the narrowest schemes whose chance strong cracks sum under one.
// A weak hash beats that model (shl1_add's small values among small constants, patterned keys): the schemes that
// pass are run again over the decoy dictionary, and its cracks (the scheme's own and its row's mean) stand for the
// chance rate when higher. Scores the hits into sc (sorting them); false when out of memory.
bool believe_schemes(Cracker* K, const CrackUnit* units, u32 unit_count, Score* sc, u8* believed) {
    const u32 ns = K->schemes.count;
    Score* dsc = (Score*)calloc(ns ? ns : 1, sizeof(Score));
    Odds* odds = (Odds*)calloc(ns ? ns : 1, sizeof(Odds));
    Vec<CrackUnit> again = {};
    Vec<Hit> decoy = {};
    bool ok = dsc && odds;
    if (ok) {
        score_hits(&K->hits, K->c, K->schemes.data, sc);
        scheme_odds(K, units, unit_count, odds);
        double bucket[64] = {};
        auto bucket_of = [](double l) {
            int e = 0;
            frexp(l, &e);
            return l <= 0 ? 0u : e <= -62 ? 1u : e >= 0 ? 63u : (u32)(e + 63);
        };
        for (u32 s = 0; s < ns; ++s) bucket[bucket_of(odds[s].lam_strong)] += odds[s].lam_strong;
        u32 strong_cut = 0;                     // lam_strong buckets below it may believe one strong value
        for (double sum = 0; strong_cut < 64 && (sum += bucket[strong_cut]) < 1;) ++strong_cut;
        for (u32 s = 0; s < ns; ++s)
            believed[s] = sc[s].count && (sc[s].count >= chance_need(odds[s].lam, ns) ||
                                          (sc[s].strong && bucket_of(odds[s].lam_strong) < strong_cut));
        for (u32 i = 0; i < unit_count; ++i) {
            bool any = false;
            for (u32 k = 0; k < units[i].nk && !any; ++k) any = believed[units[i].base + k];
            if (any) vec_push(&again, units[i]);
        }
        ok = !again.count || crack_units(K, &g_dict.decoy, again.data, again.count, &decoy);
    }
    if (ok && again.count) {
        score_hits(&decoy, K->c, K->schemes.data, dsc);
        double rsum[ROW_COUNT] = {}, rnum[ROW_COUNT] = {};
        for (u32 s = 0; s < ns; ++s) {
            if (!believed[s]) continue;
            rsum[K->schemes.data[s].algo] += dsc[s].count;
            rnum[K->schemes.data[s].algo] += 1;
        }
        for (u32 s = 0; s < ns; ++s) {
            if (!believed[s]) continue;
            const u8 r = K->schemes.data[s].algo;
            double l = odds[s].lam;
            if (l < dsc[s].count) l = dsc[s].count;
            if (l < rsum[r] / rnum[r]) l = rsum[r] / rnum[r];
            believed[s] = sc[s].count >= chance_need(l, ns) || (sc[s].count == 1 && !rsum[r]);
        }
    }
    vec_free(&decoy);
    vec_free(&again);
    free(dsc);
    free(odds);
    return ok;
}

const u8 NAME_FORMS[] = { 0, AHN_NUL, AHN_UPPER, AHN_LOWER };
const u8 SEEDED_FORMS[] = { 0, AHN_LOWER };     // with a custom seed (lazy_importer's basis, nocase option)
const u8 FOLDED_FORMS[] = { 0, AHN_NUL };
const u8 MODULE_FORMS[] = { 0, AHN_NUL, AHN_WIDE, AHN_WIDE | AHN_NUL, AHN_LOWER, AHN_UPPER, AHN_WIDE | AHN_LOWER,
                            AHN_WIDE | AHN_UPPER, AHN_WIDE | AHN_UPPER | AHN_NUL, AHN_WIDE | AHN_LOWER | AHN_NUL };

bool row_hinted(const Row& r, const ApiHashFeatures* f, const u32* obf2_muls) {
    for (const Hint& h : r.hints) {
        switch (h.type) {
        case HN_IMM:
            for (u32 i = 0; i < f->imm_count; ++i)
                if (f->imms[i] == h.v || (h.v > 0xFFFFFFFFull ? false : (f->imms[i] & M32) == h.v)) return true;
            break;
        case HN_ROT: if (f->rot & (1ull << h.v)) return true; break;
        case HN_SHL: if (f->shl & (1ull << h.v)) return true; break;
        case HN_SHR: if (f->shr & (1ull << h.v)) return true; break;
        case HN_CRC32I: if (f->crc32_insn) return true; break;
        case HN_CRCTAB: if (f->crc_table & h.v) return true; break;
        case HN_OBF2:
            for (u32 i = 0; i < f->imm_count; ++i)
                for (u32 s = 0; s <= OBF2_LAST - OBF2_FIRST; ++s)
                    if ((f->imms[i] & M32) == obf2_muls[s]) return true;
            break;
        default: break;
        }
    }
    return false;
}

}  // namespace

// ---- catalog API ----

u32 apihash_algo_count() { return ROW_COUNT; }
const char* apihash_algo_name(u8 algo) { return algo < ROW_COUNT ? ROWS[algo].name : "?"; }
u8 apihash_algo_find(const char* name) {
    for (u32 i = 1; name && i < ROW_COUNT; ++i)
        if (!strcmp(ROWS[i].name, name)) return (u8)i;
    return 0;
}
u8 apihash_algo_width(u8 algo) { return algo < ROW_COUNT ? ROWS[algo].width : 32; }
u64 apihash_algo_seed(u8 algo) { return algo < ROW_COUNT ? ROWS[algo].init : 0; }
bool apihash_algo_module(u8 algo) { return algo < ROW_COUNT && module_kind(ROWS[algo].kind); }

u32 apihash_obf2_salt(u32 time_sum) { return (time_sum * 0x9E3779B9u) ^ 0x5BF03635u; }
u32 apihash_obf2_mul(u32 salt, u32 k) { return (u32)((obf2_draw(salt, k) | 0x81800001ull) & 0xFFFDFFFFull); }

u64 apihash_donut(const char* name, const char* mod, u64 iv) {
    if (!name || !mod) return 0;
    u8 mb[160];
    const u32 nm = apihash_form(mod, AHN_LOWER, mb, sizeof(mb));
    if (!nm) return 0;
    return maru_hash((const u8*)name, (u32)strlen(name), iv) ^ maru_hash(mb, nm, iv);
}

u32 apihash_form(const char* name, u8 form, u8* out, u32 cap) {
    if (!name) return 0;
    const char* s = name;
    if (form & AHN_SKIP2) {
        for (u32 i = 0; i < 2 && *s; ++i) ++s;
    } else if ((form & AHN_STRIP_NT) && ((s[0] == 'N' && s[1] == 't') || (s[0] == 'Z' && s[1] == 'w'))) {
        s += 2;
    }
    if (!*s) return 0;                  // nothing left to hash (two-letter names skipped): no name
    const bool wide = (form & AHN_WIDE) != 0;
    u32 n = 0;
    for (; *s; ++s) {
        u8 c = (u8)*s;
        if ((form & AHN_UPPER) && c >= 'a' && c <= 'z') c -= 32;
        if ((form & AHN_LOWER) && c >= 'A' && c <= 'Z') c += 32;
        if (n + (wide ? 2 : 1) > cap) return 0;
        out[n++] = c;
        if (wide) out[n++] = 0;
    }
    if (form & AHN_NUL) {
        if (n + (wide ? 2 : 1) > cap) return 0;
        out[n++] = 0;
        if (wide) out[n++] = 0;
    }
    return n;
}

u64 apihash_bytes(u8 algo, const u8* p, u32 n, u64 seed) {
    if (!algo || algo >= ROW_COUNT) return 0;
    return hash_bytes(ROWS[algo], p, n, seed);
}

u64 apihash_name(const ApiHashScheme* s, const char* name, const char* mod) {
    if (!s->algo || s->algo >= ROW_COUNT) return 0;
    const Row& r = ROWS[s->algo];
    if (module_kind(r.kind)) return module_hash(r, name, mod, s->seed) ^ s->key;
    u8 buf[600];
    const u32 n = apihash_form(name, (u8)(s->form | r.form0), buf, sizeof(buf));
    if (!n && name && name[0]) return 0;
    return hash_bytes(r, buf, n, s->seed) ^ s->key;
}

bool apihash_match(const ApiHashScheme* s, u64 value, bool wide, const char* name, const char* mod) {
    if (!s->algo || s->algo >= ROW_COUNT || (ROWS[s->algo].width == 64) != wide) return false;
    return apihash_name(s, name, mod) == value;
}

const char* apihash_scheme_text(const ApiHashScheme* s, char* buf, u32 cap) {
    if (!s->algo || s->algo >= ROW_COUNT) { snprintf(buf, cap, "?"); return buf; }
    const Row& r = ROWS[s->algo];
    char extra[96];
    u32 n = 0;
    extra[0] = 0;
    auto add = [&](const char* t) { n += (u32)snprintf(extra + n, n < sizeof(extra) ? sizeof(extra) - n : 0, " %s", t); };
    if (s->form & AHN_NUL) add("+nul");
    if (s->form & AHN_UPPER) add("upper");
    if (s->form & AHN_LOWER) add("lower");
    if (s->form & AHN_WIDE) add("utf16");
    char t[40];
    if (s->seed != r.init) {
        if (r.kind == K_OBF2) snprintf(t, sizeof(t), "time sum %llu", (unsigned long long)s->seed);
        else snprintf(t, sizeof(t), "seed 0x%llX", (unsigned long long)s->seed);
        add(t);
    }
    if (s->key) { snprintf(t, sizeof(t), "key 0x%08X", s->key); add(t); }
    snprintf(buf, cap, "%s%s", r.name, extra);
    return buf;
}

void apihash_features_add_imm(ApiHashFeatures* f, u64 v) {
    for (u32 i = 0; i < f->imm_count; ++i)
        if (f->imms[i] == v) return;
    if (f->imm_count < ARRAY_COUNT(f->imms)) f->imms[f->imm_count++] = v;
}

void apihash_row_mask(const ApiHashFeatures* f, u64 out[2]) {
    u8 rows[ROW_COUNT];
    const u32 n = apihash_rows_for(f, rows, ROW_COUNT);
    out[0] = out[1] = 0;
    for (u32 i = 0; i < n; ++i) out[rows[i] >> 6] |= 1ull << (rows[i] & 63);
}

u32 apihash_rows_for(const ApiHashFeatures* f, u8* out, u32 max) {
    u32 obf2[OBF2_LAST - OBF2_FIRST + 1];
    for (u32 s = OBF2_FIRST; s <= OBF2_LAST; ++s) obf2[s - OBF2_FIRST] = apihash_obf2_mul(apihash_obf2_salt(s), 2);
    u32 n = 0;
    for (u32 i = 1; i < ROW_COUNT && n < max; ++i)
        if (row_hinted(ROWS[i], f, obf2)) out[n++] = (u8)i;
    return n;
}

const ApiDict* apihash_dict() {
    InitOnceExecuteOnce(&g_dict_once, dict_build, nullptr, nullptr);
    return &g_dict.d;
}

u32 apihash_crack(const ApiHashFeatures* f, const ApiHashSeed* seeds, u32 seed_count, const ApiHashCand* c, u32 n,
                  ApiHashResult* res) {
    for (u32 i = 0; i < n; ++i) res[i] = ApiHashResult{};
    u8 rows[ROW_COUNT];
    const u32 nrows = apihash_rows_for(f, rows, ROW_COUNT);
    if (!nrows || !n) return 0;
    const ApiDict* D = apihash_dict();
    Cracker K = {};
    K.c = c;
    // Seeds first, keys behind them, each part sorted by (value, group).
    ApiHashSeed* ss = (ApiHashSeed*)malloc((size_t)(seed_count ? seed_count : 1) * sizeof(ApiHashSeed));
    if (!ss || !K.l32.build(c, n, false) || !K.l64.build(c, n, true)) {
        free(ss);
        K.l32.free_all();
        K.l64.free_all();
        return 0;
    }
    u32 nseed = 0;
    for (u32 i = 0; i < seed_count; ++i)
        if (!seeds[i].key) ss[nseed++] = seeds[i];
    u32 nkent = nseed;
    for (u32 i = 0; i < seed_count; ++i)
        if (seeds[i].key && seeds[i].value > 0xFFFF && seeds[i].value <= M32) ss[nkent++] = seeds[i];
    auto by_value = [](const void* x, const void* y) {
        const ApiHashSeed &a = *(const ApiHashSeed*)x, &b = *(const ApiHashSeed*)y;
        if (a.value != b.value) return a.value < b.value ? -1 : 1;
        return a.group < b.group ? -1 : a.group > b.group;
    };
    qsort(ss, nseed, sizeof(ApiHashSeed), by_value);
    qsort(ss + nseed, nkent - nseed, sizeof(ApiHashSeed), by_value);
    K.seeds = ss;
    K.seed_count = nseed;
    K.kents = ss + nseed;
    K.kent_count = nkent - nseed;
    // Distinct seed values with the rows any of their functions hints; distinct keys.
    struct Uniq { u64 v; u64 rows[2]; };
    constexpr u32 MAX_CUSTOM_SEEDS = 256;
    constexpr u32 MAX_XOR_KEYS = 256;
    Vec<Uniq> uniq = {};
    Vec<u32> keys = {};
    for (u32 i = 0; i < nseed; ++i) {
        if (i && ss[i].value == ss[i - 1].value) {
            if (uniq.count) {
                uniq.data[uniq.count - 1].rows[0] |= ss[i].rows[0];
                uniq.data[uniq.count - 1].rows[1] |= ss[i].rows[1];
            }
            continue;
        }
        if (uniq.count < MAX_CUSTOM_SEEDS) vec_push(&uniq, Uniq{ ss[i].value, { ss[i].rows[0], ss[i].rows[1] } });
    }
    for (u32 i = nseed; i < nkent && keys.count < MAX_XOR_KEYS; ++i)
        if (i == nseed || ss[i].value != ss[i - 1].value) vec_push(&keys, (u32)ss[i].value);
    K.keys = keys.data;
    K.key_count = keys.count;
    K.dict = D;
    // The units in prioritized scheme order, capped at MAX_SCHEMES so huge binaries with many hinted rows / seeds
    // never blow up memory or runtime: (1) standard seeds (no XOR key) across all rows, (2) custom seeds (common
    // families first), (3) XOR keys with standard seeds (common families first).
    constexpr u32 MAX_SCHEMES = 65536;
    Vec<CrackUnit> units = {};
    auto add_unit = [&](u8 row, u64 seed, u8 form, u32 k0, u32 nk, bool modules, bool custom) {
        if (!nk || K.schemes.count >= MAX_SCHEMES) return;
        const u32 room = MAX_SCHEMES - K.schemes.count;
        if (nk > room) nk = room;
        vec_push(&units, CrackUnit{ seed, K.schemes.count, k0, nk, row, form, modules, custom });
        for (u32 j = 0; j < nk; ++j) {
            const u32 ki = k0 + j;
            vec_push(&K.schemes, ApiHashScheme{ row, form, seed, ki ? keys.data[ki - 1] : 0u });
        }
    };
    auto is_common_row = [](const Row& r) {
        return r.kind == K_MSF || r.kind == K_MSF_IV || r.kind == K_SW2 || r.kind == K_OBF2 || r.kind == K_CRC ||
               r.kind == K_MURMUR2A || r.kind == K_MURMUR3 || r.kind == K_MURMUR2 || r.kind == K_MARU ||
               r.kind == K_CHRYSALIS || r.kind == K_CRC64 || (r.flags & RF_SEEDED) != 0;
    };
    // Phase 1: standard seeds (and obfusheader build salts), no XOR keys, all hinted rows.
    for (u32 pass = 0; pass < 2 && K.schemes.count < MAX_SCHEMES; ++pass) {
        for (u32 ri = 0; ri < nrows && K.schemes.count < MAX_SCHEMES; ++ri) {
            const Row& r = ROWS[rows[ri]];
            if (is_common_row(r) != (pass == 0)) continue;
            const Lookup& L = r.width == 64 ? K.l64 : K.l32;
            if (!L.ents.count) continue;
            const bool mod_row = module_kind(r.kind);
            const bool folded = mod_row || r.fold != FO_NONE || r.form0;
            const u8* forms = mod_row ? FOLDED_FORMS : folded ? FOLDED_FORMS : NAME_FORMS;
            const u32 nforms = mod_row ? 1 : folded ? ARRAY_COUNT(FOLDED_FORMS) : ARRAY_COUNT(NAME_FORMS);
            if (r.kind == K_OBF2) {
                for (u32 s = OBF2_FIRST; s <= OBF2_LAST && K.schemes.count < MAX_SCHEMES; ++s) {
                    for (u32 fi = 0; fi < nforms; ++fi) add_unit(rows[ri], s, forms[fi], 0, 1, false, false);
                    for (u32 fi = 0; fi < ARRAY_COUNT(MODULE_FORMS); ++fi) add_unit(rows[ri], s, MODULE_FORMS[fi], 0, 1, true, false);
                }
            } else {
                for (u32 fi = 0; fi < nforms; ++fi) add_unit(rows[ri], r.init, forms[fi], 0, 1, false, false);
                if (!mod_row)
                    for (u32 fi = 0; fi < ARRAY_COUNT(MODULE_FORMS); ++fi) add_unit(rows[ri], r.init, MODULE_FORMS[fi], 0, 1, true, false);
            }
        }
    }
    // Phase 2: custom seeds (RF_SEEDED rows, common families first).
    for (u32 pass = 0; pass < 2 && K.schemes.count < MAX_SCHEMES; ++pass) {
        for (u32 ri = 0; ri < nrows && K.schemes.count < MAX_SCHEMES; ++ri) {
            const Row& r = ROWS[rows[ri]];
            if (!(r.flags & RF_SEEDED) || is_common_row(r) != (pass == 0)) continue;
            const Lookup& L = r.width == 64 ? K.l64 : K.l32;
            if (!L.ents.count) continue;
            const bool mod_row = module_kind(r.kind);
            const bool folded = mod_row || r.fold != FO_NONE || r.form0;
            const u8* forms = mod_row ? FOLDED_FORMS : SEEDED_FORMS;
            const u32 nforms = mod_row ? 1 : folded ? 1 : ARRAY_COUNT(SEEDED_FORMS);
            const u8 id = rows[ri];
            for (u32 i = 0; i < uniq.count && K.schemes.count < MAX_SCHEMES; ++i) {
                const Uniq& u = uniq.data[i];
                if (u.v == r.init || (r.width != 64 && u.v > M32) || !(u.rows[id >> 6] >> (id & 63) & 1)) continue;
                for (u32 fi = 0; fi < nforms; ++fi) add_unit(id, u.v, forms[fi], 0, 1, false, true);
                if (!mod_row)
                    for (u32 fi = 0; fi < ARRAY_COUNT(MODULE_FORMS); ++fi) add_unit(id, u.v, MODULE_FORMS[fi], 0, 1, true, true);
            }
        }
    }
    // Phase 3: XOR keys with standard seeds (common families first).
    if (keys.count) {
        for (u32 pass = 0; pass < 2 && K.schemes.count < MAX_SCHEMES; ++pass) {
            for (u32 ri = 0; ri < nrows && K.schemes.count < MAX_SCHEMES; ++ri) {
                const Row& r = ROWS[rows[ri]];
                if (r.kind == K_OBF2 || is_common_row(r) != (pass == 0)) continue;
                const Lookup& L = r.width == 64 ? K.l64 : K.l32;
                if (!L.ents.count) continue;
                const bool mod_row = module_kind(r.kind);
                const bool folded = mod_row || r.fold != FO_NONE || r.form0;
                const u8* forms = mod_row ? FOLDED_FORMS : folded ? FOLDED_FORMS : NAME_FORMS;
                const u32 nforms = mod_row ? 1 : folded ? ARRAY_COUNT(FOLDED_FORMS) : ARRAY_COUNT(NAME_FORMS);
                for (u32 fi = 0; fi < nforms; ++fi) add_unit(rows[ri], r.init, forms[fi], 1, keys.count, false, false);
                if (!mod_row)
                    for (u32 fi = 0; fi < ARRAY_COUNT(MODULE_FORMS); ++fi) add_unit(rows[ri], r.init, MODULE_FORMS[fi], 1, keys.count, true, false);
            }
        }
    }
    vec_free(&uniq);
    crack_units(&K, D, units.data, units.count, &K.hits);
    Score* sc = (Score*)calloc(K.schemes.count ? K.schemes.count : 1, sizeof(Score));
    u8* believed = (u8*)calloc(K.schemes.count ? K.schemes.count : 1, 1);
    u32 cracked = 0;
    if (sc && believed && believe_schemes(&K, units.data, units.count, sc, believed)) {
        u32 best = NONE;
        for (u32 s = 0; s < K.schemes.count; ++s)
            if (believed[s] && (best == NONE || sc[s].count > sc[best].count)) best = s;
        // Each candidate takes the believed scheme that cracked the most values (the first name on a tie).
        u32* taken = (u32*)malloc((size_t)n * sizeof(u32));
        if (taken) memset(taken, 0xFF, (size_t)n * sizeof(u32));
        for (u32 i = 0; taken && i < K.hits.count; ++i) {
            const Hit& h = K.hits.data[i];
            if (!believed[h.scheme]) continue;
            const u32 cur = taken[h.cand];
            if (cur != NONE && sc[cur].count >= sc[h.scheme].count) continue;
            cracked += cur == NONE;
            taken[h.cand] = h.scheme;
            ApiHashResult& out = res[h.cand];
            out.name = h.name;
            out.lib = h.lib;
            out.module = h.module;
            out.scheme = K.schemes.data[h.scheme];
        }
        free(taken);
        if (best != NONE)
            for (u32 i = 0; i < n; ++i)
                if (!res[i].name && !res[i].lib) res[i].scheme = K.schemes.data[best];
    }
    free(sc);
    free(believed);
    vec_free(&units);
    free(ss);
    vec_free(&keys);
    vec_free(&K.hits);
    vec_free(&K.schemes);
    K.l32.free_all();
    K.l64.free_all();
    return cracked;
}
