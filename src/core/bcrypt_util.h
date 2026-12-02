#pragma once
// Thin wrappers around Win32 BCrypt (Windows SDK; no new dependency, docs/MANAGED.md §2.9): digests for signing
// blocks / installer checksums / bundle ids, and AES for archives whose key is stored in the file (PyInstaller < 6
// `--key`: AES-128 CTR in 4.x-5.x, PyCrypto CFB (8-bit segments) in 3.x). All functions are thread-safe (BCrypt
// pseudo-handles, no global state) and return false when BCrypt refuses the input.
#include "core/types.h"

enum BcrHashAlg : u8 { BCR_MD5, BCR_SHA1, BCR_SHA256, BCR_SHA384, BCR_SHA512, BCR_HASH_COUNT };
constexpr u32 BCR_MAX_DIGEST = 64;

u32 bcr_hash_size(u8 alg);              // digest bytes: 16 / 20 / 32 / 48 / 64, 0 for an unknown alg
const char* bcr_hash_name(u8 alg);      // "md5", "sha1", "sha256", ...

// One-shot digest of n bytes (any size: fed to BCrypt in chunks). `digest` holds bcr_hash_size(alg) bytes.
bool bcr_hash(u8 alg, const void* p, u64 n, u8* digest);

// Incremental digest: begin, update any number of times, end (end and abort release the handle).
struct BcrHash {
    void* handle;
    u8 alg;
};
bool bcr_hash_begin(BcrHash* h, u8 alg);
bool bcr_hash_update(BcrHash* h, const void* p, u64 n);
bool bcr_hash_end(BcrHash* h, u8* digest);
void bcr_hash_abort(BcrHash* h);

// HMAC with any of the digests above (key of any length).
bool bcr_hmac(u8 alg, const void* key, u32 key_len, const void* p, u64 n, u8* digest);

// Lowercase hex of a digest into `out` (2 * n + 1 bytes).
void bcr_hex(const u8* digest, u32 n, char* out);

enum BcrAesMode : u8 {
    BCR_AES_ECB,
    BCR_AES_CBC,
    BCR_AES_CFB8,       // 8-bit segments (PyCrypto's AES.MODE_CFB default)
    BCR_AES_CFB128,     // full-block segments (OpenSSL / .NET CFB128)
    BCR_AES_CTR,        // counter = iv as a 128-bit big-endian number, +1 per block (tiny-AES-c, NIST SP 800-38A)
};

// AES with a 16 / 24 / 32-byte key. `iv` is 16 bytes (ignored for ECB; the initial counter block for CTR). ECB and
// CBC need n % 16 == 0 (no padding is added or removed: see bcr_pkcs7_unpad); CFB and CTR take any length. dst may
// equal src (in place).
bool bcr_aes_decrypt(u8 mode, const u8* key, u32 key_len, const u8* iv, const u8* src, u64 n, u8* dst);
bool bcr_aes_encrypt(u8 mode, const u8* key, u32 key_len, const u8* iv, const u8* src, u64 n, u8* dst);

// Length without a valid PKCS#7 padding (1..16 bytes of value k at the end), or ~0ull when the padding is invalid.
u64 bcr_pkcs7_unpad(const u8* p, u64 n);
