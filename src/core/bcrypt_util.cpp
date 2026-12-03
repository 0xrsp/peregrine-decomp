// Win32 BCrypt wrappers (core/bcrypt_util.h). Pseudo-handles (Windows 10+) need no BCryptOpenAlgorithmProvider and
// no shared state. BCrypt has ECB / CBC / CFB natively; CTR and CFB128 with a partial last block are built on ECB
// here (keystream blocks encrypted in bulk), CFB8 uses BCrypt's CFB with a 1-byte message block length.
#include "core/bcrypt_util.h"
#include <windows.h>
#include <bcrypt.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")

static constexpr u64 BCR_CHUNK = 1ull << 30;        // BCrypt lengths are ULONG: feed big inputs in 1 GiB pieces

static BCRYPT_ALG_HANDLE bcr_hash_alg(u8 alg, bool hmac) {
    switch (alg) {
        case BCR_MD5: return hmac ? BCRYPT_HMAC_MD5_ALG_HANDLE : BCRYPT_MD5_ALG_HANDLE;
        case BCR_SHA1: return hmac ? BCRYPT_HMAC_SHA1_ALG_HANDLE : BCRYPT_SHA1_ALG_HANDLE;
        case BCR_SHA256: return hmac ? BCRYPT_HMAC_SHA256_ALG_HANDLE : BCRYPT_SHA256_ALG_HANDLE;
        case BCR_SHA384: return hmac ? BCRYPT_HMAC_SHA384_ALG_HANDLE : BCRYPT_SHA384_ALG_HANDLE;
        case BCR_SHA512: return hmac ? BCRYPT_HMAC_SHA512_ALG_HANDLE : BCRYPT_SHA512_ALG_HANDLE;
        default: return nullptr;
    }
}

u32 bcr_hash_size(u8 alg) {
    static const u8 SIZES[BCR_HASH_COUNT] = { 16, 20, 32, 48, 64 };
    return alg < BCR_HASH_COUNT ? SIZES[alg] : 0;
}

const char* bcr_hash_name(u8 alg) {
    static const char* const NAMES[BCR_HASH_COUNT] = { "md5", "sha1", "sha256", "sha384", "sha512" };
    return alg < BCR_HASH_COUNT ? NAMES[alg] : "?";
}

static bool bcr_begin(BcrHash* h, u8 alg, const void* key, u32 key_len, bool hmac) {
    h->handle = nullptr;
    h->alg = alg;
    const BCRYPT_ALG_HANDLE a = bcr_hash_alg(alg, hmac);
    if (!a) return false;
    BCRYPT_HASH_HANDLE hh = nullptr;
    static const u8 EMPTY_KEY[1] = { 0 };
    // BCrypt rejects a null secret for HMAC; an empty key is a valid HMAC key (zero length).
    PUCHAR secret = hmac ? (PUCHAR)(key && key_len ? key : EMPTY_KEY) : nullptr;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(a, &hh, nullptr, 0, secret, hmac ? key_len : 0, 0))) return false;
    h->handle = hh;
    return true;
}

bool bcr_hash_begin(BcrHash* h, u8 alg) { return bcr_begin(h, alg, nullptr, 0, false); }

bool bcr_hash_update(BcrHash* h, const void* p, u64 n) {
    if (!h || !h->handle || (n && !p)) return false;
    const u8* q = (const u8*)p;
    while (n) {
        const u64 k = n < BCR_CHUNK ? n : BCR_CHUNK;
        if (!BCRYPT_SUCCESS(BCryptHashData((BCRYPT_HASH_HANDLE)h->handle, (PUCHAR)q, (ULONG)k, 0))) return false;
        q += k;
        n -= k;
    }
    return true;
}

bool bcr_hash_end(BcrHash* h, u8* digest) {
    if (!h || !h->handle || !digest) return false;
    const bool ok =
        BCRYPT_SUCCESS(BCryptFinishHash((BCRYPT_HASH_HANDLE)h->handle, digest, bcr_hash_size(h->alg), 0));
    bcr_hash_abort(h);
    return ok;
}

void bcr_hash_abort(BcrHash* h) {
    if (h->handle) BCryptDestroyHash((BCRYPT_HASH_HANDLE)h->handle);
    h->handle = nullptr;
}

bool bcr_hash(u8 alg, const void* p, u64 n, u8* digest) {
    BcrHash h;
    if (!bcr_hash_begin(&h, alg)) return false;
    if (!bcr_hash_update(&h, p, n)) { bcr_hash_abort(&h); return false; }
    return bcr_hash_end(&h, digest);
}

bool bcr_hmac(u8 alg, const void* key, u32 key_len, const void* p, u64 n, u8* digest) {
    BcrHash h;
    if (!bcr_begin(&h, alg, key, key_len, true)) return false;
    if (!bcr_hash_update(&h, p, n)) { bcr_hash_abort(&h); return false; }
    return bcr_hash_end(&h, digest);
}

void bcr_hex(const u8* digest, u32 n, char* out) {
    static const char HEX[] = "0123456789abcdef";
    for (u32 i = 0; i < n; ++i) {
        out[2 * i] = HEX[digest[i] >> 4];
        out[2 * i + 1] = HEX[digest[i] & 15];
    }
    out[2 * n] = 0;
}

// ---- AES ----

static BCRYPT_KEY_HANDLE bcr_aes_key(BCRYPT_ALG_HANDLE alg, const u8* key, u32 key_len, u32 cfb_block) {
    if (key_len != 16 && key_len != 24 && key_len != 32) return nullptr;
    BCRYPT_KEY_HANDLE k = nullptr;
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(alg, &k, nullptr, 0, (PUCHAR)key, key_len, 0))) return nullptr;
    if (cfb_block) {
        DWORD len = cfb_block;
        if (!BCRYPT_SUCCESS(BCryptSetProperty(k, BCRYPT_MESSAGE_BLOCK_LENGTH, (PUCHAR)&len, sizeof(len), 0))) {
            BCryptDestroyKey(k);
            return nullptr;
        }
    }
    return k;
}

// Native BCrypt modes, chunked; the IV copy carries the chaining state between chunks.
static bool bcr_native(BCRYPT_KEY_HANDLE k, bool enc, bool use_iv, const u8* iv, const u8* src, u64 n, u8* dst,
                       u64 chunk) {
    u8 ivc[16] = {};
    if (use_iv) memcpy(ivc, iv, 16);
    while (n) {
        const u64 m = n < chunk ? n : chunk;
        ULONG got = 0;
        const NTSTATUS s = enc ? BCryptEncrypt(k, (PUCHAR)src, (ULONG)m, nullptr, use_iv ? ivc : nullptr,
                                               use_iv ? 16 : 0, dst, (ULONG)m, &got, 0)
                               : BCryptDecrypt(k, (PUCHAR)src, (ULONG)m, nullptr, use_iv ? ivc : nullptr,
                                               use_iv ? 16 : 0, dst, (ULONG)m, &got, 0);
        if (!BCRYPT_SUCCESS(s) || got != m) return false;
        src += m;
        dst += m;
        n -= m;
    }
    return true;
}

static bool bcr_ecb_blocks(BCRYPT_KEY_HANDLE k, u8* buf, u64 n) {
    ULONG got = 0;
    return BCRYPT_SUCCESS(BCryptEncrypt(k, buf, (ULONG)n, nullptr, nullptr, 0, buf, (ULONG)n, &got, 0)) && got == n;
}

static constexpr u64 BCR_KS = 64 * KiB;             // keystream buffer (multiple of 16)

static bool bcr_ctr(BCRYPT_KEY_HANDLE k, const u8* iv, const u8* src, u64 n, u8* dst) {
    u8* ks = (u8*)malloc(BCR_KS);
    if (!ks) return false;
    u8 ctr[16];
    memcpy(ctr, iv, 16);
    bool ok = true;
    while (n && ok) {
        const u64 m = n < BCR_KS ? n : BCR_KS;
        const u64 blocks = (m + 15) / 16;
        for (u64 b = 0; b < blocks; ++b) {
            memcpy(ks + b * 16, ctr, 16);
            for (int i = 15; i >= 0 && ++ctr[i] == 0; --i) {}
        }
        ok = bcr_ecb_blocks(k, ks, blocks * 16);
        for (u64 i = 0; ok && i < m; ++i) dst[i] = src[i] ^ ks[i];
        src += m;
        dst += m;
        n -= m;
    }
    free(ks);
    return ok;
}

// CFB128 decryption: P[i] = C[i] ^ E(C[i-1]), so the E() inputs are known up front and go to ECB in bulk.
static bool bcr_cfb128_dec(BCRYPT_KEY_HANDLE k, const u8* iv, const u8* src, u64 n, u8* dst) {
    u8* ks = (u8*)malloc(BCR_KS);
    if (!ks) return false;
    u8 prev[16];
    memcpy(prev, iv, 16);
    bool ok = true;
    while (n && ok) {
        const u64 m = n < BCR_KS ? n : BCR_KS;
        const u64 blocks = (m + 15) / 16;
        memcpy(ks, prev, 16);
        if (blocks > 1) memcpy(ks + 16, src, (blocks - 1) * 16);
        if (m >= blocks * 16) memcpy(prev, src + (blocks - 1) * 16, 16);
        ok = bcr_ecb_blocks(k, ks, blocks * 16);
        for (u64 i = 0; ok && i < m; ++i) dst[i] = src[i] ^ ks[i];
        src += m;
        dst += m;
        n -= m;
    }
    free(ks);
    return ok;
}

// CFB128 encryption is sequential (each E() input is the previous ciphertext block).
static bool bcr_cfb128_enc(BCRYPT_KEY_HANDLE k, const u8* iv, const u8* src, u64 n, u8* dst) {
    u8 reg[16];
    memcpy(reg, iv, 16);
    for (u64 off = 0; off < n; off += 16) {
        if (!bcr_ecb_blocks(k, reg, 16)) return false;
        const u64 m = n - off < 16 ? n - off : 16;
        for (u64 i = 0; i < m; ++i) {
            dst[off + i] = src[off + i] ^ reg[i];
            reg[i] = dst[off + i];
        }
    }
    return true;
}

static bool bcr_aes(u8 mode, bool enc, const u8* key, u32 key_len, const u8* iv, const u8* src, u64 n, u8* dst) {
    if (!n) return true;
    if (!key || !src || !dst) return false;
    if (mode != BCR_AES_ECB && !iv) return false;
    BCRYPT_ALG_HANDLE alg = BCRYPT_AES_ECB_ALG_HANDLE;
    u32 cfb_block = 0;
    if (mode == BCR_AES_CBC) alg = BCRYPT_AES_CBC_ALG_HANDLE;
    else if (mode == BCR_AES_CFB8) { alg = BCRYPT_AES_CFB_ALG_HANDLE; cfb_block = 1; }
    else if (mode > BCR_AES_CTR) return false;
    if ((mode == BCR_AES_ECB || mode == BCR_AES_CBC) && (n & 15)) return false;
    BCRYPT_KEY_HANDLE k = bcr_aes_key(alg, key, key_len, cfb_block);
    if (!k) return false;
    bool ok;
    switch (mode) {
        case BCR_AES_ECB: ok = bcr_native(k, enc, false, iv, src, n, dst, BCR_CHUNK); break;
        case BCR_AES_CBC:
        case BCR_AES_CFB8: ok = bcr_native(k, enc, true, iv, src, n, dst, BCR_CHUNK); break;
        case BCR_AES_CFB128: ok = enc ? bcr_cfb128_enc(k, iv, src, n, dst) : bcr_cfb128_dec(k, iv, src, n, dst); break;
        default: ok = bcr_ctr(k, iv, src, n, dst); break;
    }
    BCryptDestroyKey(k);
    return ok;
}

bool bcr_aes_decrypt(u8 mode, const u8* key, u32 key_len, const u8* iv, const u8* src, u64 n, u8* dst) {
    return bcr_aes(mode, false, key, key_len, iv, src, n, dst);
}

bool bcr_aes_encrypt(u8 mode, const u8* key, u32 key_len, const u8* iv, const u8* src, u64 n, u8* dst) {
    return bcr_aes(mode, true, key, key_len, iv, src, n, dst);
}

u64 bcr_pkcs7_unpad(const u8* p, u64 n) {
    if (!p || !n) return ~0ull;
    const u8 k = p[n - 1];
    if (k < 1 || k > 16 || k > n) return ~0ull;
    for (u64 i = n - k; i < n; ++i)
        if (p[i] != k) return ~0ull;
    return n - k;
}
