// BCrypt wrappers (core/bcrypt_util.*): FIPS 180 / RFC 1321 digests, RFC 2104 / 4231 HMAC, NIST SP 800-38A AES
// vectors for every mode (ECB, CBC, CFB8, CFB128, CTR), partial blocks, in-place use and the PyInstaller 4.x-5.x
// layout (16-byte IV + AES-128-CTR, key zero-filled on the left to 16 characters).
#include "test.h"
#include "core/bcrypt_util.h"
#include <stdlib.h>
#include <string.h>

namespace {

u32 unhex(const char* s, u8* out) {
    u32 n = 0;
    auto val = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
    for (; s[0] && s[1]; s += 2) out[n++] = (u8)(val(s[0]) << 4 | val(s[1]));
    return n;
}

bool digest_is(u8 alg, const char* text, u64 len, const char* want) {
    u8 d[BCR_MAX_DIGEST];
    char hex[2 * BCR_MAX_DIGEST + 1];
    if (!bcr_hash(alg, text, len, d)) return false;
    bcr_hex(d, bcr_hash_size(alg), hex);
    return !strcmp(hex, want);
}

// NIST SP 800-38A, appendix F: AES-128 key, four plaintext blocks.
const char* const SP_KEY128 = "2b7e151628aed2a6abf7158809cf4f3c";
const char* const SP_PLAIN = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                             "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
const char* const SP_IV = "000102030405060708090a0b0c0d0e0f";

struct AesVec {
    u8 mode;
    const char* key;
    const char* iv;
    const char* plain;
    const char* cipher;
};

const AesVec AES_VECS[] = {
    { BCR_AES_ECB, SP_KEY128, SP_IV, SP_PLAIN,
      "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
      "43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4" },
    { BCR_AES_CBC, SP_KEY128, SP_IV, SP_PLAIN,
      "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
      "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7" },
    { BCR_AES_CFB128, SP_KEY128, SP_IV, SP_PLAIN,
      "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"
      "26751f67a3cbb140b1808cf187a4f4dfc04b05357c5d1c0eeac4c66f9ff7f2e6" },
    { BCR_AES_CFB8, SP_KEY128, SP_IV, "6bc1bee22e409f96e93d7e117393172aae2d", "3b79424c9c0dd436bace9e0ed4586a4f32b9" },
    { BCR_AES_CTR, SP_KEY128, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", SP_PLAIN,
      "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
      "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee" },
    { BCR_AES_ECB, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", SP_IV, SP_PLAIN,
      "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870"
      "b6ed21b99ca6f4f9f153e7b1beafed1d23304b7a39f9f3ff067d8d8f9e24ecc7" },
};

}  // namespace

TEST(test_bcrypt_hash, "bcrypt digests") {
    CHECK(digest_is(BCR_MD5, "abc", 3, "900150983cd24fb0d6963f7d28e17f72"));
    CHECK(digest_is(BCR_SHA1, "abc", 3, "a9993e364706816aba3e25717850c26c9cd0d89d"));
    CHECK(digest_is(BCR_SHA256, "abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK(digest_is(BCR_SHA384, "abc", 3,
                    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"));
    CHECK(digest_is(BCR_SHA512, "abc", 3,
                    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd"
                    "454d4423643ce80e2a9ac94fa54ca49f"));
    CHECK(digest_is(BCR_SHA1, "", 0, "da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    CHECK(digest_is(BCR_MD5, "", 0, "d41d8cd98f00b204e9800998ecf8427e"));

    // Incremental: a million 'a' in uneven pieces.
    u8* a = (u8*)malloc(1000000);
    memset(a, 'a', 1000000);
    BcrHash h;
    CHECK(bcr_hash_begin(&h, BCR_SHA256));
    u64 off = 0;
    for (u64 step = 1; off < 1000000; step = step * 3 + 1) {
        const u64 k = step < 1000000 - off ? step : 1000000 - off;
        CHECK(bcr_hash_update(&h, a + off, k));
        off += k;
    }
    u8 d[BCR_MAX_DIGEST];
    char hex[2 * BCR_MAX_DIGEST + 1];
    CHECK(bcr_hash_end(&h, d));
    bcr_hex(d, 32, hex);
    CHECK(!strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    free(a);

    const char* msg = "what do ya want for nothing?";
    CHECK(bcr_hmac(BCR_SHA256, "Jefe", 4, msg, strlen(msg), d));
    bcr_hex(d, 32, hex);
    CHECK(!strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    CHECK(bcr_hmac(BCR_MD5, "Jefe", 4, msg, strlen(msg), d));
    bcr_hex(d, 16, hex);
    CHECK(!strcmp(hex, "750c783e6ab0b503eaa86e310a5db738"));
    CHECK(!bcr_hash(200, "x", 1, d));
    CHECK(bcr_hash_size(200) == 0);
}

TEST(test_bcrypt_aes, "bcrypt AES modes") {
    for (u32 i = 0; i < ARRAY_COUNT(AES_VECS); ++i) {
        const AesVec& v = AES_VECS[i];
        u8 key[32], iv[16], plain[64], cipher[64], out[64];
        const u32 kl = unhex(v.key, key);
        unhex(v.iv, iv);
        const u32 n = unhex(v.plain, plain);
        CHECK(unhex(v.cipher, cipher) == n);
        CHECKF(bcr_aes_encrypt(v.mode, key, kl, iv, plain, n, out) && !memcmp(out, cipher, n), "AES vector %u encrypt", i);
        CHECKF(bcr_aes_decrypt(v.mode, key, kl, iv, cipher, n, out) && !memcmp(out, plain, n), "AES vector %u decrypt", i);
        memcpy(out, cipher, n);         // in place
        CHECKF(bcr_aes_decrypt(v.mode, key, kl, iv, out, n, out) && !memcmp(out, plain, n), "AES vector %u in place", i);
        // Stream modes: a partial last block is the prefix of the full result.
        if (v.mode == BCR_AES_CTR || v.mode == BCR_AES_CFB128 || v.mode == BCR_AES_CFB8) {
            CHECKF(bcr_aes_decrypt(v.mode, key, kl, iv, cipher, n - 5, out) && !memcmp(out, plain, n - 5),
                   "AES vector %u partial", i);
        }
    }
    u8 key[16] = {}, iv[16] = {}, buf[32] = {};
    CHECK(!bcr_aes_decrypt(BCR_AES_CBC, key, 16, iv, buf, 17, buf));      // CBC needs whole blocks
    CHECK(!bcr_aes_decrypt(BCR_AES_CTR, key, 15, iv, buf, 16, buf));      // bad key size

    // Long CTR / CFB128 round trips across the 64 KiB keystream chunks, counter carry across bytes.
    const u32 big = 200000 + 7;
    u8* p = (u8*)malloc(big);
    u8* c = (u8*)malloc(big);
    u8* q = (u8*)malloc(big);
    for (u32 i = 0; i < big; ++i) p[i] = (u8)(i * 7 + (i >> 9));
    u8 ctr[16];
    memset(ctr, 0xFF, 16);
    ctr[0] = 0x12;
    static const u8 STREAM_MODES[] = { BCR_AES_CTR, BCR_AES_CFB128, BCR_AES_CFB8 };
    for (u8 mode : STREAM_MODES) {
        CHECK(bcr_aes_encrypt(mode, key, 16, ctr, p, big, c));
        CHECK(bcr_aes_decrypt(mode, key, 16, ctr, c, big, q) && !memcmp(p, q, big));
        // Chunk-independent: decrypting the second half with the right state gives the same bytes (CTR only).
        if (mode == BCR_AES_CTR) {
            u8 ctr2[16];
            memcpy(ctr2, ctr, 16);
            const u32 skip_blocks = 70000 / 16;
            for (u32 b = 0; b < skip_blocks; ++b)
                for (int i = 15; i >= 0 && ++ctr2[i] == 0; --i) {}
            CHECK(bcr_aes_decrypt(mode, key, 16, ctr2, c + skip_blocks * 16, big - skip_blocks * 16, q) &&
                  !memcmp(q, p + skip_blocks * 16, big - skip_blocks * 16));
        }
    }
    free(p);
    free(c);
    free(q);

    // PyInstaller 4.x-5.x PYZ entry: iv (16 bytes) + AES-128-CTR(zlib(marshal)); key = "secret".zfill(16).
    const char* user_key = "secret";
    u8 k16[16];
    memset(k16, '0', 16);
    memcpy(k16 + 16 - strlen(user_key), user_key, strlen(user_key));
    u8 entry[16 + 11];
    memcpy(entry, "0123456789abcdef", 16);
    CHECK(bcr_aes_encrypt(BCR_AES_CTR, k16, 16, entry, (const u8*)"hello world", 11, entry + 16));
    u8 dec[11];
    CHECK(bcr_aes_decrypt(BCR_AES_CTR, k16, 16, entry, entry + 16, 11, dec) && !memcmp(dec, "hello world", 11));

    const u8 pad_ok[] = { 'a', 'b', 3, 3, 3 };
    const u8 pad_bad[] = { 'a', 'b', 3, 2, 3 };
    CHECK(bcr_pkcs7_unpad(pad_ok, sizeof(pad_ok)) == 2);
    CHECK(bcr_pkcs7_unpad(pad_bad, sizeof(pad_bad)) == ~0ull);
}
