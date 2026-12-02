#pragma once
// APK signatures (docs/MANAGED.md §3.3): the APK Signing Block before the zip central directory (v2, v3, v3.1 signers
// and the other blocks listed by id), APK Signature Scheme v4 (.idsig next to the apk) and JAR (v1) signatures
// (META-INF/*.RSA / *.DSA / *.EC PKCS#7). Listing only: signer certificates (subject, digests, key) and the declared
// digests; nothing is verified. X.509 / PKCS#7 are read with a minimal bounded DER walker.
#include "core/types.h"

struct ContainerList;
struct Arena;

struct ApkCert {
    char subject[256];          // "CN=Peregrine Fixture, O=Peregrine Tests, C=US" (RDNs in reverse encoding order, like Java)
    char issuer[256];
    char serial[80];            // hex
    char not_before[24], not_after[24];     // "2026-12-01 10:00:00"
    char key_alg[16];           // "RSA", "EC", "DSA", or the OID
    u32 key_bits;
    char sha256[65], sha1[41], md5[33];     // of the certificate DER
    char key_sha256[65];        // of the SubjectPublicKeyInfo DER
};

enum ApkScheme : u8 { APK_V1 = 1, APK_V2 = 2, APK_V3 = 3, APK_V31 = 31, APK_V4 = 4 };

struct ApkSigner {
    u8 scheme;                  // ApkScheme
    u32 min_sdk, max_sdk;       // v3 / v3.1 (0 for others)
    char algs[96];              // signature algorithms of its digests ("RSASSA-PKCS1-v1_5 SHA2-256, ...")
    bool have_cert;
    ApkCert cert;
    char source[96];            // v1: the signature file (META-INF/CERT.RSA)
};

struct ApkBlockId {
    u32 id;
    u32 size;
};

struct ApkSigInfo {
    bool has_block;             // an APK Signing Block is present
    u64 block_off, block_size;
    ApkBlockId blocks[32]; u32 block_count;
    ApkSigner signers[16]; u32 signer_count;
    char warnings[256];
};

// APK Signing Block of a zip (the whole apk bytes) + v1 signature files of its listing (may be null).
bool apk_sig_parse(const u8* apk, u64 n, const ContainerList* zip, Arena* arena, ApkSigInfo* out);
// APK Signature Scheme v4 file (.idsig): appends its signer to `out`. False when it is not one.
bool apk_v4_parse(const u8* d, u64 n, ApkSigInfo* out);
// Parses one DER X.509 certificate.
bool apk_cert_parse(const u8* der, u64 n, ApkCert* out);
const char* apk_block_name(u32 id);         // "APK Signature Scheme v2", "verity padding" ... or null
const char* apk_sig_alg_name(u32 id);       // "RSASSA-PKCS1-v1_5 SHA2-256" ... or null
