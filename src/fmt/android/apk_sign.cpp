// APK signatures (apk_sign.h): APK Signing Block (source.android.com "APK Signature Scheme v2 / v3 / v4"), JAR
// signature PKCS#7 blocks, X.509 certificates (RFC 5280) through a bounded DER walker. Listing only, no verification.
#include "fmt/android/apk_sign.h"
#include "fmt/container.h"
#include "core/bcrypt_util.h"
#include <stdio.h>
#include <string.h>

namespace {

u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }

void warn(ApkSigInfo* s, const char* what) {
    const size_t used = strlen(s->warnings);
    if (used + 4 < sizeof(s->warnings)) snprintf(s->warnings + used, sizeof(s->warnings) - used, "%s%s", used ? "; " : "", what);
}

// ---- DER ----

struct Der {
    const u8* p;
    u64 n;
    u64 pos;
    bool bad;
};

// Next TLV: tag, contents [*body, *len); advances past it. Supports BER indefinite length (0x80) on constructed tags.
bool der_next_d(Der* d, u8* tag, const u8** body, u64* len, u32 depth) {
    if (d->bad || depth > 32 || d->pos + 2 > d->n) { d->bad = true; return false; }
    *tag = d->p[d->pos++];
    u64 l = d->p[d->pos++];
    if (l == 0x80) {
        if (!(*tag & 0x20)) { d->bad = true; return false; }    // indefinite length only valid for constructed tags
        const u64 start = d->pos;
        for (u32 guard = 0; guard < 1024; ++guard) {
            if (d->pos + 2 <= d->n && d->p[d->pos] == 0 && d->p[d->pos + 1] == 0) {
                *body = d->p + start;
                *len = d->pos - start;
                d->pos += 2;
                return true;
            }
            u8 ct;
            const u8* cb;
            u64 cl;
            if (!der_next_d(d, &ct, &cb, &cl, depth + 1)) return false;
        }
        d->bad = true;
        return false;
    }
    if (l & 0x80) {
        const u32 k = (u32)(l & 0x7F);
        if (!k || k > 4 || d->pos + k > d->n) { d->bad = true; return false; }
        l = 0;
        for (u32 i = 0; i < k; ++i) l = l << 8 | d->p[d->pos++];
    }
    if (l > d->n - d->pos) { d->bad = true; return false; }
    *body = d->p + d->pos;
    *len = l;
    d->pos += l;
    return true;
}
bool der_next(Der* d, u8* tag, const u8** body, u64* len) { return der_next_d(d, tag, body, len, 0); }
Der der_in(const u8* p, u64 n) { return Der{ p, n, 0, false }; }

// Dotted OID text.
void oid_text(const u8* p, u64 n, char* out, u32 cap) {
    u32 k = 0;
    out[0] = 0;
    u64 v = 0;
    bool first = true;
    for (u64 i = 0; i < n && k + 24 < cap; ++i) {
        v = v << 7 | (p[i] & 0x7F);
        if (p[i] & 0x80) continue;
        if (first) {
            const u64 a = v < 40 ? 0 : v < 80 ? 1 : 2;
            k += (u32)snprintf(out + k, cap - k, "%llu.%llu", (unsigned long long)a, (unsigned long long)(v - a * 40));
            first = false;
        } else {
            k += (u32)snprintf(out + k, cap - k, ".%llu", (unsigned long long)v);
        }
        v = 0;
    }
}

// X.500 Name -> "CN=a, O=b, C=US" (RDNs printed last to first, like java.security X500Principal).
void name_text(const u8* p, u64 n, char* out, u32 cap) {
    struct Rdn { const char* key; char val[128]; char oid[48]; };
    Rdn rdns[16];
    u32 count = 0;
    Der seq = der_in(p, n);
    u8 tag;
    const u8* b;
    u64 l;
    while (count < 16 && der_next(&seq, &tag, &b, &l)) {         // SET
        Der set = der_in(b, l);
        u8 t2;
        const u8* b2;
        u64 l2;
        while (count < 16 && der_next(&set, &t2, &b2, &l2)) {    // SEQUENCE { oid, value }
            Der av = der_in(b2, l2);
            u8 to, tv;
            const u8 *bo, *bv;
            u64 lo, lv;
            if (!der_next(&av, &to, &bo, &lo) || !der_next(&av, &tv, &bv, &lv) || to != 0x06) continue;
            Rdn& r = rdns[count++];
            oid_text(bo, lo, r.oid, sizeof(r.oid));
            static const struct { const char* oid; const char* key; } keys[] = {
                { "2.5.4.3", "CN" }, { "2.5.4.6", "C" }, { "2.5.4.7", "L" }, { "2.5.4.8", "ST" }, { "2.5.4.10", "O" },
                { "2.5.4.11", "OU" }, { "2.5.4.9", "STREET" }, { "0.9.2342.19200300.100.1.25", "DC" },
                { "0.9.2342.19200300.100.1.1", "UID" }, { "1.2.840.113549.1.9.1", "EMAILADDRESS" }, { "2.5.4.5", "SERIALNUMBER" },
            };
            r.key = r.oid;
            for (const auto& k : keys)
                if (!strcmp(k.oid, r.oid)) r.key = k.key;
            u32 m = 0;
            if (tv == 0x1E) {                                    // BMPString: UTF-16BE (ASCII kept)
                for (u64 i = 0; i + 1 < lv && m + 1 < sizeof(r.val); i += 2) r.val[m++] = bv[i] ? '?' : (char)bv[i + 1];
            } else {
                for (u64 i = 0; i < lv && m + 1 < sizeof(r.val); ++i) r.val[m++] = (char)bv[i];
            }
            r.val[m] = 0;
        }
    }
    u32 k = 0;
    out[0] = 0;
    for (u32 i = count; i-- > 0 && k + 4 < cap;) {
        const int w = snprintf(out + k, cap - k, "%s%s=%s", k ? ", " : "", rdns[i].key, rdns[i].val);
        if (w < 0) break;
        k = (u32)w < cap - k ? k + (u32)w : cap - 1;
    }
}

void time_text(u8 tag, const u8* p, u64 n, char* out, u32 cap) {
    char t[24] = {};
    memcpy(t, p, n < 20 ? n : 20);
    if (tag == 0x17 && n >= 12)                                  // UTCTime YYMMDDHHMMSSZ
        snprintf(out, cap, "%s%.2s-%.2s-%.2s %.2s:%.2s:%.2s", t[0] >= '5' ? "19" : "20", t, t + 2, t + 4, t + 6, t + 8, t + 10);
    else if (tag == 0x18 && n >= 14)                             // GeneralizedTime YYYYMMDDHHMMSSZ
        snprintf(out, cap, "%.4s-%.2s-%.2s %.2s:%.2s:%.2s", t, t + 4, t + 6, t + 8, t + 10, t + 12);
    else
        snprintf(out, cap, "?");
}

void hex_digest(u8 alg, const u8* p, u64 n, char* out) {
    u8 d[BCR_MAX_DIGEST];
    out[0] = 0;
    if (bcr_hash(alg, p, n, d)) bcr_hex(d, bcr_hash_size(alg), out);
}

// Length-prefixed (u32) sequence reader of the signing block.
struct Lp {
    const u8* p;
    u64 n, pos;
    bool bad;
    bool next(const u8** b, u32* len) {
        if (bad || pos + 4 > n) { bad = true; return false; }
        const u32 l = rd32(p + pos);
        if (l > n - pos - 4) { bad = true; return false; }
        *b = p + pos + 4;
        *len = l;
        pos += 4 + (u64)l;
        return true;
    }
    u32 u32v() {
        if (bad || pos + 4 > n) { bad = true; return 0; }
        const u32 v = rd32(p + pos);
        pos += 4;
        return v;
    }
};
Lp lp_in(const u8* p, u64 n) { return Lp{ p, n, 0, false }; }

void add_alg(ApkSigner* s, u32 alg) {
    const char* nm = apk_sig_alg_name(alg);
    char t[32];
    if (!nm) { snprintf(t, sizeof(t), "0x%04x", alg); nm = t; }
    if (strstr(s->algs, nm)) return;
    const size_t used = strlen(s->algs);
    snprintf(s->algs + used, sizeof(s->algs) - used, "%s%s", used ? ", " : "", nm);
}

// v2 / v3 signer: signed data (digests, certificates, [v3: sdk range], attributes), ...
void read_signer(ApkSigInfo* out, const u8* p, u32 n, u8 scheme) {
    if (out->signer_count >= 16) return;
    ApkSigner* s = &out->signers[out->signer_count];
    *s = {};
    s->scheme = scheme;
    Lp signer = lp_in(p, n);
    const u8* sd;
    u32 sdn;
    if (!signer.next(&sd, &sdn)) { warn(out, "malformed signer"); return; }
    Lp data = lp_in(sd, sdn);
    const u8* digests;
    u32 dn;
    const u8* certs;
    u32 cn;
    if (!data.next(&digests, &dn) || !data.next(&certs, &cn)) { warn(out, "malformed signed data"); return; }
    Lp dl = lp_in(digests, dn);
    const u8* item;
    u32 il;
    for (u32 g = 0; g < 16 && dl.next(&item, &il); ++g)
        if (il >= 4) add_alg(s, rd32(item));
    Lp cl = lp_in(certs, cn);
    if (cl.next(&item, &il)) s->have_cert = apk_cert_parse(item, il, &s->cert);
    if (scheme == APK_V3 || scheme == APK_V31) {
        s->min_sdk = data.u32v();
        s->max_sdk = data.u32v();
    }
    ++out->signer_count;
}

}  // namespace

const char* apk_block_name(u32 id) {
    switch (id) {
        case 0x7109871A: return "APK Signature Scheme v2";
        case 0xF05368C0: return "APK Signature Scheme v3";
        case 0x1B93AD61: return "APK Signature Scheme v3.1";
        case 0x42726577: return "verity padding";
        case 0x6DFF800D: return "source stamp v2";
        case 0x2B09189E: return "source stamp v1";
        case 0x504B4453: return "dependency info";
        case 0x2146444E: return "Google Play frosting";
        case 0x71777777: return "Walle channel";
        default: return nullptr;
    }
}

const char* apk_sig_alg_name(u32 id) {
    switch (id) {
        case 0x0101: return "RSASSA-PSS SHA2-256";
        case 0x0102: return "RSASSA-PSS SHA2-512";
        case 0x0103: return "RSASSA-PKCS1-v1_5 SHA2-256";
        case 0x0104: return "RSASSA-PKCS1-v1_5 SHA2-512";
        case 0x0201: return "ECDSA SHA2-256";
        case 0x0202: return "ECDSA SHA2-512";
        case 0x0301: return "DSA SHA2-256";
        case 0x0421: return "RSASSA-PKCS1-v1_5 SHA2-256 (verity)";
        case 0x0423: return "ECDSA SHA2-256 (verity)";
        case 0x0425: return "DSA SHA2-256 (verity)";
        default: return nullptr;
    }
}

bool apk_cert_parse(const u8* der, u64 n, ApkCert* out) {
    *out = {};
    Der top = der_in(der, n);
    u8 tag;
    const u8* cert;
    u64 cl;
    if (!der_next(&top, &tag, &cert, &cl) || tag != 0x30) return false;
    const u64 cert_len = top.pos;                               // whole Certificate TLV
    hex_digest(BCR_SHA256, der, cert_len, out->sha256);
    hex_digest(BCR_SHA1, der, cert_len, out->sha1);
    hex_digest(BCR_MD5, der, cert_len, out->md5);
    Der c = der_in(cert, cl);
    const u8* tbs;
    u64 tl;
    if (!der_next(&c, &tag, &tbs, &tl) || tag != 0x30) return false;
    Der t = der_in(tbs, tl);
    const u8* b;
    u64 l;
    if (!der_next(&t, &tag, &b, &l)) return false;
    if (tag == 0xA0 && !der_next(&t, &tag, &b, &l)) return false;  // [0] version, then serial
    if (tag == 0x02) {
        u32 k = 0;
        for (u64 i = 0; i < l && k + 3 < sizeof(out->serial); ++i) k += (u32)snprintf(out->serial + k, sizeof(out->serial) - k, "%02x", b[i]);
    }
    if (!der_next(&t, &tag, &b, &l)) return false;              // signature algorithm
    if (!der_next(&t, &tag, &b, &l)) return false;              // issuer
    name_text(b, l, out->issuer, sizeof(out->issuer));
    if (!der_next(&t, &tag, &b, &l)) return false;              // validity
    Der v = der_in(b, l);
    const u8* tb;
    u64 tl2;
    u8 tt;
    if (der_next(&v, &tt, &tb, &tl2)) time_text(tt, tb, tl2, out->not_before, sizeof(out->not_before));
    if (der_next(&v, &tt, &tb, &tl2)) time_text(tt, tb, tl2, out->not_after, sizeof(out->not_after));
    if (!der_next(&t, &tag, &b, &l)) return false;              // subject
    name_text(b, l, out->subject, sizeof(out->subject));
    const u64 spki_at = t.pos;
    if (!der_next(&t, &tag, &b, &l) || tag != 0x30) return true;    // subjectPublicKeyInfo
    hex_digest(BCR_SHA256, tbs + spki_at, t.pos - spki_at, out->key_sha256);
    Der spki = der_in(b, l);
    const u8* alg;
    u64 al;
    if (!der_next(&spki, &tag, &alg, &al)) return true;
    Der a = der_in(alg, al);
    const u8* oid;
    u64 ol;
    char oids[64] = "", param[64] = "";
    if (der_next(&a, &tag, &oid, &ol) && tag == 0x06) oid_text(oid, ol, oids, sizeof(oids));
    const u8* pb;
    u64 pl;
    if (der_next(&a, &tag, &pb, &pl) && tag == 0x06) oid_text(pb, pl, param, sizeof(param));
    const u8* bits;
    u64 bl;
    if (!strcmp(oids, "1.2.840.113549.1.1.1")) {
        snprintf(out->key_alg, sizeof(out->key_alg), "RSA");
        if (der_next(&spki, &tag, &bits, &bl) && tag == 0x03 && bl > 1) {
            Der k = der_in(bits + 1, bl - 1);
            const u8* seq;
            u64 sl;
            if (der_next(&k, &tag, &seq, &sl)) {
                Der m = der_in(seq, sl);
                const u8* mod;
                u64 ml;
                if (der_next(&m, &tag, &mod, &ml) && tag == 0x02) {
                    while (ml && !mod[0]) { ++mod; --ml; }
                    u32 top_bits = 0;
                    for (u8 x = ml ? mod[0] : 0; x; x >>= 1) ++top_bits;
                    out->key_bits = ml ? (u32)(ml - 1) * 8 + top_bits : 0;
                }
            }
        }
    } else if (!strcmp(oids, "1.2.840.10045.2.1")) {
        snprintf(out->key_alg, sizeof(out->key_alg), "EC");
        out->key_bits = !strcmp(param, "1.2.840.10045.3.1.7") ? 256 : !strcmp(param, "1.3.132.0.34") ? 384 :
                        !strcmp(param, "1.3.132.0.35") ? 521 : 0;
    } else if (!strcmp(oids, "1.2.840.10040.4.1")) {
        snprintf(out->key_alg, sizeof(out->key_alg), "DSA");
    } else {
        snprintf(out->key_alg, sizeof(out->key_alg), "%.15s", oids);
    }
    return true;
}

bool apk_sig_parse(const u8* apk, u64 n, const ContainerList* zip, Arena* arena, ApkSigInfo* out) {
    *out = {};
    // End of central directory -> central directory offset -> the 24 bytes before it (incl. ZIP64).
    u64 eocd = n;
    const u64 lowest = n > 65557 ? n - 65557 : 0;
    for (u64 p = n >= 22 ? n - 22 + 1 : 0; p-- > lowest;) {
        if (apk[p] == 'P' && apk[p + 1] == 'K' && apk[p + 2] == 5 && apk[p + 3] == 6 &&
            p + 22 + rd16(apk + p + 20) == n) {
            eocd = p;
            break;
        }
    }
    if (eocd != n) {
        u64 cd = rd32(apk + eocd + 16);
        if (cd == 0xFFFFFFFFu && eocd >= 20 && rd32(apk + eocd - 20) == 0x07064B50u) {
            const u64 z64 = rd64(apk + eocd - 12);
            if (z64 + 56 <= eocd - 20 && rd32(apk + z64) == 0x06064B50u) cd = rd64(apk + z64 + 48);
        }
        if (cd >= 32 && cd <= eocd && !memcmp(apk + cd - 16, "APK Sig Block 42", 16)) {
            const u64 size = rd64(apk + cd - 24);
            if (size >= 24 && size <= cd - 8 && rd64(apk + cd - size - 8) == size) {
                out->has_block = true;
                out->block_off = cd - size - 8;
                out->block_size = size + 8;
                u64 pos = out->block_off + 8;
                const u64 end = cd - 24;
                for (u32 guard = 0; pos + 12 <= end && guard < 256; ++guard) {
                    const u64 len = rd64(apk + pos);
                    if (len < 4 || len > end - pos - 8) { warn(out, "malformed signing block pair"); break; }
                    const u32 id = rd32(apk + pos + 8);
                    const u8* v = apk + pos + 12;
                    const u32 vl = (u32)(len - 4);
                    if (out->block_count < 32) out->blocks[out->block_count++] = ApkBlockId{ id, vl };
                    const u8 scheme = id == 0x7109871A ? APK_V2 : id == 0xF05368C0 ? APK_V3 : id == 0x1B93AD61 ? APK_V31 : 0;
                    if (scheme) {
                        Lp all = lp_in(v, vl);
                        const u8* signers;
                        u32 sn;
                        if (all.next(&signers, &sn)) {
                            Lp each = lp_in(signers, sn);
                            const u8* s;
                            u32 sl;
                            for (u32 g = 0; g < 16 && each.next(&s, &sl); ++g) read_signer(out, s, sl, scheme);
                        }
                    }
                    pos += 8 + len;
                }
            } else {
                warn(out, "signing block size mismatch");
            }
        }
    }
    // v1: PKCS#7 signature files in META-INF.
    for (u32 i = 0; zip && i < zip->count && out->signer_count < 16; ++i) {
        const char* p = zip->entries[i].path;
        if (!p || strncmp(p, "META-INF/", 9) || strchr(p + 9, '/')) continue;
        const size_t pl = strlen(p);
        if (pl < 4 || (_stricmp(p + pl - 4, ".RSA") && _stricmp(p + pl - 4, ".DSA") && _stricmp(p + pl - 3, ".EC"))) continue;
        const u8* d;
        u64 dn;
        char err[96];
        if (!container_extract(zip, i, arena, 1 << 20, &d, &dn, err, sizeof(err))) continue;
        ApkSigner* s = &out->signers[out->signer_count];
        *s = {};
        s->scheme = APK_V1;
        snprintf(s->source, sizeof(s->source), "%s", p);
        // ContentInfo { oid, [0] SignedData { version, digestAlgs, contentInfo, [0] certificates ... } }
        Der ci = der_in(d, dn);
        u8 tag;
        const u8* b;
        u64 l;
        if (der_next(&ci, &tag, &b, &l) && tag == 0x30) {
            Der c2 = der_in(b, l);
            const u8* x;
            u64 xl;
            if (der_next(&c2, &tag, &x, &xl) && der_next(&c2, &tag, &x, &xl) && tag == 0xA0) {
                Der e = der_in(x, xl);
                const u8* sd;
                u64 sl;
                if (der_next(&e, &tag, &sd, &sl) && tag == 0x30) {
                    Der s2 = der_in(sd, sl);
                    for (u32 k = 0; k < 6 && der_next(&s2, &tag, &x, &xl); ++k)
                        if (tag == 0xA0) {                       // certificates: the first one
                            s->have_cert = apk_cert_parse(x, xl, &s->cert);
                            break;
                        }
                }
            }
        }
        if (!s->have_cert) warn(out, "v1 signature file without a readable certificate");
        ++out->signer_count;
    }
    return out->has_block || out->signer_count > 0;
}

bool apk_v4_parse(const u8* d, u64 n, ApkSigInfo* out) {
    if (n < 8 || out->signer_count >= 16) return false;
    const u32 version = rd32(d);
    if (version < 2 || version > 3) return false;
    Lp top = lp_in(d + 4, n - 4);
    const u8* hashing;
    u32 hl;
    const u8* signing;
    u32 sl;
    if (!top.next(&hashing, &hl) || !top.next(&signing, &sl)) return false;
    Lp s = lp_in(signing, sl);
    const u8* digest;
    u32 dl;
    const u8* cert;
    u32 cl;
    if (!s.next(&digest, &dl) || !s.next(&cert, &cl)) return false;
    ApkSigner* sg = &out->signers[out->signer_count];
    *sg = {};
    sg->scheme = APK_V4;
    sg->have_cert = apk_cert_parse(cert, cl, &sg->cert);
    const u8* skip;
    u32 kl;
    if (s.next(&skip, &kl) && s.next(&skip, &kl)) add_alg(sg, s.u32v());    // additional data, public key, algorithm
    ++out->signer_count;
    return true;
}
