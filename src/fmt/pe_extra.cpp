// PE extras (fmt/pe_extra.h): headers are re-read from the file, directories from the laid-out image. All offsets and
// sizes are untrusted: every read is bounds-checked, trees are walked with depth and count limits.
#include "fmt/pe_extra.h"
#include "core/arena.h"
#include "core/vec.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static u32 rol32(u32 v, u32 n) { n &= 31; return n ? (v << n) | (v >> (32 - n)) : v; }

static constexpr u32 MAX_RES_LEAVES = 1u << 16;
static constexpr u32 MAX_RES_VISITS = 1u << 20;
// String-table entries + icon entries + dialog controls of all leaves together (a hostile tree repeats one large leaf
// 64K times: tens of GiB of rows without this).
static constexpr u32 MAX_RES_ITEMS = 1u << 18;
static constexpr u64 MAX_DLG_CHARS = 4096;
static constexpr u64 MAX_RES_SCAN = 64 * MiB;
static constexpr u64 MAX_ICO_SIZE = 64 * MiB;

static void xwarn(PeExtra* x, const char* fmt, ...) {
    const size_t len = strlen(x->warnings);
    if (len + 4 >= sizeof(x->warnings)) return;
    char* p = x->warnings + len;
    size_t cap = sizeof(x->warnings) - len;
    if (len) { memcpy(p, "; ", 2); p += 2; cap -= 2; }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(p, cap, fmt, ap);
    va_end(ap);
}

const char* pe_res_type_name(u32 id) {
    static const char* const names[] = { nullptr, "CURSOR", "BITMAP", "ICON", "MENU", "DIALOG", "STRING", "FONTDIR",
                                         "FONT", "ACCELERATOR", "RCDATA", "MESSAGETABLE", "GROUP_CURSOR", nullptr,
                                         "GROUP_ICON", nullptr, "VERSION", "DLGINCLUDE", nullptr, "PLUGPLAY", "VXD",
                                         "ANICURSOR", "ANIICON", "HTML", "MANIFEST" };
    return id < ARRAY_COUNT(names) ? names[id] : nullptr;
}

// Visual Studio product ids of Rich header comp ids (0x0000 .. 0x010E; VS2015 and later all use the Utc1900 /
// Linker1400 rows and differ only in the build number).
static const char* const RICH_PRODUCTS[] = {
    "Unknown", "Import0", "Linker510", "Cvtomf510", "Linker600", "Cvtomf600", "Cvtres500", "Utc11_Basic", "Utc11_C",
    "Utc12_Basic", "Utc12_C", "Utc12_CPP", "AliasObj60", "VisualBasic60", "Masm613", "Masm710", "Linker511",
    "Cvtomf511", "Masm614", "Linker512", "Cvtomf512", "Utc12_C_Std", "Utc12_CPP_Std", "Utc12_C_Book",
    "Utc12_CPP_Book", "Implib700", "Cvtomf700", "Utc13_Basic", "Utc13_C", "Utc13_CPP", "Linker610", "Cvtomf610",
    "Linker601", "Cvtomf601", "Utc12_1_Basic", "Utc12_1_C", "Utc12_1_CPP", "Linker620", "Cvtomf620", "AliasObj70",
    "Linker621", "Cvtomf621", "Masm615", "Utc13_LTCG_C", "Utc13_LTCG_CPP", "Masm620", "ILAsm100", "Utc12_2_Basic",
    "Utc12_2_C", "Utc12_2_CPP", "Utc12_2_C_Std", "Utc12_2_CPP_Std", "Utc12_2_C_Book", "Utc12_2_CPP_Book", "Implib622",
    "Cvtomf622", "Cvtres501", "Utc13_C_Std", "Utc13_CPP_Std", "Cvtpgd1300", "Linker622", "Linker700", "Export622",
    "Export700", "Masm700", "Utc13_POGO_I_C", "Utc13_POGO_I_CPP", "Utc13_POGO_O_C", "Utc13_POGO_O_CPP", "Cvtres700",
    "Cvtres710p", "Linker710p", "Cvtomf710p", "Export710p", "Implib710p", "Masm710p", "Utc1310p_C", "Utc1310p_CPP",
    "Utc1310p_C_Std", "Utc1310p_CPP_Std", "Utc1310p_LTCG_C", "Utc1310p_LTCG_CPP", "Utc1310p_POGO_I_C",
    "Utc1310p_POGO_I_CPP", "Utc1310p_POGO_O_C", "Utc1310p_POGO_O_CPP", "Linker624", "Cvtomf624", "Export624",
    "Implib624", "Linker710", "Cvtomf710", "Export710", "Implib710", "Cvtres710", "Utc1310_C", "Utc1310_CPP",
    "Utc1310_C_Std", "Utc1310_CPP_Std", "Utc1310_LTCG_C", "Utc1310_LTCG_CPP", "Utc1310_POGO_I_C",
    "Utc1310_POGO_I_CPP", "Utc1310_POGO_O_C", "Utc1310_POGO_O_CPP", "AliasObj710", "AliasObj710p", "Cvtpgd1310",
    "Cvtpgd1310p", "Utc1400_C", "Utc1400_CPP", "Utc1400_C_Std", "Utc1400_CPP_Std", "Utc1400_LTCG_C",
    "Utc1400_LTCG_CPP", "Utc1400_POGO_I_C", "Utc1400_POGO_I_CPP", "Utc1400_POGO_O_C", "Utc1400_POGO_O_CPP",
    "Cvtpgd1400", "Linker800", "Cvtomf800", "Export800", "Implib800", "Cvtres800", "Masm800", "AliasObj800",
    "PhoenixPrerelease", "Utc1400_CVTCIL_C", "Utc1400_CVTCIL_CPP", "Utc1400_LTCG_MSIL", "Utc1500_C", "Utc1500_CPP",
    "Utc1500_C_Std", "Utc1500_CPP_Std", "Utc1500_CVTCIL_C", "Utc1500_CVTCIL_CPP", "Utc1500_LTCG_C",
    "Utc1500_LTCG_CPP", "Utc1500_LTCG_MSIL", "Utc1500_POGO_I_C", "Utc1500_POGO_I_CPP", "Utc1500_POGO_O_C",
    "Utc1500_POGO_O_CPP", "Cvtpgd1500", "Linker900", "Export900", "Implib900", "Cvtres900", "Masm900", "AliasObj900",
    "Resource", "AliasObj1000", "Cvtpgd1600", "Cvtres1000", "Export1000", "Implib1000", "Linker1000", "Masm1000",
    "Phx1600_C", "Phx1600_CPP", "Phx1600_CVTCIL_C", "Phx1600_CVTCIL_CPP", "Phx1600_LTCG_C", "Phx1600_LTCG_CPP",
    "Phx1600_LTCG_MSIL", "Phx1600_POGO_I_C", "Phx1600_POGO_I_CPP", "Phx1600_POGO_O_C", "Phx1600_POGO_O_CPP",
    "Utc1600_C", "Utc1600_CPP", "Utc1600_CVTCIL_C", "Utc1600_CVTCIL_CPP", "Utc1600_LTCG_C", "Utc1600_LTCG_CPP",
    "Utc1600_LTCG_MSIL", "Utc1600_POGO_I_C", "Utc1600_POGO_I_CPP", "Utc1600_POGO_O_C", "Utc1600_POGO_O_CPP",
    "AliasObj1010", "Cvtpgd1610", "Cvtres1010", "Export1010", "Implib1010", "Linker1010", "Masm1010", "Utc1610_C",
    "Utc1610_CPP", "Utc1610_CVTCIL_C", "Utc1610_CVTCIL_CPP", "Utc1610_LTCG_C", "Utc1610_LTCG_CPP",
    "Utc1610_LTCG_MSIL", "Utc1610_POGO_I_C", "Utc1610_POGO_I_CPP", "Utc1610_POGO_O_C", "Utc1610_POGO_O_CPP",
    "AliasObj1100", "Cvtpgd1700", "Cvtres1100", "Export1100", "Implib1100", "Linker1100", "Masm1100", "Utc1700_C",
    "Utc1700_CPP", "Utc1700_CVTCIL_C", "Utc1700_CVTCIL_CPP", "Utc1700_LTCG_C", "Utc1700_LTCG_CPP",
    "Utc1700_LTCG_MSIL", "Utc1700_POGO_I_C", "Utc1700_POGO_I_CPP", "Utc1700_POGO_O_C", "Utc1700_POGO_O_CPP",
    "AliasObj1200", "Cvtpgd1800", "Cvtres1200", "Export1200", "Implib1200", "Linker1200", "Masm1200", "Utc1800_C",
    "Utc1800_CPP", "Utc1800_CVTCIL_C", "Utc1800_CVTCIL_CPP", "Utc1800_LTCG_C", "Utc1800_LTCG_CPP",
    "Utc1800_LTCG_MSIL", "Utc1800_POGO_I_C", "Utc1800_POGO_I_CPP", "Utc1800_POGO_O_C", "Utc1800_POGO_O_CPP",
    "AliasObj1210", "Cvtpgd1810", "Cvtres1210", "Export1210", "Implib1210", "Linker1210", "Masm1210", "Utc1810_C",
    "Utc1810_CPP", "Utc1810_CVTCIL_C", "Utc1810_CVTCIL_CPP", "Utc1810_LTCG_C", "Utc1810_LTCG_CPP",
    "Utc1810_LTCG_MSIL", "Utc1810_POGO_I_C", "Utc1810_POGO_I_CPP", "Utc1810_POGO_O_C", "Utc1810_POGO_O_CPP",
    "AliasObj1400", "Cvtpgd1900", "Cvtres1400", "Export1400", "Implib1400", "Linker1400", "Masm1400", "Utc1900_C",
    "Utc1900_CPP", "Utc1900_CVTCIL_C", "Utc1900_CVTCIL_CPP", "Utc1900_LTCG_C", "Utc1900_LTCG_CPP",
    "Utc1900_LTCG_MSIL", "Utc1900_POGO_I_C", "Utc1900_POGO_I_CPP", "Utc1900_POGO_O_C", "Utc1900_POGO_O_CPP",
};

const char* rich_product_name(u16 id) {
    return id < ARRAY_COUNT(RICH_PRODUCTS) ? RICH_PRODUCTS[id] : nullptr;
}

// ---- headers ----

namespace {
struct PeHeaders {
    u64 nt_off;
    u32 nsec;
    u64 sec_off;
    u32 ndirs;
    u32 dir_rva[16], dir_size[16];
};
}  // namespace

static bool read_headers(const Image* img, PeHeaders* h) {
    const u8* d = img->file;
    const u64 n = img->file_size;
    if (n < 0x40 || d[0] != 'M' || d[1] != 'Z') return false;
    h->nt_off = rd32(d + 0x3C);
    if (h->nt_off > n || n - h->nt_off < 24 || memcmp(d + h->nt_off, "PE\0\0", 4)) return false;
    h->nsec = rd16(d + h->nt_off + 6);
    const u32 opt_size = rd16(d + h->nt_off + 20);
    const u64 opt = h->nt_off + 24;
    h->sec_off = opt + opt_size;
    if (opt + 2 > n) return false;
    const u16 magic = rd16(d + opt);
    if (magic != 0x10B && magic != 0x20B) return false;
    const u64 nd_off = opt + (magic == 0x20B ? 108 : 92);
    const u64 dirs = nd_off + 4;
    for (u32 i = 0; i < 16; ++i) h->dir_rva[i] = h->dir_size[i] = 0;
    if (nd_off + 4 > n || nd_off + 4 > opt + opt_size) {
        h->ndirs = 0;
        return true;
    }
    h->ndirs = rd32(d + nd_off);
    if (h->ndirs > 16) h->ndirs = 16;
    for (u32 i = 0; i < h->ndirs; ++i) {
        if (dirs + i * 8 + 8 > n || dirs + i * 8 + 8 > opt + opt_size) break;
        h->dir_rva[i] = rd32(d + dirs + i * 8);
        h->dir_size[i] = rd32(d + dirs + i * 8 + 4);
    }
    return true;
}

// ---- Rich header ----

static void parse_rich(const Image* img, const PeHeaders* h, Arena* arena, PeExtra* x) {
    const u8* d = img->file;
    const u64 end = h->nt_off < img->file_size ? h->nt_off : img->file_size;
    u64 rich = 0;
    for (u64 p = 0x40; p + 8 <= end; p += 4)
        if (!memcmp(d + p, "Rich", 4)) { rich = p; break; }
    if (!rich) return;
    const u32 key = rd32(d + rich + 4);
    u64 start = 0;
    for (u64 p = rich; p >= 0x40 + 4;) {
        p -= 4;
        if ((rd32(d + p) ^ key) == 0x536E6144) { start = p; break; }           // "DanS"
    }
    if (!start || rich < start + 16) { xwarn(x, "Rich header without DanS marker"); return; }
    x->rich_present = true;
    x->rich_key = key;
    x->rich_offset = (u32)start;
    const u32 n = (u32)((rich - start - 16) / 8);
    x->rich = arena_push_array<PeRichEntry>(arena, n ? n : 1);
    if (!x->rich) return;
    u32 csum = (u32)start;
    for (u64 i = 0; i < start; ++i)
        if (i < 0x3C || i >= 0x40) csum += rol32(d[i], (u32)i);
    for (u32 i = 0; i < n; ++i) {
        const u32 comp = rd32(d + start + 16 + i * 8) ^ key;
        const u32 count = rd32(d + start + 20 + i * 8) ^ key;
        PeRichEntry* e = &x->rich[x->rich_count++];
        e->prod_id = (u16)(comp >> 16);
        e->build = (u16)comp;
        e->count = count;
        e->tool = rich_product_name(e->prod_id);
        csum += rol32(comp, count);
    }
    x->rich_checksum_ok = csum == key;
}

// ---- overlay + certificate table ----

static void parse_overlay(const Image* img, const PeHeaders* h, PeExtra* x) {
    const u8* d = img->file;
    u64 end = h->sec_off + (u64)h->nsec * 40;
    for (u32 i = 0; i < h->nsec && h->sec_off + (u64)i * 40 + 40 <= img->file_size; ++i) {
        const u8* s = d + h->sec_off + (u64)i * 40;
        const u64 raw = rd32(s + 20), rsize = rd32(s + 16);
        if (!rsize || raw >= img->file_size) continue;
        const u64 se = rsize <= img->file_size - raw ? raw + rsize : img->file_size;
        if (se > end) end = se;
    }
    if (end < img->file_size) {
        x->overlay_offset = end;
        x->overlay_size = img->file_size - end;
    }
}

// Minimal DER reader for the PKCS#7 SignedData walk.
namespace {
struct Der {
    const u8* p;
    u64 n;
};
}  // namespace

static bool der_next(Der* in, u8* tag, Der* val, Der* whole = nullptr) {
    if (in->n < 2) return false;
    const u8* start = in->p;
    *tag = in->p[0];
    u64 len = in->p[1];
    u64 hdr = 2;
    if (len & 0x80) {
        const u32 k = (u32)(len & 0x7F);
        if (k == 0 || k > 4 || in->n < 2 + k) return false;
        len = 0;
        for (u32 i = 0; i < k; ++i) len = len << 8 | in->p[2 + i];
        hdr += k;
    }
    if (len > in->n - hdr) return false;
    val->p = in->p + hdr;
    val->n = len;
    in->p += hdr + len;
    in->n -= hdr + len;
    if (whole) { whole->p = start; whole->n = hdr + len; }
    return true;
}

static bool der_enter(Der* d, u8 want, Der* inner) {
    u8 tag = 0;
    return der_next(d, &tag, inner) && tag == want;
}

// Common name (OID 2.5.4.3) of an X.501 Name, as UTF-8.
static void name_cn(Der name, char* out, u32 cap) {
    out[0] = 0;
    Der set;
    u8 tag;
    while (der_next(&name, &tag, &set)) {
        Der atv;
        while (der_next(&set, &tag, &atv)) {
            Der oid, val;
            u8 vt = 0;
            if (!der_enter(&atv, 0x06, &oid) || !der_next(&atv, &vt, &val)) continue;
            if (oid.n != 3 || oid.p[0] != 0x55 || oid.p[1] != 0x04 || oid.p[2] != 0x03) continue;
            u32 o = 0;
            if (vt == 0x1E) {                                       // BMPString: UTF-16BE, keep ASCII
                for (u64 i = 0; i + 1 < val.n && o + 1 < cap; i += 2) out[o++] = val.p[i] ? '?' : (char)val.p[i + 1];
            } else {
                for (u64 i = 0; i < val.n && o + 1 < cap; ++i) out[o++] = val.p[i] >= 0x20 ? (char)val.p[i] : '?';
            }
            out[o] = 0;
            return;
        }
    }
}

namespace {
struct CertFields {
    Der serial, issuer, subject;
};
}  // namespace

static bool cert_fields(Der cert, CertFields* f) {
    Der c, tbs;
    if (!der_enter(&cert, 0x30, &c) || !der_enter(&c, 0x30, &tbs)) return false;
    u8 tag = 0;
    Der v;
    Der save = tbs;
    if (!der_next(&tbs, &tag, &v)) return false;
    if (tag != 0xA0) tbs = save;                                    // version is optional
    Der alg, validity;
    return der_enter(&tbs, 0x02, &f->serial) && der_enter(&tbs, 0x30, &alg) && der_enter(&tbs, 0x30, &f->issuer) &&
           der_enter(&tbs, 0x30, &validity) && der_enter(&tbs, 0x30, &f->subject);
}

static bool same(const Der& a, const Der& b) { return a.n == b.n && !memcmp(a.p, b.p, a.n); }

// ContentInfo { signedData, [0] SignedData { version, digestAlgs, contentInfo, [0] certs, [1] crls?, signerInfos } }:
// the signer is the certificate whose issuer + serial match the first SignerInfo.
static void pkcs7_signer(const u8* p, u64 n, PeCert* c) {
    Der d = { p, n }, ci, explicit0, sd, tmp;
    if (!der_enter(&d, 0x30, &ci)) return;
    Der oid;
    if (!der_enter(&ci, 0x06, &oid) || !der_enter(&ci, 0xA0, &explicit0) || !der_enter(&explicit0, 0x30, &sd)) return;
    if (!der_enter(&sd, 0x02, &tmp) || !der_enter(&sd, 0x31, &tmp) || !der_enter(&sd, 0x30, &tmp)) return;
    Der certs = {}, signers = {};
    u8 tag = 0;
    Der v;
    while (der_next(&sd, &tag, &v)) {
        if (tag == 0xA0) certs = v;
        else if (tag == 0x31) signers = v;
    }
    Der si, ias, issuer = {}, serial = {};
    bool have_sid = der_enter(&signers, 0x30, &si) && der_enter(&si, 0x02, &tmp) && der_enter(&si, 0x30, &ias) &&
                    der_enter(&ias, 0x30, &issuer) && der_enter(&ias, 0x02, &serial);
    Der first = {};
    for (u32 guard = 0; guard < 64; ++guard) {
        Der whole, body;
        if (!der_next(&certs, &tag, &body, &whole)) break;
        CertFields f;
        if (tag != 0x30 || !cert_fields(whole, &f)) continue;
        if (!first.p) first = whole;
        if (have_sid && same(f.serial, serial) && same(f.issuer, issuer)) {
            name_cn(f.subject, c->signer, sizeof(c->signer));
            name_cn(f.issuer, c->issuer, sizeof(c->issuer));
            return;
        }
    }
    CertFields f;
    if (first.p && cert_fields(first, &f)) {                     // no match (v3 subject key id): first certificate
        name_cn(f.subject, c->signer, sizeof(c->signer));
        name_cn(f.issuer, c->issuer, sizeof(c->issuer));
    }
}

static void parse_certs(const Image* img, const PeHeaders* h, Arena* arena, PeExtra* x) {
    const u64 off = h->dir_rva[4], size = h->dir_size[4];          // security directory: a file offset
    if (!off || !size) return;
    x->cert_offset = off;
    x->cert_size = (u32)size;
    if (off > img->file_size || size > img->file_size - off) { xwarn(x, "certificate table outside the file"); return; }
    if (x->overlay_size && off == x->overlay_offset && size == x->overlay_size) x->overlay_is_certs = true;
    Vec<PeCert> v = {};
    for (u64 p = off; p + 8 <= off + size && v.count < 64;) {
        const u8* w = img->file + p;
        const u32 len = rd32(w);
        if (len < 8 || len > off + size - p) break;
        PeCert* c = vec_push(&v);
        if (!c) break;
        c->offset = p;
        c->length = len;
        c->revision = rd16(w + 4);
        c->type = rd16(w + 6);
        if (c->type == 2) pkcs7_signer(w + 8, len - 8, c);
        p += (len + 7) & ~7ull;
    }
    x->certs = arena_push_array<PeCert>(arena, v.count ? v.count : 1);
    if (x->certs) {
        memcpy(x->certs, v.data, (size_t)v.count * sizeof(PeCert));
        x->cert_count = v.count;
    }
    vec_free(&v);
}

// ---- CLR ----

static void parse_clr(const Image* img, const PeHeaders* h, PeExtra* x) {
    const u64 rva = h->dir_rva[14];
    if (!rva || h->dir_size[14] < 72 || rva + 72 > img->mem_size) return;
    const u8* c = img->mem + rva;
    x->clr = true;
    x->clr_major = rd16(c + 4);
    x->clr_minor = rd16(c + 6);
    x->clr_flags = rd32(c + 16);
    x->clr_il_only = (x->clr_flags & 1) != 0;
    x->clr_32bit_required = (x->clr_flags & 2) != 0;
    x->clr_strong_named = (x->clr_flags & 8) != 0;
    x->clr_mixed = !x->clr_il_only;
    const u64 md = rd32(c + 8), md_size = rd32(c + 12);
    if (md && md_size >= 16 && md + 16 <= img->mem_size && rd32(img->mem + md) == 0x424A5342) {      // "BSJB"
        const u32 len = rd32(img->mem + md + 12);
        u32 k = 0;
        while (k < len && k + 1 < sizeof(x->clr_version) && md + 16 + k < img->mem_size && img->mem[md + 16 + k]) {
            x->clr_version[k] = (char)img->mem[md + 16 + k];
            ++k;
        }
        x->clr_version[k] = 0;
    }
}

// ---- resources ----

namespace {
struct ResWalk {
    const Image* img;
    Arena* arena;
    Rva base;                       // resource directory rva
    u32 size;
    Vec<PeResource> out;
    u32 visits;
    // Names are shared by many entries in hostile trees (1M visits x 1 KiB strings): cached by offset, capped in all.
    u32 name_off[256];              // offset + 1, 0 = empty
    const char* name_str[256];
    u64 name_bytes;
};
constexpr u64 MAX_RES_NAME_BYTES = 16 * MiB;
}  // namespace

static const char* res_string(ResWalk* w, u32 off);

static const char* utf16_arena(Arena* arena, const u8* p, u64 chars) {
    char tmp[1024];
    u32 n = 0;
    for (u64 i = 0; i < chars && n + 4 < sizeof(tmp); ++i) {
        u32 c = rd16(p + i * 2);
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < chars) {
            const u32 lo = rd16(p + i * 2 + 2);
            if (lo >= 0xDC00 && lo < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00); ++i; }
        }
        if (c < 0x80) tmp[n++] = (char)c;
        else if (c < 0x800) { tmp[n++] = (char)(0xC0 | c >> 6); tmp[n++] = (char)(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) {
            tmp[n++] = (char)(0xE0 | c >> 12);
            tmp[n++] = (char)(0x80 | ((c >> 6) & 0x3F));
            tmp[n++] = (char)(0x80 | (c & 0x3F));
        } else {
            tmp[n++] = (char)(0xF0 | c >> 18);
            tmp[n++] = (char)(0x80 | ((c >> 12) & 0x3F));
            tmp[n++] = (char)(0x80 | ((c >> 6) & 0x3F));
            tmp[n++] = (char)(0x80 | (c & 0x3F));
        }
    }
    return arena_strdup(arena, tmp, n);
}

static const char* res_string(ResWalk* w, u32 off) {        // IMAGE_RESOURCE_DIR_STRING_U
    if ((u64)off + 2 > w->size) return "?";
    const u32 slot = (off * 2654435761u) >> 24;
    if (w->name_off[slot] == off + 1) return w->name_str[slot];
    if (w->name_bytes > MAX_RES_NAME_BYTES) return "?";
    const u8* p = w->img->mem + w->base + off;
    u64 len = rd16(p);
    if (2 + len * 2 > w->size - off) len = (w->size - off - 2) / 2;
    const char* s = utf16_arena(w->arena, p + 2, len);
    if (!s) return "?";
    w->name_bytes += strlen(s) + 1;
    w->name_off[slot] = off + 1;
    w->name_str[slot] = s;
    return s;
}

static void walk_dir(ResWalk* w, u32 off, u32 level, PeResource cur) {
    if (level > 2 || (u64)off + 16 > w->size) return;
    const u8* dir = w->img->mem + w->base + off;
    const u32 count = (u32)rd16(dir + 12) + rd16(dir + 14);
    for (u32 i = 0; i < count; ++i) {
        if (++w->visits > MAX_RES_VISITS || w->out.count >= MAX_RES_LEAVES) return;
        const u64 eoff = (u64)off + 16 + (u64)i * 8;
        if (eoff + 8 > w->size) return;
        const u8* e = w->img->mem + w->base + eoff;
        const u32 name = rd32(e), data = rd32(e + 4);
        PeResource r = cur;
        const char* str = (name & 0x80000000u) ? res_string(w, name & 0x7FFFFFFF) : nullptr;
        const u32 id = str ? 0 : (name & 0xFFFF);
        if (level == 0) { r.type_id = id; r.type_name = str; }
        else if (level == 1) { r.name_id = id; r.name = str; }
        else r.lang = (u16)id;
        if (data & 0x80000000u) {
            walk_dir(w, data & 0x7FFFFFFF, level + 1, r);
        } else if ((u64)data + 16 <= w->size) {
            const u8* de = w->img->mem + w->base + data;
            r.rva = rd32(de);
            r.size = rd32(de + 4);
            r.codepage = rd32(de + 8);
            if (r.rva >= w->img->mem_size) r.size = 0;
            else if (r.size > w->img->mem_size - r.rva) r.size = w->img->mem_size - r.rva;
            vec_push(&w->out, r);
        }
    }
}

// Version resource node: wLength, wValueLength, wType, szKey, padding, value, padding, children.
namespace {
struct VerNode {
    u32 length, value_len, type;
    const u8* key; u32 key_chars;
    const u8* value; u32 value_bytes;
    const u8* children; u32 children_size;
};
}  // namespace

static bool ver_node(const u8* base, u64 at, u64 end, VerNode* n) {
    if (at + 6 > end) return false;
    const u8* p = base + at;
    n->length = rd16(p);
    n->value_len = rd16(p + 2);
    n->type = rd16(p + 4);
    if (n->length < 6 || at + n->length > end) return false;
    u64 k = 6;
    n->key = p + 6;
    n->key_chars = 0;
    while (k + 2 <= n->length && rd16(p + k)) { k += 2; ++n->key_chars; }
    k = (k + 2 + 3) & ~3ull;
    const u64 vbytes = n->type == 1 ? (u64)n->value_len * 2 : n->value_len;
    n->value = p + (k < n->length ? k : n->length);
    n->value_bytes = (u32)(k + vbytes <= n->length ? vbytes : (k < n->length ? n->length - k : 0));
    k = (k + n->value_bytes + 3) & ~3ull;
    n->children = p + (k < n->length ? k : n->length);
    n->children_size = k < n->length ? (u32)(n->length - k) : 0;
    return true;
}

static bool key_is(const VerNode& n, const char* s) {
    const u32 len = (u32)strlen(s);
    if (n.key_chars != len) return false;
    for (u32 i = 0; i < len; ++i) if (rd16(n.key + i * 2) != (u8)s[i]) return false;
    return true;
}

static void parse_version(const Image* img, const PeResource* r, Arena* arena, PeExtra* x) {
    const u8* d = img->mem + r->rva;
    VerNode root;
    if (!ver_node(d, 0, r->size, &root) || !key_is(root, "VS_VERSION_INFO")) { xwarn(x, "malformed version resource"); return; }
    PeVersionInfo* v = &x->version;
    v->present = true;
    if (root.value_bytes >= 52 && rd32(root.value) == 0xFEEF04BD) {
        v->file_ms = rd32(root.value + 8);
        v->file_ls = rd32(root.value + 12);
        v->product_ms = rd32(root.value + 16);
        v->product_ls = rd32(root.value + 20);
        v->file_flags = rd32(root.value + 28);
        v->file_os = rd32(root.value + 32);
        v->file_type = rd32(root.value + 36);
        v->file_subtype = rd32(root.value + 40);
    }
    Vec<PeVersionString> strs = {};
    for (u64 a = 0; a < root.children_size;) {
        VerNode info;
        if (!ver_node(root.children, a, root.children_size, &info)) break;
        if (key_is(info, "StringFileInfo")) {
            for (u64 b = 0; b < info.children_size;) {
                VerNode table;
                if (!ver_node(info.children, b, info.children_size, &table)) break;
                const char* tname = utf16_arena(arena, table.key, table.key_chars);
                for (u64 c = 0; c < table.children_size && strs.count < 256;) {
                    VerNode s;
                    if (!ver_node(table.children, c, table.children_size, &s)) break;
                    u32 chars = s.value_bytes / 2;
                    while (chars && !rd16(s.value + (chars - 1) * 2)) --chars;
                    vec_push(&strs, PeVersionString{ tname, utf16_arena(arena, s.key, s.key_chars), utf16_arena(arena, s.value, chars) });
                    c += (s.length + 3) & ~3u;
                }
                b += (table.length + 3) & ~3u;
            }
        } else if (key_is(info, "VarFileInfo")) {
            for (u64 b = 0; b < info.children_size;) {
                VerNode var;
                if (!ver_node(info.children, b, info.children_size, &var)) break;
                if (key_is(var, "Translation"))
                    for (u32 k = 0; k + 4 <= var.value_bytes && v->translation_count < 8; k += 4)
                        v->translations[v->translation_count++] = rd16(var.value + k) | (u32)rd16(var.value + k + 2) << 16;
                b += (var.length + 3) & ~3u;
            }
        }
        a += (info.length + 3) & ~3u;
    }
    v->strings = arena_push_array<PeVersionString>(arena, strs.count ? strs.count : 1);
    if (v->strings) {
        memcpy(v->strings, strs.data, (size_t)strs.count * sizeof(PeVersionString));
        v->string_count = strs.count;
    }
    vec_free(&strs);
}

static void charge_scan(u64* budget, u64 bytes) {
    if (!budget) return;
    *budget = *budget > bytes ? *budget - bytes : 0;
}

static void parse_strings(const Image* img, const PeResource* r, Arena* arena, Vec<PeStringEntry>* out, u64* budget) {
    const u8* d = img->mem + r->rva;
    u64 p = 0;
    for (u32 i = 0; i < 16 && p + 2 <= r->size && out->count < MAX_RES_ITEMS && *budget; ++i) {
        u64 len = rd16(d + p);
        p += 2;
        if (len * 2 > r->size - p) len = (r->size - p) / 2;
        if (len * 2 > *budget) { *budget = 0; break; }
        charge_scan(budget, 2 + len * 2);
        if (len && r->name_id) vec_push(out, PeStringEntry{ (r->name_id - 1) * 16 + i, r->lang, utf16_arena(arena, d + p, len) });
        p += len * 2;
    }
}

// sz_Or_Ord inside a dialog template: 0 = none, FFFF + ordinal, or a NUL-terminated UTF-16 string.
static const char* sz_or_ord(const u8* d, u64 size, u64* p, Arena* arena, bool is_class, u64* budget) {
    if (*p + 2 > size) { *p = size; return nullptr; }
    const u16 first = rd16(d + *p);
    if (first == 0) { *p += 2; charge_scan(budget, 2); return nullptr; }
    if (first == 0xFFFF) {
        const u16 ord = *p + 4 <= size ? rd16(d + *p + 2) : 0;
        *p += 4;
        charge_scan(budget, 4);
        static const char* const CLASSES[] = { "Button", "Edit", "Static", "ListBox", "ScrollBar", "ComboBox" };
        if (is_class && ord >= 0x80 && ord <= 0x85) return CLASSES[ord - 0x80];
        char tmp[16];
        snprintf(tmp, sizeof(tmp), "#%u", ord);
        return arena_strdup(arena, tmp, strlen(tmp));
    }
    u64 chars = 0;
    while (chars < MAX_DLG_CHARS && *p + chars * 2 + 2 <= size && rd16(d + *p + chars * 2)) ++chars;
    charge_scan(budget, chars * 2 + 2);
    const char* s = utf16_arena(arena, d + *p, chars);
    if (chars == MAX_DLG_CHARS) {
        *p = size;
        return s;
    }
    *p += chars * 2 + 2;
    return s;
}

static void parse_dialog(const Image* img, const PeResource* r, Arena* arena, Vec<PeDialog>* dlgs, Vec<PeDlgControl>* ctls,
                         u64* budget) {
    const u8* d = img->mem + r->rva;
    const u64 size = r->size;
    if (size < 18 || !*budget) return;
    PeDialog g = {};
    g.id = r->name_id;
    g.name = r->name;
    g.lang = r->lang;
    g.extended = rd16(d) == 1 && rd16(d + 2) == 0xFFFF;
    u64 p;
    u32 items;
    if (g.extended) {
        if (size < 26) return;
        g.style = rd32(d + 12);
        items = rd16(d + 16);
        g.x = (i16)rd16(d + 18); g.y = (i16)rd16(d + 20); g.cx = (i16)rd16(d + 22); g.cy = (i16)rd16(d + 24);
        p = 26;
    } else {
        g.style = rd32(d);
        items = rd16(d + 8);
        g.x = (i16)rd16(d + 10); g.y = (i16)rd16(d + 12); g.cx = (i16)rd16(d + 14); g.cy = (i16)rd16(d + 16);
        p = 18;
    }
    charge_scan(budget, p);
    sz_or_ord(d, size, &p, arena, false, budget);               // menu
    sz_or_ord(d, size, &p, arena, true, budget);                // window class
    g.title = sz_or_ord(d, size, &p, arena, false, budget);
    if (g.style & 0x40) {                                       // DS_SETFONT (DS_SHELLFONT includes DS_SETFONT)
        if (p + 2 <= size) g.font_size = rd16(d + p);
        p += g.extended ? 6 : 2;
        g.font = sz_or_ord(d, size, &p, arena, false, budget);
    }
    g.first = ctls->count;
    for (u32 i = 0; i < items && i < 4096 && ctls->count < MAX_RES_ITEMS && *budget; ++i) {
        p = (p + 3) & ~3ull;
        PeDlgControl c = {};
        if (g.extended) {
            if (p + 24 > size) break;
            c.style = rd32(d + p + 8);
            c.x = (i16)rd16(d + p + 12); c.y = (i16)rd16(d + p + 14); c.cx = (i16)rd16(d + p + 16); c.cy = (i16)rd16(d + p + 18);
            c.id = rd32(d + p + 20);
            p += 24;
            charge_scan(budget, 24);
        } else {
            if (p + 18 > size) break;
            c.style = rd32(d + p);
            c.x = (i16)rd16(d + p + 8); c.y = (i16)rd16(d + p + 10); c.cx = (i16)rd16(d + p + 12); c.cy = (i16)rd16(d + p + 14);
            c.id = rd16(d + p + 16);
            p += 18;
            charge_scan(budget, 18);
        }
        c.cls = sz_or_ord(d, size, &p, arena, true, budget);
        c.text = sz_or_ord(d, size, &p, arena, false, budget);
        if (p + 2 > size) { vec_push(ctls, c); break; }
        const u64 extra = 2 + (u64)rd16(d + p);
        p += extra;                                             // creation data
        charge_scan(budget, extra);
        vec_push(ctls, c);
    }
    g.count = ctls->count - g.first;
    vec_push(dlgs, g);
}

template <class T> static T* to_arena(Arena* arena, const Vec<T>& v, u32* count) {
    T* p = arena_push_array<T>(arena, v.count ? v.count : 1);
    if (p && v.count) memcpy(p, v.data, (size_t)v.count * sizeof(T));
    *count = p ? v.count : 0;
    return p;
}

static void parse_resources(const Image* img, const PeHeaders* h, Arena* arena, PeExtra* x) {
    const Rva base = h->dir_rva[2];
    u32 size = h->dir_size[2];
    if (!base || !size || base >= img->mem_size) return;
    if (size > img->mem_size - base) size = img->mem_size - base;
    ResWalk w = {};
    w.img = img;
    w.arena = arena;
    w.base = base;
    w.size = size;
    walk_dir(&w, 0, 0, PeResource{});
    if (w.visits > MAX_RES_VISITS) xwarn(x, "resource tree too large: truncated");
    x->res = to_arena(arena, w.out, &x->res_count);
    vec_free(&w.out);
    if (!x->res) return;

    Vec<PeStringEntry> strs = {};
    Vec<PeIconGroup> groups = {};
    Vec<PeIconEntry> icons = {};
    Vec<PeDialog> dlgs = {};
    Vec<PeDlgControl> ctls = {};
    u64 scan_budget = MAX_RES_SCAN;
    for (u32 i = 0; i < x->res_count; ++i) {
        const PeResource* r = &x->res[i];
        if (r->type_name || !r->size) continue;
        if (!scan_budget) {
            xwarn(x, "resource scan budget exhausted");
            break;
        }
        if ((u64)strs.count + icons.count + ctls.count + groups.count + dlgs.count >= MAX_RES_ITEMS) {
            xwarn(x, "resource items past %u not parsed", MAX_RES_ITEMS);
            break;
        }
        switch (r->type_id) {
            case PRES_VERSION:
                if (!x->version.present) {
                    parse_version(img, r, arena, x);
                    charge_scan(&scan_budget, r->size);
                }
                break;
            case PRES_MANIFEST:
                if (!x->manifest) {
                    const u8* p = img->mem + r->rva;
                    u32 n = r->size < 65536 ? r->size : 65536;
                    if (n >= 3 && p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF) { p += 3; n -= 3; }
                    x->manifest = arena_strdup(arena, (const char*)p, n);
                    charge_scan(&scan_budget, n);
                }
                break;
            case PRES_STRING:
                parse_strings(img, r, arena, &strs, &scan_budget);
                break;
            case PRES_GROUP_ICON: {
                const u8* p = img->mem + r->rva;
                if (r->size < 6) break;
                charge_scan(&scan_budget, 6);
                const u32 n = rd16(p + 4);
                PeIconGroup g = { r->name_id, r->name, r->lang, icons.count, 0 };
                for (u32 k = 0; k < n && 6 + (u64)k * 14 + 14 <= r->size && icons.count < MAX_RES_ITEMS && scan_budget; ++k) {
                    const u8* e = p + 6 + k * 14;
                    charge_scan(&scan_budget, 14);
                    vec_push(&icons, PeIconEntry{ e[0], e[1], e[2], rd16(e + 4), rd16(e + 6), rd32(e + 8), rd16(e + 12) });
                }
                g.count = icons.count - g.first;
                vec_push(&groups, g);
                break;
            }
            case PRES_DIALOG:
                parse_dialog(img, r, arena, &dlgs, &ctls, &scan_budget);
                break;
            default:
                break;
        }
    }
    x->strings = to_arena(arena, strs, &x->string_count);
    x->icon_groups = to_arena(arena, groups, &x->icon_group_count);
    x->icons = to_arena(arena, icons, &x->icon_count);
    x->dialogs = to_arena(arena, dlgs, &x->dialog_count);
    x->controls = to_arena(arena, ctls, &x->control_count);
    vec_free(&strs);
    vec_free(&groups);
    vec_free(&icons);
    vec_free(&dlgs);
    vec_free(&ctls);
}

bool pe_extra_parse(const Image* img, Arena* arena, PeExtra* out) {
    *out = {};
    PeHeaders h;
    if (img->format != FMT_PE || !img->file || !read_headers(img, &h)) return false;
    parse_rich(img, &h, arena, out);
    parse_overlay(img, &h, out);
    parse_certs(img, &h, arena, out);
    parse_clr(img, &h, out);
    parse_resources(img, &h, arena, out);
    return true;
}

bool pe_icon_file(const Image* img, const PeExtra* x, u32 group, Arena* arena, const u8** data, u64* size) {
    if (group >= x->icon_group_count) return false;
    const PeIconGroup* g = &x->icon_groups[group];
    if (g->first > x->icon_count || g->count > x->icon_count - g->first) return false;
    // Images by RT_ICON id (same language preferred).
    const PeResource* imgs[256];
    u32 n = g->count < 256 ? g->count : 256;
    u64 total = 6 + (u64)n * 16;
    for (u32 k = 0; k < n; ++k) {
        const PeIconEntry* e = &x->icons[g->first + k];
        imgs[k] = nullptr;
        for (u32 i = 0; i < x->res_count; ++i) {
            const PeResource* r = &x->res[i];
            if (r->type_name || r->type_id != PRES_ICON || r->name || r->name_id != e->icon_id) continue;
            if (!imgs[k] || r->lang == g->lang) imgs[k] = r;
        }
        if (imgs[k]) {
            if (imgs[k]->rva > img->mem_size || imgs[k]->size > img->mem_size - imgs[k]->rva) return false;
            if (imgs[k]->size > MAX_ICO_SIZE - total) return false;
            total += imgs[k]->size;
        }
    }
    if (total > MAX_ICO_SIZE) return false;
    u8* f = (u8*)arena_push(arena, total, 16);
    if (!f) return false;
    memset(f, 0, 6);
    f[2] = 1;
    f[4] = (u8)n;
    f[5] = (u8)(n >> 8);
    u64 at = 6 + (u64)n * 16;
    for (u32 k = 0; k < n; ++k) {
        const PeIconEntry* e = &x->icons[g->first + k];
        u8* d = f + 6 + (u64)k * 16;
        const u32 bytes = imgs[k] ? imgs[k]->size : 0;
        if (at > 0xFFFFFFFFull || bytes > total - at) return false;
        const u32 off32 = (u32)at;
        d[0] = e->width; d[1] = e->height; d[2] = e->colors; d[3] = 0;
        memcpy(d + 4, &e->planes, 2);
        memcpy(d + 6, &e->bpp, 2);
        memcpy(d + 8, &bytes, 4);
        memcpy(d + 12, &off32, 4);
        if (bytes) memcpy(f + at, img->mem + imgs[k]->rva, bytes);
        at += bytes;
    }
    *data = f;
    *size = at;
    return true;
}
