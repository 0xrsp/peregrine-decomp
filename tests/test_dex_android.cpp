// Android apk parts vs the build-tools ground truth (tests/fixtures/managed/android/apk): binary XML vs
// `aapt2 dump xmltree` (whole text), resources.arsc vs `aapt2 dump resources` (names + simple values), signatures vs
// `apksigner verify --print-certs` (+ v4 .idsig), the manifest summary vs `aapt2 dump badging`, a hand-made corpus of
// malformed binary XML (what malware ships), and fuzz targets for AXML / arsc / apk signing + manifest.
#include "test.h"
#include "managed_fixtures.h"
#include "api/api.h"
#include "fmt/android/apk.h"
#include "fmt/android/apk_sign.h"
#include "fmt/ct.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

u8* read_fx(const char* rel, u64* n) {
    char path[512];
    return mgfx_read(mgfx_path(rel, path, sizeof(path)), n);
}

// Member bytes of fx.apk (arena-owned).
const u8* apk_member(Arena* a, const u8* apk, u64 an, const char* name, u64* n) {
    ContainerList l;
    char err[128];
    if (!container_list(apk, an, a, &l, err, sizeof(err))) return nullptr;
    const u32 i = container_find(&l, name);
    const u8* d;
    if (i == CE_NONE || !container_extract(&l, i, a, 1 << 24, &d, n, err, sizeof(err))) return nullptr;
    return d;
}

// Text equality ignoring trailing spaces / CR; prints the first difference.
bool same_text(const char* what, const char* mine, const char* ref) {
    u32 line = 1;
    while (*mine || *ref) {
        const char* me = strchr(mine, '\n');
        const char* re = strchr(ref, '\n');
        u32 ml = me ? (u32)(me - mine) : (u32)strlen(mine), rl = re ? (u32)(re - ref) : (u32)strlen(ref);
        u32 a = ml, b = rl;
        while (a && (mine[a - 1] == ' ' || mine[a - 1] == '\r')) --a;
        while (b && (ref[b - 1] == ' ' || ref[b - 1] == '\r')) --b;
        if (a != b || memcmp(mine, ref, a)) {
            printf("    %s line %u\n      ref:  %.*s\n      mine: %.*s\n", what, line, (int)rl, ref, (int)ml, mine);
            return false;
        }
        mine = me ? me + 1 : mine + ml;
        ref = re ? re + 1 : ref + rl;
        ++line;
    }
    return true;
}

char* read_text(const char* rel) {
    u64 n;
    u8* d = read_fx(rel, &n);
    if (!d) return nullptr;
    char* t = (char*)realloc(d, n + 1);
    t[n] = 0;
    return t;
}

void check_tree(const char* name, const u8* axml, u64 n, const char* dump_rel) {
    Arena a;
    arena_init(&a, 1 * GiB);
    AxmlDoc doc;
    const bool ok = axml && axml_parse(axml, n, &a, &doc);
    CHECKF(ok, "%s: not parsed", name);
    char* ref = read_text(dump_rel);
    if (ok && ref) {
        u64 len;
        char* tree = axml_to_tree(&doc, &len);
        CHECKF(tree && same_text(name, tree, ref), "%s differs from aapt2 xmltree", name);
        CHECKF(!doc.warnings[0], "%s: warnings %s", name, doc.warnings);
        free(tree);
    }
    free(ref);
    arena_free(&a);
}

}  // namespace

TEST(test_dex_axml_vs_aapt2, "android: binary XML vs aapt2 xmltree") {
    u64 an;
    u8* apk = read_fx("android/apk/fx.apk", &an);
    if (!apk) { CHECK(false); return; }
    Arena a;
    arena_init(&a, 1 * GiB);
    static const struct { const char* member; const char* dump; } cases[] = {
        { "AndroidManifest.xml", "android/apk/fx.apk.aapt2-xmltree-AndroidManifest.xml.txt" },
        { "res/layout/main.xml", "android/apk/fx.apk.aapt2-xmltree-res_layout_main.xml.txt" },
        { "res/xml/config.xml", "android/apk/fx.apk.aapt2-xmltree-res_xml_config.xml.txt" },
        { "res/drawable/icon.xml", "android/apk/fx.apk.aapt2-xmltree-res_drawable_icon.xml.txt" },
    };
    for (const auto& c : cases) {
        u64 n = 0;
        const u8* d = apk_member(&a, apk, an, c.member, &n);
        check_tree(c.member, d, n, c.dump);
    }
    // The extracted copies committed next to the apk are the same bytes.
    u64 n;
    u8* m = read_fx("android/apk/AndroidManifest.axml", &n);
    check_tree("AndroidManifest.axml", m, n, "android/apk/fx.apk.aapt2-xmltree-AndroidManifest.xml.txt");
    free(m);
    // Text XML: namespaces, references named through resources.arsc.
    ApkView v;
    CHECK(apk_view_from_bytes(apk, an, &a, &v) && v.have_manifest && v.have_arsc);
    if (v.have_manifest) {
        u64 len;
        char* xml = axml_to_xml(&v.manifest, &len, apk_resolve_ref, &v.arsc);
        CHECK(xml && strstr(xml, "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"") &&
              strstr(xml, "android:label=\"@string/app_name\"") && strstr(xml, "<data android:scheme=\"https\"") &&
              strstr(xml, "</application>\n</manifest>\n"));
        free(xml);
    }
    arena_free(&a);
    free(apk);
}

TEST(test_dex_arsc_vs_aapt2, "android: resources.arsc vs aapt2 dump resources") {
    u64 n;
    u8* d = read_fx("android/apk/resources.arsc", &n);
    char* ref = read_text("android/apk/fx.apk.aapt2-resources.txt");
    if (!d || !ref) { CHECK(false); free(d); free(ref); return; }
    Arena a;
    arena_init(&a, 1 * GiB);
    ArscTable t;
    CHECK(arsc_parse(d, n, &a, &t) && t.pkg_count == 1 && t.pkgs[0].id == 0x7f && !strcmp(t.pkgs[0].name, "com.peregrine.apk"));
    u32 names = 0, values = 0, bad = 0;
    u32 cur = 0;
    for (char* line = ref; line && *line;) {
        char* e = strchr(line, '\n');
        if (e) *e = 0;
        unsigned id;
        char nm[200];
        if (sscanf(line, "    resource 0x%x %199s", &id, nm) == 2) {
            char mine[256];
            arsc_name(&t, id, mine, sizeof(mine));
            if (strcmp(mine, nm)) { ++bad; printf("    0x%08x: '%s' vs '%s'\n", id, mine, nm); }
            ++names;
            cur = id;
        } else if (cur && !strncmp(line, "      (", 7)) {
            // "      (cfg) value": simple values only (bags / files / ids have their own aapt2 notation)
            const char* close = strchr(line + 7, ')');
            if (close && close[1] == ' ' && close[2] != '(') {
                char cfg[64];
                snprintf(cfg, sizeof(cfg), "%.*s", (int)(close - line - 7), line + 7);
                bool found = false;
                for (u32 i = arsc_find(&t, cur); i != AXML_NONE && i < t.entry_count && t.entries[i].id == cur; ++i) {
                    if (strcmp(t.configs[t.entries[i].config].name, cfg)) continue;
                    char v[512];
                    arsc_value_text(&t, t.entries[i].value, true, v, sizeof(v));
                    found = true;
                    if (strcmp(v, close + 2) && !strstr(close + 2, "\xEF\xBF\xBD")) {    // aapt2 mangles non-BMP text
                        ++bad;
                        printf("    0x%08x (%s): '%s' vs '%s'\n", cur, cfg, v, close + 2);
                    }
                    ++values;
                }
                if (!found && strcmp(cfg, "")) { ++bad; printf("    0x%08x: config '%s' missing\n", cur, cfg); }
            }
        }
        line = e ? e + 1 : nullptr;
    }
    CHECKF(names == 22 && values >= 12 && !bad, "%u names, %u values, %u differ", names, values, bad);
    // Bags: array of 2 strings, style with parent.
    const u32 arr = arsc_find(&t, 0x7f010000), style = arsc_find(&t, 0x7f0d0000);
    CHECK(arr != AXML_NONE && (t.entries[arr].flags & 1) && t.entries[arr].map_count == 2);
    CHECK(style != AXML_NONE && t.entries[style].parent == 0x01030237 && t.entries[style].map_count == 2);
    char s[128];
    CHECK(arsc_resolve_text(&t, 0x7f0c0000, s, sizeof(s)) && !strcmp(s, "Peregrine Fixture"));
    CHECK(arsc_resolve_text(&t, 0x7f0c0003, s, sizeof(s)) && !strcmp(s, "\xC3\xBCn\xC3\xAF" "c\xC3\xB6" "de \xE2\x82\xAC \xF0\x9F\x98\x80"));
    arena_free(&a);
    free(d);
    free(ref);
}

TEST(test_dex_apk_signing, "android: APK signing block, v1, v4 vs apksigner") {
    u64 n;
    u8* apk = read_fx("android/apk/fx.apk", &n);
    char* ref = read_text("android/apk/fx.apk.apksigner.txt");
    if (!apk || !ref) { CHECK(false); free(apk); free(ref); return; }
    Arena a;
    arena_init(&a, 1 * GiB);
    ContainerList l;
    char err[128];
    CHECK(container_list(apk, n, &a, &l, err, sizeof(err)));
    ApkSigInfo si;
    CHECK(apk_sig_parse(apk, n, &l, &a, &si) && si.has_block);
    u32 v1 = 0, v2 = 0, v3 = 0, v31 = 0;
    for (u32 i = 0; i < si.signer_count; ++i) {
        const ApkSigner& g = si.signers[i];
        v1 += g.scheme == APK_V1; v2 += g.scheme == APK_V2; v3 += g.scheme == APK_V3; v31 += g.scheme == APK_V31;
        char want[200];
        CHECK(g.have_cert);
        snprintf(want, sizeof(want), "certificate DN: %s\n", g.cert.subject);
        CHECKF(strstr(ref, want), "DN '%s'", g.cert.subject);
        snprintf(want, sizeof(want), "certificate SHA-256 digest: %s\n", g.cert.sha256);
        CHECK(strstr(ref, want));
        snprintf(want, sizeof(want), "certificate SHA-1 digest: %s\n", g.cert.sha1);
        CHECK(strstr(ref, want));
        snprintf(want, sizeof(want), "certificate MD5 digest: %s\n", g.cert.md5);
        CHECK(strstr(ref, want));
        snprintf(want, sizeof(want), "public key SHA-256 digest: %s\n", g.cert.key_sha256);
        CHECK(strstr(ref, want));
        snprintf(want, sizeof(want), "key algorithm: %s\n", g.cert.key_alg);
        CHECK(strstr(ref, want));
        snprintf(want, sizeof(want), "key size (bits): %u\n", g.cert.key_bits);
        CHECK(strstr(ref, want));
    }
    // apksigner: v1 / v2 / v3 true, v3.1 false
    CHECK(v1 == 1 && v2 == 1 && v3 == 1 && v31 == 0);
    bool padding = false;
    for (u32 i = 0; i < si.block_count; ++i) padding |= si.blocks[i].id == 0x42726577;
    CHECK(padding);
    // v4: same signer certificate in the .idsig
    u64 vn;
    u8* idsig = read_fx("android/apk/fx.apk.idsig", &vn);
    ApkSigInfo s4 = {};
    CHECK(idsig && apk_v4_parse(idsig, vn, &s4) && s4.signer_count == 1 && s4.signers[0].scheme == APK_V4 &&
          s4.signers[0].have_cert && si.signer_count && !strcmp(s4.signers[0].cert.sha256, si.signers[0].cert.sha256));
    free(idsig);
    // The split apk: v1 + v2 + v3 as well.
    u64 sn;
    u8* split = read_fx("android/apk/fx-config.fr.apk", &sn);
    ContainerList sl;
    ApkSigInfo ss;
    CHECK(split && container_list(split, sn, &a, &sl, err, sizeof(err)) && apk_sig_parse(split, sn, &sl, &a, &ss) && ss.signer_count == 3);
    free(split);
    arena_free(&a);
    free(apk);
    free(ref);
}

TEST(test_dex_apk_manifest, "android: manifest summary vs aapt2 badging") {
    Program p;
    char path[512], err[256];
    u64 n;
    u8* data = mgfx_read(mgfx_path("android/apk/fx.apk", path, sizeof(path)), &n);
    if (!data || !program_open_buffer(&p, data, n, path, err, sizeof(err))) { CHECKF(false, "open: %s", err); free(data); return; }
    Arena a;
    arena_init(&a, 1 * GiB);
    MfSource s = { &p.img, p.payloads, p.payload_count, path, &a };
    MfDoc doc;
    mf_init(&doc, &a);
    mf_build_manifest(&s, &doc);
    auto value = [&](const char* sec, const char* key) -> const char* {
        const u32 x = mf_find(&doc, MF_ROOT, sec);
        const u32 k = x == MF_NONE ? MF_NONE : mf_find(&doc, x, key);
        return k == MF_NONE ? "" : doc.nodes.data[k].value ? doc.nodes.data[k].value : "";
    };
    auto list_has = [&](const char* sec, const char* key, const char* item) {
        const u32 x = mf_find(&doc, MF_ROOT, sec);
        const u32 l = x == MF_NONE ? MF_NONE : mf_find(&doc, x, key);
        for (u32 c = l == MF_NONE ? MF_NONE : doc.nodes.data[l].first_child; c != MF_NONE; c = doc.nodes.data[c].next)
            if (doc.nodes.data[c].value && strstr(doc.nodes.data[c].value, item)) return true;
        return false;
    };
    // aapt2 badging: package com.peregrine.apk, versionCode 7, versionName 1.2.3, min 24, target 36, label, debuggable,
    // launchable activity, permissions (READ_CONTACTS max 33), camera not required, native code arm64-v8a + x86_64
    CHECK(!strcmp(value("Android", "package"), "com.peregrine.apk"));
    CHECK(!strcmp(value("Android", "version code"), "7") && !strcmp(value("Android", "version name"), "1.2.3"));
    CHECK(!strcmp(value("Android", "min sdk"), "24") && !strcmp(value("Android", "target sdk"), "36"));
    CHECK(!strncmp(value("Android", "label"), "Peregrine Fixture", 17));
    CHECK(!strcmp(value("Android", "debuggable"), "true") && !strcmp(value("Android", "usesCleartextTraffic"), "true"));
    CHECK(!strcmp(value("Android", "launcher activity"), "com.peregrine.apk.MainActivity"));
    CHECK(list_has("Android", "permissions", "android.permission.INTERNET") &&
          list_has("Android", "permissions", "android.permission.READ_CONTACTS (max sdk 33)"));
    CHECK(list_has("Android", "declared permissions", "com.peregrine.apk.permission.SYNC (signature)"));
    CHECK(list_has("Android", "features", "android.hardware.camera (not required)"));
    CHECK(list_has("Android", "receivers", "com.peregrine.apk.BootReceiver [exported] {BOOT_COMPLETED}"));
    CHECK(list_has("Android", "services", "com.peregrine.apk.SyncService permission=com.peregrine.apk.permission.SYNC"));
    CHECK(list_has("Android", "providers", "authorities=com.peregrine.apk.data"));
    CHECK(list_has("Android", "activities", "VIEW/DEFAULT,BROWSABLE https://example.com/app*"));
    CHECK(strstr(value("Android", "native code"), "arm64-v8a") && strstr(value("Android", "native code"), "x86_64"));
    CHECK(!strcmp(value("Android", "dex files"), "2") && !strcmp(value("Dex", "files"), "2"));
    CHECK(strstr(value("Signing", "schemes"), "v1") && strstr(value("Signing", "schemes"), "v3"));
    mf_free(&doc);
    program_close(&p);
    // xapk / apks: the base apk opens as the dex bundle.
    static const char* const splits[] = { "android/apk/fx.xapk", "android/apk/fx.apks" };
    for (const char* f : splits) {
        u64 xn;
        u8* x = mgfx_read(mgfx_path(f, path, sizeof(path)), &xn);
        Program q;
        const bool ok = x && program_open_buffer(&q, x, xn, path, err, sizeof(err));
        CHECKF(ok && q.img.format == FMT_BUNDLE && q.img.isa == ISA_DALVIK, "%s: %s", f, ok ? "not a dex bundle" : err);
        if (ok) program_close(&q);
        free(x);
    }
    arena_free(&a);
    free(data);
}

// ---- malformed binary XML (malware tricks) ----

namespace {

// Minimal binary XML writer: string pool (UTF-16 or UTF-8), resource map, one namespace, elements with attributes.
struct AxW {
    u8 buf[8192];
    u32 n;
    void u16v(u32 v) { buf[n++] = (u8)v; buf[n++] = (u8)(v >> 8); }
    void u32v(u32 v) { u16v(v & 0xFFFF); u16v(v >> 16); }
    void at32(u32 at, u32 v) { buf[at] = (u8)v; buf[at + 1] = (u8)(v >> 8); buf[at + 2] = (u8)(v >> 16); buf[at + 3] = (u8)(v >> 24); }
};

// strings: 0 "" (obfuscated attribute name), 1 "manifest", 2 "package", 3 "com.evil", 4 android ns, 5 "android",
// 6 "versionCode"; res map: string 0 -> 0x0101021b (versionCode), string 6 -> 0 (none)
u32 build_axml(AxW* w, bool utf8, u32 attr_size, bool bad_sizes) {
    static const char* const strs[] = { "", "manifest", "package", "com.evil", "http://schemas.android.com/apk/res/android", "android", "versionCode" };
    w->n = 0;
    w->u16v(0x0003); w->u16v(8); w->u32v(0);                  // file header, size patched
    const u32 pool = w->n;
    w->u16v(0x0001); w->u16v(28); w->u32v(0);
    w->u32v(7); w->u32v(0); w->u32v(utf8 ? 0x100 : 0); w->u32v(28 + 7 * 4); w->u32v(0);
    const u32 offs = w->n;
    for (u32 i = 0; i < 7; ++i) w->u32v(0);
    const u32 data = w->n;
    for (u32 i = 0; i < 7; ++i) {
        w->at32(offs + i * 4, w->n - data);
        const u32 len = (u32)strlen(strs[i]);
        if (utf8) { w->buf[w->n++] = (u8)len; w->buf[w->n++] = (u8)len; memcpy(w->buf + w->n, strs[i], len); w->n += len; w->buf[w->n++] = 0; }
        else { w->u16v(len); for (u32 k = 0; k < len; ++k) w->u16v((u8)strs[i][k]); w->u16v(0); }
    }
    while (w->n & 3) w->buf[w->n++] = 0;
    w->at32(pool + 4, w->n - pool);
    if (bad_sizes) { w->at32(pool + 12, 0x7FFFFFF0); w->at32(pool + 24, 0xFFFFFF00); }   // absurd style count / offset
    // resource map
    w->u16v(0x0180); w->u16v(8); w->u32v(8 + 4); w->u32v(0x0101021b);
    // junk chunk of an unknown type
    w->u16v(0x7777); w->u16v(8); w->u32v(16); w->u32v(0xDEADBEEF); w->u32v(0);
    // namespace
    w->u16v(0x0100); w->u16v(16); w->u32v(24); w->u32v(1); w->u32v(0xFFFFFFFF); w->u32v(5); w->u32v(4);
    // <manifest android:(name 0 -> versionCode)=7 package="com.evil">
    const u32 el = w->n;
    w->u16v(0x0102); w->u16v(16); w->u32v(0); w->u32v(1); w->u32v(0xFFFFFFFF);
    w->u32v(0xFFFFFFFF); w->u32v(1); w->u16v(20); w->u16v(attr_size); w->u16v(2); w->u16v(0); w->u16v(0); w->u16v(0);
    w->u32v(4); w->u32v(0); w->u32v(0xFFFFFFFF); w->u16v(8); w->buf[w->n++] = 0; w->buf[w->n++] = 0x10; w->u32v(7);
    for (u32 k = 20; k < attr_size; ++k) w->buf[w->n++] = 0xCC;
    w->u32v(0xFFFFFFFF); w->u32v(2); w->u32v(3); w->u16v(8); w->buf[w->n++] = 0; w->buf[w->n++] = 0x03; w->u32v(3);
    for (u32 k = 20; k < attr_size; ++k) w->buf[w->n++] = 0xCC;
    w->at32(el + 4, w->n - el);
    // no end element, no end namespace (truncated document)
    w->at32(4, bad_sizes ? w->n + 1000 : w->n);
    return w->n;
}

}  // namespace

TEST(test_dex_axml_malformed, "android: malformed binary XML degrades") {
    for (u32 variant = 0; variant < 8; ++variant) {
        AxW w;
        const bool utf8 = variant & 1, bad = variant & 2;
        const u32 asize = variant & 4 ? 28 : 20;
        const u32 n = build_axml(&w, utf8, asize, bad);
        Arena a;
        arena_init(&a, 256 * MiB);
        AxmlDoc d;
        const bool ok = axml_parse(w.buf, n, &a, &d);
        CHECKF(ok && d.node_count == 1 && d.attr_count == 2, "variant %u", variant);
        if (ok) {
            // The empty attribute name resolves through the resource map to android:versionCode.
            const AxmlAttr* vc = axml_find_attr(&d, 0, "versionCode");
            const AxmlAttr* pk = axml_find_attr(&d, 0, "package");
            char t[64];
            CHECKF(vc && axml_attr_text(&d, vc, t, sizeof(t)) && !strcmp(t, "7"), "variant %u: versionCode", variant);
            CHECKF(pk && axml_attr_text(&d, pk, t, sizeof(t)) && !strcmp(t, "com.evil"), "variant %u: package", variant);
            CHECK(d.warnings[0]);                                // junk chunk / unclosed element reported
            u64 len;
            char* xml = axml_to_xml(&d, &len);
            CHECK(xml && strstr(xml, "android:versionCode=\"7\""));
            free(xml);
        }
        // Every truncation: no crash, never more nodes than chunks.
        for (u32 cut = 0; cut < n; cut += 3) {
            AxmlDoc t;
            if (axml_parse(w.buf, cut, &a, &t)) CHECK(t.node_count <= 1);
        }
        arena_free(&a);
    }
}

// ---- fuzz targets ----

static u8* fuzz_seed_axml(u64* size) { return read_fx("android/apk/AndroidManifest.axml", size); }
static void fuzz_run_axml(const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 256 * MiB)) return;
    AxmlDoc doc;
    if (axml_parse(d, n, &a, &doc)) {
        u64 len;
        free(axml_to_xml(&doc, &len));
        free(axml_to_tree(&doc, &len));
        for (u32 i = 0; i < doc.node_count; ++i) axml_find_attr(&doc, i, "name");
    }
    arena_free(&a);
}
FUZZ_TARGET(s_fuzz_axml, "android binary XML", fuzz_seed_axml, fuzz_run_axml);

static u8* fuzz_seed_arsc(u64* size) { return read_fx("android/apk/resources.arsc", size); }
static void fuzz_run_arsc(const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 256 * MiB)) return;
    ArscTable t;
    if (arsc_parse(d, n, &a, &t))
        for (u32 i = 0; i < t.entry_count; ++i) {
            char b[512];
            arsc_name(&t, t.entries[i].id, b, sizeof(b));
            arsc_value_text(&t, t.entries[i].value, true, b, sizeof(b));
            arsc_resolve_text(&t, t.entries[i].id, b, sizeof(b));
        }
    arena_free(&a);
}
FUZZ_TARGET(s_fuzz_arsc, "android resources.arsc", fuzz_seed_arsc, fuzz_run_arsc);

// The split apk is small and stored mostly uncompressed: mutations reach the signing block and the manifest.
static u8* fuzz_seed_apk(u64* size) { return read_fx("android/apk/fx-config.fr.apk", size); }
static void fuzz_run_apk(const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 256 * MiB)) return;
    ApkView v;
    if (apk_view_from_bytes(d, n, &a, &v)) {
        ApkSigInfo si;
        apk_sig_parse(d, n, v.list, &a, &si);
        apk_components(&v, [](void*, const ApkComponent*) {}, nullptr);
    } else {
        ApkSigInfo si;
        apk_sig_parse(d, n, nullptr, &a, &si);
    }
    ApkSigInfo s4 = {};
    apk_v4_parse(d, n, &s4);
    arena_free(&a);
}
FUZZ_TARGET(s_fuzz_apk, "apk signing + manifest", fuzz_seed_apk, fuzz_run_apk);
