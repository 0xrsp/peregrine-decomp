// Android apk view + providers (apk.h, docs/MANAGED.md §3.3): manifest summary (package, versions, SDKs, label,
// flags, permissions, features, components with exported state and intent filters, meta-data, native ABIs, dex,
// splits, signing), resources.arsc entries for `resources`, and `android` metadata tables.
#include "fmt/android/apk.h"
#include "fmt/android/apk_sign.h"
#include "fmt/ct.h"
#include "fmt/mf.h"
#include "fmt/vm/dex.h"
#include "core/arena.h"
#include "core/file.h"
#include "core/json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

u32 find_entry(const ContainerList* l, const char* path) {
    for (u32 i = 0; i < l->count; ++i)
        if (l->entries[i].path && !strcmp(l->entries[i].path, path)) return i;
    return CE_NONE;
}

bool is_apk_list(const ContainerList* l) { return l->kind == CT_ZIP && find_entry(l, "AndroidManifest.xml") != CE_NONE; }

bool extract(const ContainerList* l, u32 i, Arena* a, const u8** d, u64* n) {
    char err[128];
    return i != CE_NONE && container_extract(l, i, a, 256 * MiB, d, n, err, sizeof(err));
}

void parse_parts(ApkView* v, Arena* a) {
    const u8* d;
    u64 n;
    if (extract(v->list, find_entry(v->list, "AndroidManifest.xml"), a, &d, &n)) v->have_manifest = axml_parse(d, n, a, &v->manifest);
    if (extract(v->list, find_entry(v->list, "resources.arsc"), a, &d, &n)) v->have_arsc = arsc_parse(d, n, a, &v->arsc);
}

// The apk inside a .xapk / .apks listing (the default member: base apk).
bool open_nested(ApkView* v, const ContainerList* outer, Arena* a) {
    const u32 m = container_default_member(outer);
    const u8* d;
    u64 n;
    if (m == CE_NONE || !extract(outer, m, a, &d, &n)) return false;
    char err[128];
    if (!container_list(d, n, a, &v->own, err, sizeof(err)) || !is_apk_list(&v->own)) return false;
    v->list = &v->own;
    v->outer = outer;
    v->outer_member = m;
    return true;
}

// Short intent names: android.intent.action.MAIN -> MAIN.
const char* short_intent(const char* s) {
    if (!strncmp(s, "android.intent.action.", 22)) return s + 22;
    if (!strncmp(s, "android.intent.category.", 24)) return s + 24;
    return s;
}

struct Out {
    char* buf;
    u32 cap, n;
    void str(const char* s) {
        const u32 len = (u32)strlen(s);
        if (!cap || n + 1 >= cap) return;
        const u32 k = len < cap - 1 - n ? len : cap - 1 - n;
        memcpy(buf + n, s, k);
        n += k;
        buf[n] = 0;
    }
};

u32 attr(const ApkView* v, u32 node, const char* name, char* buf, u32 cap) {
    buf[0] = 0;
    const AxmlAttr* a = axml_find_attr(&v->manifest, node, name);
    return a ? axml_attr_text(&v->manifest, a, buf, cap, v->have_arsc ? apk_resolve_ref : nullptr, (void*)&v->arsc) : 0;
}

bool attr_bool(const ApkView* v, u32 node, const char* name, bool* out) {
    const AxmlAttr* a = axml_find_attr(&v->manifest, node, name);
    if (!a) return false;
    if (a->value.type == AXV_INT_BOOLEAN || a->value.type == AXV_INT_DEC) { *out = a->value.data != 0; return true; }
    char t[16];
    axml_attr_text(&v->manifest, a, t, sizeof(t));
    *out = !strcmp(t, "true");
    return true;
}

bool is_named(const ApkView* v, u32 node, const char* name) {
    char t[64];
    return v->manifest.nodes[node].kind == AXN_ELEMENT && axml_node_name(&v->manifest, node, t, sizeof(t)) && !strcmp(t, name);
}

// First child element named `name`, AXML_NONE.
u32 child(const ApkView* v, u32 node, const char* name) {
    if (node >= v->manifest.node_count) return AXML_NONE;
    for (u32 c = v->manifest.nodes[node].first_child; c != AXML_NONE; c = v->manifest.nodes[c].next)
        if (is_named(v, c, name)) return c;
    return AXML_NONE;
}

u32 root(const ApkView* v) {
    for (u32 i = 0; i < v->manifest.node_count; ++i)
        if (v->manifest.nodes[i].parent == AXML_NONE && v->manifest.nodes[i].kind == AXN_ELEMENT) return i;
    return AXML_NONE;
}

// ".Main" / "Main" -> package-qualified.
void qualify(const char* pkg, const char* name, char* out, u32 cap) {
    if (name[0] == '.') snprintf(out, cap, "%s%s", pkg, name);
    else if (!strchr(name, '.') && pkg[0]) snprintf(out, cap, "%s.%s", pkg, name);
    else snprintf(out, cap, "%s", name);
}

// "ACTION,ACTION/CATEGORY,CATEGORY scheme://host:port/path*" per intent filter, "; "-separated.
void filters_text(const ApkView* v, u32 comp, char* buf, u32 cap) {
    Out o = { buf, cap, 0 };
    buf[0] = 0;
    for (u32 f = v->manifest.nodes[comp].first_child; f != AXML_NONE; f = v->manifest.nodes[f].next) {
        if (!is_named(v, f, "intent-filter")) continue;
        if (o.n) o.str("; ");
        char t[512];
        static const char* const lists[2] = { "action", "category" };
        for (u32 pass = 0; pass < 2; ++pass) {                  // actions, then "/" categories
            bool first = true;
            for (u32 c = v->manifest.nodes[f].first_child; c != AXML_NONE; c = v->manifest.nodes[c].next) {
                if (!is_named(v, c, lists[pass])) continue;
                attr(v, c, "name", t, sizeof(t));
                o.str(first ? (pass ? "/" : "") : ",");
                o.str(short_intent(t));
                first = false;
            }
        }
        for (u32 c = v->manifest.nodes[f].first_child; c != AXML_NONE; c = v->manifest.nodes[c].next) {
            if (!is_named(v, c, "data")) continue;
            char scheme[64], host[128], port[16], path[256];
            attr(v, c, "scheme", scheme, sizeof(scheme));
            attr(v, c, "host", host, sizeof(host));
            attr(v, c, "port", port, sizeof(port));
            if (!attr(v, c, "path", path, sizeof(path)) && attr(v, c, "pathPrefix", path, sizeof(path))) {
                const size_t pl = strlen(path);
                if (pl + 1 < sizeof(path)) { path[pl] = '*'; path[pl + 1] = 0; }
            }
            else if (!path[0]) attr(v, c, "pathPattern", path, sizeof(path));
            o.str(" ");
            if (scheme[0]) { o.str(scheme); o.str("://"); }
            o.str(host);
            if (port[0]) { o.str(":"); o.str(port); }
            o.str(path);
            if (attr(v, c, "mimeType", t, sizeof(t))) { o.str(" type="); o.str(t); }
        }
    }
}

// Dex members of the apk itself (the loaded module may be a single member opened with --member).
void dex_summary(const ApkView* v, MfDoc* d, u32 sec) {
    u32 n = 0;
    for (u32 i = 0; i < v->list->count; ++i) {
        const char* p = v->list->entries[i].path;
        const size_t len = p ? strlen(p) : 0;
        n += p && !strchr(p, '/') && len > 4 && !_stricmp(p + len - 4, ".dex");
    }
    mf_kvf(d, sec, "dex files", "%u", n);
}

void signing_section(const MfSource* s, const ApkView* v, MfDoc* d) {
    ApkSigInfo si;
    apk_sig_parse(v->list->src, v->list->src_size, v->list, s->arena, &si);
    // v4: <file>.idsig next to a directly opened apk
    if (s->path && !v->outer) {
        char p[1100];
        snprintf(p, sizeof(p), "%s.idsig", s->path);
        wchar_t w[1100];
        MappedFile f;
        if (wide_from_utf8(w, 1100, p) && file_map(&f, w)) {
            apk_v4_parse(f.data, f.size, &si);
            file_unmap(&f);
        }
    }
    if (!si.has_block && !si.signer_count) return;
    const u32 sec = mf_section_get(d, MF_ROOT, "Signing");
    bool v1 = false, v2 = false, v3 = false, v31 = false, v4 = false;
    for (u32 i = 0; i < si.signer_count; ++i) {
        const u8 k = si.signers[i].scheme;
        v1 |= k == APK_V1; v2 |= k == APK_V2; v3 |= k == APK_V3; v31 |= k == APK_V31; v4 |= k == APK_V4;
    }
    mf_kvf(d, sec, "schemes", "%s%s%s%s%s", v1 ? "v1 " : "", v2 ? "v2 " : "", v3 ? "v3 " : "", v31 ? "v3.1 " : "", v4 ? "v4" : "");
    if (si.has_block) {
        mf_kvf(d, sec, "signing block", "0x%llX, %llu bytes", (unsigned long long)si.block_off, (unsigned long long)si.block_size);
        const u32 l = mf_list(d, sec, "blocks");
        for (u32 i = 0; i < si.block_count; ++i) {
            const char* nm = apk_block_name(si.blocks[i].id);
            mf_itemf(d, l, "0x%08x %s (%u bytes)", si.blocks[i].id, nm ? nm : "unknown", si.blocks[i].size);
        }
    }
    for (u32 i = 0; i < si.signer_count; ++i) {
        const ApkSigner& g = si.signers[i];
        char key[48];
        const u8 k = g.scheme;
        snprintf(key, sizeof(key), "signer %u (%s)", i + 1, k == APK_V1 ? "v1" : k == APK_V2 ? "v2" : k == APK_V3 ? "v3" : k == APK_V31 ? "v3.1" : "v4");
        const u32 ss = mf_section(d, sec, key);
        if (g.source[0]) mf_kv(d, ss, "file", g.source);
        if (g.have_cert) {
            mf_kv(d, ss, "subject", g.cert.subject);
            if (strcmp(g.cert.issuer, g.cert.subject)) mf_kv(d, ss, "issuer", g.cert.issuer);
            mf_kvf(d, ss, "validity", "%s .. %s", g.cert.not_before, g.cert.not_after);
            mf_kvf(d, ss, "key", "%s %u", g.cert.key_alg, g.cert.key_bits);
            mf_kv(d, ss, "cert sha256", g.cert.sha256);
            mf_kv(d, ss, "cert sha1", g.cert.sha1);
        }
        if (g.algs[0]) mf_kv(d, ss, "algorithms", g.algs);
        if (k == APK_V3 || k == APK_V31) mf_kvf(d, ss, "sdk range", "%u .. %u", g.min_sdk, g.max_sdk);
    }
    if (si.warnings[0]) mf_kv(d, sec, "warnings", si.warnings);
}

void xapk_section(const MfSource* s, const ApkView* v, MfDoc* d) {
    const u32 sec = mf_section_get(d, MF_ROOT, v->outer->subkind == CTS_XAPK ? "XAPK" : "APKS");
    mf_kv(d, sec, "base apk", v->outer->entries[v->outer_member].path);
    const u32 l = mf_list(d, sec, "apks");
    for (u32 i = 0; i < v->outer->count; ++i)
        if (v->outer->entries[i].flags & CE_CONTAINER) mf_item(d, l, v->outer->entries[i].path);
    const u8* j;
    u64 jn;
    if (!extract(v->outer, find_entry(v->outer, "manifest.json"), s->arena, &j, &jn) || jn > (16u << 20)) return;
    JsonDoc doc = {};
    if (json_parse(&doc, (const char*)j, (u32)jn) && json_kind(&doc, 0) == JSON_OBJECT) {
        for (u32 c = json_node(&doc, 0)->first; c != JSON_NONE; c = json_node(&doc, c)->next) {
            const u8 k = json_kind(&doc, c);
            if (k == JSON_STRING || k == JSON_NUMBER) mf_kv(d, sec, json_key(&doc, c), json_str(&doc, c));
            else if (k == JSON_TRUE || k == JSON_FALSE) mf_kv(d, sec, json_key(&doc, c), k == JSON_TRUE ? "true" : "false");
        }
    }
    json_free(&doc);
}

struct CompCtx {
    MfDoc* d;
    u32 lists[5];
    u32 sec;
};

bool apk_manifest(const MfSource* s, MfDoc* d) {
    ApkView v;
    if (!apk_view_open(s, &v)) return false;
    const u32 sec = mf_section_get(d, MF_ROOT, "Android");
    char t[512], pkg[256] = "";
    const u32 r = v.have_manifest ? root(&v) : AXML_NONE;
    if (r != AXML_NONE) {
        apk_package(&v, pkg, sizeof(pkg));
        mf_kv(d, sec, "package", pkg);
        if (attr(&v, r, "versionCode", t, sizeof(t))) mf_kv(d, sec, "version code", t);
        if (attr(&v, r, "versionName", t, sizeof(t))) mf_kv(d, sec, "version name", t);
        const u32 sdk = child(&v, r, "uses-sdk");
        if (sdk != AXML_NONE) {
            if (attr(&v, sdk, "minSdkVersion", t, sizeof(t))) mf_kv(d, sec, "min sdk", t);
            if (attr(&v, sdk, "targetSdkVersion", t, sizeof(t))) mf_kv(d, sec, "target sdk", t);
            if (attr(&v, sdk, "maxSdkVersion", t, sizeof(t))) mf_kv(d, sec, "max sdk", t);
        }
        if (attr(&v, r, "compileSdkVersion", t, sizeof(t))) mf_kv(d, sec, "compile sdk", t);
        if (attr(&v, r, "sharedUserId", t, sizeof(t))) mf_kv(d, sec, "shared user id", t);
        const u32 app = child(&v, r, "application");
        if (app != AXML_NONE) {
            if (attr(&v, app, "label", t, sizeof(t))) {
                char val[256];
                const AxmlAttr* a = axml_find_attr(&v.manifest, app, "label");
                if (v.have_arsc && a && a->value.type == AXV_REFERENCE && arsc_resolve_text(&v.arsc, a->value.data, val, sizeof(val)))
                    mf_kvf(d, sec, "label", "%s (%s)", val, t);
                else mf_kv(d, sec, "label", t);
            }
            if (attr(&v, app, "name", t, sizeof(t))) { char q[300]; qualify(pkg, t, q, sizeof(q)); mf_kv(d, sec, "application class", q); }
            if (attr(&v, app, "icon", t, sizeof(t))) mf_kv(d, sec, "icon", t);
            static const char* const flags[] = { "debuggable", "usesCleartextTraffic", "allowBackup", "extractNativeLibs",
                                                 "testOnly", "hasCode", "largeHeap", "requestLegacyExternalStorage" };
            for (const char* f : flags) {
                bool b;
                if (attr_bool(&v, app, f, &b)) mf_kv(d, sec, f, b ? "true" : "false");
            }
            if (attr(&v, app, "networkSecurityConfig", t, sizeof(t))) mf_kv(d, sec, "network security config", t);
            if (attr(&v, app, "appComponentFactory", t, sizeof(t))) mf_kv(d, sec, "app component factory", t);
        }
        // Permissions + features
        const u32 perms = mf_list(d, sec, "permissions");
        const u32 decl = mf_list(d, sec, "declared permissions");
        const u32 feats = mf_list(d, sec, "features");
        for (u32 c = v.manifest.nodes[r].first_child; c != AXML_NONE; c = v.manifest.nodes[c].next) {
            if (!attr(&v, c, "name", t, sizeof(t))) continue;
            char extra[64];
            if (is_named(&v, c, "uses-permission") || is_named(&v, c, "uses-permission-sdk-23")) {
                if (attr(&v, c, "maxSdkVersion", extra, sizeof(extra))) mf_itemf(d, perms, "%s (max sdk %s)", t, extra);
                else mf_item(d, perms, t);
            } else if (is_named(&v, c, "permission")) {
                const AxmlAttr* pl = axml_find_attr(&v.manifest, c, "protectionLevel");
                static const char* const levels[] = { "normal", "dangerous", "signature", "signatureOrSystem", "internal" };
                static const struct { u32 bit; const char* name; } pflags[] = {
                    { 0x10, "privileged" }, { 0x20, "development" }, { 0x40, "appop" }, { 0x80, "pre23" },
                    { 0x100, "installer" }, { 0x200, "verifier" }, { 0x400, "preinstalled" }, { 0x800, "setup" },
                    { 0x1000, "instant" }, { 0x2000, "runtime" }, { 0x4000, "oem" }, { 0x8000, "vendorPrivileged" },
                    { 0x10000, "textClassifier" }, { 0x40000, "configurator" }, { 0x80000, "incidentReportApprover" },
                    { 0x100000, "appPredictor" }, { 0x800000, "companion" }, { 0x1000000, "retailDemo" },
                    { 0x2000000, "recents" }, { 0x4000000, "role" }, { 0x8000000, "knownSigner" },
                };
                if (pl && pl->value.type != AXV_STRING) {
                    const u32 lv = pl->value.data;
                    const u32 base = lv & 0x0F;
                    char pbuf[256];
                    int k = snprintf(pbuf, sizeof(pbuf), "%s", base < ARRAY_COUNT(levels) ? levels[base] : "unknown");
                    for (const auto& f : pflags)
                        if ((lv & f.bit) && k > 0 && (u32)k + 4 < sizeof(pbuf))
                            k += snprintf(pbuf + k, sizeof(pbuf) - (u32)k, "|%s", f.name);
                    mf_itemf(d, decl, "%s (%s)", t, pbuf);
                } else {
                    mf_item(d, decl, t);
                }
            } else if (is_named(&v, c, "uses-feature")) {
                bool req = true;
                attr_bool(&v, c, "required", &req);
                mf_itemf(d, feats, "%s%s", t, req ? "" : " (not required)");
            }
        }
        // Components
        CompCtx cc = { d, {}, sec };
        static const char* const kinds[5] = { "activities", "services", "receivers", "providers", "meta-data" };
        for (u32 i = 0; i < 5; ++i) cc.lists[i] = mf_list(d, sec, kinds[i]);
        char launcher[256] = "";
        struct L { CompCtx* cc; char* launcher; const ApkView* v; };
        L lc = { &cc, launcher, &v };
        apk_components(&v, [](void* user, const ApkComponent* c) {
            L* l = (L*)user;
            const u32 list = !strncmp(c->kind, "activity", 8) ? 0 : !strcmp(c->kind, "service") ? 1 : !strcmp(c->kind, "receiver") ? 2 : 3;
            char line[1200];
            snprintf(line, sizeof(line), "%s%s%s%s%s%s%s%s%s", c->name, c->exported ? (c->exported_explicit ? " [exported]" : " [exported: intent filter]") : "",
                     c->permission[0] ? " permission=" : "", c->permission, c->extra[0] ? " " : "", c->extra,
                     c->filters[0] ? " {" : "", c->filters, c->filters[0] ? "}" : "");
            mf_item(l->cc->d, l->cc->lists[list], line);
            if (!l->launcher[0] && strstr(c->filters, "MAIN/LAUNCHER")) snprintf(l->launcher, 256, "%s", c->name);
        }, &lc);
        if (launcher[0]) mf_kv(d, sec, "launcher activity", launcher);
        if (app != AXML_NONE)
            for (u32 c = v.manifest.nodes[app].first_child; c != AXML_NONE; c = v.manifest.nodes[c].next) {
                if (!is_named(&v, c, "meta-data") || !attr(&v, c, "name", t, sizeof(t))) continue;
                char val[256] = "";
                if (!attr(&v, c, "value", val, sizeof(val))) attr(&v, c, "resource", val, sizeof(val));
                mf_itemf(d, cc.lists[4], "%s = %s", t, val);
            }
        if (v.manifest.warnings[0]) mf_kv(d, sec, "binary XML warnings", v.manifest.warnings);
    } else {
        mf_kv(d, sec, "manifest", "AndroidManifest.xml missing or unreadable");
    }
    // Native code: lib/<abi>/ (x86 / x86_64 libraries open as ELF members; ARM ones are listed only).
    char abis[256] = "";
    Out ao = { abis, (u32)sizeof(abis), 0 };
    for (u32 i = 0; i < v.list->count; ++i) {
        const char* p = v.list->entries[i].path;
        if (!p || strncmp(p, "lib/", 4)) continue;
        const char* e = strchr(p + 4, '/');
        if (!e || e == p + 4 || (u32)(e - p - 4) > 40) continue;
        char abi[48];
        snprintf(abi, sizeof(abi), "%.*s", (int)(e - p - 4), p + 4);
        bool have = false;
        for (const char* q = abis; *q;) {
            const char* comma = strstr(q, ", ");
            const size_t tlen = comma ? (size_t)(comma - q) : strlen(q);
            if (tlen == strlen(abi) && !memcmp(q, abi, tlen)) { have = true; break; }
            if (!comma) break;
            q = comma + 2;
        }
        if (!have) { if (ao.n) ao.str(", "); ao.str(abi); }
    }
    if (abis[0]) mf_kv(d, sec, "native code", abis);
    dex_summary(&v, d, sec);
    if (v.have_arsc) mf_kvf(d, sec, "resources", "%u entries, %u packages, %u configurations", v.arsc.entry_count, v.arsc.pkg_count, v.arsc.config_count);
    if (v.outer) xapk_section(s, &v, d);
    signing_section(s, &v, d);
    return true;
}

const MfManifestProvider s_apk_mf = { "AndroidManifest.xml", 100, apk_manifest };
MF_MANIFEST_REGISTER(s_apk_mf);

// ---- resources ----

bool apk_res_applies(const MfSource* s) {
    for (u32 i = 0; i < s->payload_count; ++i)
        if (is_apk_list(&s->payloads[i]) || s->payloads[i].subkind == CTS_XAPK || s->payloads[i].subkind == CTS_APKS) return true;
    return false;
}

bool apk_res_list(const MfSource* s, MfResList* out) {
    ApkView v;
    if (!apk_view_open(s, &v) || !v.have_arsc) return false;
    for (u32 i = 0; i < v.arsc.entry_count; ++i) {
        const ArscEntry& e = v.arsc.entries[i];
        char nm[300], cfg[128], val[512];
        arsc_name(&v.arsc, e.id, nm, sizeof(nm));
        const char* c = e.config < v.arsc.config_count ? v.arsc.configs[e.config].name : "";
        if (c[0]) snprintf(cfg, sizeof(cfg), "%s (%s)", nm, c);
        else snprintf(cfg, sizeof(cfg), "%s", nm);
        if (e.flags & 1) snprintf(val, sizeof(val), "(bag, %u items)", e.map_count);
        else arsc_value_text(&v.arsc, e.value, true, val, sizeof(val));
        char idt[16];
        snprintf(idt, sizeof(idt), "0x%08x", e.id);
        MfResource r = {};
        r.name = arena_strdup(s->arena, cfg, strlen(cfg));
        r.type = arena_strdup(s->arena, idt, strlen(idt));
        r.rva = RVA_NONE;
        r.note = arena_strdup(s->arena, val, strlen(val));
        if (!mf_res_add(out, r)) return false;
    }
    return true;
}

const MfResProvider s_arsc_res = { "Android resources", apk_res_applies, apk_res_list };
MF_RES_REGISTER(s_arsc_res);

// ---- metadata tables: android.components, android.arsc ----

struct TabState {
    ApkView v;
    ApkComponent* comps; u32 comp_count;
};

void* tab_open(const MfSource* s) {
    TabState* t = arena_push_array<TabState>(s->arena, 1);
    if (!t || !apk_view_open(s, &t->v)) return t;
    struct C { TabState* t; Arena* a; u32 cap; };
    C c = { t, s->arena, 0 };
    apk_components(&t->v, [](void* user, const ApkComponent* x) {
        C* c = (C*)user;
        if (c->t->comp_count == c->cap) {
            const u32 n = c->cap ? c->cap * 2 : 32;
            ApkComponent* p = arena_push_array<ApkComponent>(c->a, n);
            if (!p) return;
            if (c->t->comp_count) memcpy(p, c->t->comps, c->t->comp_count * sizeof(ApkComponent));
            c->t->comps = p;
            c->cap = n;
        }
        c->t->comps[c->t->comp_count++] = *x;
    }, &c);
    return t;
}

u32 comp_rows(const MfSource*, void* st) { return st ? ((TabState*)st)->comp_count : 0; }
bool comp_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char*, u32) {
    if (!st || row >= ((TabState*)st)->comp_count) return false;
    const ApkComponent& c = ((TabState*)st)->comps[row];
    switch (col) {
        case 0: out->str = c.kind; return true;
        case 1: out->str = c.name; return true;
        case 2: out->str = c.exported ? (c.exported_explicit ? "yes" : "implicit") : "no"; return true;
        case 3: out->str = c.permission; return true;
        case 4: out->str = c.filters; return true;
        case 5: out->str = c.extra; return true;
        default: return false;
    }
}

u32 arsc_rows(const MfSource*, void* st) { return st && ((TabState*)st)->v.have_arsc ? ((TabState*)st)->v.arsc.entry_count : 0; }
bool arsc_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    if (!st || !((TabState*)st)->v.have_arsc || row >= ((TabState*)st)->v.arsc.entry_count) return false;
    const ArscTable* t = &((TabState*)st)->v.arsc;
    const ArscEntry& e = t->entries[row];
    switch (col) {
        case 0: out->num = e.id; return true;
        case 1: out->str = e.config < t->config_count ? t->configs[e.config].name : ""; return true;
        case 2: arsc_name(t, e.id, buf, cap); out->str = buf; return true;
        case 3:
            if (e.flags & 1) snprintf(buf, cap, "(bag, %u items, parent 0x%08x)", e.map_count, e.parent);
            else arsc_value_text(t, e.value, true, buf, cap);
            out->str = buf;
            return true;
        default: return false;
    }
}

const MfColumn s_comp_cols[] = { { "kind", MFC_STR, -14 }, { "name", MFC_STR, -48 }, { "exported", MFC_STR, -8 },
                                 { "permission", MFC_STR, -24 }, { "intent filters", MFC_STR, -40 }, { "extra", MFC_STR, 0 } };
const MfColumn s_arsc_cols[] = { { "id", MFC_HEX, 10 }, { "config", MFC_STR, -12 }, { "name", MFC_STR, -32 }, { "value", MFC_STR, 0 } };
const MfTableDesc s_apk_tables[] = {
    { "components", "Manifest components: activities, services, receivers, providers", MF_COLS(s_comp_cols), comp_rows, comp_cell },
    { "arsc", "resources.arsc entries per configuration", MF_COLS(s_arsc_cols), arsc_rows, arsc_cell },
};
const MfTableProvider s_apk_tp = { "android", apk_res_applies, tab_open, MF_COLS(s_apk_tables) };
MF_TABLES_REGISTER(s_apk_tp);

}  // namespace

// ---- view ----

bool apk_view_from_bytes(const u8* d, u64 n, Arena* arena, ApkView* v) {
    *v = {};
    ContainerList* l = arena_push_array<ContainerList>(arena, 1);
    char err[128];
    if (!l || !container_list(d, n, arena, l, err, sizeof(err))) return false;
    if (is_apk_list(l)) v->list = l;
    else if ((l->subkind == CTS_XAPK || l->subkind == CTS_APKS) && open_nested(v, l, arena)) {}
    else return false;
    parse_parts(v, arena);
    return true;
}

bool apk_view_open(const MfSource* s, ApkView* v) {
    *v = {};
    // A member path (outer.xapk!base.apk): the apk is the member itself.
    if (s->img && s->img->member && s->payload_count && s->payloads[0].offset == 0) {
        const u8* d;
        u64 n;
        char err[128];
        if (ct_open_member(s->payloads[0].src, s->payloads[0].src_size, s->img->member, s->arena, &d, &n, err, sizeof(err)) &&
            apk_view_from_bytes(d, n, s->arena, v))
            return true;
        *v = {};
    }
    for (u32 i = 0; i < s->payload_count; ++i) {
        const ContainerList* l = &s->payloads[i];
        if (is_apk_list(l)) { v->list = l; break; }
        if ((l->subkind == CTS_XAPK || l->subkind == CTS_APKS) && open_nested(v, l, s->arena)) break;
    }
    if (!v->list) return false;
    parse_parts(v, s->arena);
    return true;
}

u32 apk_resolve_ref(void* user, u32 res_id, char* buf, u32 cap) {
    const ArscTable* t = (const ArscTable*)user;
    char nm[300];
    if (!t || !arsc_name(t, res_id, nm, sizeof(nm))) return 0;
    const int k = snprintf(buf, cap, "@%s", nm);
    return k > 0 ? ((u32)k < cap ? (u32)k : cap - 1) : 0;
}

u32 apk_package(const ApkView* v, char* buf, u32 cap) {
    buf[0] = 0;
    const u32 r = v->have_manifest ? root(v) : AXML_NONE;
    return r == AXML_NONE ? 0 : attr(v, r, "package", buf, cap);
}

u32 apk_components(const ApkView* v, void (*fn)(void* user, const ApkComponent* c), void* user) {
    const u32 r = v->have_manifest ? root(v) : AXML_NONE;
    const u32 app = r == AXML_NONE ? AXML_NONE : child(v, r, "application");
    if (app == AXML_NONE) return 0;
    char pkg[256];
    apk_package(v, pkg, sizeof(pkg));
    u32 n = 0;
    static const char* const kinds[] = { "activity", "activity-alias", "service", "receiver", "provider" };
    for (u32 c = v->manifest.nodes[app].first_child; c != AXML_NONE; c = v->manifest.nodes[c].next) {
        const char* kind = nullptr;
        for (const char* k : kinds)
            if (is_named(v, c, k)) kind = k;
        if (!kind) continue;
        ApkComponent x = {};
        x.kind = kind;
        x.node = c;
        char t[256];
        attr(v, c, "name", t, sizeof(t));
        qualify(pkg, t, x.name, sizeof(x.name));
        attr(v, c, "permission", x.permission, sizeof(x.permission));
        filters_text(v, c, x.filters, sizeof(x.filters));
        bool e;
        if (attr_bool(v, c, "exported", &e)) { x.exported = e; x.exported_explicit = true; }
        else x.exported = x.filters[0] != 0 || (!strcmp(kind, "provider"));   // pre-API 31 defaults (providers: < API 17)
        if (!strcmp(kind, "provider") && attr(v, c, "authorities", t, sizeof(t))) snprintf(x.extra, sizeof(x.extra), "authorities=%s", t);
        else if (!strcmp(kind, "activity-alias") && attr(v, c, "targetActivity", t, sizeof(t))) {
            char q[256];
            qualify(pkg, t, q, sizeof(q));
            snprintf(x.extra, sizeof(x.extra), "target=%s", q);
        }
        if (attr(v, c, "process", t, sizeof(t))) {
            const size_t used = strlen(x.extra);
            snprintf(x.extra + used, sizeof(x.extra) - used, "%sprocess=%s", used ? " " : "", t);
        }
        fn(user, &x);
        ++n;
    }
    return n;
}
