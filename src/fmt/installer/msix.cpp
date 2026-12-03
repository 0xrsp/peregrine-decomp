// MSIX / AppX packages and bundles (docs/MANAGED.md §3.11): a zip (CT_ZIP, subkind CTS_MSIX) with AppxManifest.xml or
// AppxMetadata/AppxBundleManifest.xml. The manifest provider reads identity, properties, target device families,
// dependencies, capabilities (restricted ones marked), applications and their extensions, bundle packages, and whether
// the package is signed. A small tolerant XML reader (elements, attributes, text; namespaces matched by local name).
#include "fmt/installer/installer_util.h"
#include "fmt/mf.h"
#include "fmt/container.h"
#include "core/arena.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 MAX_XML = 16 * 1024 * 1024;
constexpr u32 MAX_DEPTH = 64;
constexpr u32 MAX_ATTRS = 32;

struct MsixAttr {
    const char* name;           // as written ("Name", "uap:Foo")
    const char* value;          // entities decoded
};

struct MsixElem {
    const char* name;           // qualified name
    const char* local;          // after the prefix
    MsixAttr attrs[MAX_ATTRS];
    u32 attr_count;
    const char* text;           // text before the first child / end tag (trimmed), or ""
    const char* parent;         // local name of the parent element, "" at the root
    const char* grandparent;
    u32 depth;
};

const char* local_of(const char* q) {
    const char* c = strrchr(q, ':');
    return c ? c + 1 : q;
}

const char* attr(const MsixElem* e, const char* local) {
    for (u32 i = 0; i < e->attr_count; ++i)
        if (!strcmp(local_of(e->attrs[i].name), local)) return e->attrs[i].value;
    return nullptr;
}

// Decodes &amp; &lt; &gt; &quot; &apos; &#N; &#xN; into the arena.
const char* decode_text(const char* s, u32 n, Arena* arena) {
    char* o = (char*)arena_push(arena, (u64)n + 1, 1);
    if (!o) return "";
    u32 k = 0;
    for (u32 i = 0; i < n;) {
        if (s[i] != '&') { o[k++] = s[i++]; continue; }
        const char* semi = (const char*)memchr(s + i, ';', n - i < 12 ? n - i : 12);
        if (!semi) { o[k++] = s[i++]; continue; }
        const u32 len = (u32)(semi - (s + i));
        u32 cp = 0;
        if (len == 4 && !memcmp(s + i, "&amp", 4)) cp = '&';
        else if (len == 3 && !memcmp(s + i, "&lt", 3)) cp = '<';
        else if (len == 3 && !memcmp(s + i, "&gt", 3)) cp = '>';
        else if (len == 5 && !memcmp(s + i, "&quot", 5)) cp = '"';
        else if (len == 5 && !memcmp(s + i, "&apos", 5)) cp = '\'';
        else if (len > 2 && s[i + 1] == '#') {
            const bool hex = s[i + 2] == 'x' || s[i + 2] == 'X';
            for (u32 j = hex ? 3 : 2; j < len; ++j) {
                const char c = s[i + j];
                const u32 d = c >= '0' && c <= '9' ? (u32)(c - '0') : hex && c >= 'a' && c <= 'f' ? (u32)(c - 'a' + 10)
                            : hex && c >= 'A' && c <= 'F' ? (u32)(c - 'A' + 10) : 99;
                if (d > (hex ? 15u : 9u) || cp > 0x10FFFF) { cp = 0; break; }
                cp = cp * (hex ? 16 : 10) + d;
            }
        }
        if (!cp || cp > 0x10FFFF) { o[k++] = s[i++]; continue; }
        if (cp < 0x80) o[k++] = (char)cp;
        else if (cp < 0x800) { o[k++] = (char)(0xC0 | cp >> 6); o[k++] = (char)(0x80 | (cp & 0x3F)); }
        else if (cp < 0x10000) { o[k++] = (char)(0xE0 | cp >> 12); o[k++] = (char)(0x80 | ((cp >> 6) & 0x3F)); o[k++] = (char)(0x80 | (cp & 0x3F)); }
        else { o[k++] = (char)(0xF0 | cp >> 18); o[k++] = (char)(0x80 | ((cp >> 12) & 0x3F)); o[k++] = (char)(0x80 | ((cp >> 6) & 0x3F)); o[k++] = (char)(0x80 | (cp & 0x3F)); }
        i += len + 1;
        if (k + 4 > n) break;                       // decoded text is never longer than the source
    }
    o[k] = 0;
    return o;
}

bool is_name_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ':' || c == '_' || c == '-' ||
           c == '.' || (u8)c >= 0x80;
}

// Walks every start element (callback with the element, its attributes and leading text). Tolerant: stops at the
// first malformed tag; never reads past `n`.
template <class F>
void xml_walk(const char* x, u32 n, Arena* arena, F&& fn) {
    const char* stack[MAX_DEPTH + 2];
    u32 depth = 0, overflow_depth = 0;
    u32 i = 0;
    while (i < n) {
        const char* lt = (const char*)memchr(x + i, '<', n - i);
        if (!lt) break;
        i = (u32)(lt - x);
        if (n - i >= 4 && !memcmp(x + i, "<!--", 4)) {
            const char* e = nullptr;
            for (u32 k = i + 4; k + 3 <= n; ++k)
                if (!memcmp(x + k, "-->", 3)) { e = x + k; break; }
            if (!e) break;
            i = (u32)(e - x) + 3;
            continue;
        }
        if (n - i >= 9 && !memcmp(x + i, "<![CDATA[", 9)) {
            const char* e = nullptr;
            for (u32 k = i + 9; k + 3 <= n; ++k)
                if (!memcmp(x + k, "]]>", 3)) { e = x + k; break; }
            if (!e) break;
            i = (u32)(e - x) + 3;
            continue;
        }
        if (n - i >= 2 && (x[i + 1] == '?' || x[i + 1] == '!')) {
            const char* gt = (const char*)memchr(x + i, '>', n - i);
            if (!gt) break;
            i = (u32)(gt - x) + 1;
            continue;
        }
        if (n - i >= 2 && x[i + 1] == '/') {
            const char* gt = (const char*)memchr(x + i, '>', n - i);
            if (!gt) break;
            if (overflow_depth) --overflow_depth;
            else if (depth) --depth;
            i = (u32)(gt - x) + 1;
            continue;
        }
        // Start tag.
        u32 k = i + 1;
        while (k < n && is_name_char(x[k])) ++k;
        if (k == i + 1 || k >= n) break;
        MsixElem e = {};
        e.name = arena_strdup(arena, x + i + 1, k - i - 1);
        if (!e.name) break;
        e.local = local_of(e.name);
        bool self_close = false, bad = false;
        for (;;) {
            while (k < n && (x[k] == ' ' || x[k] == '\t' || x[k] == '\r' || x[k] == '\n')) ++k;
            if (k >= n) { bad = true; break; }
            if (x[k] == '>') { ++k; break; }
            if (x[k] == '/' && k + 1 < n && x[k + 1] == '>') { self_close = true; k += 2; break; }
            const u32 a0 = k;
            while (k < n && is_name_char(x[k])) ++k;
            if (k == a0) { bad = true; break; }
            const u32 a1 = k;
            while (k < n && (x[k] == ' ' || x[k] == '\t' || x[k] == '\r' || x[k] == '\n')) ++k;
            if (k >= n || x[k] != '=') { bad = true; break; }
            ++k;
            while (k < n && (x[k] == ' ' || x[k] == '\t' || x[k] == '\r' || x[k] == '\n')) ++k;
            if (k >= n || (x[k] != '"' && x[k] != '\'')) { bad = true; break; }
            const char q = x[k++];
            const char* end = (const char*)memchr(x + k, q, n - k);
            if (!end) { bad = true; break; }
            if (e.attr_count < MAX_ATTRS) {
                e.attrs[e.attr_count].name = arena_strdup(arena, x + a0, a1 - a0);
                e.attrs[e.attr_count].value = decode_text(x + k, (u32)(end - (x + k)), arena);
                if (e.attrs[e.attr_count].name) ++e.attr_count;
            }
            k = (u32)(end - x) + 1;
        }
        if (bad) break;
        // Leading text (up to the next tag), trimmed.
        e.text = "";
        if (!self_close) {
            const char* nx = (const char*)memchr(x + k, '<', n - k);
            u32 t0 = k, t1 = nx ? (u32)(nx - x) : n;
            while (t0 < t1 && (u8)x[t0] <= ' ') ++t0;
            while (t1 > t0 && (u8)x[t1 - 1] <= ' ') --t1;
            if (t1 > t0) e.text = decode_text(x + t0, t1 - t0, arena);
        }
        e.depth = depth;
        e.parent = depth ? stack[depth - 1] : "";
        e.grandparent = depth > 1 ? stack[depth - 2] : "";
        fn(&e);
        if (!self_close) {
            if (depth < MAX_DEPTH) stack[depth++] = e.local;
            else ++overflow_depth;
        }
        i = k;
    }
}

// Manifest bytes as UTF-8 (UTF-16LE / UTF-16BE manifests converted, BOMs dropped).
const char* as_utf8(const u8* d, u64 n, Arena* arena, u32* out_n) {
    *out_n = 0;
    if (n > MAX_XML) n = MAX_XML;
    if (n >= 2 && ((d[0] == 0xFF && d[1] == 0xFE) || (d[0] == 0xFE && d[1] == 0xFF))) {
        const bool be = d[0] == 0xFE;
        const int wn = (int)((n - 2) / 2);
        if (!wn) return "";
        const wchar_t* wp = (const wchar_t*)(d + 2);
        if (be) {
            wchar_t* swapped = arena_push_array<wchar_t>(arena, (u64)wn + 1);
            if (!swapped) return nullptr;
            for (int i = 0; i < wn; ++i) swapped[i] = (wchar_t)((u16)d[2 + 2 * i] << 8 | d[3 + 2 * i]);
            wp = swapped;
        }
        const int un = WideCharToMultiByte(CP_UTF8, 0, wp, wn, nullptr, 0, nullptr, nullptr);
        char* o = un > 0 ? (char*)arena_push(arena, (u64)un + 1, 1) : nullptr;
        if (!o || WideCharToMultiByte(CP_UTF8, 0, wp, wn, o, un, nullptr, nullptr) != un) return nullptr;
        *out_n = (u32)un;
        return o;
    }
    if (n >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) { d += 3; n -= 3; }
    *out_n = (u32)n;
    return (const char*)d;
}

const ContainerList* msix_list(const MfSource* src) {
    for (u32 i = 0; i < src->payload_count; ++i)
        if (src->payloads[i].kind == CT_ZIP && src->payloads[i].subkind == CTS_MSIX) return &src->payloads[i];
    return nullptr;
}

bool man_msix(const MfSource* src, MfDoc* doc) {
    const ContainerList* l = msix_list(src);
    if (!l) return false;
    u32 mi = container_find(l, "AppxManifest.xml");
    bool bundle = false;
    if (mi == CE_NONE || _stricmp(l->entries[mi].path, "AppxManifest.xml")) {
        mi = container_find(l, "AppxMetadata/AppxBundleManifest.xml");
        bundle = mi != CE_NONE;
    }
    if (mi == CE_NONE) return false;
    const u8* d = nullptr;
    u64 n = 0;
    char err[160];
    const u32 s = mf_section_get(doc, MF_ROOT, bundle ? "MSIX bundle" : "MSIX");
    if (!container_extract(l, mi, src->arena, MAX_XML, &d, &n, err, sizeof(err))) {
        mf_kv(doc, s, "warning", err);
        return true;
    }
    u32 xn = 0;
    const char* x = as_utf8(d, n, src->arena, &xn);
    if (!x) return true;
    u32 caps = MF_NONE, apps = MF_NONE, ext = MF_NONE, deps = MF_NONE, fams = MF_NONE, pkgs = MF_NONE;
    char rescap_pre[32] = "rescap:";
    Arena* arena = src->arena;
    xml_walk(x, xn, arena, [&](const MsixElem* e) {
        const char* L = e->local;
        if (!e->depth) {
            for (u32 i = 0; i < e->attr_count; ++i)
                if (!strncmp(e->attrs[i].name, "xmlns:", 6) && strstr(e->attrs[i].value, "restrictedcapabilities"))
                    snprintf(rescap_pre, sizeof(rescap_pre), "%s:", e->attrs[i].name + 6);
        }
        const bool top = !strcmp(e->parent, "Package") || !strcmp(e->parent, "Bundle");
        if (!strcmp(L, "Identity") && top) {
            static const char* const keys[] = { "Name", "Publisher", "Version", "ProcessorArchitecture", "ResourceId" };
            for (const char* k : keys)
                if (const char* v = attr(e, k)) mf_kv(doc, s, k, v);
        } else if (!strcmp(e->parent, "Properties") && e->text[0]) {
            mf_kv(doc, s, L, e->text);
        } else if (!strcmp(L, "TargetDeviceFamily")) {
            if (fams == MF_NONE) fams = mf_list(doc, s, "target device families");
            mf_itemf(doc, fams, "%s (min %s, tested %s)", attr(e, "Name") ? attr(e, "Name") : "?",
                     attr(e, "MinVersion") ? attr(e, "MinVersion") : "?", attr(e, "MaxVersionTested") ? attr(e, "MaxVersionTested") : "?");
        } else if (!strcmp(L, "PackageDependency") || !strcmp(L, "MainPackageDependency")) {
            if (deps == MF_NONE) deps = mf_list(doc, s, "dependencies");
            mf_itemf(doc, deps, "%s %s%s", attr(e, "Name") ? attr(e, "Name") : "?", attr(e, "MinVersion") ? attr(e, "MinVersion") : "",
                     !strcmp(L, "MainPackageDependency") ? " (main package)" : "");
        } else if (!strcmp(e->parent, "Capabilities") && attr(e, "Name")) {
            if (caps == MF_NONE) caps = mf_list(doc, s, "capabilities");
            const bool restricted = !strncmp(e->name, rescap_pre, strlen(rescap_pre));
            mf_itemf(doc, caps, "%s%s%s", attr(e, "Name"), restricted ? " (restricted)" : "",
                     !strcmp(L, "DeviceCapability") ? " (device)" : "");
        } else if (!strcmp(L, "Application") && !strcmp(e->parent, "Applications")) {
            if (apps == MF_NONE) apps = mf_list(doc, s, "applications");
            const char* ex = attr(e, "Executable");
            const char* ep = attr(e, "EntryPoint");
            const char* sp = attr(e, "StartPage");
            mf_itemf(doc, apps, "%s: %s%s%s%s%s", attr(e, "Id") ? attr(e, "Id") : "?", ex ? ex : sp ? sp : "-",
                     ep ? " (entry point " : "", ep ? ep : "", ep ? ")" : "", "");
        } else if (!strcmp(L, "Extension") && attr(e, "Category")) {
            if (ext == MF_NONE) ext = mf_list(doc, s, "extensions");
            const char* ex = attr(e, "Executable");
            mf_itemf(doc, ext, "%s%s%s%s", attr(e, "Category"), ex ? " (" : "", ex ? ex : "", ex ? ")" : "");
        } else if (!strcmp(L, "Package") && !strcmp(e->parent, "Packages")) {
            if (pkgs == MF_NONE) pkgs = mf_list(doc, s, "packages");
            mf_itemf(doc, pkgs, "%s: %s %s %s", attr(e, "FileName") ? attr(e, "FileName") : "?", attr(e, "Type") ? attr(e, "Type") : "",
                     attr(e, "Architecture") ? attr(e, "Architecture") : "", attr(e, "Version") ? attr(e, "Version") : "");
        }
    });
    const bool signed_ = container_find(l, "AppxSignature.p7x") != CE_NONE;
    mf_kv(doc, s, "signature", signed_ ? "AppxSignature.p7x present" : "unsigned");
    const u32 bm = container_find(l, "AppxBlockMap.xml");
    if (bm != CE_NONE && container_extract(l, bm, arena, 1 << 20, &d, &n, err, sizeof(err))) {
        const char* bx = as_utf8(d, n, arena, &xn);
        bool done = false;
        if (bx)
            xml_walk(bx, xn < 4096 ? xn : 4096, arena, [&](const MsixElem* e) {
                if (!done && !strcmp(e->local, "BlockMap") && attr(e, "HashMethod")) {
                    mf_kv(doc, s, "block map hash", attr(e, "HashMethod"));
                    done = true;
                }
            });
    }
    u32 files = 0;
    for (u32 i = 0; i < l->count; ++i) files += !(l->entries[i].flags & CE_DIR);
    mf_kvf(doc, s, "files", "%u", files);
    return true;
}

}  // namespace

static const MfManifestProvider s_msix_man = { "MSIX / AppX", 100, man_msix };
MF_MANIFEST_REGISTER(s_msix_man);
