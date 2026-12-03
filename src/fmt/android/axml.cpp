// Android binary XML + string pools + typed values (axml.h). Formats from the platform's ResourceTypes.h
// definitions (chunk headers, ResStringPool_header, ResXMLTree_node / attrExt / attribute, Res_value); written from
// the published layouts, tolerant of the malformed variants malware uses (see axml.h).
#include "fmt/android/axml.h"
#include "fmt/vm/reader.h"
#include "core/arena.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmt/android/android_attrs.inc"

namespace {

u16 rd16(const u8* p) { return (u16)(p[0] | p[1] << 8); }
u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }

template <class T> bool apush(Arena* a, T** data, u32* count, u32* cap, const T& x) {
    if (*count == *cap) {
        const u32 n = *cap ? *cap * 2 : 32;
        T* p = arena_push_array<T>(a, n);
        if (!p) return false;
        if (*count) memcpy(p, *data, (size_t)*count * sizeof(T));
        *data = p;
        *cap = n;
    }
    (*data)[(*count)++] = x;
    return true;
}

// UTF-8 encoder for one code point (writes at most 4 bytes, returns the count).
u32 put_utf8(u32 cp, char* o) {
    if (cp < 0x80) { o[0] = (char)cp; return 1; }
    if (cp < 0x800) { o[0] = (char)(0xC0 | cp >> 6); o[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) {
        o[0] = (char)(0xE0 | cp >> 12); o[1] = (char)(0x80 | ((cp >> 6) & 0x3F)); o[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    o[0] = (char)(0xF0 | cp >> 18); o[1] = (char)(0x80 | ((cp >> 12) & 0x3F)); o[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    o[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

struct Buf {
    char* p;
    u64 n, cap;
    bool oom;
    void put(const char* s, u64 len) {
        if (oom) return;
        if (n + len + 1 > cap) {
            u64 c = cap ? cap * 2 : 4096;
            while (c < n + len + 1) c *= 2;
            char* q = (char*)realloc(p, c);
            if (!q) { oom = true; return; }
            p = q;
            cap = c;
        }
        memcpy(p + n, s, len);
        n += len;
        p[n] = 0;
    }
    void str(const char* s) { put(s, strlen(s)); }
    void fmt(const char* f, ...) {
        char t[1024];
        va_list ap;
        va_start(ap, f);
        const int k = vsnprintf(t, sizeof(t), f, ap);
        va_end(ap);
        if (k > 0) put(t, (u64)(k < (int)sizeof(t) ? k : (int)sizeof(t) - 1));
    }
};

}  // namespace

// ---- string pool ----

bool axml_pool_init(const u8* chunk, u32 avail, AxmlPool* out) {
    *out = {};
    if (avail < 28 || rd16(chunk) != AXC_STRING_POOL) return false;
    u32 hsize = rd16(chunk + 2), size = rd32(chunk + 4);
    if (size > avail || size < 28) size = avail;            // clipped: malformed sizes are common
    if (hsize < 28 || hsize > size) hsize = 28;
    out->chunk = chunk;
    out->size = size;
    out->count = rd32(chunk + 8);
    out->style_count = rd32(chunk + 12);
    out->utf8 = (rd32(chunk + 16) & 0x100) != 0;
    out->offsets_at = hsize;
    const u64 max_entries = (size - hsize) / 4;
    if (out->count > max_entries) out->count = (u32)max_entries;
    if (out->style_count > max_entries - out->count) out->style_count = (u32)(max_entries - out->count);
    out->styles_at = hsize + out->count * 4;
    out->strings_at = rd32(chunk + 20);
    out->style_data_at = rd32(chunk + 24);
    if (out->strings_at >= size) out->strings_at = 0;
    if (out->style_data_at >= size) out->style_data_at = 0;
    return true;
}

u32 axml_pool_str(const AxmlPool* p, u32 idx, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (!p || !p->chunk || idx >= p->count || !p->strings_at) return 0;
    const u32 off = rd32(p->chunk + p->offsets_at + idx * 4);
    const u64 at = (u64)p->strings_at + off;
    if (at >= p->size) return 0;
    const u8* s = p->chunk + at;
    const u64 left = p->size - at;
    u32 n = 0;
    if (p->utf8) {
        u64 k = 0;
        // utf16 length (1 or 2 bytes), then utf8 length (1 or 2 bytes)
        for (u32 i = 0; i < 2; ++i) {
            if (k >= left) return 0;
            const u8 b = s[k++];
            u32 len = b;
            if (b & 0x80) {
                if (k >= left) return 0;
                len = (u32)(b & 0x7F) << 8 | s[k++];
            }
            if (i == 1) {
                if (len > left - k) len = (u32)(left - k);
                // stop at an embedded NUL (Android reads the declared length; text output can't hold NULs)
                u32 m = 0;
                while (m < len && s[k + m]) ++m;
                // aapt writes supplementary characters as surrogate pairs (CESU-8, like modified UTF-8): convert
                bool bad = false;
                n = mutf8_to_utf8(s + k, m, buf, cap, &bad);
                if (bad) {                                      // not CESU / MUTF-8: bytes as they are
                    n = 0;
                    for (u32 j = 0; j < m && n + 1 < cap; ++j) buf[n++] = (char)s[k + j];
                }
            }
        }
    } else {
        if (left < 2) return 0;
        u64 k = 2;
        u32 len = rd16(s);
        if (len & 0x8000) {
            if (left < 4) return 0;
            len = (len & 0x7FFF) << 16 | rd16(s + 2);
            k = 4;
        }
        const u64 units = (left - k) / 2;
        if (len > units) len = (u32)units;
        for (u32 j = 0; j < len; ++j) {
            u32 cp = rd16(s + k + 2 * j);
            if (!cp) break;
            if (cp >= 0xD800 && cp < 0xDC00 && j + 1 < len) {
                const u32 lo = rd16(s + k + 2 * (j + 1));
                if (lo >= 0xDC00 && lo < 0xE000) { cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00); ++j; }
                else cp = 0xFFFD;
            } else if (cp >= 0xD800 && cp < 0xE000) {
                cp = 0xFFFD;
            }
            char t[4];
            const u32 m = put_utf8(cp, t);
            if (n + m + 1 > cap) break;
            memcpy(buf + n, t, m);
            n += m;
        }
    }
    buf[n] = 0;
    return n;
}

u32 axml_pool_style(const AxmlPool* p, u32 idx, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (!p || idx >= p->style_count || !p->style_data_at) return 0;
    const u32 off = rd32(p->chunk + p->styles_at + idx * 4);
    u64 at = (u64)p->style_data_at + off;
    u32 n = 0;
    for (u32 guard = 0; guard < 256 && at + 12 <= p->size; ++guard, at += 12) {
        const u32 name = rd32(p->chunk + at);
        if (name == 0xFFFFFFFFu) break;
        char tag[64];
        axml_pool_str(p, name, tag, sizeof(tag));
        const int k = snprintf(buf + n, cap - n, "%s%s:%u,%u", n ? " " : "", tag, rd32(p->chunk + at + 4), rd32(p->chunk + at + 8));
        if (k < 0 || (u32)k >= cap - n) break;
        n += (u32)k;
    }
    return n;
}

// ---- values ----

float axml_complex_value(u32 data) {
    static const float mults[4] = { 1.0f / (1 << 8), 1.0f / (1 << 15), 1.0f / (1 << 23), 1.0f / (float)(1u << 31) };
    return (float)(i32)(data & 0xFFFFFF00u) * mults[(data >> 4) & 3];
}

u32 axml_value_text(const AxmlValue& v, const AxmlPool* pool, bool quote, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    int k = 0;
    switch (v.type) {
        case AXV_NULL: k = snprintf(buf, cap, v.data == 1 ? "@empty" : "@null"); break;
        case AXV_REFERENCE: case AXV_DYNAMIC_REFERENCE: k = snprintf(buf, cap, "@0x%08x", v.data); break;
        case AXV_ATTRIBUTE: case AXV_DYNAMIC_ATTRIBUTE: k = snprintf(buf, cap, "?0x%08x", v.data); break;
        case AXV_STRING: {
            if (!quote) return axml_pool_str(pool, v.data, buf, cap);
            if (cap < 3) return 0;
            buf[0] = '"';
            u32 n = 1 + axml_pool_str(pool, v.data, buf + 1, cap - 2);
            buf[n++] = '"';
            buf[n] = 0;
            return n;
        }
        case AXV_FLOAT: {
            float f;
            memcpy(&f, &v.data, 4);
            k = snprintf(buf, cap, "%g", (double)f);
            break;
        }
        case AXV_DIMENSION: {
            static const char* const units[16] = { "px", "dp", "sp", "pt", "in", "mm" };
            const char* u = units[v.data & 0xF];
            k = snprintf(buf, cap, "%f%s", (double)axml_complex_value(v.data), u ? u : " (unit?)");
            break;
        }
        case AXV_FRACTION:
            k = snprintf(buf, cap, "%f%s", (double)axml_complex_value(v.data), (v.data & 0xF) == 1 ? "%p" : "%");
            break;
        case AXV_INT_DEC: k = snprintf(buf, cap, "%d", (i32)v.data); break;
        case AXV_INT_HEX: k = snprintf(buf, cap, "0x%08x", v.data); break;
        case AXV_INT_BOOLEAN: k = snprintf(buf, cap, v.data ? "true" : "false"); break;
        case AXV_COLOR_ARGB8: case AXV_COLOR_ARGB4: k = snprintf(buf, cap, "#%08x", v.data); break;
        case AXV_COLOR_RGB8: case AXV_COLOR_RGB4: k = snprintf(buf, cap, "#%06x", v.data & 0xFFFFFF); break;
        default: k = snprintf(buf, cap, "(type 0x%02x) 0x%08x", v.type, v.data); break;
    }
    if (k < 0) { buf[0] = 0; return 0; }
    return (u32)k < cap ? (u32)k : cap - 1;
}

// ---- binary XML ----

bool axml_detect(const u8* d, u64 n) {
    if (n < 16 || rd16(d) != AXC_XML) return false;
    const u32 h = rd16(d + 2);
    if (h >= 8 && h + 8 <= n) return true;
    return rd16(d + 8) == AXC_STRING_POOL;   // odd file header size, pool next
}

const char* axml_android_attr(u32 res_id) {
    if ((res_id >> 16) != 0x0101) return nullptr;
    const u32 i = res_id & 0xFFFF;
    return i < ANDROID_ATTR_COUNT ? ANDROID_ATTRS[i] : nullptr;
}

bool axml_parse(const u8* d, u64 n64, Arena* arena, AxmlDoc* out) {
    *out = {};
    if (n64 < 8) return false;
    const u32 n = n64 > 0x7FFFFFFF ? 0x7FFFFFFF : (u32)n64;
    u32 nwarn = 0;
    auto warn = [&](const char* what, u32 at) {
        if (nwarn++ < 4) {
            const size_t used = strlen(out->warnings);
            snprintf(out->warnings + used, sizeof(out->warnings) - used, "%s%s at 0x%X", used ? "; " : "", what, at);
        }
    };
    // File header: XML chunk; its header size tells where the first child chunk is.
    u32 pos = 8;
    if (rd16(d) == AXC_XML) {
        const u32 h = rd16(d + 2), total = rd32(d + 4);
        if (h >= 8 && h <= n) pos = h;
        if (total != n) warn("xml chunk size differs from the file", 4);
    } else if (rd16(d) == AXC_STRING_POOL) {
        pos = 0;                                // no file header: chunks start at once
        warn("missing xml header", 0);
    } else {
        return false;
    }
    u32 node_cap = 0, attr_cap = 0, ns_cap = 0;
    u32 stack[AXML_MAX_DEPTH];
    u32 last_child[AXML_MAX_DEPTH + 1];
    u32 top_last = AXML_NONE;
    u32 depth = 0, overflow_depth = 0;
    u32 pending_ns_first = 0;
    bool have_pool = false;
    for (u32 guard = 0; pos + 8 <= n && guard < (1u << 24); ++guard) {
        const u8* c = d + pos;
        const u16 type = rd16(c);
        u32 hsize = rd16(c + 2), size = rd32(c + 4);
        if (size < 8) { warn("chunk size below 8", pos); break; }
        if (size > n - pos) { warn("chunk past the end, clipped", pos); size = n - pos; }
        if (hsize > size) hsize = size;
        switch (type) {
            case AXC_STRING_POOL:
                if (!have_pool && axml_pool_init(c, size, &out->pool)) have_pool = true;
                else warn("extra string pool ignored", pos);
                break;
            case AXC_XML_RESOURCE_MAP: {
                const u32 at = hsize >= 8 ? hsize : 8;
                const u32 count = (size - at) / 4;
                u32* map = arena_push_array<u32>(arena, count ? count : 1);
                if (map) {
                    for (u32 i = 0; i < count; ++i) map[i] = rd32(c + at + 4 * i);
                    out->res_map = map;
                    out->res_count = count;
                }
                break;
            }
            case AXC_XML_START_NS: case AXC_XML_END_NS: case AXC_XML_START_ELEMENT: case AXC_XML_END_ELEMENT:
            case AXC_XML_CDATA: {
                u32 ext = hsize < 16 ? 16 : hsize;              // ResXMLTree_node header, then the extension
                if (ext > size) ext = size;
                const u32 line = size >= 12 ? rd32(c + 8) : 0;
                const u8* e = c + ext;
                const u32 elen = size - ext;
                if (type == AXC_XML_START_NS) {
                    if (elen < 8) { warn("short namespace chunk", pos); break; }
                    const AxmlNs ns = { rd32(e), rd32(e + 4), line };
                    if (out->ns_count == pending_ns_first + 64) break;
                    apush(arena, &out->nss, &out->ns_count, &ns_cap, ns);
                } else if (type == AXC_XML_START_ELEMENT) {
                    if (elen < 20) { warn("short element chunk", pos); break; }
                    AxmlNode x = {};
                    x.kind = AXN_ELEMENT;
                    x.line = line;
                    x.ns = rd32(e);
                    x.name = rd32(e + 4);
                    const u32 astart = rd16(e + 8), asize = rd16(e + 10), acount = rd16(e + 12);
                    x.first_attr = out->attr_count;
                    x.ns_first = pending_ns_first;
                    x.ns_count = out->ns_count - pending_ns_first;
                    pending_ns_first = out->ns_count;
                    // Attributes: attributeSize may be larger than 20 (junk after each), never smaller.
                    if (acount && (asize < 20 || astart > elen)) warn("bad attribute layout", pos);
                    else
                        for (u32 i = 0; i < acount; ++i) {
                            const u64 at = (u64)astart + (u64)i * asize;
                            if (at + 20 > elen) { warn("attributes past the chunk", pos); break; }
                            const u8* a = e + at;
                            AxmlAttr r = {};
                            r.ns = rd32(a);
                            r.name = rd32(a + 4);
                            r.raw = rd32(a + 8);
                            r.value.type = a[15];
                            r.value.data = rd32(a + 16);
                            r.res_id = r.name < out->res_count ? out->res_map[r.name] : 0;
                            if (!apush(arena, &out->attrs, &out->attr_count, &attr_cap, r)) break;
                            ++x.attr_count;
                        }
                    x.parent = depth ? stack[depth - 1] : AXML_NONE;
                    x.depth = depth;
                    x.first_child = x.next = AXML_NONE;
                    const u32 id = out->node_count;
                    if (!apush(arena, &out->nodes, &out->node_count, &node_cap, x)) return false;
                    u32* last = depth ? &last_child[depth - 1] : &top_last;
                    if (*last == AXML_NONE) { if (depth) out->nodes[stack[depth - 1]].first_child = id; }
                    else out->nodes[*last].next = id;
                    *last = id;
                    if (depth < AXML_MAX_DEPTH) {
                        stack[depth] = id;
                        last_child[depth] = AXML_NONE;
                        ++depth;
                    } else {
                        ++overflow_depth;
                        warn("elements nested too deeply", pos);
                    }
                } else if (type == AXC_XML_END_ELEMENT) {
                    if (overflow_depth) --overflow_depth;
                    else if (depth) --depth;
                    else warn("end element without start", pos);
                } else if (type == AXC_XML_CDATA) {
                    if (elen < 4) break;
                    AxmlNode x = {};
                    x.kind = AXN_TEXT;
                    x.line = line;
                    x.ns = AXML_NONE;
                    x.name = rd32(e);
                    x.parent = depth ? stack[depth - 1] : AXML_NONE;
                    x.depth = depth;
                    x.first_child = x.next = AXML_NONE;
                    const u32 id = out->node_count;
                    if (!apush(arena, &out->nodes, &out->node_count, &node_cap, x)) return false;
                    u32* last = depth ? &last_child[depth - 1] : &top_last;
                    if (*last == AXML_NONE) { if (depth) out->nodes[stack[depth - 1]].first_child = id; }
                    else out->nodes[*last].next = id;
                    *last = id;
                }
                break;
            }
            default:
                warn("unknown chunk skipped", pos);
                break;
        }
        pos += size;
    }
    if (depth) warn("unclosed elements", n);
    if (nwarn > 4) {
        const size_t used = strlen(out->warnings);
        snprintf(out->warnings + used, sizeof(out->warnings) - used, "; %u more", nwarn - 4);
    }
    return have_pool && out->node_count > 0;
}

u32 axml_attr_name(const AxmlDoc* d, const AxmlAttr* a, char* buf, u32 cap) {
    if (!cap) return 0;
    if (const char* fw = axml_android_attr(a->res_id)) {
        const u32 n = (u32)strlen(fw) < cap - 1 ? (u32)strlen(fw) : cap - 1;
        memcpy(buf, fw, n);
        buf[n] = 0;
        return n;
    }
    const u32 n = axml_pool_str(&d->pool, a->name, buf, cap);
    if (n) return n;
    const int k = a->res_id ? snprintf(buf, cap, "attr_0x%08x", a->res_id) : snprintf(buf, cap, "attr_%u", a->name);
    return k > 0 ? ((u32)k < cap ? (u32)k : cap - 1) : 0;
}

bool axml_attr_is_android(const AxmlDoc* d, const AxmlAttr* a) {
    if (a->ns != AXML_NONE) {
        char uri[128];
        axml_pool_str(&d->pool, a->ns, uri, sizeof(uri));
        if (!strcmp(uri, AXML_ANDROID_NS)) return true;
    }
    return (a->res_id >> 16) == 0x0101;
}

u32 axml_node_name(const AxmlDoc* d, u32 node, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    return node < d->node_count ? axml_pool_str(&d->pool, d->nodes[node].name, buf, cap) : 0;
}

const AxmlAttr* axml_find_attr(const AxmlDoc* d, u32 node, const char* name) {
    if (node >= d->node_count || d->nodes[node].kind != AXN_ELEMENT) return nullptr;
    const AxmlNode& x = d->nodes[node];
    const AxmlAttr* by_name = nullptr;
    for (u32 i = 0; i < x.attr_count; ++i) {
        const AxmlAttr* a = &d->attrs[x.first_attr + i];
        const char* fw = axml_android_attr(a->res_id);
        if (fw && !strcmp(fw, name)) return a;          // framework id: authoritative
        char t[128];
        if (!by_name && !fw && axml_pool_str(&d->pool, a->name, t, sizeof(t)) && !strcmp(t, name)) by_name = a;
    }
    return by_name;
}

u32 axml_attr_text(const AxmlDoc* d, const AxmlAttr* a, char* buf, u32 cap, AxmlResolveFn resolve, void* user) {
    if (!cap) return 0;
    buf[0] = 0;
    if (a->value.type == AXV_STRING || (a->raw != AXML_NONE && a->raw < d->pool.count && a->value.type != AXV_REFERENCE)) {
        const u32 idx = a->value.type == AXV_STRING ? a->value.data : a->raw;
        return axml_pool_str(&d->pool, idx, buf, cap);
    }
    if (resolve && (a->value.type == AXV_REFERENCE || a->value.type == AXV_DYNAMIC_REFERENCE) && a->value.data) {
        const u32 n = resolve(user, a->value.data, buf, cap);
        if (n) return n;
    }
    return axml_value_text(a->value, &d->pool, false, buf, cap);
}

namespace {

void xml_escape(Buf* b, const char* s, bool attr) {
    for (; *s; ++s) {
        switch (*s) {
            case '&': b->str("&amp;"); break;
            case '<': b->str("&lt;"); break;
            case '>': b->str("&gt;"); break;
            case '"': if (attr) b->str("&quot;"); else b->put(s, 1); break;
            case '\n': b->str(attr ? "&#10;" : "\n"); break;
            default:
                if ((u8)*s < 0x20 && *s != '\t') b->fmt("&#%u;", (u8)*s);
                else b->put(s, 1);
        }
    }
}

// Prefix for a namespace URI: the declared one, else "android" for the android URI, else ns<i>.
void ns_prefix(const AxmlDoc* d, u32 uri, char* out, u32 cap) {
    char want[256];
    axml_pool_str(&d->pool, uri, want, sizeof(want));
    for (u32 i = 0; i < d->ns_count; ++i) {
        char u[256];
        axml_pool_str(&d->pool, d->nss[i].uri, u, sizeof(u));
        if (!strcmp(u, want) && axml_pool_str(&d->pool, d->nss[i].prefix, out, cap)) return;
    }
    snprintf(out, cap, "%s", !strcmp(want, AXML_ANDROID_NS) ? "android" : "ns");
}

void indent(Buf* b, u32 depth) {
    for (u32 i = 0; i < depth && i < 64; ++i) b->str("  ");
}

}  // namespace

char* axml_to_xml(const AxmlDoc* d, u64* len, AxmlResolveFn resolve, void* user) {
    Buf b = {};
    b.str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    char t[2048], p[128];
    // Iterative walk: nodes are stored in document order, close tags when depth decreases.
    u32 open[AXML_MAX_DEPTH + 1];
    u32 open_count = 0;
    auto close_to = [&](u32 depth) {
        while (open_count > depth) {
            const u32 id = open[--open_count];
            const AxmlNode& x = d->nodes[id];
            if (x.first_child == AXML_NONE) continue;             // already closed with "/>"
            indent(&b, x.depth);
            b.str("</");
            if (x.ns != AXML_NONE && axml_pool_str(&d->pool, x.ns, t, sizeof(t))) { ns_prefix(d, x.ns, p, sizeof(p)); b.str(p); b.str(":"); }
            axml_pool_str(&d->pool, x.name, t, sizeof(t));
            b.str(t);
            b.str(">\n");
        }
    };
    for (u32 i = 0; i < d->node_count; ++i) {
        const AxmlNode& x = d->nodes[i];
        close_to(x.depth);
        if (x.kind == AXN_TEXT) {
            indent(&b, x.depth);
            axml_pool_str(&d->pool, x.name, t, sizeof(t));
            xml_escape(&b, t, false);
            b.str("\n");
            continue;
        }
        indent(&b, x.depth);
        b.str("<");
        if (x.ns != AXML_NONE && axml_pool_str(&d->pool, x.ns, t, sizeof(t))) { ns_prefix(d, x.ns, p, sizeof(p)); b.str(p); b.str(":"); }
        axml_pool_str(&d->pool, x.name, t, sizeof(t));
        b.str(t[0] ? t : "_");
        for (u32 k = 0; k < x.ns_count; ++k) {
            const AxmlNs& ns = d->nss[x.ns_first + k];
            axml_pool_str(&d->pool, ns.prefix, p, sizeof(p));
            axml_pool_str(&d->pool, ns.uri, t, sizeof(t));
            b.fmt(" xmlns:%s=\"", p);
            xml_escape(&b, t, true);
            b.str("\"");
        }
        for (u32 k = 0; k < x.attr_count; ++k) {
            const AxmlAttr* a = &d->attrs[x.first_attr + k];
            b.str(" ");
            if (a->ns != AXML_NONE && axml_pool_str(&d->pool, a->ns, t, sizeof(t))) { ns_prefix(d, a->ns, p, sizeof(p)); b.str(p); b.str(":"); }
            else if (axml_android_attr(a->res_id)) b.str("android:");
            axml_attr_name(d, a, t, sizeof(t));
            b.str(t);
            b.str("=\"");
            axml_attr_text(d, a, t, sizeof(t), resolve, user);
            xml_escape(&b, t, true);
            b.str("\"");
        }
        b.str(x.first_child == AXML_NONE ? "/>\n" : ">\n");
        if (open_count < AXML_MAX_DEPTH) open[open_count++] = i;
    }
    close_to(0);
    if (b.oom) { free(b.p); *len = 0; return nullptr; }
    *len = b.n;
    return b.p;
}

char* axml_to_tree(const AxmlDoc* d, u64* len) {
    Buf b = {};
    char t[2048], u[512];
    // indent per node: aapt2 indents children by 4 below their element and by 2 per namespace declaration
    u32* ind = (u32*)calloc(d->node_count ? d->node_count : 1, sizeof(u32));
    if (!ind) { *len = 0; return nullptr; }
    for (u32 i = 0; i < d->node_count; ++i) {
        const AxmlNode& x = d->nodes[i];
        u32 base = x.parent != AXML_NONE && x.parent < i ? ind[x.parent] + 4 : 0;
        if (x.kind == AXN_TEXT) {
            axml_pool_str(&d->pool, x.name, t, sizeof(t));
            for (u32 k = 0; k < base; ++k) b.str(" ");
            b.fmt("T: '%s'\n", t);
            continue;
        }
        for (u32 k = 0; k < x.ns_count; ++k) {
            const AxmlNs& ns = d->nss[x.ns_first + k];
            axml_pool_str(&d->pool, ns.prefix, t, sizeof(t));
            axml_pool_str(&d->pool, ns.uri, u, sizeof(u));
            for (u32 s = 0; s < base; ++s) b.str(" ");
            b.fmt("N: %s=%s (line=%u)\n", t, u, ns.line);
            base += 2;
        }
        ind[i] = base;
        for (u32 s = 0; s < base; ++s) b.str(" ");
        b.str("E: ");
        if (x.ns != AXML_NONE && axml_pool_str(&d->pool, x.ns, u, sizeof(u))) { b.str(u); b.str(":"); }
        axml_pool_str(&d->pool, x.name, t, sizeof(t));
        b.fmt("%s (line=%u)\n", t, x.line);
        for (u32 k = 0; k < x.attr_count; ++k) {
            const AxmlAttr* a = &d->attrs[x.first_attr + k];
            for (u32 s = 0; s < base + 2; ++s) b.str(" ");
            b.str("A: ");
            if (a->ns != AXML_NONE && axml_pool_str(&d->pool, a->ns, u, sizeof(u))) { b.str(u); b.str(":"); }
            axml_pool_str(&d->pool, a->name, t, sizeof(t));
            b.str(t);
            if (a->res_id) b.fmt("(0x%08x)", a->res_id);
            b.str("=");
            char raw[1024] = "";
            const bool has_raw = a->raw != AXML_NONE && a->raw < d->pool.count;
            if (has_raw) axml_pool_str(&d->pool, a->raw, raw, sizeof(raw));
            axml_value_text(a->value, &d->pool, true, t, sizeof(t));
            b.str(t);
            if (has_raw && raw[0]) b.fmt(" (Raw: \"%s\")", raw);
            b.str("\n");
        }
    }
    free(ind);
    if (b.oom) { free(b.p); *len = 0; return nullptr; }
    *len = b.n;
    return b.p;
}
