// WebAssembly Source Map v3 parser (VLQ mappings: Wasm file-offset columns -> source file:line).
#include "fmt/vm/wasm_sourcemap.h"
#include "core/file.h"
#include "core/sort.h"
#include "core/vec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u64 MAX_SOURCEMAP_BYTES = 64 * MiB;
constexpr u32 MAX_SOURCEMAP_ENTRIES = 1u << 22;
constexpr u32 MAX_SOURCEMAP_SOURCES = 1u << 18;

bool starts_with_ci(const char* s, const char* pfx) {
    while (*pfx) {
        char a = *s++, b = *pfx++;
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

const char* find_ci(const char* s, const char* sub, u32 max_scan) {
    const u32 slen = (u32)strlen(sub);
    if (!slen) return s;
    for (u32 i = 0; i < max_scan && s[i]; ++i) {
        if (starts_with_ci(s + i, sub)) return s + i;
    }
    return nullptr;
}

int b64_val(u8 c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

u8* b64_decode_buf(const char* s, u64* out_size) {
    *out_size = 0;
    const size_t slen = strlen(s);
    if (!slen || slen > MAX_SOURCEMAP_BYTES * 2) return nullptr;
    u8* dst = (u8*)malloc((slen / 4) * 3 + 4);
    if (!dst) return nullptr;
    u64 n = 0;
    u32 acc = 0;
    u32 bits = 0;
    for (size_t i = 0; i < slen; ++i) {
        const u8 c = (u8)s[i];
        if (c == '=') break;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        const int v = b64_val(c);
        if (v < 0) { free(dst); return nullptr; }
        acc = (acc << 6) | (u32)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            dst[n++] = (u8)(acc >> bits);
        }
    }
    *out_size = n;
    return dst;
}

// ---- minimal bounded JSON reader ----

struct JCur {
    const u8* p;
    const u8* end;
    bool bad;
};

void j_ws(JCur* c) {
    while (c->p < c->end) {
        const u8 b = *c->p;
        if (b == ' ' || b == '\t' || b == '\r' || b == '\n') ++c->p;
        else break;
    }
}

bool j_eat(JCur* c, char ch) {
    j_ws(c);
    if (c->p < c->end && *c->p == (u8)ch) { ++c->p; return true; }
    return false;
}

int hex_nibble(u8 c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

void push_utf8(Vec<char>* out, u32 cp) {
    if (cp < 0x80) {
        vec_push(out, (char)cp);
    } else if (cp < 0x800) {
        vec_push(out, (char)(0xC0 | (cp >> 6)));
        vec_push(out, (char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        vec_push(out, (char)(0xE0 | (cp >> 12)));
        vec_push(out, (char)(0x80 | ((cp >> 6) & 0x3F)));
        vec_push(out, (char)(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        vec_push(out, (char)(0xF0 | (cp >> 18)));
        vec_push(out, (char)(0x80 | ((cp >> 12) & 0x3F)));
        vec_push(out, (char)(0x80 | ((cp >> 6) & 0x3F)));
        vec_push(out, (char)(0x80 | (cp & 0x3F)));
    }
}

bool j_string(JCur* c, Vec<char>* out) {
    out->count = 0;
    j_ws(c);
    if (c->p >= c->end || *c->p != '"') { c->bad = true; return false; }
    ++c->p;
    while (c->p < c->end) {
        const u8 b = *c->p++;
        if (b == '"') {
            if (!vec_push(out, '\0')) { c->bad = true; return false; }
            return true;
        }
        if (b < 0x20) { c->bad = true; return false; }
        if (b == '\\') {
            if (c->p >= c->end) { c->bad = true; return false; }
            const u8 e = *c->p++;
            switch (e) {
                case '"': case '\\': case '/': vec_push(out, (char)e); break;
                case 'b': vec_push(out, '\b'); break;
                case 'f': vec_push(out, '\f'); break;
                case 'n': vec_push(out, '\n'); break;
                case 'r': vec_push(out, '\r'); break;
                case 't': vec_push(out, '\t'); break;
                case 'u': {
                    if (c->end - c->p < 4) { c->bad = true; return false; }
                    u32 cp = 0;
                    for (u32 i = 0; i < 4; ++i) {
                        const int h = hex_nibble(c->p[i]);
                        if (h < 0) { c->bad = true; return false; }
                        cp = (cp << 4) | (u32)h;
                    }
                    c->p += 4;
                    push_utf8(out, cp);
                    break;
                }
                default: c->bad = true; return false;
            }
        } else {
            if (!vec_push(out, (char)b)) { c->bad = true; return false; }
        }
    }
    c->bad = true;
    return false;
}

bool j_int(JCur* c, i64* out) {
    j_ws(c);
    if (c->p >= c->end) { c->bad = true; return false; }
    bool neg = false;
    if (*c->p == '-') { neg = true; ++c->p; }
    if (c->p >= c->end || *c->p < '0' || *c->p > '9') { c->bad = true; return false; }
    u64 v = 0;
    while (c->p < c->end && *c->p >= '0' && *c->p <= '9') {
        if (v < 0x0FFFFFFFFFFFFFFFull) v = v * 10 + (u64)(*c->p - '0');
        ++c->p;
    }
    *out = neg ? -(i64)v : (i64)v;
    return true;
}

bool j_skip(JCur* c, u32 depth) {
    if (depth > 64) { c->bad = true; return false; }
    j_ws(c);
    if (c->p >= c->end) { c->bad = true; return false; }
    const u8 b = *c->p;
    if (b == '"') {
        ++c->p;
        while (c->p < c->end) {
            const u8 ch = *c->p++;
            if (ch == '"') return true;
            if (ch == '\\') {
                if (c->p >= c->end) { c->bad = true; return false; }
                ++c->p;
            } else if (ch < 0x20) {
                c->bad = true;
                return false;
            }
        }
        c->bad = true;
        return false;
    }
    if (b == '{') {
        ++c->p;
        if (j_eat(c, '}')) return true;
        for (;;) {
            j_ws(c);
            if (!j_skip(c, depth + 1)) return false;
            if (!j_eat(c, ':')) { c->bad = true; return false; }
            if (!j_skip(c, depth + 1)) return false;
            if (j_eat(c, ',')) continue;
            if (j_eat(c, '}')) return true;
            c->bad = true;
            return false;
        }
    }
    if (b == '[') {
        ++c->p;
        if (j_eat(c, ']')) return true;
        for (;;) {
            if (!j_skip(c, depth + 1)) return false;
            if (j_eat(c, ',')) continue;
            if (j_eat(c, ']')) return true;
            c->bad = true;
            return false;
        }
    }
    if (b == 't' && c->end - c->p >= 4 && !memcmp(c->p, "true", 4)) { c->p += 4; return true; }
    if (b == 'f' && c->end - c->p >= 5 && !memcmp(c->p, "false", 5)) { c->p += 5; return true; }
    if (b == 'n' && c->end - c->p >= 4 && !memcmp(c->p, "null", 4)) { c->p += 4; return true; }
    if (b == '-' || (b >= '0' && b <= '9')) {
        if (*c->p == '-') ++c->p;
        if (c->p >= c->end || *c->p < '0' || *c->p > '9') { c->bad = true; return false; }
        while (c->p < c->end && *c->p >= '0' && *c->p <= '9') ++c->p;
        if (c->p < c->end && *c->p == '.') {
            ++c->p;
            while (c->p < c->end && *c->p >= '0' && *c->p <= '9') ++c->p;
        }
        if (c->p < c->end && (*c->p == 'e' || *c->p == 'E')) {
            ++c->p;
            if (c->p < c->end && (*c->p == '+' || *c->p == '-')) ++c->p;
            while (c->p < c->end && *c->p >= '0' && *c->p <= '9') ++c->p;
        }
        return true;
    }
    c->bad = true;
    return false;
}

bool decode_vlq(const char** pp, const char* end, i64* out) {
    const char* p = *pp;
    u64 val = 0;
    u32 shift = 0;
    for (;;) {
        if (p >= end || shift >= 35) return false;
        const int d = b64_val((u8)*p++);
        if (d < 0) return false;
        val |= (u64)(d & 31) << shift;
        shift += 5;
        if (!(d & 32)) break;
    }
    *pp = p;
    *out = (val & 1) ? -(i64)(val >> 1) : (i64)(val >> 1);
    return true;
}

bool decode_mappings(const char* s, u32 len, u32 source_count, Vec<WasmSrcMapEntry>* entries) {
    const char* p = s;
    const char* end = s + len;
    i64 gen_col = 0;
    i64 src_idx = 0;
    i64 src_line = 0;
    i64 src_col = 0;
    i64 name_idx = 0;
    while (p < end && entries->count < MAX_SOURCEMAP_ENTRIES) {
        if (*p == ';') {
            gen_col = 0;
            ++p;
            continue;
        }
        if (*p == ',') {
            ++p;
            continue;
        }
        i64 f[5];
        u32 nf = 0;
        while (p < end && *p != ',' && *p != ';' && nf < 5) {
            if (!decode_vlq(&p, end, &f[nf])) return false;
            ++nf;
        }
        while (p < end && *p != ',' && *p != ';') {
            i64 dummy;
            if (!decode_vlq(&p, end, &dummy)) return false;
        }
        if (nf >= 1) gen_col += f[0];
        if (nf >= 4) {
            src_idx += f[1];
            src_line += f[2];
            src_col += f[3];
            if (nf >= 5) name_idx += f[4];
            (void)src_col;
            (void)name_idx;
            if (gen_col >= 0 && gen_col <= 0xFFFFFFFFll && src_idx >= 0 && (u64)src_idx < source_count &&
                src_line >= 0 && (u64)src_line < 0xFFFFFFFFull) {
                if (!vec_push(entries, WasmSrcMapEntry{ (Rva)gen_col, (u32)src_idx, (u32)src_line + 1 })) return false;
            }
        }
    }
    return true;
}

}  // namespace

bool wasm_resolve_rel_path(const char* base_path, const char* rel, char* out, u32 cap) {
    if (!out || cap < 2) return false;
    out[0] = 0;
    if (!base_path || !base_path[0] || !rel || !rel[0]) return false;
    if (starts_with_ci(rel, "http://") || starts_with_ci(rel, "https://") || starts_with_ci(rel, "file://")) return false;
    if (rel[0] == '/' || rel[0] == '\\') return false;
    for (const char* p = rel; *p; ++p) {
        const u8 ch = (u8)*p;
        if (ch < 0x20 || ch == ':') return false;
        if (p[0] == '.' && p[1] == '.' && (p == rel || p[-1] == '/' || p[-1] == '\\') &&
            (p[2] == 0 || p[2] == '/' || p[2] == '\\'))
            return false;
    }
    const char* slash1 = strrchr(base_path, '/');
    const char* slash2 = strrchr(base_path, '\\');
    const char* sep = slash1 && slash2 ? (slash1 > slash2 ? slash1 : slash2) : (slash1 ? slash1 : slash2);
    const size_t dir_len = sep ? (size_t)(sep - base_path + 1) : 0;
    const size_t rel_len = strlen(rel);
    if (dir_len + rel_len + 1 > cap) return false;
    if (dir_len) memcpy(out, base_path, dir_len);
    memcpy(out + dir_len, rel, rel_len + 1);
    return true;
}

bool wasm_sourcemap_parse(const u8* json, u64 size, WasmSourceMap* out, Arena* arena) {
    *out = {};
    if (!json || !size || size > MAX_SOURCEMAP_BYTES || !arena) return false;
    JCur c = { json, json + size, false };
    if (!j_eat(&c, '{')) return false;

    i64 version = -1;
    Vec<char> key = {};
    Vec<char> val = {};
    Vec<char> root = {};
    Vec<char> mappings = {};
    Vec<const char*> raw_sources = {};
    bool have_mappings = false;

    if (!j_eat(&c, '}')) {
        for (;;) {
            if (!j_string(&c, &key) || !j_eat(&c, ':')) { c.bad = true; break; }
            const char* k = key.count ? key.data : "";
            if (!strcmp(k, "version")) {
                if (!j_int(&c, &version)) break;
            } else if (!strcmp(k, "sourceRoot")) {
                j_ws(&c);
                if (c.p < c.end && *c.p == 'n') {
                    if (!j_skip(&c, 0)) break;
                } else {
                    if (!j_string(&c, &root)) break;
                }
            } else if (!strcmp(k, "mappings")) {
                if (!j_string(&c, &mappings)) break;
                have_mappings = true;
            } else if (!strcmp(k, "sources")) {
                if (!j_eat(&c, '[')) { c.bad = true; break; }
                if (!j_eat(&c, ']')) {
                    for (;;) {
                        j_ws(&c);
                        if (c.p < c.end && *c.p == 'n') {
                            if (!j_skip(&c, 0)) break;
                            if (raw_sources.count < MAX_SOURCEMAP_SOURCES) vec_push(&raw_sources, (const char*)"");
                        } else {
                            if (!j_string(&c, &val)) break;
                            const char* copy = arena_strdup(arena, val.data, val.count ? val.count - 1 : 0);
                            if (!copy) { c.bad = true; break; }
                            if (raw_sources.count < MAX_SOURCEMAP_SOURCES && !vec_push(&raw_sources, copy)) {
                                c.bad = true;
                                break;
                            }
                        }
                        if (j_eat(&c, ',')) continue;
                        if (j_eat(&c, ']')) break;
                        c.bad = true;
                        break;
                    }
                }
                if (c.bad) break;
            } else {
                if (!j_skip(&c, 0)) break;
            }
            if (j_eat(&c, ',')) continue;
            if (j_eat(&c, '}')) break;
            c.bad = true;
            break;
        }
    }

    bool ok = !c.bad && version == 3 && have_mappings && raw_sources.count > 0;
    Vec<WasmSrcMapEntry> entries = {};
    if (ok) {
        const u32 mlen = mappings.count ? mappings.count - 1 : 0;
        ok = decode_mappings(mappings.data, mlen, raw_sources.count, &entries);
    }
    if (ok && entries.count > 1) {
        WasmSrcMapEntry* tmp = (WasmSrcMapEntry*)malloc((size_t)entries.count * sizeof(WasmSrcMapEntry));
        if (!tmp) {
            ok = false;
        } else {
            radix_sort(entries.data, tmp, entries.count, [](const WasmSrcMapEntry& e) { return e.rva; });
            free(tmp);
            u32 uniq = 0;
            for (u32 i = 0; i < entries.count; ++i) {
                if (uniq && entries.data[uniq - 1].rva == entries.data[i].rva) continue;
                entries.data[uniq++] = entries.data[i];
            }
            entries.count = uniq;
        }
    }
    if (ok) {
        const char* rstr = root.count > 1 ? root.data : nullptr;
        const size_t rlen = rstr ? strlen(rstr) : 0;
        const char** srcs = arena_push_array<const char*>(arena, raw_sources.count);
        WasmSrcMapEntry* ents = entries.count ? arena_push_array<WasmSrcMapEntry>(arena, entries.count) : nullptr;
        if (!srcs || (entries.count && !ents)) {
            ok = false;
        } else {
            for (u32 i = 0; i < raw_sources.count; ++i) {
                const char* s = raw_sources.data[i];
                if (rstr && s[0] && s[0] != '/' && s[0] != '\\' && !strchr(s, ':')) {
                    const bool need_sep = rstr[rlen - 1] != '/' && rstr[rlen - 1] != '\\';
                    const size_t slen = strlen(s);
                    char* joined = (char*)arena_push(arena, rlen + (need_sep ? 1 : 0) + slen + 1, 1);
                    if (joined) {
                        memcpy(joined, rstr, rlen);
                        if (need_sep) joined[rlen] = '/';
                        memcpy(joined + rlen + (need_sep ? 1 : 0), s, slen + 1);
                        srcs[i] = joined;
                    } else {
                        srcs[i] = s;
                    }
                } else {
                    srcs[i] = s;
                }
            }
            if (entries.count) memcpy(ents, entries.data, (size_t)entries.count * sizeof(WasmSrcMapEntry));
            out->sources = srcs;
            out->source_count = raw_sources.count;
            out->entries = ents;
            out->entry_count = entries.count;
        }
    }
    vec_free(&entries);
    vec_free(&raw_sources);
    vec_free(&mappings);
    vec_free(&root);
    vec_free(&val);
    vec_free(&key);
    return ok && out->entry_count > 0;
}

bool wasm_sourcemap_load(const char* wasm_path, const char* url, WasmSourceMap* out, Arena* arena) {
    *out = {};
    if (!url || !url[0] || !arena) return false;
    if (starts_with_ci(url, "http://") || starts_with_ci(url, "https://")) return false;
    if (starts_with_ci(url, "data:")) {
        const char* b64 = find_ci(url, ";base64,", 128);
        if (!b64) return false;
        if (!starts_with_ci(url + 5, "application/json") && !starts_with_ci(url + 5, "text/plain") && url[5] != ';')
            return false;
        u64 dec_size = 0;
        u8* dec = b64_decode_buf(b64 + 8, &dec_size);
        if (!dec) return false;
        const bool ok = wasm_sourcemap_parse(dec, dec_size, out, arena);
        free(dec);
        return ok;
    }
    char path[1024];
    if (!wasm_resolve_rel_path(wasm_path, url, path, sizeof(path))) return false;
    wchar_t wpath[1024];
    if (!wide_from_utf8(wpath, ARRAY_COUNT(wpath), path)) return false;
    MappedFile mf = {};
    if (!file_map(&mf, wpath)) return false;
    const bool ok = mf.size <= MAX_SOURCEMAP_BYTES && wasm_sourcemap_parse(mf.data, mf.size, out, arena);
    file_unmap(&mf);
    return ok;
}

bool wasm_sourcemap_line_at(const WasmSourceMap* sm, Rva rva, const char** file, u32* line) {
    if (file) *file = nullptr;
    if (line) *line = 0;
    if (!sm || !sm->entry_count || !sm->entries) return false;
    u32 lo = 0, hi = sm->entry_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (sm->entries[mid].rva <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return false;
    const WasmSrcMapEntry& e = sm->entries[lo - 1];
    if (e.file_idx >= sm->source_count) return false;
    if (file) *file = sm->sources[e.file_idx];
    if (line) *line = e.line;
    return true;
}
