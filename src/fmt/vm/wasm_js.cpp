// WebAssembly modules embedded in JavaScript / HTML (docs/MANAGED.md §3.1 T1): base64 strings starting "AGFzbQ"
// (the encoding of "\0asm"; plain or in a data: URL) and array literals starting 0,97,115,109 (Uint8Array /
// Buffer.from / plain arrays, decimal or hex). A text file holding any becomes a CT_JS_EMBED container whose members
// are the decoded modules (CE_VM: they open as wasm programs, `--member wasm_0.wasm`); a JS member of another container
// (asar, pkg, Bun ...) nests the same way ("app.asar!dist/app.js!wasm_0.wasm").
#include "fmt/vm/wasm.h"
#include "zc/arena.h"
#include "zc/base64.h"
#include "fmt/ct.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 MAX_HITS = 256;
constexpr u64 MIN_MODULE = 8;                   // "\0asm" + version

int b64_value(u8 c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

bool is_b64(u8 c) { return b64_value(c) >= 0; }
bool is_digit(u8 c) { return c >= '0' && c <= '9'; }
bool is_space(u8 c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
int hex_val(u8 c) {
    if (c >= '0' && c <= '9') return c - '0';
    if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') return (c | 0x20) - 'a' + 10;
    return -1;
}

bool valid_wasm_hdr(const u8 h[8]) {
    if (memcmp(h, "\0asm", 4)) return false;
    const u32 v = (u32)h[4] | (u32)h[5] << 8 | (u32)h[6] << 16 | (u32)h[7] << 24;
    return v == 1 || v == 0x0001000Du;
}

// Array literal at d[i] ('[' already seen at i - 1 or a '(' list): returns the length in bytes of the literal text up to
// the closing bracket and whether it starts with the wasm magic + valid version; kind 1 decimal / 2 hex.
bool array_at(const u8* d, u64 n, u64 i, u64* len, u8* kind) {
    u8 hdr[8] = {};
    u64 p = i;
    u32 k = 0;
    u8 hex = 0;
    for (; p < n; ++k) {
        while (p < n && is_space(d[p])) ++p;
        if (p >= n) return false;
        if (d[p] == ']' || d[p] == ')') break;
        u32 v = 0, digits = 0;
        if (d[p] == '0' && p + 1 < n && (d[p + 1] == 'x' || d[p + 1] == 'X')) {
            hex = 1;
            p += 2;
            for (; p < n && digits < 3; ++p, ++digits) {
                const int x = hex_val(d[p]);
                if (x < 0) break;
                v = v * 16 + (u32)x;
            }
        } else {
            for (; p < n && is_digit(d[p]) && digits < 4; ++p, ++digits) v = v * 10 + (d[p] - '0');
        }
        if (!digits || v > 255) return false;
        if (k < 8) hdr[k] = (u8)v;
        if (k == 3 && memcmp(hdr, "\0asm", 4)) return false;
        if (k == 7 && !valid_wasm_hdr(hdr)) return false;
        while (p < n && is_space(d[p])) ++p;
        if (p < n && d[p] == ',') { ++p; continue; }
        if (p < n && (d[p] == ']' || d[p] == ')')) { ++k; break; }
        return false;
    }
    if (k < MIN_MODULE || p >= n) return false;
    *len = p - i;
    *kind = hex ? 2 : 1;
    return true;
}

bool hex_str_at(const u8* d, u64 n, u64 i, u64* len) {
    if (i + 16 > n) return false;
    u8 hdr[8] = {};
    for (u32 k = 0; k < 8; ++k) {
        const int hi = hex_val(d[i + 2 * k]), lo = hex_val(d[i + 2 * k + 1]);
        if (hi < 0 || lo < 0) return false;
        hdr[k] = (u8)(hi << 4 | lo);
    }
    if (!valid_wasm_hdr(hdr)) return false;
    u64 p = i + 16;
    while (p + 1 < n && hex_val(d[p]) >= 0 && hex_val(d[p + 1]) >= 0) p += 2;
    if (p < n && hex_val(d[p]) >= 0) return false;     // odd hex nibble
    *len = p - i;
    return true;
}

// JS escaped binary string inside quotes: "\x00asm\x01\x00\x00\x00..." or "\0asm...".
bool esc_str_at(const u8* d, u64 n, u64 i, u8 quote, u64* len) {
    u64 p = i;
    u8 hdr[8] = {};
    u32 out = 0;
    while (p < n && d[p] != quote) {
        u8 v = 0;
        if (d[p] == '\\') {
            if (p + 1 >= n) return false;
            const u8 e = d[++p];
            if (e == 'x' && p + 2 < n && hex_val(d[p + 1]) >= 0 && hex_val(d[p + 2]) >= 0) {
                v = (u8)(hex_val(d[p + 1]) << 4 | hex_val(d[p + 2]));
                p += 3;
            } else if (e == 'u' && p + 4 < n && hex_val(d[p + 1]) == 0 && hex_val(d[p + 2]) == 0 &&
                       hex_val(d[p + 3]) >= 0 && hex_val(d[p + 4]) >= 0) {
                v = (u8)(hex_val(d[p + 3]) << 4 | hex_val(d[p + 4]));
                p += 5;
            } else if (e >= '0' && e <= '7') {
                u32 o = e - '0';
                ++p;
                for (u32 k = 0; k < 2 && p < n && d[p] >= '0' && d[p] <= '7' && o * 8 + (d[p] - '0') <= 255; ++k)
                    o = o * 8 + (d[p++] - '0');
                v = (u8)o;
            } else {
                v = e == 'n' ? '\n' : e == 'r' ? '\r' : e == 't' ? '\t' : e == 'b' ? '\b' : e == 'f' ? '\f' : e;
                ++p;
            }
        } else {
            if (d[p] == '\n' || d[p] == '\r') return false;
            v = d[p++];
        }
        if (out < 8) hdr[out] = v;
        ++out;
        if (out == 4 && memcmp(hdr, "\0asm", 4)) return false;
        if (out == 8 && !valid_wasm_hdr(hdr)) return false;
    }
    if (out < MIN_MODULE || p >= n || d[p] != quote) return false;
    *len = p - i;
    return true;
}

bool looks_text(const u8* d, u64 n) {
    const u64 m = n < 4096 ? n : 4096;
    u32 bad = 0;
    for (u64 i = 0; i < m; ++i) {
        const u8 c = d[i];
        if (!c) return false;
        bad += c < 0x20 && !is_space(c);
    }
    return m >= 16 && bad * 64 <= m;
}

}  // namespace

u32 wasm_js_scan(const u8* d, u64 n, WasmJsHit* out, u32 cap) {
    u32 hits = 0;
    for (u64 i = 0; i + 8 <= n && hits < cap; ++i) {
        const u8 c = d[i];
        if (c == 'A' && !memcmp(d + i, "AGFzbQ", 6) && (i == 0 || !is_b64(d[i - 1]))) {
            u64 e = i;
            bool saw_eq = false;
            while (e < n) {
                if (!saw_eq && is_b64(d[e])) { ++e; continue; }
                if (d[e] == '=') { saw_eq = true; ++e; continue; }
                if (is_space(d[e])) { ++e; continue; }
                break;
            }
            while (e > i && is_space(d[e - 1])) --e;
            WasmJsHit cand = { i, e - i, 0 };
            u8 hdr[8] = {};
            if (e - i >= 11 && wasm_js_decode(d, n, &cand, hdr, 8) == 8 && valid_wasm_hdr(hdr)) {
                out[hits++] = cand;
                i = e - 1;
            }
        } else if ((c == '[' || c == '(') && i + 1 < n) {
            u64 j = i + 1;
            while (j < n && is_space(d[j])) ++j;
            if (j < n && d[j] == '0') {
                u64 len;
                u8 kind;
                if (array_at(d, n, j, &len, &kind)) {
                    out[hits++] = WasmJsHit{ j, len, kind };
                    i = j + len;
                }
            }
        } else if (c == '0' && i + 16 <= n && d[i + 1] == '0' && d[i + 2] == '6' && d[i + 3] == '1' &&
                   (i == 0 || hex_val(d[i - 1]) < 0)) {
            u64 len;
            if (hex_str_at(d, n, i, &len)) {
                out[hits++] = WasmJsHit{ i, len, 3 };
                i += len - 1;
            }
        } else if ((c == '"' || c == '\'' || c == '`') && i + 8 < n && d[i + 1] == '\\') {
            u64 len;
            if (esc_str_at(d, n, i + 1, c, &len)) {
                out[hits++] = WasmJsHit{ i + 1, len, 4 };
                i = i + 1 + len;
            }
        }
    }
    return hits;
}

u64 wasm_js_decode(const u8* d, u64 n, const WasmJsHit* h, u8* out, u64 cap) {
    if (h->off > n || h->len > n - h->off) return 0;
    const u8* s = d + h->off;
    u64 o = 0;
    if (h->kind == 0) {     // both alphabets; stops at '=' or the first other character; what fits in `out`
        const u32 len = h->len < 0xFFFFFFF0ull ? (u32)h->len : 0xFFFFFFF0u;
        const u32 room = cap < 0xFFFFFFF0ull ? (u32)cap : 0xFFFFFFF0u;
        const u32 got = base64_decode_buf(out, room, (const char*)s, len,
                                          B64_ANY_ALPHABET | B64_SKIP_SPACE | B64_STOP_AT_PAD | B64_STOP_AT_INVALID |
                                              B64_IGNORE_DANGLING | B64_TRUNCATE);
        return got == B64_ERROR ? 0 : got;
    }
    if (h->kind == 3) {
        for (u64 i = 0; i + 1 < h->len && o < cap; i += 2) {
            const int hi = hex_val(s[i]), lo = hex_val(s[i + 1]);
            if (hi < 0 || lo < 0) break;
            out[o++] = (u8)(hi << 4 | lo);
        }
        return o;
    }
    if (h->kind == 4) {
        for (u64 i = 0; i < h->len && o < cap;) {
            if (s[i] == '\\' && i + 1 < h->len) {
                const u8 e = s[++i];
                if (e == 'x' && i + 2 < h->len && hex_val(s[i + 1]) >= 0 && hex_val(s[i + 2]) >= 0) {
                    out[o++] = (u8)(hex_val(s[i + 1]) << 4 | hex_val(s[i + 2]));
                    i += 3;
                } else if (e == 'u' && i + 4 < h->len && hex_val(s[i + 3]) >= 0 && hex_val(s[i + 4]) >= 0) {
                    out[o++] = (u8)(hex_val(s[i + 3]) << 4 | hex_val(s[i + 4]));
                    i += 5;
                } else if (e >= '0' && e <= '7') {
                    u32 v = e - '0';
                    ++i;
                    for (u32 k = 0; k < 2 && i < h->len && s[i] >= '0' && s[i] <= '7' && v * 8 + (s[i] - '0') <= 255; ++k)
                        v = v * 8 + (s[i++] - '0');
                    out[o++] = (u8)v;
                } else {
                    out[o++] = e == 'n' ? '\n' : e == 'r' ? '\r' : e == 't' ? '\t' : e == 'b' ? '\b' : e == 'f' ? '\f' : e;
                    ++i;
                }
            } else {
                out[o++] = s[i++];
            }
        }
        return o;
    }
    for (u64 i = 0; i < h->len;) {
        while (i < h->len && (is_space(s[i]) || s[i] == ',')) ++i;
        if (i >= h->len) break;
        u32 v = 0;
        if (s[i] == '0' && i + 1 < h->len && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
            for (i += 2; i < h->len; ++i) {
                const int x = hex_val(s[i]);
                if (x < 0) break;
                v = v * 16 + (u32)x;
            }
        } else {
            while (i < h->len && is_digit(s[i])) v = v * 10 + (s[i++] - '0');
        }
        if (o >= cap) return o;
        out[o++] = (u8)v;
        if (i < h->len && !is_space(s[i]) && s[i] != ',') break;
    }
    return o;
}

namespace {

bool js_detect(const u8* d, u64 n) {
    if (!looks_text(d, n)) return false;
    WasmJsHit h[1];
    return wasm_js_scan(d, n, h, 1) == 1;
}

bool js_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    WasmJsHit hits[MAX_HITS];
    const u32 count = wasm_js_scan(d, n, hits, MAX_HITS);
    if (!count) { snprintf(err, err_cap, "no embedded wasm module"); return false; }
    out->entries = arena_push_array<ContainerEntry>(arena, count);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    static const char* const KIND[5] = { "base64", "decimal array", "hex array", "hex string", "escaped string" };
    for (u32 i = 0; i < count; ++i) {
        const WasmJsHit& h = hits[i];
        const u64 want = h.kind == 0 ? h.len / 4 * 3 + 3 : h.kind == 4 ? h.len : h.len / 2 + 1;
        const u64 cap = ct_budget_cap(want);
        u8* buf = cap ? (u8*)arena_push(arena, cap, 16) : nullptr;
        const u64 size = buf ? wasm_js_decode(d, n, &h, buf, cap) : 0;
        if (buf && !ct_budget_charge(size, h.len)) break;
        ContainerEntry& e = out->entries[out->count++];
        e = {};
        char name[48], label[64];
        snprintf(name, sizeof(name), "wasm_%u.wasm", i);
        snprintf(label, sizeof(label), "%s at 0x%llX", h.kind < ARRAY_COUNT(KIND) ? KIND[h.kind] : "wasm", (unsigned long long)h.off);
        e.path = arena_strdup(arena, name, strlen(name));
        e.label = arena_strdup(arena, label, strlen(label));
        e.size = size;
        e.packed = h.len;
        e.offset = h.off;
        e.parent = CE_NONE;
        e.method = h.kind;
        e.data = buf;
        e.flags = size >= MIN_MODULE && !memcmp(buf, "\0asm", 4) ? (u8)CE_VM : (u8)CE_UNSUPPORTED;
    }
    snprintf(out->version, sizeof(out->version), "wasm in JS");
    return out->count != 0;
}

const CtFormatDesc s_js_embed = { CT_JS_EMBED, "JS-embedded wasm", CTW_FILE, false, js_detect, nullptr, js_list, nullptr };
CT_REGISTER(s_js_embed);

}  // namespace
