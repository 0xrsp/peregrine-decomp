// WebAssembly modules embedded in JavaScript / HTML (docs/MANAGED.md §3.1 T1): base64 strings starting "AGFzbQ"
// (the encoding of "\0asm"; plain or in a data: URL) and array literals starting 0,97,115,109 (Uint8Array /
// Buffer.from / plain arrays, decimal or hex). A text file holding any becomes a CT_JS_EMBED container whose members
// are the decoded modules (CE_VM: they open as wasm programs, `--member wasm_0.wasm`); a JS member of another container
// (asar, pkg, Bun ...) nests the same way ("app.asar!dist/app.js!wasm_0.wasm").
#include "fmt/vm/wasm.h"
#include "core/arena.h"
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

// Array literal at d[i] ('[' already seen at i - 1 or a '(' list): returns the length in bytes of the literal text up to
// the closing bracket and whether it starts with the wasm magic; kind 1 decimal / 2 hex.
bool array_at(const u8* d, u64 n, u64 i, u64* len, u8* kind) {
    static const u8 MAGIC[4] = { 0, 97, 115, 109 };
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
                const u8 c = d[p];
                const int x = is_digit(c) ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1;
                if (x < 0) break;
                v = v * 16 + (u32)x;
            }
        } else {
            for (; p < n && is_digit(d[p]) && digits < 4; ++p, ++digits) v = v * 10 + (d[p] - '0');
        }
        if (!digits || v > 255) return false;
        if (k < 4 && v != MAGIC[k]) return false;
        while (p < n && is_space(d[p])) ++p;
        if (p < n && d[p] == ',') ++p;
    }
    if (k < MIN_MODULE || p >= n) return false;
    *len = p - i;
    *kind = hex ? 2 : 1;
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
            while (e < n && is_b64(d[e])) ++e;
            while (e < n && d[e] == '=') ++e;
            if (e - i >= 11) {                       // at least the 8-byte header
                out[hits++] = WasmJsHit{ i, e - i, 0 };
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
        }
    }
    return hits;
}

u64 wasm_js_decode(const u8* d, u64 n, const WasmJsHit* h, u8* out, u64 cap) {
    if (h->off > n || h->len > n - h->off) return 0;
    const u8* s = d + h->off;
    u64 o = 0;
    if (h->kind == 0) {
        u32 acc = 0, bits = 0;
        for (u64 i = 0; i < h->len && s[i] != '='; ++i) {
            const int v = b64_value(s[i]);
            if (v < 0) break;
            acc = acc << 6 | (u32)v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                if (o >= cap) return o;
                out[o++] = (u8)(acc >> bits);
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
                const u8 c = s[i];
                const int x = is_digit(c) ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1;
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
    static const char* const KIND[3] = { "base64", "decimal array", "hex array" };
    for (u32 i = 0; i < count; ++i) {
        const WasmJsHit& h = hits[i];
        const u64 want = h.kind == 0 ? h.len / 4 * 3 + 3 : h.len / 2 + 1;
        const u64 cap = ct_budget_cap(want);
        u8* buf = cap ? (u8*)arena_push(arena, cap, 16) : nullptr;
        const u64 size = buf ? wasm_js_decode(d, n, &h, buf, cap) : 0;
        if (buf && !ct_budget_charge(size, h.len)) break;
        ContainerEntry& e = out->entries[out->count++];
        e = {};
        char name[48], label[64];
        snprintf(name, sizeof(name), "wasm_%u.wasm", i);
        snprintf(label, sizeof(label), "%s at 0x%llX", KIND[h.kind], (unsigned long long)h.off);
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
