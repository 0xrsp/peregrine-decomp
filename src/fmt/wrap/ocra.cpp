// Ruby wrappers (docs/MANAGED.md §3.14).
//
// OCRA / OCRAN: [stub exe][op stream][u32 LE op stream offset][signature 41 B6 BA 4E].
//   OCRA 1.3 (classic): u32 opcodes, strings = u16 length (incl. NUL) + bytes:
//     0 end, 1 create dir (name), 2 create file (name, u32 size, bytes), 3 create process (image, cmdline),
//     4 decompress LZMA (u32 size, LZMA-alone stream holding more ops), 5 setenv (name, value),
//     6 post create process (image, cmdline), 7 enable debug mode, 8 create inst directory (u32 delete-after flag).
//   OCRAN 1.3+: u8 flags (0x01 debug, 0x02 extract to exe dir, 0x04 auto-clean inst dir, 0x08 chdir before script,
//     0x10 data LZMA-compressed), then (the LZMA-alone stream holding) u8 opcodes, strings = u32 length (incl. NUL):
//     1 create dir (name), 2 create file (name, u32 size, bytes), 3 setenv (name, value),
//     4 set script (u32 length + NUL-separated argv, empty string last); the stream ends at the offset field.
// Paths use '\' (shown with '/'). The script entry, launch command, environment and gem list (specifications/*.gemspec)
// go into the manifest. Ruby Packer (rubyc) and Tebako are detected from their memfs mount strings only.
#include "fmt/wrap/node_wrap.h"
#include "core/arena.h"
#include "core/decompress.h"
#include <stdio.h>

namespace {

const u8 SIGNATURE[4] = { 0x41, 0xB6, 0xBA, 0x4E };
constexpr u32 OCRA_MAX_OPS = 1u << 20;
constexpr u32 OCRA_MAX_DEPTH = 4;
constexpr u32 OCRA_MAX_ENV = 256;

// Masked (node_memmem_masked): "memfs__", the end of the mount points "/__tebako_memfs__" (Tebako) and
// "/__enclose_io_memfs__" (Ruby Packer); the prefix is checked after a hit, so the scan runs once.
const char MEMFS_MASKED[] = "nfngt``";
constexpr u64 RUBY_SCAN = 64 * MiB;

struct OcraKv { const char* key; const char* value; };

struct OcraInfo {               // ContainerList.user
    bool ocran, detect_only, compressed;
    u8 flags;                   // OCRAN flags
    u32 ops, files, dirs;
    const char* launch;         // command line (OCRA: image + cmdline; OCRAN: argv joined)
    const char* script;         // script entry (the argument after the interpreter)
    OcraKv env[OCRA_MAX_ENV]; u32 env_count;
    bool debug, delete_inst;
};

struct OcraRd {
    const u8* p; u64 n, at;
    bool bad;
};

u32 rd_u32(OcraRd* r) {
    if (r->n - r->at < 4) { r->bad = true; return 0; }
    const u32 v = node_rd32(r->p + r->at);
    r->at += 4;
    return v;
}

// u16 (classic) or u32 (OCRAN) length + bytes; the trailing NUL is dropped.
const char* rd_str(OcraRd* r, bool wide_len, u32* len_out) {
    u64 len;
    if (wide_len) len = rd_u32(r);
    else {
        if (r->n - r->at < 2) { r->bad = true; return nullptr; }
        len = (u64)r->p[r->at] | (u64)r->p[r->at + 1] << 8;
        r->at += 2;
    }
    if (r->bad || len > r->n - r->at) { r->bad = true; return nullptr; }
    const char* s = (const char*)r->p + r->at;
    r->at += len;
    u32 l = (u32)len;
    while (l && !s[l - 1]) --l;
    *len_out = l;
    return s;
}

// Real classic OCRA 1.3 NUL-terminated string (Ruby pack "Z*").
const char* rd_str_nul(OcraRd* r, u32* len_out) {
    const u64 rem = r->n - r->at;
    const u64 max_len = rem < 65536 ? rem : 65536;
    const u8* z = (const u8*)memchr(r->p + r->at, 0, (size_t)max_len);
    if (!z) { r->bad = true; return nullptr; }
    const char* s = (const char*)r->p + r->at;
    const u32 l = (u32)(z - (r->p + r->at));
    r->at += (u64)l + 1;
    *len_out = l;
    return s;
}

const char* rd_classic_str(OcraRd* r, bool nul_term, u32* len_out) {
    return nul_term ? rd_str_nul(r, len_out) : rd_str(r, false, len_out);
}

struct OcraParse {
    Arena* arena;
    NodeListBuf* out;
    OcraInfo* info;
    u64 base;                   // offset of this stream's byte 0 in the span (CE_NONE-like ~0 for decoded streams)
};

const char* dup(Arena* a, const char* s, u32 n) { return arena_strdup(a, s, n); }

void add_env(OcraParse* c, const char* k, u32 kl, const char* v, u32 vl) {
    if (c->info->env_count >= OCRA_MAX_ENV) return;
    c->info->env[c->info->env_count++] = { dup(c->arena, k, kl), dup(c->arena, v, vl) };
}

void add_file(OcraParse* c, OcraRd* r, const char* name, u32 nl, u64 size) {
    const u8* data = r->p + r->at;
    const u64 off = c->base == ~0ull ? 0 : c->base + r->at;
    node_add(c->out, name, nl, size, size, off, node_classify(data, size), data, nullptr);
    ++c->info->files;
}

void set_launch(OcraParse* c, const char* image, u32 il, const char* cmd, u32 cl) {
    char buf[2048];
    snprintf(buf, sizeof(buf), "%.*s%s%.*s", (int)il, image, il && cl ? " | " : "", (int)cl, cmd);
    c->info->launch = dup(c->arena, buf, (u32)strlen(buf));
}

bool parse_classic(OcraParse* c, const u8* p, u64 n, u64 base, u32 depth, bool nul_term);

// OCRAN op stream (u8 opcodes, u32 lengths).
bool parse_ocran(OcraParse* c, const u8* p, u64 n, u64 base) {
    OcraRd r = { p, n, 0, false };
    c->base = base;
    while (r.at < n && c->info->ops < OCRA_MAX_OPS) {
        const u8 op = p[r.at++];
        ++c->info->ops;
        u32 l1 = 0, l2 = 0;
        if (op == 1) {
            const char* s = rd_str(&r, true, &l1);
            if (r.bad) return false;
            node_add(c->out, s, l1, 0, 0, 0, CE_DIR, nullptr, nullptr);
            ++c->info->dirs;
        } else if (op == 2) {
            const char* s = rd_str(&r, true, &l1);
            const u64 size = rd_u32(&r);
            if (r.bad || size > n - r.at) return false;
            add_file(c, &r, s, l1, size);
            r.at += size;
        } else if (op == 3) {
            const char* k = rd_str(&r, true, &l1);
            const char* v = r.bad ? nullptr : rd_str(&r, true, &l2);
            if (r.bad) return false;
            add_env(c, k, l1, v, l2);
        } else if (op == 4) {
            const u64 len = rd_u32(&r);
            if (r.bad || len > n - r.at) return false;
            // NUL-separated argv, empty string last.
            const char* a = (const char*)p + r.at;
            char buf[2048];
            buf[0] = 0;
            u32 o = 0, argc = 0;
            buf[0] = 0;
            for (u64 i = 0; i < len && o + 2 < sizeof(buf);) {
                u64 e = i;
                while (e < len && a[e]) ++e;
                if (e == i) break;
                const u32 al = (u32)((e - i) < 65536 ? (e - i) : 65536);
                if (argc == 1) c->info->script = dup(c->arena, a + i, al);
                const u64 alen = e - i < sizeof(buf) ? e - i : sizeof(buf);
                const int w = snprintf(buf + o, sizeof(buf) - o, "%s%.*s", o ? " " : "", (int)alen, a + i);
                if (w > 0) o = (u32)w < sizeof(buf) - o ? o + (u32)w : (u32)sizeof(buf) - 1;
                ++argc;
                i = e + 1;
            }
            c->info->launch = dup(c->arena, buf, o);
            r.at += len;
        } else {
            return false;
        }
    }
    return true;
}

bool parse_classic(OcraParse* c, const u8* p, u64 n, u64 base, u32 depth, bool nul_term) {
    OcraRd r = { p, n, 0, false };
    while (c->info->ops < OCRA_MAX_OPS) {
        c->base = base;
        const u32 op = rd_u32(&r);
        if (r.bad) return depth > 0;            // decoded streams may simply end
        ++c->info->ops;
        u32 l1 = 0, l2 = 0;
        switch (op) {
            case 0: return true;
            case 1: {
                const char* s = rd_classic_str(&r, nul_term, &l1);
                if (r.bad) return false;
                node_add(c->out, s, l1, 0, 0, 0, CE_DIR, nullptr, nullptr);
                ++c->info->dirs;
                break;
            }
            case 2: {
                const char* s = rd_classic_str(&r, nul_term, &l1);
                const u64 size = rd_u32(&r);
                if (r.bad || size > n - r.at) return false;
                add_file(c, &r, s, l1, size);
                r.at += size;
                break;
            }
            case 3: case 6: {
                const char* img = rd_classic_str(&r, nul_term, &l1);
                const char* cmd = r.bad ? nullptr : rd_classic_str(&r, nul_term, &l2);
                if (r.bad) return false;
                set_launch(c, img, l1, cmd, l2);
                // The script is the first argument of the command line ending in .rb / .rbw.
                for (u32 i = 0; i + 3 <= l2; ++i) {
                    if (cmd[i] != '.' || (cmd[i + 1] != 'r' && cmd[i + 1] != 'R') ||
                        (cmd[i + 2] != 'b' && cmd[i + 2] != 'B')) continue;
                    u32 e = i + 3;
                    if (e < l2 && (cmd[e] == 'w' || cmd[e] == 'W')) ++e;
                    if (e < l2 && cmd[e] != ' ' && cmd[e] != '"') continue;
                    u32 b = i;
                    while (b && cmd[b - 1] != ' ' && cmd[b - 1] != '"') --b;
                    c->info->script = dup(c->arena, cmd + b, e - b);
                    break;
                }
                break;
            }
            case 4: {
                const u64 size = rd_u32(&r);
                if (r.bad || size > n - r.at || depth >= OCRA_MAX_DEPTH) return false;
                DecBuf b = {};
                const u64 want = size >= 13 ? node_rd64(p + r.at + 5) : 0;
                const u64 cap = ct_budget_cap(want && want != ~0ull && want < 256 * MiB ? want : 256 * MiB);
                const u8 st = lzma_alone_decode(p + r.at, size, cap, &b);
                c->info->compressed = true;
                if ((st != DEC_OK && st != DEC_LIMIT) || !ct_budget_charge(b.size, size)) { dec_free(&b); return false; }
                u8* copy = (u8*)arena_push(c->arena, b.size ? b.size : 1, 16);
                if (!copy) { dec_free(&b); return false; }
                if (b.size) memcpy(copy, b.data, b.size);
                const u64 bn = b.size;
                dec_free(&b);
                if (!parse_classic(c, copy, bn, ~0ull, depth + 1, nul_term)) return false;
                r.at += size;
                break;
            }
            case 5: {
                const char* k = rd_classic_str(&r, nul_term, &l1);
                const char* v = r.bad ? nullptr : rd_classic_str(&r, nul_term, &l2);
                if (r.bad) return false;
                add_env(c, k, l1, v, l2);
                break;
            }
            case 7: c->info->debug = true; break;
            case 8: c->info->delete_inst = rd_u32(&r) != 0; if (r.bad) return false; break;
            default: return false;
        }
    }
    return true;
}

bool ocra_trailer(const u8* d, u64 n, u64* ops) {
    if (n < 8 || memcmp(d + n - 4, SIGNATURE, 4)) return false;
    *ops = node_rd32(d + n - 8);
    return *ops < n - 8;
}

bool ocra_probe(CtProbeIn* in, CtSpan* out) {
    u64 ops;
    if (ocra_trailer(in->file, in->size, &ops)) {
        out->data = in->file + ops;
        out->size = in->size - ops;
        return true;
    }
    const u64 se = ct_pe_signed_end(in->file, in->size);
    if (se < in->size && ocra_trailer(in->file, se, &ops)) {
        out->data = in->file + ops;
        out->size = se - ops;
        return true;
    }
    // Ruby Packer / Tebako: memfs mount strings in the program (detect only).
    if (!in->img) return false;
    const u64 scan = in->size < RUBY_SCAN ? in->size : RUBY_SCAN;
    const char* what = nullptr;
    for (u64 p = 0; p < scan && !what;) {
        const u8* h = node_memmem_masked(in->file + p, scan - p, MEMFS_MASKED);
        if (!h) break;
        const u64 at = (u64)(h - in->file);
        // "__tebako_" = 9 bytes, "__enclose_io_" = 13 bytes before "memfs__" (compared masked: no plain text here).
        char pre[16];
        if (at >= 9) {
            for (u32 k = 0; k < 9; ++k) pre[k] = (char)(in->file[at - 9 + k] + 1);
            if (!memcmp(pre, "``ufcblp`", 9)) what = "Tebako";
        }
        if (!what && at >= 13) {
            for (u32 k = 0; k < 13; ++k) pre[k] = (char)(in->file[at - 13 + k] + 1);
            if (!memcmp(pre, "``fodmptf`jp`", 13)) what = "Ruby Packer";
        }
        p = at + 1;
    }
    if (!what) return false;
    out->data = in->file;
    out->size = in->size;
    snprintf(out->version, sizeof(out->version), "%s (detected only, not decoded)", what);
    return true;
}

bool ocra_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    OcraInfo* info = arena_push_array<OcraInfo>(arena, 1);
    if (!info) { snprintf(err, err_cap, "out of memory"); return false; }
    out->user = info;
    // The span is [op stream, end of file): the trailer is its last 8 bytes.
    if (n < 9 || memcmp(d + n - 4, SIGNATURE, 4)) {
        info->detect_only = true;
        return true;
    }
    const u64 end = n - 8;
    NodeListBuf l;
    node_list_init(&l, arena);
    OcraParse c = { arena, &l, info, 0 };
    const u32 first = end >= 4 ? node_rd32(d) : 0;
    bool ok;
    if (end >= 4 && first >= 1 && first <= 8) {
        ok = parse_classic(&c, d, end, 0, 0, false);
        if (!ok) {
            // Real classic OCRA 1.3 packs strings as NUL-terminated (Z*) rather than u16 length-prefixed.
            NodeListBuf l2;
            node_list_init(&l2, arena);
            OcraInfo info2 = {};
            OcraParse c2 = { arena, &l2, &info2, 0 };
            if (parse_classic(&c2, d, end, 0, 0, true)) {
                node_list_free(&l);
                l = l2;
                *info = info2;
                ok = true;
            } else {
                node_list_free(&l2);
            }
        }
        snprintf(out->version, sizeof(out->version), "OCRA");
    } else {
        info->ocran = true;
        info->flags = d[0];
        if (info->flags & 0x10) {
            info->compressed = true;
            DecBuf b = {};
            const u64 want = end >= 14 ? node_rd64(d + 6) : 0;
            const u64 cap = ct_budget_cap(want && want != ~0ull && want < 256 * MiB ? want : 256 * MiB);
            const u8 st = lzma_alone_decode(d + 1, end - 1, cap, &b);
            ok = (st == DEC_OK || st == DEC_LIMIT) && ct_budget_charge(b.size, end - 1);
            u8* copy = ok ? (u8*)arena_push(arena, b.size ? b.size : 1, 16) : nullptr;
            if (copy && b.size) memcpy(copy, b.data, b.size);
            const u64 bn = b.size;
            dec_free(&b);
            ok = copy && parse_ocran(&c, copy, bn, ~0ull);
        } else {
            ok = parse_ocran(&c, d + 1, end - 1, 1);
        }
        snprintf(out->version, sizeof(out->version), "OCRAN");
    }
    if (!ok) snprintf(out->warnings, sizeof(out->warnings), "OCRA: op stream ends early or is malformed after %u ops", info->ops);
    // Ruby version from lib/ruby/<x.y.z>/ paths.
    for (u32 i = 0; i < l.e.count; ++i) {
        const char* p = strstr(l.e.data[i].path, "lib/ruby/");
        if (!p || p[9] < '0' || p[9] > '9') continue;
        const char* e = p + 9;
        while (*e && *e != '/') ++e;
        snprintf(out->version + strlen(out->version), sizeof(out->version) - strlen(out->version), " (Ruby %.*s)",
                 (int)(e - p - 9 < 16 ? e - p - 9 : 16), p + 9);
        break;
    }
    if (!node_list_finish(&l, out)) { snprintf(err, err_cap, "out of memory"); return false; }
    return true;
}

bool ocra_manifest(const MfSource* src, MfDoc* doc) {
    bool any = false;
    for (u32 i = 0; i < src->payload_count; ++i) {
        const ContainerList& l = src->payloads[i];
        if (l.kind != CT_OCRA || !l.user) continue;
        const OcraInfo* info = (const OcraInfo*)l.user;
        const u32 s = mf_section_get(doc, MF_ROOT, "Ruby");
        mf_kv(doc, s, "packer", l.version[0] ? l.version : "OCRA");
        any = true;
        if (info->detect_only) continue;
        if (info->script) mf_kv(doc, s, "script entry", info->script);
        if (info->launch) mf_kv(doc, s, "launch", info->launch);
        mf_kv(doc, s, "compression", info->compressed ? "LZMA" : "none");
        if (info->ocran) {
            static const char* const fl[] = { "debug", "extract to exe dir", "auto-clean inst dir", "chdir before script",
                                              "data compressed" };
            char buf[160] = {};
            for (u32 k = 0; k < ARRAY_COUNT(fl); ++k)
                if (info->flags & (1u << k)) snprintf(buf + strlen(buf), sizeof(buf) - strlen(buf), "%s%s", buf[0] ? ", " : "", fl[k]);
            mf_kvf(doc, s, "flags", "0x%02X (%s)", info->flags, buf[0] ? buf : "none");
        } else {
            if (info->debug) mf_kv(doc, s, "debug", "enabled");
            mf_kv(doc, s, "delete inst dir", info->delete_inst ? "yes" : "no");
        }
        mf_kvf(doc, s, "files", "%u (%u directories, %u ops)", info->files, info->dirs, info->ops);
        if (info->env_count) {
            const u32 e = mf_list(doc, s, "environment");
            for (u32 k = 0; k < info->env_count; ++k) mf_itemf(doc, e, "%s=%s", info->env[k].key, info->env[k].value);
        }
        const u32 gems = mf_list(doc, s, "gems");
        u32 shown = 0;
        for (u32 k = 0; k < l.count && shown < 4096; ++k) {
            const char* p = l.entries[k].path;
            const char* sp = strstr(p, "/specifications/");
            const size_t pl = strlen(p);
            if (!sp || pl < 9 || strcmp(p + pl - 8, ".gemspec")) continue;
            const char* b = strrchr(p, '/') + 1;
            mf_itemf(doc, gems, "%.*s", (int)(p + pl - 8 - b), b);
            ++shown;
        }
    }
    return any;
}

const CtFormatDesc s_ct_ocra = { CT_OCRA, "Ruby packer", CTW_TRAILER, false, nullptr, ocra_probe, ocra_list, nullptr };
const MfManifestProvider s_mf_ocra = { "Ruby OCRA", 150, ocra_manifest };

}   // namespace

CT_REGISTER(s_ct_ocra);
MF_MANIFEST_REGISTER(s_mf_ocra);
