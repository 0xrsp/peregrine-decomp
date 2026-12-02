// Compound-file / MSI writers and truth-file helpers for the installer tests, see test_msi_util.h.
#include "test_msi_util.h"
#include "fmt/installer/cfb.h"
#include "db/db.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 ENDC = 0xFFFFFFFEu, FREE = 0xFFFFFFFFu, FATS = 0xFFFFFFFDu, DIFS = 0xFFFFFFFCu, NOS = 0xFFFFFFFFu;

void w16(u8* p, u32 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }
void w32(u8* p, u32 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24); }

struct Buf {
    u8* d; u64 n, cap;
};
void put(Buf* b, const void* p, u64 n) {
    if (b->n + n > b->cap) {
        b->cap = (b->n + n) * 2 + 64;
        b->d = (u8*)realloc(b->d, b->cap);
    }
    memcpy(b->d + b->n, p, n);
    b->n += n;
}
void put16(Buf* b, u32 v) { u8 t[2]; w16(t, v); put(b, t, 2); }
void put32(Buf* b, u32 v) { u8 t[4]; w32(t, v); put(b, t, 4); }
void put24(Buf* b, u32 v) { u8 t[3] = { (u8)v, (u8)(v >> 8), (u8)(v >> 16) }; put(b, t, 3); }

i32 mime_index(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    if (c >= 'a' && c <= 'z') return c - 'a' + 36;
    if (c == '.') return 62;
    if (c == '_') return 63;
    return -1;
}

}  // namespace

u8* tm_cfb_build(const TmCfbNode* nodes, u32 n, const TmCfbOpts& o, u64* out_size) {
    const u32 ssz = 1u << o.shift, per = ssz / 4;
    const u32 ne = n + 1;
    // Sector plan: big streams, mini stream, mini FAT, directory, FAT, DIFAT.
    u32* start = (u32*)calloc(ne, 4);
    u32* nsec = (u32*)calloc(ne, 4);
    u32 next = 0, mini_secs = 0;
    for (u32 i = 0; i < n; ++i) {
        if (nodes[i].type != CFB_STREAM) continue;
        if (nodes[i].size >= 4096) {
            nsec[i + 1] = (nodes[i].size + ssz - 1) / ssz;
            start[i + 1] = next;
            next += nsec[i + 1];
        } else {
            start[i + 1] = mini_secs;
            mini_secs += (nodes[i].size + 63) / 64;
        }
    }
    const u32 ms_start = next, ms_secs = (mini_secs * 64 + ssz - 1) / ssz;
    next += ms_secs;
    const u32 mf_start = next, mf_secs = (mini_secs * 4 + ssz - 1) / ssz;
    next += mf_secs;
    const u32 dir_start = next, dir_secs = (ne * 128 + ssz - 1) / ssz;
    next += dir_secs;
    u32 F = 0, D = 0;
    for (;;) {
        const u32 total = next + F + D;
        const u32 nf = (total + per - 1) / per;
        const u32 nd = nf > 109 ? (nf - 109 + per - 2) / (per - 1) : 0;
        if (nf == F && nd == D) break;
        F = nf;
        D = nd;
    }
    const u32 fat_start = next, dif_start = next + F, total = next + F + D;
    const u64 size = ((u64)total + 1) * ssz;
    u8* f = (u8*)calloc(size, 1);
    u32* fat = (u32*)malloc((u64)F * per * 4);
    for (u64 i = 0; i < (u64)F * per; ++i) fat[i] = FREE;
    auto sec = [&](u32 s) { return f + ((u64)s + 1) * ssz; };
    // Big streams (optionally linked back to front).
    for (u32 i = 0; i < n; ++i) {
        const u32 e = i + 1;
        if (!nsec[e]) continue;
        const u32 k = nsec[e];
        for (u32 j = 0; j < k; ++j) {
            const u32 logical = o.reverse_chains ? k - 1 - j : j;    // physical sector j holds logical block `logical`
            const u32 off = logical * ssz;
            const u32 len = nodes[i].size - off < ssz ? nodes[i].size - off : ssz;
            memcpy(sec(start[e] + j), nodes[i].data + off, len);
        }
        if (o.reverse_chains) {
            for (u32 j = k; j-- > 1;) fat[start[e] + j] = start[e] + j - 1;
            fat[start[e]] = ENDC;
            start[e] += k - 1;
        } else {
            for (u32 j = 0; j + 1 < k; ++j) fat[start[e] + j] = start[e] + j + 1;
            fat[start[e] + k - 1] = ENDC;
        }
    }
    // Mini stream + mini FAT.
    u8* ms = (u8*)calloc((u64)ms_secs * ssz + 1, 1);
    u32* mfat = (u32*)malloc((u64)mf_secs * ssz + 4);
    for (u64 i = 0; i < (u64)mf_secs * per; ++i) mfat[i] = FREE;
    for (u32 i = 0; i < n; ++i) {
        if (nodes[i].type != CFB_STREAM || nodes[i].size >= 4096 || !nodes[i].size) continue;
        const u32 m0 = start[i + 1], k = (nodes[i].size + 63) / 64;
        memcpy(ms + (u64)m0 * 64, nodes[i].data, nodes[i].size);
        for (u32 j = 0; j + 1 < k; ++j) mfat[m0 + j] = m0 + j + 1;
        mfat[m0 + k - 1] = ENDC;
    }
    for (u32 j = 0; j < ms_secs; ++j) {
        memcpy(sec(ms_start + j), ms + (u64)j * ssz, ssz);
        fat[ms_start + j] = j + 1 < ms_secs ? ms_start + j + 1 : ENDC;
    }
    for (u32 j = 0; j < mf_secs; ++j) {
        for (u32 k = 0; k < per; ++k) w32(sec(mf_start + j) + k * 4, mfat[j * per + k]);
        fat[mf_start + j] = j + 1 < mf_secs ? mf_start + j + 1 : ENDC;
    }
    // Directory.
    u8* dir = (u8*)calloc((u64)dir_secs * ssz, 1);
    u32* child = (u32*)malloc(ne * 4);
    u32* left = (u32*)malloc(ne * 4);
    u32* right = (u32*)malloc(ne * 4);
    for (u32 i = 0; i < ne; ++i) child[i] = left[i] = right[i] = NOS;
    for (u32 s = 0; s < ne; ++s) {
        if (s && nodes[s - 1].type != CFB_STORAGE) continue;
        u32 prev = NOS;
        for (u32 i = 0; i < n; ++i) {
            if ((u32)(nodes[i].parent + 1) != s) continue;
            const u32 e = i + 1;
            if (prev == NOS) child[s] = e;
            else if (o.left_chain) { left[e] = child[s]; child[s] = e; }
            else right[prev] = e;
            prev = e;
        }
    }
    for (u32 e = 0; e < ne; ++e) {
        u8* p = dir + (u64)e * 128;
        u32 len = 0;
        if (!e) {
            const char* r = "Root Entry";
            for (; r[len]; ++len) w16(p + len * 2, (u8)r[len]);
            p[0x42] = CFB_ROOT;
            if (o.root_clsid) memcpy(p + 0x50, o.root_clsid, 16);
            w32(p + 0x74, ms_secs ? ms_start : ENDC);
            w32(p + 0x78, mini_secs * 64);
        } else {
            const TmCfbNode& nd = nodes[e - 1];
            if (nd.wname) { len = nd.wlen; for (u32 k = 0; k < len; ++k) w16(p + k * 2, nd.wname[k]); }
            else for (; nd.name[len] && len < 31; ++len) w16(p + len * 2, (u8)nd.name[len]);
            p[0x42] = nd.type;
            w32(p + 0x74, nd.type == CFB_STREAM && nd.size ? start[e] : (nd.type == CFB_STREAM ? ENDC : 0));
            w32(p + 0x78, nd.type == CFB_STREAM ? nd.size : 0);
        }
        w16(p + 0x40, (len + 1) * 2);
        p[0x43] = 1;
        w32(p + 0x44, left[e]);
        w32(p + 0x48, right[e]);
        w32(p + 0x4C, child[e]);
    }
    for (u32 j = 0; j < dir_secs; ++j) {
        memcpy(sec(dir_start + j), dir + (u64)j * ssz, ssz);
        fat[dir_start + j] = j + 1 < dir_secs ? dir_start + j + 1 : ENDC;
    }
    for (u32 j = 0; j < F; ++j) fat[fat_start + j] = FATS;
    for (u32 j = 0; j < D; ++j) fat[dif_start + j] = DIFS;
    for (u32 j = 0; j < F; ++j)
        for (u32 k = 0; k < per; ++k) w32(sec(fat_start + j) + k * 4, fat[j * per + k]);
    // Header + DIFAT.
    static const u8 sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    memcpy(f, sig, 8);
    w16(f + 0x18, 0x3E);
    w16(f + 0x1A, o.shift == 12 ? 4 : 3);
    w16(f + 0x1C, 0xFFFE);
    w16(f + 0x1E, o.shift);
    w16(f + 0x20, 6);
    w32(f + 0x28, o.shift == 12 ? dir_secs : 0);
    w32(f + 0x2C, F);
    w32(f + 0x30, dir_start);
    w32(f + 0x38, 4096);
    w32(f + 0x3C, mf_secs ? mf_start : ENDC);
    w32(f + 0x40, mf_secs);
    w32(f + 0x44, D ? dif_start : ENDC);
    w32(f + 0x48, D);
    for (u32 i = 0; i < 109; ++i) w32(f + 0x4C + i * 4, i < F ? fat_start + i : FREE);
    u32 fi = 109;
    for (u32 j = 0; j < D; ++j) {
        u8* p = sec(dif_start + j);
        for (u32 k = 0; k + 1 < per; ++k, ++fi) w32(p + k * 4, fi < F ? fat_start + fi : FREE);
        w32(p + (per - 1) * 4, j + 1 < D ? dif_start + j + 1 : ENDC);
    }
    free(start); free(nsec); free(fat); free(ms); free(mfat); free(dir); free(child); free(left); free(right);
    *out_size = size;
    return f;
}

u32 tm_msi_encode(const char* s, bool table, u16* out, u32 cap) {
    u32 n = 0;
    if (table && n < cap) out[n++] = 0x4840;
    while (*s && n < cap) {
        const i32 a = mime_index(s[0]);
        if (a < 0) { out[n++] = (u8)*s++; continue; }
        const i32 b = s[1] ? mime_index(s[1]) : -1;
        if (b >= 0) { out[n++] = (u16)(0x3800 + a + (b << 6)); s += 2; }
        else { out[n++] = (u16)(0x4800 + a); s += 1; }
    }
    return n;
}

namespace {

struct Pool {
    const char* s[4096];
    u32 n;
};
u32 intern(Pool* p, const char* s) {
    if (!s || !*s) return 0;
    for (u32 i = 0; i < p->n; ++i)
        if (!strcmp(p->s[i], s)) return i + 1;
    p->s[p->n++] = s;
    return p->n;
}

}  // namespace

u8* tm_msi_build(const TmMsiTable* tables, u32 nt, const TmMsiStream* streams, u32 ns, bool long_refs, u32 shift,
                 u64* out_size) {
    static Pool pool;
    pool.n = 0;
    for (u32 t = 0; t < nt; ++t) {
        intern(&pool, tables[t].name);
        for (u32 c = 0; c < tables[t].col_count; ++c) intern(&pool, tables[t].cols[c].name);
    }
    for (u32 t = 0; t < nt; ++t)
        for (u32 r = 0; r < tables[t].rows; ++r)
            for (u32 c = 0; c < tables[t].col_count; ++c)
                if (tables[t].cols[c].type & 0x0800) intern(&pool, tables[t].cells[r * tables[t].col_count + c]);
    const u32 ref = long_refs ? 3 : 2;
    auto put_ref = [&](Buf* b, u32 id) { if (ref == 3) put24(b, id); else put16(b, id); };
    Buf sp = {}, sd = {}, tb = {}, cb = {};
    put32(&sp, 1252 | (long_refs ? 0x80000000u : 0));
    for (u32 i = 0; i < pool.n; ++i) {
        const u32 len = (u32)strlen(pool.s[i]);
        if (len > 0xFFFF) { put16(&sp, 0); put16(&sp, 1); put16(&sp, len & 0xFFFF); put16(&sp, len >> 16); }
        else { put16(&sp, len); put16(&sp, 1); }
        put(&sd, pool.s[i], len);
    }
    for (u32 t = 0; t < nt; ++t) put_ref(&tb, intern(&pool, tables[t].name));
    // _Columns, column-major: Table, Number, Name, Type.
    u32 nc = 0;
    for (u32 t = 0; t < nt; ++t) nc += tables[t].col_count;
    for (u32 t = 0; t < nt; ++t) for (u32 c = 0; c < tables[t].col_count; ++c) put_ref(&cb, intern(&pool, tables[t].name));
    for (u32 t = 0; t < nt; ++t) for (u32 c = 0; c < tables[t].col_count; ++c) put16(&cb, 0x8000 + c + 1);
    for (u32 t = 0; t < nt; ++t) for (u32 c = 0; c < tables[t].col_count; ++c) put_ref(&cb, intern(&pool, tables[t].cols[c].name));
    for (u32 t = 0; t < nt; ++t) for (u32 c = 0; c < tables[t].col_count; ++c) put16(&cb, 0x8000 + tables[t].cols[c].type);
    (void)nc;
    // Table streams.
    Buf* tdata = (Buf*)calloc(nt + 1, sizeof(Buf));
    for (u32 t = 0; t < nt; ++t) {
        const TmMsiTable& T = tables[t];
        for (u32 c = 0; c < T.col_count; ++c) {
            const u16 ty = T.cols[c].type;
            for (u32 r = 0; r < T.rows; ++r) {
                const char* v = T.cells[r * T.col_count + c];
                if (ty & 0x0800) {
                    if (ty & 0x0400) put_ref(&tdata[t], intern(&pool, v));
                    else put16(&tdata[t], 0);                          // binary: stream named by the keys
                } else if ((ty & 0xFF) <= 2) {
                    put16(&tdata[t], v && *v ? (u32)(atoi(v) + 0x8000) & 0xFFFF : 0);
                } else {
                    put32(&tdata[t], v && *v ? (u32)atoi(v) + 0x80000000u : 0);
                }
            }
        }
    }
    // Nodes: tables (encoded), string pool, extra streams.
    const u32 cap = nt + ns + 8;
    TmCfbNode* nodes = (TmCfbNode*)calloc(cap, sizeof(TmCfbNode));
    u16 (*names)[32] = (u16(*)[32])calloc(cap, 64);
    u32 k = 0;
    auto add = [&](const char* name, bool table, const u8* d, u32 n) {
        nodes[k].wname = names[k];
        nodes[k].wlen = tm_msi_encode(name, table, names[k], 31);
        nodes[k].type = CFB_STREAM;
        nodes[k].parent = -1;
        nodes[k].data = d;
        nodes[k].size = n;
        ++k;
    };
    add("_StringPool", true, sp.d, (u32)sp.n);
    add("_StringData", true, sd.d, (u32)sd.n);
    add("_Tables", true, tb.d, (u32)tb.n);
    add("_Columns", true, cb.d, (u32)cb.n);
    for (u32 t = 0; t < nt; ++t)
        if (tdata[t].n) add(tables[t].name, true, tdata[t].d, (u32)tdata[t].n);
    for (u32 i = 0; i < ns; ++i) {
        if (streams[i].name[0] == 5) {                             // "\005SummaryInformation": raw name
            nodes[k].name = streams[i].name;
            nodes[k].type = CFB_STREAM;
            nodes[k].parent = -1;
            nodes[k].data = streams[i].data;
            nodes[k].size = streams[i].size;
            ++k;
        } else {
            add(streams[i].name, false, streams[i].data, streams[i].size);
        }
    }
    static const u8 clsid[16] = { 0x84, 0x10, 0x0C, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46 };
    TmCfbOpts o = {};
    o.shift = shift;
    o.root_clsid = clsid;
    u8* f = tm_cfb_build(nodes, k, o, out_size);
    free(sp.d); free(sd.d); free(tb.d); free(cb.d);
    for (u32 t = 0; t < nt; ++t) free(tdata[t].d);
    free(tdata); free(nodes); free(names);
    return f;
}

u8* tm_read_file(const char* path, u64* size) {
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    *size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(*size ? *size : 1);
    if (d && fread(d, 1, *size, f) != *size) { free(d); d = nullptr; }
    fclose(f);
    return d;
}

void tm_sha256_hex(const u8* d, u64 n, char out[65]) {
    u8 h[32] = {};
    sha256(d, n, h);
    for (u32 i = 0; i < 32; ++i) snprintf(out + i * 2, 3, "%02x", h[i]);
}

bool tm_lines_load(const char* path, TmLines* out) {
    *out = {};
    u64 n = 0;
    out->text = (char*)tm_read_file(path, &n);
    if (!out->text) return false;
    out->text = (char*)realloc(out->text, n + 1);
    out->text[n] = 0;
    u32 cap = 16;
    for (u64 i = 0; i < n; ++i) cap += out->text[i] == '\n';
    out->lines = (char**)malloc(cap * sizeof(char*));
    char* p = out->text;
    while (*p) {
        char* nl = strchr(p, '\n');
        if (nl) *nl = 0;
        const size_t len = strlen(p);
        if (len && p[len - 1] == '\r') p[len - 1] = 0;
        out->lines[out->count++] = p;
        if (!nl) break;
        p = nl + 1;
    }
    return true;
}

void tm_lines_free(TmLines* l) {
    free(l->text);
    free(l->lines);
    *l = {};
}

u32 tm_lines_section(const TmLines* l, const char* prefix, u32* n) {
    *n = 0;
    const size_t pl = strlen(prefix);
    for (u32 i = 0; i < l->count; ++i) {
        if (strncmp(l->lines[i], prefix, pl)) continue;
        u32 k = i + 1;
        while (k < l->count && l->lines[k][0] != '[') ++k;
        *n = k - (i + 1);
        return i + 1;
    }
    return 0;
}
