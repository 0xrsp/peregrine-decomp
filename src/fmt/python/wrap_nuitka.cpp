// Nuitka onefile (CT_NUITKA, docs/MANAGED.md §3.8). The bootstrap exe carries the standalone distribution as one
// payload: linked into .rdata as a constant blob (Windows, Nuitka 4), or attached after the image with its size in the
// last 8 bytes, or (older releases) in an RCDATA resource. Payload (little-endian, layout of Nuitka 4.x):
//   u64 toc_size, u64 body_size (debug builds: "KAYKAY!" before them), TOC, body
//   TOC entry: u32 flags (1 executable, 2 symlink, 4 last), u32 crc32 (absent in --onefile-tempdir mode), u64 size,
//              name NUL-terminated (UTF-16 on Windows, UTF-8 elsewhere), symlinks: link target
//   body: the files back to back, one zstd stream (or stored)
// There is no magic in release builds: the blob is found by shape (a TOC that walks to exactly toc_size and ends with
// the last-entry flag). Nuitka standalone builds (no onefile) are native code: only the manifest notes them.
#include "fmt/python/wrap.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include "core/decompress.h"
#include <stdio.h>
#include <string.h>

static constexpr u64 NK_MAX_TOC = 64 * MiB;
static constexpr u32 NK_MAX_ENTRIES = 1u << 20;
static constexpr u32 NK_FLAG_LINK = 2, NK_FLAG_LAST = 4;      // 1 = executable (POSIX mode bit)

static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }

namespace {
struct NkToc {
    u64 header;                 // 16, or 23 with the debug magic
    u64 toc_size, body_size;
    u32 entry_size;             // 16 with CRCs, 12 without
    bool wide;                  // UTF-16 names
    u32 count;
};

struct NkState {
    PyiWrapInfo info;
    NkToc toc;
    const char* where;          // "constant blob in .rdata", "attached", "resource"
    bool compressed;
    const u8* body;             // decoded body (compressed payloads, on first extract) or the stored body
    u64 body_n;
};
}  // namespace

// Length in bytes (without the terminator) of a NUL-terminated name at p, 0 when malformed.
static u64 name_len(const u8* p, u64 avail, bool wide) {
    const u32 cw = wide ? 2 : 1;
    for (u64 i = 0; i + cw <= avail && i < 4096 * cw; i += cw) {
        const u32 ch = wide ? (u32)(p[i] | p[i + 1] << 8) : p[i];
        if (!ch) return i;
        if (ch < 0x20) return 0;
    }
    return 0;
}

// Walks the TOC: true when it ends exactly at toc_size with the last-entry flag.
static bool walk_toc(const u8* t, u64 size, u32 esize, bool wide, u32* count) {
    u64 pos = 0;
    u32 n = 0;
    while (pos < size) {
        if (size - pos < esize || ++n > NK_MAX_ENTRIES) return false;
        const u32 flags = rd32(t + pos);
        if (flags & ~7u) return false;
        // Both entry sizes can walk a TOC to its end (the 4 extra bytes are a name's first characters); a misread
        // size then holds name characters in its high bytes. Real files are < 1 TiB; with CRCs, 0 is stored as 1.
        if (rd64(t + pos + esize - 8) >> 40) return false;
        if (esize == 16 && !(flags & NK_FLAG_LINK) && !rd32(t + pos + 4)) return false;
        pos += esize;
        const u64 nl = name_len(t + pos, size - pos, wide);
        if (!nl) return false;
        pos += nl + (wide ? 2 : 1);
        if (flags & NK_FLAG_LINK) {
            const u64 ll = name_len(t + pos, size - pos, wide);
            if (!ll) return false;
            pos += ll + (wide ? 2 : 1);
        }
        if (flags & NK_FLAG_LAST) {
            *count = n;
            return pos == size;
        }
    }
    return false;
}

static bool parse_header(const u8* d, u64 n, bool wide, NkToc* out) {
    *out = {};
    out->header = n >= 23 && !memcmp(d, "KAYKAY!", 7) ? 23 : 16;
    if (n < out->header + 12) return false;
    out->toc_size = rd64(d + out->header - 16);
    out->body_size = rd64(d + out->header - 8);
    if (out->toc_size < 12 || out->toc_size > NK_MAX_TOC || out->toc_size > n - out->header) return false;
    if (out->body_size > n - out->header - out->toc_size) return false;
    if (rd32(d + out->header) & ~7u) return false;
    out->wide = wide;
    static const u32 sizes[] = { 16, 12 };
    for (u32 es : sizes)
        if (walk_toc(d + out->header, out->toc_size, es, wide, &out->count)) {
            out->entry_size = es;
            return true;
        }
    return false;
}

// Scans [d, d + n) for a payload (4-byte steps).
static bool scan_blob(const u8* d, u64 n, bool wide, u64* at, NkToc* toc) {
    for (u64 p = 0; p + 32 <= n; p += 4) {
        const u64 ts = rd64(d + p);
        if (ts < 12 || ts > NK_MAX_TOC || ts > n - p - 16) continue;
        if (rd64(d + p + 8) > n - p - 16 - ts) continue;
        if (rd32(d + p + 16) & ~7u) continue;
        if (parse_header(d + p, n - p, wide, toc)) {
            *at = p;
            return true;
        }
    }
    return false;
}

static bool has_marker(const u8* d, u64 n) {
    static const char m[] = "NUITKA_ONEFILE_PARENT";
    const u64 k = sizeof(m) - 1;
    if (n < k) return false;
    const u8* end = d + n - k + 1;
    for (const u8* q = d; q < end;) {
        q = (const u8*)memchr(q, 'N', (size_t)(end - q));
        if (!q) return false;
        if (!memcmp(q, m, k)) return true;
        ++q;
    }
    return false;
}

static thread_local const char* t_where;

static bool nuitka_probe(CtProbeIn* in, CtSpan* out) {
    const bool wide = in->img && in->img->format == FMT_PE;
    const u8* rd;
    u64 rn;
    const bool have_rdata = ct_find_section(in, ".rdata", &rd, &rn) || ct_find_section(in, ".rodata", &rd, &rn);
    if (!(have_rdata && has_marker(rd, rn)) && !has_marker(in->file, in->size < 8 * MiB ? in->size : 8 * MiB)) return false;
    NkToc toc;
    // Attached: size of the payload in the last 8 bytes (before a certificate table).
    if (in->overlay_off + 24 <= in->size) {
        const u64 end = in->size;
        const u64 s = rd64(in->file + end - 8);
        if (s >= 28 && s <= end - 8 - in->overlay_off) {
            const u8* p = in->file + end - 8 - s;
            if (parse_header(p, s, wide, &toc)) {
                out->data = p;
                out->size = toc.header + toc.toc_size + toc.body_size;
                t_where = "attached";
                return true;
            }
        }
    }
    const u8* r;
    u64 n;
    if (ct_find_resource(in, 10 /* RT_RCDATA */, nullptr, 27, nullptr, &r, &n) && parse_header(r, n, wide, &toc)) {
        out->data = r;
        out->size = toc.header + toc.toc_size + toc.body_size;
        t_where = "resource RCDATA/27";
        return true;
    }
    u64 at;
    if (have_rdata && scan_blob(rd, rn, wide, &at, &toc)) {
        out->data = rd + at;
        out->size = toc.header + toc.toc_size + toc.body_size;
        t_where = "constant blob in .rdata";
        return true;
    }
    return false;
}

static bool zstd_magic(const u8* p, u64 n) { return n >= 4 && p[0] == 0x28 && p[1] == 0xB5 && p[2] == 0x2F && p[3] == 0xFD; }

static bool image_ext(const char* p) {
    static const char* const ext[] = { ".dll", ".pyd", ".exe", ".so", ".dylib" };
    const u64 n = strlen(p);
    for (const char* e : ext) {
        const u64 k = strlen(e);
        if (n > k && !_stricmp(p + n - k, e)) return true;
    }
    return false;
}

static bool nuitka_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    const char* where = t_where;
    t_where = nullptr;
    NkState* st = arena_push_array<NkState>(arena, 1);
    if (!st) { snprintf(err, err_cap, "out of memory"); return false; }
    if (!parse_header(d, n, true, &st->toc) && !parse_header(d, n, false, &st->toc)) { snprintf(err, err_cap, "Nuitka: no payload TOC"); return false; }
    const NkToc& t = st->toc;
    st->info.wrap = PYW_NUITKA;
    st->where = where ? where : "payload";
    const u8* body = d + t.header + t.toc_size;
    st->compressed = zstd_magic(body, t.body_size);
    if (!st->compressed) {
        st->body = body;
        st->body_n = t.body_size;
    }
    out->user = st;
    out->entries = arena_push_array<ContainerEntry>(arena, t.count ? t.count : 1);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    const u8* p = d + t.header;
    const u8* end = p + t.toc_size;
    u64 off = 0, bad = 0;
    for (u32 i = 0; i < t.count && p < end; ++i) {
        const u32 flags = rd32(p);
        const u64 size = rd64(p + t.entry_size - 8);
        p += t.entry_size;
        const u64 nl = name_len(p, (u64)(end - p), t.wide);
        char name[1024];
        u32 k = 0;
        // UTF-16 -> UTF-8 (BMP; surrogates become '?'), '\' -> '/'.
        for (u64 c = 0; c < nl && k + 4 < sizeof(name); c += t.wide ? 2 : 1) {
            u32 ch = t.wide ? (u32)(p[c] | p[c + 1] << 8) : p[c];
            if (ch == '\\') ch = '/';
            if (t.wide && ch >= 0xD800 && ch <= 0xDFFF) ch = '?';
            if (ch < 0x80 || !t.wide) name[k++] = (char)ch;
            else if (ch < 0x800) { name[k++] = (char)(0xC0 | ch >> 6); name[k++] = (char)(0x80 | (ch & 0x3F)); }
            else { name[k++] = (char)(0xE0 | ch >> 12); name[k++] = (char)(0x80 | (ch >> 6 & 0x3F)); name[k++] = (char)(0x80 | (ch & 0x3F)); }
        }
        name[k] = 0;
        p += nl + (t.wide ? 2 : 1);
        if (flags & NK_FLAG_LINK) {
            p += name_len(p, (u64)(end - p), t.wide) + (t.wide ? 2 : 1);
        }
        ContainerEntry& e = out->entries[out->count++];
        e.path = arena_strdup(arena, name, k);
        e.size = flags & NK_FLAG_LINK ? 0 : size;
        e.packed = st->compressed ? 0 : e.size;
        e.offset = off;                         // offset inside the (decoded) body
        e.parent = CE_NONE;
        e.method = (u16)flags;
        for (const char* c = e.path; *c; ++c) e.depth += *c == '/' && c[1];
        if (flags & NK_FLAG_LINK) {
            e.flags |= CE_UNSUPPORTED;
            continue;
        }
        if (off + size > (st->compressed ? ~0ull >> 1 : t.body_size)) { e.flags |= CE_UNSUPPORTED; ++bad; }
        else if (!st->compressed) e.flags |= pyi_classify(body + off, size < 256 ? size : 256);
        else if (image_ext(e.path)) e.flags |= CE_IMAGE;
        off += size;
        PyiVer v;
        const char* base = strrchr(e.path, '/');
        base = base ? base + 1 : e.path;
        if (!st->info.py.major && pyi_ver_of_libname(base, (u32)strlen(base), &v) && (!_strnicmp(base, "python", 6) || !_strnicmp(base, "libpython", 9))) {
            st->info.py = v;
            st->info.py_source = base;
        }
    }
    if (bad) snprintf(out->warnings, sizeof(out->warnings), "%llu entries extend past the payload body", (unsigned long long)bad);
    char v[16];
    snprintf(out->version, sizeof(out->version), "onefile (Python %s)%s", pyi_ver_text(st->info.py, v, sizeof(v)),
             st->compressed ? ", zstd" : "");
    return true;
}

static bool nuitka_extract(const ContainerList* l, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                           u32 err_cap) {
    const ContainerEntry& e = l->entries[index];
    NkState* st = (NkState*)l->user;
    if (!st || e.flags & CE_UNSUPPORTED) { snprintf(err, err_cap, "%s: no data", e.path); return false; }
    if (!st->body) {                            // one zstd stream for every file: decoded once, kept for the list's life
        const u8* body = l->src + st->toc.header + st->toc.toc_size;
        u64 total = 0;
        for (u32 i = 0; i < l->count; ++i) total += l->entries[i].size;
        DecBuf b = {};
        const u64 want = ct_budget_cap(total);
        const u8 s = zstd_decode(body, st->toc.body_size, want, &b);
        if ((s != DEC_OK && s != DEC_LIMIT) || !ct_budget_charge(b.size, st->toc.body_size)) {
            dec_free(&b);
            snprintf(err, err_cap, "%s: zstd payload: %s", e.path, s == DEC_OK || s == DEC_LIMIT ? "budget exceeded" : dec_status_name(s));
            return false;
        }
        u8* copy = (u8*)arena_push(arena, b.size ? b.size : 1);
        if (!copy) { dec_free(&b); snprintf(err, err_cap, "out of memory"); return false; }
        memcpy(copy, b.data, b.size);
        st->body_n = b.size;
        dec_free(&b);
        st->body = copy;
    }
    if (e.offset > st->body_n || e.size > st->body_n - e.offset) { snprintf(err, err_cap, "%s: past the end of the payload", e.path); return false; }
    *out = st->body + e.offset;
    *out_size = e.size < cap ? e.size : cap;
    return true;
}

static const CtFormatDesc s_ct_nuitka = { CT_NUITKA, "Nuitka", CTW_SECTION | CTW_OVERLAY | CTW_RESOURCE, false, nullptr, nuitka_probe,
                                          nuitka_list, nuitka_extract };
CT_REGISTER(s_ct_nuitka);

// ---- manifest ----

static bool find_bytes(const u8* d, u64 n, const char* s) {
    const u64 k = strlen(s);
    for (u64 i = 0; i + k <= n; ++i)
        if (d[i] == (u8)s[0] && !memcmp(d + i, s, k)) return true;
    return false;
}

// A Nuitka-compiled program (standalone build, or the program inside a onefile payload): native code, no bytecode.
static bool man_nuitka_compiled(const MfSource* s, MfDoc* doc) {
    const Image* img = s->img;
    if (!img || !img->file || (img->format != FMT_PE && img->format != FMT_ELF && img->format != FMT_MACHO)) return false;
    const u64 n = img->file_size < 64 * MiB ? img->file_size : 64 * MiB;
    if (!find_bytes(img->file, n, "nuitka_module_loader") || !find_bytes(img->file, n, "__nuitka_version__")) return false;
    const u32 sec = mf_section_get(doc, MF_ROOT, "Python");
    mf_kv(doc, sec, "compiler", "Nuitka (Python compiled to C: native code, no bytecode to disassemble)");
    PyiVer v = {};
    char vt[16];
    if (pyi_ver_of_imports(img, &v) || pyi_scan_libname(img->file, n, &v)) mf_kv(doc, sec, "Python version", pyi_ver_text(v, vt, sizeof(vt)));
    return true;
}

static bool man_nuitka(const MfSource* s, MfDoc* doc) {
    const ContainerList* l = nullptr;
    for (u32 i = 0; i < s->payload_count && !l; ++i)
        if (s->payloads[i].kind == CT_NUITKA && s->payloads[i].user) l = &s->payloads[i];
    if (!l) return man_nuitka_compiled(s, doc);
    const NkState* st = (const NkState*)l->user;
    const u32 sec = mf_section_get(doc, MF_ROOT, "Python");
    char v[16];
    mf_kv(doc, sec, "packer", "Nuitka onefile");
    mf_kvf(doc, sec, "Python version", "%s (%s)", pyi_ver_text(st->info.py, v, sizeof(v)), st->info.py_source ? st->info.py_source : "?");
    mf_kvf(doc, sec, "payload", "%s, %llu bytes, %s", st->where, (unsigned long long)l->src_size, st->compressed ? "zstd" : "stored");
    mf_kv(doc, sec, "file checksums", st->toc.entry_size == 16 ? "yes (cached unpacking)" : "no (temporary directory mode)");
    mf_kvf(doc, sec, "files", "%u", l->count);
    // The compiled program: the first executable / DLL named like no Python runtime file.
    for (u32 i = 0; i < l->count; ++i) {
        const char* p = l->entries[i].path;
        if (!(l->entries[i].flags & CE_IMAGE) || strchr(p, '/') || !_strnicmp(p, "python", 6) || !_strnicmp(p, "vcruntime", 9)) continue;
        const u64 n = strlen(p);
        if (n > 4 && (!_stricmp(p + n - 4, ".exe") || !_stricmp(p + n - 4, ".dll"))) {
            mf_kvf(doc, sec, "compiled program", "%s (native code; Python modules compiled to C)", p);
            break;
        }
    }
    u32 pk = MF_NONE;
    for (u32 i = 0; i < l->count; ++i) {
        char name[64], ver[64];
        const char* p = l->entries[i].path;
        const u64 n = strlen(p);
        if (n < 9 || strcmp(p + n - 9, "/METADATA") || !pyi_dist_info(p, name, sizeof(name), ver, sizeof(ver))) continue;
        if (pk == MF_NONE) pk = mf_list(doc, sec, "packages (dist-info)");
        mf_itemf(doc, pk, "%s %s", name, ver);
    }
    return true;
}
static const MfManifestProvider s_mf_nuitka = { "Nuitka", 150, man_nuitka };
MF_MANIFEST_REGISTER(s_mf_nuitka);
