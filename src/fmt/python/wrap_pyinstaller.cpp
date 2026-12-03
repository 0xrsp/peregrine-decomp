// PyInstaller CArchive (CT_PYINSTALLER, docs/MANAGED.md §3.8): the "PKG" appended to the bootloader. Layout (all
// big-endian): entries ... TOC, then the cookie at the end:
//   2.1+: magic "MEI\014\013\012\013\016", pkg_length, toc_offset, toc_length, python_version, python_libname[64]
//   2.0:  the same without python_libname (24 bytes)
// TOC entry: entry_length, offset, length, uncompressed_length, compression_flag (u8), typecode (char), name padded
// with NULs. Typecodes: m / M module / package (marshal'd code object, no pyc header), s script (same), b binary,
// x data, z PYZ, Z zip, l splash, o runtime option (no data), d dependency (onedir multipackage).
// Forks change the cookie magic: when it is missing, the cookie is searched by shape at the end of the overlay.
#include "fmt/python/wrap.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include "core/bcrypt_util.h"
#include <stdio.h>
#include <string.h>

static const u8 MEI_MAGIC[8] = { 'M', 'E', 'I', 014, 013, 012, 013, 016 };
static constexpr u32 COOKIE_21 = 88, COOKIE_20 = 24, TOC_ENTRY = 18;
static constexpr u32 MAX_ENTRIES = 1u << 20;
static constexpr u64 SHAPE_WINDOW = 64 * KiB;

static u32 rd_be32(const u8* p) { return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; }

namespace {
struct PyiCookie {
    u64 at;                     // offset of the cookie in the buffer
    u32 size;                   // COOKIE_21 / COOKIE_20
    u32 pkg_len, toc_off, toc_len, pyvers;
    char libname[65];
    bool magic_ok;              // false: found by shape (modified magic)
};

struct PyiTocRow {
    const char* name;
    u32 offset, length, ulen;
    u8 cflag;
    char typecode;
};

struct PyiArchState {
    PyiWrapInfo info;
    PyiCookie cookie;
    PyiTocRow* rows; u32 row_count;             // the whole TOC, options included (metadata table)
    u8 magic4[4]; bool have_magic;              // pyc magic for rebuilt headers
    PyzToc pyz; u32 pyz_entry;                  // first PYZ entry (CE_NONE: none), parsed
    PyiKey key;
    bool encrypted;                             // the PYZ is encrypted
};
}  // namespace

static bool plausible_pyvers(u32 v) { return (v >= 20 && v <= 39) || (v >= 200 && v <= 399); }

static PyiVer ver_of_cookie(u32 v) {
    if (v >= 100) return { (u8)(v / 100), (u8)(v % 100) };
    return { (u8)(v / 10), (u8)(v % 10) };
}

static bool printable_name(const u8* p, u32 cap, char* out) {
    u32 i = 0;
    for (; i < cap && p[i]; ++i)
        if (p[i] < 0x20 || p[i] > 0x7E) return false;
    if (!i || i == cap) return false;
    for (u32 k = i; k < cap; ++k)               // the rest is padding
        if (p[k]) return false;
    memcpy(out, p, i);
    out[i] = 0;
    return true;
}

// First TOC entry is well-formed (shape check for forks).
static bool toc_starts_well(const u8* d, u64 start, const PyiCookie& c) {
    if (c.toc_len < TOC_ENTRY) return false;
    const u8* t = d + start + c.toc_off;
    const u32 el = rd_be32(t);
    if (el < TOC_ENTRY + 1 || el > c.toc_len) return false;
    const char tc = (char)t[17];
    return strchr("bdlmMosxzZ", tc) != nullptr && tc;
}

// Cookie of `size` bytes at `at` (buffer d, n): consistent sizes, plausible Python version and library name.
static bool parse_cookie(const u8* d, u64 n, u64 at, u32 size, bool need_magic, PyiCookie* c) {
    if (at > n || n - at < size) return false;
    const u8* p = d + at;
    *c = {};
    c->magic_ok = !memcmp(p, MEI_MAGIC, 8);
    if (need_magic && !c->magic_ok) return false;
    c->at = at;
    c->size = size;
    c->pkg_len = rd_be32(p + 8);
    c->toc_off = rd_be32(p + 12);
    c->toc_len = rd_be32(p + 16);
    c->pyvers = rd_be32(p + 20);
    if (c->pkg_len < size || c->pkg_len > at + size) return false;
    if ((u64)c->toc_off + c->toc_len > c->pkg_len - size) return false;
    if (!plausible_pyvers(c->pyvers)) return false;
    if (size == COOKIE_21 && !printable_name(p + 24, 64, c->libname)) return false;
    const u64 start = at + size - c->pkg_len;
    if (!c->magic_ok) {                         // by shape: also demand a sane TOC and a Python library name
        if (size != COOKIE_21 || !toc_starts_well(d, start, *c)) return false;
        PyiVer v;
        if (!pyi_ver_of_libname(c->libname, (u32)strlen(c->libname), &v) && !strstr(c->libname, "ython")) return false;
    }
    return true;
}

// Cookie ending exactly at n (the payload span / a whole archive file).
static bool tail_cookie(const u8* d, u64 n, PyiCookie* c) {
    if (n >= COOKIE_21 && parse_cookie(d, n, n - COOKIE_21, COOKIE_21, true, c)) return true;
    if (n >= COOKIE_20 && parse_cookie(d, n, n - COOKIE_20, COOKIE_20, true, c)) return true;
    return n >= COOKIE_21 && parse_cookie(d, n, n - COOKIE_21, COOKIE_21, false, c);
}

// Last cookie inside [lo, hi) of the file: by magic, else by shape in the last SHAPE_WINDOW bytes.
static bool find_cookie(const u8* d, u64 lo, u64 hi, PyiCookie* c) {
    if (hi - lo < COOKIE_20) return false;
    for (u64 p = hi - 8 + 1; p-- > lo;) {
        if (d[p] != 'M' || memcmp(d + p, MEI_MAGIC, 8)) continue;
        if (parse_cookie(d, hi, p, COOKIE_21, true, c) || parse_cookie(d, hi, p, COOKIE_20, true, c)) return true;
    }
    if (hi - lo < COOKIE_21) return false;
    const u64 low = hi - lo > SHAPE_WINDOW ? hi - SHAPE_WINDOW : lo;
    for (u64 p = hi - COOKIE_21 + 1; p-- > low;)
        if (parse_cookie(d, hi, p, COOKIE_21, false, c)) return true;
    return false;
}

static bool pyi_probe(CtProbeIn* in, CtSpan* out) {
    PyiCookie c;
    const u8* d = in->file;
    bool found = false;
    if (in->overlay_off < in->size) found = find_cookie(d, in->overlay_off, in->size, &c);
    if (!found) {                               // ELF builds keep the archive in a "pydata" section
        const u8* sec;
        u64 sn;
        if (ct_find_section(in, "pydata", &sec, &sn) && sec >= d && sec + sn <= d + in->size)
            found = find_cookie(d, (u64)(sec - d), (u64)(sec - d) + sn, &c);
    }
    if (!found) return false;
    const u64 end = c.at + c.size;
    out->data = d + end - c.pkg_len;
    out->size = c.pkg_len;
    return true;
}

static bool pyi_detect(const u8* d, u64 n) {
    PyiCookie c;
    return tail_cookie(d, n, &c) && c.pkg_len == n && c.magic_ok;
}

// ---- listing ----

static bool is_code(char tc) { return tc == 'm' || tc == 'M' || tc == 's'; }
static bool is_marshal_code(const u8* p, u32 n) { return n && ((p[0] & 0x7F) == 'c'); }

static bool has_row(const PyiArchState* st, const char* name) {
    for (u32 i = 0; i < st->row_count; ++i)
        if (!strcmp(st->rows[i].name, name)) return true;
    return false;
}

// PyInstaller release line from the bootstrap module names (they were renamed in 3.0, 4.0, 5.0) and the PYZ name.
static void guess_version(PyiArchState* st) {
    char* v = st->info.tool_version;
    const u32 cap = sizeof(st->info.tool_version);
    bool any_opt = false;
    for (u32 i = 0; i < st->row_count; ++i) any_opt |= st->rows[i].typecode == 'o' && !strncmp(st->rows[i].name, "pyi-", 4);
    if (st->cookie.size == COOKIE_20) snprintf(v, cap, "2.0");
    else if (has_row(st, "pyimod01_archive")) snprintf(v, cap, has_row(st, "PYZ.pyz") || any_opt ? "6.x" : "5.x");
    else if (has_row(st, "pyimod02_archive")) snprintf(v, cap, has_row(st, "pyimod04_ctypes") ? "4.x" : "3.x");
    else if (has_row(st, "_pyi_bootstrap") || has_row(st, "pyi_archive") || has_row(st, "pyi_os_path")) snprintf(v, cap, "2.x");
    else snprintf(v, cap, "?");
}

static const char* member_path(const PyiTocRow& r, bool marshal_code, bool have_magic, Arena* arena) {
    const u64 len = strlen(r.name);
    char* p = (char*)arena_push(arena, len + 16, 1);
    if (!p) return nullptr;
    for (u64 i = 0; i < len; ++i) {
        char ch = r.name[i];
        if (ch == '\\') ch = '/';
        else if (ch == '.' && (r.typecode == 'm' || r.typecode == 'M')) ch = '/';     // module names
        p[i] = ch;
    }
    const char* suffix = "";
    if (is_code(r.typecode)) {
        if (!marshal_code) suffix = r.typecode == 's' ? ".py" : "";
        else if (r.typecode == 'M') suffix = have_magic ? "/__init__.pyc" : "/__init__.code";
        else suffix = have_magic ? ".pyc" : ".code";
    }
    memcpy(p + len, suffix, strlen(suffix) + 1);
    return p;
}

static bool add_note(char* buf, u32 cap, const char* fmt, const char* arg) {
    const u64 l = strlen(buf);
    if (l + 3 >= cap) return false;
    if (l) memcpy(buf + l, "; ", 3);
    snprintf(buf + strlen(buf), cap - strlen(buf), fmt, arg);
    return true;
}

static bool pyi_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    PyiArchState* st = arena_push_array<PyiArchState>(arena, 1);
    if (!st) { snprintf(err, err_cap, "out of memory"); return false; }
    if (!tail_cookie(d, n, &st->cookie)) { snprintf(err, err_cap, "PyInstaller: no cookie at the end of the archive"); return false; }
    const PyiCookie& c = st->cookie;
    const u64 base = n - c.pkg_len;             // 0 for a payload span
    st->info.wrap = PYW_PYINSTALLER;
    st->info.py = ver_of_cookie(c.pyvers);
    st->info.py_source = "cookie";
    st->pyz_entry = CE_NONE;
    out->user = st;

    // TOC rows.
    const u8* t = d + base + c.toc_off;
    u32 cap_rows = c.toc_len / TOC_ENTRY;
    if (cap_rows > MAX_ENTRIES) cap_rows = MAX_ENTRIES;
    st->rows = arena_push_array<PyiTocRow>(arena, cap_rows ? cap_rows : 1);
    out->entries = arena_push_array<ContainerEntry>(arena, cap_rows ? cap_rows : 1);
    if (!st->rows || !out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    u32 bad = 0;
    for (u32 pos = 0; pos + TOC_ENTRY <= c.toc_len && st->row_count < cap_rows;) {
        const u32 el = rd_be32(t + pos);
        if (el < TOC_ENTRY || el > c.toc_len - pos) {
            add_note(out->warnings, sizeof(out->warnings), "%sTOC ends early (bad entry length)", "");
            break;
        }
        PyiTocRow& r = st->rows[st->row_count];
        r.offset = rd_be32(t + pos + 4);
        r.length = rd_be32(t + pos + 8);
        r.ulen = rd_be32(t + pos + 12);
        r.cflag = t[pos + 16];
        r.typecode = (char)t[pos + 17];
        u32 nl = 0;
        while (nl < el - TOC_ENTRY && t[pos + TOC_ENTRY + nl]) ++nl;
        r.name = arena_strdup(arena, (const char*)t + pos + TOC_ENTRY, nl);
        pos += el;
        if (!r.name) break;
        ++st->row_count;
        if (r.typecode != 'o' && r.typecode != 'd' && (u64)r.offset + r.length > c.pkg_len) ++bad;
    }
    if (bad) {
        char num[16];
        snprintf(num, sizeof(num), "%u", bad);
        add_note(out->warnings, sizeof(out->warnings), "%s entries outside the archive", num);
    }
    if (!c.magic_ok) add_note(out->warnings, sizeof(out->warnings), "%scookie magic modified (PyInstaller fork?)", "");

    // The PYZ: exact Python magic, encryption, key.
    for (u32 i = 0; i < st->row_count && st->pyz_entry == CE_NONE; ++i) {
        const PyiTocRow& r = st->rows[i];
        if (r.typecode != 'z' || r.cflag || (u64)r.offset + r.length > c.pkg_len) continue;
        if (!pyz_parse(d + base + r.offset, r.length, arena, &st->pyz)) continue;
        st->pyz_entry = i;
        memcpy(st->magic4, st->pyz.magic4, 4);
        st->have_magic = true;
        if (st->pyz.py.major) {
            st->info.py = st->pyz.py;
            st->info.py_source = "PYZ magic";
        }
        st->encrypted = st->pyz.encrypted;
    }
    if (!st->have_magic) {
        const u16 m = pyi_magic_of(st->info.py);
        if (m) {
            pyi_magic_bytes(m, st->magic4);
            st->have_magic = true;
        }
    }
    if (st->encrypted) {
        for (u32 i = 0; i < st->row_count && !st->key.set; ++i) {
            const PyiTocRow& r = st->rows[i];
            if (r.typecode != 'm' || strcmp(r.name, "pyimod00_crypto_key") || (u64)r.offset + r.length > c.pkg_len) continue;
            const u8* code = d + base + r.offset;
            u64 cn = r.length;
            if (r.cflag && !pyi_zlib(code, r.length, 1 * MiB, arena, &code, &cn)) continue;
            const PyiTocRow& z = st->rows[st->pyz_entry];
            pyi_find_key(code, cn, st->info.py, d + base + z.offset, z.length, &st->pyz, arena, &st->key);
        }
        add_note(out->warnings, sizeof(out->warnings), "%s",
                 st->key.set ? "PYZ is AES-encrypted (key found, members are decrypted)" : "PYZ is AES-encrypted and the key was not found");
    }
    guess_version(st);

    // Members: everything with bytes (options / dependencies only in the TOC table and the manifest).
    for (u32 i = 0; i < st->row_count; ++i) {
        const PyiTocRow& r = st->rows[i];
        if (r.typecode == 'o' || r.typecode == 'd') continue;
        ContainerEntry& e = out->entries[out->count];
        e.offset = base + r.offset;
        e.packed = r.length;
        e.size = r.ulen;
        e.parent = CE_NONE;
        e.method = (u16)((u8)r.typecode | (u16)r.cflag << 8);
        const bool inside = (u64)r.offset + r.length <= c.pkg_len;
        if (!inside) e.flags |= CE_UNSUPPORTED;
        // First bytes: bytecode vs source scripts, program images, nested archives.
        u8 peek[272];
        u32 h = 0, got = 0;
        if (inside && r.typecode != 'z') {
            const u8* src = d + e.offset;
            if (is_code(r.typecode) && st->have_magic) {
                h = pyi_pyc_header_size(st->info.py);
                memset(peek, 0, h);
                memcpy(peek, st->magic4, 4);
            }
            if (r.cflag) got = pyi_zlib_peek(src, r.length, peek + h, sizeof(peek) - h);
            else {
                got = (u32)(r.length < sizeof(peek) - h ? r.length : sizeof(peek) - h);
                memcpy(peek + h, src, got);
            }
            if (r.cflag && !got) e.flags |= CE_UNSUPPORTED;
        }
        const bool marshal_code = is_code(r.typecode) && (!got || is_marshal_code(peek + h, got));
        if (!(e.path = member_path(r, marshal_code, st->have_magic, arena))) continue;
        if (strcmp(e.path, r.name)) e.label = r.name;
        if (r.typecode == 'z' || r.typecode == 'Z') e.flags |= CE_CONTAINER;
        else if (got && !(is_code(r.typecode) && !st->have_magic)) e.flags |= pyi_classify(peek, h + got);
        if (is_code(r.typecode) && marshal_code && st->have_magic) e.size = (u64)r.ulen + h;
        for (const char* p = e.path; *p; ++p) e.depth += *p == '/' && p[1];
        ++out->count;
    }
    char pv[16];
    snprintf(out->version, sizeof(out->version), "%s (Python %s)", st->info.tool_version, pyi_ver_text(st->info.py, pv, sizeof(pv)));
    return true;
}

static bool pyi_extract(const ContainerList* l, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                        u32 err_cap) {
    const ContainerEntry& e = l->entries[index];
    const PyiArchState* st = (const PyiArchState*)l->user;
    if (e.flags & CE_UNSUPPORTED) { snprintf(err, err_cap, "%s: outside the archive or undecodable", e.path); return false; }
    if (e.offset > l->src_size || e.packed > l->src_size - e.offset) { snprintf(err, err_cap, "%s: outside the archive", e.path); return false; }
    const char tc = (char)(e.method & 0xFF);
    const u8 cflag = (u8)(e.method >> 8);
    const u8* src = l->src + e.offset;
    if (tc == 'z' && st && st->encrypted) {
        if (!st->key.set) {                     // hand out the archive as stored; its members list as encrypted
            *out = src;
            *out_size = e.packed < cap ? e.packed : cap;
            return true;
        }
        PyzToc toc;
        if (!pyz_parse(src, e.packed, arena, &toc) || !pyz_repack_decrypted(src, e.packed, &toc, &st->key, arena, out, out_size)) {
            snprintf(err, err_cap, "%s: decryption failed", e.path);
            return false;
        }
        return true;
    }
    const bool code = is_code(tc) && st && st->have_magic;
    const u32 h = code ? pyi_pyc_header_size(st->info.py) : 0;
    const u8* data = src;
    u64 n = e.packed;
    if (cflag) {
        if (!pyi_zlib(src, e.packed, cap > h ? cap - h : 0, arena, &data, &n)) {
            snprintf(err, err_cap, "%s: corrupt zlib data", e.path);
            return false;
        }
    } else {
        const u64 lim = code ? (cap > h ? cap - h : 0) : cap;
        if (n > lim) n = lim;
    }
    if (code && is_marshal_code(data, (u32)(n < 4 ? n : 4))) {
        if (!pyi_make_pyc(arena, st->magic4, st->info.py, data, n, out, out_size)) { snprintf(err, err_cap, "out of memory"); return false; }
        if (*out_size > cap) *out_size = cap;
        return true;
    }
    *out = data;
    *out_size = n;
    return true;
}

static const CtFormatDesc s_ct_pyinstaller = { CT_PYINSTALLER, "PyInstaller", CTW_FILE | CTW_OVERLAY | CTW_SECTION | CTW_TRAILER,
                                               false, pyi_detect, pyi_probe, pyi_list, pyi_extract };
CT_REGISTER(s_ct_pyinstaller);

// ---- manifest + TOC table ----

static const ContainerList* find_payload(const MfSource* s, u8 kind) {
    for (u32 i = 0; i < s->payload_count; ++i)
        if (s->payloads[i].kind == kind && s->payloads[i].user) return &s->payloads[i];
    return nullptr;
}

static bool man_pyinstaller(const MfSource* s, MfDoc* doc) {
    const ContainerList* l = find_payload(s, CT_PYINSTALLER);
    if (!l) return false;
    const PyiArchState* st = (const PyiArchState*)l->user;
    const PyiCookie& c = st->cookie;
    const u32 sec = mf_section_get(doc, MF_ROOT, "Python");
    char v[16];
    mf_kv(doc, sec, "packer", "PyInstaller");
    mf_kv(doc, sec, "PyInstaller version", st->info.tool_version);
    mf_kvf(doc, sec, "Python version", "%s (%s)", pyi_ver_text(st->info.py, v, sizeof(v)), st->info.py_source);
    if (c.libname[0]) mf_kv(doc, sec, "Python library", c.libname);
    mf_kvf(doc, sec, "archive", "0x%llX, %u bytes, cookie %s%s", (unsigned long long)l->offset, c.pkg_len,
           c.size == COOKIE_21 ? "2.1+ (88 bytes)" : "2.0 (24 bytes)", c.magic_ok ? "" : ", magic modified");
    if (st->have_magic) mf_kvf(doc, sec, "pyc magic", "%u", (u32)(st->magic4[0] | st->magic4[1] << 8));
    // Scripts in run order: PyInstaller's bootstrap, runtime hooks, then the user's scripts.
    u32 boot = MF_NONE, hooks = MF_NONE, user = MF_NONE, opts = MF_NONE, bins = MF_NONE, deps = MF_NONE, pk = MF_NONE;
    u32 nbin = 0, ndata = 0;
    for (u32 i = 0; i < st->row_count; ++i) {
        const PyiTocRow& r = st->rows[i];
        if (r.typecode == 's') {
            if (!strncmp(r.name, "pyiboot", 7) || !strcmp(r.name, "_pyi_bootstrap")) {
                if (boot == MF_NONE) boot = mf_list(doc, sec, "bootstrap scripts");
                mf_item(doc, boot, r.name);
            } else if (!strncmp(r.name, "pyi_rth_", 8)) {
                if (hooks == MF_NONE) hooks = mf_list(doc, sec, "runtime hooks");
                mf_item(doc, hooks, r.name);
            } else {
                if (user == MF_NONE) user = mf_list(doc, sec, "entry scripts");
                mf_item(doc, user, r.name);
            }
        } else if (r.typecode == 'o') {
            if (opts == MF_NONE) opts = mf_list(doc, sec, "runtime options");
            mf_item(doc, opts, r.name);
        } else if (r.typecode == 'd') {
            if (deps == MF_NONE) deps = mf_list(doc, sec, "dependencies (other archives)");
            mf_item(doc, deps, r.name);
        } else if (r.typecode == 'b') {
            ++nbin;
        } else if (r.typecode == 'x') {
            ++ndata;
        } else if (r.typecode == 'l') {
            mf_kv(doc, sec, "splash screen", r.name);
        }
    }
    if (st->encrypted)
        mf_kvf(doc, sec, "encryption", st->key.set ? "PYZ AES-128 %s, key '%s'" : "PYZ AES-encrypted, key %s%s",
               st->key.set ? (st->key.mode == BCR_AES_CFB8 ? "CFB8" : "CTR") : "not found", st->key.set ? st->key.text : "");
    // Distribution metadata collected as data files: "name-1.2.dist-info/METADATA".
    char seen[64][64];
    u32 nseen = 0;
    for (u32 i = 0; i < st->row_count; ++i) {
        char name[64], ver[64];
        if (st->rows[i].typecode != 'x' || !pyi_dist_info(st->rows[i].name, name, sizeof(name), ver, sizeof(ver))) continue;
        bool dup = false;
        for (u32 k = 0; k < nseen && !dup; ++k) dup = !strcmp(seen[k], name);
        if (dup) continue;
        if (nseen < 64) snprintf(seen[nseen++], 64, "%s", name);
        if (pk == MF_NONE) pk = mf_list(doc, sec, "packages (dist-info)");
        mf_itemf(doc, pk, "%s %s", name, ver);
    }
    if (st->pyz_entry != CE_NONE) {
        const PyzToc& z = st->pyz;
        mf_kvf(doc, sec, "PYZ", "%s, %u modules", st->rows[st->pyz_entry].name, z.count);
        // Top-level packages of the PYZ (first name component, in TOC order).
        u32 tl = MF_NONE, ntl = 0;
        const char* prev = nullptr;
        u32 prev_len = 0;
        for (u32 i = 0; i < z.count && ntl < 400; ++i) {
            const char* nm = z.entries[i].name;
            u32 k = 0;
            while (nm[k] && nm[k] != '.') ++k;
            if (prev && k == prev_len && !memcmp(prev, nm, k)) continue;
            prev = nm;
            prev_len = k;
            if (tl == MF_NONE) tl = mf_list(doc, sec, "PYZ top-level modules");
            mf_itemf(doc, tl, "%.*s", (int)k, nm);
            ++ntl;
        }
    }
    mf_kvf(doc, sec, "binaries", "%u", nbin);
    mf_kvf(doc, sec, "data files", "%u", ndata);
    for (u32 i = 0; i < st->row_count && nbin <= 400; ++i)       // a long list is still useful; huge ones are not
        if (st->rows[i].typecode == 'b') {
            if (bins == MF_NONE) bins = mf_list(doc, sec, "bundled binaries");
            mf_item(doc, bins, st->rows[i].name);
        }
    return true;
}
static const MfManifestProvider s_mf_pyinstaller = { "PyInstaller", 150, man_pyinstaller };
MF_MANIFEST_REGISTER(s_mf_pyinstaller);

static bool toc_applies(const MfSource* s) { return find_payload(s, CT_PYINSTALLER) != nullptr; }
static void* toc_open(const MfSource* s) { return find_payload(s, CT_PYINSTALLER)->user; }
static u32 toc_rows(const MfSource*, void* state) { return ((const PyiArchState*)state)->row_count; }
static bool toc_cell(const MfSource*, void* state, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const PyiArchState* st = (const PyiArchState*)state;
    if (row >= st->row_count) return false;
    const PyiTocRow& r = st->rows[row];
    switch (col) {
        case 0: out->num = row; return true;
        case 1: snprintf(buf, cap, "%c", r.typecode >= 0x20 && r.typecode < 0x7F ? r.typecode : '?'); out->str = buf; return true;
        case 2: out->num = r.cflag; return true;
        case 3: out->num = r.offset; return true;
        case 4: out->num = r.length; return true;
        case 5: out->num = r.ulen; return true;
        case 6: out->str = r.name; return true;
    }
    return false;
}
static const MfColumn s_toc_cols[] = { { "index", MFC_U64, 5 }, { "type", MFC_STR, -4 }, { "compressed", MFC_U64, 3 },
                                       { "offset", MFC_HEX, 10 }, { "length", MFC_U64, 10 }, { "uncompressed", MFC_U64, 10 },
                                       { "name", MFC_STR, 0 } };
static const MfTableDesc s_pyi_tables[] = {
    { "pyinstaller_toc", "PyInstaller CArchive TOC (type: m module, s script, b binary, x data, z PYZ, o option ...)",
      MF_COLS(s_toc_cols), toc_rows, toc_cell },
};
static const MfTableProvider s_tp_pyinstaller = { "PyInstaller", toc_applies, toc_open, MF_COLS(s_pyi_tables) };
MF_TABLES_REGISTER(s_tp_pyinstaller);
