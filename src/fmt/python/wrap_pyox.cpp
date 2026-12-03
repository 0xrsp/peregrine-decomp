// PyOxidizer (CT_PYOXIDIZER, docs/MANAGED.md §3.8): the pyembed crate's "packed resources" blob, linked into the exe
// (.rdata). Layout (python-packed-resources, format version 3 = "pyembed\x03", little-endian):
//   magic[8], u8 blob_section_count, u32 blob_index_length, u32 resources_count, u32 resources_index_length
//   blob index: per section 0x01, fields (0x02 u8 resource field, 0x03 u64 length, 0x04 u8 interior padding), 0xFF;
//               0x00 ends the index
//   resources index: per resource 0x01, fields (type byte + its lengths), 0xFF; 0x00 ends the index
//   blob sections, in index order: each field's data for every resource, back to back (padding 0x02 = a NUL after
//   each element)
// A resource's data for field F is the next bytes of F's section, so the index alone gives every member's offset.
// Bytecode is header-less marshal data: members get a pyc header for the interpreter's version (python3XY.dll name in
// the binary).
#include "fmt/python/wrap.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include <stdio.h>
#include <string.h>

static u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }

enum PoxField : u8 {
    POX_NAME = 0x03, POX_IS_PKG = 0x04, POX_IS_NSPKG = 0x05, POX_SOURCE = 0x06, POX_BYTECODE = 0x07, POX_BYTECODE_O1 = 0x08,
    POX_BYTECODE_O2 = 0x09, POX_EXT_MODULE = 0x0A, POX_RES_DATA = 0x0B, POX_DIST_RES = 0x0C, POX_SHARED_LIB = 0x0D,
    POX_LIB_DEPS = 0x0E, POX_FS_SOURCE = 0x0F, POX_FS_BYTECODE = 0x10, POX_FS_BYTECODE_O1 = 0x11, POX_FS_BYTECODE_O2 = 0x12,
    POX_FS_EXT_MODULE = 0x13, POX_FS_RES = 0x14, POX_FS_DIST_RES = 0x15, POX_IS_MODULE = 0x16, POX_IS_BUILTIN_EXT = 0x17,
    POX_IS_FROZEN = 0x18, POX_IS_EXT = 0x19, POX_IS_SHARED_LIB = 0x1A, POX_IS_UTF8_FILE = 0x1B, POX_FILE_EXEC = 0x1C,
    POX_FILE_DATA = 0x1D, POX_FILE_PATH = 0x1E, POX_FIELD_COUNT = 0x20,
};

static constexpr u32 POX_HEADER = 21;
static constexpr u32 POX_MAX_RESOURCES = 1u << 20;

namespace {
struct PoxSection {
    u64 offset, length;         // in the payload
    u8 pad;                     // bytes after each element (0 / 1)
    bool present;
};

struct PoxState {
    PyiWrapInfo info;
    u8 version;                 // format version (magic's last byte)
    u32 resources;
    u32 modules, packages, builtin_ext, ext_files, shared_libs, frozen, res_files;
    u8 magic4[4];
    bool have_magic;
};

// Where field f's next element starts; advances the cursor by len (+ padding).
struct PoxCursor {
    PoxSection sec[POX_FIELD_COUNT];
    u64 cur[POX_FIELD_COUNT];
    bool bad;
};
}  // namespace

static bool take(PoxCursor* c, u8 f, u64 len, u64* at) {
    if (f >= POX_FIELD_COUNT || !c->sec[f].present) { c->bad = true; return false; }
    const PoxSection& s = c->sec[f];
    const u64 used = c->cur[f] - s.offset;
    if (len > s.length - used) { c->bad = true; return false; }
    *at = c->cur[f];
    c->cur[f] += len;
    if (s.pad && c->cur[f] - s.offset < s.length) c->cur[f] += s.pad;
    return true;
}

static bool header_ok(const u8* d, u64 n, u64* total) {
    if (n < POX_HEADER || memcmp(d, "pyembed", 7) || d[7] < 2 || d[7] > 3) return false;
    const u8 nsec = d[8];
    const u64 bil = rd32(d + 9), nres = rd32(d + 13), ril = rd32(d + 17);
    if (!nsec || nsec > 32 || nres > POX_MAX_RESOURCES || bil > n - POX_HEADER || ril > n - POX_HEADER - bil) return false;
    // Sum the section lengths from the blob index.
    u64 q = POX_HEADER, sum = 0;
    const u64 end = POX_HEADER + bil;
    u32 secs = 0;
    while (q < end) {
        const u8 t = d[q++];
        if (t == 0) break;
        if (t != 1) return false;
        for (;;) {
            if (q >= end) return false;
            const u8 f = d[q++];
            if (f == 0xFF) break;
            if (f == 2 || f == 4) { if (q >= end) return false; ++q; }
            else if (f == 3) {
                if (end - q < 8) return false;
                const u64 l = rd64(d + q);
                if (l > n) return false;
                sum += l;
                q += 8;
            } else return false;
        }
        ++secs;
    }
    if (secs != nsec || sum > n - end - ril) return false;
    *total = end + ril + sum;
    return true;
}

static thread_local PyiVer t_hint;

static bool pyox_probe(CtProbeIn* in, CtSpan* out) {
    const u8* rd;
    u64 rn;
    if (!ct_find_section(in, ".rdata", &rd, &rn) && !ct_find_section(in, ".rodata", &rd, &rn) && !ct_find_section(in, "__TEXT,__const", &rd, &rn))
        return false;
    for (u64 i = 0; i + POX_HEADER <= rn; ++i) {
        if (rd[i] != 'p' || memcmp(rd + i, "pyembed", 7)) continue;
        u64 total;
        if (!header_ok(rd + i, rn - i, &total)) continue;
        PyiVer v = {};
        // pythonXY.dll is named in the runtime's strings around the blob (statically linked interpreter).
        if (!pyi_ver_of_imports(in->img, &v) && !pyi_scan_libname(rd + i + total, rn - i - total, &v)) pyi_scan_libname(rd, i, &v);
        t_hint = v;
        out->data = rd + i;
        out->size = total;
        return true;
    }
    return false;
}

static bool pyox_detect(const u8* d, u64 n) {
    u64 total;
    return header_ok(d, n, &total) && total == n;
}

static const char* make_path(Arena* arena, const char* name, u32 nl, bool dots, const char* suffix) {
    char* p = (char*)arena_push(arena, (u64)nl + strlen(suffix) + 1, 1);
    if (!p) return nullptr;
    for (u32 i = 0; i < nl; ++i) p[i] = dots && name[i] == '.' ? '/' : name[i] == '\\' ? '/' : name[i];
    memcpy(p + nl, suffix, strlen(suffix) + 1);
    return p;
}

static bool pyox_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    const PyiVer hint = t_hint;
    t_hint = {};
    u64 total;
    if (!header_ok(d, n, &total)) { snprintf(err, err_cap, "PyOxidizer: bad packed-resources header"); return false; }
    PoxState* st = arena_push_array<PoxState>(arena, 1);
    PoxCursor* c = arena_push_array<PoxCursor>(arena, 1);
    if (!st || !c) { snprintf(err, err_cap, "out of memory"); return false; }
    st->info.wrap = PYW_PYOXIDIZER;
    st->info.py = hint;
    st->info.py_source = "pythonXY.dll";
    st->version = d[7];
    const u16 m = pyi_magic_of(hint);
    if (m) {
        pyi_magic_bytes(m, st->magic4);
        st->have_magic = true;
    }
    out->user = st;
    const u64 bil = rd32(d + 9), ril = rd32(d + 17);
    st->resources = rd32(d + 13);
    // Sections.
    u64 q = POX_HEADER, at = POX_HEADER + bil + ril;
    for (u32 s = 0; s < d[8]; ++s) {
        if (d[q++] != 1) break;
        u8 field = 0, pad = 0;
        u64 len = 0;
        for (u8 f = d[q++]; f != 0xFF; f = d[q++]) {
            if (f == 2) field = d[q++];
            else if (f == 4) pad = d[q++] == 2 ? 1 : 0;
            else { len = rd64(d + q); q += 8; }
        }
        if (field < POX_FIELD_COUNT) {
            c->sec[field] = { at, len, pad, true };
            c->cur[field] = at;
        }
        at += len;
    }
    // Resources: grow dynamically so packages with many resource files aren't truncated.
    u64 cap = (u64)st->resources * 4 + 16;
    if (cap > (1u << 22)) cap = 1u << 22;
    out->entries = arena_push_array<ContainerEntry>(arena, cap);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    q = POX_HEADER + bil;
    const u64 rend = POX_HEADER + bil + ril;
    auto add = [&](const char* path, const char* label, u64 off, u64 size, u16 method) {
        if (!path || out->count >= (1u << 22)) return;
        if (out->count >= cap) {
            const u64 ncap = cap * 2 < (1u << 22) ? cap * 2 : (1u << 22);
            ContainerEntry* ne = arena_push_array<ContainerEntry>(arena, ncap);
            if (!ne) return;
            memcpy(ne, out->entries, out->count * sizeof(ContainerEntry));
            out->entries = ne;
            cap = ncap;
        }
        ContainerEntry& e = out->entries[out->count++];
        e = {};
        e.path = path;
        e.label = label;
        e.offset = off;
        e.size = e.packed = size;
        e.parent = CE_NONE;
        e.method = method;
        for (const char* p = path; *p; ++p) e.depth += *p == '/' && p[1];
    };
    u32 r = 0;
    for (; r < st->resources && q < rend && !c->bad; ++r) {
        if (d[q++] != 1) { c->bad = true; break; }
        const char* name = nullptr;
        u32 nl = 0;
        bool pkg = false, shared = false;
        u64 src_at = 0, src_len = 0;
        u64 bc_at[3] = {}, bc_len[3] = {};
        bool bc[3] = {};
        bool has_src = false;
        for (;;) {
            if (q >= rend) { c->bad = true; break; }
            const u8 f = d[q++];
            if (f == 0xFF) break;
            auto need = [&](u64 k) { if (rend - q < k) { c->bad = true; return false; } return true; };
            u64 o;
            switch (f) {
                case POX_NAME:
                    if (!need(2)) break;
                    nl = rd16(d + q);
                    q += 2;
                    if (take(c, f, nl, &o)) name = (const char*)d + o;
                    break;
                case POX_IS_PKG: pkg = true; break;
                case POX_IS_NSPKG: case POX_IS_MODULE: case POX_IS_UTF8_FILE: case POX_FILE_EXEC: break;
                case POX_IS_BUILTIN_EXT: ++st->builtin_ext; break;
                case POX_IS_FROZEN: ++st->frozen; break;
                case POX_IS_EXT: ++st->ext_files; break;
                case POX_IS_SHARED_LIB: shared = true; ++st->shared_libs; break;
                case POX_SOURCE: case POX_BYTECODE: case POX_BYTECODE_O1: case POX_BYTECODE_O2: case POX_EXT_MODULE:
                case POX_FS_SOURCE: case POX_FS_BYTECODE: case POX_FS_BYTECODE_O1: case POX_FS_BYTECODE_O2: case POX_FS_EXT_MODULE:
                case POX_FILE_PATH: {
                    if (!need(4)) break;
                    const u64 l = rd32(d + q);
                    q += 4;
                    if (!take(c, f, l, &o)) break;
                    if (f == POX_SOURCE) { has_src = true; src_at = o; src_len = l; }
                    else if (f >= POX_BYTECODE && f <= POX_BYTECODE_O2) { bc[f - POX_BYTECODE] = true; bc_at[f - POX_BYTECODE] = o; bc_len[f - POX_BYTECODE] = l; }
                    else if (f == POX_EXT_MODULE && name) add(make_path(arena, name, nl, true, ".pyd"), nullptr, o, l, f);
                    break;
                }
                case POX_SHARED_LIB: case POX_FILE_DATA: {
                    if (!need(8)) break;
                    const u64 l = rd64(d + q);
                    q += 8;
                    if (!take(c, f, l, &o) || !name) break;
                    if (f == POX_SHARED_LIB) add(make_path(arena, name, nl, false, ".dll"), nullptr, o, l, f);
                    else add(make_path(arena, name, nl, false, ""), nullptr, o, l, f);
                    break;
                }
                case POX_RES_DATA: case POX_DIST_RES: {
                    if (!need(4)) break;
                    const u32 cnt = rd32(d + q);
                    q += 4;
                    for (u32 k = 0; k < cnt && !c->bad; ++k) {
                        if (!need(10)) break;
                        const u32 rnl = rd16(d + q);
                        const u64 rdl = rd64(d + q + 2);
                        q += 10;
                        u64 no, dof;
                        if (!take(c, f, rnl, &no) || !take(c, f, rdl, &dof)) break;
                        if (!name) continue;
                        char path[600];
                        // Package resources live in the package's directory; distribution resources in its dist-info.
                        snprintf(path, sizeof(path), f == POX_RES_DATA ? "%.*s/%.*s" : "%.*s.dist-info/%.*s", (int)(nl < 256 ? nl : 256), name,
                                 (int)(rnl < 300 ? rnl : 300), (const char*)d + no);
                        if (f == POX_RES_DATA)
                            for (char* p = path; *p && p < path + (nl < 256 ? nl : 256); ++p) if (*p == '.') *p = '/';
                        add(arena_strdup(arena, path, strlen(path)), nullptr, dof, rdl, f);
                        ++st->res_files;
                    }
                    break;
                }
                case POX_LIB_DEPS: {
                    if (!need(2)) break;
                    const u32 cnt = rd16(d + q);
                    q += 2;
                    for (u32 k = 0; k < cnt && !c->bad; ++k) {
                        if (!need(2)) break;
                        const u32 l = rd16(d + q);
                        q += 2;
                        u64 o2;
                        take(c, f, l, &o2);
                    }
                    break;
                }
                case POX_FS_RES: case POX_FS_DIST_RES: {
                    if (!need(4)) break;
                    const u32 cnt = rd32(d + q);
                    q += 4;
                    for (u32 k = 0; k < cnt && !c->bad; ++k) {
                        if (!need(6)) break;
                        const u32 a = rd16(d + q), b = rd32(d + q + 2);
                        q += 6;
                        u64 o2;
                        if (!take(c, f, a, &o2) || !take(c, f, b, &o2)) break;
                    }
                    break;
                }
                default: c->bad = true; break;
            }
            if (c->bad) break;
        }
        if (c->bad || !name) continue;
        (void)shared;
        if (bc[0] || has_src) { if (pkg) ++st->packages; else ++st->modules; }
        // Header-less marshal data stays ".code" when the version (so the pyc magic) is unknown.
        static const char* const pyc_suffix[3][2] = { { ".pyc", "/__init__.pyc" }, { ".opt-1.pyc", "/__init__.opt-1.pyc" },
                                                      { ".opt-2.pyc", "/__init__.opt-2.pyc" } };
        static const char* const raw_suffix[3][2] = { { ".code", "/__init__.code" }, { ".opt-1.code", "/__init__.opt-1.code" },
                                                      { ".opt-2.code", "/__init__.opt-2.code" } };
        const char* const (*bc_suffix)[2] = st->have_magic ? pyc_suffix : raw_suffix;
        const char* label = arena_strdup(arena, name, nl);
        if (has_src) add(make_path(arena, name, nl, true, pkg ? "/__init__.py" : ".py"), label, src_at, src_len, POX_SOURCE);
        for (u32 k = 0; k < 3; ++k)
            if (bc[k]) add(make_path(arena, name, nl, true, bc_suffix[k][pkg]), label, bc_at[k], bc_len[k], (u16)(POX_BYTECODE + k));
    }
    if (c->bad) snprintf(out->warnings, sizeof(out->warnings), "resource index damaged after %u of %u resources", r, st->resources);
    // Classify members (stored: first bytes are at hand); bytecode members become pycs when the version is known.
    for (u32 i = 0; i < out->count; ++i) {
        ContainerEntry& e = out->entries[i];
        const bool code = e.method >= POX_BYTECODE && e.method <= POX_BYTECODE_O2;
        if (code && st->have_magic) {
            e.size += pyi_pyc_header_size(st->info.py);
            u8 peek[272];
            const u32 h = pyi_pyc_header_size(st->info.py);
            memset(peek, 0, h);
            memcpy(peek, st->magic4, 4);
            const u64 k = e.packed < sizeof(peek) - h ? e.packed : sizeof(peek) - h;
            memcpy(peek + h, d + e.offset, k);
            e.flags |= pyi_classify(peek, h + k);
        } else if (!code) {
            e.flags |= pyi_classify(d + e.offset, e.packed < 256 ? e.packed : 256);
        }
    }
    char v[16];
    snprintf(out->version, sizeof(out->version), "(Python %s)", pyi_ver_text(st->info.py, v, sizeof(v)));
    return true;
}

static bool pyox_extract(const ContainerList* l, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                         u32 err_cap) {
    const ContainerEntry& e = l->entries[index];
    const PoxState* st = (const PoxState*)l->user;
    if (e.offset > l->src_size || e.packed > l->src_size - e.offset) { snprintf(err, err_cap, "%s: outside the blob", e.path); return false; }
    const u8* p = l->src + e.offset;
    const bool code = e.method >= POX_BYTECODE && e.method <= POX_BYTECODE_O2;
    if (code && st && st->have_magic) {
        const u64 n = e.packed < cap ? e.packed : cap;
        if (!pyi_make_pyc(arena, st->magic4, st->info.py, p, n, out, out_size)) { snprintf(err, err_cap, "out of memory"); return false; }
        return true;
    }
    *out = p;
    *out_size = e.packed < cap ? e.packed : cap;
    return true;
}

static const CtFormatDesc s_ct_pyox = { CT_PYOXIDIZER, "PyOxidizer", CTW_FILE | CTW_SECTION, false, pyox_detect, pyox_probe,
                                        pyox_list, pyox_extract };
CT_REGISTER(s_ct_pyox);

// ---- manifest ----

static bool man_pyox(const MfSource* s, MfDoc* doc) {
    const ContainerList* l = nullptr;
    for (u32 i = 0; i < s->payload_count && !l; ++i)
        if (s->payloads[i].kind == CT_PYOXIDIZER && s->payloads[i].user) l = &s->payloads[i];
    if (!l) return false;
    const PoxState* st = (const PoxState*)l->user;
    const u32 sec = mf_section_get(doc, MF_ROOT, "Python");
    char v[16];
    mf_kv(doc, sec, "packer", "PyOxidizer (pyembed packed resources)");
    mf_kvf(doc, sec, "Python version", "%s (%s)", pyi_ver_text(st->info.py, v, sizeof(v)), st->info.py_source);
    mf_kvf(doc, sec, "resources", "%u (format version %u, 0x%llX, %llu bytes)", st->resources, st->version,
           (unsigned long long)l->offset, (unsigned long long)l->src_size);
    mf_kvf(doc, sec, "modules", "%u modules, %u packages in memory", st->modules, st->packages);
    mf_kvf(doc, sec, "extension modules", "%u built in, %u as files", st->builtin_ext, st->ext_files);
    if (st->frozen) mf_kvf(doc, sec, "frozen modules", "%u", st->frozen);
    mf_kvf(doc, sec, "shared libraries", "%u", st->shared_libs);
    mf_kvf(doc, sec, "resource files", "%u", st->res_files);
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
static const MfManifestProvider s_mf_pyox = { "PyOxidizer", 150, man_pyox };
MF_MANIFEST_REGISTER(s_mf_pyox);
