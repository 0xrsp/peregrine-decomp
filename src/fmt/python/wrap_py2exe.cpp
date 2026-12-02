// py2exe (CT_PY2EXE, docs/MANAGED.md §3.8): the run stub carries resource PYTHONSCRIPT / 1 =
//   u32 0x78563412, u32 optimize, u32 unbuffered, u32 code_length, zip path + NUL ("" = library zip appended to the
//   exe, else e.g. "library.zip"), marshal'd list of code objects (py2exe's boot code, then the user's scripts).
// Each code object becomes a .pyc member (split out of the shared marshal stream, wrap_msplit.cpp). The library zip
// appended to the exe (zipfile=None) is the generic zip payload next to this one; "library.zip" next to the exe is a
// separate file.
#include "fmt/python/wrap.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include <stdio.h>
#include <string.h>

static constexpr u32 PY2EXE_MAGIC = 0x78563412, PY2EXE_MAGIC_OLD = 0x78563423;
static constexpr u32 MAX_SCRIPTS = 256;

namespace {
struct Py2State {
    PyiWrapInfo info;
    u32 optimize, unbuffered;
    const char* zip_path;       // "" = appended to the exe
    const char** filenames;     // co_filename of each script
    u32 script_count;
};
}  // namespace

// The probe knows the stub (imports, strings); list only gets the resource bytes. The Python version found by the
// probe is handed over here (same thread, right before list).
static thread_local PyiVer t_hint;

static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }

static bool header_ok(const u8* d, u64 n) {
    if (n < 17) return false;
    const u32 m = rd32(d);
    return (m == PY2EXE_MAGIC || m == PY2EXE_MAGIC_OLD) && rd32(d + 4) <= 2 && rd32(d + 8) <= 1 && rd32(d + 12) <= n - 16;
}

static bool py2exe_probe(CtProbeIn* in, CtSpan* out) {
    const u8* d;
    u64 n;
    if (!ct_find_resource(in, 0, "PYTHONSCRIPT", 1, nullptr, &d, &n) || !header_ok(d, n)) return false;
    PyiVer v = {};
    if (!pyi_ver_of_imports(in->img, &v)) pyi_scan_libname(in->file, in->overlay_off < in->size ? in->overlay_off : in->size, &v);
    t_hint = v;
    out->data = d;
    out->size = n;
    return true;
}

// Layout family by trial when the version is unknown: the one that reads the whole stream.
static PyiVer guess_layout(const u8* code, u64 n, Arena* arena) {
    static const PyiVer tries[] = { { 3, 12 }, { 3, 10 }, { 3, 7 }, { 2, 7 } };
    for (PyiVer v : tries) {
        u64 used = 0;
        if (pyi_marshal_read(code, n, v, arena, &used) && used == n) return v;
    }
    return {};
}

static const char* base_name(const char* s, Arena* arena) {
    const char* b = s;
    for (const char* p = s; *p; ++p)
        if (*p == '/' || *p == '\\') b = p + 1;
    u64 len = strlen(b);
    if (len > 3 && !_stricmp(b + len - 3, ".py")) len -= 3;
    return arena_strdup(arena, b, len);
}

static bool py2exe_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    const PyiVer hint = t_hint;
    t_hint = {};
    if (!header_ok(d, n)) { snprintf(err, err_cap, "py2exe: bad PYTHONSCRIPT header"); return false; }
    Py2State* st = arena_push_array<Py2State>(arena, 1);
    if (!st) { snprintf(err, err_cap, "out of memory"); return false; }
    st->info.wrap = PYW_PY2EXE;
    st->optimize = rd32(d + 4);
    st->unbuffered = rd32(d + 8);
    const u32 code_len = rd32(d + 12);
    u64 z = 16;
    while (z < n && d[z]) ++z;
    if (z >= n) { snprintf(err, err_cap, "py2exe: zip path not terminated"); return false; }
    st->zip_path = arena_strdup(arena, (const char*)d + 16, z - 16);
    const u8* code = d + z + 1;
    const u64 avail = n - z - 1;
    const u64 cn = code_len < avail ? code_len : avail;
    st->info.py = hint;
    st->info.py_source = hint.major ? "pythonXY.dll" : "code layout";
    PyiVer layout = hint.major ? hint : guess_layout(code, cn, arena);
    if (!st->info.py.major) st->info.py = layout;
    out->user = st;
    u32 count = 0;
    if (!pyi_marshal_count(code, cn, &count)) { snprintf(err, err_cap, "py2exe: script data is not a marshal'd list"); return false; }
    if (count > MAX_SCRIPTS) count = MAX_SCRIPTS;
    out->entries = arena_push_array<ContainerEntry>(arena, count ? count : 1);
    st->filenames = arena_push_array<const char*>(arena, count ? count : 1);
    if (!out->entries || !st->filenames) { snprintf(err, err_cap, "out of memory"); return false; }
    const u16 magic = pyi_magic_of(layout);
    u8 magic4[4];
    pyi_magic_bytes(magic, magic4);
    for (u32 i = 0; i < count; ++i) {
        const u8* item;
        u64 in;
        if (!layout.major || !pyi_marshal_split(code, cn, layout, i, arena, &item, &in)) {
            snprintf(out->warnings, sizeof(out->warnings), "script %u can't be read (Python version unknown or data corrupt)", i);
            break;
        }
        const PyiObj* o = pyi_marshal_read(item, in, layout, arena, nullptr);
        const char* fname = o && o->kind == PYO_CODE ? pyi_obj_cstr(o->code->filename, arena) : nullptr;
        st->filenames[st->script_count++] = fname ? fname : "?";
        ContainerEntry& e = out->entries[out->count];
        const char* base = fname ? base_name(fname, arena) : nullptr;
        char path[300];
        snprintf(path, sizeof(path), "%s.pyc", base && *base ? base : "script");
        for (u32 k = 0; k < out->count; ++k)               // two scripts with one name: number the later ones
            if (!strcmp(out->entries[k].path, path)) snprintf(path, sizeof(path), "%s_%u.pyc", base && *base ? base : "script", i);
        e.path = arena_strdup(arena, path, strlen(path));
        e.label = fname;
        e.parent = CE_NONE;
        e.offset = (u64)(code - d);
        e.packed = in;
        if (magic && pyi_make_pyc(arena, magic4, layout, item, in, &e.data, &e.size)) e.flags |= pyi_classify(e.data, e.size < 256 ? e.size : 256);
        else { e.data = item; e.size = in; }
        ++out->count;
    }
    char pv[16];
    snprintf(out->version, sizeof(out->version), "(Python %s)", pyi_ver_text(st->info.py, pv, sizeof(pv)));
    return true;
}

static const CtFormatDesc s_ct_py2exe = { CT_PY2EXE, "py2exe", CTW_RESOURCE, false, nullptr, py2exe_probe, py2exe_list, nullptr };
CT_REGISTER(s_ct_py2exe);

// ---- manifest ----

static bool man_py2exe(const MfSource* s, MfDoc* doc) {
    const ContainerList* l = nullptr;
    for (u32 i = 0; i < s->payload_count && !l; ++i)
        if (s->payloads[i].kind == CT_PY2EXE && s->payloads[i].user) l = &s->payloads[i];
    if (!l) return false;
    const Py2State* st = (const Py2State*)l->user;
    const u32 sec = mf_section_get(doc, MF_ROOT, "Python");
    char v[16];
    mf_kv(doc, sec, "packer", "py2exe");
    mf_kvf(doc, sec, "Python version", "%s (%s)", pyi_ver_text(st->info.py, v, sizeof(v)), st->info.py_source);
    mf_kv(doc, sec, "library", st->zip_path[0] ? st->zip_path : "zip appended to the executable");
    mf_kvf(doc, sec, "optimize", "%u", st->optimize);
    mf_kv(doc, sec, "unbuffered", st->unbuffered ? "yes" : "no");
    if (st->script_count) {
        const u32 li = mf_list(doc, sec, "scripts (run in order)");
        for (u32 i = 0; i < st->script_count; ++i) mf_item(doc, li, st->filenames[i]);
        // py2exe's own boot code comes first; the last script is the user's.
        mf_kv(doc, sec, "entry script", st->filenames[st->script_count - 1]);
    }
    for (u32 i = 0; i < s->payload_count; ++i)         // packages in the appended library zip
        if (s->payloads[i].kind == CT_ZIP) {
            u32 pk = MF_NONE;
            const ContainerList& z = s->payloads[i];
            for (u32 k = 0; k < z.count; ++k) {
                char name[64], ver[64];
                if (!pyi_dist_info(z.entries[k].path, name, sizeof(name), ver, sizeof(ver))) continue;
                const char* slash = strchr(z.entries[k].path, '/');
                if (!slash || (strcmp(slash, "/METADATA") && strcmp(slash, "/PKG-INFO"))) continue;
                if (pk == MF_NONE) pk = mf_list(doc, sec, "packages (dist-info)");
                mf_itemf(doc, pk, "%s %s", name, ver);
            }
        }
    return true;
}
static const MfManifestProvider s_mf_py2exe = { "py2exe", 150, man_py2exe };
MF_MANIFEST_REGISTER(s_mf_py2exe);
