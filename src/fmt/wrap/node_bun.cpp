// Bun single-file executables (`bun build --compile`; docs/MANAGED.md §3.12): the StandaloneModuleGraph.
//   PE: section ".bun" = u64 size + graph; ELF ".bun" / Mach-O "__BUN,__bun" the same; older Linux / macOS builds append
//   the graph to the file (it ends with the trailer, optionally followed by a u64 size).
//   graph: [module bytes ...][Offsets][trailer "\n---- Bun! ----\n"]
//   Offsets (32 bytes since Bun 1.1; 24 before): u64 byte_count (= offset of Offsets), StringPointer modules {u32 off,
//   u32 len}, u32 entry_point_id, [StringPointer compile_exec_argv, u32 flags]
//   module record (52 bytes in Bun 1.2+; 36 / 44 earlier): StringPointer name, contents, sourcemap, bytecode, ...,
//   then u8 encoding, loader, module_format, side. Names are "B:/~BUN/root/..." (Windows) or "/$bunfs/root/...".
// Bytecode (`--bytecode`) is JavaScriptCore bytecode: listed, flagged "compiled, not decoded".
#include "fmt/wrap/node_wrap.h"
#include "core/arena.h"
#include <stdio.h>

namespace {

const char TRAILER[] = "\n---- Bun! ----\n";
constexpr u32 TRAILER_LEN = 16;
constexpr u32 MAX_MODULES = 1u << 18;

struct BunInfo {                // ContainerList.user
    u32 offsets_size, record_size, modules, entry;
    const char* entry_name;
};

struct BunGraph { u64 start, byte_count; u32 mod_off, mod_len, entry, osize, rsize; };

bool sp_ok(const u8* p, u64 limit, u32* off, u32* len) {
    *off = node_rd32(p);
    *len = node_rd32(p + 4);
    return *off <= limit && *len <= limit - *off;
}

bool records_ok(const u8* g, u64 bc, u32 mo, u32 ml, u32 r) {
    if (ml % r) return false;
    const u32 count = ml / r;
    if (!count || count > MAX_MODULES) return false;
    for (u32 i = 0; i < count; ++i) {
        const u8* rec = g + mo + (u64)i * r;
        u32 o, l;
        for (u32 k = 0; k + 8 <= r - 4; k += 8)
            if (!sp_ok(rec + k, bc, &o, &l)) return false;
        sp_ok(rec, bc, &o, &l);
        while (l && g[o + l - 1] == 0) --l;
        if (!l || l > 4096) return false;
        for (u32 c = 0; c < l; ++c)
            if (g[o + c] < 0x20) return false;
    }
    return true;
}

// Graph ending at d + n (n includes the trailer); `fixed_start` = the graph must start at d (section form).
bool parse_graph(const u8* d, u64 n, bool fixed_start, BunGraph* out) {
    if (n < TRAILER_LEN + 24 || memcmp(d + n - TRAILER_LEN, TRAILER, TRAILER_LEN)) return false;
    static const u32 osizes[] = { 32, 24, 40, 48 };
    static const u32 rsizes[] = { 52, 44, 36, 60, 68, 76, 84 };
    for (u32 os : osizes) {
        if (n < TRAILER_LEN + os) continue;
        const u64 opos = n - TRAILER_LEN - os;
        const u8* o = d + opos;
        const u64 bc = node_rd64(o);
        if (bc > opos || (fixed_start && bc != opos)) continue;
        const u64 start = opos - bc;
        const u8* g = d + start;
        u32 mo, ml;
        if (!sp_ok(o + 8, bc, &mo, &ml)) continue;
        const u32 entry = node_rd32(o + 16);
        for (u32 rs : rsizes) {
            if (!records_ok(g, bc, mo, ml, rs)) continue;
            if (entry >= ml / rs) continue;
            *out = { start, bc, mo, ml, entry, os, rs };
            return true;
        }
    }
    return false;
}

bool bun_probe_tail(const u8* f, u64 size, BunGraph* g, u64* end_out) {
    u64 end = size;
    if (end >= 24 && !memcmp(f + end - 24, TRAILER, TRAILER_LEN)) end -= 8;
    if (!parse_graph(f, end, false, g)) return false;
    *end_out = end;
    return true;
}

bool bun_probe(CtProbeIn* in, CtSpan* out) {
    const u8* s;
    u64 n;
    BunGraph g;
    const bool sect = ct_find_section(in, ".bun", &s, &n) || ct_find_section(in, "__BUN,__bun", &s, &n);
    if (sect) {
        if (n < 8) return false;
        const u64 size = node_rd64(s);
        if (size > n - 8 || !parse_graph(s + 8, size, true, &g)) return false;
        out->data = s + 8;
        out->size = size;
    } else {
        // Appended: trailer at the end (or before Authenticode cert table), optionally followed by a u64 size.
        const u8* f = in->file;
        u64 end = 0;
        bool ok = bun_probe_tail(f, in->size, &g, &end);
        if (!ok) {
            const u64 se = ct_pe_signed_end(f, in->size);
            if (se < in->size) ok = bun_probe_tail(f, se, &g, &end);
        }
        if (!ok) return false;
        out->data = f + g.start;
        out->size = end - g.start;
    }
    char v[32];
    if (node_pe_version(in, v, sizeof(v))) snprintf(out->version, sizeof(out->version), "%s", v);
    return true;
}

const char* strip_root(const char* p, u32* len) {
    static const char* const roots[] = { "B:/~BUN/root/", "/$bunfs/root/", "B:/~BUN/", "/$bunfs/" };
    for (const char* r : roots) {
        const u32 rl = (u32)strlen(r);
        if (*len > rl && !memcmp(p, r, rl)) { *len -= rl; return p + rl; }
    }
    return p;
}

bool bun_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    BunGraph g;
    if (!parse_graph(d, n, true, &g)) { snprintf(err, err_cap, "Bun: no module graph"); return false; }
    BunInfo* info = arena_push_array<BunInfo>(arena, 1);
    if (!info) { snprintf(err, err_cap, "out of memory"); return false; }
    info->offsets_size = g.osize;
    info->record_size = g.rsize;
    info->modules = g.mod_len / g.rsize;
    info->entry = g.entry;
    NodeListBuf l;
    node_list_init(&l, arena);
    const u8* base = d + g.start;
    char name[4200];
    for (u32 i = 0; i < info->modules; ++i) {
        const u8* rec = base + g.mod_off + (u64)i * g.rsize;
        u32 no, nl, co, cl, so, sl, bo = 0, bl = 0;
        sp_ok(rec, g.byte_count, &no, &nl);
        sp_ok(rec + 8, g.byte_count, &co, &cl);
        sp_ok(rec + 16, g.byte_count, &so, &sl);
        if (g.rsize >= 36) sp_ok(rec + 24, g.byte_count, &bo, &bl);
        u32 pl = nl;
        while (pl && base[no + pl - 1] == 0) --pl;
        const char* p = strip_root((const char*)base + no, &pl);
        const bool entry = i == g.entry;
        const u32 k = node_add(&l, p, pl, cl, cl, g.start + co, node_classify(base + co, cl), base + co,
                               entry ? "entry point" : nullptr);
        if (entry && k != CE_NONE) info->entry_name = l.e.data[k].path;
        if (sl) {
            snprintf(name, sizeof(name), "%.*s.map", (int)pl, p);
            node_add(&l, name, (u32)strlen(name), sl, sl, g.start + so, 0, base + so, "source map");
        }
        if (bl) {
            snprintf(name, sizeof(name), "%.*s.jsc", (int)pl, p);
            node_add(&l, name, (u32)strlen(name), bl, bl, g.start + bo, 0, base + bo,
                     "JavaScriptCore bytecode (compiled, not decoded)");
        }
    }
    if (!node_list_finish(&l, out)) { snprintf(err, err_cap, "out of memory"); return false; }
    out->user = info;
    return true;
}

bool bun_manifest(const MfSource* src, MfDoc* doc) {
    bool any = false;
    for (u32 i = 0; i < src->payload_count; ++i) {
        const ContainerList& l = src->payloads[i];
        if (l.kind != CT_BUN || !l.user) continue;
        const BunInfo* info = (const BunInfo*)l.user;
        const u32 s = mf_section_get(doc, MF_ROOT, "Bun");
        mf_kv(doc, s, "runtime", "Bun");
        if (l.version[0]) mf_kv(doc, s, "version", l.version);
        if (info->entry_name) mf_kv(doc, s, "entry script", info->entry_name);
        mf_kvf(doc, s, "modules", "%u (%u-byte records, %u-byte offsets)", info->modules, info->record_size,
               info->offsets_size);
        bool bytecode = false;
        for (u32 k = 0; k < l.count && !bytecode; ++k) bytecode = l.entries[k].label && strstr(l.entries[k].label, "bytecode");
        if (bytecode) mf_kv(doc, s, "bytecode", "compiled, not decoded");
        const u32 files = mf_list(doc, s, "file list");
        for (u32 k = 0; k < l.count && k < 4096; ++k) mf_item(doc, files, l.entries[k].path);
        node_manifest_package_json(&l, doc, s, src->arena);
        any = true;
    }
    return any;
}

const CtFormatDesc s_ct_bun = { CT_BUN, "Bun", CTW_SECTION | CTW_TRAILER, false, nullptr, bun_probe, bun_list, nullptr };
const MfManifestProvider s_mf_bun = { "Bun", 150, bun_manifest };

}   // namespace

CT_REGISTER(s_ct_bun);
MF_MANIFEST_REGISTER(s_mf_bun);
