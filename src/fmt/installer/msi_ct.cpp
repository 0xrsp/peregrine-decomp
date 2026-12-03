// CT_CFB container row: compound files (MSI / MSM / MSP / MST, any CFB) as members (docs/MANAGED.md §3.11):
//   <stream>                 root streams by decoded name (Binary.CaDll, cab1.cab, SummaryInformation); PE custom-action
//                            DLLs / EXEs are CE_IMAGE, embedded cabinets CE_CONTAINER ("x.msi!cab1.cab!AppExe")
//   <storage>                nested storages (embedded transforms / sub-installs) as standalone compound files
//                            ("x.msp!RTM.1" is a transform; "x.msi!1031!tables/Property")
//   files/<dir>/<name>       files the package installs, at their install path (label = File key), extracted from the
//                            embedded cabinet that holds them (Media table '#name', MergeModule.CABinet for MSMs);
//                            files in external cabinets or a source tree are listed as unsupported
//   tables/<name>            raw table streams
#include "fmt/installer/msi.h"
#include "fmt/installer/cab.h"
#include "fmt/installer/installer_util.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 STATE_MAGIC = 0x4D534943;        // MsiCtState tag
constexpr u32 MAX_CABS = 64;

enum MsiCtEntryKind : u8 { MCE_STREAM, MCE_STORAGE, MCE_TABLE, MCE_FILE };

struct MsiCtCab {
    u32 stream;                 // CFB entry
    ContainerList list;
    u32* by_name;               // entry indices sorted by path (File keys), for extracting many files
    bool tried, ok;
};

struct MsiCtState {             // ContainerList.user
    u32 magic;
    Arena* list_arena;          // owning arena of ContainerList (cache cabinets only when extract uses same arena)
    MsiDb db;
    u8* kinds;                  // per container entry
    u32* refs;                  // CFB entry (streams / tables) or File row
    MsiCtCab cabs[MAX_CABS];
    u32 cab_count;
    bool compressed;            // summary WordCount bit 1: files are compressed unless File.Attributes says otherwise
};

thread_local const ContainerList* t_sort_list;
int path_cmp(const void* a, const void* b) {
    return _stricmp(t_sort_list->entries[*(const u32*)a].path, t_sort_list->entries[*(const u32*)b].path);
}

MsiCtState* state_of(const ContainerList* l) {
    return l && l->user && ((MsiCtState*)l->user)->magic == STATE_MAGIC ? (MsiCtState*)l->user : nullptr;
}

// Cabinet name for a File row: "#cab1.cab" (embedded) / "cab1.cab" (external); null when the file is uncompressed
// (source tree). Merge modules keep every file in the MergeModule.CABinet stream.
const char* cabinet_of(const MsiDb* db, u32 row, bool compressed_default) {
    const MsiTable* f = msi_table(db, "File");
    i32 attrs = 0, seq = 0;
    const i32 ca = msi_col(f, "Attributes"), cs = msi_col(f, "Sequence");
    if (ca >= 0) msi_int(db, f, row, (u32)ca, &attrs);
    if (cs >= 0) msi_int(db, f, row, (u32)cs, &seq);
    const bool compressed = (attrs & 0x4000) ? true : (attrs & 0x2000) ? false : compressed_default;
    if (db->kind == MSIK_MERGE_MODULE && !msi_table(db, "Media")) return "#MergeModule.CABinet";
    if (!compressed) return nullptr;
    const MsiTable* m = msi_table(db, "Media");
    const i32 ml = msi_col(m, "LastSequence"), mc = msi_col(m, "Cabinet");
    if (!m || ml < 0 || mc < 0) return nullptr;
    i32 best = 0x7FFFFFFF;
    const char* cab = nullptr;
    for (u32 r = 0; r < m->rows; ++r) {
        i32 last = 0;
        if (!msi_int(db, m, r, (u32)ml, &last) || last < seq || last >= best) continue;
        best = last;
        cab = msi_str(db, m, r, (u32)mc);
    }
    return cab;
}

bool compressed_by_default(const MsiDb* db, Arena* arena) {
    MsiSummary s;
    if (!msi_summary(db, arena, &s)) return true;
    const MsiSummaryProp* p = msi_summary_get(&s, 15);       // WordCount: bit 1 = compressed
    return !p || (p->num & 2) != 0;
}

const MsiCtCab* cab_of(MsiCtState* s, Arena* arena, const char* cabinet, MsiCtCab* scratch, char* err, u32 err_cap) {
    if (!cabinet || cabinet[0] != '#') {
        snprintf(err, err_cap, cabinet ? "in the external cabinet %s" : "not compressed (source tree next to the package)",
                 cabinet);
        return nullptr;
    }
    const u32 stream = msi_find_stream(&s->db, cabinet + 1);
    if (stream == CFB_NONE) { snprintf(err, err_cap, "embedded cabinet %s missing", cabinet + 1); return nullptr; }
    MsiCtCab* c = nullptr;
    for (u32 i = 0; i < s->cab_count && !c; ++i)
        if (s->cabs[i].stream == stream) c = &s->cabs[i];
    const bool can_cache = arena == s->list_arena;
    if (!c) {
        if (can_cache && s->cab_count < MAX_CABS) {
            c = &s->cabs[s->cab_count++];
        } else {
            c = scratch;
        }
        *c = {};
        c->stream = stream;
    }
    if (!c->tried) {
        c->tried = true;
        const u8* d = nullptr;
        u64 n = 0;
        char e2[128];
        if (cfb_stream(&s->db.cfb, stream, arena, ~0ull, &d, &n, nullptr) && cab_list(d, n, arena, &c->list, e2, sizeof(e2))) {
            c->list.kind = CT_CAB;
            c->ok = true;
            c->by_name = arena_push_array<u32>(arena, (u64)c->list.count + 1);
            if (c->by_name) {
                for (u32 i = 0; i < c->list.count; ++i) c->by_name[i] = i;
                t_sort_list = &c->list;
                qsort(c->by_name, c->list.count, sizeof(u32), path_cmp);
                t_sort_list = nullptr;
            }
        }
    }
    if (!c->ok) { snprintf(err, err_cap, "embedded cabinet %s is not readable", cabinet + 1); return nullptr; }
    return c;
}

// "[ProgramFiles64Folder]\App\x.exe" -> "files/ProgramFiles64Folder/App/x.exe"
const char* member_path(const char* install, Arena* arena) {
    char buf[800];
    u32 o = (u32)snprintf(buf, sizeof(buf), "files/");
    for (const char* p = install; *p && o + 1 < sizeof(buf); ++p) {
        if (*p == '[' || *p == ']') continue;
        buf[o++] = *p == '\\' ? '/' : *p;
    }
    buf[o] = 0;
    return arena_strdup(arena, buf, o);
}

}  // namespace

const MsiDb* msi_db_of(const ContainerList* l) {
    const MsiCtState* s = state_of(l);
    return s ? &s->db : nullptr;
}

static bool msi_ct_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    MsiCtState* s = arena_push_array<MsiCtState>(arena, 1);
    if (!s) { snprintf(err, err_cap, "out of memory"); return false; }
    if (!msi_open(d, n, arena, &s->db, err, err_cap)) return false;
    s->magic = STATE_MAGIC;
    s->list_arena = arena;
    const MsiDb& db = s->db;
    const CfbFile& f = db.cfb;
    const MsiTable* ft = msi_table(&db, "File");
    const u32 cap = f.order_count + (ft ? ft->rows : 0) + 1;
    out->entries = arena_push_array<ContainerEntry>(arena, cap);
    s->kinds = arena_push_array<u8>(arena, cap);
    s->refs = arena_push_array<u32>(arena, cap);
    const char** paths = arena_push_array<const char*>(arena, (u64)f.entry_count + 1);
    u64* storage_size = arena_push_array<u64>(arena, (u64)f.entry_count + 1);
    if (!out->entries || !s->kinds || !s->refs || !paths || !storage_size) { snprintf(err, err_cap, "out of memory"); return false; }
    out->src = d;
    out->src_size = n;
    out->user = s;

    // Root storage subtree sizes in one O(N * depth) pass.
    for (u32 k = 0; k < f.order_count; ++k) {
        const u32 ce = f.order[k];
        const CfbEntry& e = f.entries[ce];
        if (e.type != CFB_STREAM || e.depth <= 1) continue;
        u32 up = e.parent;
        for (u32 g = 0; g < CFB_MAX_DEPTH && up < f.entry_count && f.entries[up].parent != 0; ++g)
            up = f.entries[up].parent;
        if (up < f.entry_count && f.entries[up].parent == 0 && f.entries[up].type == CFB_STORAGE) {
            if (storage_size[up] <= ~0ull - e.size) storage_size[up] += e.size;
            else storage_size[up] = ~0ull;
        }
    }

    // Streams and storages (tables after everything else).
    for (u32 pass = 0; pass < 2; ++pass) {
        for (u32 i = 0; i < f.order_count; ++i) {
            const u32 ce = f.order[i];
            const CfbEntry& e = f.entries[ce];
            const bool table = db.is_table[ce] && e.parent == 0;
            if (table != (pass == 1) || e.parent != 0) continue;     // nested entries: open their storage
            char path[600];
            if (table) snprintf(path, sizeof(path), "tables/%s", db.names[ce]);
            else if (e.parent && e.parent < f.entry_count && paths[e.parent]) snprintf(path, sizeof(path), "%s/%s", paths[e.parent], db.names[ce]);
            else snprintf(path, sizeof(path), "%s", db.names[ce]);
            paths[ce] = arena_strdup(arena, path, strlen(path));
            ContainerEntry* x = &out->entries[out->count];
            *x = {};
            x->path = paths[ce];
            x->parent = CE_NONE;
            x->depth = 0;
            if (e.type == CFB_STORAGE) {
                // A storage (embedded transform / database) extracts as a compound file of its own.
                x->flags = CE_CONTAINER;
                x->size = storage_size[ce];
                s->kinds[out->count] = MCE_STORAGE;
            } else {
                x->size = x->packed = e.size;
                if (e.size >= f.mini_cutoff) x->offset = ((u64)e.start + 1) << f.sector_shift;
                const u8* peek = nullptr;
                u64 pn = 0;
                if (!table && cfb_stream(&f, ce, arena, 4096, &peek, &pn, nullptr)) x->flags = inst_classify_bytes(peek, pn);
                s->kinds[out->count] = table ? MCE_TABLE : MCE_STREAM;
            }
            s->refs[out->count] = ce;
            ++out->count;
        }
        // Installed files go between the streams and the raw tables.
        if (pass == 0 && ft && db.kind != MSIK_TRANSFORM) {
            s->compressed = compressed_by_default(&db, arena);
            const bool comp = s->compressed;
            const i32 ck = 0, cs = msi_col(ft, "FileSize");
            for (u32 r = 0; r < ft->rows; ++r) {
                char ip[800];
                msi_file_path(&db, r, ip, sizeof(ip));
                ContainerEntry* x = &out->entries[out->count];
                *x = {};
                x->path = member_path(ip, arena);
                x->label = msi_str(&db, ft, r, (u32)ck);
                x->parent = CE_NONE;
                i32 size = 0;
                if (cs >= 0 && msi_int(&db, ft, r, (u32)cs, &size) && size > 0) x->size = (u64)size;
                x->flags = inst_classify_name(x->path);
                const char* cab = cabinet_of(&db, r, comp);
                if (!cab || cab[0] != '#') x->flags |= CE_UNSUPPORTED;
                s->kinds[out->count] = MCE_FILE;
                s->refs[out->count] = r;
                ++out->count;
            }
        }
    }

    // Version: kind + platform from the summary template ("x64;1033").
    MsiSummary sum;
    const char* platform = nullptr;
    char plat[40] = {};
    if (msi_summary(&db, arena, &sum)) {
        const MsiSummaryProp* t = msi_summary_get(&sum, 7);
        if (t && t->str && db.kind != MSIK_PATCH && db.kind != MSIK_TRANSFORM) {
            snprintf(plat, sizeof(plat), "%s", t->str);
            if (char* semi = strchr(plat, ';')) *semi = 0;
            platform = plat[0] ? plat : "Intel";
        }
    }
    if (db.kind != MSIK_UNKNOWN)
        snprintf(out->version, sizeof(out->version), "%s%s%s%s", msi_kind_name(db.kind), platform ? " (" : "",
                 platform ? platform : "", platform ? ")" : "");
    char w[256] = {};
    if (f.warnings[0]) inst_warn(w, sizeof(w), "%s", f.warnings);
    if (db.warnings[0]) inst_warn(w, sizeof(w), "%s", db.warnings);
    snprintf(out->warnings, sizeof(out->warnings), "%s", w);
    return true;
}

static bool msi_ct_extract(const ContainerList* list, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size,
                           char* err, u32 err_cap) {
    *out = nullptr;
    *out_size = 0;
    MsiCtState* s = state_of(list);
    if (!s || index >= list->count) { snprintf(err, err_cap, "no such entry"); return false; }
    s->db.cfb.data = list->src;                 // the list may have been moved
    const u8 kind = s->kinds[index];
    const u32 ref = s->refs[index];
    if (kind == MCE_STORAGE) {
        *out = cfb_build_storage(&s->db.cfb, ref, arena, cap, out_size);
        if (!*out) { snprintf(err, err_cap, "%s: storage too large or unreadable", list->entries[index].path); return false; }
        return true;
    }
    if (kind == MCE_STREAM || kind == MCE_TABLE) {
        bool trunc = false;
        if (!cfb_stream(&s->db.cfb, ref, arena, cap, out, out_size, &trunc)) { snprintf(err, err_cap, "out of memory"); return false; }
        return true;
    }
    // An installed file: find its cabinet, then the cabinet member named by the File key.
    const MsiDb* db = &s->db;
    const char* key = list->entries[index].label;
    const char* cab = cabinet_of(db, ref, s->compressed);
    char why[200];
    MsiCtCab scratch = {};
    const MsiCtCab* cc = cab_of(s, arena, cab, &scratch, why, sizeof(why));
    if (!cc) { snprintf(err, err_cap, "%s: %s", list->entries[index].path, why); return false; }
    const ContainerList* cl = &cc->list;
    u32 lo = 0, hi = cc->by_name && key ? cl->count : 0;
    while (lo < hi) {                       // binary search by File key (case-insensitive)
        const u32 mid = lo + (hi - lo) / 2;
        const int c = _stricmp(cl->entries[cc->by_name[mid]].path, key);
        if (!c) return cab_extract(cl, cc->by_name[mid], arena, cap, out, out_size, err, err_cap);
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    snprintf(err, err_cap, "%s: '%s' is not in cabinet %s", list->entries[index].path, key ? key : "?", cab + 1);
    return false;
}

static const CtFormatDesc s_ct_cfb = { CT_CFB, "compound file", CTW_FILE, false, cfb_detect, nullptr, msi_ct_list,
                                       msi_ct_extract };
CT_REGISTER(s_ct_cfb);
