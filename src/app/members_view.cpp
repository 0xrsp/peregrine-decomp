// Members panel (docs/MANAGED.md §2.2, §2.7): every container of the current file as one tree — zip / UEFI / option ROM /
// ar / fat members, payloads of native programs (installers, wrappers, a zip in the overlay) and, expanded on demand,
// the members of members ("a.xapk!base.apk!classes.dex", fmt/ct.h). Folders are made from the '/'-separated paths
// (or the lists' parent links). Double-click / Enter opens a member as a program in a new tab; Extract writes one
// member (or a whole container) through the `extract` command row, which sanitizes every path.
#include "app/mg_ui.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/arena.h"
#include "core/file.h"
#include "core/vec.h"
#include "fmt/ct.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <stdio.h>
#include <string.h>

namespace {
enum MgNodeKind : u8 {
    MN_LIST,                    // one container of a level with several (payloads of a native program)
    MN_DIR,                     // folder (from the paths, or a CE_DIR entry)
    MN_ENTRY,                   // a member
    MN_NOTE,                    // "no members" / an error under a container that was expanded
};

struct MgNode {
    u32 parent, first_child, last_child, next;     // NONE-terminated
    u32 level;                  // MgLevel the node belongs to
    u32 list, entry;            // list of the level, entry in it (CE_NONE: made-up folder / header / note)
    u32 sub;                    // nested level once a container member was expanded, NONE
    u32 count;                  // members below a folder / list header
    const char* name;           // label (arena)
    u8 kind;                    // MgNodeKind
    bool open;
    bool tried;                 // the nested level was listed (sub may still be NONE: nothing inside)
};

struct MgLevel {
    const char* prefix;         // member path of this container ("" = the file itself)
    ContainerList* lists; u32 list_count;
    u32 parent;                 // node it hangs under (NONE: the root level)
};

struct Members {
    u64 key;                    // program the tree was made for (mg_prog_key)
    const Session* ses;
    Arena arena;
    bool arena_ok;
    Vec<MgNode> nodes;
    Vec<MgLevel> levels;
    Vec<u32> roots;
    Vec<u32> rows;              // visible nodes, in order
    Vec<u8> depth;              // their indentation
    bool rows_dirty;
    u32 sel;                    // selected node, NONE
    bool revealed;              // the tab's own member was revealed once
    ImGuiTextFilter filter;
    char shown_filter[256];
    bool filter_focus;
    char pending[2048];         // member path waiting for a file dialog ("" = the file)
    u8 pending_kind;            // FD_EXTRACT_* it was asked for (0 = none)
    char root_err[200];
};
}  // namespace
static Members s_m;


static const char* leaf_of(const char* path) {
    const char* slash = nullptr;
    for (const char* p = path; *p; ++p)
        if (p[0] == '/' && p[1]) slash = p;
    return slash ? slash + 1 : path;
}

static const ContainerEntry* node_entry(const MgNode& n) {
    if (n.entry == CE_NONE || n.level >= s_m.levels.count) return nullptr;
    const MgLevel& lv = s_m.levels.data[n.level];
    return n.list < lv.list_count && n.entry < lv.lists[n.list].count ? &lv.lists[n.list].entries[n.entry] : nullptr;
}

// Member path of an entry node ("" when it has none: folders made from paths, headers, notes).
static const char* member_path(u32 id, char* buf, u32 cap) {
    buf[0] = 0;
    if (id >= s_m.nodes.count) return buf;
    const MgNode& n = s_m.nodes.data[id];
    const ContainerEntry* e = node_entry(n);
    if (!e) return buf;
    const char* prefix = s_m.levels.data[n.level].prefix;
    char idx[16];
    const char* p = e->path && e->path[0] ? e->path : (snprintf(idx, sizeof(idx), "#%u", n.entry), idx);
    snprintf(buf, cap, "%s%s%s", prefix, prefix[0] ? "!" : "", p);
    return buf;
}

static bool expandable(const MgNode& n) {
    if (n.kind == MN_LIST || n.kind == MN_DIR) return n.first_child != NONE;
    if (n.kind != MN_ENTRY) return false;
    if (n.tried) return n.first_child != NONE;
    const ContainerEntry* e = node_entry(n);
    if (!e || (e->flags & (CE_ENCRYPTED | CE_UNSUPPORTED))) return false;
    u32 depth = 0;
    for (const char* p = s_m.levels.data[n.level].prefix; *p; ++p) depth += *p == '!';
    if (s_m.levels.data[n.level].prefix[0]) ++depth;
    return depth + 1 < CT_MAX_DEPTH && (e->flags & (CE_CONTAINER | CE_IMAGE));
}

static u32 add_node(u8 kind, u32 level, u32 list, u32 entry, u32 parent, const char* name) {
    MgNode* n = vec_push(&s_m.nodes);
    if (!n) return NONE;
    n->parent = parent;
    n->first_child = n->last_child = n->next = NONE;
    n->level = level;
    n->list = list;
    n->entry = entry;
    n->sub = NONE;
    n->kind = kind;
    n->name = name;
    const u32 id = s_m.nodes.count - 1;
    if (parent == NONE) {
        vec_push(&s_m.roots, id);
    } else {
        MgNode& p = s_m.nodes.data[parent];
        if (p.last_child == NONE) p.first_child = id;
        else s_m.nodes.data[p.last_child].next = id;
        p.last_child = id;
    }
    return id;
}

// ---- tree of one list -------------------------------------------------------------------------------
// Folders come from the parent links when the list has them (UEFI), else from the '/'-separated paths (zip and most
// wrappers have no directory entries). A small open-addressing map (parent node, name) -> folder node.

namespace {
struct DirMap {
    Vec<u32> slots;             // node ids, NONE = empty
    u32 used;
};
}  // namespace

static u64 name_hash(u32 parent, const char* s, u32 len) {
    u64 h = 1469598103934665603ull ^ ((u64)parent * 0x9E3779B97F4A7C15ull);
    for (u32 i = 0; i < len; ++i) h = (h ^ (u8)s[i]) * 1099511628211ull;
    return h;
}

static bool dir_map_grow(DirMap* m) {
    const u32 cap = m->slots.count ? m->slots.count * 2 : 256;
    Vec<u32> old = m->slots;
    m->slots = {};
    if (!vec_reserve(&m->slots, cap)) { m->slots = old; return false; }
    m->slots.count = cap;
    memset(m->slots.data, 0xFF, cap * sizeof(u32));
    for (u32 i = 0; i < old.count; ++i) {
        const u32 id = old.data[i];
        if (id == NONE) continue;
        const MgNode& n = s_m.nodes.data[id];
        u64 h = name_hash(n.parent, n.name, (u32)strlen(n.name));
        while (m->slots.data[h & (cap - 1)] != NONE) ++h;
        m->slots.data[h & (cap - 1)] = id;
    }
    vec_free(&old);
    return true;
}

// Folder `name` under `parent` (created when missing). NONE when out of memory.
static u32 dir_get(DirMap* m, u32 level, u32 list, u32 parent, const char* name, u32 len, bool create) {
    if ((m->used + 1) * 2 > m->slots.count && !dir_map_grow(m)) return NONE;
    const u32 mask = m->slots.count - 1;
    for (u64 h = name_hash(parent, name, len);; ++h) {
        const u32 id = m->slots.data[h & mask];
        if (id == NONE) {
            if (!create) return NONE;
            const char* nm = arena_strdup(&s_m.arena, name, len);
            const u32 nid = nm ? add_node(MN_DIR, level, list, CE_NONE, parent, nm) : NONE;
            if (nid == NONE) return NONE;
            m->slots.data[h & mask] = nid;
            ++m->used;
            return nid;
        }
        const MgNode& n = s_m.nodes.data[id];
        if (n.parent == parent && !strncmp(n.name, name, len) && !n.name[len]) return id;
    }
}

static void build_list(u32 level, u32 li, u32 parent) {
    const ContainerList& l = s_m.levels.data[level].lists[li];
    Vec<u32> node_of = {};
    if (!vec_reserve(&node_of, l.count + 1)) return;
    node_of.count = l.count;
    DirMap dirs = {};
    const u32 first_new = s_m.nodes.count;
    for (u32 i = 0; i < l.count; ++i) {
        const ContainerEntry& e = l.entries[i];
        node_of.data[i] = NONE;
        char idx[16];
        const char* path = e.path && e.path[0] ? e.path : (snprintf(idx, sizeof(idx), "#%u", i), idx);
        u32 par = parent;
        const char* leaf = path;
        u32 leaf_len = (u32)strlen(path);
        while (leaf_len > 1 && path[leaf_len - 1] == '/') --leaf_len;      // "dir/" entries
        if (e.parent != CE_NONE && e.parent < i && node_of.data[e.parent] != NONE) {
            par = node_of.data[e.parent];
            const char* lf = leaf_of(path);
            leaf_len -= (u32)(lf - path);
            leaf = lf;
        } else {
            u32 start = 0;
            for (u32 k = 0; k < leaf_len; ++k) {
                if (path[k] != '/') continue;
                if (k > start) {
                    const u32 d = dir_get(&dirs, level, li, par, path + start, k - start, true);
                    if (d != NONE) par = d;
                }
                start = k + 1;
            }
            leaf = path + start;
            leaf_len -= start;
        }
        if (!leaf_len) { leaf = path; leaf_len = (u32)strlen(path); }
        if (e.flags & CE_DIR) {         // an explicit folder entry: merge with the folder made from paths
            const u32 d = dir_get(&dirs, level, li, par, leaf, leaf_len, true);
            if (d != NONE) {
                if (s_m.nodes.data[d].entry == CE_NONE) s_m.nodes.data[d].entry = i;
                node_of.data[i] = d;
            }
            continue;
        }
        const char* nm = arena_strdup(&s_m.arena, leaf, leaf_len);
        node_of.data[i] = nm ? add_node(MN_ENTRY, level, li, i, par, nm) : NONE;
    }
    // Member counts of folders (made-up folders, folder entries with children).
    for (u32 id = first_new; id < s_m.nodes.count; ++id) {
        if (s_m.nodes.data[id].kind != MN_ENTRY) continue;
        for (u32 p = s_m.nodes.data[id].parent, guard = 0; p != NONE && p >= first_new && guard < 4096; p = s_m.nodes.data[p].parent, ++guard)
            ++s_m.nodes.data[p].count;
    }
    vec_free(&node_of);
    vec_free(&dirs.slots);
}

// Adds a level (lists copied into the arena) under `parent` and builds its nodes. Returns the level id.
static u32 add_level(const char* prefix, const ContainerList* lists, u32 count, u32 parent) {
    MgLevel* lv = vec_push(&s_m.levels);
    if (!lv) return NONE;
    const u32 id = s_m.levels.count - 1;
    lv->prefix = arena_strdup(&s_m.arena, prefix, strlen(prefix));
    if (!lv->prefix) lv->prefix = "";
    lv->lists = count ? arena_push_array<ContainerList>(&s_m.arena, count) : nullptr;
    lv->list_count = lv->lists ? count : 0;
    lv->parent = parent;
    for (u32 i = 0; i < lv->list_count; ++i) lv->lists[i] = lists[i];
    const u32 n = lv->list_count;
    for (u32 i = 0; i < n; ++i) {
        u32 under = parent;
        if (n > 1) {                    // several containers at this level: one header each
            char what[256];
            ct_describe(&s_m.levels.data[id].lists[i], what, sizeof(what));
            const char* nm = arena_strdup(&s_m.arena, what, strlen(what));
            under = add_node(MN_LIST, id, i, CE_NONE, parent, nm ? nm : "?");
            if (under == NONE) break;
            s_m.nodes.data[under].open = true;
            s_m.nodes.data[under].count = s_m.levels.data[id].lists[i].count;
        }
        build_list(id, i, under);
    }
    return id;
}

// Lists the member behind an entry node (a nested container or the payloads of a member program).
static void expand_entry(u32 id, const u8* file, u64 size) {
    MgNode* n = &s_m.nodes.data[id];
    if (n->kind != MN_ENTRY || n->tried) return;
    n->tried = true;
    char path[2048];
    member_path(id, path, sizeof(path));
    ContainerList lists[8];
    char err[256] = {};
    const u32 c = path[0] ? ct_lists_at(file, size, path, &s_m.arena, lists, ARRAY_COUNT(lists), err, sizeof(err)) : 0;
    if (!c) {
        const ContainerEntry* e = node_entry(s_m.nodes.data[id]);
        if (e && (e->flags & CE_CONTAINER)) {      // claimed to be a container: say why it isn't listed
            char note[320];
            snprintf(note, sizeof(note), "(no members: %s)", err[0] ? err : "not a known container");
            const char* nm = arena_strdup(&s_m.arena, note, strlen(note));
            add_node(MN_NOTE, s_m.nodes.data[id].level, 0, CE_NONE, id, nm ? nm : "(no members)");
        } else {
            ui_status("No members inside %s", path);
            s_m.nodes.data[id].open = false;
        }
        s_m.rows_dirty = true;
        return;
    }
    const u32 lv = add_level(path, lists, c, id);
    s_m.nodes.data[id].sub = lv;
    s_m.rows_dirty = true;
}

static void set_open(u32 id, bool open, const Session* s) {
    if (id >= s_m.nodes.count) return;
    MgNode& n = s_m.nodes.data[id];
    if (open && n.kind == MN_ENTRY && !n.tried) {
        n.open = true;
        expand_entry(id, s->prog.file.data, s->prog.file.size);
    } else {
        n.open = open && expandable(n);
    }
    s_m.rows_dirty = true;
}

static void reset() {
    if (s_m.arena_ok) arena_reset(&s_m.arena);
    else s_m.arena_ok = arena_init(&s_m.arena, 1ull << 36);
    s_m.nodes.count = s_m.levels.count = s_m.roots.count = s_m.rows.count = s_m.depth.count = 0;
    s_m.sel = NONE;
    s_m.rows_dirty = true;
    s_m.revealed = false;
    s_m.root_err[0] = 0;
}

static void refresh(const Session* s) {
    const u64 key = mg_prog_key(s);
    if (key == s_m.key && s == s_m.ses) return;
    s_m.key = key;
    s_m.ses = s;
    reset();
    if (!s_m.arena_ok) return;
    ContainerList lists[8];
    u32 n = 0;
    if (!s->member[0] && s->prog.payload_count) {      // listed at open: no second pass over the file
        n = s->prog.payload_count < ARRAY_COUNT(lists) ? s->prog.payload_count : ARRAY_COUNT(lists);
        for (u32 i = 0; i < n; ++i) lists[i] = s->prog.payloads[i];
    } else {
        n = ct_lists_of(s->prog.file.data, s->prog.file.size, &s_m.arena, lists, ARRAY_COUNT(lists));
    }
    add_level("", lists, n, NONE);
}

// ---- reveal / rows ----------------------------------------------------------------------------------

static void open_ancestors(u32 id) {
    for (u32 p = s_m.nodes.data[id].parent, guard = 0; p != NONE && guard < 4096; p = s_m.nodes.data[p].parent, ++guard)
        s_m.nodes.data[p].open = true;
    s_m.rows_dirty = true;
}

static bool reveal(const Session* s, const char* want) {
    if (!want || !want[0]) return false;
    u32 level = 0;
    char path[2048];
    for (u32 guard = 0; guard < CT_MAX_DEPTH + 1 && level < s_m.levels.count; ++guard) {
        u32 best = NONE;
        size_t best_len = 0;
        for (u32 id = 0; id < s_m.nodes.count; ++id) {
            const MgNode& n = s_m.nodes.data[id];
            if (n.level != level || n.kind != MN_ENTRY) continue;
            member_path(id, path, sizeof(path));
            const size_t len = strlen(path);
            if (!strcmp(path, want)) {
                s_m.sel = id;
                open_ancestors(id);
                return true;
            }
            if (len > best_len && !strncmp(path, want, len) && want[len] == '!') { best = id; best_len = len; }
        }
        if (best == NONE) return false;
        set_open(best, true, s);
        open_ancestors(best);
        if (s_m.nodes.data[best].sub == NONE) return false;
        level = s_m.nodes.data[best].sub;
    }
    return false;
}

static void rebuild_rows() {
    s_m.rows.count = s_m.depth.count = 0;
    if (s_m.filter.IsActive()) {        // filtering: every matching member, flat, by its full path
        char path[2048];
        for (u32 id = 0; id < s_m.nodes.count; ++id) {
            if (s_m.nodes.data[id].kind != MN_ENTRY) continue;
            if (!s_m.filter.PassFilter(member_path(id, path, sizeof(path)))) continue;
            vec_push(&s_m.rows, id);
            vec_push(&s_m.depth, (u8)0);
        }
    } else {
        Vec<u32> stack = {};
        Vec<u8> sdepth = {};
        for (u32 i = s_m.roots.count; i-- > 0;) { vec_push(&stack, s_m.roots.data[i]); vec_push(&sdepth, (u8)0); }
        while (stack.count) {
            const u32 id = stack.data[--stack.count];
            const u8 d = sdepth.data[--sdepth.count];
            vec_push(&s_m.rows, id);
            vec_push(&s_m.depth, d);
            const MgNode& n = s_m.nodes.data[id];
            if (!n.open) continue;
            u32 kids = 0;
            for (u32 c = n.first_child; c != NONE; c = s_m.nodes.data[c].next) ++kids;
            const u32 base = stack.count;
            if (!vec_reserve(&stack, base + kids) || !vec_reserve(&sdepth, base + kids)) break;
            stack.count = sdepth.count = base + kids;
            u32 k = base + kids;
            for (u32 c = n.first_child; c != NONE; c = s_m.nodes.data[c].next) {      // reversed: popped in order
                --k;
                stack.data[k] = c;
                sdepth.data[k] = d < 250 ? (u8)(d + 1) : d;
            }
        }
        vec_free(&stack);
        vec_free(&sdepth);
    }
    strncpy_s(s_m.shown_filter, s_m.filter.InputBuf, _TRUNCATE);
    s_m.rows_dirty = false;
    Doc* doc = ui_doc();
    if (doc) {
        ListNav* l = &doc->lists[PANEL_MEMBERS];
        l->count = s_m.rows.count;
        for (u32 r = 0; r < s_m.rows.count; ++r)
            if (s_m.rows.data[r] == s_m.sel) { l->sel = r; break; }
        if (l->sel >= l->count) l->sel = l->count ? l->count - 1 : 0;
    }
}

// ---- actions ----------------------------------------------------------------------------------------

static void open_member(const Session* s, const char* member) {
    wchar_t w[1024];
    wide_from_utf8(w, 1024, s->prog.path);
    LoadOptions o = {};
    o.member = member;
    ui_open_as(w, &o);
}

// What a dialog of `kind` extracts for node `id`: the member, or (extract all) the container the node belongs to
// (an expanded container: its own members).
static void set_pending(u8 kind, u32 id) {
    s_m.pending[0] = 0;
    s_m.pending_kind = kind;
    if (id >= s_m.nodes.count) return;
    const MgNode& n = s_m.nodes.data[id];
    if (kind == FD_EXTRACT_MEMBER || (n.kind == MN_ENTRY && n.sub != NONE)) member_path(id, s_m.pending, sizeof(s_m.pending));
    else strncpy_s(s_m.pending, s_m.levels.data[n.level].prefix, _TRUNCATE);
}

static void request_extract(u32 id) {
    set_pending(FD_EXTRACT_MEMBER, id);
    if (s_m.pending[0]) ui_request_file_dialog(FD_EXTRACT_MEMBER);
}

static void request_extract_all(u32 id) {
    set_pending(FD_EXTRACT_ALL, id);
    ui_request_file_dialog(FD_EXTRACT_ALL);
}

void mg_members_dialog_initial(u8 kind, wchar_t* path, u32 cap) {
    if (kind != FD_EXTRACT_MEMBER || !cap) return;
    const char* leaf = strrchr(s_m.pending, '!');
    leaf = leaf_of(leaf ? leaf + 1 : s_m.pending);
    char safe[512];
    if (ct_sanitize_path(leaf, safe, sizeof(safe))) {
        for (char* p = safe; *p; ++p) if (*p == '/') *p = '_';
        wide_from_utf8(path, cap, safe);
    }
}

void mg_members_file_chosen(u8 kind, const wchar_t* path) {
    Session* s = ui_ses();
    if (!s || !s->loaded) return;
    if (s_m.pending_kind != kind) set_pending(kind, s_m.sel);       // not asked by the panel (dev scripts): the selection
    s_m.pending_kind = 0;
    char out[1100], member[2100], dest[1200];
    utf8_from_wide(dest, sizeof(dest), path);
    snprintf(out, sizeof(out), "--out=%s", dest);
    snprintf(member, sizeof(member), "--member=%s", s_m.pending);
    if (kind == FD_EXTRACT_MEMBER) {
        if (!s_m.pending[0]) return;
        const char* argv[] = { s->prog.path, out, member };
        ui_run_args("extract", 3, argv);
    } else if (kind == FD_EXTRACT_ALL) {
        const char* argv[] = { s->prog.path, "--all", out, member };
        ui_run_args("extract", s_m.pending[0] ? 4 : 3, argv);
    }
}

bool mg_members_reveal(const char* member_path) {
    const Session* s = ui_ses();
    if (!s || !s->loaded) return false;
    refresh(s);
    s_m.filter.Clear();
    const bool ok = reveal(s, member_path);
    if (ok) {
        rebuild_rows();
        if (Doc* d = ui_doc()) d->lists[PANEL_MEMBERS].scroll = true;
    }
    return ok;
}

// A member that is a segment of this tab's bundle image (jar / apk / PYZ opened as one program): its address.
static Rva bundle_segment(u32 id, const Session* s) {
    const Image* img = &s->prog.img;
    if (img->layout != LAYOUT_BUNDLE || s->member[0] || id >= s_m.nodes.count || s_m.nodes.data[id].level != 0) return RVA_NONE;
    const ContainerEntry* e = node_entry(s_m.nodes.data[id]);
    if (!e || !e->path) return RVA_NONE;
    for (u32 i = 0; i < img->seg_count; ++i)
        if (img->segs[i].long_name && !strcmp(img->segs[i].long_name, e->path)) return img->segs[i].rva;
    return RVA_NONE;
}

// Enter / double-click: a member of this bundle image goes to its segment, any other member opens in a new tab.
static void activate(u32 id, const Session* s) {
    if (id >= s_m.nodes.count) return;
    const MgNode& n = s_m.nodes.data[id];
    if (n.kind == MN_ENTRY) {
        char path[2048];
        const Rva seg = bundle_segment(id, s);
        if (seg != RVA_NONE) { ui_navigate(seg); ui_focus_panel(PANEL_LISTING); return; }
        open_member(s, member_path(id, path, sizeof(path)));
    } else if (n.kind != MN_NOTE) {
        set_open(id, !n.open, s);
    }
}

bool mg_members_command(u8 cmd) {
    Doc* d = ui_doc();
    const Session* s = ui_ses();
    if (!d || !s || !s->loaded) return true;
    ListNav* l = &d->lists[PANEL_MEMBERS];
    const u32 id = l->sel < s_m.rows.count ? s_m.rows.data[l->sel] : NONE;
    switch (cmd) {
        case CMD_LEFT:          // collapse, else go to the parent
            if (id == NONE) break;
            if (s_m.nodes.data[id].open && !s_m.filter.IsActive()) set_open(id, false, s);
            else if (s_m.nodes.data[id].parent != NONE) {
                s_m.sel = s_m.nodes.data[id].parent;
                s_m.rows_dirty = true;
                l->scroll = true;
            }
            break;
        case CMD_RIGHT:         // expand, else go to the first child
            if (id == NONE || s_m.filter.IsActive()) break;
            if (!s_m.nodes.data[id].open && expandable(s_m.nodes.data[id])) set_open(id, true, s);
            else if (s_m.nodes.data[id].open && s_m.nodes.data[id].first_child != NONE) {
                s_m.sel = s_m.nodes.data[id].first_child;
                s_m.rows_dirty = true;
                l->scroll = true;
            }
            break;
        case CMD_FIRST: list_command(PANEL_MEMBERS, CMD_HOME); break;
        case CMD_LAST: list_command(PANEL_MEMBERS, CMD_END); break;
        case CMD_FILTER: s_m.filter_focus = true; break;
        case CMD_CLEAR_FILTER: s_m.filter.Clear(); s_m.rows_dirty = true; break;
        default: list_command(PANEL_MEMBERS, cmd); break;
    }
    return true;
}

// ---- drawing ----------------------------------------------------------------------------------------

static const char* kind_text(const MgNode& n, char* buf, u32 cap) {
    const ContainerEntry* e = node_entry(n);
    if (n.kind == MN_LIST) return "container";
    if (n.kind == MN_NOTE) return "";
    if (n.kind == MN_DIR) return "folder";
    if (!e) return "";
    const char* what = (e->flags & CE_CONTAINER) ? "container" : (e->flags & CE_VM) ? "bytecode" : (e->flags & CE_IMAGE) ? "program" : "file";
    snprintf(buf, cap, "%s%s%s", what, (e->flags & CE_ENCRYPTED) ? ", encrypted" : "", (e->flags & CE_UNSUPPORTED) ? ", unsupported" : "");
    return buf;
}

// Right-click menu of a row. True when it asks to open / close the node (done after the table: it may add nodes).
static bool context_menu(u32 id, const Session* s) {
    if (!ImGui::BeginPopupContextItem("##ctx")) return false;
    const MgNode& n = s_m.nodes.data[id];
    char path[2048];
    member_path(id, path, sizeof(path));
    const ContainerEntry* e = node_entry(n);
    const bool file = n.kind == MN_ENTRY && e && !(e->flags & (CE_ENCRYPTED | CE_UNSUPPORTED));
    bool toggle = false;
    const Rva seg = bundle_segment(id, s);
    if (seg != RVA_NONE && ImGui::MenuItem("Show in the listing", "Enter")) { ui_navigate(seg); ui_focus_panel(PANEL_LISTING); }
    if (ImGui::MenuItem("Open in a new tab", seg != RVA_NONE ? nullptr : "Enter", false, file)) open_member(s, path);
    if (ImGui::MenuItem("Open as...", nullptr, false, file)) load_ui_open_member(s->prog.path, path);
    if (expandable(n) && ImGui::MenuItem(n.open ? "Collapse" : "Show members", n.open ? "Left" : "Right")) toggle = true;
    ImGui::Separator();
    if (ImGui::MenuItem("Extract...", nullptr, false, file)) request_extract(id);
    const bool sub = n.kind == MN_ENTRY && n.sub != NONE;
    if (ImGui::MenuItem(sub ? "Extract its members..." : "Extract every member of the container...")) request_extract_all(id);
    ImGui::Separator();
    if (ImGui::MenuItem("Copy member path", "Ctrl+C", false, path[0] != 0)) ui_copy_text(path);
    ImGui::EndPopup();
    return toggle;
}

void members_view_draw() {
    if (!ui_begin_panel(PANEL_MEMBERS)) return;
    Session* s = ui_ses();
    Doc* d = ui_doc();
    if (!s || !s->loaded || !d) { ui_waiting_text(); ImGui::End(); return; }
    refresh(s);
    if (!s_m.revealed) {
        s_m.revealed = true;
        if (s->member[0] && reveal(s, s->member)) d->lists[PANEL_MEMBERS].scroll = true;
    }
    if (!s_m.levels.count || !s_m.levels.data[0].list_count) {
        ImGui::PushTextWrapPos(0.0f);
        ImGui::TextDisabled("%s holds no members (not a container, installer or wrapper this version knows, and no payload "
                            "found in it).", s->prog.path);
        ImGui::PopTextWrapPos();
        ImGui::End();
        return;
    }
    // Header: the root container(s), the tab's own member.
    const MgLevel& root = s_m.levels.data[0];
    if (root.list_count == 1) {
        char what[256];
        ct_describe(&root.lists[0], what, sizeof(what));
        ImGui::Text("%s", what);
        if (root.lists[0].offset) { ImGui::SameLine(); ImGui::TextDisabled("at 0x%llX", (unsigned long long)root.lists[0].offset); }
        if (root.lists[0].warnings[0]) ImGui::TextColored(g_pal.warn, "%s", root.lists[0].warnings);
    } else {
        ImGui::Text("%u containers", root.list_count);
    }
    if (s->member[0]) { ImGui::SameLine(); ImGui::TextDisabled("    this tab: %s", s->member); }

    // Toolbar: filter, open, extract.
    ListNav* l = &d->lists[PANEL_MEMBERS];
    const u32 sel_id = l->sel < s_m.rows.count ? s_m.rows.data[l->sel] : NONE;
    const MgNode* sel = sel_id != NONE ? &s_m.nodes.data[sel_id] : nullptr;
    const ContainerEntry* sel_e = sel ? node_entry(*sel) : nullptr;
    const bool sel_file = sel && sel->kind == MN_ENTRY && sel_e && !(sel_e->flags & (CE_ENCRYPTED | CE_UNSUPPORTED));
    const f32 em = ImGui::GetFontSize();
    ImGui::BeginDisabled(!sel_file);
    if (theme_button("Open")) activate(sel_id, s);
    ImGui::SameLine();
    if (theme_button("Extract...")) request_extract(sel_id);
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (theme_button("Extract all...")) request_extract_all(sel_id);
    ImGui::SameLine();
    if (ImGui::GetContentRegionAvail().x < em * 10.0f) ImGui::NewLine();       // narrow panel: the filter below
    if (s_m.filter_focus) { ImGui::SetKeyboardFocusHere(); s_m.filter_focus = false; }
    ImGui::SetNextItemWidth(-FLT_MIN);
    char keys[64], hint[128];
    snprintf(hint, sizeof(hint), "Filter member paths (%s)    a,b = either    -x = exclude", cmd_keys(CMD_FILTER, keys, sizeof(keys)));
    if (s_m.filter.DrawWithHint("##mfilter", hint)) s_m.rows_dirty = true;
    if (ImGui::IsItemActive() && (ImGui::IsKeyPressed(ImGuiKey_DownArrow) || ImGui::IsKeyPressed(ImGuiKey_Enter))) ImGui::ClearActiveID();
    if (strcmp(s_m.shown_filter, s_m.filter.InputBuf)) s_m.rows_dirty = true;
    if (s_m.rows_dirty) rebuild_rows();

    // Proportional columns: the member names keep most of a narrow panel.
    const ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp |
                               ImGuiTableFlags_Hideable;
    if (ImGui::BeginTable("##members", 4, tf)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Member", ImGuiTableColumnFlags_WidthStretch | ImGuiTableColumnFlags_NoHide, 5.0f);
        ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthStretch, 1.1f);
        ImGui::TableSetupColumn("Packed", ImGuiTableColumnFlags_WidthStretch, 1.1f);
        ImGui::TableSetupColumn("Kind", ImGuiTableColumnFlags_WidthStretch, 1.4f);
        theme_table_headers();
        l->count = s_m.rows.count;
        if (l->sel >= l->count) l->sel = l->count ? l->count - 1 : 0;
        l->page = (u32)(ImGui::GetWindowHeight() / (ImGui::GetTextLineHeight() + ImGui::GetStyle().CellPadding.y * 2.0f));
        l->page = l->page > 2 ? l->page - 2 : 1;
        if (l->moved && l->sel < s_m.rows.count) s_m.sel = s_m.rows.data[l->sel];
        ImGuiListClipper clip;
        clip.Begin((int)s_m.rows.count);
        if (l->scroll && s_m.rows.count) clip.IncludeItemByIndex((int)l->sel);
        const bool filtering = s_m.filter.IsActive();
        u32 toggle = NONE, open = NONE;
        char path[2048], kind[64], label[600];
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const u32 id = s_m.rows.data[r];
                const MgNode& n = s_m.nodes.data[id];
                const ContainerEntry* e = node_entry(n);
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID((int)id);
                const f32 indent = (f32)s_m.depth.data[r] * em * 0.9f;
                if (indent > 0.0f) ImGui::Indent(indent);
                const bool can_open = !filtering && expandable(n);
                ImGuiTreeNodeFlags fl = ImGuiTreeNodeFlags_SpanAllColumns | ImGuiTreeNodeFlags_NoTreePushOnOpen | ImGuiTreeNodeFlags_OpenOnArrow;
                if (!can_open) fl |= ImGuiTreeNodeFlags_Leaf;
                if ((u32)r == l->sel) fl |= ImGuiTreeNodeFlags_Selected;
                if (n.kind != MN_ENTRY) fl |= ImGuiTreeNodeFlags_OpenOnDoubleClick;
                const char* name = filtering ? member_path(id, path, sizeof(path)) : n.name;
                if (n.kind == MN_DIR || n.kind == MN_LIST) snprintf(label, sizeof(label), "%s  (%u)", name, n.count);
                else snprintf(label, sizeof(label), "%s", name);
                ImGui::SetNextItemOpen(can_open && n.open, ImGuiCond_Always);
                if (n.kind == MN_NOTE) ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
                const bool now_open = ImGui::TreeNodeEx("##n", fl, "%s", label);
                if (n.kind == MN_NOTE) ImGui::PopStyleColor();
                if (can_open && now_open != n.open) toggle = id;
                if (ImGui::IsItemClicked(ImGuiMouseButton_Left) || ImGui::IsItemClicked(ImGuiMouseButton_Right)) {
                    l->sel = (u32)r;
                    s_m.sel = id;
                }
                if (n.kind == MN_ENTRY && ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) open = id;
                if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal) && n.kind == MN_ENTRY) {
                    member_path(id, path, sizeof(path));
                    if (e && e->label) ImGui::SetTooltip("%s\n%s", path, e->label);
                    else ImGui::SetTooltip("%s", path);
                }
                if (context_menu(id, s)) toggle = id;
                if (indent > 0.0f) ImGui::Unindent(indent);
                if ((u32)r == l->sel) {
                    if (l->scroll) { ImGui::ScrollToItem(ImGuiScrollFlags_KeepVisibleEdgeY); l->scroll = false; }
                    if (l->activate) { l->activate = false; if (n.kind == MN_ENTRY) open = id; else toggle = id; }
                    if (l->copy) {
                        l->copy = false;
                        member_path(id, path, sizeof(path));
                        ui_copy_text(path[0] ? path : n.name);
                    }
                }
                ImGui::PopID();
                ImGui::TableNextColumn();
                if (e && !(n.kind == MN_DIR && !e->size)) ImGui::TextDisabled("%llu", (unsigned long long)e->size);
                ImGui::TableNextColumn();
                if (e && e->packed && e->packed != e->size) ImGui::TextDisabled("%llu", (unsigned long long)e->packed);
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s", kind_text(n, kind, sizeof(kind)));
            }
        }
        l->moved = l->activate = l->copy = false;
        l->scroll = false;
        ImGui::EndTable();
        if (toggle != NONE) set_open(toggle, !s_m.nodes.data[toggle].open, s);
        if (open != NONE) activate(open, s);
    }
    ImGui::End();
}

// ---- dev state --------------------------------------------------------------------------------------

const char* mg_members_state(char* buf, u32 cap) {
    char path[1024] = {};
    if (s_m.sel != NONE && s_m.sel < s_m.nodes.count) {
        member_path(s_m.sel, path, sizeof(path));
        if (!path[0]) snprintf(path, sizeof(path), "[%s]", s_m.nodes.data[s_m.sel].name);
    }
    snprintf(buf, cap, "members: rows=%u nodes=%u levels=%u sel=\"%s\" filter=\"%s\" pending=\"%s\"", s_m.rows.count, s_m.nodes.count,
             s_m.levels.count, path, s_m.filter.InputBuf, s_m.pending);
    return buf;
}
