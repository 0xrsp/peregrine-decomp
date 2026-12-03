// Symbol tree: functions, classes (C++ names grouped by their class, demangled), library functions named by
// signatures (FN_SIG, grouped by library, also colored in the other categories), imports by DLL, exports and user
// labels, with one filter. Rebuilt when the analysis or the database changes; flat categories are clipped, so large
// binaries stay cheap per frame.
#include "analysis/dynimport.h"
#include "app/decomp_pool.h"
#include "app/listing.h"
#include "app/mg_ui.h"
#include "app/theme.h"
#include "app/ui.h"
#include "demangle/demangle.h"
#include "imgui.h"
#include "sig/sig.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
enum SymCat : u8 { SC_FUNCTIONS, SC_CLASSES, SC_LIBRARY, SC_IMPORTS, SC_EXPORTS, SC_LABELS, SC_COUNT };
}  // namespace
static const char* const CAT_NAMES[SC_COUNT] = { "Functions", "Classes", "Library (signatures)", "Imports", "Exports", "Labels" };

namespace {
struct SymItem {
    Rva rva;
    u32 name;               // pool offset (display name)
    u32 group;              // pool offset of the group (class / DLL / library), 0 = none
    bool lib;               // a function named by a library signature (FN_SIG)
};
}  // namespace

namespace {
struct SymTree {
    u32 key;                // generation * K + db version
    const void* ses;
    Vec<char> pool;
    Vec<SymItem> items[SC_COUNT];   // grouped categories sorted by (group, name)
    Vec<u32> shown[SC_COUNT];       // filtered indices
    char filter[128];
    char shown_filter[128];
    bool shown_valid;
};
}  // namespace
static SymTree s_t;

static u32 add_str(const char* s, u32 len) {
    const u32 off = s_t.pool.count;
    for (u32 i = 0; i < len; ++i) vec_push(&s_t.pool, s[i]);
    vec_push(&s_t.pool, '\0');
    return off;
}
static u32 add_str(const char* s) { return add_str(s, (u32)strlen(s)); }
static const char* str_at(u32 off) { return s_t.pool.data + off; }

static int cmp_grouped(const void* x, const void* y) {
    const SymItem* a = (const SymItem*)x;
    const SymItem* b = (const SymItem*)y;
    const int g = _stricmp(str_at(a->group), str_at(b->group));
    return g ? g : _stricmp(str_at(a->name), str_at(b->name));
}

// Display name: demangled (qualified name only) when it is a mangled C++ / Rust name.
static const char* pretty(const char* name, char* buf, u32 cap) {
    if (demangle_kind(name) != DEM_NONE && demangle(name, buf, cap, DEM_NAME_ONLY | DEM_TRUNCATE) && buf[0]) return buf;
    return name;
}

// The signature match at a function start (sig_hits are sorted by rva), or null.
static const SigHit* sig_hit_at(const Analysis* a, Rva rva) {
    u32 lo = 0, hi = a->sig_hit_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->sig_hits[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->sig_hit_count && a->sig_hits[lo].rva == rva ? &a->sig_hits[lo] : nullptr;
}

static void rebuild(const Session* s) {
    s_t.pool.count = 0;
    vec_push(&s_t.pool, '\0');          // offset 0 = ""
    for (u32 c = 0; c < SC_COUNT; ++c) s_t.items[c].count = 0;
    const Analysis* a = s->an;
    const Image* img = &s->prog.img;
    char name[256], dem[512];
    for (u32 f = 0; f < a->func_count; ++f) {
        const char* raw = db_func_name(&s->db, a, f, name, sizeof(name));
        const char* n = pretty(raw, dem, sizeof(dem));
        const bool lib = (a->funcs[f].flags & FN_SIG) != 0;
        const u32 name_off = add_str(n);
        vec_push(&s_t.items[SC_FUNCTIONS], SymItem{ a->funcs[f].start, name_off, 0, lib });
        if (lib) {
            const SigHit* h = sig_hit_at(a, a->funcs[f].start);
            u32 len;
            const char* lib = sig_lib_name(h ? h->lib : nullptr, &len);
            vec_push(&s_t.items[SC_LIBRARY], SymItem{ a->funcs[f].start, name_off, add_str(lib, len), true });
        }
        // Class::method (outside template arguments): grouped under the class.
        int depth = 0;
        const char* last = nullptr;
        for (const char* p = n; *p; ++p) {
            if (*p == '<') ++depth;
            else if (*p == '>') --depth;
            else if (depth == 0 && p[0] == ':' && p[1] == ':') last = p;
        }
        if (last && last > n) {
            const u32 cls = add_str(n, (u32)(last - n));
            vec_push(&s_t.items[SC_CLASSES], SymItem{ a->funcs[f].start, add_str(last + 2), cls, lib });
        }
    }
    // RTTI vtables (primary and secondary) and RTTI-only classes (e.g. abstract bases / exception types).
    for (u32 vi = 0; vi < a->rtti.vtable_count; ++vi) {
        const Vtable& v = a->rtti.vtables[vi];
        if (v.cls == NONE || v.cls >= a->rtti.class_count) continue;
        const RttiClass& k = a->rtti.classes[v.cls];
        const char* cname = k.display && k.display[0] ? k.display : k.name;
        if (!cname || !cname[0]) continue;
        char vlabel[96];
        if (v.offset) snprintf(vlabel, sizeof(vlabel), "vftable{+0x%X} (%u slots)", v.offset, v.slot_count);
        else snprintf(vlabel, sizeof(vlabel), "vftable (%u slots)", v.slot_count);
        vec_push(&s_t.items[SC_CLASSES], SymItem{ v.rva, add_str(vlabel), add_str(cname), false });
    }
    for (u32 ci = 0; ci < a->rtti.class_count; ++ci) {
        const RttiClass& k = a->rtti.classes[ci];
        const char* cname = k.display && k.display[0] ? k.display : k.name;
        if (!cname || !cname[0]) continue;
        bool has_vt = false;
        for (u32 vi = 0; vi < a->rtti.vtable_count && !has_vt; ++vi) has_vt = a->rtti.vtables[vi].cls == ci;
        if (!has_vt) vec_push(&s_t.items[SC_CLASSES], SymItem{ k.type_desc, add_str("typeinfo"), add_str(cname), false });
    }
    for (u32 i = 0; i < img->import_count; ++i) {
        const Import& im = img->imports[i];
        char ord[32];
        snprintf(ord, sizeof(ord), "#%u", im.ordinal);
        const char* iname = (im.by_ordinal || !im.name) ? ord : import_display_name(&im);
        vec_push(&s_t.items[SC_IMPORTS], SymItem{ im.iat, add_str(iname), add_str(im.dll ? im.dll : "?"), false });
    }
    for (u32 i = 0; i < a->dynimport_count; ++i) {      // GetProcAddress & co.: one group after the DLLs
        const DynImport& di = a->dynimports[i];
        char text[1024];
        if (dynimport_is_function(di))
            vec_push(&s_t.items[SC_IMPORTS], SymItem{ dynimport_addr(di), add_str(dynimport_text(&di, text, sizeof(text))), add_str("(run time)"), false });
    }
    for (u32 i = 0; i < img->export_count; ++i) {
        const Export& e = img->exports[i];
        if (e.rva == RVA_NONE) continue;
        char ord[32];
        snprintf(ord, sizeof(ord), "#%u", e.ordinal);
        vec_push(&s_t.items[SC_EXPORTS], SymItem{ e.rva, add_str(e.name ? export_display_name(&e) : ord), 0, false });
    }
    const Vec<UserRec>& un = s->db.tables[UT_NAME];
    for (u32 i = 0; i < un.count; ++i)
        if (an_func_at(a, un.data[i].rva) == NONE) vec_push(&s_t.items[SC_LABELS], SymItem{ un.data[i].rva, add_str(db_str(&s->db, un.data[i].v0)), 0, false });
    if (s_t.items[SC_CLASSES].count) qsort(s_t.items[SC_CLASSES].data, s_t.items[SC_CLASSES].count, sizeof(SymItem), cmp_grouped);
    if (s_t.items[SC_LIBRARY].count) qsort(s_t.items[SC_LIBRARY].data, s_t.items[SC_LIBRARY].count, sizeof(SymItem), cmp_grouped);
    s_t.shown_valid = false;
}

static void refilter() {
    for (u32 c = 0; c < SC_COUNT; ++c) {
        s_t.shown[c].count = 0;
        for (u32 i = 0; i < s_t.items[c].count; ++i) {
            const SymItem& it = s_t.items[c].data[i];
            if (!s_t.filter[0] || text_matches(str_at(it.name), s_t.filter) || (it.group && text_matches(str_at(it.group), s_t.filter)))
                vec_push(&s_t.shown[c], i);
        }
    }
    strncpy_s(s_t.shown_filter, s_t.filter, _TRUNCATE);
    s_t.shown_valid = true;
}

static void leaf(const SymItem& it, u32 id) {
    ImGui::PushID((int)id);
    char label[300];
    snprintf(label, sizeof(label), "%s", str_at(it.name));
    if (it.lib) ImGui::PushStyleColor(ImGuiCol_Text, g_syn.import);
    if (ImGui::Selectable(label)) ui_navigate(it.rva);
    if (it.lib) ImGui::PopStyleColor();
    if (ImGui::IsItemVisible()) decomp_pool_hint_rva(ui_ses(), it.rva, DCPRIO_CLICKABLE);
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) listing_preview_tooltip(it.rva);
    ImGui::PopID();
}

// Flat category: one clipped list.
static void flat(u8 c) {
    ImGuiListClipper clip;
    clip.Begin((int)s_t.shown[c].count);
    while (clip.Step())
        for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) leaf(s_t.items[c].data[s_t.shown[c].data[r]], (u32)r);
}

// Appends direct base classes (" : Base1, Base2") to a class group header when RTTI knows its hierarchy.
static void append_rtti_bases(const Analysis* a, const char* cname, char* out, u32 cap) {
    if (!a || !a->rtti.class_count) return;
    const u32 cls = an_rtti_class_by_name(a, cname);
    if (cls == NONE) return;
    const RttiClass& k = a->rtti.classes[cls];
    if (k.base_count <= 1) return;
    u32 pos = (u32)strlen(out);
    bool first = true;
    for (u32 j = 1; j < k.base_count && k.first_base + j < a->rtti.base_count;) {
        const RttiBase& rb = a->rtti.bases[k.first_base + j];
        if (rb.cls < a->rtti.class_count) {
            const char* bn = a->rtti.classes[rb.cls].display;
            if (bn && bn[0]) {
                const int w = snprintf(out + pos, cap > pos ? cap - pos : 0, "%s%s", first ? " : " : ", ", bn);
                if (w > 0 && pos + (u32)w < cap) pos += (u32)w;
                first = false;
            }
        }
        j += 1u + rb.contained;
    }
}

// Grouped category (sorted by group): one tree node per group.
static void grouped(const Analysis* a, u8 c, bool open_all) {
    const Vec<u32>& v = s_t.shown[c];
    for (u32 i = 0; i < v.count;) {
        const u32 g = s_t.items[c].data[v.data[i]].group;
        u32 n = 1;
        while (i + n < v.count && !strcmp(str_at(s_t.items[c].data[v.data[i + n]].group), str_at(g))) ++n;
        if (open_all) ImGui::SetNextItemOpen(true, ImGuiCond_Always);
        char title[260];
        snprintf(title, sizeof(title), "%s", str_at(g));
        if (c == SC_CLASSES) append_rtti_bases(a, str_at(g), title, sizeof(title));
        char label[320];
        snprintf(label, sizeof(label), "%s (%u)###g%u", title, n, i);
        if (ImGui::TreeNode(label)) {
            for (u32 k = 0; k < n; ++k) leaf(s_t.items[c].data[v.data[i + k]], i + k);
            ImGui::TreePop();
        }
        i += n;
    }
}

void symtree_view_draw() {
    if (!ui_begin_panel(PANEL_SYMBOLS)) return;
    Session* s = ui_ses();
    if (!s || !s->an) { ui_waiting_text(); ImGui::End(); return; }
    const u32 key = s->generation * 2654435761u + s->db.version;
    if (key != s_t.key || s != s_t.ses) {
        s_t.key = key;
        s_t.ses = s;
        rebuild(s);
    }
    ImGui::SetNextItemWidth(-FLT_MIN);
    ImGui::InputTextWithHint("##symfilter", "Filter symbols", s_t.filter, sizeof(s_t.filter));
    if (!s_t.shown_valid || strcmp(s_t.filter, s_t.shown_filter)) refilter();
    const bool filtering = s_t.filter[0] != 0;
    if (ImGui::BeginChild("##symtree")) {
        ImGui::PushFont(ui_mono(), 0.0f);
        mg_symtree_types_draw(s, s_t.filter);      // bytecode modules: namespaces / packages -> types -> methods
        for (u8 c = 0; c < SC_COUNT; ++c) {
            char label[64];
            snprintf(label, sizeof(label), "%s (%u)###cat%u", CAT_NAMES[c], s_t.shown[c].count, c);
            if (filtering && s_t.shown[c].count && s_t.shown[c].count < 200) ImGui::SetNextItemOpen(true, ImGuiCond_Always);
            if (!ImGui::TreeNode(label)) continue;
            if (c == SC_IMPORTS) {      // imports are in DLL order already
                grouped(s->an, c, filtering && s_t.shown[c].count < 200);
            } else if (c == SC_CLASSES || c == SC_LIBRARY) {
                grouped(s->an, c, filtering && s_t.shown[c].count < 200);
            } else {
                flat(c);
            }
            ImGui::TreePop();
        }
        ImGui::PopFont();
    }
    ImGui::EndChild();
    ImGui::End();
}
