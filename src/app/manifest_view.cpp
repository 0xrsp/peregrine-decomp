// Manifest panel (docs/MANAGED.md §2.6-2.7): the MfDoc the manifest providers build for the program (module, version
// info, jar MANIFEST.MF, AndroidManifest, installer headers, contained payloads ...) as a key / value tree with a
// filter; the Summary panel shows its first values (mg_summary_manifest). Built once per loaded program.
#include "app/mg_ui.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/arena.h"
#include "core/vec.h"
#include "fmt/mf.h"
#include "imgui.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

namespace {
struct ManifestCache {
    u64 key;
    const Session* ses;
    Arena arena;
    bool arena_ok, built;
    MfDoc doc;
    u32 providers;              // how many contributed
    ImGuiTextFilter filter;
    char shown_filter[256];
    Vec<u8> match;              // per node: it or something below it passes the filter
    bool filter_focus;
};
}  // namespace
static ManifestCache s_mf;


const MfDoc* mg_manifest_doc(Session* s) {
    if (!s || !s->loaded) return nullptr;
    const u64 key = mg_prog_key(s);
    if (s_mf.built && key == s_mf.key && s == s_mf.ses) return &s_mf.doc;
    if (s_mf.built) mf_free(&s_mf.doc);
    s_mf.built = false;
    if (s_mf.arena_ok) arena_reset(&s_mf.arena);
    else s_mf.arena_ok = arena_init(&s_mf.arena, 16 * GiB);
    if (!s_mf.arena_ok) return nullptr;
    s_mf.key = key;
    s_mf.ses = s;
    MfSource src = {};
    src.img = &s->prog.img;
    src.payloads = s->prog.payloads;
    src.payload_count = s->prog.payload_count;
    src.path = s->prog.path;
    src.arena = &s_mf.arena;
    mf_init(&s_mf.doc, &s_mf.arena);
    s_mf.providers = mf_build_manifest(&src, &s_mf.doc);
    s_mf.built = true;
    s_mf.shown_filter[0] = 1;           // re-evaluate the filter
    return &s_mf.doc;
}

static bool empty_doc(const MfDoc* d) { return !d || !d->nodes.count || d->nodes.data[MF_ROOT].first_child == MF_NONE; }

// ---- filter -----------------------------------------------------------------------------------------

static bool eval_match(const MfDoc* d, u32 id, u32 depth) {
    const MfNode& n = d->nodes.data[id];
    bool m = (n.key && s_mf.filter.PassFilter(n.key)) || (n.value && s_mf.filter.PassFilter(n.value));
    if (depth < 32)
        for (u32 c = n.first_child; c != MF_NONE && c < d->nodes.count; c = d->nodes.data[c].next) m |= eval_match(d, c, depth + 1);
    s_mf.match.data[id] = m;
    return m;
}

static void refilter(const MfDoc* d) {
    if (!strcmp(s_mf.shown_filter, s_mf.filter.InputBuf)) return;
    strncpy_s(s_mf.shown_filter, s_mf.filter.InputBuf, _TRUNCATE);
    s_mf.match.count = 0;
    if (!vec_reserve(&s_mf.match, d->nodes.count)) return;
    s_mf.match.count = d->nodes.count;
    memset(s_mf.match.data, 1, d->nodes.count);
    if (s_mf.filter.IsActive()) eval_match(d, MF_ROOT, 0);
}

static bool shown(u32 id) { return id >= s_mf.match.count || s_mf.match.data[id]; }

// ---- text (copy) ------------------------------------------------------------------------------------

static void append(Vec<char>* out, const char* fmt, ...) IM_FMTARGS(2);
static void append(Vec<char>* out, const char* fmt, ...) {
    char line[2048];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    for (int i = 0; i < n && i < (int)sizeof(line) - 1; ++i) vec_push(out, line[i]);
}

// Same layout as the `manifest` command's text output.
static void doc_text(const MfDoc* d, u32 id, u32 depth, Vec<char>* out) {
    if (depth > 32) return;
    for (u32 c = d->nodes.data[id].first_child; c != MF_NONE && c < d->nodes.count; c = d->nodes.data[c].next) {
        const MfNode& n = d->nodes.data[c];
        if (n.kind == MFN_SECTION) {
            append(out, "%*s%s\n", (int)depth * 2, "", n.key ? n.key : "");
            doc_text(d, c, depth + 1, out);
        } else if (n.kind == MFN_LIST) {
            append(out, "%*s%s:\n", (int)depth * 2, "", n.key ? n.key : "");
            for (u32 k = n.first_child; k != MF_NONE && k < d->nodes.count; k = d->nodes.data[k].next)
                append(out, "%*s- %s\n", (int)depth * 2 + 2, "", d->nodes.data[k].value ? d->nodes.data[k].value : "");
        } else if (n.key) {
            append(out, "%*s%-16s %s\n", (int)depth * 2, "", n.key, n.value ? n.value : "");
        } else {
            append(out, "%*s- %s\n", (int)depth * 2, "", n.value ? n.value : "");
        }
    }
}

static void copy_node(const MfDoc* d, u32 id, bool whole) {
    Vec<char> text = {};
    const MfNode& n = d->nodes.data[id];
    if (whole) {
        if (id != MF_ROOT && n.key) append(&text, "%s\n", n.key);
        doc_text(d, id, id == MF_ROOT ? 0 : 1, &text);
    } else {
        append(&text, "%s", n.value ? n.value : n.key ? n.key : "");
    }
    vec_push(&text, '\0');
    ui_copy_text(text.data ? text.data : "");
    vec_free(&text);
}

// ---- panel ------------------------------------------------------------------------------------------

static void row_menu(const MfDoc* d, u32 id) {
    if (!ImGui::BeginPopupContextItem("##ctx")) return;
    const MfNode& n = d->nodes.data[id];
    if (n.kind == MFN_VALUE && ImGui::MenuItem("Copy value")) copy_node(d, id, false);
    if (n.kind != MFN_VALUE && ImGui::MenuItem("Copy this part")) copy_node(d, id, true);
    if (ImGui::MenuItem("Copy the whole manifest")) copy_node(d, MF_ROOT, true);
    ImGui::EndPopup();
}

static void draw_nodes(const MfDoc* d, u32 parent, u32 depth) {
    if (depth > 32) return;
    const bool filtering = s_mf.filter.IsActive();
    for (u32 c = d->nodes.data[parent].first_child; c != MF_NONE && c < d->nodes.count; c = d->nodes.data[c].next) {
        if (!shown(c)) continue;
        const MfNode& n = d->nodes.data[c];
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        ImGui::PushID((int)c);
        if (n.kind == MFN_SECTION || n.kind == MFN_LIST) {
            u32 items = 0;
            for (u32 k = n.first_child; k != MF_NONE && k < d->nodes.count; k = d->nodes.data[k].next) ++items;
            ImGuiTreeNodeFlags fl = ImGuiTreeNodeFlags_SpanAllColumns;
            if (n.kind == MFN_SECTION ? depth < 2 : items <= 12) fl |= ImGuiTreeNodeFlags_DefaultOpen;
            if (filtering) ImGui::SetNextItemOpen(true, ImGuiCond_Always);
            const bool open = ImGui::TreeNodeEx("##s", fl, "%s", n.key ? n.key : "");
            row_menu(d, c);
            ImGui::TableNextColumn();
            if (n.kind == MFN_LIST) ImGui::TextDisabled("%u item%s", items, items == 1 ? "" : "s");
            if (open) {
                if (n.kind == MFN_SECTION) {
                    draw_nodes(d, c, depth + 1);
                } else {
                    for (u32 k = n.first_child; k != MF_NONE && k < d->nodes.count; k = d->nodes.data[k].next) {
                        if (filtering && !shown(k)) continue;
                        ImGui::TableNextRow();
                        ImGui::TableNextColumn();
                        ImGui::PushID((int)k);
                        ImGui::TreeNodeEx("##i", ImGuiTreeNodeFlags_Leaf | ImGuiTreeNodeFlags_NoTreePushOnOpen | ImGuiTreeNodeFlags_SpanAllColumns |
                                                    ImGuiTreeNodeFlags_Bullet, "%s", "");
                        row_menu(d, k);
                        ImGui::TableNextColumn();
                        ImGui::PushTextWrapPos(0.0f);
                        ImGui::TextUnformatted(d->nodes.data[k].value ? d->nodes.data[k].value : "");
                        ImGui::PopTextWrapPos();
                        ImGui::PopID();
                    }
                }
                ImGui::TreePop();
            }
        } else {
            ImGui::TreeNodeEx("##v", ImGuiTreeNodeFlags_Leaf | ImGuiTreeNodeFlags_NoTreePushOnOpen | ImGuiTreeNodeFlags_SpanAllColumns, "%s",
                              n.key ? n.key : "-");
            row_menu(d, c);
            ImGui::TableNextColumn();
            ImGui::PushTextWrapPos(0.0f);
            ImGui::TextUnformatted(n.value ? n.value : "");
            ImGui::PopTextWrapPos();
        }
        ImGui::PopID();
    }
}

void mg_manifest_view_draw() {
    if (!ui_begin_panel(PANEL_MANIFEST)) return;
    Session* s = ui_ses();
    const MfDoc* d = mg_manifest_doc(s);
    if (!d) { ui_waiting_text(); ImGui::End(); return; }
    if (empty_doc(d)) {
        ImGui::PushTextWrapPos(0.0f);
        ImGui::TextDisabled("No manifest information for this program (bytecode modules, installers, wrappers, containers and "
                            "PE version info have one).");
        ImGui::PopTextWrapPos();
        ImGui::End();
        return;
    }
    const f32 em = ImGui::GetFontSize();
    if (s_mf.filter_focus) { ImGui::SetKeyboardFocusHere(); s_mf.filter_focus = false; }
    const f32 avail = ImGui::GetContentRegionAvail().x;
    ImGui::SetNextItemWidth(avail - em * 6.5f > em * 8 ? avail - em * 6.5f : em * 8);
    s_mf.filter.DrawWithHint("##mffilter", "Filter keys and values");
    ImGui::SameLine();
    if (theme_button("Copy all")) copy_node(d, MF_ROOT, true);
    refilter(d);
    const ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_BordersInnerV;
    if (ImGui::BeginTable("##manifest", 2, tf)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Key", ImGuiTableColumnFlags_WidthFixed, em * 12.0f);
        ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch);
        theme_table_headers();
        draw_nodes(d, MF_ROOT, 0);
        ImGui::EndTable();
    }
    ImGui::End();
}

// Summary: every section (but the containers, which have their own "Contains" lines) with its first few values.
void mg_summary_manifest(Session* s) {
    const MfDoc* d = mg_manifest_doc(s);
    if (empty_doc(d)) return;
    theme_group_begin("Manifest");
    const f32 key_x = ImGui::GetFontSize() * 7.5f;
    u32 lines = 0, skipped = 0;
    for (u32 c = d->nodes.data[MF_ROOT].first_child; c != MF_NONE && c < d->nodes.count; c = d->nodes.data[c].next) {
        const MfNode& sec = d->nodes.data[c];
        if (sec.kind == MFN_SECTION && sec.key && !strcmp(sec.key, "Contains")) continue;
        if (lines >= 24) { ++skipped; continue; }
        if (sec.kind != MFN_SECTION) {          // a value / list at the top level
            ImGui::TextDisabled("%s", sec.key ? sec.key : "");
            ImGui::SameLine(key_x);
            ImGui::TextUnformatted(sec.value ? sec.value : "");
            ++lines;
            continue;
        }
        ImGui::TextColored(g_pal.group_title, "%s", sec.key ? sec.key : "");
        ++lines;
        u32 shown_n = 0, more = 0;
        for (u32 k = sec.first_child; k != MF_NONE && k < d->nodes.count; k = d->nodes.data[k].next) {
            const MfNode& n = d->nodes.data[k];
            if (shown_n >= 5) { ++more; continue; }
            ImGui::TextDisabled("  %s", n.key ? n.key : "");
            ImGui::SameLine(key_x);
            if (n.kind == MFN_VALUE) {
                ImGui::TextUnformatted(n.value ? n.value : "");
            } else {
                u32 items = 0;
                const char* first = nullptr;
                for (u32 i = n.first_child; i != MF_NONE && i < d->nodes.count; i = d->nodes.data[i].next) {
                    if (!first) first = d->nodes.data[i].value ? d->nodes.data[i].value : d->nodes.data[i].key;
                    ++items;
                }
                if (n.kind == MFN_LIST) ImGui::Text("%u item%s%s%s%s", items, items == 1 ? "" : "s", first ? ": " : "", first ? first : "",
                                                    items > 1 ? ", ..." : "");
                else ImGui::TextDisabled("(%u entries)", items);
            }
            ++shown_n;
            ++lines;
        }
        if (more) ImGui::TextDisabled("  ... %u more", more);
    }
    if (skipped) ImGui::TextDisabled("... %u more sections", skipped);
    if (ImGui::SmallButton("Manifest panel")) ui_focus_panel(PANEL_MANIFEST);
    theme_group_end();
}

bool mg_manifest_command(u8 cmd) {
    if (cmd == CMD_FILTER) s_mf.filter_focus = true;
    else if (cmd == CMD_CLEAR_FILTER) s_mf.filter.Clear();
    else if (cmd == CMD_COPY && s_mf.built) copy_node(&s_mf.doc, MF_ROOT, true);
    return true;
}

const char* mg_manifest_state(char* buf, u32 cap) {
    u32 sections = 0, values = 0;
    if (s_mf.built)
        for (u32 i = 1; i < s_mf.doc.nodes.count; ++i) {
            if (s_mf.doc.nodes.data[i].kind == MFN_SECTION) ++sections;
            else ++values;
        }
    snprintf(buf, cap, "manifest: built=%d providers=%u nodes=%u sections=%u values=%u filter=\"%s\"", s_mf.built, s_mf.providers,
             s_mf.built ? s_mf.doc.nodes.count : 0, sections, values, s_mf.filter.InputBuf);
    return buf;
}
