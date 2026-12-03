// Java Classes & Dependencies hierarchy panel (app/ui.h, decomp/java_tree.h):
// Shown in Java mode alongside Strings, replacing Functions / Symbols / Imports / Exports / Project.
// Displays two top-level trees:
//   1. The open JAR archive (nested or compacted packages -> classes -> inner classes / fields / methods,
//      module-info, and non-class archive resources)
//   2. Dependencies (bundled nested JARs, module-info requires, MANIFEST Class-Path, and external referenced
//      packages -> classes -> fields / methods with xref counts and navigation)
#include "app/decomp_pool.h"
#include "app/mg_ui.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/file.h"
#include "decomp/class_fmt.h"
#include "decomp/java_tree.h"
#include "fmt/java/jvm_module.h"
#include "fmt/vm/module.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

namespace {

struct JavaTreeUi {
    u64 key;
    u32 an_gen;
    const Session* ses;
    JavaTree tree;
    bool compact;
    bool rows_dirty;
    u32 sel_node;
    char filter[256];
    char shown_filter[256];
    bool filter_focus;
};

}  // namespace

static JavaTreeUi s_jt = { 0, 0, nullptr, {}, true, true, NONE, {}, {}, false };

void java_tree_shutdown() {
    java_tree_free(&s_jt.tree);
    s_jt.key = 0;
    s_jt.an_gen = 0;
    s_jt.ses = nullptr;
    s_jt.sel_node = NONE;
}

void java_tree_filter_focus() {
    s_jt.filter_focus = true;
}

static void open_archive_member(const Session* s, const char* member_path) {
    if (!s || !member_path || !member_path[0]) return;
    wchar_t w[1024];
    wide_from_utf8(w, ARRAY_COUNT(w), s->prog.path);
    char combined[2048];
    if (s->member[0]) snprintf(combined, sizeof(combined), "%s!%s", s->member, member_path);
    else snprintf(combined, sizeof(combined), "%s", member_path);
    LoadOptions o = {};
    o.member = combined;
    ui_open_as(w, &o);
}

static void sync_selection_row(Doc* d) {
    if (!d) return;
    ListNav* l = &d->lists[PANEL_CLASSES];
    l->count = s_jt.tree.rows.count;
    if (s_jt.sel_node != NONE) {
        for (u32 r = 0; r < s_jt.tree.rows.count; ++r) {
            if (s_jt.tree.rows.data[r].node == s_jt.sel_node) {
                l->sel = r;
                return;
            }
        }
    }
    if (l->sel >= l->count) l->sel = l->count ? l->count - 1 : 0;
}

static void rebuild_rows(Doc* d) {
    java_tree_build_rows(&s_jt.tree, s_jt.compact, s_jt.filter);
    strncpy_s(s_jt.shown_filter, s_jt.filter, _TRUNCATE);
    s_jt.rows_dirty = false;
    sync_selection_row(d);
}

static void refresh(const Session* s, const Doc* d) {
    const u64 key = mg_prog_key(s);
    if (key != s_jt.key || s != s_jt.ses) {
        s_jt.key = key;
        s_jt.ses = s;
        s_jt.an_gen = s->an ? s->generation : 0;
        s_jt.sel_node = NONE;
        java_tree_build(&s_jt.tree, &s->prog, s->an, d && d->name[0] ? d->name : nullptr);
        s_jt.rows_dirty = true;
    } else if (s->an && s->generation != s_jt.an_gen) {
        s_jt.an_gen = s->generation;
        java_tree_update_xrefs(&s_jt.tree, s->an);
    }
}

static bool jump_first_xref(const Session* s, Rva slot, bool focus_listing) {
    if (!s || !s->an || slot == RVA_NONE) return false;
    u32 first = 0;
    const u32 n = an_xrefs_to(s->an, slot, &first);
    if (!n) return false;
    ui_navigate(s->an->xrefs[first].from);
    if (focus_listing) ui_focus_panel(PANEL_LISTING);
    return true;
}

static void on_single_click(const Session* s, const JtNode& n) {
    switch (n.kind) {
        case JTN_CLASS:
        case JTN_FIELD:
        case JTN_METHOD:
        case JTN_MODULE_INFO:
            if (n.rva != RVA_NONE) ui_navigate(n.rva);
            break;
        case JTN_DEP_CLASS:
        case JTN_DEP_FIELD:
        case JTN_DEP_METHOD:
            if (n.rva != RVA_NONE) ui_select(n.rva);
            break;
        default:
            break;
    }
    (void)s;
}

static void on_activate(const Session* s, u32 node_id) {
    if (node_id >= s_jt.tree.nodes.count) return;
    JtNode& n = s_jt.tree.nodes.data[node_id];
    switch (n.kind) {
        case JTN_ARCHIVE:
        case JTN_DEPS_ROOT:
        case JTN_DEP_GROUP:
        case JTN_PACKAGE:
        case JTN_RES_DIR:
            if (n.first_child != NONE) {
                n.open = !n.open;
                s_jt.rows_dirty = true;
            }
            break;
        case JTN_CLASS:
        case JTN_FIELD:
        case JTN_METHOD:
            if (n.rva != RVA_NONE) {
                ui_navigate(n.rva);
                ui_focus_panel(PANEL_LISTING);
            }
            break;
        case JTN_MODULE_INFO:
            if (n.rva != RVA_NONE) ui_navigate(n.rva);
            ui_focus_panel(PANEL_MANIFEST);
            break;
        case JTN_RESOURCE:
            if (n.flags & JTF_MANIFEST) ui_focus_panel(PANEL_MANIFEST);
            else open_archive_member(s, n.full_name);
            break;
        case JTN_DEP_JAR:
            open_archive_member(s, n.full_name);
            break;
        case JTN_DEP_MODULE:
        case JTN_DEP_CLASSPATH:
            ui_focus_panel(PANEL_MANIFEST);
            break;
        case JTN_DEP_CLASS:
            if (n.first_child != NONE) {
                n.open = !n.open;
                s_jt.rows_dirty = true;
            } else if (s && s->an && n.rva != RVA_NONE) {
                u32 first = 0;
                const u32 refs = an_xrefs_to(s->an, n.rva, &first);
                if (refs == 1) jump_first_xref(s, n.rva, true);
                else { ui_select(n.rva); ui_focus_panel(PANEL_XREFS); }
            }
            break;
        case JTN_DEP_FIELD:
        case JTN_DEP_METHOD:
            if (s && s->an && n.rva != RVA_NONE) {
                u32 first = 0;
                const u32 refs = an_xrefs_to(s->an, n.rva, &first);
                if (refs == 1) jump_first_xref(s, n.rva, true);
                else { ui_select(n.rva); ui_focus_panel(PANEL_XREFS); }
            }
            break;
        default:
            break;
    }
}

bool java_tree_command(u8 cmd) {
    Doc* d = ui_doc();
    const Session* s = ui_ses();
    if (!d || !s || !s->loaded) return true;
    ListNav* l = &d->lists[PANEL_CLASSES];
    const bool has_row = l->sel < s_jt.tree.rows.count;
    const JtRow row = has_row ? s_jt.tree.rows.data[l->sel] : JtRow{};
    const bool filtering = s_jt.filter[0] != 0;
    switch (cmd) {
        case CMD_LEFT:
            if (!has_row) break;
            if (!filtering && row.expandable && row.is_open) {
                s_jt.tree.nodes.data[row.node].open = false;
                s_jt.sel_node = row.node;
                s_jt.rows_dirty = true;
            } else {
                const u32 par = s_jt.tree.nodes.data[row.top_node].parent;
                if (par != NONE) {
                    s_jt.sel_node = par;
                    s_jt.rows_dirty = true;
                    l->scroll = true;
                }
            }
            break;
        case CMD_RIGHT:
            if (!has_row) break;
            if (!filtering && row.expandable && !row.is_open) {
                s_jt.tree.nodes.data[row.node].open = true;
                s_jt.sel_node = row.node;
                s_jt.rows_dirty = true;
            } else if (row.is_open && l->sel + 1 < s_jt.tree.rows.count &&
                       s_jt.tree.rows.data[l->sel + 1].depth > row.depth) {
                l->sel += 1;
                s_jt.sel_node = s_jt.tree.rows.data[l->sel].node;
                l->scroll = true;
            }
            break;
        case CMD_FIRST: list_command(PANEL_CLASSES, CMD_HOME); break;
        case CMD_LAST: list_command(PANEL_CLASSES, CMD_END); break;
        case CMD_FILTER: s_jt.filter_focus = true; break;
        case CMD_CLEAR_FILTER:
            s_jt.filter[0] = 0;
            s_jt.rows_dirty = true;
            break;
        default:
            list_command(PANEL_CLASSES, cmd);
            break;
    }
    return true;
}

static void fmt_size_short(u64 sz, char* buf, u32 cap) {
    if (sz >= 1024ull * 1024ull) snprintf(buf, cap, "%.1f MB", (f64)sz / (1024.0 * 1024.0));
    else if (sz >= 1024ull) snprintf(buf, cap, "%.1f KB", (f64)sz / 1024.0);
    else snprintf(buf, cap, "%llu B", (unsigned long long)sz);
}

static void draw_tooltip(const Session* s, const JtNode& n) {
    const VmModule* m = s && s->loaded ? s->prog.img.vm : nullptr;
    switch (n.kind) {
        case JTN_ARCHIVE:
            ImGui::SetTooltip("%s\n%u classes%s%s", n.full_name, s_jt.tree.archive_classes,
                              m && m->producer ? "\n" : "", m && m->producer ? m->producer : "");
            break;
        case JTN_DEPS_ROOT:
            ImGui::SetTooltip("External dependencies\n%u referenced classes, %u bundled JARs, %u required modules",
                              s_jt.tree.dep_classes, s_jt.tree.dep_jars, s_jt.tree.dep_modules);
            break;
        case JTN_PACKAGE:
            ImGui::SetTooltip("package %s\n%u class%s", n.full_name, n.count, n.count == 1 ? "" : "es");
            break;
        case JTN_CLASS:
            if (m && n.id < m->type_count) {
                char base[256];
                vm_name_display(m, vm_str(m, m->types[n.id].base), base, sizeof(base));
                ImGui::SetTooltip("%s%s%s\n%u fields, %u methods%s", n.full_name, base[0] ? " extends " : "", base,
                                  m->types[n.id].field_count, m->types[n.id].method_count,
                                  (n.flags & JTF_MAIN_CLASS) ? "\nEntry point (Main-Class)" : "");
            } else {
                ImGui::SetTooltip("%s", n.full_name);
            }
            break;
        case JTN_FIELD:
            ImGui::SetTooltip("field %s\n%s", n.full_name, n.name);
            break;
        case JTN_METHOD:
            if (!(n.flags & JTF_NO_CODE) && n.rva != RVA_NONE) listing_preview_tooltip(n.rva);
            else ImGui::SetTooltip("%s\n(no bytecode: abstract / native)", n.full_name);
            break;
        case JTN_MODULE_INFO:
            ImGui::SetTooltip("module-info.class\nDouble-click to open Manifest");
            break;
        case JTN_RES_DIR:
            ImGui::SetTooltip("%s (%u files)", n.full_name, n.count);
            break;
        case JTN_RESOURCE: {
            char sz[32];
            fmt_size_short(n.size, sz, sizeof(sz));
            ImGui::SetTooltip("%s (%s)%s", n.full_name, sz,
                              (n.flags & JTF_MANIFEST) ? "\nDouble-click to view Manifest" : "\nDouble-click to open in a new tab");
            break;
        }
        case JTN_DEP_JAR: {
            char sz[32];
            fmt_size_short(n.size, sz, sizeof(sz));
            ImGui::SetTooltip("%s (%s)\nDouble-click to open nested JAR in a new tab", n.full_name, sz);
            break;
        }
        case JTN_DEP_MODULE:
            ImGui::SetTooltip("module-info requires %s", n.name);
            break;
        case JTN_DEP_CLASSPATH:
            ImGui::SetTooltip("MANIFEST.MF Class-Path: %s", n.full_name);
            break;
        case JTN_DEP_CLASS:
            ImGui::SetTooltip("%s\n%u member%s, %u reference%s", n.full_name, n.count, n.count == 1 ? "" : "s",
                              n.xrefs, n.xrefs == 1 ? "" : "s");
            break;
        case JTN_DEP_FIELD:
        case JTN_DEP_METHOD: {
            if (s && s->an && n.rva != RVA_NONE) {
                u32 first = 0;
                const u32 refs = an_xrefs_to(s->an, n.rva, &first);
                ImGui::SetTooltip("%s\nReferenced %u time%s (click for Xrefs, double-click to jump)",
                                  n.full_name, refs, refs == 1 ? "" : "s");
            } else {
                ImGui::SetTooltip("%s", n.full_name);
            }
            break;
        }
        default:
            break;
    }
}

static void draw_context_menu(const Session* s, u32 node_id) {
    if (!ImGui::BeginPopupContextItem("##ctx")) return;
    ImGui::PushFont(g_fonts.regular, 0.0f);
    const JtNode& n = s_jt.tree.nodes.data[node_id];
    const bool is_folder = n.kind == JTN_ARCHIVE || n.kind == JTN_DEPS_ROOT || n.kind == JTN_DEP_GROUP ||
                           n.kind == JTN_PACKAGE || n.kind == JTN_RES_DIR;
    if (n.kind == JTN_CLASS || n.kind == JTN_FIELD || n.kind == JTN_METHOD) {
        if (ImGui::MenuItem("Go to in Listing", "Enter", false, n.rva != RVA_NONE)) {
            ui_navigate(n.rva);
            ui_focus_panel(PANEL_LISTING);
        }
        if (ImGui::MenuItem("Show Xrefs", nullptr, false, n.rva != RVA_NONE)) {
            ui_select(n.rva);
            ui_focus_panel(PANEL_XREFS);
        }
    } else if (n.kind == JTN_DEP_CLASS || n.kind == JTN_DEP_FIELD || n.kind == JTN_DEP_METHOD) {
        if (ImGui::MenuItem("Jump to first reference", "Enter", false, s && s->an && n.rva != RVA_NONE && n.xrefs > 0))
            jump_first_xref(s, n.rva, true);
        if (ImGui::MenuItem("Show Xrefs", nullptr, false, n.rva != RVA_NONE)) {
            ui_select(n.rva);
            ui_focus_panel(PANEL_XREFS);
        }
    } else if (n.kind == JTN_DEP_JAR || n.kind == JTN_RESOURCE) {
        if (ImGui::MenuItem("Open in a new tab", "Enter")) open_archive_member(s, n.full_name);
        if (ImGui::MenuItem("Show in Members")) {
            mg_members_reveal(n.full_name);
            ui_focus_panel(PANEL_MEMBERS);
        }
    } else if (n.kind == JTN_MODULE_INFO || n.kind == JTN_DEP_MODULE || n.kind == JTN_DEP_CLASSPATH) {
        if (ImGui::MenuItem("Show in Manifest", "Enter")) ui_focus_panel(PANEL_MANIFEST);
    }
    if (is_folder && n.first_child != NONE) {
        if (ImGui::MenuItem("Expand packages")) {
            java_tree_set_subtree_open(&s_jt.tree, node_id, true, false);
            s_jt.rows_dirty = true;
        }
        if (ImGui::MenuItem("Collapse all")) {
            java_tree_set_subtree_open(&s_jt.tree, node_id, false, true);
            s_jt.rows_dirty = true;
        }
    }
    if (n.kind == JTN_ARCHIVE) {
        ImGui::Separator();
        if (ImGui::MenuItem("Show Manifest")) ui_focus_panel(PANEL_MANIFEST);
        if (ImGui::MenuItem("Show Members")) ui_focus_panel(PANEL_MEMBERS);
    }
    ImGui::Separator();
    if (ImGui::MenuItem("Copy name", "Ctrl+C")) ui_copy_text(n.full_name);
    ImGui::PopFont();
    ImGui::EndPopup();
}

static void draw_row_content(const JtNode& n, const char* label, u32 active_type) {
    auto col4 = [](ImU32 c) { return ImGui::ColorConvertU32ToFloat4(c); };
    const ImVec4 dim = ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled);
    const f32 gap = ImGui::GetFontSize() * 0.35f;

    switch (n.kind) {
        case JTN_ARCHIVE:
            ImGui::TextColored(g_pal.primary, "JAR");
            ImGui::SameLine(0.0f, gap);
            ImGui::TextUnformatted(label);
            ImGui::SameLine(0.0f, gap);
            ImGui::TextDisabled("(%u)", n.count);
            break;
        case JTN_DEPS_ROOT:
            ImGui::TextColored(col4(g_syn.import), "DEP");
            ImGui::SameLine(0.0f, gap);
            ImGui::TextUnformatted(label);
            ImGui::SameLine(0.0f, gap);
            ImGui::TextDisabled("(%u)", n.count);
            break;
        case JTN_DEP_GROUP:
            ImGui::TextColored(col4(g_syn.segment), "%s", label);
            ImGui::SameLine(0.0f, gap);
            ImGui::TextDisabled("(%u)", n.count);
            break;
        case JTN_PACKAGE:
            ImGui::TextColored((n.flags & JTF_IN_DEPS) ? col4(g_syn.import) : col4(g_syn.segment), "%s", label);
            ImGui::SameLine(0.0f, gap);
            ImGui::TextDisabled("(%u)", n.count);
            break;
        case JTN_CLASS: {
            const char* tag = "C";
            ImU32 tcol = g_syn.func;
            if (n.cls_kind == JTC_INTERFACE) { tag = "I"; tcol = g_syn.keyword; }
            else if (n.cls_kind == JTC_ENUM) { tag = "E"; tcol = g_syn.num; }
            else if (n.cls_kind == JTC_ANNOTATION) { tag = "@"; tcol = g_syn.comment; }
            else if (n.cls_kind == JTC_RECORD) { tag = "R"; tcol = g_syn.call; }
            ImGui::TextColored(col4(tcol), "%s", tag);
            ImGui::SameLine(0.0f, gap);
            const bool active = active_type != VM_NONE && n.id == active_type;
            if (active) ImGui::TextColored(g_pal.primary, "%s", label);
            else if (n.flags & JTF_SYNTHETIC) ImGui::TextColored(dim, "%s", label);
            else ImGui::TextUnformatted(label);
            if (n.flags & JTF_MAIN_CLASS) {
                ImGui::SameLine(0.0f, gap);
                ImGui::TextColored(g_pal.primary, "[main]");
            }
            break;
        }
        case JTN_FIELD:
            ImGui::TextColored(dim, "f");
            ImGui::SameLine(0.0f, gap);
            ImGui::TextColored((n.flags & JTF_SYNTHETIC) ? dim : col4(g_syn.name), "%s", label);
            break;
        case JTN_METHOD:
            ImGui::TextColored(dim, "m");
            ImGui::SameLine(0.0f, gap);
            if (n.flags & (JTF_NO_CODE | JTF_SYNTHETIC)) ImGui::TextColored(dim, "%s", label);
            else ImGui::TextUnformatted(label);
            break;
        case JTN_MODULE_INFO:
            ImGui::TextColored(col4(g_syn.keyword), "M");
            ImGui::SameLine(0.0f, gap);
            ImGui::TextUnformatted(label);
            break;
        case JTN_RES_DIR:
            ImGui::TextColored(dim, "%s", label);
            ImGui::SameLine(0.0f, gap);
            ImGui::TextDisabled("(%u)", n.count);
            break;
        case JTN_RESOURCE:
            ImGui::TextColored((n.flags & JTF_MANIFEST) ? col4(g_syn.text) : dim, "%s", label);
            break;
        case JTN_DEP_JAR: {
            char sz[32];
            fmt_size_short(n.size, sz, sizeof(sz));
            ImGui::TextColored(col4(g_syn.import), "JAR");
            ImGui::SameLine(0.0f, gap);
            ImGui::TextColored(col4(g_syn.import), "%s", label);
            ImGui::SameLine(0.0f, gap);
            ImGui::TextDisabled("(%s)", sz);
            break;
        }
        case JTN_DEP_MODULE:
        case JTN_DEP_CLASSPATH:
            ImGui::TextColored(col4(g_syn.import), "%s", label);
            break;
        case JTN_DEP_CLASS:
            ImGui::TextColored(dim, "C");
            ImGui::SameLine(0.0f, gap);
            ImGui::TextColored(col4(g_syn.import), "%s", label);
            if (n.xrefs) {
                ImGui::SameLine(0.0f, gap);
                ImGui::TextDisabled("(%u)", n.xrefs);
            }
            break;
        case JTN_DEP_FIELD:
        case JTN_DEP_METHOD:
            ImGui::TextColored(dim, n.kind == JTN_DEP_FIELD ? "f" : "m");
            ImGui::SameLine(0.0f, gap);
            ImGui::TextColored(col4(g_syn.import), "%s", label);
            if (n.xrefs) {
                ImGui::SameLine(0.0f, gap);
                ImGui::TextDisabled("x%u", n.xrefs);
            }
            break;
        default:
            ImGui::TextUnformatted(label);
            break;
    }
}

void java_tree_view_draw() {
    if (!ui_begin_panel(PANEL_CLASSES)) return;
    Session* s = ui_ses();
    Doc* d = ui_doc();
    if (!s || !s->loaded || !d) { ui_waiting_text(); ImGui::End(); return; }
    refresh(s, d);

    const Nav* nv = ui_nav();
    const u32 active_type = (s->an && nv) ? cf_type_of_rva(s->an, nv->cursor) : VM_NONE;

    // Toolbar: filter box + Compact middle packages toggle + Locate current class button.
    const f32 tpad = floorf(8.0f * theme_scale());
    const f32 btn_w = ImGui::CalcTextSize("Compact").x + ImGui::CalcTextSize("Locate").x +
                      tpad * 4.0f + ImGui::GetStyle().ItemSpacing.x * 2.0f + 4.0f;
    const f32 avail_x = ImGui::GetContentRegionAvail().x;
    if (s_jt.filter_focus) { ImGui::SetKeyboardFocusHere(); s_jt.filter_focus = false; }
    ImGui::SetNextItemWidth(avail_x > btn_w + ImGui::GetFontSize() * 6.0f ? avail_x - btn_w : -FLT_MIN);
    char keys[64], hint[128];
    snprintf(hint, sizeof(hint), "Filter classes, packages, dependencies (%s)", cmd_keys(CMD_FILTER, keys, sizeof(keys)));
    if (ImGui::InputTextWithHint("##jtfilter", hint, s_jt.filter, sizeof(s_jt.filter))) s_jt.rows_dirty = true;
    if (ImGui::IsItemActive() && (ImGui::IsKeyPressed(ImGuiKey_DownArrow) || ImGui::IsKeyPressed(ImGuiKey_Enter) ||
                                  ImGui::IsKeyPressed(ImGuiKey_KeypadEnter)))
        ImGui::ClearActiveID();
    ImGui::SameLine();
    if (theme_tool_toggle("Compact", &s_jt.compact)) s_jt.rows_dirty = true;
    theme_help("Compact empty middle packages (com.example.app vs com > example > app)");
    ImGui::SameLine();
    ImGui::BeginDisabled(active_type == VM_NONE);
    if (theme_tool_button("Locate")) {
        const u32 nid = java_tree_find_type(&s_jt.tree, active_type);
        if (nid != NONE) {
            s_jt.filter[0] = 0;
            java_tree_open_ancestors(&s_jt.tree, nid);
            s_jt.sel_node = nid;
            s_jt.rows_dirty = true;
            d->lists[PANEL_CLASSES].scroll = true;
        }
    }
    ImGui::EndDisabled();
    theme_help("Scroll to the class currently shown in the Listing");

    if (strcmp(s_jt.shown_filter, s_jt.filter)) s_jt.rows_dirty = true;
    if (s_jt.rows_dirty) rebuild_rows(d);

    ListNav* l = &d->lists[PANEL_CLASSES];
    const f32 em = ImGui::GetFontSize();
    const ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
    if (ImGui::BeginTable("##javatree", 1, tf)) {
        ImGui::TableSetupColumn("Hierarchy", ImGuiTableColumnFlags_WidthStretch);
        ImGui::PushFont(ui_mono(), 0.0f);
        l->count = s_jt.tree.rows.count;
        if (l->sel >= l->count) l->sel = l->count ? l->count - 1 : 0;
        const f32 row_h = ImGui::GetTextLineHeight() + ImGui::GetStyle().CellPadding.y * 2.0f;
        l->page = row_h > 0.0f ? (u32)(ImGui::GetWindowHeight() / row_h) : 10;
        l->page = l->page > 2 ? l->page - 2 : 1;
        if (l->moved && l->sel < s_jt.tree.rows.count) s_jt.sel_node = s_jt.tree.rows.data[l->sel].node;

        ImGuiListClipper clip;
        clip.Begin((int)s_jt.tree.rows.count);
        if (l->scroll && s_jt.tree.rows.count) clip.IncludeItemByIndex((int)l->sel);

        const bool filtering = s_jt.filter[0] != 0;
        u32 toggle_node = NONE, activate_node = NONE, click_node = NONE;

        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const JtRow& row = s_jt.tree.rows.data[r];
                const JtNode& n = s_jt.tree.nodes.data[row.node];
                const char* label = java_tree_row_label(&s_jt.tree, (u32)r);

                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID((int)row.node);
                const f32 indent = (f32)row.depth * em * 0.9f;
                if (indent > 0.0f) ImGui::Indent(indent);

                const bool can_open = !filtering && row.expandable;
                ImGuiTreeNodeFlags fl = ImGuiTreeNodeFlags_SpanAllColumns | ImGuiTreeNodeFlags_NoTreePushOnOpen |
                                        ImGuiTreeNodeFlags_OpenOnArrow | ImGuiTreeNodeFlags_AllowOverlap;
                if (!row.expandable) fl |= ImGuiTreeNodeFlags_Leaf;
                if ((u32)r == l->sel) fl |= ImGuiTreeNodeFlags_Selected;
                if (n.kind == JTN_ARCHIVE || n.kind == JTN_DEPS_ROOT || n.kind == JTN_DEP_GROUP ||
                    n.kind == JTN_PACKAGE || n.kind == JTN_RES_DIR || n.kind == JTN_CLASS || n.kind == JTN_DEP_CLASS)
                    fl |= ImGuiTreeNodeFlags_OpenOnDoubleClick;

                ImGui::SetNextItemOpen(row.expandable && row.is_open, ImGuiCond_Always);
                const f32 label_x = ImGui::GetCursorPosX() + ImGui::GetTreeNodeToLabelSpacing();
                const bool now_open = ImGui::TreeNodeEx("##n", fl);
                const bool toggled = can_open && now_open != row.is_open;
                if (toggled) toggle_node = row.node;

                if (ImGui::IsItemClicked(ImGuiMouseButton_Left)) {
                    l->sel = (u32)r;
                    s_jt.sel_node = row.node;
                    if (!toggled) click_node = row.node;
                }
                if (ImGui::IsItemClicked(ImGuiMouseButton_Right)) {
                    l->sel = (u32)r;
                    s_jt.sel_node = row.node;
                }
                if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && !toggled) {
                    if (n.kind != JTN_CLASS && n.kind != JTN_DEP_CLASS) activate_node = row.node;
                }
                if (ImGui::IsItemVisible() && n.kind == JTN_METHOD && !(n.flags & JTF_NO_CODE) && n.rva != RVA_NONE)
                    decomp_pool_hint_rva(s, n.rva, DCPRIO_CLICKABLE);
                if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) draw_tooltip(s, n);
                draw_context_menu(s, row.node);

                ImGui::SameLine();
                ImGui::SetCursorPosX(label_x);
                draw_row_content(n, label, active_type);

                if (indent > 0.0f) ImGui::Unindent(indent);
                if ((u32)r == l->sel) {
                    if (l->scroll) { ImGui::ScrollToItem(ImGuiScrollFlags_KeepVisibleEdgeY); l->scroll = false; }
                    if (l->activate) { l->activate = false; activate_node = row.node; }
                    if (l->copy) { l->copy = false; ui_copy_text(n.full_name); }
                }
                ImGui::PopID();
            }
        }

        l->moved = l->activate = l->copy = false;
        l->scroll = false;
        ImGui::PopFont();
        ImGui::EndTable();

        if (toggle_node != NONE) {
            s_jt.tree.nodes.data[toggle_node].open = !s_jt.tree.nodes.data[toggle_node].open;
            s_jt.rows_dirty = true;
        }
        if (click_node != NONE) on_single_click(s, s_jt.tree.nodes.data[click_node]);
        if (activate_node != NONE) on_activate(s, activate_node);
    }
    ImGui::End();
}

const char* java_tree_state(char* buf, u32 cap) {
    const char* sel = "";
    if (s_jt.sel_node != NONE && s_jt.sel_node < s_jt.tree.nodes.count)
        sel = s_jt.tree.nodes.data[s_jt.sel_node].full_name;
    snprintf(buf, cap, "classes: rows=%u nodes=%u archive=%u deps=%u jars=%u compact=%d sel=\"%s\" filter=\"%s\"",
             s_jt.tree.rows.count, s_jt.tree.nodes.count, s_jt.tree.archive_classes, s_jt.tree.dep_classes,
             s_jt.tree.dep_jars, (int)s_jt.compact, sel, s_jt.filter);
    return buf;
}
