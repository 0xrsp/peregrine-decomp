// Projects in the GUI (DESIGN.md §6.15): one Workspace for the open .pgproj (or an implicit project: the current file +
// the libraries next to it). Tabs showing a program of the project lend it their live program / analysis / database
// (ws_attach + ws_install_hooks, refreshed every frame by project_ui_sync), so import slots show the library's names.
// Following an import (or a call / thunk through one) opens the library's tab at the export; the Project panel lists
// the programs with their dependencies and the callers of the cursor's function in the other programs.
#include "app/theme.h"
#include "app/ui.h"
#include "app/views.h"
#include "core/file.h"
#include "db/store.h"
#include "db/workspace.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

namespace {
constexpr u32 PROJ_MAX_PROGS = 256;
constexpr u32 CALLERS_MAX = 256;

struct ProjectUi {
    bool open;
    bool implicit;              // built from a file + its dependencies (not saved unless asked)
    Workspace ws;
    u32 attached_gen[PROJ_MAX_PROGS];   // Session.generation lent to the workspace per program, 0 = none
    // Callers of a function in the other programs (on request: analyses them).
    u32 callers_prog;
    Rva callers_func;
    ProgCaller callers[CALLERS_MAX];
    u32 caller_count;
    bool callers_valid;
    char msg[256];
};
}  // namespace

static ProjectUi s_pj;

// Which program each open session shows (ws_find_file compares full paths: cached per session).
static const Session* s_map_ses[64];
static u32 s_map_id[64];
static u32 s_map_count;

static void map_forget(const Session* s) {
    for (u32 i = 0; i < s_map_count; ++i)
        if (s_map_ses[i] == s) {
            s_map_ses[i] = s_map_ses[--s_map_count];
            s_map_id[i] = s_map_id[s_map_count];
            return;
        }
}

// The project program shown by a session's tab, or WS_NONE.
static u32 program_of(const Session* s) {
    if (!s_pj.open || !s || !s->loaded) return WS_NONE;
    for (u32 i = 0; i < s_map_count; ++i)
        if (s_map_ses[i] == s) return s_map_id[i];
    const u32 id = ws_find_file(&s_pj.ws, s->prog.path, s->member[0] ? s->member : nullptr);
    if (s_map_count < ARRAY_COUNT(s_map_ses)) {
        s_map_ses[s_map_count] = s;
        s_map_id[s_map_count++] = id;
    }
    return id;
}

static Session* session_of_program(u32 id) {
    for (u32 i = 0; i < g_ui.doc_count; ++i)
        if (program_of(g_ui.docs[i]->ses) == id) return g_ui.docs[i]->ses;
    return nullptr;
}

void project_ui_sync() {
    if (!s_pj.open) return;
    const u32 n = ws_count(&s_pj.ws) < PROJ_MAX_PROGS ? ws_count(&s_pj.ws) : PROJ_MAX_PROGS;
    for (u32 id = 0; id < n; ++id) {
        Session* s = session_of_program(id);
        const u32 gen = s && s->an && !session_is_preview(s) ? s->generation + 1 : 0;
        if (gen) s->db.xcount = n;              // a program joined: decompiled C may get names from it
        if (gen == s_pj.attached_gen[id]) continue;
        if (s_pj.attached_gen[id]) ws_detach(&s_pj.ws, id);     // a new generation: rebuild links against it
        if (gen) {
            ws_attach(&s_pj.ws, id, &s->prog, s->an, &s->db);
            ws_install_hooks(&s_pj.ws, id, &s->db);
        }
        s_pj.attached_gen[id] = gen;
        s_pj.callers_valid = false;
    }
}

void project_ui_doc_closing(Session* s) {
    const u32 id = program_of(s);
    map_forget(s);
    if (id == WS_NONE || id >= PROJ_MAX_PROGS || !s_pj.attached_gen[id]) return;
    ws_detach(&s_pj.ws, id);
    s_pj.attached_gen[id] = 0;
    s->db.xname = nullptr;
    s->db.xproto = nullptr;
    s->db.xtable = nullptr;
    s_pj.callers_valid = false;
}

void project_ui_save_dirty() {
    if (!s_pj.open || g_ui.scripted) return;
    char err[200];
    ws_save_dirty(&s_pj.ws, err, sizeof(err));
}

void project_ui_close() {
    if (!s_pj.open) return;
    for (u32 i = 0; i < g_ui.doc_count; ++i) {
        Session* s = g_ui.docs[i]->ses;
        const u32 id = program_of(s);
        if (id == WS_NONE) continue;
        if (id < PROJ_MAX_PROGS && s_pj.attached_gen[id]) ws_detach(&s_pj.ws, id);
        s->db.xname = nullptr;
        s->db.xproto = nullptr;
        s->db.xtable = nullptr;
    }
    if (!g_ui.scripted) {       // dev script runs never leave files behind
        char err[200];
        ws_save_dirty(&s_pj.ws, err, sizeof(err));
    }
    ws_free(&s_pj.ws);
    s_pj = {};
    s_map_count = 0;
}

// Opens (or switches to) the tab of program `id`; with `at` != RVA_NONE the cursor goes there.
static bool open_program(u32 id, Rva at) {
    char bin[1024], db[1100];
    ws_paths(&s_pj.ws, id, bin, sizeof(bin), db, sizeof(db));
    wchar_t wbin[1024];
    wide_from_utf8(wbin, ARRAY_COUNT(wbin), bin);
    const char* member = project_member(&s_pj.ws.project, id);
    bool ok;
    if (member && member[0]) {
        LoadOptions lo = {};
        lo.member = member;
        ok = ui_open_as(wbin, &lo);
    } else {
        ok = views_open(wbin);
    }
    if (ok && at != RVA_NONE) ui_navigate(at);
    return ok;
}

bool project_ui_open(const char* path8) {
    project_ui_close();
    char err[300];
    if (!ws_open(&s_pj.ws, path8, err, sizeof(err))) {
        ws_free(&s_pj.ws);
        s_pj = {};
        ui_status("Can't open the project %s: %s", path8, err);
        return false;
    }
    s_pj.open = true;
    if (ws_count(&s_pj.ws)) open_program(0, RVA_NONE);
    ui_focus_panel(PANEL_PROJECT);
    ui_status("Project %s: %u programs", path8, ws_count(&s_pj.ws));
    return true;
}

void project_ui_from_current() {
    Session* s = ui_ses();
    if (!s || !s->loaded) { ui_status("Open a file first."); return; }
    project_ui_close();
    char path[1100];
    snprintf(path, sizeof(path), "%s.pgproj", s->prog.path);
    if (!ws_init(&s_pj.ws, path)) { ws_free(&s_pj.ws); s_pj = {}; return; }
    s_pj.open = true;
    s_pj.implicit = true;
    const u32 id = ws_add(&s_pj.ws, s->prog.path, s->member[0] ? s->member : nullptr);
    u32 deps = id != WS_NONE ? ws_add_dependencies(&s_pj.ws, id, 64) : 0;
    if (id != WS_NONE && s->an && !session_is_preview(s)) {       // libraries it LoadLibrary's: needs its analysis lent first
        ws_attach(&s_pj.ws, id, &s->prog, s->an, &s->db);
        ws_install_hooks(&s_pj.ws, id, &s->db);
        s_pj.attached_gen[id] = s->generation + 1;
        deps += ws_add_runtime_dependencies(&s_pj.ws, id, 64);
    }
    ui_focus_panel(PANEL_PROJECT);
    ui_status("Project of %s: %u dependencies found next to it", s->prog.path, deps);
}

// A new implicit project named after `first` (<folder>\<first>.pgproj, saved only on request).
static bool start_implicit(const char* first) {
    project_ui_close();
    char path[1100];
    snprintf(path, sizeof(path), "%s.pgproj", first);
    if (!ws_init(&s_pj.ws, path)) { ws_free(&s_pj.ws); s_pj = {}; return false; }
    s_pj.open = true;
    s_pj.implicit = true;
    return true;
}

void project_ui_add_files(const char* const* paths8, u32 n) {
    if (!n || (!s_pj.open && !start_implicit(paths8[0]))) return;
    const u32 before = ws_count(&s_pj.ws);
    for (u32 i = 0; i < n; ++i) ws_add(&s_pj.ws, paths8[i], nullptr);
    s_map_count = 0;                // tabs opened before the project existed: map them again
    project_ui_sync();
    ui_focus_panel(PANEL_PROJECT);
    ui_status("%u programs joined the project (%u in it)", ws_count(&s_pj.ws) - before, ws_count(&s_pj.ws));
}

void project_ui_add_open_tabs() {
    const char* paths[64];
    const char* members[64];
    u32 n = 0;
    for (u32 i = 0; i < g_ui.doc_count && n < ARRAY_COUNT(paths); ++i) {
        const Session* s = g_ui.docs[i]->ses;
        if (!s || !s->loaded) continue;
        paths[n] = s->prog.path;
        members[n++] = s->member[0] ? s->member : nullptr;
    }
    if (!n) { ui_status("Open some files first."); return; }
    if (!s_pj.open && !start_implicit(paths[0])) return;
    const u32 before = ws_count(&s_pj.ws);
    for (u32 i = 0; i < n; ++i) ws_add(&s_pj.ws, paths[i], members[i]);
    s_map_count = 0;
    project_ui_sync();
    ui_status("%u open programs joined the project", ws_count(&s_pj.ws) - before);
}

static void save_project() {
    if (s_pj.implicit) {        // never saved: ask where
        ui_request_file_dialog(FD_SAVE_PROJECT);
        return;
    }
    char err[300];
    if (project_save(&s_pj.ws.project, err, sizeof(err))) ui_status("Saved %s", s_pj.ws.project.path);
    else ui_status("Can't save %s: %s", s_pj.ws.project.path, err);
}

bool project_ui_default_path(char* out, u32 cap) {
    if (!s_pj.open || !cap) return false;
    if (!s_pj.implicit) {
        snprintf(out, cap, "%s", s_pj.ws.project.path);
        return true;
    }
    if (!ws_count(&s_pj.ws)) return false;
    char bin[1024], db[1100];
    ws_paths(&s_pj.ws, 0, bin, sizeof(bin), db, sizeof(db));
    // <folder>\<program without extension>.pgproj
    const char* slash = strrchr(bin, '\\');
    const char* name = slash ? slash + 1 : bin;
    const char* dot = strrchr(name, '.');
    const int stem = dot && dot > name ? (int)(dot - name) : (int)strlen(name);
    snprintf(out, cap, "%.*s%.*s.pgproj", (int)(name - bin), bin, stem, name);
    return true;
}

// Writes the project to `path8`: the programs' paths are re-made relative to the new folder (their databases stay
// where they are), then the workspace keeps that path.
bool project_ui_save_as(const char* path8) {
    if (!s_pj.open) return false;
    Project np;
    if (!project_init(&np, path8)) return false;
    const Project* op = &s_pj.ws.project;
    bool ok = true;
    for (u32 i = 0; i < op->programs.count && ok; ++i) {
        char bin[1024], db[1100], def_db[1100];
        project_program_path(op, i, bin, sizeof(bin));
        project_db_path(op, i, db, sizeof(db));
        const char* member = project_member(op, i);
        u32 existing;
        const u32 id = project_add(&np, bin, &existing, member);
        ok = id == i;
        if (!ok) break;
        // A database somewhere else than its usual place keeps its (absolute) path.
        store_db_path(bin, member, def_db, sizeof(def_db));
        if (_stricmp(def_db, db)) np.programs.data[id].db = strpool_add(&np.pool, db);
    }
    char err[300] = {};
    if (ok) ok = project_save(&np, err, sizeof(err));
    if (!ok) {
        project_free(&np);
        ui_status("Can't save the project as %s%s%s", path8, err[0] ? ": " : "", err);
        return false;
    }
    project_free(&s_pj.ws.project);
    s_pj.ws.project = np;
    s_pj.implicit = false;
    s_map_count = 0;            // paths compare by full path: same programs, but recheck
    ui_status("Saved %s", path8);
    return true;
}

bool project_ui_follow(Rva insn, Rva target) {
    Session* s = ui_ses();
    const u32 id = program_of(s);
    if (id == WS_NONE) return false;
    project_ui_sync();
    ProgAddr t;
    const bool ok = (target != RVA_NONE && ws_resolve(&s_pj.ws, id, target, &t)) || (insn != RVA_NONE && ws_resolve(&s_pj.ws, id, insn, &t));
    if (!ok || t.prog == id) return false;
    char name[256];
    const char* n = ws_export_name(&s_pj.ws, t, name, sizeof(name));
    if (!open_program(t.prog, t.rva)) return false;
    ui_status("%s!%s", ws_name(&s_pj.ws, t.prog), n ? n : "?");
    return true;
}

// ---- panel ---------------------------------------------------------------------------------------------------

static void find_callers(u32 id, Rva func) {
    project_ui_sync();
    s_pj.callers_prog = id;
    s_pj.callers_func = func;
    const u32 n = ws_callers(&s_pj.ws, ProgAddr{ id, func }, s_pj.callers, CALLERS_MAX);
    s_pj.caller_count = n < CALLERS_MAX ? n : CALLERS_MAX;
    s_pj.callers_valid = true;
    snprintf(s_pj.msg, sizeof(s_pj.msg), "%u caller%s in other programs", n, n == 1 ? "" : "s");
}

static void draw_callers(Session* s, u32 id) {
    Nav* nv = ui_nav();
    if (!s || !s->an || !nv || id == WS_NONE) {
        ImGui::TextDisabled("Callers: open a program of the project.");
        return;
    }
    const u32 f = an_func_containing(s->an, nv->cursor);
    const Rva func = f != NONE ? s->an->funcs[f].start : nv->cursor;
    char name[256];
    const char* fname = f != NONE ? db_func_name(&s->db, s->an, f, name, sizeof(name)) : "the cursor";
    char label[320];
    snprintf(label, sizeof(label), "Callers of %s in other programs", fname);
    if (theme_button(label)) find_callers(id, func);
    if (!s_pj.callers_valid || s_pj.callers_prog != id || s_pj.callers_func != func) return;
    ImGui::SameLine();
    ImGui::TextDisabled("%s", s_pj.msg);
    if (!s_pj.caller_count) return;
    if (!ImGui::BeginTable("##callers", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Program", ImGuiTableColumnFlags_WidthStretch, 0.8f);
    ImGui::TableSetupColumn("Site", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 7.0f);
    ImGui::TableSetupColumn("Function", ImGuiTableColumnFlags_WidthStretch, 1.0f);
    theme_table_headers();
    ImGui::PushFont(ui_mono(), 0.0f);
    u32 go = NONE;
    for (u32 i = 0; i < s_pj.caller_count; ++i) {
        const ProgCaller& c = s_pj.callers[i];
        ImGui::PushID((int)i);
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        if (ImGui::Selectable(ws_name(&s_pj.ws, c.site.prog), false, ImGuiSelectableFlags_SpanAllColumns)) go = i;
        ImGui::TableNextColumn();
        const Program* p = ws_program(&s_pj.ws, c.site.prog);
        ImGui::Text("%llX", (unsigned long long)(p ? p->img.base + c.site.rva : c.site.rva));
        ImGui::TableNextColumn();
        const Analysis* ca = ws_analysis(&s_pj.ws, c.site.prog);
        const u32 cf = ca && c.func != RVA_NONE ? an_func_at(ca, c.func) : NONE;
        Database* cdb = ws_database(&s_pj.ws, c.site.prog);
        char fnb[256];
        ImGui::TextUnformatted(cf != NONE && cdb ? db_func_name(cdb, ca, cf, fnb, sizeof(fnb)) : "-");
        if (c.via_thunk) { ImGui::SameLine(); ImGui::TextDisabled("(thunk)"); }
        ImGui::PopID();
    }
    ImGui::PopFont();
    ImGui::EndTable();
    if (go != NONE) open_program(s_pj.callers[go].site.prog, s_pj.callers[go].site.rva);
}

void project_view_draw() {
    if (!ui_begin_panel(PANEL_PROJECT)) return;
    if (!s_pj.open) {
        ImGui::TextDisabled("No project. Open a .pgproj or several binaries at once (File > Open, drop), or:");
        if (theme_button("Project of this file + its libraries")) project_ui_from_current();
        if (g_ui.doc_count > 1) {
            ImGui::SameLine();
            if (theme_button("Project of the open tabs")) project_ui_add_open_tabs();
        }
        ImGui::End();
        return;
    }
    project_ui_sync();
    Workspace* ws = &s_pj.ws;
    const char* slash = strrchr(ws->project.path, '\\');
    ImGui::Text("%s", slash ? slash + 1 : ws->project.path);
    ImGui::SameLine();
    ImGui::TextDisabled("%u programs%s", ws_count(ws), s_pj.implicit ? " (not saved)" : "");
    if (theme_button("Save project")) save_project();
    ImGui::SameLine();
    if (theme_button("Save as...")) ui_request_file_dialog(FD_SAVE_PROJECT);
    ImGui::SameLine();
    if (theme_button("Close project")) { project_ui_close(); ImGui::End(); return; }
    ImGui::SameLine();
    if (theme_button("Add open tabs")) project_ui_add_open_tabs();
    Session* cur = ui_ses();
    const u32 cur_id = program_of(cur);
    // The tree takes what its rows need (at most half), the callers table the rest.
    f32 tree_h = ImGui::GetFrameHeightWithSpacing() * (f32)(ws_count(ws) + 2);
    if (tree_h > ImGui::GetContentRegionAvail().y * 0.5f) tree_h = ImGui::GetContentRegionAvail().y * 0.5f;
    if (ImGui::BeginChild("##progs", ImVec2(0.0f, tree_h), ImGuiChildFlags_Borders)) {
        u32 open_id = NONE;
        for (u32 id = 0; id < ws_count(ws); ++id) {
            ImGui::PushID((int)id);
            const bool shown = session_of_program(id) != nullptr;
            char label[400];
            snprintf(label, sizeof(label), "%s%s", ws_name(ws, id), shown ? "  [open]" : "");
            ImGuiTreeNodeFlags fl = ImGuiTreeNodeFlags_OpenOnArrow | ImGuiTreeNodeFlags_SpanAvailWidth;
            if (id == cur_id) fl |= ImGuiTreeNodeFlags_Selected;
            const bool node = ImGui::TreeNodeEx("##p", fl, "%s", label);
            if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) open_id = id;
            if (node) {
                WsDep deps[64];
                u32 nd = ws_dependencies(ws, id, deps, 64);
                if (nd > 64) nd = 64;
                if (!nd) ImGui::TextDisabled("no dependencies");
                for (u32 k = 0; k < nd; ++k) {
                    ImGui::PushID((int)k);
                    if (deps[k].prog != WS_NONE) {
                        char dl[300];
                        if (deps[k].dynamic)
                            snprintf(dl, sizeof(dl), "%s  (%u imports, %u run-time lookups)%s", deps[k].lib, deps[k].imports,
                                     deps[k].dynamic, deps[k].runtime ? "  [LoadLibrary]" : "");
                        else snprintf(dl, sizeof(dl), "%s  (%u imports)%s", deps[k].lib, deps[k].imports, deps[k].runtime ? "  [LoadLibrary]" : "");
                        if (ImGui::Selectable(dl, false, ImGuiSelectableFlags_AllowDoubleClick) && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))
                            open_id = deps[k].prog;
                    } else {
                        ImGui::TextDisabled("%s  (not in the project)%s", deps[k].lib, deps[k].runtime ? "  [LoadLibrary]" : "");
                    }
                    ImGui::PopID();
                }
                ImGui::TreePop();
            }
            ImGui::PopID();
        }
        if (open_id != NONE) open_program(open_id, RVA_NONE);
    }
    ImGui::EndChild();
    draw_callers(cur, cur_id);
    ImGui::End();
}

const char* project_ui_state() {
    static char buf[200];
    if (!s_pj.open) return "-";
    u32 attached = 0;
    for (u32 i = 0; i < PROJ_MAX_PROGS; ++i) attached += s_pj.attached_gen[i] != 0;
    snprintf(buf, sizeof(buf), "programs=%u attached=%u current=%d callers=%d implicit=%d path=%s", ws_count(&s_pj.ws), attached,
             (int)program_of(ui_ses()), s_pj.callers_valid ? (int)s_pj.caller_count : -1, s_pj.implicit, s_pj.ws.project.path);
    return buf;
}
