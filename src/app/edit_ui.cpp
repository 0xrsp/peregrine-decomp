// Edits from the GUI (M3): rename / comment popups, bookmark, undo / redo, define code / data / string, undefine,
// create function, and the command palette over the api/ command table. Everything runs as command lines through
// the current session's CmdCtx (cmd_run_line), so the GUI, the CLI and MCP agents share validation, undo groups
// and re-analysis; the listing picks the change up from the database version (listing_recount).
#include "app/listing.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/timer.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static char s_status[300];
static f64 s_status_until;

void ui_status(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(s_status, sizeof(s_status), fmt, ap);
    va_end(ap);
    s_status_until = timer_now() + 6.0;
}

const char* ui_status_text() {
    return s_status[0] && timer_now() < s_status_until ? s_status : "";
}

void ui_quote(const char* in, char* out, u32 cap) {
    u32 n = 0;
    if (cap < 3) { if (cap) out[0] = 0; return; }
    out[n++] = '"';
    for (const char* p = in; *p && n + 3 < cap; ++p) {
        if (*p == '"' || *p == '\\') out[n++] = '\\';
        out[n++] = *p == '\n' || *p == '\r' ? ' ' : *p;
    }
    out[n++] = '"';
    out[n] = 0;
}

// Output of the last palette command (shown in the "Command output" window).
static Vec<char> s_output;
static bool s_output_open;

static bool run_line(const char* line, bool keep_output) {
    Session* s = ui_ses();
    if (!s || !s->loaded) { ui_status("No file open."); return false; }
    CmdOut out;
    out_init(&out, false, 256 * 1024);
    const bool ok = cmd_run_line(&s->ctx, line, &out);
    if (!ok) {
        ui_status("%s: %s", line, out.err[0] ? out.err : "failed");
    } else {
        // First line of the output as the status message.
        u32 n = 0;
        while (n < out.buf.count && out.buf.data[n] != '\n' && n < sizeof(s_status) - 1) ++n;
        ui_status("%.*s", (int)n, out.buf.data ? out.buf.data : "");
    }
    if (keep_output) {
        s_output.count = 0;
        char head[600];
        int hn = snprintf(head, sizeof(head), "> %s\n", line);
        if (hn < 0) hn = 0;
        if (hn >= (int)sizeof(head)) hn = (int)sizeof(head) - 1;
        for (int i = 0; i < hn; ++i) vec_push(&s_output, head[i]);
        if (!ok) {
            for (const char* p = out.err; *p; ++p) vec_push(&s_output, *p);
            vec_push(&s_output, '\n');
        }
        for (u32 i = 0; i < out.buf.count; ++i) vec_push(&s_output, out.buf.data[i]);
        vec_push(&s_output, '\0');
        s_output_open = true;
    }
    out_free(&out);
    return ok;
}

bool ui_run_args(const char* cmd, u32 argc, const char* const* argv) {
    Session* s = ui_ses();
    if (!s || !s->loaded) { ui_status("No file open."); return false; }
    const CmdDesc* c = cmd_find(cmd);
    if (!c || argc > 16) { ui_status("unknown command '%s'", cmd); return false; }
    char* words[16];
    for (u32 i = 0; i < argc; ++i) words[i] = (char*)argv[i];
    CmdArgs args;
    char err[256];
    CmdOut out;
    out_init(&out, false, 64 * 1024);
    bool ok = cmd_parse_argv(c, (int)argc, words, &args, err, sizeof(err));
    if (!ok) snprintf(out.err, sizeof(out.err), "%s", err);
    else ok = cmd_invoke(&s->ctx, c, &args, &out);
    if (!ok) ui_status("%s: %s", cmd, out.err[0] ? out.err : "failed");
    else {
        u32 n = 0;
        while (n < out.buf.count && out.buf.data[n] != '\n' && n < sizeof(s_status) - 1) ++n;
        ui_status("%.*s", (int)n, out.buf.data ? out.buf.data : "");
    }
    out_free(&out);
    return ok;
}

bool ui_run(const char* fmt, ...) {
    char line[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    return run_line(line, false);
}

// ---- popups ----------------------------------------------------------------------------------------

namespace {
enum Popup : u8 { POP_NONE, POP_RENAME, POP_COMMENT, POP_COMMENT_PRE, POP_BOOKMARK, POP_PALETTE, POP_COMMENT_DECOMP, POP_PROTO, POP_DATA_TYPE,
                  POP_ARRAY, POP_VAR, POP_COUNT };
const char* const POPUP_TITLES[POP_COUNT] = { "", "Rename", "Comment", "Comment above", "Bookmark", "Command palette", "Comment (decompiler)",
                                              "Function type", "Data type", "Array", "Rename variable" };
}  // namespace
namespace {
struct EditUi {
    u8 request;             // popup to open next frame
    u8 open;                // popup open now
    Rva target;
    char buf[1024];
    char aux[256];          // POP_ARRAY: element type
    // palette
    char filter[128];
    i32 sel;
    const CmdDesc* cmd;     // chosen command: the argument form
    char args[MAX_ARGS][512];
    bool flags[MAX_ARGS];
    bool focus_form;
    u32 focus_arg;          // the form field that gets the keyboard first (the first empty one)
};
}  // namespace
static EditUi s_e;

static Rva cursor_item() {
    Session* s = ui_ses();
    Nav* nv = ui_nav();
    if (!s || !nv) return RVA_NONE;
    Rva start = nv->cursor;
    u32 size;
    if (s->lix && listing_item_at(s->lix, nv->cursor, &start, &size)) return start;
    return nv->cursor;
}

static u8 comment_kind_of(u8 popup) {
    return popup == POP_COMMENT ? CMT_EOL : popup == POP_COMMENT_DECOMP ? CMT_DECOMP : CMT_PRE;
}

static void open_text_popup(u8 kind, Rva target, const char* prefill = nullptr, const char* aux = nullptr) {
    Session* s = ui_ses();
    if (!s || !s->an || target == RVA_NONE) return;
    s_e.request = kind;
    s_e.target = target;
    s_e.buf[0] = 0;
    strncpy_s(s_e.aux, aux ? aux : "", _TRUNCATE);
    char name[256];
    if (prefill) {
        strncpy_s(s_e.buf, prefill, _TRUNCATE);
    } else if (kind == POP_RENAME) {
        const char* n = db_name_at(&s->db, s->an, target, name, sizeof(name));
        if (n) strncpy_s(s_e.buf, n, _TRUNCATE);
    } else if (kind == POP_BOOKMARK) {
        if (const UserRec* r = db_find(&s->db, UT_BOOKMARK, target))
            if (r->v0) strncpy_s(s_e.buf, db_str(&s->db, r->v0), _TRUNCATE);
    } else if (kind == POP_PROTO) {
        if (const UserRec* r = db_find(&s->db, UT_PROTO, target)) strncpy_s(s_e.buf, db_str(&s->db, r->v0), _TRUNCATE);
    } else {
        const char* c = db_comment_at(&s->db, target, comment_kind_of(kind));
        if (c) strncpy_s(s_e.buf, c, _TRUNCATE);
    }
}

void edit_ui_open_popup(u8 which, Rva target, const char* prefill, const char* aux) {
    static const u8 map[EP_COUNT] = { POP_RENAME, POP_COMMENT, POP_COMMENT_PRE, POP_COMMENT_DECOMP, POP_BOOKMARK, POP_PROTO, POP_DATA_TYPE, POP_ARRAY, POP_VAR };
    if (which < EP_COUNT) open_text_popup(map[which], target, prefill, aux);
}

static u64 va_of(Rva rva) { return ui_va(rva); }

void edit_ui_command(u8 cmd) {
    Session* s = ui_ses();
    if (cmd == CMD_PALETTE) {
        s_e.request = POP_PALETTE;
        s_e.filter[0] = 0;
        s_e.sel = 0;
        s_e.cmd = nullptr;
        return;
    }
    if (!s || !s->an) { ui_status("Wait for the analysis to finish."); return; }
    const Rva item = cursor_item();
    switch (cmd) {
        case CMD_RENAME: {
            const Rva t = listing_view_token_target();
            open_text_popup(POP_RENAME, t != RVA_NONE ? t : item);
            break;
        }
        case CMD_COMMENT: open_text_popup(POP_COMMENT, item); break;
        case CMD_COMMENT_PRE: open_text_popup(POP_COMMENT_PRE, item); break;
        case CMD_BOOKMARK: open_text_popup(POP_BOOKMARK, item); break;
        case CMD_UNDO: ui_run("undo"); break;
        case CMD_REDO: ui_run("redo"); break;
        case CMD_DEFINE_CODE: ui_run("define 0x%llX code", va_of(item)); break;
        case CMD_DEFINE_DATA: {
            // Again on data: the next element size (byte, word, dword, qword).
            u32 elem = 1;
            const UserRec* d = db_find(&s->db, UT_DEFINE, item);
            if (d && (d->v0 & 0xFF) == DEF_DATA) {
                const u32 e = (d->v0 >> 8) & 0xFF;
                elem = e == 1 ? 2 : e == 2 ? 4 : e == 4 ? 8 : 1;
            }
            ui_run("define 0x%llX data --elem %u --size %u", va_of(item), elem, elem);
            break;
        }
        case CMD_DEFINE_STRING: ui_run("define 0x%llX string", va_of(item)); break;
        case CMD_UNDEFINE: ui_run("define 0x%llX undefine", va_of(item)); break;
        case CMD_CREATE_FUNCTION: ui_run("create_function 0x%llX", va_of(ui_nav()->cursor)); break;
        default: break;
    }
}

const char* edit_ui_state() {
    static const char* const names[] = { "-", "rename", "comment", "comment_pre", "bookmark", "palette", "comment_decomp", "proto", "data_type", "array", "var" };
    return names[s_e.open < ARRAY_COUNT(names) ? s_e.open : 0];
}

static void draw_text_popup() {
    const char* title = POPUP_TITLES[s_e.open < POP_COUNT ? s_e.open : 0];
    ImGui::SetNextWindowSize(ImVec2(ImGui::GetFontSize() * 32.0f, 0.0f));
    if (!ImGui::BeginPopupModal(title, nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoSavedSettings)) {
        s_e.open = POP_NONE;
        return;
    }
    Session* s = ui_ses();
    if (s_e.open == POP_ARRAY) ImGui::TextDisabled("%llX  %s[count]", (unsigned long long)va_of(s_e.target), s_e.aux);
    else if (s_e.open == POP_VAR) ImGui::TextDisabled("variable of %llX", (unsigned long long)va_of(s_e.target));
    else if (s_e.open == POP_BOOKMARK) {
        char name[256];
        const char* n = s && s->an ? db_name_at(&s->db, s->an, s_e.target, name, sizeof(name)) : nullptr;
        if (n && n[0]) ImGui::TextDisabled("%llX  %s", (unsigned long long)va_of(s_e.target), n);
        else ImGui::TextDisabled("%llX", (unsigned long long)va_of(s_e.target));
    } else ImGui::TextDisabled("%llX", (unsigned long long)va_of(s_e.target));
    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    ImGui::SetNextItemWidth(-FLT_MIN);
    ImGui::PushFont(ui_mono(), 0.0f);
    const ImGuiInputTextFlags in_flags = ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll;
    const bool enter = s_e.open == POP_BOOKMARK
        ? ImGui::InputTextWithHint("##text", "Optional note", s_e.buf, sizeof(s_e.buf), in_flags)
        : ImGui::InputText("##text", s_e.buf, sizeof(s_e.buf), in_flags);
    ImGui::PopFont();
    ImGui::TextDisabled(s_e.open == POP_RENAME ? "Enter: rename (empty: back to the automatic name)  Esc: cancel"
                        : s_e.open == POP_BOOKMARK ? "Note (optional)  Enter: save  Esc: cancel"
                        : s_e.open == POP_PROTO ? "C prototype, e.g. int __fastcall f(char* s)  Enter: set (empty: remove)"
                        : s_e.open == POP_DATA_TYPE ? "C type, e.g. GUID, struct _IMAGE_DOS_HEADER, DWORD[4]  Enter: apply (empty: remove)"
                        : s_e.open == POP_ARRAY ? "Number of elements  Enter: apply  Esc: cancel"
                        : s_e.open == POP_VAR ? "Variable name (stack slots also show in the listing and Stack frame)  Enter: rename (empty: automatic)"
                                                : "Enter: set (empty: remove)  Esc: cancel");
    const bool has_bookmark = s_e.open == POP_BOOKMARK && s && db_find(&s->db, UT_BOOKMARK, s_e.target) != nullptr;
    bool apply = enter || theme_button_primary("OK");
    bool remove = false;
    if (has_bookmark) {
        ImGui::SameLine();
        remove = theme_button("Remove");
    }
    ImGui::SameLine();
    bool close = theme_button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape);
    if (remove && s) {
        ui_run("bookmark 0x%llX --remove", va_of(s_e.target));
        close = true;
    } else if (apply && s) {
        char q[1200];
        ui_quote(s_e.buf, q, sizeof(q));
        if (s_e.open == POP_RENAME) ui_run("rename 0x%llX %s", va_of(s_e.target), q);
        else if (s_e.open == POP_BOOKMARK) ui_run("bookmark 0x%llX %s", va_of(s_e.target), q);
        else if (s_e.open == POP_PROTO) ui_run("set_proto 0x%llX %s", va_of(s_e.target), q);
        else if (s_e.open == POP_DATA_TYPE) ui_run("apply_type 0x%llX %s", va_of(s_e.target), s_e.buf);
        else if (s_e.open == POP_VAR) {
            decomp_rename_var_key(s_e.target, s_e.aux, s_e.buf);
        } else if (s_e.open == POP_ARRAY) {
            char* end = nullptr;
            const unsigned long n = strtoul(s_e.buf, &end, 0);
            if (n && end && !*end) ui_run("apply_type 0x%llX %s[%lu]", va_of(s_e.target), s_e.aux, n);
            else ui_status("Array: '%s' is not a count.", s_e.buf);
        }
        else ui_run("comment 0x%llX %s --kind %s", va_of(s_e.target), q, comment_kind_name(comment_kind_of(s_e.open)));
        close = true;
    }
    if (close) {
        ImGui::CloseCurrentPopup();
        s_e.open = POP_NONE;
    }
    ImGui::EndPopup();
}

// ---- command palette -------------------------------------------------------------------------------

static bool prefix_of(const char* s, const char* f) {
    return !_strnicmp(s, f, strlen(f));
}

// 0 = a name starts with the filter, 1 = a name contains it, 2 = the help does, 3 = no match.
static u32 palette_score(const CmdDesc* c, const char* f) {
    if (prefix_of(c->name, f) || prefix_of(cmd_cli_name(c), f)) return 0;
    if (text_matches(c->name, f) || text_matches(cmd_cli_name(c), f)) return 1;
    return text_matches(c->help, f) ? 2 : 3;
}

static void choose(const CmdDesc* c) {
    s_e.cmd = c;
    s_e.focus_form = true;
    Nav* nv = ui_nav();
    for (u32 i = 0; i < c->arg_count && i < MAX_ARGS; ++i) {
        s_e.args[i][0] = 0;
        s_e.flags[i] = false;
        if (c->args[i].type == ARG_ADDR && nv && ui_ses() && ui_ses()->loaded)     // the cursor as the default address
            snprintf(s_e.args[i], sizeof(s_e.args[i]), "0x%llX", (unsigned long long)va_of(nv->cursor));
    }
    // Keyboard on the first empty text field (the address is usually filled in), else the first one.
    s_e.focus_arg = NONE;
    for (u32 i = 0; i < c->arg_count && i < MAX_ARGS && s_e.focus_arg == NONE; ++i)
        if (c->args[i].type != ARG_BOOL && !s_e.args[i][0]) s_e.focus_arg = i;
    for (u32 i = 0; i < c->arg_count && i < MAX_ARGS && s_e.focus_arg == NONE; ++i)
        if (c->args[i].type != ARG_BOOL) s_e.focus_arg = i;
}

// The form as a CLI line: positional arguments in order, then --name value / --flag.
static void build_line(char* line, u32 cap) {
    if (!cap) return;
    const CmdDesc* c = s_e.cmd;
    int w = snprintf(line, cap, "%s", cmd_cli_name(c));
    u32 n = w < 0 ? 0 : (u32)w >= cap ? cap - 1 : (u32)w;
    char q[1200];
    for (u32 pass = 0; pass < 2; ++pass)
        for (u32 i = 0; i < c->arg_count && i < MAX_ARGS && n + 1 < cap; ++i) {
            const ArgDesc& a = c->args[i];
            const bool pos = (a.flags & ARGF_POSITIONAL) != 0;
            if ((pass == 0) != pos) continue;
            if (a.type == ARG_BOOL) {
                if (s_e.flags[i]) {
                    w = snprintf(line + n, cap - n, " --%s", a.name);
                    if (w > 0) n = (u32)w >= cap - n ? cap - 1 : n + (u32)w;
                }
                continue;
            }
            if (!s_e.args[i][0] && !(pos && (a.flags & ARGF_REQUIRED))) continue;
            ui_quote(s_e.args[i], q, sizeof(q));
            w = pos ? snprintf(line + n, cap - n, " %s", q) : snprintf(line + n, cap - n, " --%s %s", a.name, q);
            if (w > 0) n = (u32)w >= cap - n ? cap - 1 : n + (u32)w;
        }
}

static void draw_palette() {
    const f32 em = ImGui::GetFontSize();
    ImGui::SetNextWindowSize(ImVec2(em * 44.0f, 0.0f));
    if (!ImGui::BeginPopupModal("Command palette", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoSavedSettings)) {
        s_e.open = POP_NONE;
        return;
    }
    bool close = false;
    if (!s_e.cmd) {
        // Choose a command.
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        ImGui::SetNextItemWidth(-FLT_MIN);
        if (ImGui::InputTextWithHint("##filter", "Type to filter commands", s_e.filter, sizeof(s_e.filter))) s_e.sel = 0;
        const CmdDesc* shown[256];
        u32 n = 0;
        // Best first: name prefix, then name substring, then help text.
        for (u32 pass = 0; pass < 3; ++pass)
            for (u32 i = 0; i < cmd_count() && n < ARRAY_COUNT(shown); ++i) {
                const CmdDesc* c = cmd_at(i);
                if (palette_score(c, s_e.filter) == pass) shown[n++] = c;
            }
        if (ImGui::IsKeyPressed(ImGuiKey_DownArrow) && s_e.sel + 1 < (i32)n) ++s_e.sel;
        if (ImGui::IsKeyPressed(ImGuiKey_UpArrow) && s_e.sel > 0) --s_e.sel;
        if (s_e.sel >= (i32)n) s_e.sel = n ? (i32)n - 1 : 0;
        const bool enter = ImGui::IsKeyPressed(ImGuiKey_Enter) || ImGui::IsKeyPressed(ImGuiKey_KeypadEnter);
        if (ImGui::BeginChild("##cmds", ImVec2(0, em * 18.0f), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoNav)) {
            for (u32 i = 0; i < n; ++i) {
                ImGui::PushID((int)i);
                char label[160];
                snprintf(label, sizeof(label), "%-14s %s", cmd_cli_name(shown[i]), shown[i]->name);
                ImGui::PushFont(ui_mono(), 0.0f);
                const bool clicked = ImGui::Selectable(label, s_e.sel == (i32)i);
                ImGui::PopFont();
                if (s_e.sel == (i32)i) ImGui::SetItemDefaultFocus();
                if (s_e.sel == (i32)i && (ImGui::IsKeyPressed(ImGuiKey_DownArrow) || ImGui::IsKeyPressed(ImGuiKey_UpArrow)))
                    ImGui::ScrollToItem(ImGuiScrollFlags_KeepVisibleEdgeY);
                if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) ImGui::SetTooltip("%s", shown[i]->help);
                if (clicked) s_e.sel = (i32)i;
                if (clicked && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) choose(shown[i]);
                ImGui::PopID();
            }
        }
        ImGui::EndChild();
        if (n && (u32)s_e.sel < n) ImGui::TextWrapped("%s", shown[s_e.sel]->help);
        if ((enter || theme_button_primary("Choose")) && n && (u32)s_e.sel < n) choose(shown[s_e.sel]);
        ImGui::SameLine();
        if (theme_button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) close = true;
    } else {
        // Argument form.
        const CmdDesc* c = s_e.cmd;
        ImGui::PushFont(g_fonts.medium, 0.0f);
        ImGui::TextUnformatted(cmd_cli_name(c));
        ImGui::PopFont();
        ImGui::SameLine();
        ImGui::TextDisabled("%s", c->name);
        ImGui::PushTextWrapPos(em * 42.0f);
        ImGui::TextDisabled("%s", c->help);
        ImGui::PopTextWrapPos();
        bool enter = false;
        for (u32 i = 0; i < c->arg_count && i < MAX_ARGS; ++i) {
            const ArgDesc& a = c->args[i];
            ImGui::PushID((int)i);
            if (a.type == ARG_BOOL) {
                ImGui::Checkbox(a.name, &s_e.flags[i]);
            } else {
                if (s_e.focus_form && i == s_e.focus_arg) ImGui::SetKeyboardFocusHere();
                ImGui::SetNextItemWidth(em * 22.0f);
                ImGui::PushFont(ui_mono(), 0.0f);
                enter |= ImGui::InputText("##v", s_e.args[i], sizeof(s_e.args[i]), ImGuiInputTextFlags_EnterReturnsTrue);
                ImGui::PopFont();
                ImGui::SameLine();
                ImGui::Text("%s%s", a.name, (a.flags & ARGF_REQUIRED) ? " *" : "");
            }
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort)) ImGui::SetTooltip("%s", a.help);
            ImGui::PopID();
        }
        s_e.focus_form = false;
        char line[2048];
        build_line(line, sizeof(line));
        ImGui::PushFont(ui_mono(), 0.0f);
        ImGui::TextDisabled("> %s", line);
        ImGui::PopFont();
        if (enter || theme_button_primary("Run")) {
            run_line(line, true);
            close = true;
        }
        ImGui::SameLine();
        if (theme_button("Back")) s_e.cmd = nullptr;
        ImGui::SameLine();
        if (theme_button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) close = true;
    }
    if (close) {
        ImGui::CloseCurrentPopup();
        s_e.open = POP_NONE;
    }
    ImGui::EndPopup();
}

static void draw_output() {
    if (!s_output_open) return;
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowSize(ImVec2(ImGui::GetFontSize() * 50.0f, ImGui::GetFontSize() * 24.0f), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + vp->WorkSize.x * 0.5f, vp->WorkPos.y + vp->WorkSize.y * 0.5f), ImGuiCond_FirstUseEver,
                            ImVec2(0.5f, 0.5f));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 1.0f);
    if (ImGui::Begin("Command output", &s_output_open)) {
        ImGui::PushFont(ui_mono(), 0.0f);
        if (s_output.count) ImGui::TextUnformatted(s_output.data, s_output.data + s_output.count - 1);
        ImGui::PopFont();
    }
    ImGui::End();
    ImGui::PopStyleVar();
}

void edit_ui_draw() {
    if (s_e.request) {
        s_e.open = s_e.request;
        s_e.request = POP_NONE;
        ImGui::OpenPopup(POPUP_TITLES[s_e.open < POP_COUNT ? s_e.open : 0]);
    }
    if (s_e.open == POP_PALETTE) draw_palette();
    else if (s_e.open) draw_text_popup();
    draw_output();
}
