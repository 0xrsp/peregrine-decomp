// Types panel (M6): the bundled type libraries for the current file's ABI (win32 + ucrt, posix, uefi) shown with the
// types agent's types_view_draw; `Y` sets a function prototype at the cursor through the `proto` command row
// (prefilled with the user's prototype, else the library's). Typing data items waits for the types agent's
// apply-type rows (PLAN.md M6).
#include "app/theme.h"
#include "app/types_view.h"
#include "app/ui.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

namespace {
struct TypesUi {
    TypeLibSet libs;
    Abi abi;
    bool loaded;
    int sel;
    TypesViewState view;
};
}  // namespace
static TypesUi s_ty;

static void ensure_libs(Abi abi) {
    if (s_ty.loaded && s_ty.abi == abi) return;
    if (s_ty.loaded) typelibs_close(&s_ty.libs);
    s_ty.libs = {};
    typelibs_open(&s_ty.libs, abi);
    types_view_free(&s_ty.view);
    s_ty.view = {};
    s_ty.abi = abi;
    s_ty.loaded = true;
    s_ty.sel = 0;
}

void types_ui_shutdown() {
    if (s_ty.loaded) typelibs_close(&s_ty.libs);
    types_view_free(&s_ty.view);
    s_ty = {};
}

void types_panel_draw() {
    if (!ui_begin_panel(PANEL_TYPES)) return;
    Session* s = ui_ses();
    if (!s || !s->loaded) { ImGui::TextDisabled("No file open."); ImGui::End(); return; }
    ensure_libs(s->prog.img.abi);
    if (!s_ty.libs.count) {
        char dir[512] = {};
        typelib_dir(dir, sizeof(dir));
        ImGui::TextDisabled("No bundled type library for %s (looked in %s).", abi_name(s->prog.img.abi), dir[0] ? dir : "typelibs/");
        ImGui::End();
        return;
    }
    if (s_ty.sel >= (int)s_ty.libs.count) s_ty.sel = 0;
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 10.0f);
    if (ImGui::BeginCombo("##lib", s_ty.libs.libs[s_ty.sel].name[0] ? s_ty.libs.libs[s_ty.sel].name : "library")) {
        for (u32 i = 0; i < s_ty.libs.count; ++i) {
            char label[96];
            snprintf(label, sizeof(label), "%s (%u types)##%u", s_ty.libs.libs[i].name, types_count(&s_ty.libs.libs[i]), i);
            if (ImGui::Selectable(label, s_ty.sel == (int)i)) {
                s_ty.sel = (int)i;
                s_ty.view.selected = 0;
            }
        }
        ImGui::EndCombo();
    }
    ImGui::SameLine();
    char keys[64];
    ImGui::TextDisabled("%s: set the function type at the cursor", cmd_keys(CMD_SET_TYPE, keys, sizeof(keys)));
    types_view_draw(&s_ty.libs.libs[s_ty.sel], &s_ty.view, ui_mono());
    ImGui::End();
}

void types_ui_set_type() {
    Session* s = ui_ses();
    Nav* nv = ui_nav();
    if (!s || !s->an || !nv) return;
    const u32 f = an_func_containing(s->an, nv->cursor);
    if (f == NONE) {
        ui_status("Data types: applying a type to data comes with the type manager's apply command (M6).");
        return;
    }
    const Rva start = s->an->funcs[f].start;
    // Prefill: the user's prototype, else the library's for the function's name, else "int name()".
    char proto[512] = {}, name[256];
    const char* fname = db_func_name(&s->db, s->an, f, name, sizeof(name));
    if (const UserRec* r = db_find(&s->db, UT_PROTO, start)) {
        strncpy_s(proto, db_str(&s->db, r->v0), _TRUNCATE);
    } else {
        ensure_libs(s->prog.img.abi);
        const TypeTable* lib = nullptr;
        const u32 d = typelibs_find_proto(&s_ty.libs, fname, &lib);
        if (lib && d < lib->decls.count) types_print(lib, lib->decls.data[d].type, fname, proto, sizeof(proto));
        else snprintf(proto, sizeof(proto), "int %s()", fname);
    }
    edit_ui_open_popup(EP_PROTO, start, proto);
}
