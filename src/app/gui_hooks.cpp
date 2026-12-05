// The GUI's command hooks (api/ui_hooks.h, DESIGN.md §6.9): gui_state / gui_goto / gui_tab and open_binary from the
// palette or an attached MCP agent read and drive the tabs, cursor and panels the user sees. They run on the UI
// thread between frames (MCP jobs) or inside one (the palette): nothing here calls ImGui; panel focus is requested
// through Ui.focus_pending and applied at the panel's next Begin.
#include "api/ui_hooks.h"
#include "app/ui.h"
#include "zc/str.h"
#include <stdio.h>
#include <string.h>

static u32 hook_tab_count(void*) {
    return g_ui.doc_count;
}

static bool hook_tab_info(void*, u32 i, CmdUiTab* out) {
    *out = {};
    if (i >= g_ui.doc_count) return false;
    const Doc* d = g_ui.docs[i];
    const Session* s = d->ses;
    strncpy_s(out->name, d->name, _TRUNCATE);
    strncpy_s(out->path, s->prog.path, _TRUNCATE);
    strncpy_s(out->member, s->member, _TRUNCATE);
    out->active = i == g_ui.cur;
    out->busy = session_busy(s);
    out->state = !s->loaded ? CUT_CLOSED : !s->an ? CUT_ANALYSING : session_is_preview(s) ? CUT_PREVIEW : CUT_READY;
    return true;
}

// The disassembly selection of a listing as an address range (C mode selections are by C line: not reported).
static void listing_selection(const Session* s, const Nav* nv, Rva* lo, Rva* hi) {
    ListingIndex* ix = s->lix;
    if (!ix || nv->c_mode || !nv->sel.set || sel_empty(&nv->sel) || nv->sel.cursor != nv->cursor) return;
    SelPos first, last;
    sel_ends(&nv->sel, &first, &last);
    if (first.line >= ix->line_count || last.line >= ix->line_count) return;
    const LsLine* a = listing_line(ix, first.line);
    if (!a) return;
    const Rva start = a->rva;
    const LsLine* b = listing_line(ix, last.line);
    if (!b || b->rva < start) return;
    *lo = start;
    *hi = b->rva + (b->size ? b->size : 1);
}

static bool hook_view(void*, CmdUiView* v) {
    *v = {};
    v->cursor = v->sel_lo = v->sel_hi = v->decomp_func = v->decomp_rva = RVA_NONE;
    v->decomp_line = -1;
    if (g_ui.focus < PANEL_COUNT) strncpy_s(v->focus, panel_name(g_ui.focus), _TRUNCATE);
    const Doc* d = ui_doc();
    const Session* s = ui_ses();
    const Nav* nv = ui_nav();
    if (!d || !s || !nv) return false;
    v->cursor = nv->cursor;
    v->listing = d->active < MAX_LISTINGS ? d->active : 0;
    v->c_mode = nv->c_mode;
    v->back = nv->back_count;
    v->fwd = nv->fwd_count;
    listing_selection(s, nv, &v->sel_lo, &v->sel_hi);
    const bool* dec_open = ui_panel_open(PANEL_DECOMP);
    if (dec_open && *dec_open && ui_panel_available(PANEL_DECOMP))
        v->decomp = decomp_ui_cursor(&v->decomp_func, &v->decomp_line, &v->decomp_rva, v->decomp_text, sizeof(v->decomp_text));
    return true;
}

// Brings a panel to the front at its next Begin (reopened when it was closed).
static void focus_later(u8 p) {
    if (p == PANEL_DECOMP && !ui_panel_available(p)) {     // languages without the panel: the listing in C mode
        const Doc* d = ui_doc();
        if (Nav* nv = ui_nav()) listing_view_set_c(nv, true);
        p = (u8)(PANEL_LISTING + (d && g_ui.listing_open[d->active] ? d->active : 0));
    }
    bool* open = ui_panel_open(p);
    if (!open || !ui_panel_available(p)) return;
    *open = true;
    g_ui.focus_pending[p] = true;
}

static bool hook_navigate(void*, Rva rva, u8 panel, char* err, u32 err_cap) {
    const Session* s = ui_ses();
    Nav* nv = ui_nav();
    if (!s || !s->loaded || !nv) {
        snprintf(err, err_cap, "no file is open in the GUI");
        return false;
    }
    if (rva >= s->prog.img.mem_size) {
        snprintf(err, err_cap, "address outside the image");
        return false;
    }
    nav_jump(nv, rva);
    const Doc* d = ui_doc();
    const u8 listing = (u8)(PANEL_LISTING + (g_ui.listing_open[d->active] ? d->active : 0));
    switch (panel) {
        case CUP_DECOMPILER:
            decomp_ui_reveal();         // the panel moves to the statement even when it has the focus
            focus_later(PANEL_DECOMP);
            break;
        case CUP_GRAPH: focus_later(PANEL_GRAPH); break;
        case CUP_HEX: focus_later(PANEL_HEX); break;
        default: focus_later(listing); break;
    }
    return true;
}

static bool hook_select_tab(void*, u32 i) {
    if (i >= g_ui.doc_count) return false;
    ui_select_tab(i);
    return true;
}

static bool hook_open_file(void*, const char* path, const LoadOptions* opts, bool* already_open, char* err, u32 err_cap) {
    wchar_t w[1024];
    if (!path || !path[0] || !wide_from_utf8(w, ARRAY_COUNT(w), path)) {
        snprintf(err, err_cap, "bad path");
        return false;
    }
    const u32 before = g_ui.doc_count;
    if (!ui_open_quiet(w, opts, err, err_cap)) return false;
    *already_open = g_ui.doc_count == before;
    return true;
}

CmdUi* gui_cmd_ui() {
    static CmdUi ui = { nullptr, hook_tab_count, hook_tab_info, hook_view, hook_navigate, hook_select_tab, hook_open_file };
    return &ui;
}
