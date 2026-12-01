// Hex panel: the whole image (headers, segments, gaps) as 16-byte rows, virtualized like the listing (u32 top row,
// 64-bit scrollbar). Follows the active listing's cursor: the item under the cursor is highlighted and kept in
// view; clicking a byte (or moving with the keys while the panel has focus) moves the listing's cursor there.
#include "app/listing.h"
#include "app/theme.h"
#include "app/ui.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <math.h>
#include <stdio.h>

static u32 s_page = 16;         // visible rows (measured while drawing)
static int s_nibble = -1;       // hex editing: first digit typed at s_nibble_at, -1 = none
static Rva s_nibble_at;

static ImU32 byte_color(const Analysis* a, Rva rva, u8 v) {
    const u8 f = a->bytes[rva];
    if (f & BF_OVERLAP) return g_syn.trap;      // shared by two instruction streams (anti-disassembly)
    if (f & (BF_CODE | BF_CODE_TAIL)) return g_syn.name;
    if (f & BF_STRING) return g_syn.string;
    if (f & (BF_DATA | BF_XREF_TO)) return g_syn.func;
    return v ? g_syn.text : g_syn.faint;
}

void hex_view_draw() {
    if (!ui_begin_panel(PANEL_HEX)) return;
    Doc* d = ui_doc();
    Session* s = d ? d->ses : nullptr;
    if (!s || !s->lix) { ui_waiting_text(); ImGui::End(); return; }
    const Analysis* a = s->an;
    const Image* img = &s->prog.img;
    Nav* nv = ui_nav();
    const u32 digits = s->lix->addr_digits;

    ImGui::PushFont(ui_mono(), 0.0f);
    const f32 cw = ImGui::CalcTextSize("0").x;
    const f32 lh = floorf(ImGui::GetFontSize() * 1.25f + 0.5f);
    const f32 pad = floorf((lh - ImGui::GetFontSize()) * 0.5f);
    const f32 sc = theme_scale();
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 avail = ImGui::GetContentRegionAvail();
    const f32 sb_w = ImGui::GetStyle().ScrollbarSize;
    const f32 text_w = avail.x - sb_w - 4.0f * sc;
    if (text_w < 20.0f || avail.y < lh || !img->mem_size) { ImGui::PopFont(); ImGui::End(); return; }
    const u32 visible = (u32)(avail.y / lh) ? (u32)(avail.y / lh) : 1;
    s_page = visible > 2 ? visible - 2 : 1;
    const u32 rows = (img->mem_size + 15) / 16;
    const u32 max_top = rows > visible ? rows - visible + 1 : 0;

    // Follow the cursor when it moved (keep it visible, a third from the top after a jump).
    const u32 cur_row = nv->cursor < img->mem_size ? nv->cursor / 16 : 0;
    if (nv->cursor != d->hex_seen) {
        if (cur_row < d->hex_top || cur_row >= d->hex_top + visible)
            d->hex_top = cur_row > visible / 3 ? cur_row - visible / 3 : 0;
        d->hex_seen = nv->cursor;
    }
    ImGuiIO& io = ImGui::GetIO();
    if (ImGui::IsWindowHovered() && !io.KeyCtrl && io.MouseWheel != 0.0f) {
        const i64 t = (i64)d->hex_top - (i64)(io.MouseWheel * 3.0f);
        d->hex_top = t < 0 ? 0 : (u32)t;
    }
    if (d->hex_top > max_top) d->hex_top = max_top;
    {
        const ImRect bb(ImVec2(p0.x + text_w + 4.0f * sc, p0.y), ImVec2(p0.x + avail.x, p0.y + avail.y));
        ImS64 v = d->hex_top;
        ImGui::ScrollbarEx(bb, ImGui::GetID("##hexscroll"), ImGuiAxis_Y, &v, visible, rows, ImDrawFlags_RoundAll);
        d->hex_top = (u32)(v < 0 ? 0 : v > max_top ? max_top : v);
    }

    // Hex editing: typing hex digits with the panel focused patches the cursor byte (two digits, then the next byte).
    if (g_ui.focus == PANEL_HEX && !io.WantTextInput) {
        for (int i = 0; i < io.InputQueueCharacters.Size; ++i) {
            const ImWchar c = io.InputQueueCharacters[i];
            const int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (v < 0) continue;
            if (s_nibble < 0) { s_nibble = v; s_nibble_at = nv->cursor; continue; }
            if (s_nibble_at == nv->cursor && patch_ui_write_byte(nv->cursor, (u8)(s_nibble << 4 | v)) && nv->cursor + 1 < img->mem_size)
                ui_move_to(nv->cursor + 1);
            s_nibble = -1;
        }
    }
    if (s_nibble >= 0 && s_nibble_at != nv->cursor) s_nibble = -1;     // moved away: drop the half byte

    Rva item_start = nv->cursor;
    u32 item_size = 1;
    if (!listing_item_at(s->lix, nv->cursor, &item_start, &item_size)) { item_start = nv->cursor; item_size = 1; }

    ImGui::SetCursorScreenPos(p0);
    ImGui::InvisibleButton("##hex", ImVec2(text_w, avail.y));
    const bool clicked = ImGui::IsItemClicked(ImGuiMouseButton_Left);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(p0, ImVec2(p0.x + text_w, p0.y + avail.y), true);
    ImFont* font = ImGui::GetFont();
    const f32 fs = ImGui::GetFontSize();
    const f32 x_hex = p0.x + 4.0f * sc + (digits + 2) * cw;
    const f32 x_ascii = x_hex + (16 * 3 + 2) * cw;
    char buf[32];
    for (u32 i = 0; i <= visible; ++i) {
        const u32 row = d->hex_top + i;
        if (row >= rows) break;
        const f32 y = p0.y + i * lh;
        const Rva base = row * 16;
        snprintf(buf, sizeof(buf), "%0*llX", (int)digits, (unsigned long long)ui_va(base));
        dl->AddText(font, fs, ImVec2(p0.x + 4.0f * sc, y + pad), g_syn.dim, buf);
        const Segment* seg = image_segment_at(img, base);
        for (u32 k = 0; k < 16; ++k) {
            const Rva rva = base + k;
            if (rva >= img->mem_size) break;
            if (!seg || rva - seg->rva >= seg->vsize) seg = image_segment_at(img, rva);
            const bool uninit = seg && rva - seg->rva >= seg->file_size;
            const f32 xh = x_hex + (k * 3 + (k >= 8 ? 1 : 0)) * cw, xa = x_ascii + k * cw;
            const bool in_item = rva >= item_start && rva - item_start < item_size;
            if (in_item) {
                const ImU32 bg = rva == nv->cursor ? g_syn.token_bg : g_syn.cursor_bg;
                dl->AddRectFilled(ImVec2(xh - 1, y), ImVec2(xh + 2 * cw + 1, y + lh), bg, 2.0f);
                dl->AddRectFilled(ImVec2(xa, y), ImVec2(xa + cw, y + lh), bg);
            }
            const u8 v = img->mem[rva];
            u8 orig;
            const bool patched = db_patch_original(&s->db, rva, &orig);
            ImU32 col = uninit ? g_syn.faint : patched ? g_syn.patch : seg ? byte_color(a, rva, v) : g_syn.dim;
            if (uninit) snprintf(buf, sizeof(buf), "??");
            else if (rva == nv->cursor && s_nibble >= 0) snprintf(buf, sizeof(buf), "%X_", s_nibble);    // half-typed byte
            else snprintf(buf, sizeof(buf), "%02X", v);
            dl->AddText(font, fs, ImVec2(xh, y + pad), col, buf, buf + 2);
            const char ch = !uninit && v >= 0x20 && v < 0x7F ? (char)v : '.';
            dl->AddText(font, fs, ImVec2(xa, y + pad), uninit || ch == '.' ? g_syn.faint : col, &ch, &ch + 1);
        }
        // Click: the byte under the mouse (hex or ASCII column).
        if (clicked && io.MousePos.y >= y && io.MousePos.y < y + lh) {
            i32 k = -1;
            if (io.MousePos.x >= x_ascii && io.MousePos.x < x_ascii + 16 * cw) k = (i32)((io.MousePos.x - x_ascii) / cw);
            else if (io.MousePos.x >= x_hex) {
                const i32 col = (i32)((io.MousePos.x - x_hex) / cw);
                k = col >= 25 ? (col - 1) / 3 : col / 3;
                if (k > 15) k = -1;
            }
            if (k >= 0 && base + (u32)k < img->mem_size) {
                ui_move_to(base + (u32)k);
                d->hex_seen = base + (u32)k;      // already visible: don't scroll
            }
        }
    }
    dl->PopClipRect();
    ImGui::PopFont();
    ImGui::End();
}

void hex_view_command(u8 cmd) {
    Session* s = ui_ses();
    Nav* nv = ui_nav();
    if (!s || !nv || !s->prog.img.mem_size) return;
    const i64 size = s->prog.img.mem_size;
    i64 c = nv->cursor < size ? nv->cursor : 0;
    switch (cmd) {
        case CMD_UP: c -= 16; break;
        case CMD_DOWN: c += 16; break;
        case CMD_LEFT: c -= 1; break;
        case CMD_RIGHT: c += 1; break;
        case CMD_PAGE_UP: c -= 16 * (i64)s_page; break;
        case CMD_PAGE_DOWN: c += 16 * (i64)s_page; break;
        case CMD_HOME: c &= ~(i64)15; break;
        case CMD_END: c |= 15; break;
        case CMD_FIRST: c = 0; break;
        case CMD_LAST: c = size - 1; break;
        case CMD_FOLLOW: {      // back to the listing, at this byte's item
            const Doc* d = ui_doc();
            ui_focus_panel((u8)(PANEL_LISTING + (d ? d->active : 0)));
            nv->scroll = SCROLL_KEEP_VISIBLE;
            return;
        }
        case CMD_COPY: {
            char buf[64];
            snprintf(buf, sizeof(buf), "%02X", s->prog.img.mem[c]);
            ui_copy_text(buf);
            return;
        }
        default: return;
    }
    if (c < 0) c = 0;
    if (c >= size) c = size - 1;
    ui_move_to((Rva)c);
}
