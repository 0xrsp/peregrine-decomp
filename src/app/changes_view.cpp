// Pseudo mini-VCS panel ("Changes", PANEL_CHANGES): lists all logical code changes recorded against the
// unmodified source binary, lets the user toggle changes on/off, inspect Disassembly / Hex / C Source diffs,
// re-edit C functions, revert individual or all changes, change the target patched binary path, and save.
#include "app/changes_view.h"
#include "app/crecompile_ui.h"
#include "app/theme.h"
#include "app/ui.h"
#include "arch/arch.h"
#include "db/patch_vcs.h"
#include "imgui.h"
#include <float.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct LineSpan {
    u32 off;
    u32 len;
};

struct DiffLine {
    u8 kind;        // 0 = same, 1 = removed (-), 2 = added (+)
    u32 off;        // byte offset into src_orig (kind 0/1) or src_new (kind 2)
    u32 len;
};

struct ChangesSymCtx {
    const Session* ses;
    char buf[256];
};

struct ChangesViewState {
    const Session* ses;
    u32 selected_id;
    u32 diff_id;
    u32 diff_vcs_ver;
    Vec<DiffLine> diff_lines;
};

}  // namespace

static ChangesViewState s_cv;

static ImU32 tint_col(const ImVec4& c, f32 a) {
    return ImGui::GetColorU32(ImVec4(c.x, c.y, c.z, a));
}

static ImVec4 kind_badge_color(u8 kind) {
    switch (kind) {
        case PCHG_CRECOMPILE: return g_pal.primary;
        case PCHG_ASSEMBLE:   return g_pal.ok;
        case PCHG_NOP:
        case PCHG_NEVER:      return g_pal.warn;
        case PCHG_INVERT:
        case PCHG_ALWAYS:     return ImGui::ColorConvertU32ToFloat4(g_syn.jump);
        case PCHG_HEX:        return ImGui::ColorConvertU32ToFloat4(g_syn.patch);
        default:              return g_pal.on_surface_variant;
    }
}

static void draw_kind_badge(u8 kind, bool enabled) {
    const char* badge = patch_change_kind_badge(kind);
    ImVec4 col = kind_badge_color(kind);
    if (!enabled) col.w *= 0.45f;

    const ImVec2 ts = ImGui::CalcTextSize(badge);
    const f32 pad_x = 5.0f * theme_scale();
    const f32 pad_y = 1.0f * theme_scale();
    const f32 frame_h = ImGui::GetFrameHeight();
    const f32 box_h = ts.y + pad_y * 2.0f;
    const f32 box_w = ts.x + pad_x * 2.0f;
    const ImVec2 cur = ImGui::GetCursorScreenPos();
    const f32 y0 = cur.y + (frame_h > box_h ? (frame_h - box_h) * 0.5f : 0.0f);
    const ImVec2 a(cur.x, y0);
    const ImVec2 b(cur.x + box_w, y0 + box_h);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 r = 3.0f * theme_scale();
    dl->AddRectFilled(a, b, tint_col(col, enabled ? 0.16f : 0.07f), r);
    dl->AddRect(a, b, tint_col(col, enabled ? 0.55f : 0.25f), r);
    dl->AddText(ImVec2(a.x + pad_x, a.y + pad_y), ImGui::GetColorU32(col), badge);
    ImGui::Dummy(ImVec2(box_w, frame_h));
}

static const char* diff_symbolize(void* user, u64 va) {
    ChangesSymCtx* ctx = (ChangesSymCtx*)user;
    if (!ctx || !ctx->ses || !ctx->ses->an) return nullptr;
    const Rva r = image_rva(&ctx->ses->prog.img, va);
    if (r == RVA_NONE) return nullptr;
    return db_name_at(&ctx->ses->db, ctx->ses->an, r, ctx->buf, sizeof(ctx->buf));
}

static void draw_tinted_line(const char* text, u32 len, const ImVec4& fg, ImU32 bg) {
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const f32 lh = ImGui::GetTextLineHeight();
    const f32 avail_w = ImGui::GetContentRegionAvail().x;
    const f32 text_w = ImGui::CalcTextSize(text, text + len).x;
    const f32 w = avail_w > text_w ? avail_w : text_w;
    if (bg) {
        ImGui::GetWindowDrawList()->AddRectFilled(p, ImVec2(p.x + w, p.y + lh), bg);
    }
    ImGui::PushStyleColor(ImGuiCol_Text, fg);
    ImGui::TextUnformatted(text, text + len);
    ImGui::PopStyleColor();
}

static void draw_disasm_block(const Session* s, const u8* bytes, u32 len, u64 base_va,
                              char prefix, const ImVec4& col, u32 max_insns) {
    if (!bytes || !len) return;
    ChangesSymCtx ctx = { s, {} };
    const Arch arch = s->prog.img.arch;
    const ImU32 bg = tint_col(col, 0.12f);

    u32 off = 0;
    u32 count = 0;
    char insn_text[192];
    char hex_buf[36];
    char line[320];

    while (off < len && count < max_insns) {
        insn_text[0] = 0;
        const u32 decoded = arch_format(isa_of_arch(arch), bytes + off, len - off, base_va + off,
                                        insn_text, sizeof(insn_text), diff_symbolize, &ctx);
        const u32 step = (decoded > 0 && decoded <= len - off) ? decoded : 1u;
        u32 hw = 0;
        const u32 shown = step < 8u ? step : 8u;
        for (u32 i = 0; i < shown && hw + 3u < (u32)sizeof(hex_buf); ++i) {
            const int hn = snprintf(hex_buf + hw, sizeof(hex_buf) - hw, "%02X ", bytes[off + i]);
            if (hn > 0) hw += (u32)hn;
        }
        if (step > shown && hw + 3u < (u32)sizeof(hex_buf)) {
            const int hn = snprintf(hex_buf + hw, sizeof(hex_buf) - hw, "..");
            if (hn > 0) hw += (u32)hn;
        }
        hex_buf[hw] = 0;

        const int n = snprintf(line, sizeof(line), "%c %012llX  %-24s %s",
                               prefix, (unsigned long long)(base_va + off), hex_buf, insn_text);
        if (n > 0) {
            const u32 ln = (u32)n < (u32)sizeof(line) ? (u32)n : (u32)(sizeof(line) - 1u);
            draw_tinted_line(line, ln, col, bg);
        }
        off += step;
        ++count;
    }
    if (off < len) {
        ImGui::TextDisabled("  ... (%u more bytes not shown)", len - off);
    }
}

static void draw_disasm_diff(const Session* s, const PatchVcs& vcs, const PatchChange& ch) {
    if (!ImGui::BeginChild("##disasm_diff", ImVec2(-FLT_MIN, -FLT_MIN), ImGuiChildFlags_None,
                           ImGuiWindowFlags_HorizontalScrollbar)) {
        ImGui::EndChild();
        return;
    }

    const Image* img = &s->prog.img;
    if (!isa_is_native(img->isa) || img->arch == ARCH_NONE) {
        ImGui::TextDisabled("Disassembly diff is only available for native images (see Hex Diff).");
        ImGui::EndChild();
        return;
    }

    ImGui::PushFont(ui_mono(), 0.0f);
    const u8* orig = vcs_bytes(&vcs, ch.orig_bytes_off, ch.orig_bytes_len);
    const u8* repl = vcs_bytes(&vcs, ch.new_bytes_off, ch.new_bytes_len);

    if (orig && ch.orig_bytes_len > 0) {
        draw_disasm_block(s, orig, ch.orig_bytes_len, ui_va(ch.rva), '-', g_pal.error, 200u);
    }
    if (repl && ch.new_bytes_len > 0) {
        draw_disasm_block(s, repl, ch.new_bytes_len, ui_va(ch.rva), '+', g_pal.ok, 200u);
    }
    if ((!orig || ch.orig_bytes_len == 0) && (!repl || ch.new_bytes_len == 0)) {
        ImGui::TextDisabled("No instruction bytes recorded for this change.");
    }

    if (vcs_has_alloc(ch)) {
        const u8* payload = vcs_bytes(&vcs, ch.alloc_bytes_off, ch.alloc_bytes_len);
        const u32 code_len = (ch.flags & PCF_RW) ? ch.rw_off : ch.alloc_bytes_len;
        if (code_len) {
            ImGui::Spacing();
            ImGui::TextDisabled("Grown payload in .pgpatch @ 0x%llX (%u bytes):",
                                (unsigned long long)ui_va(ch.alloc_rva), code_len);
            if (payload) draw_disasm_block(s, payload, code_len, ui_va(ch.alloc_rva), '+', g_pal.ok, 200u);
        }
        if (ch.flags & PCF_RW) {
            ImGui::Spacing();
            ImGui::TextDisabled("Writable data in .pgdata @ 0x%llX (%u bytes)",
                                (unsigned long long)ui_va(ch.alloc_rva + ch.rw_off), ch.alloc_bytes_len - ch.rw_off);
        }
    }

    ImGui::PopFont();
    ImGui::EndChild();
}

static void draw_hex_block(const u8* bytes, u32 len, u64 base_va, char prefix, const ImVec4& col, u32 max_bytes) {
    if (!bytes || !len) return;
    const ImU32 bg = tint_col(col, 0.12f);
    const u32 lim = len < max_bytes ? len : max_bytes;
    char line[160];

    for (u32 off = 0; off < lim; off += 16u) {
        const u32 row_n = (lim - off < 16u) ? (lim - off) : 16u;
        const int n0 = snprintf(line, sizeof(line), "%c %012llX  ", prefix, (unsigned long long)(base_va + off));
        u32 w = n0 > 0 ? ((u32)n0 < (u32)sizeof(line) ? (u32)n0 : (u32)(sizeof(line) - 1u)) : 0u;
        for (u32 i = 0; i < 16u; ++i) {
            if (i == 8u && w + 1u < (u32)sizeof(line)) line[w++] = ' ';
            if (i < row_n) {
                const int hn = snprintf(line + w, sizeof(line) - w, "%02X ", bytes[off + i]);
                if (hn > 0) w += (u32)hn;
            } else if (w + 3u < (u32)sizeof(line)) {
                line[w++] = ' ';
                line[w++] = ' ';
                line[w++] = ' ';
            }
        }
        if (w + 2u < (u32)sizeof(line)) {
            line[w++] = ' ';
            line[w++] = '|';
        }
        for (u32 i = 0; i < row_n && w + 2u < (u32)sizeof(line); ++i) {
            const u8 b = bytes[off + i];
            line[w++] = (b >= 0x20u && b <= 0x7Eu) ? (char)b : '.';
        }
        if (w + 1u < (u32)sizeof(line)) line[w++] = '|';
        line[w] = 0;
        draw_tinted_line(line, w, col, bg);
    }

    if (len > lim) {
        ImGui::TextDisabled("  ... (%u more bytes not shown)", len - lim);
    }
}

static void draw_hex_diff(const PatchVcs& vcs, const PatchChange& ch) {
    if (!ImGui::BeginChild("##hex_diff", ImVec2(-FLT_MIN, -FLT_MIN), ImGuiChildFlags_None,
                           ImGuiWindowFlags_HorizontalScrollbar)) {
        ImGui::EndChild();
        return;
    }

    ImGui::PushFont(ui_mono(), 0.0f);
    const u8* orig = vcs_bytes(&vcs, ch.orig_bytes_off, ch.orig_bytes_len);
    const u8* repl = vcs_bytes(&vcs, ch.new_bytes_off, ch.new_bytes_len);

    ImGui::TextDisabled("At 0x%llX (%u B orig -> %u B new):",
                        (unsigned long long)ui_va(ch.rva), ch.orig_bytes_len, ch.new_bytes_len);
    if (orig && ch.orig_bytes_len > 0) {
        draw_hex_block(orig, ch.orig_bytes_len, ui_va(ch.rva), '-', g_pal.error, 4096u);
    }
    if (repl && ch.new_bytes_len > 0) {
        draw_hex_block(repl, ch.new_bytes_len, ui_va(ch.rva), '+', g_pal.ok, 4096u);
    }

    if (vcs_has_alloc(ch)) {
        const u8* payload = vcs_bytes(&vcs, ch.alloc_bytes_off, ch.alloc_bytes_len);
        ImGui::Spacing();
        ImGui::TextDisabled("Grown payload in the patch area @ 0x%llX (%u bytes):",
                            (unsigned long long)ui_va(ch.alloc_rva), ch.alloc_bytes_len);
        if (payload) {
            draw_hex_block(payload, ch.alloc_bytes_len, ui_va(ch.alloc_rva), '+', g_pal.ok, 4096u);
        }
    }

    ImGui::PopFont();
    ImGui::EndChild();
}

static void split_lines(const char* s, u32 len, Vec<LineSpan>* out) {
    out->count = 0;
    if (!s || !len) return;
    u32 i = 0;
    while (i < len) {
        const u32 start = i;
        while (i < len && s[i] != '\n') ++i;
        u32 end = i;
        if (end > start && s[end - 1u] == '\r') --end;
        vec_push(out, LineSpan{ start, end - start });
        if (i < len && s[i] == '\n') ++i;
    }
}

static bool lines_equal(const char* a, const LineSpan& la, const char* b, const LineSpan& lb) {
    if (la.len != lb.len) return false;
    return la.len == 0u || memcmp(a + la.off, b + lb.off, la.len) == 0;
}

static void build_c_diff(const char* orig_s, u32 orig_len, const char* new_s, u32 new_len, Vec<DiffLine>* out) {
    out->count = 0;
    Vec<LineSpan> la = {};
    Vec<LineSpan> lb = {};
    split_lines(orig_s, orig_len, &la);
    split_lines(new_s, new_len, &lb);

    const u32 na = la.count;
    const u32 nb = lb.count;

    u32 pre = 0;
    while (pre < na && pre < nb && lines_equal(orig_s, la.data[pre], new_s, lb.data[pre])) {
        vec_push(out, DiffLine{ 0, la.data[pre].off, la.data[pre].len });
        ++pre;
    }

    u32 suf = 0;
    while (suf < na - pre && suf < nb - pre &&
           lines_equal(orig_s, la.data[na - 1u - suf], new_s, lb.data[nb - 1u - suf])) {
        ++suf;
    }

    const u32 ma = na - pre - suf;
    const u32 mb = nb - pre - suf;

    if (ma == 0u) {
        for (u32 j = 0; j < mb; ++j) {
            vec_push(out, DiffLine{ 2, lb.data[pre + j].off, lb.data[pre + j].len });
        }
    } else if (mb == 0u) {
        for (u32 i = 0; i < ma; ++i) {
            vec_push(out, DiffLine{ 1, la.data[pre + i].off, la.data[pre + i].len });
        }
    } else if ((u64)ma * (u64)mb <= 262144ull) {
        const u32 stride = mb + 1u;
        u32* dp = (u32*)calloc((size_t)(ma + 1u) * (size_t)stride, sizeof(u32));
        if (dp) {
            for (u32 i = ma; i-- > 0;) {
                for (u32 j = mb; j-- > 0;) {
                    if (lines_equal(orig_s, la.data[pre + i], new_s, lb.data[pre + j])) {
                        dp[i * stride + j] = dp[(i + 1u) * stride + (j + 1u)] + 1u;
                    } else {
                        const u32 down = dp[(i + 1u) * stride + j];
                        const u32 right = dp[i * stride + (j + 1u)];
                        dp[i * stride + j] = down >= right ? down : right;
                    }
                }
            }
            u32 i = 0, j = 0;
            while (i < ma || j < mb) {
                if (i < ma && j < mb && lines_equal(orig_s, la.data[pre + i], new_s, lb.data[pre + j])) {
                    vec_push(out, DiffLine{ 0, la.data[pre + i].off, la.data[pre + i].len });
                    ++i;
                    ++j;
                } else if (i < ma && (j == mb || dp[(i + 1u) * stride + j] >= dp[i * stride + (j + 1u)])) {
                    vec_push(out, DiffLine{ 1, la.data[pre + i].off, la.data[pre + i].len });
                    ++i;
                } else {
                    vec_push(out, DiffLine{ 2, lb.data[pre + j].off, lb.data[pre + j].len });
                    ++j;
                }
            }
            free(dp);
        } else {
            for (u32 i = 0; i < ma; ++i) vec_push(out, DiffLine{ 1, la.data[pre + i].off, la.data[pre + i].len });
            for (u32 j = 0; j < mb; ++j) vec_push(out, DiffLine{ 2, lb.data[pre + j].off, lb.data[pre + j].len });
        }
    } else {
        // Bounded lookahead fallback for very large functions
        constexpr u32 WIN = 32;
        u32 i = 0, j = 0;
        while (i < ma || j < mb) {
            if (i < ma && j < mb && lines_equal(orig_s, la.data[pre + i], new_s, lb.data[pre + j])) {
                vec_push(out, DiffLine{ 0, la.data[pre + i].off, la.data[pre + i].len });
                ++i;
                ++j;
                continue;
            }
            u32 best_di = WIN + 1u, best_dj = WIN + 1u;
            u32 best_sum = WIN * 2u + 2u;
            for (u32 di = 0; di <= WIN && i + di < ma; ++di) {
                for (u32 dj = 0; dj <= WIN && j + dj < mb; ++dj) {
                    if (di + dj >= best_sum) break;
                    if (lines_equal(orig_s, la.data[pre + i + di], new_s, lb.data[pre + j + dj])) {
                        best_di = di;
                        best_dj = dj;
                        best_sum = di + dj;
                        break;
                    }
                }
            }
            if (best_sum <= WIN * 2u) {
                for (u32 k = 0; k < best_di; ++k)
                    vec_push(out, DiffLine{ 1, la.data[pre + i + k].off, la.data[pre + i + k].len });
                for (u32 k = 0; k < best_dj; ++k)
                    vec_push(out, DiffLine{ 2, lb.data[pre + j + k].off, lb.data[pre + j + k].len });
                i += best_di;
                j += best_dj;
            } else {
                if (i < ma) {
                    vec_push(out, DiffLine{ 1, la.data[pre + i].off, la.data[pre + i].len });
                    ++i;
                }
                if (j < mb) {
                    vec_push(out, DiffLine{ 2, lb.data[pre + j].off, lb.data[pre + j].len });
                    ++j;
                }
            }
        }
    }

    for (u32 k = 0; k < suf; ++k) {
        const LineSpan& sp = la.data[na - suf + k];
        vec_push(out, DiffLine{ 0, sp.off, sp.len });
    }

    vec_free(&la);
    vec_free(&lb);
}

static void draw_c_source_diff(const PatchVcs& vcs, const PatchChange& ch) {
    const char* orig_s = vcs_str(&vcs, ch.src_orig_off);
    const char* new_s = vcs_str(&vcs, ch.src_new_off);
    const u32 orig_len = (orig_s && orig_s[0]) ? (u32)strlen(orig_s) : 0u;
    const u32 new_len = (new_s && new_s[0]) ? (u32)strlen(new_s) : 0u;

    if (s_cv.diff_id != ch.id || s_cv.diff_vcs_ver != vcs.version) {
        build_c_diff(orig_s, orig_len, new_s, new_len, &s_cv.diff_lines);
        s_cv.diff_id = ch.id;
        s_cv.diff_vcs_ver = vcs.version;
    }

    if (!ImGui::BeginChild("##c_diff", ImVec2(-FLT_MIN, -FLT_MIN), ImGuiChildFlags_None,
                           ImGuiWindowFlags_HorizontalScrollbar)) {
        ImGui::EndChild();
        return;
    }

    ImGui::PushFont(ui_mono(), 0.0f);
    const ImU32 del_bg = tint_col(g_pal.error, 0.14f);
    const ImU32 add_bg = tint_col(g_pal.ok, 0.14f);

    char line_buf[1024];
    ImGuiListClipper clip;
    clip.Begin((int)s_cv.diff_lines.count);
    while (clip.Step()) {
        for (int row = clip.DisplayStart; row < clip.DisplayEnd; ++row) {
            const DiffLine& dl = s_cv.diff_lines.data[row];
            const char* src = dl.kind == 2 ? new_s : orig_s;
            const u32 max_len = dl.kind == 2 ? new_len : orig_len;
            const char* text = "";
            u32 len = 0;
            if (src && dl.off <= max_len) {
                text = src + dl.off;
                len = dl.len <= max_len - dl.off ? dl.len : max_len - dl.off;
            }
            const char pfx = dl.kind == 1 ? '-' : (dl.kind == 2 ? '+' : ' ');
            const u32 max_copy = (u32)(sizeof(line_buf) - 3u);
            const u32 copy_len = len < max_copy ? len : max_copy;
            line_buf[0] = pfx;
            line_buf[1] = ' ';
            if (copy_len > 0) memcpy(line_buf + 2, text, copy_len);
            line_buf[2u + copy_len] = 0;

            const ImVec4 fg = dl.kind == 1 ? g_pal.error : (dl.kind == 2 ? g_pal.ok : g_pal.on_surface);
            const ImU32 bg = dl.kind == 1 ? del_bg : (dl.kind == 2 ? add_bg : 0u);
            draw_tinted_line(line_buf, 2u + copy_len, fg, bg);
        }
    }

    ImGui::PopFont();
    ImGui::EndChild();
}

void changes_view_draw() {
    if (!ui_begin_panel(PANEL_CHANGES)) return;

    Session* s = ui_ses();
    if (!s || !s->loaded) {
        ImGui::TextDisabled("No binary open.");
        ImGui::End();
        return;
    }

    if (s_cv.ses != s) {
        s_cv.ses = s;
        s_cv.selected_id = 0;
        s_cv.diff_id = 0;
        s_cv.diff_vcs_ver = 0;
        s_cv.diff_lines.count = 0;
    }

    PatchVcs& vcs = s->db.vcs;
    const f32 em = ImGui::GetFontSize();

    // ---- Top management bar ----
    const bool can_save = vcs.changes.count > 0 || vcs.output_path[0] != 0;
    ImGui::BeginDisabled(!can_save);
    if (theme_button_primary("Save Patched Exe")) {
        ui_save_patched_binary();
    }
    ImGui::EndDisabled();

    ImGui::SameLine();
    const bool has_changes = vcs.changes.count > 0;
    ImGui::BeginDisabled(!has_changes);
    if (theme_button("Revert All")) {
        ImGui::OpenPopup("Revert all changes?###vcs_revert_all");
    }
    ImGui::EndDisabled();

    u32 active = 0, in_b = 0, grow_b = 0;
    vcs_stats(&vcs, &active, &in_b, &grow_b);
    ImGui::SameLine();
    ImGui::AlignTextToFramePadding();
    ImGui::Text("%u/%u active (%u B%s", active, vcs.changes.count, in_b, grow_b ? "" : ")");
    if (grow_b) {
        ImGui::SameLine(0.0f, 0.0f);
        ImGui::Text(", +%u B patch area)", grow_b);
    }
    ImGui::SameLine();
    if (vcs.binary_dirty) {
        ImGui::TextColored(g_pal.warn, "[Unsaved]");
    } else if (vcs.output_path[0]) {
        ImGui::TextColored(g_pal.ok, "[Saved]");
    }

    ImGui::AlignTextToFramePadding();
    if (theme_tool_button("Output...")) {
        ui_request_file_dialog(FD_CHOOSE_PATCH_OUTPUT);
    }
    ImGui::SameLine();
    if (vcs.output_path[0]) {
        ImGui::TextUnformatted(vcs.output_path);
    } else {
        ImGui::TextDisabled("(not set - prompted on first edit)");
    }

    if (ImGui::BeginPopupModal("Revert all changes?###vcs_revert_all", nullptr,
                               ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoSavedSettings)) {
        ImGui::Text("Revert all %u change%s and restore original binary bytes?",
                    vcs.changes.count, vcs.changes.count == 1 ? "" : "s");
        ImGui::Spacing();
        if (theme_button_primary("Revert All")) {
            vcs_revert_all(&vcs);
            s->db.dirty = true;
            ++s->db.version;
            s_cv.selected_id = 0;
            s_cv.diff_id = 0;
            s_cv.diff_lines.count = 0;
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (theme_button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) {
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }

    ImGui::Separator();

    if (vcs.changes.count == 0) {
        ImGui::TextWrapped("No code changes yet. Right-click in Disassembly to Assemble / Quick Patch, or click Edit function in the C view.");
        ImGui::End();
        return;
    }

    // Ensure valid selection
    if (s_cv.selected_id == 0 || vcs_find_id(&vcs, s_cv.selected_id) == NONE) {
        s_cv.selected_id = vcs.changes.data[vcs.changes.count - 1u].id;
    }

    // ---- Vertical split: top ~45% change list table, bottom ~55% diff inspector ----
    const f32 avail_y = ImGui::GetContentRegionAvail().y;
    f32 list_h = avail_y * 0.45f;
    if (list_h < em * 6.0f) list_h = em * 6.0f;
    if (avail_y > em * 12.0f && list_h > avail_y - em * 8.0f) list_h = avail_y - em * 8.0f;

    u32 toggle_id = 0;
    bool toggle_val = false;
    u32 remove_id = 0;
    Rva jump_rva = RVA_NONE;
    Rva edit_rva = RVA_NONE;

    const ImGuiTableFlags tbl_flags = ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_RowBg |
                                      ImGuiTableFlags_ScrollY | ImGuiTableFlags_ScrollX | ImGuiTableFlags_Resizable;
    if (ImGui::BeginTable("##vcs_changes", 6, tbl_flags, ImVec2(-FLT_MIN, list_h))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("On",        ImGuiTableColumnFlags_WidthFixed, em * 2.2f);
        ImGui::TableSetupColumn("Kind",      ImGuiTableColumnFlags_WidthFixed, em * 3.4f);
        ImGui::TableSetupColumn("Address",   ImGuiTableColumnFlags_WidthFixed, em * 7.5f);
        ImGui::TableSetupColumn("Change",    ImGuiTableColumnFlags_WidthFixed, em * 14.0f);
        ImGui::TableSetupColumn("Placement", ImGuiTableColumnFlags_WidthFixed, em * 11.0f);
        ImGui::TableSetupColumn("Actions",   ImGuiTableColumnFlags_WidthFixed, em * 11.0f);
        theme_table_headers();

        const f32 row_h = ImGui::GetFrameHeight();
        for (u32 i = 0; i < vcs.changes.count; ++i) {
            const PatchChange& ch = vcs.changes.data[i];
            const bool selected = ch.id == s_cv.selected_id;
            const bool enabled = ch.enabled != 0;

            ImGui::PushID((int)ch.id);
            ImGui::TableNextRow();

            // Column 0: full-row selectable (with AllowOverlap) + enable checkbox
            ImGui::TableNextColumn();
            const f32 col0_x = ImGui::GetCursorPosX();
            if (ImGui::Selectable("##row_sel", selected,
                                  ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap |
                                      ImGuiSelectableFlags_AllowDoubleClick,
                                  ImVec2(0.0f, row_h))) {
                s_cv.selected_id = ch.id;
                if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) jump_rva = ch.rva;
            }
            ImGui::SameLine();
            ImGui::SetCursorPosX(col0_x);
            bool en = enabled;
            if (ImGui::Checkbox("##on", &en)) {
                toggle_id = ch.id;
                toggle_val = en;
            }

            // Column 1: colored kind badge
            ImGui::TableNextColumn();
            draw_kind_badge(ch.kind, enabled);

            // Column 2: hex VA
            ImGui::TableNextColumn();
            ImGui::AlignTextToFramePadding();
            ImGui::PushFont(ui_mono(), 0.0f);
            if (!enabled) ImGui::TextDisabled("%llX", (unsigned long long)ui_va(ch.rva));
            else ImGui::Text("%llX", (unsigned long long)ui_va(ch.rva));
            ImGui::PopFont();

            // Column 3: title
            ImGui::TableNextColumn();
            ImGui::AlignTextToFramePadding();
            const char* title = vcs_str(&vcs, ch.title_off);
            const char* label = (title && title[0]) ? title : patch_change_kind_name(ch.kind);
            if (!enabled) ImGui::TextDisabled("%s", label);
            else ImGui::TextUnformatted(label);

            // Column 4: placement summary
            ImGui::TableNextColumn();
            ImGui::AlignTextToFramePadding();
            if (ch.grew) {
                if (!enabled) ImGui::TextDisabled("%u B tramp -> +%u B .pgpatch", ch.new_bytes_len, ch.alloc_bytes_len);
                else ImGui::Text("%u B tramp -> +%u B .pgpatch", ch.new_bytes_len, ch.alloc_bytes_len);
            } else if (vcs_has_alloc(ch)) {
                if (!enabled) ImGui::TextDisabled("%u B in-place + %u B .pgdata", ch.new_bytes_len, ch.alloc_bytes_len);
                else ImGui::Text("%u B in-place + %u B .pgdata", ch.new_bytes_len, ch.alloc_bytes_len);
            } else {
                if (!enabled) ImGui::TextDisabled("%u B in-place", ch.new_bytes_len);
                else ImGui::Text("%u B in-place", ch.new_bytes_len);
            }

            // Column 5: row actions
            ImGui::TableNextColumn();
            if (ImGui::SmallButton("Jump")) jump_rva = ch.rva;
            if (ch.kind == PCHG_CRECOMPILE) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Edit")) edit_rva = ch.rva;
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Revert")) remove_id = ch.id;

            ImGui::PopID();
        }
        ImGui::EndTable();
    }

    // Apply deferred row actions safely outside iteration
    if (toggle_id) {
        vcs_set_enabled(&vcs, toggle_id, toggle_val);
        s->db.dirty = true;
        ++s->db.version;
    }
    if (remove_id) {
        vcs_remove_change(&vcs, remove_id);
        s->db.dirty = true;
        ++s->db.version;
        if (s_cv.selected_id == remove_id) s_cv.selected_id = 0;
        if (s_cv.diff_id == remove_id) {
            s_cv.diff_id = 0;
            s_cv.diff_lines.count = 0;
        }
    }
    if (jump_rva != RVA_NONE) ui_navigate(jump_rva);
    if (edit_rva != RVA_NONE) crecompile_ui_open_at(edit_rva);

    // ---- Diff inspector for selected change ----
    ImGui::Separator();
    const u32 sel_idx = vcs_find_id(&vcs, s_cv.selected_id);
    if (sel_idx == NONE || sel_idx >= vcs.changes.count) {
        ImGui::TextDisabled("Select a change above to inspect its diff.");
        ImGui::End();
        return;
    }

    const PatchChange& sel = vcs.changes.data[sel_idx];
    const char* sel_title = vcs_str(&vcs, sel.title_off);
    ImGui::Text("#%u  %s", sel.id, (sel_title && sel_title[0]) ? sel_title : patch_change_kind_name(sel.kind));
    ImGui::SameLine();
    if (vcs_has_alloc(sel)) {
        ImGui::TextDisabled("@ 0x%llX -> %s 0x%llX (+%u B)  [%s]",
                            (unsigned long long)ui_va(sel.rva), sel.grew ? ".pgpatch" : ".pgdata",
                            (unsigned long long)ui_va(sel.alloc_rva), sel.alloc_bytes_len,
                            sel.enabled ? "Active" : "Disabled");
    } else {
        ImGui::TextDisabled("@ 0x%llX (%u B)  [%s]",
                            (unsigned long long)ui_va(sel.rva), sel.new_bytes_len,
                            sel.enabled ? "Active" : "Disabled");
    }

    if (ImGui::BeginTabBar("##chg_diff")) {
        if (ImGui::BeginTabItem("Disassembly Diff")) {
            draw_disasm_diff(s, vcs, sel);
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Hex Diff")) {
            draw_hex_diff(vcs, sel);
            ImGui::EndTabItem();
        }
        if (sel.kind == PCHG_CRECOMPILE && sel.src_new_len > 0 && ImGui::BeginTabItem("C Source Diff")) {
            draw_c_source_diff(vcs, sel);
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }

    ImGui::End();
}
