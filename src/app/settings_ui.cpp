// Unified Settings window (Ctrl+,) and compact log-scale RAM budget widget in the status bar.
#include "app/decomp_pool.h"
#include "app/settings.h"
#include "app/theme.h"
#include "app/ui.h"
#include "app/update_ui.h"
#include "core/ram_budget.h"
#include "db/store.h"
#include "export/crecompile.h"
#include "imgui.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

namespace {

enum SettingsTab : u8 {
    STAB_MEMORY = 0,
    STAB_APPEARANCE,
    STAB_LISTING,
    STAB_DECOMPILER,
    STAB_STORAGE,
    STAB_UPDATES,
    STAB_COUNT
};

struct RamSliderState {
    bool dragging;
    u32 drag_gb;
};

struct ZoomSliderState {
    bool dragging;
    int drag_pct;
};

struct FooterRamCache {
    int frame;
    char label[48];
    u32 display_gb;
    RamBudgets rb;
    RamUsage ru;
    DcPoolStatus ds;
};

struct CompilerDetectCache {
    bool valid;
    char last_path[sizeof(Settings::compiler_path)];
    char last_dirs[sizeof(Settings::compiler_dirs)];
    char summary[2048];
};

}  // namespace

static bool s_open;
static bool s_focus_window;
static u8 s_tab;
static RamSliderState s_footer_slider;
static RamSliderState s_panel_slider;
static ZoomSliderState s_zoom_slider;
static FooterRamCache s_footer_cache = { -1 };
static CompilerDetectCache s_compiler_detect;
static f32 s_ram_tip_w;

static u32 current_ram_gb() {
    u32 gb = g_settings.ram_limit_gb;
    if (gb < RAM_LIMIT_MIN_GB || gb > RAM_LIMIT_MAX_GB) gb = ram_budget_default_gb();
    return gb;
}

static void fmt_bytes(u64 bytes, char* buf, u32 cap) {
    if (bytes >= (1ull << 30)) snprintf(buf, cap, "%.2f GB", (f64)bytes / (f64)(1ull << 30));
    else if (bytes >= (1ull << 20)) snprintf(buf, cap, "%.0f MB", (f64)bytes / (f64)(1ull << 20));
    else if (bytes >= (1ull << 10)) snprintf(buf, cap, "%.0f KB", (f64)bytes / (f64)(1ull << 10));
    else snprintf(buf, cap, "%llu B", (unsigned long long)bytes);
}

static void fmt_footer_ram(u64 proc_bytes, u32 limit_gb, char* buf, u32 cap) {
    constexpr f64 GIB = 1024.0 * 1024.0 * 1024.0;
    const f64 proc_gb = (f64)proc_bytes / GIB;
    if (proc_gb < 1.0) {
        const u32 mb = (u32)(proc_bytes / (1024ull * 1024ull));
        snprintf(buf, cap, "RAM %uM/%uG", mb, limit_gb);
    } else {
        snprintf(buf, cap, "RAM %.1f/%u GB", proc_gb, limit_gb);
    }
}

void settings_ui_open(u8 tab) {
    if (tab < STAB_COUNT) s_tab = tab;
    s_open = true;
    s_focus_window = true;
    s_compiler_detect.valid = false;
}

void settings_ui_toggle() {
    s_open = !s_open;
    if (s_open) {
        s_focus_window = true;
        s_compiler_detect.valid = false;
    }
}

void settings_ui_apply_ram(u32 gb) {
    if (gb < RAM_LIMIT_MIN_GB) gb = RAM_LIMIT_MIN_GB;
    if (gb > RAM_LIMIT_MAX_GB) gb = RAM_LIMIT_MAX_GB;
    g_settings.ram_limit_gb = gb;
    ram_budget_set_gb(gb);
    decomp_pool_on_budget_changed();
    settings_dirty();
}

void settings_ui_apply_all() {
    ThemeMode t = THEME_SYSTEM;
    theme_find(g_settings.theme, &t);
    theme_set_mode(t);
    g_ui.zoom = g_settings.zoom;
    s_zoom_slider.dragging = false;
    g_ui.show_bytes = g_settings.show_bytes;
    g_ui.region_colors = g_settings.region_colors;
    store_set_central(g_settings.central_store);
    ram_budget_set_gb(g_settings.ram_limit_gb);
    ram_budget_set_unload_distant(g_settings.unload_distant);
    decomp_pool_on_budget_changed();
    update_ui_set_skip_tag(g_settings.skip_tag);
    s_compiler_detect.valid = false;
    settings_dirty();
}

const char* settings_ui_state() {
    static char buf[128];
    snprintf(buf, sizeof(buf), "open=%d tab=%u ram_gb=%u unload=%d",
             s_open ? 1 : 0, (unsigned)s_tab, ram_budget_get_gb(), ram_budget_unload_distant() ? 1 : 0);
    return buf;
}

// Log2-scale RAM slider (1..64 GB, powers of 2 evenly spaced). Commits only on drag release or non-drag edit
// so sweeping past 1 GB while dragging from 8 GB to 16 GB never evicts caches mid-drag.
static bool draw_ram_slider(const char* id, RamSliderState* st, f32 width, bool compact, u32* out_shown_gb, bool* out_hovered) {
    const u32 cur_gb = current_ram_gb();
    u32 shown_gb = st->dragging ? st->drag_gb : cur_gb;
    f32 t = ram_gb_to_slider(shown_gb);

    const f32 fs = ImGui::GetFontSize();
    if (compact) {
        const f32 grab_min = floorf(fs * 0.55f) > 6.0f ? floorf(fs * 0.55f) : 6.0f;
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(2.0f, 0.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_GrabMinSize, grab_min);
    }

    ImGui::SetNextItemWidth(width);
    const bool changed = ImGui::SliderFloat(id, &t, 0.0f, 1.0f, "", ImGuiSliderFlags_NoInput | ImGuiSliderFlags_AlwaysClamp);
    const ImVec2 mn = ImGui::GetItemRectMin(), mx = ImGui::GetItemRectMax();
    const f32 grab_sz = ImGui::GetStyle().GrabMinSize;
    const bool active = ImGui::IsItemActive();
    const bool hovered = ImGui::IsItemHovered();
    const bool deactivated_edit = ImGui::IsItemDeactivatedAfterEdit();

    if (compact) ImGui::PopStyleVar(2);

    if (changed) {
        shown_gb = ram_slider_to_gb(t);
        if (active) {
            st->dragging = true;
            st->drag_gb = shown_gb;
        }
    }
    bool committed = false;
    if (deactivated_edit) {
        const u32 commit_gb = st->dragging ? st->drag_gb : ram_slider_to_gb(t);
        st->dragging = false;
        shown_gb = commit_gb;
        if (commit_gb != cur_gb) {
            settings_ui_apply_ram(commit_gb);
            committed = true;
        }
    } else if (changed && !active) {
        st->dragging = false;
        if (shown_gb != cur_gb) {
            settings_ui_apply_ram(shown_gb);
            committed = true;
        }
    } else if (!active) {
        st->dragging = false;
    }

    // Power-of-2 tick marks (1, 2, 4, 8, 16, 32, 64 GB) aligned to grab travel range.
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 grab_pad = 2.0f;
    const f32 frame_w = mx.x - mn.x;
    const f32 eff_grab = grab_sz < frame_w - grab_pad * 2.0f ? grab_sz : (frame_w > grab_pad * 2.0f ? frame_w - grab_pad * 2.0f : 2.0f);
    const f32 x_lo = mn.x + grab_pad + eff_grab * 0.5f;
    const f32 x_hi = mx.x - grab_pad - eff_grab * 0.5f;
    const f32 gx = x_lo + (x_hi - x_lo) * ram_gb_to_slider(shown_gb);

    ImVec4 tick_col = g_pal.outline;
    tick_col.w = compact ? 0.55f : 0.65f;
    const ImU32 tick_u32 = ImGui::GetColorU32(tick_col);
    const f32 tick_h = floorf((mx.y - mn.y) * (compact ? 0.30f : 0.35f));
    for (u32 k = 0; k <= 6; ++k) {
        const f32 tx = floorf(x_lo + (x_hi - x_lo) * ((f32)k / 6.0f)) + 0.5f;
        if (fabsf(tx - gx) < eff_grab * 0.5f + 1.5f) continue;
        dl->AddLine(ImVec2(tx, mx.y - tick_h - 1.0f), ImVec2(tx, mx.y - 1.0f), tick_u32, 1.0f);
    }

    if (!compact) {
        static const char* const TICK_LABELS[7] = { "1", "2", "4", "8", "16", "32", "64 GB" };
        const f32 lh = ImGui::GetTextLineHeight();
        const ImVec2 lbl_pos = ImGui::GetCursorScreenPos();
        ImGui::Dummy(ImVec2(frame_w, lh));
        const ImU32 dim_u32 = ImGui::GetColorU32(g_pal.on_surface_variant);
        const ImU32 hi_u32 = ImGui::GetColorU32(g_pal.primary);
        for (u32 k = 0; k <= 6; ++k) {
            const u32 pow2 = 1u << k;
            const f32 tx = x_lo + (x_hi - x_lo) * ((f32)k / 6.0f);
            const f32 tw = ImGui::CalcTextSize(TICK_LABELS[k]).x;
            f32 lx = floorf(tx - tw * 0.5f);
            if (lx < mn.x) lx = mn.x;
            if (lx + tw > mx.x) lx = mx.x - tw;
            dl->AddText(ImVec2(lx, lbl_pos.y), shown_gb == pow2 ? hi_u32 : dim_u32, TICK_LABELS[k]);
        }
    }

    if (out_shown_gb) *out_shown_gb = shown_gb;
    if (out_hovered) *out_hovered = hovered;
    return committed;
}

// ---- footer RAM widget -----------------------------------------------------------------------------

static void refresh_footer_cache() {
    const int frame = ImGui::GetFrameCount();
    if (s_footer_cache.frame == frame) return;
    s_footer_cache.frame = frame;
    const Session* s = ui_ses();
    s_footer_cache.ds = s && s->an ? decomp_pool_status(s) : DcPoolStatus{};
    s_footer_cache.ru = ram_budget_sample(false);
    s_footer_cache.rb = ram_budget_compute(s_footer_cache.ds.text_bytes, s_footer_cache.ds.out_bytes, false);
    s_footer_cache.display_gb = s_footer_slider.dragging ? s_footer_slider.drag_gb : current_ram_gb();
    fmt_footer_ram(s_footer_cache.rb.proc_bytes, s_footer_cache.display_gb, s_footer_cache.label, sizeof(s_footer_cache.label));
}

static void draw_ram_tooltip(const FooterRamCache& c, bool dragging, u32 preview_gb) {
    char proc_s[32], ws_s[32], priv_s[32], avail_s[32], tot_s[32];
    fmt_bytes(c.rb.proc_bytes, proc_s, sizeof(proc_s));
    fmt_bytes(c.ru.working_set, ws_s, sizeof(ws_s));
    fmt_bytes(c.ru.private_bytes, priv_s, sizeof(priv_s));
    fmt_bytes(c.ru.avail_phys, avail_s, sizeof(avail_s));
    fmt_bytes(c.ru.total_phys, tot_s, sizeof(tot_s));
    const f32 fs = ImGui::GetFontSize();
    ui_begin_footer_tooltip(floorf(fs * 28.0f), &s_ram_tip_w);
    if (dragging)
        ImGui::TextColored(g_pal.primary, "Global RAM limit: %u GB (release to apply)", preview_gb);
    else
        ImGui::Text("Global RAM limit: %u GB (1-64 GB, log scale)", c.rb.limit_gb);
    if (c.rb.sys_low_ram) {
        char eff_s[32], res_s[32];
        fmt_bytes(c.rb.effective_limit_bytes, eff_s, sizeof(eff_s));
        fmt_bytes(c.rb.sys_reserve_bytes, res_s, sizeof(res_s));
        ImGui::TextColored(g_pal.error, "LOW RAM: system free %s (< %s reserve) — temporary cap %s",
                           avail_s, res_s, eff_s);
    }
    ImGui::Separator();
    ImGui::Text("Process: %s (working set %s, private %s)", proc_s, ws_s, priv_s);
    ImGui::TextDisabled("System RAM: %s available / %s total", avail_s, tot_s);
    ImGui::Spacing();
    char tb_s[32], ob_s[32];
    fmt_bytes(c.rb.text_budget, tb_s, sizeof(tb_s));
    fmt_bytes(c.rb.out_budget, ob_s, sizeof(ob_s));
    ImGui::Text("Decompile cache: %.1f MB / %s C, %.1f MB / %s tokens",
                (f64)c.ds.text_bytes / (1024.0 * 1024.0), tb_s,
                (f64)c.ds.out_bytes / (1024.0 * 1024.0), ob_s);
    if (c.ds.unloaded) ImGui::TextDisabled("Unloaded distant functions: %u", c.ds.unloaded);
    ImGui::Text("Concurrency: %u analysis, %u search, %u decompile workers",
                c.rb.analysis_threads, c.rb.search_threads, c.rb.decomp_workers);
    ImGui::Spacing();
    ImGui::TextDisabled("Click RAM readout to open Settings (Ctrl+,)");
    ui_end_footer_tooltip(&s_ram_tip_w);
}

static f32 low_ram_pill_width(f32 fs) {
    const f32 pad_x = floorf(fs * 0.42f);
    return ceilf(ImGui::CalcTextSize("LOW RAM").x + pad_x * 2.0f);
}

f32 settings_ui_footer_ram_width() {
    refresh_footer_cache();
    const ImGuiStyle& st = ImGui::GetStyle();
    const f32 fs = ImGui::GetFontSize();
    f32 w = ImGui::CalcTextSize(s_footer_cache.label).x + st.ItemSpacing.x + floorf(fs * 5.8f);
    if (s_footer_cache.rb.sys_low_ram) w += low_ram_pill_width(fs) + st.ItemSpacing.x;
    return w;
}

void settings_ui_draw_footer_ram(f32 text_y, f32 bar_h) {
    refresh_footer_cache();
    const ImGuiStyle& st = ImGui::GetStyle();
    const f32 fs = ImGui::GetFontSize();
    const f32 slider_w = floorf(fs * 5.8f);
    const f32 win_top_y = ImGui::GetWindowPos().y;

    bool pill_hov = false;
    if (s_footer_cache.rb.sys_low_ram) {
        const f32 pill_w = low_ram_pill_width(fs);
        const f32 pill_h = floorf(fs * 1.05f) < bar_h - 2.0f ? floorf(fs * 1.05f) : bar_h - 2.0f;
        ImGui::SetCursorPosY(text_y);
        const ImVec2 pos = ImGui::GetCursorScreenPos();
        ImGui::Dummy(ImVec2(pill_w, ImGui::GetTextLineHeight()));
        pill_hov = ImGui::IsItemHovered();
        if (pill_hov) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
        if (ImGui::IsItemClicked(ImGuiMouseButton_Left)) settings_ui_open(STAB_MEMORY);
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const f32 py0 = win_top_y + floorf((bar_h - pill_h) * 0.5f);
        const f32 rounding = floorf(pill_h * 0.5f);
        dl->AddRectFilled(ImVec2(pos.x, py0), ImVec2(pos.x + pill_w, py0 + pill_h),
                          ImGui::GetColorU32(g_pal.error), rounding);
        const ImVec2 tsz = ImGui::CalcTextSize("LOW RAM");
        const f32 tx = pos.x + floorf((pill_w - tsz.x) * 0.5f);
        const f32 ty = py0 + floorf((pill_h - tsz.y) * 0.5f);
        dl->AddText(ImVec2(tx, ty), ImGui::GetColorU32(ImVec4(1.0f, 1.0f, 1.0f, 1.0f)), "LOW RAM");
        ImGui::SameLine(0.0f, st.ItemSpacing.x);
    }

    const bool near_limit = s_footer_cache.rb.target_bytes > 0 && s_footer_cache.rb.proc_bytes >= s_footer_cache.rb.target_bytes;
    const ImVec4 col = s_footer_slider.dragging ? g_pal.primary
                       : (s_footer_cache.rb.sys_low_ram ? g_pal.error
                          : (near_limit ? g_pal.warn : g_pal.on_surface_variant));

    ImGui::SetCursorPosY(text_y);
    ImGui::TextColored(col, "%s", s_footer_cache.label);
    const bool lbl_hov = ImGui::IsItemHovered();
    if (lbl_hov) {
        ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
        const ImVec2 mn = ImGui::GetItemRectMin(), mx = ImGui::GetItemRectMax();
        ImGui::GetWindowDrawList()->AddLine(ImVec2(mn.x, mx.y), ImVec2(mx.x, mx.y), ImGui::GetColorU32(col), 1.0f);
    }
    if (ImGui::IsItemClicked(ImGuiMouseButton_Left)) settings_ui_open(STAB_MEMORY);

    ImGui::SameLine(0.0f, st.ItemSpacing.x);
    // Compact slider uses FramePadding.y = 0 (height == FontSize): center it vertically in the status bar.
    const f32 slider_h = fs;
    const f32 slider_y = floorf((bar_h - slider_h) * 0.5f);
    ImGui::SetCursorPosY(slider_y > 1.0f ? slider_y : 1.0f);
    u32 shown_gb = s_footer_cache.display_gb;
    bool slider_hov = false;
    draw_ram_slider("##footer_ram", &s_footer_slider, slider_w, true, &shown_gb, &slider_hov);

    if (pill_hov || lbl_hov || slider_hov || s_footer_slider.dragging)
        draw_ram_tooltip(s_footer_cache, s_footer_slider.dragging, shown_gb);
    else
        s_ram_tip_w = 0.0f;
}

// ---- Settings tabs ---------------------------------------------------------------------------------

static void draw_tab_memory() {
    const Session* s = ui_ses();
    const DcPoolStatus ds = s && s->an ? decomp_pool_status(s) : DcPoolStatus{};
    const RamUsage ru = ram_budget_sample(false);
    const RamBudgets rb = ram_budget_compute(ds.text_bytes, ds.out_bytes, false);
    const u32 cur_gb = current_ram_gb();
    const f32 fs = ImGui::GetFontSize();

    theme_group_begin("Global RAM limit");
    {
        const f32 avail_w = ImGui::GetContentRegionAvail().x;
        u32 shown_gb = cur_gb;
        draw_ram_slider("##settings_ram_slider", &s_panel_slider, avail_w > 60.0f ? avail_w : 60.0f, false, &shown_gb, nullptr);

        ImGui::Spacing();
        int gb_in = (int)shown_gb;
        ImGui::SetNextItemWidth(theme_int_input_width(3));
        const bool in_enter = ImGui::InputInt("GB##ram_input", &gb_in, 1, 4, ImGuiInputTextFlags_EnterReturnsTrue);
        if (in_enter || ImGui::IsItemDeactivatedAfterEdit()) {
            if (gb_in < (int)RAM_LIMIT_MIN_GB) gb_in = (int)RAM_LIMIT_MIN_GB;
            if (gb_in > (int)RAM_LIMIT_MAX_GB) gb_in = (int)RAM_LIMIT_MAX_GB;
            s_panel_slider.dragging = false;
            settings_ui_apply_ram((u32)gb_in);
        }
        if (s_panel_slider.dragging) {
            ImGui::SameLine();
            ImGui::TextColored(g_pal.primary, "Release slider to apply %u GB", shown_gb);
        }

        ImGui::Spacing();
        static const u32 PRESETS[] = { 1, 2, 4, 8, 16, 32, 64 };
        for (u32 i = 0; i < ARRAY_COUNT(PRESETS); ++i) {
            if (i) ImGui::SameLine();
            char plbl[16];
            snprintf(plbl, sizeof(plbl), "%u GB", PRESETS[i]);
            bool on = shown_gb == PRESETS[i];
            if (theme_tool_toggle(plbl, &on)) {
                s_panel_slider.dragging = false;
                settings_ui_apply_ram(PRESETS[i]);
            }
        }
        ImGui::SameLine();
        const u32 def_gb = ram_budget_default_gb();
        if (theme_tool_button("Auto")) {
            s_panel_slider.dragging = false;
            settings_ui_apply_ram(def_gb);
        }
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort))
            ImGui::SetTooltip("Reset to recommended default (%u GB based on installed RAM)", def_gb);

        ImGui::Spacing();
        char proc_s[32], tgt_s[32], ws_s[32], priv_s[32], peak_s[32], avail_s[32], tot_s[32];
        fmt_bytes(rb.proc_bytes, proc_s, sizeof(proc_s));
        fmt_bytes(rb.target_bytes, tgt_s, sizeof(tgt_s));
        fmt_bytes(ru.working_set, ws_s, sizeof(ws_s));
        fmt_bytes(ru.private_bytes, priv_s, sizeof(priv_s));
        fmt_bytes(ru.peak_working_set, peak_s, sizeof(peak_s));
        fmt_bytes(ru.avail_phys, avail_s, sizeof(avail_s));
        fmt_bytes(ru.total_phys, tot_s, sizeof(tot_s));

        f32 frac = rb.limit_bytes ? (f32)((f64)rb.proc_bytes / (f64)rb.limit_bytes) : 0.0f;
        if (frac < 0.0f) frac = 0.0f;
        if (frac > 1.0f) frac = 1.0f;
        const bool over_limit = rb.limit_bytes > 0 && rb.proc_bytes >= rb.limit_bytes;
        const bool over_target = rb.target_bytes > 0 && rb.proc_bytes >= rb.target_bytes;
        if (over_limit || over_target)
            ImGui::PushStyleColor(ImGuiCol_PlotHistogram, over_limit ? g_pal.error : g_pal.warn);
        theme_progress(frac, floorf(fs * 0.55f));
        if (over_limit || over_target) ImGui::PopStyleColor();

        ImGui::Text("Process: %s / %u GB (soft ceiling %s)", proc_s, rb.limit_gb, tgt_s);
        if (rb.sys_low_ram) {
            char eff_s[32], res_s[32];
            fmt_bytes(rb.effective_limit_bytes, eff_s, sizeof(eff_s));
            fmt_bytes(rb.sys_reserve_bytes, res_s, sizeof(res_s));
            ImGui::TextColored(g_pal.error, "LOW RAM guard active: system free %s (< %s reserve) — temporary cap %s",
                               avail_s, res_s, eff_s);
        }
        ImGui::TextDisabled("Working set: %s   Private commit: %s   Peak: %s", ws_s, priv_s, peak_s);
        ImGui::TextDisabled("System RAM: %s available / %s total", avail_s, tot_s);
    }
    theme_group_end();

    theme_group_begin("Derived limits");
    {
        if (ImGui::BeginTable("##derived_limits", 2, ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn("Limit", ImGuiTableColumnFlags_WidthStretch, 0.52f);
            ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch, 0.48f);

            char tb_s[32], ob_s[32];
            fmt_bytes(rb.text_budget, tb_s, sizeof(tb_s));
            fmt_bytes(rb.out_budget, ob_s, sizeof(ob_s));

            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::TextUnformatted("Decompiled C text cache");
            ImGui::TableNextColumn(); ImGui::Text("%.1f MB / %s", (f64)ds.text_bytes / (1024.0 * 1024.0), tb_s);

            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::TextUnformatted("Interactive decompiler cache");
            ImGui::TableNextColumn(); ImGui::Text("%.1f MB / %s", (f64)ds.out_bytes / (1024.0 * 1024.0), ob_s);

            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::TextUnformatted("Analysis concurrency");
            ImGui::TableNextColumn(); ImGui::Text("%u thread%s", rb.analysis_threads, rb.analysis_threads == 1 ? "" : "s");

            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::TextUnformatted("Search concurrency");
            ImGui::TableNextColumn(); ImGui::Text("%u thread%s", rb.search_threads, rb.search_threads == 1 ? "" : "s");

            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::TextUnformatted("Decompile pool workers");
            ImGui::TableNextColumn(); ImGui::Text("%u active / %u max (%.0f MB cache/worker)",
                                                  ds.active_workers, rb.decomp_workers,
                                                  (f64)rb.worker_code_budget / (1024.0 * 1024.0));

            if (ds.unloaded) {
                ImGui::TableNextRow();
                ImGui::TableNextColumn(); ImGui::TextUnformatted("Unloaded distant functions");
                ImGui::TableNextColumn(); ImGui::Text("%u", ds.unloaded);
            }
            ImGui::EndTable();
        }
    }
    theme_group_end();

    theme_group_begin("Decompile cache");
    {
        if (ImGui::Checkbox("Unload decompiled functions outside near listing views", &g_settings.unload_distant)) {
            ram_budget_set_unload_distant(g_settings.unload_distant);
            settings_dirty();
            decomp_pool_on_budget_changed();
        }
        ImGui::PushStyleColor(ImGuiCol_Text, g_pal.on_surface_variant);
        ImGui::TextWrapped("Functions visible in or near open listing views stay loaded. Distant decompiled functions "
                           "are unloaded to keep process RAM near the configured limit and re-decompiled on demand.");
        ImGui::PopStyleColor();
        ImGui::Spacing();
        if (theme_button("Unload distant functions now")) {
            const u32 n = decomp_pool_trim_distant();
            ui_status("Unloaded %u distant decompiled function%s", n, n == 1 ? "" : "s");
        }
        if (ds.unloaded) {
            ImGui::SameLine();
            ImGui::TextDisabled("(%u unloaded)", ds.unloaded);
        }
    }
    theme_group_end();
}

static void draw_tab_appearance() {
    const f32 fs = ImGui::GetFontSize();

    theme_group_begin("Theme");
    {
        const f32 lh = ImGui::GetTextLineHeight();
        const f32 swatch_w = floorf((lh - 2.0f) * 1.9f);
        const f32 space_w = ImGui::CalcTextSize(" ").x;
        const int pad = space_w > 0.0f ? (int)ceilf((swatch_w + lh * 0.5f) / space_w) : 8;
        if (ImGui::BeginTable("##themes", 2, ImGuiTableFlags_SizingStretchSame)) {
            for (u32 i = 0; i < theme_count(); ++i) {
                const ThemeMode t = (ThemeMode)i;
                ImGui::TableNextColumn();
                ImGui::PushID((int)i);
                const ImVec2 pos = ImGui::GetCursorScreenPos();
                char label[96];
                snprintf(label, sizeof(label), "%*s%s", pad < 40 ? pad : 40, "", theme_name(t));
                if (ImGui::Selectable(label, theme_mode() == t)) {
                    theme_set_mode(t);
                    strncpy_s(g_settings.theme, theme_id(t), _TRUNCATE);
                    settings_dirty();
                }
                theme_swatch(ImGui::GetWindowDrawList(), ImVec2(pos.x, pos.y + 1.0f), lh - 2.0f, t);
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }
    theme_group_end();

    theme_group_begin("Interface");
    {
        // Defer applying UI zoom until drag release / edit commit so changing FontScaleMain
        // mid-drag does not resize and shift the slider underneath the cursor.
        const int cur_pct = (int)(g_ui.zoom * 100.0f + 0.5f);
        int zoom_pct = s_zoom_slider.dragging ? s_zoom_slider.drag_pct : cur_pct;
        ImGui::SetNextItemWidth(fs * 16.0f);
        const bool changed = ImGui::SliderInt("UI Zoom", &zoom_pct, 50, 300, "%d%%", ImGuiSliderFlags_AlwaysClamp);
        const bool active = ImGui::IsItemActive();
        const bool deactivated_edit = ImGui::IsItemDeactivatedAfterEdit();
        if (changed && active) {
            s_zoom_slider.dragging = true;
            s_zoom_slider.drag_pct = zoom_pct;
        }
        if (deactivated_edit || (changed && !active)) {
            s_zoom_slider.dragging = false;
            if (zoom_pct < 50) zoom_pct = 50;
            if (zoom_pct > 300) zoom_pct = 300;
            if (zoom_pct != cur_pct) {
                g_ui.zoom = (f32)zoom_pct / 100.0f;
                g_settings.zoom = g_ui.zoom;
                settings_dirty();
            }
        } else if (!active) {
            s_zoom_slider.dragging = false;
        }
        if (s_zoom_slider.dragging && !ImGui::GetIO().WantTextInput)
            ImGui::SetTooltip("Release to apply %d%%", zoom_pct);
        ImGui::SameLine();
        if (theme_button("Reset (100%)")) {
            s_zoom_slider.dragging = false;
            g_ui.zoom = 1.0f;
            g_settings.zoom = 1.0f;
            settings_dirty();
        }
        ImGui::Spacing();
        if (theme_button("Reset window layout")) {
            ui_reset_layout();
            ui_status("Window layout reset");
        }
    }
    theme_group_end();
}

static void draw_tab_listing() {
    theme_group_begin("Listing");
    {
        if (ImGui::Checkbox("Show opcode bytes", &g_ui.show_bytes)) {
            g_settings.show_bytes = g_ui.show_bytes;
            settings_dirty();
        }
        if (ImGui::Checkbox("Region background colors", &g_ui.region_colors)) {
            g_settings.region_colors = g_ui.region_colors;
            settings_dirty();
        }
        if (ImGui::Checkbox("Open listings in C mode by default", &g_settings.listing_c))
            settings_dirty();
    }
    theme_group_end();

    theme_group_begin("Find bar (Ctrl+F)");
    {
        if (ImGui::Checkbox("Search decompiled C code by default", &g_settings.find_c))
            settings_dirty();
        if (ImGui::Checkbox("Match case by default", &g_settings.find_case))
            settings_dirty();
    }
    theme_group_end();
}

static void draw_tab_decompiler() {
    theme_group_begin("Output options");
    decomp_draw_options_body();
    theme_group_end();

    theme_group_begin("C Recompiler");
    {
        const f32 fs = ImGui::GetFontSize();
        static const char* const BACKENDS[RECOMP_BACKEND_COUNT] = {
            "Auto (External + TinyCC)",
            "Clang",
            "MSVC (cl / clang-cl)",
            "GCC",
            "TinyCC (Built-in)",
        };
        int cur = g_settings.compiler_backend < RECOMP_BACKEND_COUNT ? (int)g_settings.compiler_backend : (int)RECOMP_AUTO;
        ImGui::SetNextItemWidth(fs * 18.0f);
        if (ImGui::Combo("Compiler backend", &cur, BACKENDS, (int)RECOMP_BACKEND_COUNT)) {
            g_settings.compiler_backend = (u8)cur;
            settings_dirty();
        }

        ImGui::Spacing();
        ImGui::TextUnformatted("Custom compiler path (optional)");
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::PushFont(ui_mono(), 0.0f);
        const bool path_changed = ImGui::InputTextWithHint(
            "##compiler_path", "e.g. C:\\Program Files\\LLVM\\bin\\clang.exe",
            g_settings.compiler_path, sizeof(g_settings.compiler_path));
        ImGui::PopFont();
        if (path_changed) {
            settings_dirty();
            s_compiler_detect.valid = false;
        }

        ImGui::Spacing();
        ImGui::AlignTextToFramePadding();
        ImGui::TextUnformatted("Compiler search folders (searched before PATH, separated by ;)");
        ImGui::SameLine();
        if (theme_tool_button("Add folder...##compiler_dirs")) ui_request_file_dialog(FD_COMPILER_DIR);
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::PushFont(ui_mono(), 0.0f);
        if (ImGui::InputTextWithHint("##compiler_dirs", "e.g. C:\\msys64\\mingw64\\bin;D:\\LLVM",
                                     g_settings.compiler_dirs, sizeof(g_settings.compiler_dirs)))
            settings_dirty();
        ImGui::PopFont();

        ImGui::Spacing();
        if (!s_compiler_detect.valid || strcmp(s_compiler_detect.last_path, g_settings.compiler_path) != 0 ||
            strcmp(s_compiler_detect.last_dirs, g_settings.compiler_dirs) != 0) {
            strncpy_s(s_compiler_detect.last_path, g_settings.compiler_path, _TRUNCATE);
            strncpy_s(s_compiler_detect.last_dirs, g_settings.compiler_dirs, _TRUNCATE);
            recompile_detect_summary(g_settings.compiler_path, g_settings.compiler_dirs, s_compiler_detect.summary,
                                     sizeof(s_compiler_detect.summary));
            s_compiler_detect.valid = true;
        }
        ImGui::TextDisabled("Detected compilers:");
        ImGui::SameLine();
        if (theme_tool_button("Refresh##detect_compilers")) {
            recompile_detect_summary(g_settings.compiler_path, g_settings.compiler_dirs, s_compiler_detect.summary,
                                     sizeof(s_compiler_detect.summary));
            s_compiler_detect.valid = true;
        }
        ImGui::PushStyleColor(ImGuiCol_Text, g_pal.on_surface_variant);
        ImGui::TextWrapped("%s", s_compiler_detect.summary);
        ImGui::PopStyleColor();
    }
    theme_group_end();
}

static void draw_tab_storage() {
    theme_group_begin("Databases & caches");
    {
        if (ImGui::Checkbox("Keep databases in the user folder", &g_settings.central_store)) {
            store_set_central(g_settings.central_store);
            settings_dirty();
        }
        ImGui::PushStyleColor(ImGuiCol_Text, g_pal.on_surface_variant);
        ImGui::TextWrapped("On: new databases are stored in %%LOCALAPPDATA%%\\peregrine\\db and analysis caches in "
                           "%%TEMP%%\\peregrine. Off: stored next to the binary. Existing databases are opened where they are.");
        ImGui::PopStyleColor();
        ImGui::Spacing();
        ImGui::TextDisabled("Settings file:");
        const char* ini = settings_path();
        if (ini && ini[0]) {
            ImGui::PushFont(ui_mono(), 0.0f);
            ImGui::TextWrapped("%s", ini);
            ImGui::PopFont();
        } else {
            ImGui::SameLine();
            ImGui::TextDisabled("(disabled for this session)");
        }
    }
    theme_group_end();

    theme_group_begin("Recent files");
    {
        ImGui::Text("%u recent file%s", g_settings.recent_count, g_settings.recent_count == 1 ? "" : "s");
        ImGui::BeginDisabled(g_settings.recent_count == 0);
        if (theme_button("Clear recent files")) {
            settings_clear_recent();
            ui_status("Cleared recent files");
        }
        ImGui::EndDisabled();
    }
    theme_group_end();

    theme_group_begin("Reset");
    {
        ImGui::PushStyleColor(ImGuiCol_Text, g_pal.on_surface_variant);
        ImGui::TextWrapped("Resets preferences (memory limit, theme, zoom, listing, search, decompiler, storage, "
                           "and update defaults) without clearing window placement, panel layout, or recent files.");
        ImGui::PopStyleColor();
        ImGui::Spacing();
        if (theme_button("Reset settings to defaults")) {
            settings_reset_defaults();
            settings_ui_apply_all();
            ui_status("Settings reset to defaults");
        }
    }
    theme_group_end();
}

static void draw_tab_updates() {
    theme_group_begin("Automatic updates");
    {
        if (ImGui::Checkbox("Check for updates on startup", &g_settings.check_updates))
            settings_dirty();
        ImGui::PushStyleColor(ImGuiCol_Text, g_pal.on_surface_variant);
        ImGui::TextWrapped("When enabled, the GUI checks api.github.com (and github.com) on startup for the latest "
                           "0xrsp/peregrine-decomp release. No telemetry or usage data is sent. Uncheck to keep "
                           "Peregrine completely offline.");
        ImGui::PopStyleColor();
        if (g_settings.skip_tag[0]) {
            ImGui::Spacing();
            ImGui::AlignTextToFramePadding();
            ImGui::TextDisabled("Skipped version: %s", g_settings.skip_tag);
            ImGui::SameLine();
            if (theme_tool_button("Clear##skip_tag"))
                update_ui_set_skip_tag(nullptr);
        }
    }
    theme_group_end();

    theme_group_begin("Version & status");
    {
        update_ui_draw_settings_status();
    }
    theme_group_end();
}

// ---- Settings window -------------------------------------------------------------------------------

void settings_ui_draw() {
    if (!s_open) {
        s_zoom_slider.dragging = false;
        return;
    }
    const f32 fs = ImGui::GetFontSize();
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowSize(ImVec2(fs * 52.0f, fs * 36.0f), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowPos(vp->GetCenter(), ImGuiCond_FirstUseEver, ImVec2(0.5f, 0.5f));
    if (s_focus_window) {
        ImGui::SetNextWindowFocus();
        s_focus_window = false;
    }

    if (ImGui::Begin("Settings", &s_open, ImGuiWindowFlags_NoDocking)) {
        if (ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) &&
            !ImGui::GetIO().WantTextInput &&
            ImGui::IsKeyPressed(ImGuiKey_Escape)) {
            s_open = false;
        }

        static const char* const TAB_NAMES[STAB_COUNT] = {
            "Memory & Performance",
            "Appearance",
            "Listing & Search",
            "Decompiler",
            "Storage & Files",
            "Updates",
        };

        const f32 nav_w = floorf(fs * 12.0f);
        if (ImGui::BeginChild("##settings_nav", ImVec2(nav_w, 0.0f), ImGuiChildFlags_Borders)) {
            for (u8 i = 0; i < STAB_COUNT; ++i) {
                if (ImGui::Selectable(TAB_NAMES[i], s_tab == i)) s_tab = i;
            }
        }
        ImGui::EndChild();

        ImGui::SameLine();

        if (s_tab != STAB_APPEARANCE) s_zoom_slider.dragging = false;
        if (ImGui::BeginChild("##settings_body", ImVec2(0.0f, 0.0f))) {
            switch (s_tab) {
                case STAB_MEMORY: draw_tab_memory(); break;
                case STAB_APPEARANCE: draw_tab_appearance(); break;
                case STAB_LISTING: draw_tab_listing(); break;
                case STAB_DECOMPILER: draw_tab_decompiler(); break;
                case STAB_STORAGE: draw_tab_storage(); break;
                case STAB_UPDATES: draw_tab_updates(); break;
                default: break;
            }
        }
        ImGui::EndChild();
    }
    ImGui::End();
}
