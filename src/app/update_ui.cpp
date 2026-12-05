// GUI self-updater over libextupdate (0xrsp/peregrine-decomp GitHub releases).
#include "app/update_ui.h"
#include "app/session.h"
#include "app/settings.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/version.h"
#include "extup/extup.h"
#include "zc/file.h"
#include "zc/str.h"
#include "imgui.h"
#include <windows.h>
#include <shellapi.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static bool s_manual;               // user initiated a check or download: show status / error in the modal
static bool s_auto_check;           // background startup check in flight (respects skip_tag)
static bool s_open_popup;           // open the modal on this frame
static bool s_popup_visible;        // modal currently drawn
static char s_prompted_tag[64];     // tag already auto-prompted this session
static char s_updated_to[64];       // non-empty when this launch was started by an applied update (dismissable)
static char s_notes_tag[64];        // release tag whose notes are cached in s_notes
static char s_notes[16384];
static char s_sched_err[128];

static void fmt_update_bytes(u64 bytes, char* buf, u32 cap) {
    if (bytes >= (1ull << 30)) snprintf(buf, cap, "%.2f GB", (f64)bytes / (f64)(1ull << 30));
    else if (bytes >= (1ull << 20)) snprintf(buf, cap, "%.1f MB", (f64)bytes / (f64)(1ull << 20));
    else if (bytes >= (1ull << 10)) snprintf(buf, cap, "%.0f KB", (f64)bytes / (f64)(1ull << 10));
    else snprintf(buf, cap, "%llu B", (unsigned long long)bytes);
}

static void open_release_url(const char* url) {
    static const char PREFIX[] = "https://github.com/0xrsp/peregrine-decomp/";
    if (!url || _strnicmp(url, PREFIX, sizeof(PREFIX) - 1) != 0) return;
    wchar_t wurl[512];
    if (wide_from_utf8(wurl, ARRAY_COUNT(wurl), url))
        ShellExecuteW(nullptr, L"open", wurl, nullptr, nullptr, SW_SHOWNORMAL);
}

static void refresh_notes(const ExtupStatus& st) {
    if (!st.tag[0]) return;
    if (strcmp(st.tag, s_notes_tag) == 0) return;
    str_copy(s_notes_tag, sizeof(s_notes_tag), st.tag);
    extup_release_notes(s_notes, sizeof(s_notes));
}

u8 update_ui_init() {
    ExtupConfig cfg = {};
    cfg.owner = "0xrsp";
    cfg.repo = "peregrine-decomp";
    cfg.current_version = PG_VERSION_STR;
    cfg.user_agent = "Peregrine/" PG_VERSION_STR;
    cfg.skip_tag = g_settings.skip_tag[0] ? g_settings.skip_tag : nullptr;
    cfg.notify = [](void*) { session_notify(); };
    const u8 res = extup_init(&cfg);
    if (res != EXTUP_INIT_EXIT) {
        ExtupStatus st;
        extup_status(&st);
        if (st.updated_to[0]) {
            str_copy(s_updated_to, sizeof(s_updated_to), st.updated_to);
            if (g_settings.skip_tag[0] && extup_version_compare(st.updated_to, g_settings.skip_tag) >= 0)
                update_ui_set_skip_tag(nullptr);
        }
    }
    return res;
}

void update_ui_start_auto_check() {
    s_manual = false;
    s_auto_check = extup_check(0);
}

void update_ui_check_manual() {
    s_manual = true;
    s_open_popup = true;
    s_sched_err[0] = 0;
    ExtupStatus st;
    extup_status(&st);
    if (st.state != EXTUP_CHECKING && st.state != EXTUP_DOWNLOADING && st.state != EXTUP_READY && st.state != EXTUP_DISABLED) {
        s_auto_check = false;
        extup_check(EXTUP_CHECK_IGNORE_SKIP);
    }
}

void update_ui_open_modal() {
    s_open_popup = true;
    s_sched_err[0] = 0;
}

void update_ui_set_skip_tag(const char* tag) {
    if (tag != g_settings.skip_tag) {
        if (tag && *tag) strncpy_s(g_settings.skip_tag, tag, _TRUNCATE);
        else g_settings.skip_tag[0] = 0;
    }
    extup_set_skip_tag(g_settings.skip_tag);
    settings_dirty();
}

bool update_ui_busy() {
    if (!s_popup_visible) return false;
    ExtupStatus st;
    extup_status(&st);
    return st.busy;
}

void update_ui_draw(bool* quit) {
    ExtupStatus st;
    extup_status(&st);

    if (s_auto_check && !st.busy) {
        s_auto_check = false;
        // User clicked "Check for updates" while the startup auto-check (which respects skip_tag) was in flight.
        if (s_manual && st.state == EXTUP_UP_TO_DATE && st.skipped) {
            extup_check(EXTUP_CHECK_IGNORE_SKIP);
            extup_status(&st);
        }
    }

    if (st.state == EXTUP_AVAILABLE && st.tag[0] && strcmp(st.tag, s_prompted_tag) != 0) {
        str_copy(s_prompted_tag, sizeof(s_prompted_tag), st.tag);
        if (!s_manual && (!g_settings.skip_tag[0] || strcmp(st.tag, g_settings.skip_tag) != 0))
            s_open_popup = true;
    }

    if (s_open_popup) {
        ImGui::OpenPopup("Software Update");
        s_open_popup = false;
    }

    const f32 fs = ImGui::GetFontSize();
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(fs * 34.0f, 0.0f));
    if (!ImGui::BeginPopupModal("Software Update", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoSavedSettings)) {
        s_popup_visible = false;
        return;
    }
    s_popup_visible = true;
    refresh_notes(st);

    switch (st.state) {
        case EXTUP_CHECKING: {
            ImGui::TextUnformatted("Checking GitHub releases for updates...");
            ImGui::Spacing();
            if (theme_button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) {
                s_manual = false;
                extup_cancel();
                ImGui::CloseCurrentPopup();
            }
            break;
        }
        case EXTUP_AVAILABLE: {
            ImGui::PushFont(g_fonts.medium, 0.0f);
            ImGui::Text("Peregrine %s is available", st.tag[0] ? st.tag : st.name);
            ImGui::PopFont();
            if (st.published[0])
                ImGui::TextDisabled("Current version: %s   Released: %.10s", PG_VERSION_STR, st.published);
            else
                ImGui::TextDisabled("Current version: %s", PG_VERSION_STR);

            ImGui::Spacing();
            char sz[32];
            fmt_update_bytes(st.download_bytes, sz, sizeof(sz));
            if (st.files_removed)
                ImGui::Text("%u file%s to download (%s), %u obsolete file%s to remove.",
                            st.files_changed, st.files_changed == 1 ? "" : "s", sz,
                            st.files_removed, st.files_removed == 1 ? "" : "s");
            else
                ImGui::Text("%u file%s to download (%s).",
                            st.files_changed, st.files_changed == 1 ? "" : "s", sz);

            if (s_notes[0]) {
                ImGui::Spacing();
                ImGui::TextDisabled("Release notes:");
                if (ImGui::BeginChild("##release_notes", ImVec2(-FLT_MIN, fs * 11.0f), ImGuiChildFlags_Borders))
                    ImGui::TextWrapped("%s", s_notes);
                ImGui::EndChild();
            }

            if (st.url[0]) {
                ImGui::Spacing();
                if (theme_tool_button("Open release page on GitHub")) open_release_url(st.url);
            }

            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();
            if (theme_button_primary("Update")) {
                s_manual = true;
                s_sched_err[0] = 0;
                extup_download();
            }
            ImGui::SameLine();
            if (theme_button("Skip version")) {
                update_ui_set_skip_tag(st.tag);
                s_manual = false;
                ui_status("Skipped update %s", st.tag);
                ImGui::CloseCurrentPopup();
            }
            ImGui::SameLine();
            if (theme_button("Later") || ImGui::IsKeyPressed(ImGuiKey_Escape)) {
                s_manual = false;
                ImGui::CloseCurrentPopup();
            }
            break;
        }
        case EXTUP_DOWNLOADING: {
            ImGui::PushFont(g_fonts.medium, 0.0f);
            ImGui::Text("Downloading Peregrine %s...", st.tag[0] ? st.tag : "update");
            ImGui::PopFont();
            ImGui::Spacing();
            f32 frac = st.download_bytes ? (f32)((f64)st.done_bytes / (f64)st.download_bytes) : 0.0f;
            if (frac < 0.0f) frac = 0.0f;
            if (frac > 1.0f) frac = 1.0f;
            theme_progress(frac, floorf(fs * 0.65f));
            char done_s[32], tot_s[32];
            fmt_update_bytes(st.done_bytes, done_s, sizeof(done_s));
            fmt_update_bytes(st.download_bytes, tot_s, sizeof(tot_s));
            ImGui::TextDisabled("%s / %s (%.0f%%)", done_s, tot_s, frac * 100.0f);
            ImGui::Spacing();
            if (theme_button("Cancel")) {
                s_manual = false;
                extup_cancel();
                ImGui::CloseCurrentPopup();
            }
            break;
        }
        case EXTUP_READY: {
            ImGui::PushFont(g_fonts.medium, 0.0f);
            ImGui::Text("Peregrine %s is ready to install", st.tag[0] ? st.tag : "update");
            ImGui::PopFont();
            ImGui::Spacing();
            ImGui::PushStyleColor(ImGuiCol_Text, g_pal.on_surface_variant);
            ImGui::TextWrapped("Restarting saves your settings and dirty databases, replaces the application files, "
                               "and relaunches Peregrine.");
            ImGui::PopStyleColor();
            if (s_sched_err[0]) {
                ImGui::Spacing();
                ImGui::TextColored(g_pal.error, "%s", s_sched_err);
            }
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();
            if (theme_button_primary("Restart now")) {
                if (extup_schedule(EXTUP_APPLY_AT_EXIT_RELAUNCH)) {
                    if (quit) *quit = true;
                    ImGui::CloseCurrentPopup();
                } else {
                    str_copy(s_sched_err, sizeof(s_sched_err), "Could not schedule update for exit.");
                }
            }
            ImGui::SameLine();
            if (theme_button("On next start")) {
                if (extup_schedule(EXTUP_APPLY_AT_NEXT_START)) {
                    s_manual = false;
                    ui_status("Update %s will be applied on next start", st.tag);
                    ImGui::CloseCurrentPopup();
                } else {
                    str_copy(s_sched_err, sizeof(s_sched_err), "Could not schedule update for next start.");
                }
            }
            if (ImGui::IsKeyPressed(ImGuiKey_Escape)) {
                s_manual = false;
                ImGui::CloseCurrentPopup();
            }
            break;
        }
        case EXTUP_UP_TO_DATE: {
            ImGui::Text("Peregrine %s is up to date.", PG_VERSION_STR);
            if (st.tag[0]) ImGui::TextDisabled("Latest release: %s", st.tag);
            ImGui::Spacing();
            if (st.skipped && st.tag[0]) {
                ImGui::TextDisabled("Version %s is currently skipped.", st.tag);
                if (theme_button("Show skipped update")) {
                    s_manual = true;
                    extup_check(EXTUP_CHECK_IGNORE_SKIP);
                }
                ImGui::SameLine();
            }
            if (theme_button("OK") || ImGui::IsKeyPressed(ImGuiKey_Escape) || ImGui::IsKeyPressed(ImGuiKey_Enter)) {
                s_manual = false;
                ImGui::CloseCurrentPopup();
            }
            break;
        }
        case EXTUP_DISABLED: {
            ImGui::TextUnformatted("Automatic updates are disabled.");
            if (st.error[0]) {
                ImGui::Spacing();
                ImGui::PushStyleColor(ImGuiCol_Text, g_pal.on_surface_variant);
                ImGui::TextWrapped("%s", st.error);
                ImGui::PopStyleColor();
            }
            ImGui::Spacing();
            if (theme_button("OK") || ImGui::IsKeyPressed(ImGuiKey_Escape) || ImGui::IsKeyPressed(ImGuiKey_Enter)) {
                s_manual = false;
                ImGui::CloseCurrentPopup();
            }
            break;
        }
        case EXTUP_ERROR: {
            ImGui::TextColored(g_pal.error, "Update failed");
            ImGui::Spacing();
            ImGui::TextWrapped("%s", st.error[0] ? st.error : "Unknown error");
            ImGui::Spacing();
            if (theme_button("Retry")) {
                s_manual = true;
                extup_check(EXTUP_CHECK_IGNORE_SKIP);
            }
            ImGui::SameLine();
            if (theme_button("Close") || ImGui::IsKeyPressed(ImGuiKey_Escape)) {
                s_manual = false;
                ImGui::CloseCurrentPopup();
            }
            break;
        }
        default: {
            ImGui::Text("Peregrine %s", PG_VERSION_STR);
            ImGui::TextDisabled("No update check has run yet.");
            ImGui::Spacing();
            if (theme_button_primary("Check now")) {
                s_manual = true;
                extup_check(EXTUP_CHECK_IGNORE_SKIP);
            }
            ImGui::SameLine();
            if (theme_button("Close") || ImGui::IsKeyPressed(ImGuiKey_Escape)) {
                s_manual = false;
                ImGui::CloseCurrentPopup();
            }
            break;
        }
    }

    ImGui::EndPopup();
}

void update_ui_draw_status(f32 base_y) {
    const f32 fs = ImGui::GetFontSize();
    if (s_updated_to[0]) {
        ImGui::SameLine(0.0f, fs * 2.0f);
        ImGui::SetCursorPosY(base_y);
        ImGui::TextColored(g_pal.ok, "Updated to %s", s_updated_to);
        if (ImGui::IsItemHovered()) {
            ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            ImGui::SetTooltip("Peregrine was updated to %s (click to dismiss)", s_updated_to);
        }
        if (ImGui::IsItemClicked()) s_updated_to[0] = 0;
        return;
    }

    ExtupStatus st;
    extup_status(&st);
    if (st.state == EXTUP_READY) {
        ImGui::SameLine(0.0f, fs * 2.0f);
        ImGui::SetCursorPosY(base_y);
        if (st.scheduled == EXTUP_APPLY_AT_NEXT_START)
            ImGui::TextColored(g_pal.primary, "Update %s ready (next start)", st.tag);
        else
            ImGui::TextColored(g_pal.primary, "Update %s ready", st.tag);
        if (ImGui::IsItemHovered()) {
            ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            ImGui::SetTooltip("Click to restart and apply update %s", st.tag);
        }
        if (ImGui::IsItemClicked()) update_ui_open_modal();
    } else if (st.state == EXTUP_AVAILABLE && !s_popup_visible &&
               (!g_settings.skip_tag[0] || strcmp(st.tag, g_settings.skip_tag) != 0)) {
        ImGui::SameLine(0.0f, fs * 2.0f);
        ImGui::SetCursorPosY(base_y);
        ImGui::TextColored(g_pal.primary, "Update %s available", st.tag);
        if (ImGui::IsItemHovered()) {
            ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            ImGui::SetTooltip("Click to view update details for %s", st.tag);
        }
        if (ImGui::IsItemClicked()) {
            s_manual = true;
            update_ui_open_modal();
        }
    } else if (st.state == EXTUP_DOWNLOADING && !s_popup_visible) {
        const f32 pct = st.download_bytes ? (f32)((f64)st.done_bytes * 100.0 / (f64)st.download_bytes) : 0.0f;
        ImGui::SameLine(0.0f, fs * 2.0f);
        ImGui::SetCursorPosY(base_y);
        ImGui::TextColored(g_pal.primary, "Downloading %s (%.0f%%)", st.tag, pct);
        if (ImGui::IsItemHovered()) {
            ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            ImGui::SetTooltip("Click to show download progress");
        }
        if (ImGui::IsItemClicked()) {
            s_manual = true;
            update_ui_open_modal();
        }
    }
}

void update_ui_draw_settings_status() {
    ExtupStatus st;
    extup_status(&st);
    ImGui::Text("Current version: %s", PG_VERSION_STR);
    if (st.state == EXTUP_DISABLED) {
        ImGui::PushStyleColor(ImGuiCol_Text, g_pal.on_surface_variant);
        ImGui::TextWrapped("Status: disabled (%s)", st.error[0] ? st.error : "unavailable");
        ImGui::PopStyleColor();
    } else if (st.state == EXTUP_CHECKING) {
        ImGui::TextDisabled("Status: checking for updates...");
    } else if (st.state == EXTUP_DOWNLOADING) {
        const f32 pct = st.download_bytes ? (f32)((f64)st.done_bytes * 100.0 / (f64)st.download_bytes) : 0.0f;
        ImGui::Text("Status: downloading %s (%.0f%%)", st.tag, pct);
    } else if (st.state == EXTUP_READY) {
        ImGui::TextColored(g_pal.primary, "Status: %s ready to install", st.tag);
    } else if (st.state == EXTUP_AVAILABLE) {
        ImGui::TextColored(g_pal.primary, "Status: %s available", st.tag);
    } else if (st.state == EXTUP_UP_TO_DATE && st.tag[0]) {
        ImGui::TextDisabled("Status: up to date (latest: %s)", st.tag);
    }
    ImGui::Spacing();
    const char* btn = st.state == EXTUP_READY ? "Install update..." : "Check for updates now";
    if (theme_button(btn)) update_ui_check_manual();
}

void update_ui_shutdown() {
    extup_shutdown();
}
