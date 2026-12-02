#pragma once
// Themes ported from ez-pc-bench (src/app/theme.*): plain Light / Dark (neutral grays, one blue accent) plus named
// color schemes (Solarized, Monokai, Dracula, Nord, ...), Inter + Cascadia Mono, 1 px outlined controls, small
// radii. One static table in theme.cpp; each row maps the scheme's published colors onto the palette roles below.
// Spacing is denser than ez-pc-bench (a listing tool, not a dashboard). Listing / hex syntax colors (g_syn) are
// derived from the same rows, so every scheme colors code consistently.
#include "core/types.h"
#include "imgui.h"

struct ThemeFonts {
    ImFont* regular;    // Inter Regular (body)
    ImFont* medium;     // Inter Medium (titles, buttons)
    ImFont* mono;       // Cascadia Mono (listing, hex, tables), falls back to Consolas / Inter
};
extern ThemeFonts g_fonts;

constexpr u32 THEME_SERIES = 9;     // accent hues per theme (syntax colors are picked from them)

// Color roles of the current theme.
struct Palette {
    ImVec4 page;                    // dockspace / menu background
    ImVec4 card;                    // panels
    ImVec4 container, container_high, container_highest;
    ImVec4 on_surface, on_surface_variant;
    ImVec4 outline, outline_variant;
    ImVec4 group_title;
    ImVec4 primary, on_primary, primary_container, on_primary_container;          // actions, focus
    ImVec4 secondary, on_secondary, secondary_container, on_secondary_container;  // selection
    ImVec4 ok, error, warn, warn_container, on_warn_container;
    ImVec4 heat_lo, heat_hi;
    u32 series[THEME_SERIES];       // 0xRRGGBB
};
extern Palette g_pal;

// Listing / hex / overview colors (ImU32), rebuilt with the style.
struct Syntax {
    ImU32 text, dim, faint;         // body, secondary (addresses, bytes), tertiary (punctuation)
    ImU32 mnemonic, call, jump, ret, trap;
    ImU32 reg, num, name, func, label, import, string, comment, keyword, segment;
    ImU32 cursor_bg;                // the cursor line
    ImU32 highlight_bg;             // every use of the highlighted token
    ImU32 token_bg;                 // the token under the token cursor
    ImU32 rule;                     // function separators
    ImU32 patch;                    // patched bytes (listing address / bytes, hex view)
    ImU32 region_bg[10];            // listing row backgrounds, indexed by ListingRegion (app/listing.h); 0 = none
    // Overview bar / hex byte classes.
    ImU32 ov_code, ov_data, ov_string, ov_unexplored, ov_uninit, ov_view, ov_cursor;
};
extern Syntax g_syn;

void theme_load_fonts();                    // Inter from the exe's resources (Segoe UI fallback), Cascadia Mono
void theme_apply_style(f32 dpi_scale);      // uses the current theme

// Theme choice: 0 = follow Windows (plain Light or Dark from the app mode), 1 = Light, 2 = Dark, then the named
// themes (theme_count() in all). Saved in the ini by id ("system", "light", "dark", "solarized-dark", ...).
enum ThemeMode : u8 { THEME_SYSTEM, THEME_LIGHT, THEME_DARK };     // values past THEME_DARK: named themes
u32 theme_count();
const char* theme_name(ThemeMode t);        // "Follow Windows", "Light", "Solarized Dark", ...
const char* theme_id(ThemeMode t);          // "system", "light", "solarized-dark", ...
bool theme_find(const char* id, ThemeMode* out);    // by id, case-insensitive
bool theme_is_dark();                       // the effective theme: title bar mode
ThemeMode theme_mode();
void theme_set_mode(ThemeMode mode);        // takes effect between frames (theme_take_change)
void theme_system_changed();                // call on WM_SETTINGCHANGE "ImmersiveColorSet"
bool theme_take_change();                   // true once after the effective theme changed
void theme_bg_rgb(f32 out[3]);              // page color (window clear / title bar)
void theme_text_rgb(f32 out[3]);            // body text color (title bar text)
// Small preview of theme `t` at `pos`, `h` tall (menu entries). Returns the width.
f32 theme_swatch(ImDrawList* dl, ImVec2 pos, f32 h, ThemeMode t);

f32 theme_font_size(f32 mult);              // base font size * mult, snapped to whole pixels
f32 theme_scale();                          // DPI scale of the last theme_apply_style
f32 theme_int_input_width(u32 digits);      // an InputInt with its - / + buttons that shows `digits` digits

bool theme_button_primary(const char* label);   // filled primary
bool theme_button(const char* label);           // outlined
void theme_progress(f32 fraction, f32 height, f32 width = -FLT_MIN);  // linear indicator
// One warning banner, one line per warning.
void theme_warnings(const char* const* lines, u32 count);
ImU32 theme_heat(f32 t);                        // 0 = low (green) .. 1 = high (red)
// Wrapped tooltip for the item just drawn (also when it is disabled), after a short hover delay.
void theme_help(const char* text);
// ImGui::TableHeadersRow, a little taller and with dim labels; no hover fill unless the table is sortable.
void theme_table_headers();
// Toolbar row controls (one frame tall): a plain button, an on / off button (filled while on), and a segmented
// switch between `count` labels (true when *sel changed).
bool theme_tool_button(const char* label);
bool theme_tool_toggle(const char* label, bool* v);
bool theme_segmented(const char* id, const char* const* labels, u32 count, u32* sel);
// Titled, outlined section (1 px frame with the title on its top line). Always pair with theme_group_end().
void theme_group_begin(const char* title, f32 width = 0.0f);
void theme_group_end();
