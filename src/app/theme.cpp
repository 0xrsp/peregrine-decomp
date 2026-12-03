#include "app/theme.h"
#include "core/embedded.h"
#include "imgui_internal.h"
#include <windows.h>
#include <math.h>
#include <string.h>
#include <wchar.h>

ThemeFonts g_fonts;
Palette g_pal;
Syntax g_syn;

static f32 s_scale = 1.0f;

static constexpr ImVec4 rgb(u32 hex, f32 a = 1.0f) {
    return ImVec4(((hex >> 16) & 0xFF) / 255.0f, ((hex >> 8) & 0xFF) / 255.0f, (hex & 0xFF) / 255.0f, a);
}

static ImVec4 mix(ImVec4 a, ImVec4 b, f32 t) {
    return ImVec4(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, a.z + (b.z - a.z) * t, a.w + (b.w - a.w) * t);
}

static ImVec4 alpha(ImVec4 c, f32 a) { return ImVec4(c.x, c.y, c.z, a); }

// ---- theme table ---------------------------------------------------------------------------------------
// From ez-pc-bench (sources and role mapping: its docs/notes/themes.md). One row per theme, colors as 0xRRGGBB:
//   page    dockspace / menu background  line     decorative lines: separators, tables, group boxes
//   card    panels                       border   control outlines (buttons, inputs)
//   raised  frames (inputs), popups      text / dim  body and secondary text
//   title   group box titles             primary  buttons, checks, focus; secondary: selection
//   ok / warn / error                    series   accent hues; the listing's syntax colors come from them:
//                                                 0 registers, 1 imports, 2 functions / labels, 3 returns,
//                                                 4 strings, 5 names / calls, 6 numbers, 7 jumps, 8 neutral
namespace {
struct ThemeDef {
    const char* name;
    const char* id;
    bool dark;
    u32 page, card, raised, line, border, text, dim, title, primary, secondary, ok, warn, error;
    u32 series[THEME_SERIES];
};
}  // namespace

static const ThemeDef THEMES[] = {
    { "Light", "light", false,
      0xF3F3F3, 0xFFFFFF, 0xF7F7F7, 0xE0E0E0, 0x8A8A8A, 0x1F1F1F, 0x5E5E5E, 0x1F1F1F, 0x005FB8, 0x005FB8, 0x0F7B0F, 0x9D5D00, 0xC42B1C,
      { 0x0E7490, 0x7C3AED, 0xA16207, 0xE11D48, 0xC026D3, 0x2563EB, 0x15803D, 0xEA580C, 0x64748B } },
    { "Dark", "dark", true,
      0x181818, 0x1F1F1F, 0x272727, 0x333333, 0x6E6E6E, 0xE6E6E6, 0xA3A3A3, 0xE6E6E6, 0x4CA2F5, 0x4CA2F5, 0x6CCB5F, 0xE5B33E, 0xFF6B6B,
      { 0x22D3EE, 0xA78BFA, 0xFACC15, 0xFB7185, 0xE879F9, 0x60A5FA, 0x4ADE80, 0xFB923C, 0x94A3B8 } },
    { "Solarized Dark", "solarized-dark", true,
      0x00212B, 0x002B36, 0x073642, 0x0E4452, 0x657B83, 0x93A1A1, 0x839496, 0x268BD2, 0x268BD2, 0x6C71C4, 0x859900, 0xB58900, 0xDC322F,
      { 0x2AA198, 0x6C71C4, 0xB58900, 0xDC322F, 0xD33682, 0x268BD2, 0x859900, 0xCB4B16, 0x839496 } },
    { "Solarized Light", "solarized-light", false,
      0xEEE8D5, 0xFDF6E3, 0xF5EFDC, 0xD9D2BC, 0x839496, 0x073642, 0x586E75, 0x268BD2, 0x268BD2, 0x6C71C4, 0x859900, 0xB58900, 0xDC322F,
      { 0x2AA198, 0x6C71C4, 0xB58900, 0xDC322F, 0xD33682, 0x268BD2, 0x859900, 0xCB4B16, 0x657B83 } },
    { "Monokai", "monokai", true,
      0x1E1F1C, 0x272822, 0x3E3D32, 0x3E3D32, 0x75715E, 0xF8F8F2, 0xA6A28C, 0x66D9EF, 0x66D9EF, 0xAE81FF, 0xA6E22E, 0xFD971F, 0xF92672,
      { 0x66D9EF, 0xAE81FF, 0xE6DB74, 0xF92672, 0xD670D6, 0x7AA6FF, 0xA6E22E, 0xFD971F, 0xA6A28C } },
    { "Dracula", "dracula", true,
      0x21222C, 0x282A36, 0x343746, 0x44475A, 0x6272A4, 0xF8F8F2, 0xA4ACCB, 0xBD93F9, 0xBD93F9, 0xFF79C6, 0x50FA7B, 0xFFB86C, 0xFF5555,
      { 0x8BE9FD, 0xBD93F9, 0xF1FA8C, 0xFF5555, 0xFF79C6, 0x8DA2F7, 0x50FA7B, 0xFFB86C, 0xA4ACCB } },
    { "Nord", "nord", true,
      0x272C36, 0x2E3440, 0x3B4252, 0x434C5E, 0x7B88A1, 0xD8DEE9, 0xA3ACBD, 0x88C0D0, 0x88C0D0, 0x81A1C1, 0xA3BE8C, 0xEBCB8B, 0xBF616A,
      { 0x88C0D0, 0x81A1C1, 0xEBCB8B, 0xBF616A, 0xB48EAD, 0x5E81AC, 0xA3BE8C, 0xD08770, 0x8FBCBB } },
    { "Gruvbox Dark", "gruvbox-dark", true,
      0x1D2021, 0x282828, 0x3C3836, 0x3C3836, 0x7C6F64, 0xEBDBB2, 0xA89984, 0xFABD2F, 0xFABD2F, 0x8EC07C, 0xB8BB26, 0xFE8019, 0xFB4934,
      { 0x8EC07C, 0x83A598, 0xFABD2F, 0xFB4934, 0xD3869B, 0x458588, 0xB8BB26, 0xFE8019, 0x928374 } },
    { "One Dark", "one-dark", true,
      0x21252B, 0x282C34, 0x2C313A, 0x3E4451, 0x6E7787, 0xD7DAE0, 0xABB2BF, 0x61AFEF, 0x61AFEF, 0xC678DD, 0x98C379, 0xE5C07B, 0xE06C75,
      { 0x56B6C2, 0xC678DD, 0xE5C07B, 0xE06C75, 0xD373A9, 0x61AFEF, 0x98C379, 0xD19A66, 0xABB2BF } },
    { "Catppuccin Mocha", "catppuccin-mocha", true,
      0x181825, 0x1E1E2E, 0x313244, 0x313244, 0x6C7086, 0xCDD6F4, 0xA6ADC8, 0xCBA6F7, 0xCBA6F7, 0xF5C2E7, 0xA6E3A1, 0xFAB387, 0xF38BA8,
      { 0x89DCEB, 0xCBA6F7, 0xF9E2AF, 0xF38BA8, 0xF5C2E7, 0x89B4FA, 0xA6E3A1, 0xFAB387, 0x9399B2 } },
    { "Catppuccin Latte", "catppuccin-latte", false,
      0xE6E9EF, 0xEFF1F5, 0xDCE0E8, 0xCCD0DA, 0x7C7F93, 0x4C4F69, 0x5C5F77, 0x8839EF, 0x8839EF, 0x1E66F5, 0x40A02B, 0xFE640B, 0xD20F39,
      { 0x179299, 0x8839EF, 0xDF8E1D, 0xD20F39, 0xEA76CB, 0x1E66F5, 0x40A02B, 0xFE640B, 0x7C7F93 } },
    { "GitHub Light", "github-light", false,
      0xF6F8FA, 0xFFFFFF, 0xF6F8FA, 0xD8DEE4, 0x8C959F, 0x1F2328, 0x59636E, 0x1F2328, 0x0969DA, 0x0969DA, 0x1A7F37, 0x9A6700, 0xD1242F,
      { 0x1B7C83, 0x8250DF, 0x9A6700, 0xCF222E, 0xBF3989, 0x0969DA, 0x1A7F37, 0xBC4C00, 0x6E7781 } },
};
static_assert(ARRAY_COUNT(THEMES) < 255, "ThemeMode is a u8");

static f32 luminance(ImVec4 c) {     // WCAG relative luminance
    auto lin = [](f32 v) { return v <= 0.04045f ? v / 12.92f : powf((v + 0.055f) / 1.055f, 2.4f); };
    return 0.2126f * lin(c.x) + 0.7152f * lin(c.y) + 0.0722f * lin(c.z);
}
static f32 contrast(ImVec4 a, ImVec4 b) {
    const f32 la = luminance(a), lb = luminance(b);
    return la > lb ? (la + 0.05f) / (lb + 0.05f) : (lb + 0.05f) / (la + 0.05f);
}

static Palette make_palette(const ThemeDef* d) {
    Palette p;
    const f32 dk = d->dark ? 1.0f : 0.0f;
    p.page = rgb(d->page);
    p.card = rgb(d->card);
    p.container = rgb(d->raised);
    p.on_surface = rgb(d->text);
    p.on_surface_variant = rgb(d->dim);
    p.container_high = mix(p.container, p.on_surface, 0.06f);
    p.container_highest = mix(p.container, p.on_surface, 0.12f);
    p.outline = rgb(d->border);
    p.outline_variant = rgb(d->line);
    p.group_title = rgb(d->title);
    // Text on a filled accent: the card or the text color, whichever contrasts more.
    auto on = [&](ImVec4 fill) { return contrast(p.card, fill) >= contrast(p.on_surface, fill) ? p.card : p.on_surface; };
    p.primary = rgb(d->primary);
    p.on_primary = on(p.primary);
    p.primary_container = mix(p.card, p.primary, 0.14f + 0.08f * dk);
    p.on_primary_container = p.on_surface;
    p.secondary = rgb(d->secondary);
    p.on_secondary = on(p.secondary);
    p.secondary_container = mix(p.card, p.secondary, 0.13f + 0.07f * dk);
    p.on_secondary_container = p.on_surface;
    p.ok = rgb(d->ok);
    p.error = rgb(d->error);
    p.warn = rgb(d->warn);
    p.warn_container = mix(p.card, p.warn, 0.14f + 0.02f * dk);
    p.on_warn_container = p.on_surface;
    p.heat_lo = mix(p.card, p.ok, 0.25f + 0.05f * dk);
    p.heat_hi = mix(p.card, p.error, 0.25f + 0.07f * dk);
    for (u32 i = 0; i < THEME_SERIES; ++i) p.series[i] = d->series[i];
    return p;
}

static Syntax make_syntax(const Palette& p, bool dark) {
    auto u = [](ImVec4 c) { return ImGui::ColorConvertFloat4ToU32(c); };
    auto s = [&](u32 i) { return rgb(p.series[i]); };
    Syntax y;
    y.text = u(p.on_surface);
    y.dim = u(p.on_surface_variant);
    y.faint = u(mix(p.on_surface_variant, p.card, 0.35f));
    y.mnemonic = u(p.on_surface);
    y.call = u(s(5));
    y.jump = u(s(7));
    y.ret = u(s(3));
    y.trap = u(p.on_surface_variant);
    y.reg = u(s(0));
    y.num = u(s(6));
    y.name = u(s(5));
    y.func = u(s(2));
    y.label = u(mix(s(2), p.on_surface, 0.35f));
    y.import = u(s(1));
    y.string = u(s(4));
    y.comment = u(p.on_surface_variant);
    y.keyword = u(p.on_surface_variant);
    y.segment = u(p.primary);
    y.cursor_bg = u(p.secondary_container);
    y.highlight_bg = u(mix(p.card, p.warn, dark ? 0.32f : 0.30f));
    y.token_bg = u(mix(p.card, p.warn, dark ? 0.55f : 0.50f));
    y.rule = u(p.outline_variant);
    y.patch = u(p.error);
    // Greyscale steps of the card, in ListingRegion order (lighter on dark themes, darker on light ones): functions
    // alternate two steps, padding is the strongest, data kinds share a middle step, uninitialized the faintest.
    const ImVec4 grey = dark ? ImVec4(1, 1, 1, 1) : ImVec4(0, 0, 0, 1);
    auto step = [&](f32 t) { return u(mix(p.card, grey, t)); };
    y.region_bg[0] = 0;
    y.region_bg[1] = step(0.025f);      // function (even index)
    y.region_bg[2] = step(0.065f);      // function (odd index)
    y.region_bg[3] = step(0.045f);      // code outside functions
    y.region_bg[4] = step(0.13f);       // padding
    y.region_bg[5] = step(0.045f);      // data
    y.region_bg[6] = step(0.045f);      // strings
    y.region_bg[7] = step(0.045f);      // imports
    y.region_bg[8] = step(0.015f);      // uninitialized
    y.region_bg[9] = step(0.095f);      // unexplored
    y.ov_code = u(mix(s(5), p.card, 0.15f));
    y.ov_data = u(mix(s(2), p.card, 0.15f));
    y.ov_string = u(mix(s(4), p.card, 0.15f));
    y.ov_unexplored = u(mix(p.outline, p.card, 0.35f));
    y.ov_uninit = u(mix(p.outline_variant, p.card, 0.3f));
    y.ov_view = u(alpha(p.on_surface, 0.55f));
    y.ov_cursor = u(p.error);
    return y;
}

// ---- theme choice --------------------------------------------------------------------------------------

static ThemeMode s_mode = THEME_SYSTEM;
static u32 s_cur = 1;                   // effective theme: row in THEMES (Dark until set)
static bool s_changed = false;

// Windows "Choose your app mode" (Settings > Personalization > Colors). Missing value = light.
static bool system_prefers_dark() {
    DWORD light = 1, size = sizeof(light);
    RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                 L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &light, &size);
    return light == 0;
}

static u32 row_of(ThemeMode t) {        // THEMES row; System resolves to Light or Dark
    if (t == THEME_SYSTEM) t = system_prefers_dark() ? THEME_DARK : THEME_LIGHT;
    return (u32)t - 1 < ARRAY_COUNT(THEMES) ? (u32)t - 1 : 0;
}

static void set_current(u32 row) {
    if (row != s_cur) { s_cur = row; s_changed = true; }
}

u32 theme_count() { return 1 + ARRAY_COUNT(THEMES); }
const char* theme_name(ThemeMode t) { return t == THEME_SYSTEM ? "Follow Windows" : t < theme_count() ? THEMES[t - 1].name : "?"; }
const char* theme_id(ThemeMode t) { return t == THEME_SYSTEM ? "system" : t < theme_count() ? THEMES[t - 1].id : "system"; }

bool theme_find(const char* id, ThemeMode* out) {
    for (u32 i = 0; i < theme_count(); ++i)
        if (!_stricmp(id, theme_id((ThemeMode)i))) { *out = (ThemeMode)i; return true; }
    return false;
}

bool theme_is_dark() { return THEMES[s_cur].dark; }
ThemeMode theme_mode() { return s_mode; }

void theme_set_mode(ThemeMode mode) {
    s_mode = mode < theme_count() ? mode : THEME_SYSTEM;
    set_current(row_of(s_mode));
}

void theme_system_changed() {
    if (s_mode == THEME_SYSTEM) set_current(row_of(THEME_SYSTEM));
}

bool theme_take_change() {
    const bool c = s_changed;
    s_changed = false;
    return c;
}

static void to_rgb(u32 hex, f32 out[3]) {
    const ImVec4 c = rgb(hex);
    out[0] = c.x; out[1] = c.y; out[2] = c.z;
}
void theme_bg_rgb(f32 out[3]) { to_rgb(THEMES[s_cur].page, out); }
void theme_text_rgb(f32 out[3]) { to_rgb(THEMES[s_cur].text, out); }

static void draw_swatch(ImDrawList* dl, ImVec2 a, ImVec2 b, const ThemeDef* d) {
    const f32 r = 2.0f * s_scale, h = b.y - a.y;
    dl->AddRectFilled(a, b, ImGui::GetColorU32(rgb(d->card)), r);
    const f32 pad = h * 0.22f, dot = h * 0.16f;
    dl->AddRectFilled(ImVec2(a.x + pad, a.y + pad), ImVec2(b.x - pad, a.y + pad + h * 0.14f), ImGui::GetColorU32(rgb(d->text)), h * 0.07f);
    const f32 cy = b.y - pad - dot;
    dl->AddCircleFilled(ImVec2(a.x + pad + dot, cy), dot, ImGui::GetColorU32(rgb(d->primary)), 12);
    dl->AddCircleFilled(ImVec2(a.x + pad + dot * 3.6f, cy), dot, ImGui::GetColorU32(rgb(d->series[2])), 12);
    dl->AddCircleFilled(ImVec2(a.x + pad + dot * 6.2f, cy), dot, ImGui::GetColorU32(rgb(d->series[4])), 12);
}

f32 theme_swatch(ImDrawList* dl, ImVec2 pos, f32 h, ThemeMode t) {
    const f32 w = floorf(h * 1.9f);
    const ImVec2 a(floorf(pos.x), floorf(pos.y)), b(a.x + w, floorf(pos.y + h));
    if (t == THEME_SYSTEM) {    // Light | Dark
        const f32 mid = floorf(a.x + w * 0.5f);
        dl->PushClipRect(a, ImVec2(mid, b.y), true);
        draw_swatch(dl, a, b, &THEMES[0]);
        dl->PopClipRect();
        dl->PushClipRect(ImVec2(mid, a.y), b, true);
        draw_swatch(dl, a, b, &THEMES[1]);
        dl->PopClipRect();
    } else {
        draw_swatch(dl, a, b, &THEMES[row_of(t)]);
    }
    dl->AddRect(a, b, ImGui::GetColorU32(ImGuiCol_Border), 2.0f * s_scale);
    return w;
}

// ---- fonts -----------------------------------------------------------------------------

// Sharp text: rasterize at the exact pixel size, no horizontal oversampling, glyphs snapped to pixels.
static ImFontConfig sharp_config() {
    ImFontConfig cfg;
    cfg.FontDataOwnedByAtlas = false;   // caller-owned font buffer, not ImGui's to free
    cfg.OversampleH = 1;
    cfg.OversampleV = 1;
    cfg.PixelSnapH = true;
    return cfg;
}

static DecBuf s_font_regular = {};
static DecBuf s_font_medium = {};

static ImFont* load_embedded_font(const char* res_name, DecBuf* buf) {
    dec_free(buf);
    if (!embedded_data_load(res_name, buf) || !buf->data || !buf->size) {
        dec_free(buf);
        return nullptr;
    }
    ImFontConfig cfg = sharp_config();
    ImFont* font = ImGui::GetIO().Fonts->AddFontFromMemoryTTF(buf->data, (int)buf->size, 0.0f, &cfg);
    if (!font) dec_free(buf);
    return font;
}

static ImFont* load_system_font(const wchar_t* file) {
    wchar_t path[MAX_PATH];
    GetWindowsDirectoryW(path, MAX_PATH);
    wcscat_s(path, L"\\Fonts\\");
    wcscat_s(path, file);
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) return nullptr;
    char path8[MAX_PATH * 3];
    WideCharToMultiByte(CP_UTF8, 0, path, -1, path8, sizeof(path8), nullptr, nullptr);
    ImFontConfig cfg = sharp_config();
    cfg.FontDataOwnedByAtlas = true;
    return ImGui::GetIO().Fonts->AddFontFromFileTTF(path8, 0.0f, &cfg);
}

void theme_load_fonts() {
    g_fonts.regular = load_embedded_font("PGDATA_FONT_INTER_REGULAR", &s_font_regular);
    g_fonts.medium = load_embedded_font("PGDATA_FONT_INTER_MEDIUM", &s_font_medium);
    if (!g_fonts.regular) g_fonts.regular = load_system_font(L"segoeui.ttf");
    if (!g_fonts.medium) g_fonts.medium = load_system_font(L"seguisb.ttf");
    if (!g_fonts.medium) g_fonts.medium = g_fonts.regular;
    g_fonts.mono = load_system_font(L"CascadiaMono.ttf");
    if (!g_fonts.mono) g_fonts.mono = load_system_font(L"consola.ttf");
    if (!g_fonts.mono) g_fonts.mono = g_fonts.regular;
}

f32 theme_font_size(f32 mult) {
    // FontSizeBase is pre-DPI; the rendered size is base * FontScaleDpi. Snap that product to whole pixels.
    const f32 px = roundf(ImGui::GetStyle().FontSizeBase * mult * s_scale);
    return px / s_scale;
}

f32 theme_scale() { return s_scale; }

f32 theme_int_input_width(u32 digits) {
    const ImGuiStyle& st = ImGui::GetStyle();
    const f32 text = ImGui::CalcTextSize("0").x * (f32)(digits ? digits : 1);
    const f32 button = ImGui::GetFrameHeight();          // the - / + buttons are square
    return ceilf(text + st.FramePadding.x * 2.0f + (button + st.ItemInnerSpacing.x) * 2.0f);
}

// ---- style -----------------------------------------------------------------------------

void theme_apply_style(f32 scale) {
    s_scale = scale;
    g_pal = make_palette(&THEMES[s_cur]);
    const Palette& p = g_pal;

    ImGuiStyle& s = ImGui::GetStyle();
    const f32 font_scale_main = s.FontScaleMain;    // the user's zoom survives a theme / DPI change
    s = ImGuiStyle();
    // Denser than ez-pc-bench: many docked panels, long tables.
    s.WindowPadding = ImVec2(7, 5);
    s.FramePadding = ImVec2(6, 3);
    s.ItemSpacing = ImVec2(6, 4);
    s.ItemInnerSpacing = ImVec2(5, 4);
    s.CellPadding = ImVec2(6, 1);
    s.IndentSpacing = 14;
    s.ScrollbarSize = 10;
    s.ScrollbarPadding = 1;
    s.GrabMinSize = 12;
    s.TabBarOverlineSize = 2;
    s.TabBarBorderSize = 1;
    s.TabMinWidthShrink = 56;                       // crowded tab bars shrink tabs this far before scrolling
    // Small radii, 1 px outlines on frames (inputs, buttons), popups and group boxes. Tabs are flat: the tab
    // bar is one strip of the page color, the selected tab takes the panel color (overline when focused).
    s.WindowRounding = 0;
    s.ChildRounding = 3;
    s.FrameRounding = 3;
    s.PopupRounding = 4;
    s.ScrollbarRounding = 4;
    s.GrabRounding = 2;
    s.TabRounding = 0;
    s.WindowBorderSize = 0;
    s.ChildBorderSize = 1;
    s.FrameBorderSize = 1;
    s.TabBorderSize = 0;
    s.TabCloseButtonMinWidthSelected = 0.0f;        // a tab's x shows only while the tab is hovered
    s.TabCloseButtonMinWidthUnselected = 0.0f;
    s.DockingNodeHasCloseButton = false;            // no always-visible x at the right of a dock tab bar
    s.SeparatorTextBorderSize = 1;
    s.DockingSeparatorSize = 1;                     // panels meet on a 1 px line (the splitter grabs a few px more)
    s.DisabledAlpha = 0.38f;
    s.ScaleAllSizes(scale);
    s.FontScaleDpi = scale;
    s.FontScaleMain = font_scale_main;
    s.FontSizeBase = roundf(15.0f * scale) / scale;    // whole-pixel body text (15 px at 100 %)

    ImVec4* c = s.Colors;
    const ImVec4 none = { 0, 0, 0, 0 };
    const ImVec4 t = p.on_surface;     // state layers: on-surface at low alpha
    c[ImGuiCol_Text] = p.on_surface;
    c[ImGuiCol_TextDisabled] = p.on_surface_variant;
    c[ImGuiCol_WindowBg] = p.card;                     // docked panels
    c[ImGuiCol_ChildBg] = none;
    c[ImGuiCol_PopupBg] = theme_is_dark() ? p.container : p.card;
    c[ImGuiCol_MenuBarBg] = p.page;
    c[ImGuiCol_TitleBg] = p.page;                     // dock tab bars: one flat strip, focused or not
    c[ImGuiCol_TitleBgActive] = p.page;
    c[ImGuiCol_TitleBgCollapsed] = p.page;
    c[ImGuiCol_Border] = mix(p.outline_variant, p.outline, 0.4f);
    c[ImGuiCol_BorderShadow] = none;
    c[ImGuiCol_FrameBg] = p.container;
    c[ImGuiCol_FrameBgHovered] = p.container_high;
    c[ImGuiCol_FrameBgActive] = p.container_highest;
    c[ImGuiCol_ScrollbarBg] = none;
    c[ImGuiCol_ScrollbarGrab] = alpha(p.outline, 0.45f);
    c[ImGuiCol_ScrollbarGrabHovered] = alpha(p.outline, 0.7f);
    c[ImGuiCol_ScrollbarGrabActive] = p.outline;
    c[ImGuiCol_CheckMark] = p.primary;
    c[ImGuiCol_CheckboxSelectedBg] = mix(p.container, p.primary, 0.18f);   // a tint: the check mark (primary) must show on it
    c[ImGuiCol_SliderGrab] = p.primary;
    c[ImGuiCol_SliderGrabActive] = mix(p.primary, p.on_surface, 0.25f);
    c[ImGuiCol_Button] = none;                         // outlined (frame border)
    c[ImGuiCol_ButtonHovered] = alpha(t, 0.08f);
    c[ImGuiCol_ButtonActive] = alpha(t, 0.14f);
    c[ImGuiCol_Header] = p.secondary_container;        // selected list rows
    c[ImGuiCol_HeaderHovered] = mix(p.card, p.on_surface, 0.07f);
    c[ImGuiCol_HeaderActive] = mix(p.secondary_container, p.on_surface, 0.08f);
    c[ImGuiCol_Separator] = p.outline_variant;
    c[ImGuiCol_SeparatorHovered] = p.primary;
    c[ImGuiCol_SeparatorActive] = p.primary;
    c[ImGuiCol_ResizeGrip] = none;
    c[ImGuiCol_ResizeGripHovered] = none;
    c[ImGuiCol_ResizeGripActive] = none;
    c[ImGuiCol_InputTextCursor] = p.on_surface;
    // Docking tabs: the panel's tab takes the panel color; the focused one gets the primary overline.
    c[ImGuiCol_Tab] = p.page;
    c[ImGuiCol_TabHovered] = mix(p.page, p.on_surface, 0.06f);
    c[ImGuiCol_TabSelected] = p.card;
    c[ImGuiCol_TabSelectedOverline] = p.primary;
    c[ImGuiCol_TabDimmed] = p.page;
    c[ImGuiCol_TabDimmedSelected] = p.card;
    c[ImGuiCol_TabDimmedSelectedOverline] = none;
    c[ImGuiCol_DockingPreview] = alpha(p.primary, 0.4f);
    c[ImGuiCol_DockingEmptyBg] = p.page;
    c[ImGuiCol_PlotLines] = p.primary;
    c[ImGuiCol_PlotLinesHovered] = p.error;
    c[ImGuiCol_PlotHistogram] = p.primary;
    c[ImGuiCol_PlotHistogramHovered] = p.primary;
    c[ImGuiCol_TableHeaderBg] = mix(p.card, p.on_surface, 0.04f);     // theme_table_headers: a faint header strip
    c[ImGuiCol_TableBorderStrong] = p.outline_variant;
    c[ImGuiCol_TableBorderLight] = p.outline_variant;
    c[ImGuiCol_TableRowBg] = none;
    c[ImGuiCol_TableRowBgAlt] = alpha(t, 0.03f);      // tables with RowBg: faint zebra
    c[ImGuiCol_TextSelectedBg] = alpha(p.primary, 0.25f);
    c[ImGuiCol_TextLink] = p.primary;
    c[ImGuiCol_NavCursor] = p.primary;
    c[ImGuiCol_ModalWindowDimBg] = ImVec4(0, 0, 0, 0.4f);
    g_syn = make_syntax(p, theme_is_dark());
}

// ---- components ---------------------------------------------------------------------------

// Rectangular button: `border` 1 px outline, small radius from the style.
static bool rect_button(const char* label, ImVec4 bg, ImVec4 fg, ImVec4 border, ImVec2 pad) {
    const bool filled = bg.w > 0.0f;
    ImGui::PushStyleColor(ImGuiCol_Button, bg);
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, filled ? mix(bg, fg, 0.10f) : alpha(fg, 0.08f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, filled ? mix(bg, fg, 0.18f) : alpha(fg, 0.14f));
    ImGui::PushStyleColor(ImGuiCol_Text, fg);
    ImGui::PushStyleColor(ImGuiCol_Border, border);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, pad);
    ImGui::PushFont(g_fonts.medium, 0.0f);
    const bool pressed = ImGui::Button(label);
    ImGui::PopFont();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor(5);
    return pressed;
}

static ImVec2 button_padding() { return ImVec2(14 * s_scale, 5 * s_scale); }

bool theme_button_primary(const char* label) {
    return rect_button(label, g_pal.primary, g_pal.on_primary, g_pal.primary, button_padding());
}
bool theme_button(const char* label) {
    return rect_button(label, ImVec4(0, 0, 0, 0), g_pal.on_surface, g_pal.outline, button_padding());
}

void theme_progress(f32 fraction, f32 height, f32 width) {
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 1.0f * s_scale);
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 0.0f);
    ImGui::PushStyleColor(ImGuiCol_FrameBg, g_pal.container_highest);
    ImGui::ProgressBar(fraction, ImVec2(width, height), "");
    ImGui::PopStyleColor();
    ImGui::PopStyleVar(2);
}

void theme_warnings(const char* const* lines, u32 count) {
    if (count == 0) return;
    const f32 pad = 8 * s_scale, stripe = 3 * s_scale;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, g_pal.warn_container);
    ImGui::PushStyleColor(ImGuiCol_Border, mix(g_pal.warn_container, g_pal.warn, 0.55f));
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 3 * s_scale);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12 * s_scale + stripe, pad));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(8 * s_scale, 4 * s_scale));
    ImGui::BeginChild("##warnings", ImVec2(0, 0),
                      ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding | ImGuiChildFlags_AutoResizeY,
                      ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    {   // warning-colored stripe along the left edge
        const ImVec2 wp = ImGui::GetWindowPos(), ws = ImGui::GetWindowSize();
        dl->PushClipRect(wp, ImVec2(wp.x + ws.x, wp.y + ws.y));
        dl->AddRectFilled(wp, ImVec2(wp.x + stripe, wp.y + ws.y), ImGui::GetColorU32(g_pal.warn), 3 * s_scale, ImDrawFlags_RoundLeft);
        dl->PopClipRect();
    }
    ImGui::PushTextWrapPos(0.0f);
    for (u32 i = 0; i < count; ++i) ImGui::TextColored(g_pal.on_warn_container, "%s", lines[i]);
    ImGui::PopTextWrapPos();
    ImGui::EndChild();
    ImGui::PopStyleVar(3);
    ImGui::PopStyleColor(2);
}

ImU32 theme_heat(f32 t) { return ImGui::GetColorU32(mix(g_pal.heat_lo, g_pal.heat_hi, t)); }

void theme_help(const char* text) {
    if (!ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort | ImGuiHoveredFlags_AllowWhenDisabled)) return;
    ImGui::BeginTooltip();
    ImGui::PushTextWrapPos(ImGui::GetFontSize() * 26.0f);
    ImGui::TextUnformatted(text);
    ImGui::PopTextWrapPos();
    ImGui::EndTooltip();
}

// ImGui::TableHeadersRow with a taller, vertically centered row (TableHeaderBg strip, dim labels). Headers of
// sortable tables keep their hover fill; the others can't be clicked and get none.
void theme_table_headers() {
    ImGuiTable* t = ImGui::GetCurrentTable();
    if (!t) return;
    if (!t->IsLayoutLocked) ImGui::TableUpdateLayout(t);
    const bool sortable = (t->Flags & ImGuiTableFlags_Sortable) != 0;
    const ImVec4 none(0, 0, 0, 0);
    if (!sortable) {
        ImGui::PushStyleColor(ImGuiCol_HeaderHovered, none);
        ImGui::PushStyleColor(ImGuiCol_HeaderActive, none);
    }
    ImGui::PushStyleColor(ImGuiCol_Text, g_pal.on_surface_variant);
    // TableHeader sizes its label to the row's min height and draws it at the top: ask for one `pad` less than
    // the row and start the label `pad` lower, so it ends up centered in lh + 2 * (cell padding + pad).
    const f32 pad = floorf(2.0f * s_scale);
    ImGui::TableNextRow(ImGuiTableRowFlags_Headers, ImGui::TableGetHeaderRowHeight() + pad);
    const f32 row_y1 = ImGui::GetCursorScreenPos().y;
    if (!t->HostSkipItems) {
        const int n = ImGui::TableGetColumnCount();
        for (int i = 0; i < n; ++i) {
            if (!ImGui::TableSetColumnIndex(i) && t->LastHeldHeaderColumn != i) continue;
            const char* name = (ImGui::TableGetColumnFlags(i) & ImGuiTableColumnFlags_NoHeaderLabel) ? "" : ImGui::TableGetColumnName(i);
            ImGui::SetCursorPosY(ImGui::GetCursorPosY() + pad);
            ImGui::PushID(i);
            ImGui::TableHeader(name);
            ImGui::PopID();
        }
        // Right of the last column: the table's context menu (as TableHeadersRow).
        const f32 my = ImGui::GetMousePos().y;
        if (ImGui::IsMouseReleased(1) && ImGui::TableGetHoveredColumn() == n && my >= row_y1 && my < row_y1 + ImGui::TableGetHeaderRowHeight() + pad * 2.0f)
            ImGui::TableOpenContextMenu(n);
    }
    ImGui::PopStyleColor(sortable ? 1 : 3);
}

// ---- toolbar controls ----------------------------------------------------------------------

// Toolbar rows on top of panels: every control is one frame tall, so they line up with inputs on the same row.
static ImVec2 tool_padding() { return ImVec2(floorf(8.0f * s_scale), ImGui::GetStyle().FramePadding.y); }

bool theme_tool_button(const char* label) {
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, tool_padding());
    const bool pressed = ImGui::Button(label);
    ImGui::PopStyleVar();
    return pressed;
}

bool theme_tool_toggle(const char* label, bool* v) {
    if (*v) {
        ImGui::PushStyleColor(ImGuiCol_Button, g_pal.secondary_container);
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, mix(g_pal.secondary_container, g_pal.on_surface, 0.06f));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, mix(g_pal.secondary_container, g_pal.on_surface, 0.12f));
        ImGui::PushStyleColor(ImGuiCol_Border, mix(g_pal.secondary_container, g_pal.secondary, 0.45f));
    }
    const bool pressed = theme_tool_button(label);
    if (*v) ImGui::PopStyleColor(4);
    if (pressed) *v = !*v;
    return pressed;
}

bool theme_segmented(const char* id, const char* const* labels, u32 count, u32* sel) {
    const ImGuiStyle& st = ImGui::GetStyle();
    const ImVec2 pad = tool_padding();
    const f32 h = ImGui::GetFrameHeight(), r = st.FrameRounding;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    bool changed = false;
    ImGui::PushID(id);
    ImGui::BeginGroup();
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    f32 x = p0.x;
    for (u32 i = 0; i < count; ++i) {
        const ImVec2 ts = ImGui::CalcTextSize(labels[i]);
        const f32 w = floorf(ts.x + pad.x * 2.0f);
        if (i) ImGui::SameLine(0.0f, 0.0f);
        ImGui::PushID((int)i);
        if (ImGui::InvisibleButton("##seg", ImVec2(w, h)) && *sel != i) { *sel = i; changed = true; }
        const bool hovered = ImGui::IsItemHovered(), held = ImGui::IsItemActive();
        ImGui::PopID();
        const ImVec2 a(x, p0.y), b(x + w, p0.y + h);
        const ImDrawFlags corners = count == 1 ? ImDrawFlags_RoundAll : i == 0 ? ImDrawFlags_RoundLeft
                                    : i + 1 == count ? ImDrawFlags_RoundRight : ImDrawFlags_RoundNone;
        const bool on = *sel == i;
        ImVec4 fill = on ? g_pal.secondary_container : ImVec4(0, 0, 0, 0);
        if (held) fill = mix(on ? fill : g_pal.card, g_pal.on_surface, 0.12f);
        else if (hovered) fill = on ? mix(fill, g_pal.on_surface, 0.06f) : alpha(g_pal.on_surface, 0.06f);
        if (fill.w > 0.0f) dl->AddRectFilled(a, b, ImGui::GetColorU32(fill), r, corners);
        if (i) dl->AddLine(ImVec2(x, p0.y + 1.0f), ImVec2(x, p0.y + h - 1.0f), ImGui::GetColorU32(ImGuiCol_Border));
        dl->AddText(ImVec2(floorf(x + (w - ts.x) * 0.5f), p0.y + floorf((h - ts.y) * 0.5f)),
                    ImGui::GetColorU32(on ? g_pal.on_surface : g_pal.on_surface_variant), labels[i]);
        x += w;
    }
    dl->AddRect(p0, ImVec2(x, p0.y + h), ImGui::GetColorU32(ImGuiCol_Border), r, st.FrameBorderSize);
    ImGui::EndGroup();
    ImGui::PopID();
    return changed;
}

// Group box: an auto-height child without its own border; the frame is drawn on the parent's draw list after
// the child ends (its height is known then), with a gap in the top line where the title sits.
namespace {
struct GroupBox {
    ImVec2 title_min, title_max;    // gap in the top line (screen space)
};
}  // namespace
static GroupBox s_groups[8];
static u32 s_group_depth;

void theme_group_begin(const char* title, f32 width) {
    const f32 fs = ImGui::GetFontSize();
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const char* title_end = strstr(title, "##");     // "Name##id": only "Name" is shown
    if (!title_end) title_end = title + strlen(title);
    ImGui::PushFont(g_fonts.medium, 0.0f);
    const f32 line_h = ImGui::GetTextLineHeight();
    const f32 title_w = title_end > title ? ImGui::CalcTextSize(title, title_end).x : 0.0f;
    const ImVec2 at(pos.x + fs * 0.75f, pos.y);
    if (title_w > 0.0f) ImGui::GetWindowDrawList()->AddText(at, ImGui::GetColorU32(g_pal.group_title), title, title_end);
    ImGui::PopFont();
    GroupBox g = { ImVec2(at.x - fs * 0.3f, pos.y), ImVec2(at.x + title_w + fs * 0.3f, pos.y + line_h) };
    if (title_w <= 0.0f) g.title_max.x = g.title_min.x;
    if (s_group_depth < ARRAY_COUNT(s_groups)) s_groups[s_group_depth] = g;
    ++s_group_depth;
    const f32 head = title_w > 0.0f ? floorf(line_h * 0.5f) : 0.0f;
    ImGui::SetCursorScreenPos(ImVec2(pos.x, pos.y + head));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(fs * 0.7f, fs * 0.45f));
    ImGui::BeginChild(title[0] ? title : "##group", ImVec2(width, 0.0f), ImGuiChildFlags_AutoResizeY | ImGuiChildFlags_AlwaysUseWindowPadding,
                      ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    ImGui::PopStyleVar();
    if (head > 0.0f) ImGui::SetCursorPosY(ImGui::GetCursorPosY() + ceilf(line_h * 0.5f) - fs * 0.15f);
}

void theme_group_end() {
    ImGui::EndChild();
    if (s_group_depth) --s_group_depth;
    if (s_group_depth < ARRAY_COUNT(s_groups)) {
        const GroupBox& g = s_groups[s_group_depth];
        const ImVec2 mn = ImGui::GetItemRectMin(), mx = ImGui::GetItemRectMax();
        const f32 x0 = floorf(mn.x) + 0.5f, y0 = floorf(mn.y) + 0.5f, x1 = floorf(mx.x) - 0.5f, y1 = floorf(mx.y) - 0.5f;
        const f32 r = 3.0f * s_scale;
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const f32 gap0 = g.title_min.x < x0 + r ? x0 + r : g.title_min.x, gap1 = g.title_max.x > x1 - r ? x1 - r : g.title_max.x;
        dl->PathLineTo(ImVec2(gap1, y0));
        dl->PathArcToFast(ImVec2(x1 - r, y0 + r), r, 9, 12);
        dl->PathArcToFast(ImVec2(x1 - r, y1 - r), r, 0, 3);
        dl->PathArcToFast(ImVec2(x0 + r, y1 - r), r, 3, 6);
        dl->PathArcToFast(ImVec2(x0 + r, y0 + r), r, 6, 9);
        dl->PathLineTo(ImVec2(gap0, y0));
        dl->PathStroke(ImGui::GetColorU32(g_pal.outline_variant), 1.0f);
    }
    ImGui::Spacing();
}
