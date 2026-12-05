#include "app/settings.h"
#include "zc/file.h"
#include "core/ram_budget.h"
#include "db/store.h"
#include "decomp/decomp.h"
#include "export/crecompile.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

Settings g_settings;
static char s_path[MAX_PATH * 3];
static bool s_disabled;

static void reset_prefs() {
    strcpy_s(g_settings.theme, "system");
    g_settings.show_bytes = true;
    g_settings.region_colors = true;
    g_settings.listing_c = true;
    g_settings.central_store = true;
    g_settings.zoom = 1.0f;
    g_settings.dc_fold_off = 0;
    g_settings.dc_decls = DDECL_SCOPE;
    g_settings.dc_inline = DINL_AUTO;
    g_settings.find_c = false;
    g_settings.find_case = false;
    g_settings.ram_limit_gb = ram_budget_default_gb();
    g_settings.unload_distant = true;
    g_settings.compiler_backend = RECOMP_AUTO;
    g_settings.compiler_path[0] = 0;
    g_settings.compiler_dirs[0] = 0;
    g_settings.check_updates = true;
    g_settings.skip_tag[0] = 0;
}

static void defaults() {
    g_settings = {};
    reset_prefs();
    g_settings.listings = 1;
}

// Portable when peregrine.ini sits next to the exe, else the roaming app data folder.
static void find_path(const wchar_t* override_path) {
    wchar_t path[MAX_PATH];
    if (override_path) {
        wcsncpy_s(path, override_path, _TRUNCATE);
    } else {
        store_ini_path(path, ARRAY_COUNT(path));
        if (wchar_t* slash = wcsrchr(path, L'\\')) {     // %APPDATA%\peregrine may not exist yet
            *slash = 0;
            CreateDirectoryW(path, nullptr);
            *slash = L'\\';
        }
    }
    utf8_from_wide(s_path, sizeof(s_path), path);
}

// ---- ImGui settings handler: [Peregrine][Settings], [Peregrine][Recent] ----

static void* read_open(ImGuiContext*, ImGuiSettingsHandler*, const char* name) {
    if (!strcmp(name, "Settings")) return (void*)1;
    if (!strcmp(name, "Recent")) {
        g_settings.recent_count = 0;
        return (void*)2;
    }
    return nullptr;
}

static void read_line(ImGuiContext*, ImGuiSettingsHandler*, void* entry, const char* line) {
    const char* eq = strchr(line, '=');
    if (!eq) return;
    const size_t klen = (size_t)(eq - line);
    const char* v = eq + 1;
    auto key = [&](const char* k) { return strlen(k) == klen && !strncmp(line, k, klen); };
    if (entry == (void*)2) {
        if (key("File") && g_settings.recent_count < RECENT_MAX && *v)
            strncpy_s(g_settings.recent[g_settings.recent_count++], v, _TRUNCATE);
        return;
    }
    int a, b, c, d, m;
    if (key("Theme")) strncpy_s(g_settings.theme, v, _TRUNCATE);
    else if (key("ShowBytes")) g_settings.show_bytes = atoi(v) != 0;
    else if (key("RegionColors")) g_settings.region_colors = atoi(v) != 0;
    else if (key("ListingC")) g_settings.listing_c = atoi(v) != 0;
    else if (key("CentralStore")) g_settings.central_store = atoi(v) != 0;
    else if (key("Zoom")) {
        const f32 z = (f32)atof(v);
        g_settings.zoom = z >= 0.5f && z <= 3.0f ? z : 1.0f;
    } else if (key("Window") && sscanf(v, "%d,%d,%d,%d,%d", &a, &b, &c, &d, &m) == 5 && c > 100 && d > 100) {
        g_settings.has_placement = true;
        g_settings.x = a; g_settings.y = b; g_settings.w = c; g_settings.h = d;
        g_settings.maximized = m != 0;
    } else if (key("Layout")) g_settings.layout_saved = atoi(v) != 0;
    else if (key("LayoutVersion")) g_settings.layout_version = (u32)atoi(v);
    else if (key("Listings")) g_settings.listings = ((u32)atoi(v) & 0xF) | 1;
    else if (key("ClosedPanels")) g_settings.closed_panels = strtoull(v, nullptr, 10);
    else if (key("DecompFoldOff")) g_settings.dc_fold_off = (u32)strtoul(v, nullptr, 10) & DFO_ALL;
    else if (key("DecompDecls")) g_settings.dc_decls = atoi(v) == DDECL_TOP ? DDECL_TOP : DDECL_SCOPE;
    else if (key("FindC")) g_settings.find_c = atoi(v) != 0;
    else if (key("FindCase")) g_settings.find_case = atoi(v) != 0;
    else if (key("DecompInline")) {
        const int m = atoi(v);
        g_settings.dc_inline = m == DINL_NONE || m == DINL_SMALL ? (u8)m : DINL_AUTO;
    } else if (key("RamLimitGB")) {
        const int gb = atoi(v);
        if (gb >= (int)RAM_LIMIT_MIN_GB) {
            u32 u = (u32)gb;
            if (u > RAM_LIMIT_MAX_GB) u = RAM_LIMIT_MAX_GB;
            g_settings.ram_limit_gb = u;
        }
    } else if (key("UnloadDistant")) g_settings.unload_distant = atoi(v) != 0;
    else if (key("CompilerBackend")) {
        const int cb = atoi(v);
        g_settings.compiler_backend = cb >= 0 && cb < (int)RECOMP_BACKEND_COUNT ? (u8)cb : (u8)RECOMP_AUTO;
    } else if (key("CompilerPath")) strncpy_s(g_settings.compiler_path, v, _TRUNCATE);
    else if (key("CompilerSearchPaths")) strncpy_s(g_settings.compiler_dirs, v, _TRUNCATE);
    else if (key("CheckUpdates")) g_settings.check_updates = atoi(v) != 0;
    else if (key("SkipUpdateTag")) strncpy_s(g_settings.skip_tag, v, _TRUNCATE);
}

static void write_all(ImGuiContext*, ImGuiSettingsHandler* h, ImGuiTextBuffer* out) {
    out->appendf("[%s][Settings]\n", h->TypeName);
    out->appendf("Theme=%s\n", g_settings.theme);
    out->appendf("ShowBytes=%d\n", g_settings.show_bytes ? 1 : 0);
    out->appendf("RegionColors=%d\n", g_settings.region_colors ? 1 : 0);
    out->appendf("ListingC=%d\n", g_settings.listing_c ? 1 : 0);
    out->appendf("CentralStore=%d\n", g_settings.central_store ? 1 : 0);
    out->appendf("Zoom=%.2f\n", g_settings.zoom);
    if (g_settings.has_placement)
        out->appendf("Window=%d,%d,%d,%d,%d\n", g_settings.x, g_settings.y, g_settings.w, g_settings.h, g_settings.maximized ? 1 : 0);
    out->appendf("Layout=1\n");
    out->appendf("LayoutVersion=%u\n", LAYOUT_VERSION);
    out->appendf("Listings=%u\n", g_settings.listings);
    out->appendf("ClosedPanels=%llu\n", (unsigned long long)g_settings.closed_panels);
    out->appendf("DecompFoldOff=%u\nDecompDecls=%u\nDecompInline=%u\n", g_settings.dc_fold_off, g_settings.dc_decls, g_settings.dc_inline);
    out->appendf("FindC=%d\nFindCase=%d\n", g_settings.find_c ? 1 : 0, g_settings.find_case ? 1 : 0);
    out->appendf("RamLimitGB=%u\nUnloadDistant=%d\n", g_settings.ram_limit_gb, g_settings.unload_distant ? 1 : 0);
    out->appendf("CompilerBackend=%u\nCompilerPath=%s\nCompilerSearchPaths=%s\n", g_settings.compiler_backend,
                 g_settings.compiler_path, g_settings.compiler_dirs);
    out->appendf("CheckUpdates=%d\nSkipUpdateTag=%s\n", g_settings.check_updates ? 1 : 0, g_settings.skip_tag);
    out->append("\n");
    out->appendf("[%s][Recent]\n", h->TypeName);
    for (u32 i = 0; i < g_settings.recent_count; ++i) out->appendf("File=%s\n", g_settings.recent[i]);
    out->append("\n");
}

void settings_init(const wchar_t* path, bool disabled) {
    defaults();
    s_disabled = disabled && !path;
    ImGuiSettingsHandler h;
    h.TypeName = "Peregrine";
    h.TypeHash = ImHashStr("Peregrine");
    h.ReadOpenFn = read_open;
    h.ReadLineFn = read_line;
    h.WriteAllFn = write_all;
    ImGui::AddSettingsHandler(&h);
    ImGuiIO& io = ImGui::GetIO();
    if (s_disabled) {
        s_path[0] = 0;
        io.IniFilename = nullptr;
        return;
    }
    find_path(path);
    io.IniFilename = s_path[0] ? s_path : nullptr;
    if (s_path[0]) ImGui::LoadIniSettingsFromDisk(s_path);
}

const char* settings_path() { return s_path; }

void settings_dirty() {
    if (ImGui::GetCurrentContext()) ImGui::MarkIniSettingsDirty();
}

void settings_save() {
    if (!s_disabled && s_path[0]) ImGui::SaveIniSettingsToDisk(s_path);
}

void settings_remove_recent(const char* path8) {
    u32 n = 0;
    for (u32 i = 0; i < g_settings.recent_count; ++i)
        if (_stricmp(g_settings.recent[i], path8) != 0) {
            if (n != i) memcpy(g_settings.recent[n], g_settings.recent[i], sizeof(g_settings.recent[0]));
            ++n;
        }
    g_settings.recent_count = n;
    settings_dirty();
}

void settings_add_recent(const char* path8) {
    settings_remove_recent(path8);
    const u32 keep = g_settings.recent_count < RECENT_MAX ? g_settings.recent_count : RECENT_MAX - 1;
    memmove(g_settings.recent[1], g_settings.recent[0], keep * sizeof(g_settings.recent[0]));
    strncpy_s(g_settings.recent[0], path8, _TRUNCATE);
    g_settings.recent_count = keep + 1;
    settings_dirty();
}

void settings_add_compiler_dir(const char* dir8) {
    const size_t n = strlen(dir8);
    if (!n || strchr(dir8, ';')) return;                    // ';' separates the folders
    char* list = g_settings.compiler_dirs;
    for (const char* p = list; *p;) {
        const char* end = strchr(p, ';');
        if (!end) end = p + strlen(p);
        if ((size_t)(end - p) == n && !_strnicmp(p, dir8, n)) return;
        p = *end ? end + 1 : end;
    }
    const size_t len = strlen(list);
    const bool sep = len && list[len - 1] != ';';
    if (len + (sep ? 1 : 0) + n >= sizeof(g_settings.compiler_dirs)) return;
    if (sep) list[len] = ';';
    memcpy(list + len + (sep ? 1 : 0), dir8, n + 1);
    settings_dirty();
}

void settings_clear_recent() {
    g_settings.recent_count = 0;
    settings_dirty();
}

void settings_reset_defaults() {
    reset_prefs();
    settings_dirty();
}
