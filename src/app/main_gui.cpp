// GUI entry: Win32 window + D3D11 swapchain + Dear ImGui (docking) loop, idle when there is no input.
// Shell modeled on ez-pc-bench src/app/main_gui.cpp (theme, title bar colors, DPI, frame pacing); the window
// contents are in views.cpp, the open files and their analysis workers in session.cpp, settings in settings.cpp.
// The generic Win32 / D3D11 pieces (device, title bar, placement, dialogs, capture, input fixes) are libzcomms' zc_ui.
#include "app/decomp_pool.h"
#include "app/find.h"
#include "app/session.h"
#include "app/settings.h"
#include "app/theme.h"
#include "app/ui.h"
#include "app/update_ui.h"
#include "app/views.h"
#include "arch/x86.h"
#include "core/pg_runtime.h"
#include "extup/extup.h"
#include "zc/capture.h"
#include "zc/crash.h"
#include "zc/dialogs.h"
#include "zc/file.h"
#include "zc/gfx.h"
#include "zc/placement.h"
#include "zc/str.h"
#include "zc/win_style.h"
#include "core/ram_budget.h"
#include "db/store.h"
#include "zc/timer.h"
#include "imgui.h"
#include "imgui_internal.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

static Gfx s_gfx;
static HWND s_hwnd;
static f32 s_dpi_scale = 1.0f;
static bool s_dpi_changed;
static bool s_scripted;     // dev key script: the real mouse / keyboard / focus changes are ignored

// Files to open between frames (drag & drop, command line).
static wchar_t s_pending[16][1024];
static u32 s_pending_count;

static void queue_open(const wchar_t* path) {
    if (s_pending_count < ARRAY_COUNT(s_pending)) wcsncpy_s(s_pending[s_pending_count++], path, _TRUNCATE);
}

static void queue_dropped(void*, const char* const* paths, u32 count) {
    for (u32 i = 0; i < count && s_pending_count < ARRAY_COUNT(s_pending); ++i)
        if (wide_from_utf8(s_pending[s_pending_count], ARRAY_COUNT(s_pending[0]), paths[i])) ++s_pending_count;
}

// ---- window ----------------------------------------------------------------------------------------

// Title bar matching the app background and mode (Windows 11; silently ignored elsewhere).
static void update_title_bar() {
    f32 bg[3], fg[3];
    theme_bg_rgb(bg);
    theme_text_rgb(fg);
    style_title_bar(s_hwnd, theme_is_dark(), bg, fg);
}

static void set_title() {
    wchar_t title[1200];
    if (const char* name = views_title()) {
        wchar_t file[1024];
        wide_from_utf8(file, 1024, name);
        swprintf(title, 1200, L"%s - Peregrine", file);
    } else {
        wcscpy_s(title, L"Peregrine");
    }
    SetWindowTextW(s_hwnd, title);
}

// ---- OS dialogs (run between frames; COM is initialized in wWinMain) ----------------------------------

// An OPENFILENAME-style filter ("Name\0spec\0...\0") as PickFilters. The dialogs get no extra "All files" row:
// every filter of views.cpp already has one.
namespace {
struct DialogFilters {
    PickFilter list[16];
    char name[16][128];
    char spec[16][1024];
    u32 count;
};
}  // namespace
static DialogFilters s_filters;

static void split_filter(const wchar_t* filter) {
    DialogFilters& f = s_filters;
    f.count = 0;
    for (const wchar_t* p = filter; p && *p && f.count < ARRAY_COUNT(f.list);) {
        const wchar_t* spec = p + wcslen(p) + 1;
        if (!*spec) break;
        const u32 i = f.count;
        if (utf8_from_wide_trunc(f.name[i], sizeof(f.name[i]), p) && utf8_from_wide(f.spec[i], sizeof(f.spec[i]), spec)) {
            f.list[i] = { f.name[i], f.spec[i] };
            ++f.count;
        }
        p = spec + wcslen(spec) + 1;
    }
}

// The other file dialogs (Diff with, Open as, Export, Import symbols, ...): one file, opened or saved, or a folder.
static void run_file_dialog(u8 kind) {
    const FileDialogSpec* spec = views_file_dialog_spec(kind);
    if (!spec->title) return;
    char title[256], ext[64] = {};
    utf8_from_wide_trunc(title, sizeof(title), spec->title);
    PickOptions o;
    o.title = title;
    o.owner = s_hwnd;
    o.all_files = false;
    char initial[3 * 1024] = {}, dir[3 * 1024] = {};       // UTF-8 of a 1024-unit path
    if (spec->folder) {
        o.kind = PICK_FOLDER;
    } else {
        o.kind = spec->save ? PICK_SAVE : PICK_FILE;
        // e.g. Desktop\<name>.patched.exe or the project path: the folder starts the dialog, the name fills it in.
        wchar_t initial_w[1024] = {};
        views_file_dialog_initial(kind, initial_w, ARRAY_COUNT(initial_w));
        utf8_from_wide(initial, sizeof(initial), initial_w);
        const char* name = initial;
        char* sep = strrchr(initial, '\\');
        char* fsep = strrchr(initial, '/');
        if (fsep && (!sep || fsep > sep)) sep = fsep;
        if (sep) {
            const size_t dlen = (size_t)(sep - initial);
            const size_t copy_len = (dlen == 2 && initial[1] == ':') ? 3 : dlen;      // "C:\"
            memcpy(dir, initial, copy_len);
            dir[copy_len] = 0;
            name = sep + 1;
        }
        o.initial_dir = dir[0] ? dir : nullptr;
        o.file_name = name;
        if (spec->ext) utf8_from_wide(ext, sizeof(ext), spec->ext);
        o.default_ext = ext[0] ? ext : nullptr;
        split_filter(spec->filter);
        o.filters = s_filters.list;
        o.filter_count = s_filters.count;
    }
    char path8[3 * 1024];
    wchar_t path[1024];
    if (pick_run(&o, path8, sizeof(path8)) && wide_from_utf8(path, ARRAY_COUNT(path), path8)) views_file_chosen(kind, path);
    else views_file_cancelled(kind);
}

static void run_open_dialog() {
    static char buf[96 * 1024];         // several files: full paths joined by '\n'
    split_filter(views_open_dialog_filter());
    PickOptions o;
    o.kind = PICK_FILES;
    o.owner = s_hwnd;
    o.filters = s_filters.list;
    o.filter_count = s_filters.count;
    o.all_files = false;
    if (!pick_run(&o, buf, sizeof(buf))) return;
    static wchar_t paths[64][1024];     // several: their tabs + one project
    const wchar_t* list[64];
    u32 n = 0;
    for (char* p = buf; *p && n < ARRAY_COUNT(paths);) {
        char* end = strchr(p, '\n');
        if (end) *end = 0;
        if (wide_from_utf8(paths[n], ARRAY_COUNT(paths[n]), p)) {
            list[n] = paths[n];
            ++n;
        }
        if (!end) break;
        p = end + 1;
    }
    if (n == 1) views_open(list[0]);    // one file
    else if (n) views_open_many(list, n);
}

// Saves the main window's normal rectangle + maximized state into the settings.
static void store_placement() {
    WinPlacement p = {};
    if (!save_placement(s_hwnd, &p)) return;
    g_settings.has_placement = true;
    g_settings.x = p.x;
    g_settings.y = p.y;
    g_settings.w = p.w;
    g_settings.h = p.h;
    g_settings.maximized = p.maximized;
}

static LRESULT WINAPI wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (s_scripted && is_user_input(msg)) return DefWindowProcW(hwnd, msg, wp, lp);
    // Ctrl+Wheel zooms instead of scrolling (handled before ImGui sees the wheel).
    if (const i32 steps = win_ctrl_wheel_steps(msg, wp)) {
        views_zoom(steps);
        return 0;
    }
    // Clear held keys/buttons right away instead of relying on io.AppFocusLost: modal OS dialogs (such as
    // File > Open from Ctrl+O) and brief focus bounces queue WM_KILLFOCUS + WM_SETFOCUS before the next
    // NewFrame(), so ImGui's multi-viewport focus coalescing overwrites AppFocusLost back to false and leaves
    // keys like Ctrl stuck down (blocking all mouse-wheel scrolling until a standalone WM_KILLFOCUS clears them).
    if (msg == WM_KILLFOCUS) win_clear_imgui_input();
    win_wheel_mouse_pos(hwnd, msg, lp);
    if (ImGui_ImplWin32_WndProcHandler(hwnd, msg, wp, lp)) return true;
    switch (msg) {
        case WM_SETFOCUS:
            win_focus_mouse_pos(hwnd);
            break;
        case WM_SIZE:
            gfx_on_size(&s_gfx, wp, lp);
            return 0;
        case WM_DPICHANGED:
            s_dpi_scale = win_dpi_changed(hwnd, wp, lp, s_dpi_scale, DPI_TRUST_PARAMS);
            s_dpi_changed = true;
            return 0;
        case WM_SETTINGCHANGE:
            if (win_is_theme_change(msg, lp)) theme_system_changed();
            break;
        case WM_DROPFILES:
            win_drop_files(wp, queue_dropped, nullptr, ARRAY_COUNT(s_pending));
            return 0;
        case WM_SYSCOMMAND:
            if (win_suppress_keymenu(wp, lp, false)) return 0;
            break;
        case WM_CLOSE:
            store_placement();
            break;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int) {
    pg_harden_process();
#ifdef PG_CRASH_REPORT
    pg_crash_init("peregrine", true, nullptr, L"ui-main");
#endif
    ImGui_ImplWin32_EnableDpiAwareness();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    // Arguments: files to open, plus dev flags (views.h): --keys "<tokens>" --state-out <file> --exit,
    // --ini <file> (settings file; scripted runs use none otherwise), --theme <id> (this session only).
    int argc = 0;
    char script_keys[16384] = {}, state_out[1024] = {}, theme_arg[64] = {};
    wchar_t ini_arg[1024] = {};
    bool script_exit = false;
    if (wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc)) {
        for (int i = 1; i < argc; ++i) {
            if (!wcscmp(argv[i], L"--keys") && i + 1 < argc) utf8_from_wide(script_keys, sizeof(script_keys), argv[++i]);
            else if (!wcscmp(argv[i], L"--state-out") && i + 1 < argc) utf8_from_wide(state_out, sizeof(state_out), argv[++i]);
            else if (!wcscmp(argv[i], L"--ini") && i + 1 < argc) wcsncpy_s(ini_arg, argv[++i], _TRUNCATE);
            else if (!wcscmp(argv[i], L"--theme") && i + 1 < argc) utf8_from_wide(theme_arg, sizeof(theme_arg), argv[++i]);
            else if (!wcscmp(argv[i], L"--exit")) script_exit = true;
            else if (wcsncmp(argv[i], L"--", 2) != 0) queue_open(argv[i]);
        }
        LocalFree(argv);
    }

    // ImGui first: the settings (theme, window placement, skipped update tag) live in its ini file.
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    // No ImGui keyboard navigation: the listing and lists have their own cursor, and every key comes from the
    // hotkey table (app/hotkeys.cpp). Tab / Ctrl+Tab still work.
    io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;
    settings_init(ini_arg[0] ? ini_arg : nullptr, script_keys[0] != 0);
    // Self-updater (before window / session setup): finishes or applies an earlier update; exits if relaunched.
    if (update_ui_init() == EXTUP_INIT_EXIT) {
        ImGui::DestroyContext();
        CoUninitialize();
#ifdef PG_CRASH_REPORT
        crash_shutdown();
#endif
        return 0;
    }
    x86_init();
    ram_budget_set_gb(g_settings.ram_limit_gb);
    ram_budget_set_unload_distant(g_settings.unload_distant);
    if (!script_keys[0] || ini_arg[0]) store_init(g_settings.central_store);     // scripted runs: next to the binary
    ThemeMode theme = THEME_SYSTEM;
    theme_find(g_settings.theme, &theme);
    if (theme_arg[0]) theme_find(theme_arg, &theme);
    theme_set_mode(theme);
    theme_take_change();
    views_init();

    s_dpi_scale = ImGui_ImplWin32_GetDpiScaleForMonitor(MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY));
    f32 bg[3];
    theme_bg_rgb(bg);
    // App icon (gui.rc), picked at the system's size for crisp edges.
    WNDCLASSEXW wc = { sizeof(wc), CS_CLASSDC, wnd_proc, 0, 0, inst, (HICON)load_app_icon(inst, MAKEINTRESOURCEW(1), SM_CXICON),
                       LoadCursorW(nullptr, IDC_ARROW), CreateSolidBrush(to_colorref(bg)), nullptr, L"peregrine",
                       (HICON)load_app_icon(inst, MAKEINTRESOURCEW(1), SM_CXSMICON) };
    RegisterClassExW(&wc);
    // The saved placement, if it is still on a monitor; else a default size on the primary work area.
    const WinPlacement saved = { g_settings.has_placement, g_settings.x, g_settings.y, g_settings.w, g_settings.h,
                                 g_settings.maximized };
    PlacementOptions po;
    po.default_w = 1500;
    po.default_h = 950;
    po.min_saved_w = po.min_saved_h = 0;
    WinRect rect;
    bool maximized;
    const bool use_placement = initial_rect(&saved, &po, s_dpi_scale, &rect, &maximized);
    s_hwnd = CreateWindowW(wc.lpszClassName, L"Peregrine", WS_OVERLAPPEDWINDOW, rect.left, rect.top, rect.right - rect.left,
                           rect.bottom - rect.top, nullptr, nullptr, inst, nullptr);
    update_title_bar();
    DragAcceptFiles(s_hwnd, TRUE);
    if (!create_device(&s_gfx, s_hwnd, 0)) {
        MessageBoxW(nullptr, L"Failed to create a Direct3D 11 device.", L"Peregrine", MB_ICONERROR);
        update_ui_shutdown();
        return 1;
    }
    // A scripted run doesn't take the focus from the user (and ignores the real input, see wnd_proc).
    s_scripted = script_keys[0] != 0;
#ifdef PG_CRASH_REPORT
    crash_set_show_dialog(!s_scripted);
#endif
    // Saved rect + show in one call (placement_show). A scripted run shows the normal rect, never maximized.
    placement_show(s_hwnd, use_placement ? &rect : nullptr, maximized && !s_scripted,
                   s_scripted ? PLACEMENT_SHOW_NOACTIVATE : PLACEMENT_SHOW_NORMAL);

    s_dpi_scale = ImGui_ImplWin32_GetDpiScaleForHwnd(s_hwnd);
    s_dpi_changed = false;
    theme_apply_style(s_dpi_scale);
    ImGui_ImplWin32_Init(s_hwnd);
    ImGui_ImplDX11_Init(s_gfx.device, s_gfx.ctx);
    theme_load_fonts();
    io.FontDefault = g_fonts.regular;
    session_init(s_hwnd);
    host_ui_start();            // MCP named pipe: `peregrine-cli mcp --attach` works in this session
    if (g_settings.check_updates && !s_scripted && !script_exit && !state_out[0]) update_ui_start_auto_check();
    if (script_keys[0]) views_script(script_keys, state_out[0] ? state_out : nullptr, script_exit);

    // Frame pacing: vsync while there is input (and for a second after it), otherwise sleep until a message.
    f64 last_input = timer_now();
    bool quit = false;
    while (!quit) {
        ui_db_lock();       // released while waiting (the decompiler worker reads prototypes from the database)
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) quit = true;
            last_input = timer_now();
        }
        if (quit) { ui_db_unlock(); break; }
        if (sel_dragging()) last_input = timer_now();          // a drag outside the panel scrolls without input
        if (host_ui_run_jobs()) last_input = timer_now();      // MCP requests: run, then redraw what they changed
        if (s_pending_count) {
            const wchar_t* list[ARRAY_COUNT(s_pending)];
            for (u32 i = 0; i < s_pending_count; ++i) list[i] = s_pending[i];
            views_open_many(list, s_pending_count);     // several dropped / given files: one project
            s_pending_count = 0;
            last_input = timer_now();
        }
        const bool occluded = gfx_occluded(&s_gfx);
        // While an analysis runs, redraw ~10 times a second for the progress (the worker also posts WM_NULL when
        // it finishes). A dev key script runs at full frame rate.
        const bool scripting = views_script_running();
        const bool busy = views_busy() || diff_ui_busy() || find_busy() || decomp_pool_busy() || update_ui_busy();
        if (!scripting && (occluded || (timer_now() - last_input > 1.0 && !busy))) {
            ui_db_unlock();
            MsgWaitForMultipleObjectsEx(0, nullptr, occluded ? 100 : INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
            continue;
        }
        if (!scripting && busy && timer_now() - last_input > 1.0) {
            ui_db_unlock();
            MsgWaitForMultipleObjectsEx(0, nullptr, 100, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
            ui_db_lock();
        }
        s_gfx.occluded = false;
        if (s_dpi_changed || theme_take_change()) {
            theme_apply_style(s_dpi_scale);
            update_title_bar();
            s_dpi_changed = false;
        }
        gfx_apply_resize(&s_gfx);

        views_poll();       // between frames: nothing holds an old generation
        if (views_take_title_dirty()) set_title();
        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        // ImGui_ImplWin32_ProcessKeyEventsWorkarounds() only reconciles Left/Right Shift and Win: release any
        // modifier Win32 reports physically up, so a missed WM_KEYUP can't leave Ctrl/Shift stuck.
        if (!s_scripted) sync_modifier_keys();
        ImGui::NewFrame();
        views_draw(&quit);
        ImGui::Render();
        f32 clear[4] = { 0, 0, 0, 1 };
        theme_bg_rgb(clear);
        gfx_clear(&s_gfx, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        ui_db_unlock();
        gfx_present(&s_gfx);
        ui_db_lock();
        if (const wchar_t* shot = views_take_shot()) capture_window_png(s_hwnd, shot);

        // Modal OS dialogs run outside the ImGui frame (they pump messages into wnd_proc).
        if (views_take_open_dialog()) {
            run_open_dialog();
            last_input = timer_now();
        }
        if (const u8 kind = views_take_file_dialog()) {
            run_file_dialog(kind);
            last_input = timer_now();
        }
        ui_db_unlock();
    }

    if (IsWindow(s_hwnd)) {
        store_placement();
        ShowWindow(s_hwnd, SW_HIDE);
    }
    views_save_settings();
    settings_save();
    char clean_env[8] = {};
    const bool clean_exit = GetEnvironmentVariableA("PEREGRINE_CLEAN_EXIT", clean_env, sizeof(clean_env)) && clean_env[0] == '1';
    if (!clean_exit) {
        // Persist dirty databases / analysis caches, then let the OS reclaim all address space, heap blocks,
        // mapped files, D3D11 resources, handles, and worker threads in bulk (DESIGN.md §6.4).
        views_flush_for_exit();
        if (IsWindow(s_hwnd)) DestroyWindow(s_hwnd);
        fflush(nullptr);
        update_ui_shutdown();
        TerminateProcess(GetCurrentProcess(), 0);
    }
    host_ui_stop();             // before the sessions go: a client may be waiting for a job
    views_close_all();
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    destroy_device(&s_gfx);
    DestroyWindow(s_hwnd);
    UnregisterClassW(wc.lpszClassName, inst);
    CoUninitialize();
#ifdef PG_CRASH_REPORT
    crash_shutdown();
#endif
    update_ui_shutdown();
    return 0;
}
