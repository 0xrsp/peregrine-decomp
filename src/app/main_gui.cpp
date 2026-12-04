// GUI entry: Win32 window + D3D11 swapchain + Dear ImGui (docking) loop, idle when there is no input.
// Shell modeled on ez-pc-bench src/app/main_gui.cpp (theme, title bar colors, DPI, frame pacing); the window
// contents are in views.cpp, the open files and their analysis workers in session.cpp, settings in settings.cpp.
#include "app/decomp_pool.h"
#include "app/find.h"
#include "app/session.h"
#include "app/settings.h"
#include "app/theme.h"
#include "app/ui.h"
#include "app/views.h"
#include "arch/x86.h"
#include "core/crash.h"
#include "core/file.h"
#include "core/ram_budget.h"
#include "db/store.h"
#include "core/timer.h"
#include "imgui.h"
#include "imgui_internal.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"
#include <windows.h>
#include <shellapi.h>
#include <commdlg.h>
#include <d3d11.h>
#include <dxgi.h>
#include <dwmapi.h>
#include <wincodec.h>
#include <shobjidl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "windowscodecs")   // dev screenshots (PNG)
#pragma comment(lib, "ole32")

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

namespace {
struct Gfx {
    ID3D11Device* device;
    ID3D11DeviceContext* ctx;
    IDXGISwapChain* swapchain;
    ID3D11RenderTargetView* rtv;
    UINT resize_w, resize_h;
    bool occluded;
};
}  // namespace
static Gfx s_gfx;
static HWND s_hwnd;
static f32 s_dpi_scale = 1.0f;
static bool s_dpi_changed;

// Files to open between frames (drag & drop, command line).
static wchar_t s_pending[16][1024];
static u32 s_pending_count;

static void queue_open(const wchar_t* path) {
    if (s_pending_count < ARRAY_COUNT(s_pending)) wcsncpy_s(s_pending[s_pending_count++], path, _TRUNCATE);
}

// ---- D3D11 -----------------------------------------------------------------------------------------

static void create_rtv() {
    ID3D11Texture2D* back = nullptr;
    s_gfx.swapchain->GetBuffer(0, IID_PPV_ARGS(&back));
    s_gfx.device->CreateRenderTargetView(back, nullptr, &s_gfx.rtv);
    back->Release();
}

static void release_rtv() {
    if (s_gfx.rtv) { s_gfx.rtv->Release(); s_gfx.rtv = nullptr; }
}

static bool create_device(HWND hwnd) {
    DXGI_SWAP_CHAIN_DESC sd = {};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0 };
    HRESULT hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, levels, 1, D3D11_SDK_VERSION,
                                               &sd, &s_gfx.swapchain, &s_gfx.device, nullptr, &s_gfx.ctx);
    if (hr == DXGI_ERROR_UNSUPPORTED)
        hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, levels, 1, D3D11_SDK_VERSION, &sd,
                                           &s_gfx.swapchain, &s_gfx.device, nullptr, &s_gfx.ctx);
    if (FAILED(hr)) return false;
    create_rtv();
    return true;
}

static void destroy_device() {
    release_rtv();
    if (s_gfx.swapchain) s_gfx.swapchain->Release();
    if (s_gfx.ctx) s_gfx.ctx->Release();
    if (s_gfx.device) s_gfx.device->Release();
    s_gfx = {};
}

// ---- window ----------------------------------------------------------------------------------------

static COLORREF to_colorref(const f32 c[3]) {
    return RGB((int)(c[0] * 255 + 0.5f), (int)(c[1] * 255 + 0.5f), (int)(c[2] * 255 + 0.5f));
}

// Title bar matching the app background and mode (Windows 11; silently ignored elsewhere).
static void style_title_bar(HWND hwnd) {
    const BOOL dark = theme_is_dark();
    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
    f32 bg[3], fg[3];
    theme_bg_rgb(bg);
    theme_text_rgb(fg);
    const COLORREF caption = to_colorref(bg), text = to_colorref(fg);
    DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, &caption, sizeof(caption));
    DwmSetWindowAttribute(hwnd, DWMWA_TEXT_COLOR, &text, sizeof(text));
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

// Folder picker (the common item dialog with FOS_PICKFOLDERS; COM is initialized in wWinMain).
static bool pick_folder(const wchar_t* title, wchar_t* out, u32 cap) {
    IFileOpenDialog* d = nullptr;
    if (FAILED(CoCreateInstance(__uuidof(FileOpenDialog), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&d)))) return false;
    DWORD opts = 0;
    d->GetOptions(&opts);
    d->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    d->SetTitle(title);
    bool ok = false;
    IShellItem* item = nullptr;
    if (SUCCEEDED(d->Show(s_hwnd)) && SUCCEEDED(d->GetResult(&item))) {
        PWSTR p = nullptr;
        if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &p))) {
            ok = wcslen(p) < cap;
            if (ok) wcscpy_s(out, cap, p);
            CoTaskMemFree(p);
        }
        item->Release();
    }
    d->Release();
    return ok;
}

// The other file dialogs (Diff with, Open as, Export, Import symbols, ...): one file, opened or saved, or a folder.
static void run_file_dialog(u8 kind) {
    const FileDialogSpec* spec = views_file_dialog_spec(kind);
    if (!spec->title) return;
    if (spec->folder) {
        wchar_t dir[1024] = {};
        if (pick_folder(spec->title, dir, ARRAY_COUNT(dir))) views_file_chosen(kind, dir);
        else views_file_cancelled(kind);
        return;
    }
    wchar_t path[1024] = {};
    wchar_t init_dir[1024] = {};
    views_file_dialog_initial(kind, path, ARRAY_COUNT(path));      // e.g. Desktop\<name>.patched.exe or project path
    const wchar_t* sep = wcsrchr(path, L'\\');
    const wchar_t* fsep = wcsrchr(path, L'/');
    if (fsep && (!sep || fsep > sep)) sep = fsep;
    if (sep) {
        const size_t dlen = (size_t)(sep - path);
        const size_t copy_len = (dlen == 2 && path[1] == L':') ? 3 : dlen;
        if (copy_len > 0 && copy_len < ARRAY_COUNT(init_dir)) {
            wmemcpy(init_dir, path, copy_len);
            init_dir[copy_len] = 0;
        }
        wchar_t base[1024] = {};
        wcsncpy_s(base, sep + 1, _TRUNCATE);
        wcsncpy_s(path, base, _TRUNCATE);
    }
    OPENFILENAMEW ofn = { sizeof(ofn) };
    ofn.hwndOwner = s_hwnd;
    ofn.lpstrTitle = spec->title;
    ofn.lpstrFilter = spec->filter;
    ofn.lpstrDefExt = spec->ext;
    ofn.lpstrInitialDir = init_dir[0] ? init_dir : nullptr;
    ofn.lpstrFile = path;
    ofn.nMaxFile = ARRAY_COUNT(path);
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | (spec->save ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST);
    if (spec->save ? GetSaveFileNameW(&ofn) : GetOpenFileNameW(&ofn)) views_file_chosen(kind, path);
    else views_file_cancelled(kind);
}

static void run_open_dialog() {
    static wchar_t buf[32 * 1024];      // several files: directory, then names, double-NUL terminated
    buf[0] = 0;
    OPENFILENAMEW ofn = { sizeof(ofn) };
    ofn.hwndOwner = s_hwnd;
    ofn.lpstrFilter = views_open_dialog_filter();
    ofn.lpstrFile = buf;
    ofn.nMaxFile = ARRAY_COUNT(buf);
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_ALLOWMULTISELECT | OFN_EXPLORER;
    if (!GetOpenFileNameW(&ofn)) return;
    const wchar_t* dir = buf;
    const wchar_t* name = dir + wcslen(dir) + 1;
    if (!*name) { views_open(dir); return; }       // one file: the full path
    static wchar_t paths[64][1024];                 // several: their tabs + one project
    const wchar_t* list[64];
    u32 n = 0;
    for (; *name && n < ARRAY_COUNT(paths); name += wcslen(name) + 1, ++n) {
        swprintf(paths[n], 1024, L"%s\\%s", dir, name);
        list[n] = paths[n];
    }
    views_open_many(list, n);
}

// Saves the main window's normal rectangle + maximized state into the settings.
static void save_placement() {
    WINDOWPLACEMENT wp = { sizeof(wp) };
    if (!GetWindowPlacement(s_hwnd, &wp)) return;
    const RECT& r = wp.rcNormalPosition;
    g_settings.has_placement = true;
    g_settings.x = r.left;
    g_settings.y = r.top;
    g_settings.w = r.right - r.left;
    g_settings.h = r.bottom - r.top;
    g_settings.maximized = wp.showCmd == SW_SHOWMAXIMIZED || IsZoomed(s_hwnd);
}

// Dev: PNG of the app window only (PrintWindow, never the screen).
static bool capture_window_png(HWND hwnd, const wchar_t* path) {
    RECT rc;
    GetClientRect(hwnd, &rc);
    const int w = rc.right - rc.left, h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) return false;
    HDC wdc = GetDC(hwnd);
    HDC mdc = CreateCompatibleDC(wdc);
    BITMAPINFO bi = {};
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(wdc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    HGDIOBJ old = SelectObject(mdc, bmp);
    const BOOL ok = PrintWindow(hwnd, mdc, PW_CLIENTONLY | 2 /* PW_RENDERFULLCONTENT */);
    SelectObject(mdc, old);
    bool saved = false;
    if (ok && bits) {
        IWICImagingFactory* f = nullptr;
        IWICStream* st = nullptr;
        IWICBitmapEncoder* enc = nullptr;
        IWICBitmapFrameEncode* frame = nullptr;
        if (SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&f))) &&
            SUCCEEDED(f->CreateStream(&st)) && SUCCEEDED(st->InitializeFromFilename(path, GENERIC_WRITE)) &&
            SUCCEEDED(f->CreateEncoder(GUID_ContainerFormatPng, nullptr, &enc)) && SUCCEEDED(enc->Initialize(st, WICBitmapEncoderNoCache)) &&
            SUCCEEDED(enc->CreateNewFrame(&frame, nullptr)) && SUCCEEDED(frame->Initialize(nullptr)) &&
            SUCCEEDED(frame->SetSize((UINT)w, (UINT)h))) {
            // PrintWindow leaves alpha undefined: make it opaque and write BGRA (PNG's native 32-bit format).
            for (int i = 0; i < w * h; ++i) ((u8*)bits)[i * 4 + 3] = 0xFF;
            WICPixelFormatGUID fmt = GUID_WICPixelFormat32bppBGRA;
            saved = SUCCEEDED(frame->SetPixelFormat(&fmt)) && IsEqualGUID(fmt, GUID_WICPixelFormat32bppBGRA) &&
                    SUCCEEDED(frame->WritePixels((UINT)h, (UINT)w * 4, (UINT)(w * h * 4), (BYTE*)bits)) && SUCCEEDED(frame->Commit()) &&
                    SUCCEEDED(enc->Commit());
        }
        if (frame) frame->Release();
        if (enc) enc->Release();
        if (st) st->Release();
        if (f) f->Release();
    }
    DeleteObject(bmp);
    DeleteDC(mdc);
    ReleaseDC(hwnd, wdc);
    return saved;
}

static bool s_scripted;     // dev key script: the real mouse / keyboard / focus changes are ignored

static bool is_user_input(UINT msg) {
    return (msg >= WM_MOUSEFIRST && msg <= WM_MOUSELAST) || (msg >= WM_KEYFIRST && msg <= WM_KEYLAST) || msg == WM_MOUSELEAVE ||
           msg == WM_NCMOUSEMOVE || msg == WM_SETFOCUS || msg == WM_KILLFOCUS || msg == WM_INPUTLANGCHANGE;
}

// ImGui_ImplWin32_ProcessKeyEventsWorkarounds() only reconciles Left/Right Shift and Win (and doesn't clear
// ImGuiMod_*). Release any modifier ImGui still considers down when Win32 reports it physically up, so a
// missed WM_KEYUP (global hotkeys, overlays, modal loops) can't leave Ctrl/Shift stuck and disable wheeling.
static void sync_modifier_keys() {
    if (s_scripted) return;
    ImGuiIO& io = ImGui::GetIO();
    auto down = [](int vk) { return (GetAsyncKeyState(vk) & 0x8000) != 0; };
    const bool lctrl = down(VK_LCONTROL), rctrl = down(VK_RCONTROL), ctrl = lctrl || rctrl || down(VK_CONTROL);
    const bool lshift = down(VK_LSHIFT), rshift = down(VK_RSHIFT), shift = lshift || rshift || down(VK_SHIFT);
    const bool lalt = down(VK_LMENU), ralt = down(VK_RMENU), alt = lalt || ralt || down(VK_MENU);
    const bool lwin = down(VK_LWIN), rwin = down(VK_RWIN), super = lwin || rwin;
    if (ImGui::IsKeyDown(ImGuiKey_LeftCtrl) && !lctrl) io.AddKeyEvent(ImGuiKey_LeftCtrl, false);
    if (ImGui::IsKeyDown(ImGuiKey_RightCtrl) && !rctrl) io.AddKeyEvent(ImGuiKey_RightCtrl, false);
    if (ImGui::IsKeyDown(ImGuiKey_LeftShift) && !lshift) io.AddKeyEvent(ImGuiKey_LeftShift, false);
    if (ImGui::IsKeyDown(ImGuiKey_RightShift) && !rshift) io.AddKeyEvent(ImGuiKey_RightShift, false);
    if (ImGui::IsKeyDown(ImGuiKey_LeftAlt) && !lalt) io.AddKeyEvent(ImGuiKey_LeftAlt, false);
    if (ImGui::IsKeyDown(ImGuiKey_RightAlt) && !ralt) io.AddKeyEvent(ImGuiKey_RightAlt, false);
    if (ImGui::IsKeyDown(ImGuiKey_LeftSuper) && !lwin) io.AddKeyEvent(ImGuiKey_LeftSuper, false);
    if (ImGui::IsKeyDown(ImGuiKey_RightSuper) && !rwin) io.AddKeyEvent(ImGuiKey_RightSuper, false);
    if (io.KeyCtrl && !ctrl) io.AddKeyEvent(ImGuiMod_Ctrl, false);
    if (io.KeyShift && !shift) io.AddKeyEvent(ImGuiMod_Shift, false);
    if (io.KeyAlt && !alt) io.AddKeyEvent(ImGuiMod_Alt, false);
    if (io.KeySuper && !super) io.AddKeyEvent(ImGuiMod_Super, false);
}

static LRESULT WINAPI wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (s_scripted && is_user_input(msg)) return DefWindowProcW(hwnd, msg, wp, lp);
    // Ctrl+Wheel zooms instead of scrolling (handled before ImGui sees the wheel).
    if (msg == WM_MOUSEWHEEL && (GET_KEYSTATE_WPARAM(wp) & MK_CONTROL)) {
        views_zoom(GET_WHEEL_DELTA_WPARAM(wp) > 0 ? 1 : -1);
        return 0;
    }
    if (msg == WM_KILLFOCUS && ImGui::GetCurrentContext()) {
        // Clear held keys/buttons right away instead of relying on io.AppFocusLost: modal OS dialogs (such as
        // File > Open from Ctrl+O) and brief focus bounces queue WM_KILLFOCUS + WM_SETFOCUS before the next
        // NewFrame(), so ImGui's multi-viewport focus coalescing overwrites AppFocusLost back to false and leaves
        // keys like Ctrl stuck down (blocking all mouse-wheel scrolling until a standalone WM_KILLFOCUS clears them).
        ImGuiIO& io = ImGui::GetIO();
        io.ClearEventsQueue();
        io.ClearInputKeys();
        io.ClearInputMouse();
    }
    if ((msg == WM_MOUSEWHEEL || msg == WM_MOUSEHWHEEL) && ImGui::GetCurrentContext()) {
        POINT pt = { (int)(short)LOWORD(lp), (int)(short)HIWORD(lp) };
        ScreenToClient(hwnd, &pt);
        ImGui::GetIO().AddMousePosEvent((f32)pt.x, (f32)pt.y);
    }
    if (ImGui_ImplWin32_WndProcHandler(hwnd, msg, wp, lp)) return true;
    switch (msg) {
        case WM_SETFOCUS:
            if (ImGui::GetCurrentContext()) {
                POINT pt;
                if (GetCursorPos(&pt) && WindowFromPoint(pt) == hwnd) {
                    ScreenToClient(hwnd, &pt);
                    ImGui::GetIO().AddMousePosEvent((f32)pt.x, (f32)pt.y);
                }
            }
            break;
        case WM_SIZE:
            if (wp != SIZE_MINIMIZED) { s_gfx.resize_w = LOWORD(lp); s_gfx.resize_h = HIWORD(lp); }
            return 0;
        case WM_DPICHANGED: {
            s_dpi_scale = HIWORD(wp) / 96.0f;
            s_dpi_changed = true;
            const RECT* r = (const RECT*)lp;
            SetWindowPos(hwnd, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
            return 0;
        }
        case WM_SETTINGCHANGE:
            if (lp && wcscmp((const wchar_t*)lp, L"ImmersiveColorSet") == 0) theme_system_changed();
            break;
        case WM_DROPFILES: {
            const HDROP drop = (HDROP)wp;
            const UINT n = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
            for (UINT i = 0; i < n; ++i) {
                wchar_t path[1024];
                if (DragQueryFileW(drop, i, path, ARRAY_COUNT(path))) queue_open(path);
            }
            DragFinish(drop);
            return 0;
        }
        case WM_SYSCOMMAND:
            if ((wp & 0xfff0) == SC_KEYMENU) return 0;
            break;
        case WM_CLOSE:
            save_placement();
            break;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// The saved placement, if it is still on a monitor; else a default size on the primary work area.
static bool initial_rect(RECT* r, bool* maximized) {
    *maximized = false;
    if (g_settings.has_placement) {
        const RECT s = { g_settings.x, g_settings.y, g_settings.x + g_settings.w, g_settings.y + g_settings.h };
        if (MonitorFromRect(&s, MONITOR_DEFAULTTONULL)) {
            *r = s;
            *maximized = g_settings.maximized;
            return true;
        }
    }
    RECT work = {};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int w = (int)(1500 * s_dpi_scale), h = (int)(950 * s_dpi_scale);
    if (w > (work.right - work.left) * 9 / 10) w = (work.right - work.left) * 9 / 10;
    if (h > (work.bottom - work.top) * 9 / 10) h = (work.bottom - work.top) * 9 / 10;
    r->left = work.left + (work.right - work.left - w) / 2;
    r->top = work.top + (work.bottom - work.top - h) / 2;
    r->right = r->left + w;
    r->bottom = r->top + h;
    return false;
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int) {
#ifdef PG_CRASH_REPORT
    {
        CrashConfig ccfg = {};
        ccfg.app_name = "peregrine";
        ccfg.show_dialog = true;
        ccfg.write_minidump = true;
        crash_init(&ccfg);
        crash_thread_init(L"ui-main");
    }
#endif
    ImGui_ImplWin32_EnableDpiAwareness();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    x86_init();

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

    // ImGui first: the settings (theme, window placement) live in its ini file.
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    // No ImGui keyboard navigation: the listing and lists have their own cursor, and every key comes from the
    // hotkey table (app/hotkeys.cpp). Tab / Ctrl+Tab still work.
    io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;
    settings_init(ini_arg[0] ? ini_arg : nullptr, script_keys[0] != 0);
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
    auto icon = [&](int metric) {           // app icon (gui.rc), picked at the system's size for crisp edges
        int size = GetSystemMetrics(metric);
        return (HICON)LoadImageW(inst, MAKEINTRESOURCEW(1), IMAGE_ICON, size, size, LR_DEFAULTCOLOR);
    };
    WNDCLASSEXW wc = { sizeof(wc), CS_CLASSDC, wnd_proc, 0, 0, inst, icon(SM_CXICON), LoadCursorW(nullptr, IDC_ARROW),
                       CreateSolidBrush(to_colorref(bg)), nullptr, L"peregrine", icon(SM_CXSMICON) };
    RegisterClassExW(&wc);
    RECT rect;
    bool maximized;
    const bool use_placement = initial_rect(&rect, &maximized);
    s_hwnd = CreateWindowW(wc.lpszClassName, L"Peregrine", WS_OVERLAPPEDWINDOW, rect.left, rect.top, rect.right - rect.left,
                           rect.bottom - rect.top, nullptr, nullptr, inst, nullptr);
    style_title_bar(s_hwnd);
    DragAcceptFiles(s_hwnd, TRUE);
    if (!create_device(s_hwnd)) {
        MessageBoxW(nullptr, L"Failed to create a Direct3D 11 device.", L"Peregrine", MB_ICONERROR);
        return 1;
    }
    // A scripted run doesn't take the focus from the user (and ignores the real input, see wnd_proc).
    s_scripted = script_keys[0] != 0;
#ifdef PG_CRASH_REPORT
    crash_set_show_dialog(!s_scripted);
#endif
    if (use_placement) {
        // Apply the saved workspace rect and show in one call: an earlier SetWindowPlacement(..., SW_HIDE) enters
        // win32k's first-ShowWindow path and consumes STARTF_USESHOWWINDOW / startup foreground activation, causing
        // the later ShowWindow to open behind other windows.
        WINDOWPLACEMENT wp = { sizeof(wp) };
        GetWindowPlacement(s_hwnd, &wp);
        wp.rcNormalPosition = rect;
        wp.showCmd = s_scripted ? SW_SHOWNOACTIVATE : maximized ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL;
        SetWindowPlacement(s_hwnd, &wp);
    } else {
        ShowWindow(s_hwnd, s_scripted ? SW_SHOWNOACTIVATE : SW_SHOWDEFAULT);
    }
    if (!s_scripted && !IsIconic(s_hwnd)) SetForegroundWindow(s_hwnd);
    UpdateWindow(s_hwnd);

    s_dpi_scale = ImGui_ImplWin32_GetDpiScaleForHwnd(s_hwnd);
    s_dpi_changed = false;
    theme_apply_style(s_dpi_scale);
    ImGui_ImplWin32_Init(s_hwnd);
    ImGui_ImplDX11_Init(s_gfx.device, s_gfx.ctx);
    theme_load_fonts();
    io.FontDefault = g_fonts.regular;
    session_init(s_hwnd);
    host_ui_start();            // MCP named pipe: `peregrine-cli mcp --attach` works in this session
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
        const bool occluded = s_gfx.occluded && s_gfx.swapchain->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED;
        // While an analysis runs, redraw ~10 times a second for the progress (the worker also posts WM_NULL when
        // it finishes). A dev key script runs at full frame rate.
        const bool scripting = views_script_running();
        const bool busy = views_busy() || diff_ui_busy() || find_busy() || decomp_pool_busy();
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
            style_title_bar(s_hwnd);
            s_dpi_changed = false;
        }
        if (s_gfx.resize_w && s_gfx.resize_h) {
            release_rtv();
            s_gfx.swapchain->ResizeBuffers(0, s_gfx.resize_w, s_gfx.resize_h, DXGI_FORMAT_UNKNOWN, 0);
            s_gfx.resize_w = s_gfx.resize_h = 0;
            create_rtv();
        }

        views_poll();       // between frames: nothing holds an old generation
        if (views_take_title_dirty()) set_title();
        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        sync_modifier_keys();
        ImGui::NewFrame();
        views_draw(&quit);
        ImGui::Render();
        f32 clear[4] = { 0, 0, 0, 1 };
        theme_bg_rgb(clear);
        s_gfx.ctx->OMSetRenderTargets(1, &s_gfx.rtv, nullptr);
        s_gfx.ctx->ClearRenderTargetView(s_gfx.rtv, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        ui_db_unlock();
        s_gfx.occluded = s_gfx.swapchain->Present(1, 0) == DXGI_STATUS_OCCLUDED;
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
        save_placement();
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
        TerminateProcess(GetCurrentProcess(), 0);
    }
    host_ui_stop();             // before the sessions go: a client may be waiting for a job
    views_close_all();
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    destroy_device();
    DestroyWindow(s_hwnd);
    UnregisterClassW(wc.lpszClassName, inst);
    CoUninitialize();
#ifdef PG_CRASH_REPORT
    crash_shutdown();
#endif
    return 0;
}
