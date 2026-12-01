// GUI entry: Win32 window + D3D11 swapchain + Dear ImGui (docking) loop, idle when there is no input.
// Shell modeled on ez-pc-bench src/app/main_gui.cpp; panels are in views.cpp, the open program and its
// analysis worker in session.cpp.
#include "app/session.h"
#include "app/views.h"
#include "arch/x86.h"
#include "core/file.h"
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
#include <stdio.h>
#include <string.h>
#include <wchar.h>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

static constexpr f32 FONT_SIZE = 15.0f;

struct Gfx {
    ID3D11Device* device;
    ID3D11DeviceContext* ctx;
    IDXGISwapChain* swapchain;
    ID3D11RenderTargetView* rtv;
    UINT resize_w, resize_h;
    bool occluded;
};
static Gfx s_gfx;
static HWND s_hwnd;
static f32 s_dpi_scale = 1.0f;
static bool s_dpi_changed;
static ImFont* s_font_ui;
static ImFont* s_font_mono;

static wchar_t s_pending_open[2048];    // set by drag & drop / command line, opened between frames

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

// ---- fonts & style ---------------------------------------------------------------------------------

static ImFont* load_resource_font(int id) {
    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(id), MAKEINTRESOURCEW(10));     // 10 = RT_RCDATA
    if (!res) return nullptr;
    HGLOBAL mem = LoadResource(nullptr, res);
    void* data = mem ? LockResource(mem) : nullptr;
    const DWORD size = SizeofResource(nullptr, res);
    if (!data || !size) return nullptr;
    ImFontConfig cfg;
    cfg.FontDataOwnedByAtlas = false;   // resource memory, not ours to free
    cfg.OversampleH = 1;
    cfg.PixelSnapH = true;
    return ImGui::GetIO().Fonts->AddFontFromMemoryTTF(data, (int)size, 0.0f, &cfg);
}

static ImFont* load_system_font(const wchar_t* file) {
    wchar_t path[MAX_PATH];
    GetWindowsDirectoryW(path, MAX_PATH);
    wcscat_s(path, L"\\Fonts\\");
    wcscat_s(path, file);
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) return nullptr;
    char path8[MAX_PATH * 3];
    utf8_from_wide(path8, sizeof(path8), path);
    ImFontConfig cfg;
    cfg.OversampleH = 1;
    cfg.PixelSnapH = true;
    return ImGui::GetIO().Fonts->AddFontFromFileTTF(path8, 0.0f, &cfg);
}

static void load_fonts() {
    s_font_ui = load_resource_font(101);                // gui.rc: Inter-Regular.ttf
    if (!s_font_ui) s_font_ui = load_system_font(L"segoeui.ttf");
    s_font_mono = load_system_font(L"CascadiaMono.ttf");
    if (!s_font_mono) s_font_mono = load_system_font(L"consola.ttf");
    if (!s_font_mono) s_font_mono = s_font_ui;
}

// Plain dark style for M0; the ez-pc-bench theme (palette roles, light / dark / named schemes) comes in M2.
static void apply_style(f32 scale) {
    ImGuiStyle st;
    ImGui::StyleColorsDark(&st);
    st.WindowRounding = 0.0f;
    st.FrameRounding = 3.0f;
    st.TabRounding = 3.0f;
    st.ScrollbarRounding = 3.0f;
    st.WindowBorderSize = 1.0f;
    st.CellPadding = ImVec2(6.0f, 1.0f);
    st.ScaleAllSizes(scale);
    st.FontSizeBase = FONT_SIZE;
    st.FontScaleDpi = scale;
    ImGui::GetStyle() = st;
}

// ---- window ----

static void set_title() {
    wchar_t title[1200];
    if (g_ses.loaded) {
        wchar_t path[1024];
        wide_from_utf8(path, 1024, g_ses.prog.path);
        const wchar_t* slash = wcsrchr(path, L'\\');
        swprintf(title, 1200, L"%s - Peregrine", slash ? slash + 1 : path);
    } else {
        wcscpy_s(title, L"Peregrine");
    }
    SetWindowTextW(s_hwnd, title);
}

static void run_open_dialog() {
    wchar_t path[2048] = {};
    OPENFILENAMEW ofn = { sizeof(ofn) };
    ofn.hwndOwner = s_hwnd;
    ofn.lpstrFilter = L"Executables (*.exe, *.dll, *.sys)\0*.exe;*.dll;*.sys;*.ocx;*.efi;*.cpl;*.scr\0All files\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = ARRAY_COUNT(path);
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&ofn)) views_open(path);
}

static LRESULT WINAPI wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    // Ctrl+Wheel zooms instead of scrolling (handled before ImGui sees the wheel).
    if (msg == WM_MOUSEWHEEL && (GET_KEYSTATE_WPARAM(wp) & MK_CONTROL)) {
        views_zoom(GET_WHEEL_DELTA_WPARAM(wp) > 0 ? 1 : -1);
        return 0;
    }
    if (ImGui_ImplWin32_WndProcHandler(hwnd, msg, wp, lp)) return true;
    switch (msg) {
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
        case WM_DROPFILES: {
            const HDROP drop = (HDROP)wp;
            if (DragQueryFileW(drop, 0, s_pending_open, ARRAY_COUNT(s_pending_open)) == 0) s_pending_open[0] = 0;
            DragFinish(drop);
            return 0;
        }
        case WM_SYSCOMMAND:
            if ((wp & 0xfff0) == SC_KEYMENU) return 0;
            break;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int) {
    ImGui_ImplWin32_EnableDpiAwareness();
    x86_init();

    // Arguments: the file to open, plus dev flags for scripted hotkey tests (views.h):
    //   --keys "<chords>"   --state-out <file>   --exit
    int argc = 0;
    char script_keys[4096] = {}, state_out[1024] = {};
    bool script_exit = false;
    if (wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc)) {
        for (int i = 1; i < argc; ++i) {
            if (!wcscmp(argv[i], L"--keys") && i + 1 < argc) utf8_from_wide(script_keys, sizeof(script_keys), argv[++i]);
            else if (!wcscmp(argv[i], L"--state-out") && i + 1 < argc) utf8_from_wide(state_out, sizeof(state_out), argv[++i]);
            else if (!wcscmp(argv[i], L"--exit")) script_exit = true;
            else if (wcsncmp(argv[i], L"--", 2) != 0 && !s_pending_open[0]) wcsncpy_s(s_pending_open, argv[i], _TRUNCATE);
        }
        LocalFree(argv);
    }

    s_dpi_scale = ImGui_ImplWin32_GetDpiScaleForMonitor(MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY));
    WNDCLASSEXW wc = { sizeof(wc), CS_CLASSDC, wnd_proc, 0, 0, inst, nullptr, LoadCursorW(nullptr, IDC_ARROW),
                       CreateSolidBrush(RGB(15, 15, 15)), nullptr, L"peregrine", nullptr };
    RegisterClassExW(&wc);
    RECT work = {};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int win_w = (int)(1400 * s_dpi_scale), win_h = (int)(900 * s_dpi_scale);
    if (win_w > (work.right - work.left) * 9 / 10) win_w = (work.right - work.left) * 9 / 10;
    if (win_h > (work.bottom - work.top) * 9 / 10) win_h = (work.bottom - work.top) * 9 / 10;
    s_hwnd = CreateWindowW(wc.lpszClassName, L"Peregrine", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, win_w, win_h,
                           nullptr, nullptr, inst, nullptr);
    const BOOL dark = TRUE;
    DwmSetWindowAttribute(s_hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
    DragAcceptFiles(s_hwnd, TRUE);
    if (!create_device(s_hwnd)) {
        MessageBoxW(nullptr, L"Failed to create a Direct3D 11 device.", L"Peregrine", MB_ICONERROR);
        return 1;
    }
    ShowWindow(s_hwnd, SW_SHOWDEFAULT);
    UpdateWindow(s_hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    // No ImGui keyboard navigation: the listing and lists have their own cursor, and every key comes from the
    // hotkey table (app/hotkeys.cpp). Tab / Ctrl+Tab still work.
    io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;
    io.IniFilename = nullptr;
    apply_style(s_dpi_scale);
    ImGui_ImplWin32_Init(s_hwnd);
    ImGui_ImplDX11_Init(s_gfx.device, s_gfx.ctx);
    load_fonts();
    views_set_fonts(s_font_ui, s_font_mono);
    session_init(s_hwnd);
    if (script_keys[0]) views_script(script_keys, state_out[0] ? state_out : nullptr, script_exit);

    // Frame pacing: vsync while there is input (and for a second after it), otherwise sleep until a message.
    f64 last_input = timer_now();
    bool quit = false;
    while (!quit) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) quit = true;
            last_input = timer_now();
        }
        if (quit) break;
        if (s_pending_open[0]) {
            views_open(s_pending_open);
            s_pending_open[0] = 0;
            last_input = timer_now();
        }
        const bool occluded = s_gfx.occluded && s_gfx.swapchain->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED;
        // While the analysis runs, redraw ~10 times a second for the progress (the worker also posts WM_NULL
        // when it finishes). A dev key script runs at full frame rate.
        const bool scripting = views_script_running();
        const bool busy = session_busy();
        if (!scripting && (occluded || (timer_now() - last_input > 1.0 && !busy))) {
            MsgWaitForMultipleObjectsEx(0, nullptr, occluded ? 100 : INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
            continue;
        }
        if (!scripting && busy && timer_now() - last_input > 1.0) MsgWaitForMultipleObjectsEx(0, nullptr, 100, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        s_gfx.occluded = false;
        if (s_dpi_changed) {
            apply_style(s_dpi_scale);
            s_dpi_changed = false;
        }
        if (s_gfx.resize_w && s_gfx.resize_h) {
            release_rtv();
            s_gfx.swapchain->ResizeBuffers(0, s_gfx.resize_w, s_gfx.resize_h, DXGI_FORMAT_UNKNOWN, 0);
            s_gfx.resize_w = s_gfx.resize_h = 0;
            create_rtv();
        }

        if (session_poll()) views_on_generation();     // between frames: nothing holds the old generation
        if (views_take_title_dirty()) set_title();
        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();
        views_draw(&quit);
        ImGui::Render();
        const f32 clear[4] = { 0.06f, 0.06f, 0.06f, 1.0f };
        s_gfx.ctx->OMSetRenderTargets(1, &s_gfx.rtv, nullptr);
        s_gfx.ctx->ClearRenderTargetView(s_gfx.rtv, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        s_gfx.occluded = s_gfx.swapchain->Present(1, 0) == DXGI_STATUS_OCCLUDED;

        // Modal OS dialogs run outside the ImGui frame (they pump messages into wnd_proc).
        if (views_take_open_dialog()) {
            run_open_dialog();
            last_input = timer_now();
        }
    }

    views_close();
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    destroy_device();
    DestroyWindow(s_hwnd);
    UnregisterClassW(wc.lpszClassName, inst);
    return 0;
}
