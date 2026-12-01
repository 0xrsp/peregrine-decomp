// GUI entry: Win32 window + D3D11 swapchain + Dear ImGui (docking) loop, idle when there is no input.
// M0: open a file (menu, drag & drop, command line) into docked Info / Segments / Imports / Exports / Listing
// panels. Shell modeled on ez-pc-bench src/app/main_gui.cpp; views move to their own files in M2.
#include "analysis/program.h"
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

// The open program and the UI state around it.
static Program s_prog;
static bool s_loaded;
static char s_error[512];
static bool s_error_popup;
static wchar_t s_pending_open[2048];    // set by drag & drop / command line, opened between frames
static bool s_want_open_dialog;
static bool s_layout_built;
static bool s_show_demo;

static constexpr u32 HISTORY_MAX = 256;
struct ListingView {
    u32 cursor;                 // selected instruction index
    bool scroll_pending;        // bring the cursor into view this frame
    Rva history[HISTORY_MAX];   // back stack
    u32 history_count;
    char goto_buf[256];
    bool goto_open;
};
static ListingView s_lv;
static ImGuiTextFilter s_imp_filter, s_exp_filter;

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

// ---- program ---------------------------------------------------------------------------------------

static void set_title() {
    wchar_t title[1200];
    if (s_loaded) {
        wchar_t path[1024];
        wide_from_utf8(path, 1024, s_prog.path);
        const wchar_t* slash = wcsrchr(path, L'\\');
        swprintf(title, 1200, L"%s - Peregrine", slash ? slash + 1 : path);
    } else {
        wcscpy_s(title, L"Peregrine");
    }
    SetWindowTextW(s_hwnd, title);
}

static void open_program(const wchar_t* path) {
    if (s_loaded) program_close(&s_prog);
    s_loaded = false;
    s_lv = {};
    char err[256];
    if (program_open(&s_prog, path, err, sizeof(err))) {
        s_loaded = true;
        if (s_prog.img.entry != RVA_NONE) {
            s_lv.cursor = program_insn_lower_bound(&s_prog, s_prog.img.entry);
            s_lv.scroll_pending = true;
        }
    } else {
        char path8[1024];
        utf8_from_wide(path8, sizeof(path8), path);
        snprintf(s_error, sizeof(s_error), "%s\n\n%s", path8, err);
        s_error_popup = true;
    }
    set_title();
}

static void close_program() {
    if (s_loaded) program_close(&s_prog);
    s_loaded = false;
    s_lv = {};
    set_title();
}

static void run_open_dialog() {
    wchar_t path[2048] = {};
    OPENFILENAMEW ofn = { sizeof(ofn) };
    ofn.hwndOwner = s_hwnd;
    ofn.lpstrFilter = L"Executables (*.exe, *.dll, *.sys)\0*.exe;*.dll;*.sys;*.ocx;*.efi;*.cpl;*.scr\0All files\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = ARRAY_COUNT(path);
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&ofn)) open_program(path);
}

// Instruction index for `rva` (the instruction containing it, or the next one).
static u32 insn_index_at(Rva rva) {
    u32 i = program_insn_lower_bound(&s_prog, rva);
    if (i > 0 && (i >= s_prog.insn_count || s_prog.insns[i].rva != rva)) {
        const Insn& prev = s_prog.insns[i - 1];
        if (prev.rva + prev.len > rva) --i;
    }
    return i;
}

static void navigate(Rva rva) {
    if (!s_loaded || !s_prog.insn_count) return;
    const u32 i = insn_index_at(rva);
    if (i >= s_prog.insn_count) return;
    if (s_lv.history_count == HISTORY_MAX) {
        memmove(s_lv.history, s_lv.history + 1, (HISTORY_MAX - 1) * sizeof(Rva));
        --s_lv.history_count;
    }
    s_lv.history[s_lv.history_count++] = s_prog.insns[s_lv.cursor].rva;
    s_lv.cursor = i;
    s_lv.scroll_pending = true;
}

static void navigate_back() {
    if (!s_lv.history_count) return;
    s_lv.cursor = insn_index_at(s_lv.history[--s_lv.history_count]);
    s_lv.scroll_pending = true;
}

// Hex VA (with or without 0x) or a symbol name.
static bool parse_address(const char* s, Rva* out) {
    while (*s == ' ') ++s;
    char* end = nullptr;
    const u64 va = _strtoui64(s, &end, 16);
    if (end && end != s && (!*end || *end == ' ')) {
        *out = program_rva(&s_prog, va);
        return *out != RVA_NONE;
    }
    for (u32 i = 0; i < s_prog.sym_count; ++i)
        if (!strcmp(s_prog.syms[i].name, s)) { *out = s_prog.syms[i].rva; return true; }
    return false;
}

// ---- views -----------------------------------------------------------------------------------------

static void draw_info() {
    if (!ImGui::Begin("Info")) { ImGui::End(); return; }
    if (s_loaded) {
        const Image* img = &s_prog.img;
        ImGui::TextWrapped("%s", s_prog.path);
        ImGui::Separator();
        ImGui::Text("Format     %s%s, %s", img->arch == ARCH_X64 ? "PE32+" : "PE32", img->is_dll ? " DLL" : "", arch_name(img->arch));
        ImGui::Text("Base       %016llX", (unsigned long long)img->base);
        if (img->entry != RVA_NONE) ImGui::Text("Entry      %016llX", (unsigned long long)program_va(&s_prog, img->entry));
        ImGui::Text("Image      0x%X bytes, file %llu bytes", img->mem_size, (unsigned long long)img->file_size);
        ImGui::Text("Imports    %u, exports %u", img->import_count, img->export_count);
        ImGui::Text("Analysis   load %.2f ms, sweep %.2f ms", s_prog.load_ms, s_prog.sweep_ms);
        if (img->warnings[0]) ImGui::TextColored(ImVec4(1.0f, 0.75f, 0.3f, 1.0f), "Warnings: %s", img->warnings);
    } else {
        ImGui::TextDisabled("No file open.");
    }
    ImGui::End();
}

static void draw_segments() {
    if (!ImGui::Begin("Segments")) { ImGui::End(); return; }
    if (s_loaded && ImGui::BeginTable("##segs", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("Start");
        ImGui::TableSetupColumn("Size");
        ImGui::TableSetupColumn("Flags");
        ImGui::TableHeadersRow();
        ImGui::PushFont(s_font_mono, 0.0f);
        for (u32 i = 0; i < s_prog.img.seg_count; ++i) {
            const Segment* s = &s_prog.img.segs[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID((int)i);
            if (ImGui::Selectable(s->name, false, ImGuiSelectableFlags_SpanAllColumns)) navigate(s->rva);
            ImGui::PopID();
            ImGui::TableNextColumn();
            ImGui::Text("%016llX", (unsigned long long)program_va(&s_prog, s->rva));
            ImGui::TableNextColumn();
            ImGui::Text("%X", s->vsize);
            ImGui::TableNextColumn();
            ImGui::Text("%c%c%c", (s->flags & SEG_READ) ? 'r' : '-', (s->flags & SEG_WRITE) ? 'w' : '-', (s->flags & SEG_EXEC) ? 'x' : '-');
        }
        ImGui::PopFont();
        ImGui::EndTable();
    }
    ImGui::End();
}

static void draw_imports() {
    if (!ImGui::Begin("Imports")) { ImGui::End(); return; }
    if (s_loaded) {
        ImGui::SetNextItemWidth(-FLT_MIN);
        s_imp_filter.Draw("##filter");
        if (ImGui::BeginTable("##imps", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("IAT slot");
            ImGui::TableSetupColumn("DLL");
            ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();
            ImGui::PushFont(s_font_mono, 0.0f);
            for (u32 i = 0; i < s_prog.img.import_count; ++i) {
                const Import* im = &s_prog.img.imports[i];
                const char* name = im->name ? im->name : "";
                if (!s_imp_filter.PassFilter(name) && !s_imp_filter.PassFilter(im->dll)) continue;
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::Text("%016llX", (unsigned long long)program_va(&s_prog, im->iat));
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(im->dll);
                ImGui::TableNextColumn();
                if (im->by_ordinal || !im->name) ImGui::Text("#%u", im->ordinal);
                else ImGui::TextUnformatted(name);
            }
            ImGui::PopFont();
            ImGui::EndTable();
        }
    }
    ImGui::End();
}

static void draw_exports() {
    if (!ImGui::Begin("Exports")) { ImGui::End(); return; }
    if (s_loaded) {
        ImGui::SetNextItemWidth(-FLT_MIN);
        s_exp_filter.Draw("##filter");
        if (ImGui::BeginTable("##exps", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Address");
            ImGui::TableSetupColumn("Ord");
            ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();
            ImGui::PushFont(s_font_mono, 0.0f);
            for (u32 i = 0; i < s_prog.img.export_count; ++i) {
                const Export* e = &s_prog.img.exports[i];
                const char* name = e->name ? e->name : "";
                if (!s_exp_filter.PassFilter(name)) continue;
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                char addr[32];
                if (e->forward) snprintf(addr, sizeof(addr), "forward");
                else snprintf(addr, sizeof(addr), "%016llX", (unsigned long long)program_va(&s_prog, e->rva));
                ImGui::PushID((int)i);
                if (ImGui::Selectable(addr, false, ImGuiSelectableFlags_SpanAllColumns) && !e->forward) navigate(e->rva);
                ImGui::PopID();
                ImGui::TableNextColumn();
                ImGui::Text("%u", e->ordinal);
                ImGui::TableNextColumn();
                if (e->forward) ImGui::Text("%s -> %s", name, e->forward);
                else ImGui::TextUnformatted(name);
            }
            ImGui::PopFont();
            ImGui::EndTable();
        }
    }
    ImGui::End();
}

static ImVec4 flow_color(u8 flow) {
    switch (flow) {
        case FLOW_CALL: case FLOW_CALL_IND: return ImVec4(0.55f, 0.78f, 1.0f, 1.0f);
        case FLOW_JMP: case FLOW_JCC: case FLOW_JMP_IND: return ImVec4(0.95f, 0.80f, 0.45f, 1.0f);
        case FLOW_RET: return ImVec4(1.0f, 0.55f, 0.55f, 1.0f);
        case FLOW_TRAP: case FLOW_INVALID: return ImVec4(0.55f, 0.55f, 0.55f, 1.0f);
        default: return ImGui::GetStyleColorVec4(ImGuiCol_Text);
    }
}

static void draw_listing() {
    if (!ImGui::Begin("Listing")) { ImGui::End(); return; }
    if (!s_loaded) {
        ImGui::TextDisabled("Open a file: File > Open (Ctrl+O), drag & drop, or pass it on the command line.");
        ImGui::End();
        return;
    }
    // Keys while the listing (or its table) is focused: G go to, Esc / Alt+Left back, Enter follow target.
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows) && !ImGui::GetIO().WantTextInput) {
        if (ImGui::IsKeyPressed(ImGuiKey_G)) { s_lv.goto_open = true; s_lv.goto_buf[0] = 0; }
        if (ImGui::IsKeyPressed(ImGuiKey_Escape) || (ImGui::GetIO().KeyAlt && ImGui::IsKeyPressed(ImGuiKey_LeftArrow))) navigate_back();
        if (ImGui::IsKeyPressed(ImGuiKey_DownArrow) && s_lv.cursor + 1 < s_prog.insn_count) { ++s_lv.cursor; s_lv.scroll_pending = true; }
        if (ImGui::IsKeyPressed(ImGuiKey_UpArrow) && s_lv.cursor > 0) { --s_lv.cursor; s_lv.scroll_pending = true; }
        if (ImGui::IsKeyPressed(ImGuiKey_Enter) && s_lv.cursor < s_prog.insn_count && s_prog.insns[s_lv.cursor].target != RVA_NONE)
            navigate(s_prog.insns[s_lv.cursor].target);
    }

    ImGui::PushFont(s_font_mono, 0.0f);
    const ImGuiTableFlags flags = ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable |
                                  ImGuiTableFlags_SizingFixedFit;
    if (ImGui::BeginTable("##listing", 4, flags)) {
        ImGui::TableSetupColumn("Address");
        ImGui::TableSetupColumn("Bytes");
        ImGui::TableSetupColumn("Label");
        ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch);
        ImGuiListClipper clip;
        clip.Begin((int)s_prog.insn_count);
        if (s_lv.scroll_pending) clip.IncludeItemByIndex((int)s_lv.cursor);
        char text[256], addr[24], bytes[32];
        while (clip.Step()) {
            for (int row = clip.DisplayStart; row < clip.DisplayEnd; ++row) {
                const Insn& in = s_prog.insns[row];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                snprintf(addr, sizeof(addr), "%016llX", (unsigned long long)program_va(&s_prog, in.rva));
                ImGui::PushID(row);
                if (ImGui::Selectable(addr, (u32)row == s_lv.cursor, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick)) {
                    s_lv.cursor = (u32)row;
                    if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && in.target != RVA_NONE) navigate(in.target);
                }
                ImGui::PopID();
                if (s_lv.scroll_pending && (u32)row == s_lv.cursor) {
                    ImGui::SetScrollHereY(0.25f);
                    s_lv.scroll_pending = false;
                }
                ImGui::TableNextColumn();
                u32 n = 0;
                for (u32 b = 0; b < in.len && b < 8; ++b) n += (u32)snprintf(bytes + n, sizeof(bytes) - n, "%02X", s_prog.img.mem[in.rva + b]);
                if (in.len > 8) snprintf(bytes + n, sizeof(bytes) - n, "+");
                ImGui::TextDisabled("%s", bytes);
                ImGui::TableNextColumn();
                if (const Symbol* s = program_symbol_at(&s_prog, in.rva)) ImGui::TextColored(ImVec4(0.6f, 0.9f, 0.6f, 1.0f), "%s", s->name);
                ImGui::TableNextColumn();
                program_format_insn(&s_prog, in.rva, text, sizeof(text));
                ImGui::TextColored(flow_color(in.flow), "%s", text);
            }
        }
        ImGui::EndTable();
    }
    ImGui::PopFont();

    if (s_lv.goto_open) {
        ImGui::OpenPopup("Go to");
        s_lv.goto_open = false;
    }
    if (ImGui::BeginPopupModal("Go to", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextUnformatted("Address (hex) or name:");
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        const bool enter = ImGui::InputText("##goto", s_lv.goto_buf, sizeof(s_lv.goto_buf), ImGuiInputTextFlags_EnterReturnsTrue);
        Rva rva = RVA_NONE;
        const bool valid = parse_address(s_lv.goto_buf, &rva);
        if (!valid && s_lv.goto_buf[0]) ImGui::TextDisabled("not found");
        if ((enter || ImGui::Button("Go")) && valid) {
            navigate(rva);
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
    ImGui::End();
}

static void draw_status_bar() {
    const f32 h = ImGui::GetFrameHeight();
    if (ImGui::BeginViewportSideBar("##status", ImGui::GetMainViewport(), ImGuiDir_Down, h, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_MenuBar)) {
        if (ImGui::BeginMenuBar()) {
            if (s_loaded && s_lv.cursor < s_prog.insn_count) {
                const Insn& in = s_prog.insns[s_lv.cursor];
                const Segment* seg = image_segment_at(&s_prog.img, in.rva);
                ImGui::Text("%016llX  %s  |  %u instructions", (unsigned long long)program_va(&s_prog, in.rva), seg ? seg->name : "",
                            s_prog.insn_count);
            } else {
                ImGui::TextDisabled("Ready");
            }
            ImGui::EndMenuBar();
        }
    }
    ImGui::End();
}

static void draw_menu(bool* quit) {
    if (ImGui::Shortcut(ImGuiMod_Ctrl | ImGuiKey_O, ImGuiInputFlags_RouteGlobal)) s_want_open_dialog = true;
    if (!ImGui::BeginMainMenuBar()) return;
    if (ImGui::BeginMenu("File")) {
        if (ImGui::MenuItem("Open...", "Ctrl+O")) s_want_open_dialog = true;
        if (ImGui::MenuItem("Close", nullptr, false, s_loaded)) close_program();
        ImGui::Separator();
        if (ImGui::MenuItem("Exit", "Alt+F4")) *quit = true;
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Navigate")) {
        if (ImGui::MenuItem("Go to...", "G", false, s_loaded)) { s_lv.goto_open = true; s_lv.goto_buf[0] = 0; }
        if (ImGui::MenuItem("Back", "Esc", false, s_lv.history_count > 0)) navigate_back();
        if (ImGui::MenuItem("Entry point", nullptr, false, s_loaded && s_prog.img.entry != RVA_NONE)) navigate(s_prog.img.entry);
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("View")) {
        if (ImGui::MenuItem("Reset layout")) s_layout_built = false;
        ImGui::MenuItem("ImGui demo", nullptr, &s_show_demo);
        ImGui::EndMenu();
    }
    ImGui::EndMainMenuBar();
}

// Default layout: tables on the left, listing in the center. Rebuilt on every start (no imgui.ini in M0).
static void build_layout(ImGuiID dock) {
    ImGui::DockBuilderRemoveNode(dock);
    ImGui::DockBuilderAddNode(dock, ImGuiDockNodeFlags_DockSpace);
    ImGui::DockBuilderSetNodeSize(dock, ImGui::GetMainViewport()->WorkSize);
    ImGuiID left = 0, center = 0, left_top = 0, left_bottom = 0;
    ImGui::DockBuilderSplitNode(dock, ImGuiDir_Left, 0.30f, &left, &center);
    ImGui::DockBuilderSplitNode(left, ImGuiDir_Up, 0.35f, &left_top, &left_bottom);
    ImGui::DockBuilderDockWindow("Info", left_top);
    ImGui::DockBuilderDockWindow("Segments", left_top);
    ImGui::DockBuilderDockWindow("Exports", left_bottom);
    ImGui::DockBuilderDockWindow("Imports", left_bottom);
    ImGui::DockBuilderDockWindow("Listing", center);
    ImGui::DockBuilderFinish(dock);
}

static void draw_frame(bool* quit) {
    draw_menu(quit);
    draw_status_bar();
    const ImGuiID dock = ImGui::DockSpaceOverViewport(0, ImGui::GetMainViewport());
    if (!s_layout_built) {
        build_layout(dock);
        s_layout_built = true;
    }
    draw_info();
    draw_segments();
    draw_imports();
    draw_exports();
    draw_listing();
    if (s_show_demo) ImGui::ShowDemoWindow(&s_show_demo);

    if (s_error_popup) {
        ImGui::OpenPopup("Can't open file");
        s_error_popup = false;
    }
    if (ImGui::BeginPopupModal("Can't open file", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextUnformatted(s_error);
        if (ImGui::Button("OK") || ImGui::IsKeyPressed(ImGuiKey_Escape) || ImGui::IsKeyPressed(ImGuiKey_Enter)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}

// ---- window ----------------------------------------------------------------------------------------

static LRESULT WINAPI wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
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

    // First non-option argument: file to open.
    int argc = 0;
    if (wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc)) {
        for (int i = 1; i < argc; ++i)
            if (wcsncmp(argv[i], L"--", 2) != 0) { wcsncpy_s(s_pending_open, argv[i], _TRUNCATE); break; }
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
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard | ImGuiConfigFlags_DockingEnable;
    io.IniFilename = nullptr;
    apply_style(s_dpi_scale);
    ImGui_ImplWin32_Init(s_hwnd);
    ImGui_ImplDX11_Init(s_gfx.device, s_gfx.ctx);
    load_fonts();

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
            open_program(s_pending_open);
            s_pending_open[0] = 0;
            last_input = timer_now();
        }
        const bool occluded = s_gfx.occluded && s_gfx.swapchain->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED;
        if (occluded || timer_now() - last_input > 1.0) {
            MsgWaitForMultipleObjectsEx(0, nullptr, occluded ? 100 : INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
            continue;
        }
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

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();
        draw_frame(&quit);
        ImGui::Render();
        const f32 clear[4] = { 0.06f, 0.06f, 0.06f, 1.0f };
        s_gfx.ctx->OMSetRenderTargets(1, &s_gfx.rtv, nullptr);
        s_gfx.ctx->ClearRenderTargetView(s_gfx.rtv, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        s_gfx.occluded = s_gfx.swapchain->Present(1, 0) == DXGI_STATUS_OCCLUDED;

        // Modal OS dialogs run outside the ImGui frame (they pump messages into wnd_proc).
        if (s_want_open_dialog) {
            s_want_open_dialog = false;
            run_open_dialog();
            last_input = timer_now();
        }
    }

    close_program();
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    destroy_device();
    DestroyWindow(s_hwnd);
    UnregisterClassW(wc.lpszClassName, inst);
    return 0;
}
