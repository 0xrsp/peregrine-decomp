// Loading (M9 / M10 formats): the "Open as" dialog (format / arch / base / entry / member, raw-kind defaults and base
// guesses), the Members panel (zip, UEFI firmware volumes / capsules, option ROMs, ar archives, fat Mach-O slices of
// the current file; opening one opens a new tab with LoadOptions.member) and the memory map editor.
#include "app/theme.h"
#include "app/ui.h"
#include "core/file.h"
#include "fmt/container.h"
#include "fmt/macho.h"
#include "fmt/memmap.h"
#include "fmt/raw.h"
#include "imgui.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static f32 em_width(f32 chars) { return ImGui::GetFontSize() * 0.6f * chars; }

// ---- Open as ---------------------------------------------------------------------------------------

namespace {
struct OpenAs {
    bool request, open;
    char path[1024];
    char why[300];                  // why the normal open failed ("" when opened from the menu)
    int format;                     // Format (0 = detect)
    int arch;                       // 0 = from the file, 1 x86-16, 2 x86, 3 x86-64
    char base[32], entry[32], member[256];
    char detected[160];
    BaseCandidate guesses[5];
    u32 guess_count;
    char result[300];
};
}  // namespace
static OpenAs s_oa;

static void detect_defaults() {
    s_oa.detected[0] = 0;
    s_oa.guess_count = 0;
    wchar_t w[1024];
    wide_from_utf8(w, 1024, s_oa.path);
    MappedFile f;
    if (!file_map(&f, w)) { snprintf(s_oa.detected, sizeof(s_oa.detected), "can't read the file"); return; }
    const Format fmt = image_detect(f.data, f.size);
    const RawKind rk = raw_detect(f.data, f.size);
    RawLayout lay;
    if (fmt != FMT_UNKNOWN) snprintf(s_oa.detected, sizeof(s_oa.detected), "detected: %s", format_name(fmt));
    else snprintf(s_oa.detected, sizeof(s_oa.detected), "raw: %s", raw_kind_name(rk));
    if (fmt == FMT_UNKNOWN) s_oa.format = FMT_RAW;     // unknown bytes: a flat binary at a base the user picks
    if (fmt == FMT_UNKNOWN && raw_default_layout(rk, f.data, f.size, &lay)) {
        snprintf(s_oa.base, sizeof(s_oa.base), "0x%llX", (unsigned long long)lay.base);
        snprintf(s_oa.entry, sizeof(s_oa.entry), "0x%llX", (unsigned long long)lay.entry);
        s_oa.arch = lay.arch == ARCH_X86_16 ? 1 : lay.arch == ARCH_X86 ? 2 : lay.arch == ARCH_X64 ? 3 : 0;
        s_oa.format = FMT_RAW;
    }
    file_unmap(&f);
}

void load_ui_open(const char* path8, const char* err) {
    s_oa = {};
    strncpy_s(s_oa.path, path8, _TRUNCATE);
    if (err) strncpy_s(s_oa.why, err, _TRUNCATE);
    s_oa.request = true;
    detect_defaults();
    if (err && !s_oa.format) s_oa.format = FMT_RAW;     // detection failed: offer a flat binary
}

const char* load_ui_state() {
    static char buf[400];
    snprintf(buf, sizeof(buf), "open_as=%d format=%d arch=%d base=%s result=\"%s\"", s_oa.open || s_oa.request, s_oa.format, s_oa.arch,
             s_oa.base, s_oa.result);
    return buf;
}

static bool parse_va(const char* s, u64* out) {
    while (*s == ' ') ++s;
    if (!*s) return false;
    char* end = nullptr;
    *out = _strtoui64(s, &end, 16);
    return end && end != s;
}

static bool open_now() {
    LoadOptions o = {};
    o.format = (Format)s_oa.format;
    static const Arch arches[] = { ARCH_NONE, ARCH_X86_16, ARCH_X86, ARCH_X64 };
    o.arch = arches[s_oa.arch & 3];
    o.has_base = parse_va(s_oa.base, &o.base);
    o.has_entry = parse_va(s_oa.entry, &o.entry);
    o.member = s_oa.member[0] ? s_oa.member : nullptr;
    if (o.format == FMT_RAW && o.arch == ARCH_NONE) o.arch = ARCH_X64;
    wchar_t w[1024];
    wide_from_utf8(w, 1024, s_oa.path);
    const bool ok = ui_open_as(w, &o);
    snprintf(s_oa.result, sizeof(s_oa.result), "%s", ok ? "opened" : "failed");
    return ok;
}

void load_ui_draw() {
    if (s_oa.request) {
        ImGui::OpenPopup("Open as");
        s_oa.request = false;
        s_oa.open = true;
    }
    if (!s_oa.open) return;
    const f32 em = ImGui::GetFontSize();
    ImGui::SetNextWindowSize(ImVec2(em * 36.0f, 0.0f));
    if (!ImGui::BeginPopupModal("Open as", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoSavedSettings)) {
        s_oa.open = false;
        return;
    }
    ImGui::PushTextWrapPos(em * 34.0f);
    ImGui::TextUnformatted(s_oa.path);
    if (s_oa.why[0]) ImGui::TextColored(g_pal.warn, "Normal open failed: %s", s_oa.why);
    ImGui::TextDisabled("%s", s_oa.detected);
    ImGui::PopTextWrapPos();
    static const char* const formats[FMT_COUNT] = { "Detect", "PE", "TE", "ELF", "Mach-O", "COFF object", "ELF object",
                                                    "Mach-O object", "Raw / firmware" };
    static const char* const arches[] = { "From the file", "x86-16 (real mode)", "x86 (32-bit)", "x86-64" };
    ImGui::SetNextItemWidth(em * 14.0f);
    ImGui::Combo("Format", &s_oa.format, formats, FMT_COUNT);
    ImGui::SetNextItemWidth(em * 14.0f);
    ImGui::Combo("Architecture", &s_oa.arch, arches, 4);
    ImGui::SetNextItemWidth(em * 14.0f);
    ImGui::InputTextWithHint("Base (hex)", "default", s_oa.base, sizeof(s_oa.base));
    ImGui::SetNextItemWidth(em * 14.0f);
    ImGui::InputTextWithHint("Entry (hex VA)", "default", s_oa.entry, sizeof(s_oa.entry));
    ImGui::SetNextItemWidth(em * 14.0f);
    ImGui::InputTextWithHint("Member", "container path / fat slice", s_oa.member, sizeof(s_oa.member));
    if (theme_button("Guess base")) {
        wchar_t w[1024];
        wide_from_utf8(w, 1024, s_oa.path);
        MappedFile f;
        if (file_map(&f, w)) {
            static const Arch arches_v[] = { ARCH_X64, ARCH_X86_16, ARCH_X86, ARCH_X64 };
            s_oa.guess_count = raw_guess_base(f.data, f.size, arches_v[s_oa.arch & 3], s_oa.guesses, 5);
            file_unmap(&f);
        }
    }
    for (u32 i = 0; i < s_oa.guess_count; ++i) {
        char label[96];
        snprintf(label, sizeof(label), "%llX  (score %u: %u strings, %u code)", (unsigned long long)s_oa.guesses[i].base,
                 s_oa.guesses[i].score, s_oa.guesses[i].string_hits, s_oa.guesses[i].code_hits);
        if (ImGui::Selectable(label)) snprintf(s_oa.base, sizeof(s_oa.base), "0x%llX", (unsigned long long)s_oa.guesses[i].base);
    }
    bool close = false;
    if (theme_button_primary("Open") || ImGui::IsKeyPressed(ImGuiKey_Enter) || ImGui::IsKeyPressed(ImGuiKey_KeypadEnter)) close = open_now();
    ImGui::SameLine();
    if (theme_button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) close = true;
    if (s_oa.result[0] && !close) ImGui::TextColored(g_pal.error, "Open failed: see the message.");
    if (close) {
        ImGui::CloseCurrentPopup();
        s_oa.open = false;
    }
    ImGui::EndPopup();
}

// ---- Members ---------------------------------------------------------------------------------------

namespace {
struct Members {
    u32 generation;             // session generation the list was made for (0 = none)
    const void* src;            // file bytes it was made from
    Arena arena;
    bool arena_ok;
    ContainerList list;
    bool have_list;
    MachoSlice slices[16];
    u32 slice_count;
    char err[200];
};
}  // namespace
static Members s_m;

static void refresh_members(const Session* s) {
    if (s_m.src == s->prog.file.data) return;
    s_m.src = s->prog.file.data;
    if (s_m.arena_ok) arena_reset(&s_m.arena);
    else s_m.arena_ok = arena_init(&s_m.arena, 1ull << 32);
    s_m.have_list = false;
    s_m.slice_count = 0;
    s_m.err[0] = 0;
    const u8* d = s->prog.file.data;
    const u64 n = s->prog.file.size;
    if (s_m.arena_ok && container_detect(d, n) != CT_NONE)
        s_m.have_list = container_list(d, n, &s_m.arena, &s_m.list, s_m.err, sizeof(s_m.err));
    s_m.slice_count = macho_list_slices(d, n, s_m.slices, ARRAY_COUNT(s_m.slices));
    if (s_m.slice_count > ARRAY_COUNT(s_m.slices)) s_m.slice_count = ARRAY_COUNT(s_m.slices);
}

static void open_member(const Session* s, const char* member) {
    wchar_t w[1024];
    wide_from_utf8(w, 1024, s->prog.path);
    LoadOptions o = {};
    o.member = member;
    ui_open_as(w, &o);
}

void members_view_draw() {
    if (!ui_begin_panel(PANEL_MEMBERS)) return;
    Session* s = ui_ses();
    if (!s || !s->loaded) { ui_waiting_text(); ImGui::End(); return; }
    refresh_members(s);
    if (!s_m.have_list && !s_m.slice_count) {
        ImGui::TextDisabled("%s is not a container (zip, UEFI volume / capsule, option ROM, archive, fat Mach-O).", s->prog.path);
        if (s_m.err[0]) ImGui::TextColored(g_pal.warn, "%s", s_m.err);
        ImGui::End();
        return;
    }
    if (s->member[0]) ImGui::TextDisabled("This tab: member %s", s->member);
    if (s_m.slice_count) {
        ImGui::TextUnformatted("Fat / universal slices");
        for (u32 i = 0; i < s_m.slice_count; ++i) {
            ImGui::PushID((int)i);
            char label[128];
            snprintf(label, sizeof(label), "%s  (%llu bytes at %llX)", s_m.slices[i].name ? s_m.slices[i].name : "?",
                     (unsigned long long)s_m.slices[i].size, (unsigned long long)s_m.slices[i].offset);
            if (ImGui::Selectable(label, false, ImGuiSelectableFlags_AllowDoubleClick) && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) &&
                s_m.slices[i].name)
                open_member(s, s_m.slices[i].name);
            ImGui::PopID();
        }
    }
    if (s_m.have_list) {
        const ContainerList& l = s_m.list;
        ImGui::Text("%s, %u entries    double-click an image to open it", container_kind_name(l.kind), l.count);
        if (l.warnings[0]) ImGui::TextColored(g_pal.warn, "%s", l.warnings);
        if (ImGui::BeginTable("##members", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Entry", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, em_width(8));
            ImGui::TableSetupColumn("Kind", ImGuiTableColumnFlags_WidthFixed, em_width(10));
            theme_table_headers();
            ImGuiListClipper clip;
            clip.Begin((int)l.count);
            while (clip.Step())
                for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                    const ContainerEntry& e = l.entries[i];
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    ImGui::PushID(i);
                    const char* leaf = strrchr(e.path, '/');
                    char label[400];
                    snprintf(label, sizeof(label), "%*s%s%s%s%s", e.depth * 2, "", leaf ? leaf + 1 : e.path, e.label ? "  " : "",
                             e.label ? e.label : "", (e.flags & CE_IMAGE) ? "  [image]" : "");
                    const bool current = !strcmp(s->member, e.path);
                    if (ImGui::Selectable(label, current, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick) &&
                        ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && !(e.flags & CE_DIR))
                        open_member(s, e.path);
                    if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) ImGui::SetTooltip("%s", e.path);
                    ImGui::PopID();
                    ImGui::TableNextColumn();
                    ImGui::Text("%llu", (unsigned long long)e.size);
                    ImGui::TableNextColumn();
                    ImGui::TextDisabled("%s%s%s", (e.flags & CE_DIR) ? "folder" : (e.flags & CE_IMAGE) ? "image" : "file",
                                        (e.flags & CE_ENCRYPTED) ? ", encrypted" : "", (e.flags & CE_UNSUPPORTED) ? ", unsupported" : "");
                }
            ImGui::EndTable();
        }
    }
    ImGui::End();
}

// ---- Memory map ------------------------------------------------------------------------------------

namespace {
struct MemMapUi {
    char add_va[32], add_size[32], add_name[16];
    char rebase[32];
    char err[200];
};
}  // namespace
static MemMapUi s_mm = { "", "0x1000", "blk", "", "" };

static void after_edit(bool ok, const char* what) {
    if (ok) {
        ui_image_changed();
        ui_status("%s: re-analysing", what);
        s_mm.err[0] = 0;
    }
}

void memmap_ui_add_file(const wchar_t* path) {
    Session* s = ui_ses();
    u64 va;
    if (!s || !s->loaded || !parse_va(s_mm.add_va, &va)) { ui_status("Memory map: set the block address first."); return; }
    session_stop_analysis(s);       // no worker may read the image while it changes (re-run in after_edit)
    const bool ok = memmap_add_file(&s->prog.img, &s->prog.arena, va, path, 0, 0, SEG_READ | SEG_EXEC, s_mm.add_name, s_mm.err, sizeof(s_mm.err));
    after_edit(ok, "Block added from the file");
}

void memmap_view_draw() {
    if (!ui_begin_panel(PANEL_MEMMAP)) return;
    Session* s = ui_ses();
    if (!s || !s->loaded) { ui_waiting_text(); ImGui::End(); return; }
    Image* img = &s->prog.img;
    const f32 em = ImGui::GetFontSize();
    ImGui::TextDisabled("Base %llX, %u segments. Edits re-run the analysis (not saved in the database yet).", (unsigned long long)img->base,
                        img->seg_count);
    i32 remove = -1, split = -1;
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(3.0f * theme_scale(), 1.0f * theme_scale()));
    if (ImGui::BeginTable("##memmap", 6, ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingFixedFit | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, em * 6);
        ImGui::TableSetupColumn("Start");
        ImGui::TableSetupColumn("End");
        ImGui::TableSetupColumn("File");
        ImGui::TableSetupColumn("r w x");
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthStretch);
        theme_table_headers();
        for (u32 i = 0; i < img->seg_count; ++i) {
            Segment& sg = img->segs[i];
            ImGui::TableNextRow();
            ImGui::PushID((int)i);
            ImGui::TableNextColumn();
            char name[12];
            memcpy(name, sg.name, sizeof(name));
            ImGui::SetNextItemWidth(-FLT_MIN);
            if (ImGui::InputText("##name", name, sizeof(name), ImGuiInputTextFlags_EnterReturnsTrue) && memmap_rename(img, i, name))
                ui_status("Segment renamed.");
            ImGui::TableNextColumn();
            if (ImGui::Selectable("##go", false, ImGuiSelectableFlags_AllowOverlap)) ui_navigate(sg.rva);
            ImGui::SameLine();
            ImGui::Text("%llX", (unsigned long long)(img->base + sg.rva));
            ImGui::TableNextColumn();
            ImGui::Text("%llX", (unsigned long long)(img->base + sg.rva + sg.vsize));
            ImGui::TableNextColumn();
            ImGui::Text("%X", sg.file_size);
            ImGui::TableNextColumn();
            bool r = sg.flags & SEG_READ, w = sg.flags & SEG_WRITE, x = sg.flags & SEG_EXEC;
            bool changed = ImGui::Checkbox("##r", &r);
            ImGui::SameLine();
            changed |= ImGui::Checkbox("##w", &w);
            ImGui::SameLine();
            changed |= ImGui::Checkbox("##x", &x);
            if (changed) {
                session_stop_analysis(s);
                const u32 flags = (sg.flags & ~(SEG_READ | SEG_WRITE | SEG_EXEC | SEG_CODE)) | (r ? SEG_READ : 0) | (w ? SEG_WRITE : 0) |
                                  (x ? SEG_EXEC | SEG_CODE : 0);
                after_edit(memmap_set_flags(img, i, flags), "Permissions changed");
            }
            ImGui::TableNextColumn();
            if (ImGui::SmallButton("split at cursor")) split = (i32)i;
            ImGui::SameLine();
            if (ImGui::SmallButton("remove")) remove = (i32)i;
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    ImGui::PopStyleVar();
    if (split >= 0) {
        session_stop_analysis(s);
        after_edit(memmap_split(img, &s->prog.arena, img->base + ui_nav()->cursor, nullptr, s_mm.err, sizeof(s_mm.err)), "Segment split");
    }
    if (remove >= 0) {
        session_stop_analysis(s);
        after_edit(memmap_remove(img, (u32)remove), "Segment removed");
    }
    ImGui::Separator();
    ImGui::SetNextItemWidth(em * 9);
    ImGui::InputTextWithHint("##va", "address (hex)", s_mm.add_va, sizeof(s_mm.add_va));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(em * 6);
    ImGui::InputTextWithHint("##size", "size", s_mm.add_size, sizeof(s_mm.add_size));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(em * 5);
    ImGui::InputText("##bname", s_mm.add_name, sizeof(s_mm.add_name));
    ImGui::SameLine();
    if (theme_button("Add zero block")) {
        u64 va, size;
        if (parse_va(s_mm.add_va, &va) && parse_va(s_mm.add_size, &size) && size && size < 0x80000000ull) {
            session_stop_analysis(s);
            after_edit(memmap_add_block(img, &s->prog.arena, va, (u32)size, nullptr, 0, SEG_READ | SEG_WRITE, s_mm.add_name, s_mm.err,
                                        sizeof(s_mm.err)), "Block added");
        } else {
            snprintf(s_mm.err, sizeof(s_mm.err), "address and size are hex numbers");
        }
    }
    ImGui::SameLine();
    if (theme_button("Add from file...")) ui_request_file_dialog(FD_MEMMAP_FILE);
    ImGui::SetNextItemWidth(em * 9);
    ImGui::InputTextWithHint("##rebase", "new base (hex)", s_mm.rebase, sizeof(s_mm.rebase));
    ImGui::SameLine();
    if (theme_button("Rebase")) {
        u64 base;
        if (parse_va(s_mm.rebase, &base)) {
            session_stop_analysis(s);
            after_edit(memmap_rebase(img, base, s_mm.err, sizeof(s_mm.err)), "Rebased");
        }
    }
    if (s_mm.err[0]) ImGui::TextColored(g_pal.error, "%s", s_mm.err);
    ImGui::End();
}
