// C Function Editor window: lets the user edit a function's decompiled C source, test-compile with disassembly
// preview, or compile & patch via external Clang/MSVC/GCC or vendored TinyCC fallback and commit to PatchVcs.
#include "app/crecompile_ui.h"
#include "app/settings.h"
#include "app/theme.h"
#include "app/ui.h"
#include "arch/x86.h"
#include "db/patch_vcs.h"
#include "export/crecompile.h"
#include "export/grow.h"
#include "imgui.h"
#include <float.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

namespace {

struct CrecompileState {
    bool open;
    bool focus_editor;
    const Session* ses;
    u32 func_idx;
    Rva func_rva;
    u32 orig_span;
    char func_name[256];
    u8 backend;
    u8 opt_level;
    bool prefer_in_place;
    Vec<char> orig_src;
    Vec<char> edit_buf;
    char err[2048];
    char preview_status[512];
    Vec<char> preview_asm;
    char toolchain_summary[512];
    char cached_compiler_path[512];
    bool toolchain_probed;
};

struct PreviewSymCtx {
    const Session* ses;
    char buf[256];
};

}  // namespace

static CrecompileState s_state;

static bool set_cstr(Vec<char>* v, const char* s, u32 min_cap) {
    const u32 len = s ? (u32)strlen(s) : 0u;
    const u32 want = len + 1u > min_cap ? len + 1u : min_cap;
    if (want > v->cap && !vec_reserve(v, want)) return false;
    if (len > 0) memcpy(v->data, s, len);
    v->data[len] = 0;
    v->count = len;
    return true;
}

static bool append_n(Vec<char>* v, const char* s, u32 n) {
    if (!n) return true;
    if (n > 0x7FFFFFFFu - v->count) return false;
    if (!vec_reserve(v, v->count + n + 1u)) return false;
    memcpy(v->data + v->count, s, n);
    v->count += n;
    v->data[v->count] = 0;
    return true;
}

static void append_fmt(Vec<char>* v, const char* fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    const u32 len = (u32)n < (u32)sizeof(tmp) ? (u32)n : (u32)(sizeof(tmp) - 1u);
    append_n(v, tmp, len);
}

static int edit_resize_cb(ImGuiInputTextCallbackData* data) {
    if (data->EventFlag == ImGuiInputTextFlags_CallbackResize) {
        Vec<char>* buf = (Vec<char>*)data->UserData;
        const u32 cur_len = data->BufTextLen > 0 ? (u32)data->BufTextLen : 0u;
        const u32 req_sz = data->BufSize > 0 ? (u32)data->BufSize : (cur_len + 1u);
        const u32 min_need = req_sz > cur_len + 1u ? req_sz : cur_len + 1u;
        const u32 want = min_need + 256u;
        if (min_need > buf->cap && !vec_reserve(buf, want)) {
            data->BufSize = (int)buf->cap;
            return 0;
        }
        buf->count = cur_len < buf->cap ? cur_len : (buf->cap ? buf->cap - 1u : 0u);
        if (buf->cap > 0) buf->data[buf->count] = 0;
        data->Buf = buf->data;
    }
    return 0;
}

static bool is_crecompile_supported(const Session* s, u32 func_idx) {
    if (!s || !s->an || func_idx >= s->an->func_count) return false;
    const Image* img = &s->prog.img;
    if (!isa_is_x86(img->isa)) return false;
    if (img->arch != ARCH_X64 && img->arch != ARCH_X86) return false;
    if (!grow_supported(img->format, img->arch)) return false;
    if (an_is_vm_code(s->an, s->an->funcs[func_idx].start)) return false;
    return true;
}

static u32 resolve_func_idx(const Session* s, u32 hint_idx, Rva func_rva) {
    if (!s || !s->an) return NONE;
    if (hint_idx < s->an->func_count && s->an->funcs[hint_idx].start == func_rva) return hint_idx;
    return an_func_at(s->an, func_rva);
}

static void refresh_toolchain_summary() {
    if (s_state.toolchain_probed && strcmp(s_state.cached_compiler_path, g_settings.compiler_path) == 0) return;
    strncpy_s(s_state.cached_compiler_path, g_settings.compiler_path, _TRUNCATE);
    const char* custom = g_settings.compiler_path[0] ? g_settings.compiler_path : nullptr;
    recompile_detect_summary(custom, s_state.toolchain_summary, sizeof(s_state.toolchain_summary));
    s_state.toolchain_probed = true;
}

static const char* preview_symbolize(void* user, u64 va) {
    PreviewSymCtx* ctx = (PreviewSymCtx*)user;
    if (!ctx || !ctx->ses || !ctx->ses->an) return nullptr;
    const Rva r = image_rva(&ctx->ses->prog.img, va);
    if (r == RVA_NONE) return nullptr;
    return db_name_at(&ctx->ses->db, ctx->ses->an, r, ctx->buf, sizeof(ctx->buf));
}

static void append_disasm_block(const Session* s, const u8* bytes, u32 len, u64 base_va, Vec<char>* out) {
    if (!bytes || !len) return;
    constexpr u32 MAX_PREVIEW_INSNS = 512;
    PreviewSymCtx ctx = { s, {} };
    const Arch arch = s->prog.img.arch;
    u32 off = 0;
    u32 count = 0;
    char insn_text[192];
    char hex_buf[40];
    while (off < len && count < MAX_PREVIEW_INSNS) {
        insn_text[0] = 0;
        const u32 decoded = x86_format(arch, bytes + off, len - off, base_va + off,
                                       insn_text, sizeof(insn_text), preview_symbolize, &ctx);
        const u32 step = (decoded > 0 && decoded <= len - off) ? decoded : 1u;
        u32 hw = 0;
        const u32 shown = step < 10u ? step : 10u;
        for (u32 i = 0; i < shown && hw + 3u < (u32)sizeof(hex_buf); ++i) {
            const int hn = snprintf(hex_buf + hw, sizeof(hex_buf) - hw, "%02X ", bytes[off + i]);
            if (hn > 0) hw += (u32)hn;
        }
        if (step > shown && hw + 3u < (u32)sizeof(hex_buf)) {
            const int hn = snprintf(hex_buf + hw, sizeof(hex_buf) - hw, "..");
            if (hn > 0) hw += (u32)hn;
        }
        hex_buf[hw] = 0;
        append_fmt(out, "%012llX  %-26s %s\n", (unsigned long long)(base_va + off), hex_buf, insn_text);
        off += step;
        ++count;
    }
    if (off < len) {
        append_fmt(out, "... (%u more bytes not shown)\n", len - off);
    }
}

static void build_preview_asm(const Session* s, const RecompileResult* res, Vec<char>* out) {
    out->count = 0;
    if (out->data) out->data[0] = 0;
    if (!s || !res) return;
    if (res->grew) {
        if (res->tramp_bytes.count > 0) {
            append_fmt(out, "; Trampoline at 0x%llX (%u B):\n",
                       (unsigned long long)ui_va(res->func_rva), res->tramp_bytes.count);
            append_disasm_block(s, res->tramp_bytes.data, res->tramp_bytes.count, ui_va(res->func_rva), out);
            append_n(out, "\n", 1);
        }
        append_fmt(out, "; Compiled body in .pgpatch at 0x%llX (%u B):\n",
                   (unsigned long long)ui_va(res->alloc_rva), res->code_bytes.count);
        append_disasm_block(s, res->code_bytes.data, res->code_bytes.count, ui_va(res->alloc_rva), out);
    } else {
        append_fmt(out, "; Compiled body in-place at 0x%llX (%u B):\n",
                   (unsigned long long)ui_va(res->func_rva), res->code_bytes.count);
        append_disasm_block(s, res->code_bytes.data, res->code_bytes.count, ui_va(res->func_rva), out);
    }
}

static void run_compile(Session* s, bool commit) {
    s_state.err[0] = 0;
    s_state.preview_status[0] = 0;
    s_state.preview_asm.count = 0;
    if (s_state.preview_asm.data) s_state.preview_asm.data[0] = 0;

    const u32 func_idx = resolve_func_idx(s, s_state.func_idx, s_state.func_rva);
    if (func_idx == NONE) {
        snprintf(s_state.err, sizeof(s_state.err), "Function at 0x%llX is no longer present in the current analysis.",
                 (unsigned long long)ui_va(s_state.func_rva));
        return;
    }
    s_state.func_idx = func_idx;

    const Rva suggested = grow_section_rva(&s->prog.img, s->prog.file.data, s->prog.file.size);
    const Rva base = s->db.vcs.grow_base != RVA_NONE ? s->db.vcs.grow_base : suggested;
    const Rva next_rva = base != RVA_NONE ? base + ((s->db.vcs.grow_cursor + 15u) & ~15u) : RVA_NONE;

    RecompileOpts opts = {};
    opts.backend = s_state.backend < RECOMP_BACKEND_COUNT ? s_state.backend : (u8)RECOMP_AUTO;
    opts.custom_compiler = g_settings.compiler_path[0] ? g_settings.compiler_path : nullptr;
    opts.opt_level = s_state.opt_level <= 2 ? s_state.opt_level : 2u;
    opts.prefer_in_place = s_state.prefer_in_place;

    const char* src = s_state.edit_buf.data ? s_state.edit_buf.data : "";
    RecompileResult res = {};
    if (!recompile_function(&s->prog, s->an, &s->db, func_idx, src, next_rva, &opts, &res) || !res.ok) {
        strncpy_s(s_state.err, res.err[0] ? res.err : "Compilation failed.", _TRUNCATE);
        recompile_result_free(&res);
        return;
    }

    if (!commit) {
        if (res.grew) {
            if (res.base_relocs.count > 0) {
                snprintf(s_state.preview_status, sizeof(s_state.preview_status),
                         "OK via %s: %u B -> .pgpatch @ 0x%llX + %u B trampoline (%u ASLR reloc%s)",
                         res.backend_used, res.code_bytes.count, (unsigned long long)ui_va(res.alloc_rva),
                         res.tramp_bytes.count, res.base_relocs.count, res.base_relocs.count == 1 ? "" : "s");
            } else {
                snprintf(s_state.preview_status, sizeof(s_state.preview_status),
                         "OK via %s: %u B -> .pgpatch @ 0x%llX + %u B trampoline",
                         res.backend_used, res.code_bytes.count, (unsigned long long)ui_va(res.alloc_rva),
                         res.tramp_bytes.count);
            }
        } else {
            snprintf(s_state.preview_status, sizeof(s_state.preview_status),
                     "OK via %s: %u B in-place @ 0x%llX (original span %u B)",
                     res.backend_used, res.code_bytes.count, (unsigned long long)ui_va(res.func_rva),
                     res.orig_func_size);
        }
        build_preview_asm(s, &res, &s_state.preview_asm);
        recompile_result_free(&res);
        return;
    }

    const u32 patch_len = res.grew ? res.tramp_bytes.count : res.code_bytes.count;
    Vec<u8> orig = {};
    if (patch_len > 0) {
        if (!vec_reserve(&orig, patch_len)) {
            snprintf(s_state.err, sizeof(s_state.err), "Out of memory reading original function bytes.");
            recompile_result_free(&res);
            return;
        }
        orig.count = patch_len;
        if (!session_original_bytes(s, s_state.func_rva, orig.data, patch_len)) {
            snprintf(s_state.err, sizeof(s_state.err), "Failed to read original bytes at 0x%llX.",
                     (unsigned long long)ui_va(s_state.func_rva));
            vec_free(&orig);
            recompile_result_free(&res);
            return;
        }
    }

    if (res.grew) {
        const Rva committed_rva = vcs_alloc_rva(&s->db.vcs, suggested, res.code_bytes.count);
        if (committed_rva == RVA_NONE) {
            snprintf(s_state.err, sizeof(s_state.err), "Failed to allocate space in .pgpatch.");
            vec_free(&orig);
            recompile_result_free(&res);
            return;
        }
    }

    Vec<PatchRelocRec> reloc_recs = {};
    if (res.base_relocs.count > 0) {
        if (!vec_reserve(&reloc_recs, res.base_relocs.count)) {
            snprintf(s_state.err, sizeof(s_state.err), "Out of memory copying relocation records.");
            vec_free(&orig);
            recompile_result_free(&res);
            return;
        }
        for (u32 i = 0; i < res.base_relocs.count; ++i) {
            PatchRelocRec rr = {};
            rr.rva = res.base_relocs.data[i].rva;
            rr.width = res.base_relocs.data[i].width;
            vec_push(&reloc_recs, rr);
        }
    }

    char title[320];
    snprintf(title, sizeof(title), "Recompile %s", s_state.func_name);

    PatchChangeInput in = {};
    in.kind = PCHG_CRECOMPILE;
    in.rva = s_state.func_rva;
    in.alloc_rva = res.grew ? res.alloc_rva : RVA_NONE;
    in.grew = res.grew;
    in.title = title;
    in.orig_bytes = orig.count ? orig.data : nullptr;
    in.orig_bytes_len = patch_len;
    in.new_bytes = res.grew ? res.tramp_bytes.data : res.code_bytes.data;
    in.new_bytes_len = patch_len;
    in.alloc_bytes = res.grew ? res.code_bytes.data : nullptr;
    in.alloc_bytes_len = res.grew ? res.code_bytes.count : 0u;
    in.src_orig = s_state.orig_src.data ? s_state.orig_src.data : "";
    in.src_new = src;
    in.relocs = reloc_recs.count ? reloc_recs.data : nullptr;
    in.reloc_count = reloc_recs.count;

    const u32 change_id = vcs_add_change(&s->db.vcs, &in, /*replace_same_func=*/true);
    vec_free(&reloc_recs);
    vec_free(&orig);

    if (!change_id) {
        snprintf(s_state.err, sizeof(s_state.err), "Failed to record change in patch history (out of memory).");
        recompile_result_free(&res);
        return;
    }

    s->db.dirty = true;
    ++s->db.version;
    ui_status("Recompiled %s via %s (%u B %s) - Ctrl+S to write patched exe",
              s_state.func_name, res.backend_used, res.code_bytes.count,
              res.grew ? "in .pgpatch" : "in-place");
    recompile_result_free(&res);
    s_state.open = false;
}

void crecompile_ui_open(u32 func_idx) {
    Session* s = ui_ses();
    if (!s || !s->an || func_idx >= s->an->func_count) {
        ui_status("Wait for the analysis to finish.");
        return;
    }
    if (!is_crecompile_supported(s, func_idx)) {
        ui_status("C recompiling is only supported for x86 / x64 PE and ELF binaries.");
        return;
    }
    patch_ui_request_edit_func(func_idx);
}

void crecompile_ui_open_at(Rva rva) {
    Session* s = ui_ses();
    if (!s || !s->an) {
        ui_status("Wait for the analysis to finish.");
        return;
    }
    u32 f = an_func_at(s->an, rva);
    if (f == NONE) f = an_func_containing(s->an, rva);
    if (f == NONE) {
        ui_status("No function at %llX.", (unsigned long long)ui_va(rva));
        return;
    }
    crecompile_ui_open(f);
}

void crecompile_ui_open_confirmed(u32 func_idx) {
    Session* s = ui_ses();
    if (!s || !s->an || func_idx >= s->an->func_count) return;
    if (!is_crecompile_supported(s, func_idx)) {
        ui_status("C recompiling is only supported for x86 / x64 PE and ELF binaries.");
        return;
    }

    const Rva func_rva = s->an->funcs[func_idx].start;

    Vec<char> orig_c = {};
    decomp_ui_function_text(s, func_idx, &orig_c);
    s_state.orig_src.count = 0;
    if (!recompile_prepare_source(s->an, &s->db, func_idx, orig_c.count ? orig_c.data : nullptr, &s_state.orig_src)) {
        set_cstr(&s_state.orig_src, "", 256);
    }
    vec_free(&orig_c);

    const u32 existing = vcs_find_crecompile(&s->db.vcs, func_rva);
    if (existing != NONE && existing < s->db.vcs.changes.count) {
        const PatchChange& ch = s->db.vcs.changes.data[existing];
        const char* prev_orig = vcs_str(&s->db.vcs, ch.src_orig_off);
        const char* prev_new = vcs_str(&s->db.vcs, ch.src_new_off);
        if (prev_orig && prev_orig[0]) set_cstr(&s_state.orig_src, prev_orig, 256);
        set_cstr(&s_state.edit_buf,
                 (prev_new && prev_new[0]) ? prev_new : (s_state.orig_src.data ? s_state.orig_src.data : ""),
                 4096);
    } else {
        set_cstr(&s_state.edit_buf, s_state.orig_src.data ? s_state.orig_src.data : "", 4096);
    }

    s_state.ses = s;
    s_state.func_idx = func_idx;
    s_state.func_rva = func_rva;
    s_state.orig_span = recompile_func_span(s->an, func_idx);
    char nbuf[256] = {};
    const char* nm = db_func_name(&s->db, s->an, func_idx, nbuf, sizeof(nbuf));
    strncpy_s(s_state.func_name, nm ? nm : "", _TRUNCATE);

    s_state.backend = g_settings.compiler_backend < RECOMP_BACKEND_COUNT ? g_settings.compiler_backend : (u8)RECOMP_AUTO;
    s_state.opt_level = 2;
    s_state.prefer_in_place = true;
    s_state.err[0] = 0;
    s_state.preview_status[0] = 0;
    s_state.preview_asm.count = 0;
    if (s_state.preview_asm.data) s_state.preview_asm.data[0] = 0;

    refresh_toolchain_summary();
    s_state.open = true;
    s_state.focus_editor = true;
}

void crecompile_ui_draw() {
    if (!s_state.open) return;
    Session* s = ui_ses();
    if (!s || !s->an || s != s_state.ses) {
        s_state.open = false;
        return;
    }

    refresh_toolchain_summary();

    const f32 em = ImGui::GetFontSize();
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowSize(ImVec2(em * 62.0f, em * 38.0f), ImGuiCond_Appearing);
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + vp->WorkSize.x * 0.5f, vp->WorkPos.y + vp->WorkSize.y * 0.5f),
                            ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSizeConstraints(ImVec2(em * 36.0f, em * 22.0f),
                                        ImVec2(vp->WorkSize.x * 0.96f, vp->WorkSize.y * 0.96f));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 1.0f);
    const bool visible = ImGui::Begin("Edit Function (C Recompile)###crecompile_win", &s_state.open,
                                      ImGuiWindowFlags_NoCollapse);
    ImGui::PopStyleVar();
    if (!visible) {
        ImGui::End();
        return;
    }

    // ---- Top info strip ----
    const Image* img = &s->prog.img;
    ImGui::Text("%s", s_state.func_name);
    ImGui::SameLine();
    ImGui::TextDisabled("@ 0x%llX   |   orig span %u B   |   %s / %s",
                        (unsigned long long)ui_va(s_state.func_rva), s_state.orig_span,
                        arch_name(img->arch), abi_name(img->abi));

    int backend_idx = s_state.backend < RECOMP_BACKEND_COUNT ? (int)s_state.backend : 0;
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Compiler");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(em * 7.5f);
    if (ImGui::Combo("##recomp_backend", &backend_idx, "Auto\0Clang\0MSVC\0GCC\0TinyCC\0")) {
        s_state.backend = (u8)backend_idx;
    }

    ImGui::SameLine();
    int opt_idx = s_state.opt_level <= 2 ? (int)s_state.opt_level : 2;
    ImGui::SetNextItemWidth(em * 5.0f);
    if (ImGui::Combo("##recomp_opt", &opt_idx, "-O0\0-O1\0-O2\0")) {
        s_state.opt_level = (u8)opt_idx;
    }

    ImGui::SameLine();
    ImGui::Checkbox("Prefer in-place", &s_state.prefer_in_place);
    theme_help("Patch directly over the original function bytes when the compiled code fits without extra writable data; otherwise place the new body in .pgpatch with a trampoline JMP.");

    ImGui::TextDisabled("Toolchains: %s", s_state.toolchain_summary);
    ImGui::Separator();

    // ---- Editor area ----
    const bool has_err = s_state.err[0] != 0;
    const bool has_preview = !has_err && (s_state.preview_status[0] != 0 || s_state.preview_asm.count > 0);
    const f32 avail_y = ImGui::GetContentRegionAvail().y;
    const f32 bar_h = ImGui::GetFrameHeightWithSpacing() + ImGui::GetStyle().ItemSpacing.y;
    f32 diag_h = 0.0f;
    if (has_err || has_preview) {
        diag_h = avail_y * 0.30f;
        if (diag_h < em * 7.0f) diag_h = em * 7.0f;
        if (diag_h > em * 16.0f) diag_h = em * 16.0f;
    }
    const f32 diag_total = (has_err || has_preview) ? (diag_h + ImGui::GetTextLineHeightWithSpacing() + ImGui::GetStyle().ItemSpacing.y * 2.0f) : 0.0f;
    f32 editor_h = avail_y - bar_h - diag_total;
    if (editor_h < em * 8.0f) editor_h = em * 8.0f;

    if (!s_state.edit_buf.data || s_state.edit_buf.cap < 2u) {
        set_cstr(&s_state.edit_buf, "", 4096);
    }

    ImGui::PushFont(ui_mono(), 0.0f);
    if (s_state.focus_editor) {
        ImGui::SetKeyboardFocusHere();
        s_state.focus_editor = false;
    }
    if (ImGui::InputTextMultiline("##c_edit", s_state.edit_buf.data, (size_t)s_state.edit_buf.cap,
                                  ImVec2(-FLT_MIN, editor_h),
                                  ImGuiInputTextFlags_CallbackResize | ImGuiInputTextFlags_AllowTabInput,
                                  edit_resize_cb, &s_state.edit_buf)) {
        s_state.edit_buf.count = (u32)strlen(s_state.edit_buf.data);
    }
    ImGui::PopFont();

    // ---- Action bar ----
    const bool ctrl_enter = ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) &&
                            ImGui::GetIO().KeyCtrl &&
                            (ImGui::IsKeyPressed(ImGuiKey_Enter) || ImGui::IsKeyPressed(ImGuiKey_KeypadEnter));
    if (theme_button_primary("Compile & Patch") || ctrl_enter) {
        run_compile(s, true);
    }
    theme_help("Compile and commit the replacement into patch history (Ctrl+Enter).");
    ImGui::SameLine();
    if (theme_button("Test Compile")) {
        run_compile(s, false);
    }
    theme_help("Compile and disassemble the generated machine code without modifying the binary.");
    ImGui::SameLine();
    if (theme_button("Reset to Decompiled")) {
        set_cstr(&s_state.edit_buf, s_state.orig_src.data ? s_state.orig_src.data : "", 4096);
        s_state.err[0] = 0;
        s_state.preview_status[0] = 0;
        s_state.preview_asm.count = 0;
        if (s_state.preview_asm.data) s_state.preview_asm.data[0] = 0;
    }
    ImGui::SameLine();
    if (theme_button("Cancel")) {
        s_state.open = false;
    }

    // ---- Diagnostics / Preview box ----
    if (s_state.err[0]) {
        ImGui::Separator();
        ImGui::TextColored(g_pal.error, "Compilation / link diagnostics:");
        if (ImGui::BeginChild("##crecomp_err", ImVec2(-FLT_MIN, -FLT_MIN), ImGuiChildFlags_Borders,
                              ImGuiWindowFlags_HorizontalScrollbar)) {
            ImGui::PushFont(ui_mono(), 0.0f);
            ImGui::PushStyleColor(ImGuiCol_Text, g_pal.error);
            ImGui::TextUnformatted(s_state.err);
            ImGui::PopStyleColor();
            ImGui::PopFont();
        }
        ImGui::EndChild();
    } else if (s_state.preview_status[0] || s_state.preview_asm.count > 0) {
        ImGui::Separator();
        ImGui::TextColored(g_pal.ok, "%s", s_state.preview_status);
        if (s_state.preview_asm.count > 0) {
            if (ImGui::BeginChild("##crecomp_asm", ImVec2(-FLT_MIN, -FLT_MIN), ImGuiChildFlags_Borders,
                                  ImGuiWindowFlags_HorizontalScrollbar)) {
                ImGui::PushFont(ui_mono(), 0.0f);
                ImGui::TextUnformatted(s_state.preview_asm.data,
                                       s_state.preview_asm.data + s_state.preview_asm.count);
                ImGui::PopFont();
            }
            ImGui::EndChild();
        }
    }

    ImGui::End();
}
