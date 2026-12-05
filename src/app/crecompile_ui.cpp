// Edit function panel (PANEL_CEDIT): lets the user edit a function's decompiled C source in a code editor
// (app/code_edit.h), test-compile with disassembly preview, or compile & patch via external Clang/MSVC/GCC or
// vendored TinyCC fallback and commit to PatchVcs. A test compile runs on a worker thread after each change (only the
// compiler runs there: the job is prepared and linked on the UI thread); its errors become marks in the editor.
#include "app/crecompile_ui.h"
#include "analysis/names.h"
#include "api/api.h"
#include "app/code_edit.h"
#include "app/settings.h"
#include "app/theme.h"
#include "app/ui.h"
#include "arch/x86.h"
#include "zc/crash.h"
#include "zc/timer.h"
#include "db/patch_vcs.h"
#include "export/crecompile.h"
#include "export/grow.h"
#include "imgui.h"
#include <windows.h>
#include <atomic>
#include <float.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

namespace {

enum CrBgState : int { CR_BG_IDLE, CR_BG_RUNNING, CR_BG_DONE };

// What a test compile depends on: a result for another key is stale.
struct CrKey {
    u32 text_version;
    u32 db_version;
    u32 generation;
    Rva func_rva;
    u32 compiler_hash;
    u8 backend, opt_level;
    bool prefer_in_place;
    bool valid;
};

struct CrBgJob {
    RecompileJob* job;
    RecompileResult res;
    HANDLE thread;
    std::atomic<int> state;
    CrKey key;
};

struct CrecompileState {
    bool open;
    u32 doc_id;                 // Doc.id of the document being edited
    u32 func_idx;
    Rva func_rva;
    u32 orig_span;
    char func_name[256];
    u8 backend;
    u8 opt_level;
    bool prefer_in_place;
    Vec<char> orig_src;
    CodeEdit edit;
    char err[2048];
    char warn[2048];
    char preview_status[512];
    Vec<char> preview_asm;
    char toolchain_summary[2048];
    u32 cached_compiler_hash;
    bool toolchain_probed;
    // Background test compile.
    CrBgJob bg;
    CrKey want;                 // the current inputs
    CrKey shown;                // the inputs of the result on screen
    f64 changed_at;             // when `want` last changed (debounce)
    bool force;                 // Test Compile: compile now, even if the result is current
    u32 err_count, warn_count;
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

static u32 hash_str(const char* s, u32 h = 2166136261u) {
    for (; *s; ++s) h = (h ^ (u8)*s) * 16777619u;
    return h;
}

// Changes when the custom compiler or the search folders change (re-detect, re-compile).
static u32 compiler_settings_hash() {
    return hash_str(g_settings.compiler_dirs, hash_str(g_settings.compiler_path) ^ ';');
}

static void refresh_toolchain_summary() {
    const u32 h = compiler_settings_hash();
    if (s_state.toolchain_probed && s_state.cached_compiler_hash == h) return;
    s_state.cached_compiler_hash = h;
    const char* custom = g_settings.compiler_path[0] ? g_settings.compiler_path : nullptr;
    recompile_detect_summary(custom, g_settings.compiler_dirs, s_state.toolchain_summary, sizeof(s_state.toolchain_summary));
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
    if (res->data_bytes.count)
        append_fmt(out, "\n; Writable data in .pgdata at 0x%llX (%u B)\n",
                   (unsigned long long)ui_va(res->data_rva), res->data_bytes.count);
}

// ---- results and diagnostics -----------------------------------------------------------------------

static void clear_results() {
    s_state.err[0] = 0;
    s_state.warn[0] = 0;
    s_state.preview_status[0] = 0;
    s_state.preview_asm.count = 0;
    if (s_state.preview_asm.data) s_state.preview_asm.data[0] = 0;
    s_state.err_count = s_state.warn_count = 0;
    code_edit_clear_marks(&s_state.edit);
}

static bool is_digit(char c) { return c >= '0' && c <= '9'; }

// Diagnostics lines "line L[:C]: message" (remap_diagnostics) become editor marks. Notes are left to the text box;
// `all_warnings` for the warnings of a successful compile.
static void add_marks(const char* text, bool all_warnings) {
    for (const char* p = text; p && *p;) {
        const char* nl = strchr(p, '\n');
        const char* end = nl ? nl : p + strlen(p);
        if (end - p > 5 && !strncmp(p, "line ", 5) && is_digit(p[5])) {
            const char* q = p + 5;
            u32 line = 0, col = 0;
            while (q < end && is_digit(*q) && line < 10000000u) line = line * 10u + (u32)(*q++ - '0');
            if (q + 1 < end && *q == ':' && is_digit(q[1])) {
                ++q;
                while (q < end && is_digit(*q) && col < 10000000u) col = col * 10u + (u32)(*q++ - '0');
            }
            if (q < end && *q == ':') ++q;
            while (q < end && *q == ' ') ++q;
            const bool note = !strncmp(q, "note", 4);
            const bool warning = all_warnings || !strncmp(q, "warning", 7);
            if (line > 0 && !note) {
                code_edit_add_mark(&s_state.edit, line - 1, col ? col - 1 : NONE,
                                   warning ? CE_MARK_WARNING : CE_MARK_ERROR, q, (u32)(end - q));
                ++(warning ? s_state.warn_count : s_state.err_count);
            }
        }
        p = nl ? nl + 1 : nullptr;
    }
}

static void show_failure(const char* err) {
    clear_results();
    strncpy_s(s_state.err, err && err[0] ? err : "Compilation failed.", _TRUNCATE);
    add_marks(s_state.err, false);
}

static void show_success(const Session* s, const RecompileResult* res) {
    clear_results();
    if (res->grew) {
        if (res->base_relocs.count > 0) {
            snprintf(s_state.preview_status, sizeof(s_state.preview_status),
                     "OK via %s: %u B -> .pgpatch @ 0x%llX + %u B trampoline (%u ASLR reloc%s)",
                     res->backend_used, res->code_bytes.count, (unsigned long long)ui_va(res->alloc_rva),
                     res->tramp_bytes.count, res->base_relocs.count, res->base_relocs.count == 1 ? "" : "s");
        } else {
            snprintf(s_state.preview_status, sizeof(s_state.preview_status),
                     "OK via %s: %u B -> .pgpatch @ 0x%llX + %u B trampoline",
                     res->backend_used, res->code_bytes.count, (unsigned long long)ui_va(res->alloc_rva),
                     res->tramp_bytes.count);
        }
    } else {
        snprintf(s_state.preview_status, sizeof(s_state.preview_status),
                 "OK via %s: %u B in-place @ 0x%llX (original span %u B)",
                 res->backend_used, res->code_bytes.count, (unsigned long long)ui_va(res->func_rva),
                 res->orig_func_size);
    }
    if (res->data_bytes.count) {
        const size_t n = strlen(s_state.preview_status);
        snprintf(s_state.preview_status + n, sizeof(s_state.preview_status) - n, ", %u B data -> .pgdata @ 0x%llX",
                 res->data_bytes.count, (unsigned long long)ui_va(res->data_rva));
    }
    strncpy_s(s_state.warn, res->warn, _TRUNCATE);
    add_marks(s_state.warn, true);
    build_preview_asm(s, res, &s_state.preview_asm);
}

static RecompileOpts make_opts() {
    RecompileOpts opts = {};
    opts.backend = s_state.backend < RECOMP_BACKEND_COUNT ? s_state.backend : (u8)RECOMP_AUTO;
    opts.custom_compiler = g_settings.compiler_path[0] ? g_settings.compiler_path : nullptr;
    opts.search_dirs = g_settings.compiler_dirs[0] ? g_settings.compiler_dirs : nullptr;
    opts.opt_level = s_state.opt_level <= 2 ? s_state.opt_level : 2u;
    opts.prefer_in_place = s_state.prefer_in_place;
    return opts;
}

// Where a body that doesn't fit in place (.pgpatch) and new writable data (.pgdata) go: the patch area's cursor.
static GrowCursor grow_cursor(const Session* s, Rva* suggested_out, u32* align_out) {
    const Rva suggested = grow_section_rva(&s->prog.img, s->prog.file.data, s->prog.file.size);
    const u32 align = grow_align(&s->prog.img, s->prog.file.data, s->prog.file.size);
    if (suggested_out) *suggested_out = suggested;
    if (align_out) *align_out = align;
    return vcs_grow_cursor(&s->db.vcs, suggested, align);
}

// ---- background test compile -----------------------------------------------------------------------

constexpr f64 CR_DEBOUNCE = 0.5;       // seconds without changes before a test compile starts


static CrKey current_key(const Session* s) {
    CrKey k = {};
    k.text_version = s_state.edit.version;
    k.db_version = s->db.version;
    k.generation = s->generation;
    k.func_rva = s_state.func_rva;
    k.compiler_hash = compiler_settings_hash();
    k.backend = s_state.backend;
    k.opt_level = s_state.opt_level;
    k.prefer_in_place = s_state.prefer_in_place;
    k.valid = true;
    return k;
}

static bool key_eq(const CrKey& a, const CrKey& b) {
    return a.valid == b.valid && a.text_version == b.text_version && a.db_version == b.db_version &&
           a.generation == b.generation && a.func_rva == b.func_rva && a.compiler_hash == b.compiler_hash &&
           a.backend == b.backend && a.opt_level == b.opt_level && a.prefer_in_place == b.prefer_in_place;
}

static DWORD WINAPI bg_thread(void* p) {
#ifdef PG_CRASH_REPORT
    crash_thread_init(L"recompile-worker");
#endif
    CrBgJob* j = (CrBgJob*)p;
    recompile_job_compile(j->job, &j->res);
    j->state.store(CR_BG_DONE, std::memory_order_release);
    session_notify();
    return 0;
}

static void bg_join() {
    CrBgJob& j = s_state.bg;
    if (j.thread) {
        WaitForSingleObject(j.thread, INFINITE);
        CloseHandle(j.thread);
        j.thread = nullptr;
    }
}

// Waits for a running compile and drops its result.
static void bg_discard() {
    CrBgJob& j = s_state.bg;
    bg_join();
    recompile_job_free(j.job);
    j.job = nullptr;
    recompile_result_free(&j.res);
    j.state.store(CR_BG_IDLE);
}

// Prepares the job on this thread (it reads the program and database), then compiles on a worker.
static void bg_start(Session* s, const CrKey& key) {
    CrBgJob& j = s_state.bg;
    const u32 func_idx = resolve_func_idx(s, s_state.func_idx, s_state.func_rva);
    if (func_idx == NONE) {
        char msg[160];
        snprintf(msg, sizeof(msg), "Function at 0x%llX is no longer present in the current analysis.",
                 (unsigned long long)ui_va(s_state.func_rva));
        show_failure(msg);
        s_state.shown = key;
        return;
    }
    s_state.func_idx = func_idx;
    const RecompileOpts opts = make_opts();
    j.job = recompile_job_prepare(&s->prog, s->an, &s->db, func_idx, code_edit_text(&s_state.edit), &opts, &j.res);
    if (!j.job) {
        show_failure(j.res.err);
        recompile_result_free(&j.res);
        s_state.shown = key;
        return;
    }
    j.key = key;
    j.state.store(CR_BG_RUNNING);
    j.thread = CreateThread(nullptr, 0, bg_thread, &j, 0, nullptr);
    if (!j.thread) bg_thread(&j);
}

// A finished compile: link and show it if the inputs are still the same, else drop it (a newer one follows).
static void bg_finish(Session* s) {
    CrBgJob& j = s_state.bg;
    bg_join();
    if (key_eq(j.key, s_state.want)) {
        const GrowCursor grow = grow_cursor(s, nullptr, nullptr);
        if (!j.res.err[0] && recompile_job_link(j.job, &s->prog, s->an, &s->db, &grow, &j.res)) show_success(s, &j.res);
        else show_failure(j.res.err);
        s_state.shown = j.key;
    }
    bg_discard();
}

static void bg_frame(Session* s) {
    if (s_state.bg.state.load(std::memory_order_acquire) == CR_BG_DONE) bg_finish(s);
    const CrKey k = current_key(s);
    if (!key_eq(k, s_state.want)) {
        if (s_state.want.valid) s_state.changed_at = timer_now();      // opening compiles at once
        s_state.want = k;
    }
    if (s_state.bg.state.load() != CR_BG_IDLE) return;
    const bool stale = !key_eq(s_state.shown, s_state.want);
    if (s_state.force || (stale && timer_now() - s_state.changed_at >= CR_DEBOUNCE)) {
        s_state.force = false;
        bg_start(s, s_state.want);
    }
}

// ---- compile & patch -------------------------------------------------------------------------------

static void commit_compile(Session* s) {
    bg_discard();
    const u32 func_idx = resolve_func_idx(s, s_state.func_idx, s_state.func_rva);
    if (func_idx == NONE) {
        char msg[160];
        snprintf(msg, sizeof(msg), "Function at 0x%llX is no longer present in the current analysis.",
                 (unsigned long long)ui_va(s_state.func_rva));
        show_failure(msg);
        return;
    }
    s_state.func_idx = func_idx;

    Rva suggested = RVA_NONE;
    u32 align = 0;
    const GrowCursor grow = grow_cursor(s, &suggested, &align);
    const RecompileOpts opts = make_opts();
    const char* src = code_edit_text(&s_state.edit);
    RecompileResult res = {};
    if (!recompile_function(&s->prog, s->an, &s->db, func_idx, src, &grow, &opts, &res) || !res.ok) {
        show_failure(res.err);
        s_state.shown = current_key(s);
        recompile_result_free(&res);
        return;
    }
    clear_results();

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

    // The grown-area allocation: code (if it moved) then writable data on its own pages, as the linker placed them.
    Vec<u8> alloc = {};
    Rva alloc_rva = RVA_NONE;
    u32 rw_off = 0;
    if (res.grew || res.data_bytes.count) {
        Rva rx_rva = RVA_NONE, rw_rva = RVA_NONE;
        const u32 rx_len = res.grew ? res.code_bytes.count : 0u;
        const bool placed = vcs_alloc(&s->db.vcs, suggested, align, rx_len, res.data_bytes.count, &rx_rva, &rw_rva) &&
                            (!rx_len || rx_rva == res.alloc_rva) && (!res.data_bytes.count || rw_rva == res.data_rva);
        alloc_rva = rx_len ? rx_rva : rw_rva;
        rw_off = res.data_bytes.count ? rw_rva - alloc_rva : 0u;
        const u32 alloc_len = rw_off + (res.data_bytes.count ? res.data_bytes.count : rx_len);
        if (!placed || !vec_reserve(&alloc, alloc_len)) {
            snprintf(s_state.err, sizeof(s_state.err), "Failed to allocate space in the patch area.");
            vec_free(&orig);
            recompile_result_free(&res);
            return;
        }
        memset(alloc.data, 0, alloc_len);
        alloc.count = alloc_len;
        if (rx_len) memcpy(alloc.data, res.code_bytes.data, rx_len);
        if (res.data_bytes.count) memcpy(alloc.data + rw_off, res.data_bytes.data, res.data_bytes.count);
    }

    Vec<PatchRelocRec> reloc_recs = {};
    if (res.base_relocs.count > 0) {
        if (!vec_reserve(&reloc_recs, res.base_relocs.count)) {
            snprintf(s_state.err, sizeof(s_state.err), "Out of memory copying relocation records.");
            vec_free(&orig);
            vec_free(&alloc);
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
    in.alloc_rva = alloc_rva;
    in.grew = res.grew;
    in.has_rw = res.data_bytes.count > 0;
    in.rw_off = rw_off;
    in.title = title;
    in.orig_bytes = orig.count ? orig.data : nullptr;
    in.orig_bytes_len = patch_len;
    in.new_bytes = res.grew ? res.tramp_bytes.data : res.code_bytes.data;
    in.new_bytes_len = patch_len;
    in.alloc_bytes = alloc.count ? alloc.data : nullptr;
    in.alloc_bytes_len = alloc.count;
    in.src_orig = s_state.orig_src.data ? s_state.orig_src.data : "";
    in.src_new = src;
    in.relocs = reloc_recs.count ? reloc_recs.data : nullptr;
    in.reloc_count = reloc_recs.count;

    const u32 change_id = vcs_add_change(&s->db.vcs, &in, /*replace_same_func=*/true);
    vec_free(&reloc_recs);
    vec_free(&orig);
    vec_free(&alloc);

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
        code_edit_set_text(&s_state.edit,
                           (prev_new && prev_new[0]) ? prev_new : (s_state.orig_src.data ? s_state.orig_src.data : ""));
    } else {
        code_edit_set_text(&s_state.edit, s_state.orig_src.data ? s_state.orig_src.data : "");
    }

    const Doc* d = ui_doc();
    s_state.doc_id = d ? d->id : 0;
    s_state.func_idx = func_idx;
    s_state.func_rva = func_rva;
    s_state.orig_span = recompile_func_span(s->an, func_idx);
    char nbuf[256] = {};
    const char* nm = db_func_name(&s->db, s->an, func_idx, nbuf, sizeof(nbuf));
    strncpy_s(s_state.func_name, nm ? nm : "", _TRUNCATE);

    s_state.backend = g_settings.compiler_backend < RECOMP_BACKEND_COUNT ? g_settings.compiler_backend : (u8)RECOMP_AUTO;
    s_state.opt_level = 2;
    s_state.prefer_in_place = true;
    bg_discard();
    clear_results();
    s_state.want = {};
    s_state.shown = {};
    s_state.changed_at = 0;
    s_state.force = false;

    refresh_toolchain_summary();
    s_state.open = true;
    s_state.edit.focus_request = true;
    // Show it as a tab next to the listing and bring it to the front.
    *ui_panel_open(PANEL_CEDIT) = true;
    g_ui.focus_pending[PANEL_CEDIT] = true;
}

bool crecompile_ui_active() {
    const Doc* d = ui_doc();
    return s_state.open && d && d->id == s_state.doc_id;
}

// Program names for completion: functions, imports, exports and user names (not strings or segments).
static u32 program_names(void* user, const char* prefix, u32 n, const char** out, u32 max) {
    Session* s = (Session*)user;
    if (!s || !s->an || s->ctx.an != s->an || !s->ctx.db) return 0;
    NameIndex* ix = ctx_names(&s->ctx);
    if (!ix) return 0;
    char q[256];
    if (n >= sizeof(q)) return 0;
    memcpy(q, prefix, n);
    q[n] = 0;
    u32 idx[64];
    const u32 total = names_match(ix, q, idx, max < 64 ? max : 64);
    const u32 got = total < 64 && total < max ? total : (max < 64 ? max : 64);
    u32 k = 0;
    for (u32 i = 0; i < got; ++i) {
        const u8 kind = ix->entries.data[idx[i]].kind;
        if (kind == NAME_STRING || kind == NAME_SEGMENT || kind == NAME_CRYPTO) continue;
        out[k++] = names_text(ix, idx[i]);
    }
    return k;
}

const char* crecompile_ui_state() {
    static char buf[1200];
    if (!s_state.open) return "-";
    const int bg = s_state.bg.state.load();
    const int n = snprintf(buf, sizeof(buf), "compile=%s%s errors=%u warnings=%u ok=%d ",
                           bg == CR_BG_RUNNING ? "running" : bg == CR_BG_DONE ? "done" : "idle",
                           key_eq(s_state.shown, s_state.want) ? "" : "(stale)", s_state.err_count, s_state.warn_count,
                           s_state.preview_status[0] != 0);
    if (n > 0 && (u32)n < sizeof(buf)) code_edit_state(&s_state.edit, buf + n, sizeof(buf) - (u32)n);
    return buf;
}

void crecompile_ui_draw() {
    bool* panel_open = ui_panel_open(PANEL_CEDIT);
    if (s_state.open && !*panel_open) s_state.open = false;     // closed with the tab's x
    if (!crecompile_ui_active()) return;
    Session* s = ui_ses();
    if (!s || !s->an) return;
    bg_frame(s);
    if (!ui_begin_panel(PANEL_CEDIT)) return;

    refresh_toolchain_summary();
    const f32 em = ImGui::GetFontSize();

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
    theme_help("Patch directly over the original function bytes when the compiled code fits; otherwise place the new body in .pgpatch (read + execute) with a trampoline JMP. New writable data always goes to .pgdata (read + write).");

    ImGui::TextDisabled("Toolchains: %s", s_state.toolchain_summary);
    ImGui::Separator();

    // ---- Editor area ----
    // The diagnostics / preview box below always keeps its space: results arrive while typing.
    const f32 avail_y = ImGui::GetContentRegionAvail().y;
    const f32 bar_h = ImGui::GetFrameHeightWithSpacing();
    f32 diag_h = avail_y * 0.30f;
    if (diag_h < em * 7.0f) diag_h = em * 7.0f;
    if (diag_h > em * 16.0f) diag_h = em * 16.0f;
    const f32 diag_total = diag_h + ImGui::GetTextLineHeightWithSpacing() + ImGui::GetStyle().ItemSpacing.y * 2.0f;
    f32 editor_h = avail_y - bar_h - diag_total;
    if (editor_h < em * 8.0f) editor_h = em * 8.0f;

    CodeEditOpts eo;
    eo.names = program_names;
    eo.user = s;
    code_edit_draw(&s_state.edit, "##c_edit", -FLT_MIN, editor_h, &eo);

    // ---- Action bar ----
    const bool ctrl_enter = ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) &&
                            ImGui::GetIO().KeyCtrl &&
                            (ImGui::IsKeyPressed(ImGuiKey_Enter) || ImGui::IsKeyPressed(ImGuiKey_KeypadEnter));
    if (theme_button_primary("Compile & Patch") || ctrl_enter) {
        commit_compile(s);
        if (!s_state.open) {
            ImGui::End();
            return;
        }
    }
    theme_help("Compile and commit the replacement into patch history (Ctrl+Enter).");
    ImGui::SameLine();
    if (theme_button("Test Compile")) s_state.force = true;
    theme_help("Compile and disassemble the generated machine code without modifying the binary. This also runs by "
               "itself in the background after each change; errors are underlined in the editor.");
    ImGui::SameLine();
    if (theme_button("Reset to Decompiled")) {
        code_edit_set_text(&s_state.edit, s_state.orig_src.data ? s_state.orig_src.data : "");
        s_state.edit.focus_request = true;
    }
    ImGui::SameLine();
    if (theme_button("Close")) {
        s_state.open = false;
    }

    // ---- Diagnostics / Preview box ----
    ImGui::Separator();
    const bool compiling = s_state.bg.state.load() == CR_BG_RUNNING;
    const bool stale = !key_eq(s_state.shown, s_state.want);
    if (compiling || (stale && !s_state.err[0] && !s_state.preview_status[0])) {
        ImGui::TextDisabled("Compiling...");
    } else if (s_state.err[0]) {
        if (s_state.err_count)
            ImGui::TextColored(g_pal.error, "%u error%s%s", s_state.err_count, s_state.err_count == 1 ? "" : "s",
                               stale ? " (before the last change)" : "");
        else
            ImGui::TextColored(g_pal.error, "Compilation / link failed%s", stale ? " (before the last change)" : "");
    } else if (s_state.preview_status[0]) {
        ImGui::TextColored(g_pal.ok, "%s", s_state.preview_status);
        if (s_state.warn_count) {
            ImGui::SameLine();
            ImGui::TextColored(g_pal.warn, "  %u warning%s", s_state.warn_count, s_state.warn_count == 1 ? "" : "s");
        }
    } else {
        ImGui::TextUnformatted("");
    }
    if (s_state.err[0]) {
        if (ImGui::BeginChild("##crecomp_err", ImVec2(-FLT_MIN, -FLT_MIN), ImGuiChildFlags_Borders,
                              ImGuiWindowFlags_HorizontalScrollbar)) {
            ImGui::PushFont(ui_mono(), 0.0f);
            ImGui::PushStyleColor(ImGuiCol_Text, g_pal.error);
            ImGui::TextUnformatted(s_state.err);
            ImGui::PopStyleColor();
            ImGui::PopFont();
        }
        ImGui::EndChild();
    } else if (s_state.preview_asm.count > 0 || s_state.warn[0]) {
        if (ImGui::BeginChild("##crecomp_asm", ImVec2(-FLT_MIN, -FLT_MIN), ImGuiChildFlags_Borders,
                              ImGuiWindowFlags_HorizontalScrollbar)) {
            ImGui::PushFont(ui_mono(), 0.0f);
            if (s_state.warn[0]) {
                ImGui::PushStyleColor(ImGuiCol_Text, g_pal.warn);
                ImGui::TextUnformatted(s_state.warn);
                ImGui::PopStyleColor();
                ImGui::Separator();
            }
            ImGui::TextUnformatted(s_state.preview_asm.data, s_state.preview_asm.data + s_state.preview_asm.count);
            ImGui::PopFont();
        }
        ImGui::EndChild();
    }

    ImGui::End();
}
