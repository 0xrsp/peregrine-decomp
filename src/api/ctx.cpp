// Command context: the open program, its analysis generation and database, for front ends that own them
// (CLI, MCP stdio server). The GUI fills the pointers with its session's instead and hooks `reanalyze`.
#include "api/api.h"
#include "db/an_cache.h"
#include "db/store.h"
#include "zc/file.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void ctx_init(CmdCtx* ctx, u8 source) {
    *ctx = {};
    ctx->source = source;
}

static bool file_exists(const char* path) {
    wchar_t w[1100];
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    const DWORD attr = GetFileAttributesW(w);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static bool ends_with(const char* s, const char* suffix) {
    const size_t n = strlen(s), m = strlen(suffix);
    return n >= m && !_stricmp(s + n - m, suffix);
}

bool ctx_add_sigs(CmdCtx* ctx, const char* path) {
    if (!_stricmp(path, "none")) {
        ctx->no_default_sigs = true;
        ctx->sig_file_count = 0;
        return true;
    }
    for (u32 i = 0; i < ctx->sig_file_count; ++i)
        if (!_stricmp(ctx->sig_files[i], path)) return true;
    if (ctx->sig_file_count >= ARRAY_COUNT(ctx->sig_files)) return false;
    strncpy_s(ctx->sig_files[ctx->sig_file_count++], path, _TRUNCATE);
    return true;
}

static bool run_analysis(CmdCtx* ctx, Analysis* out, bool use_cache) {
    DbAnalysisOpts o = {};
    db_analysis_options(&ctx->own_db, &o);
    const char* sig_files[ARRAY_COUNT(ctx->sig_files)];
    for (u32 i = 0; i < ctx->sig_file_count; ++i) sig_files[i] = ctx->sig_files[i];
    o.opts.sig_files = sig_files;
    o.opts.sig_file_count = ctx->sig_file_count;
    o.opts.no_default_sigs = ctx->no_default_sigs;
    // Adopts the analysis cached in the database when it was made from the same inputs (db/an_cache.h).
    const char* cache = use_cache && ctx->db_path[0] ? ctx->db_path : nullptr;     // its <file>.pgcache
    const bool ok = analysis_run_cached(&ctx->own_prog, out, nullptr, &o.opts, cache);
    db_analysis_options_free(&o);
    if (ok) db_set_analysis(&ctx->own_db, &ctx->own_an);     // cached by the next save
    return ok;
}

// The patch records now in the image (db_apply_image_edits / ctx_sync_patches wrote them).
static void remember_patches(CmdCtx* ctx) {
    ctx->patched.count = 0;
    const Vec<UserRec>& t = ctx->db->tables[UT_PATCH];
    if (t.count && vec_reserve(&ctx->patched, t.count)) {
        memcpy(ctx->patched.data, t.data, (size_t)t.count * sizeof(UserRec));
        ctx->patched.count = t.count;
    }
    ctx->patch_version = ctx->db->version;
}

bool ctx_sync_patches(CmdCtx* ctx) {
    if (!ctx->owned || !ctx->prog || !ctx->db || ctx->patch_version == ctx->db->version) return false;
    ctx->patch_version = ctx->db->version;
    const Vec<UserRec>& want = ctx->db->tables[UT_PATCH];
    if (want.count == ctx->patched.count &&
        (!want.count || !memcmp(want.data, ctx->patched.data, (size_t)want.count * sizeof(UserRec))))
        return false;
    Image* img = &ctx->prog->img;
    for (u32 i = 0; i < ctx->patched.count; ++i)            // back to the original bytes
        if (ctx->patched.data[i].rva < img->mem_size) img->mem[ctx->patched.data[i].rva] = (u8)ctx->patched.data[i].v1;
    for (u32 i = 0; i < want.count; ++i)
        if (want.data[i].rva < img->mem_size) img->mem[want.data[i].rva] = (u8)want.data[i].v0;
    remember_patches(ctx);
    return true;
}

// The memory map edits and patch history the image is now built with.
static void remember_image_edits(CmdCtx* ctx) {
    ctx->memmap_applied.count = 0;
    const Vec<UserRec>& t = ctx->db->tables[UT_MEMMAP];
    if (t.count && vec_reserve(&ctx->memmap_applied, t.count)) {
        memcpy(ctx->memmap_applied.data, t.data, (size_t)t.count * sizeof(UserRec));
        ctx->memmap_applied.count = t.count;
    }
    ctx->vcs_version = ctx->db->vcs.version;
    remember_patches(ctx);
}

bool ctx_sync_image(CmdCtx* ctx) {
    if (!ctx->owned || !ctx->prog || !ctx->db) return false;
    const Vec<UserRec>& mm = ctx->db->tables[UT_MEMMAP];
    const bool memmap_changed = mm.count != ctx->memmap_applied.count ||
        (mm.count && memcmp(mm.data, ctx->memmap_applied.data, (size_t)mm.count * sizeof(UserRec)));
    if (!memmap_changed && ctx->vcs_version == ctx->db->vcs.version) return ctx_sync_patches(ctx);
    // Rebuild the image from the file: the edits (blocks, rebase, grown patch area) don't undo in place. The analysis
    // still points into the old image, so it is dropped first; cmd_invoke re-runs it.
    wchar_t path[1024];
    wide_from_utf8(path, ARRAY_COUNT(path), ctx->own_prog.path);
    decomp_cmd_forget(&ctx->own_an);
    analysis_free(&ctx->own_an);
    ctx->own_an = {};
    ctx->names_ok = false;
    program_close(&ctx->own_prog);
    char err[256];
    if (!program_open(&ctx->own_prog, path, err, sizeof(err), &ctx->load)) {
        snprintf(ctx->own_db.warning, sizeof(ctx->own_db.warning), "reopening the file failed: %s", err);
        ctx_close(ctx);
        return false;
    }
    db_bind(&ctx->own_db, &ctx->own_prog);
    char warn[200];
    if (db_apply_image_edits(&ctx->own_db, &ctx->own_prog, warn, sizeof(warn)))
        snprintf(ctx->own_db.warning, sizeof(ctx->own_db.warning), "%s", warn);
    remember_image_edits(ctx);
    return true;
}

bool ctx_open(CmdCtx* ctx, const char* path, const char* program, bool use_db, char* err, u32 err_cap) {
    ctx_close(ctx);
    char bin[1024], dbp[1100];
    bool load_db = false;
    if (is_project_file(path)) {
        ctx->ws = (Workspace*)calloc(1, sizeof(Workspace));
        if (!ctx->ws || !ws_open(ctx->ws, path, err, err_cap)) {
            free(ctx->ws);
            ctx->ws = nullptr;
            return false;
        }
        const u32 idx = program ? ws_find(ctx->ws, program) : 0;
        if (idx >= ws_count(ctx->ws)) {
            snprintf(err, err_cap, program ? "no program '%s' in the project" : "the project has no programs%s", program ? program : "");
            ctx_close(ctx);
            return false;
        }
        ctx->ws_prog = idx;
        ws_paths(ctx->ws, idx, bin, sizeof(bin), dbp, sizeof(dbp));
        const char* member = project_member(&ctx->ws->project, idx);
        strncpy_s(ctx->load_member, member, _TRUNCATE);
        ctx->load.member = ctx->load_member[0] ? ctx->load_member : nullptr;
        load_db = use_db && file_exists(dbp);
    } else if (ends_with(path, ".pgdb")) {
        if (!db_peek_input(path, bin, sizeof(bin))) {
            snprintf(err, err_cap, "%s: not a readable .pgdb file", path);
            return false;
        }
        strncpy_s(dbp, path, _TRUNCATE);
        load_db = true;
    } else {
        strncpy_s(bin, path, _TRUNCATE);
        store_db_path(bin, ctx->load.member, dbp, sizeof(dbp));      // members: <file>#<member>.pgdb
        load_db = use_db && file_exists(dbp);
    }

    wchar_t wbin[1024];
    wide_from_utf8(wbin, ARRAY_COUNT(wbin), bin);
    if (!program_open(&ctx->own_prog, wbin, err, err_cap, &ctx->load)) {
        char msg[300];
        snprintf(msg, sizeof(msg), "%s", err);
        snprintf(err, err_cap, "%s: %s", bin, msg);
        ctx_close(ctx);
        return false;
    }
    ctx->owned = true;
    ctx->prog = &ctx->own_prog;
    if (!db_init(&ctx->own_db) || (load_db && !db_load(&ctx->own_db, &ctx->own_prog, dbp, err, err_cap))) {
        ctx_close(ctx);
        return false;
    }
    db_bind(&ctx->own_db, &ctx->own_prog);
    ctx->db = &ctx->own_db;
    // The database's memory map edits and byte patches are part of the image the analysis sees.
    char warn[200];
    if (db_apply_image_edits(&ctx->own_db, &ctx->own_prog, warn, sizeof(warn)) && !ctx->own_db.warning[0])
        snprintf(ctx->own_db.warning, sizeof(ctx->own_db.warning), "%s", warn);
    remember_image_edits(ctx);
    strncpy_s(ctx->db_path, dbp, _TRUNCATE);
    if (!run_analysis(ctx, &ctx->own_an, load_db)) {
        snprintf(err, err_cap, "analysis failed (out of memory)");
        ctx_close(ctx);
        return false;
    }
    ctx->an = &ctx->own_an;
    ctx->own_db.analysis_dirty = false;
    if (ctx->ws) {
        ws_attach(ctx->ws, ctx->ws_prog, ctx->prog, ctx->an, ctx->db);
        ws_install_hooks(ctx->ws, ctx->ws_prog, ctx->db);
    }
    return true;
}

static void drop_workspace(CmdCtx* ctx) {
    if (!ctx->ws) return;
    if (ctx->db && ctx->db->xuser == ctx->ws) {
        ctx->db->xname = nullptr;
        ctx->db->xproto = nullptr;
        ctx->db->xtable = nullptr;
        ctx->db->xuser = nullptr;
    }
    ws_free(ctx->ws);
    free(ctx->ws);
    ctx->ws = nullptr;
}

// Puts the open program into `ws` (adding it in memory when the project doesn't list it) and lends its tables.
static void join_workspace(CmdCtx* ctx, Workspace* ws) {
    u32 id = ws_find_file(ws, ctx->prog->path, ctx->load.member);
    if (id == WS_NONE) id = ws_add(ws, ctx->prog->path, ctx->load.member);
    ctx->ws = ws;
    ctx->ws_prog = id;
    ws_attach(ws, id, ctx->prog, ctx->an, ctx->db);
    ws_install_hooks(ws, id, ctx->db);
}

bool ctx_attach_project(CmdCtx* ctx, const char* project_path, char* err, u32 err_cap) {
    if (!ctx->prog || !ctx->db) {
        snprintf(err, err_cap, "no program is open");
        return false;
    }
    Workspace* ws = (Workspace*)calloc(1, sizeof(Workspace));
    if (!ws || !ws_open(ws, project_path, err, err_cap)) {
        free(ws);
        return false;
    }
    drop_workspace(ctx);
    join_workspace(ctx, ws);
    return true;
}

Workspace* ctx_workspace(CmdCtx* ctx, bool create) {
    if (ctx->ws || !create || !ctx->prog || !ctx->db) return ctx->ws;
    Workspace* ws = (Workspace*)calloc(1, sizeof(Workspace));
    char path[1100];
    snprintf(path, sizeof(path), "%s.pgproj", ctx->prog->path);       // never saved
    if (!ws || !ws_init(ws, path)) {
        free(ws);
        return nullptr;
    }
    join_workspace(ctx, ws);
    ws_add_dependencies(ws, ctx->ws_prog, 64);
    ws_add_runtime_dependencies(ws, ctx->ws_prog, 64);     // LoadLibrary'd libraries next to it
    return ws;
}

bool ctx_reanalyze(CmdCtx* ctx) {
    if (!ctx->owned || !ctx->prog) return false;
    Analysis fresh = {};
    if (!run_analysis(ctx, &fresh, true)) return false;   // undo back to the saved state hits the cache
    decomp_cmd_forget(&ctx->own_an);
    analysis_free(&ctx->own_an);
    ctx->own_an = fresh;
    ctx->an = &ctx->own_an;
    ctx->names_ok = false;
    ctx->own_db.analysis_dirty = false;
    return true;
}

void ctx_close(CmdCtx* ctx) {
    drop_workspace(ctx);
    if (ctx->owned) {
        decomp_cmd_forget(&ctx->own_an);
        analysis_free(&ctx->own_an);
        db_free(&ctx->own_db);
        program_close(&ctx->own_prog);
        ctx->owned = false;
    }
    ctx->prog = nullptr;
    ctx->an = nullptr;
    ctx->db = nullptr;
    ctx->db_path[0] = 0;
    names_free(&ctx->names);
    ctx->names_ok = false;
    vec_free(&ctx->patched);
    ctx->patch_version = 0;
    vec_free(&ctx->memmap_applied);
    ctx->vcs_version = 0;
}

void ctx_free(CmdCtx* ctx) {
    ctx_close(ctx);
}

NameIndex* ctx_names(CmdCtx* ctx) {
    if (!ctx->names_ok || ctx->names_an != ctx->an || ctx->names_version != ctx->db->version) {
        names_build(&ctx->names, ctx->an);
        const Vec<UserRec>& t = ctx->db->tables[UT_NAME];
        for (u32 i = 0; i < t.count; ++i) names_add(&ctx->names, t.data[i].rva, NAME_USER, db_str(ctx->db, t.data[i].v0));
        ctx->names_an = ctx->an;
        ctx->names_version = ctx->db->version;
        ctx->names_ok = true;
    }
    return &ctx->names;
}
