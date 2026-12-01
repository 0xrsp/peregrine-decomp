// Command context: the open program, its analysis generation and database, for front ends that own them
// (CLI, MCP stdio server). The GUI fills the pointers with its session's instead and hooks `reanalyze`.
#include "api/api.h"
#include "core/file.h"
#include <windows.h>
#include <stdio.h>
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

static bool run_analysis(CmdCtx* ctx, Analysis* out) {
    DbAnalysisOpts o = {};
    db_analysis_options(&ctx->own_db, &o);
    const bool ok = analysis_run(&ctx->own_prog, out, nullptr, &o.opts);
    db_analysis_options_free(&o);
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

bool ctx_open(CmdCtx* ctx, const char* path, const char* program, bool use_db, char* err, u32 err_cap) {
    ctx_close(ctx);
    char bin[1024], dbp[1100];
    bool load_db = false;
    if (is_project_file(path)) {
        if (!project_load(&ctx->project, path, err, err_cap)) return false;
        ctx->has_project = true;
        const u32 idx = program ? project_find(&ctx->project, program) : 0;
        if (idx >= ctx->project.programs.count) {
            snprintf(err, err_cap, program ? "no program '%s' in the project" : "the project has no programs%s", program ? program : "");
            ctx_close(ctx);
            return false;
        }
        project_program_path(&ctx->project, idx, bin, sizeof(bin));
        project_db_path(&ctx->project, idx, dbp, sizeof(dbp));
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
        db_default_path(bin, dbp, sizeof(dbp));
        // Archive / container members get their own database: <file>.<member>.pgdb
        const size_t n = strlen(dbp);
        if (ctx->load.member && ctx->load.member[0] && n > 5) {
            char tail[300];
            u32 k = 0;
            for (const char* m = ctx->load.member; *m && k + 1 < sizeof(tail); ++m)
                tail[k++] = (*m == '/' || *m == '\\' || *m == ':' || *m == '#' || *m == '*' || *m == '?') ? '_' : *m;
            tail[k] = 0;
            dbp[n - 5] = 0;
            snprintf(dbp + n - 5, sizeof(dbp) - (n - 5), ".%s.pgdb", tail);
        }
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
    remember_patches(ctx);
    strncpy_s(ctx->db_path, dbp, _TRUNCATE);
    if (!run_analysis(ctx, &ctx->own_an)) {
        snprintf(err, err_cap, "analysis failed (out of memory)");
        ctx_close(ctx);
        return false;
    }
    ctx->an = &ctx->own_an;
    ctx->own_db.analysis_dirty = false;
    return true;
}

bool ctx_reanalyze(CmdCtx* ctx) {
    if (!ctx->owned || !ctx->prog) return false;
    Analysis fresh = {};
    if (!run_analysis(ctx, &fresh)) return false;
    analysis_free(&ctx->own_an);
    ctx->own_an = fresh;
    ctx->an = &ctx->own_an;
    ctx->names_ok = false;
    ctx->own_db.analysis_dirty = false;
    return true;
}

void ctx_close(CmdCtx* ctx) {
    if (ctx->owned) {
        analysis_free(&ctx->own_an);
        db_free(&ctx->own_db);
        program_close(&ctx->own_prog);
        ctx->owned = false;
    }
    if (ctx->has_project) project_free(&ctx->project);
    ctx->has_project = false;
    ctx->prog = nullptr;
    ctx->an = nullptr;
    ctx->db = nullptr;
    ctx->db_path[0] = 0;
    names_free(&ctx->names);
    ctx->names_ok = false;
    vec_free(&ctx->patched);
    ctx->patch_version = 0;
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
