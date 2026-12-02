// Decompiler and IL panels (M7, decomp/decomp.h). One worker thread owns a Decompiler (one per thread) and decompiles
// the function under the active listing's cursor; results (C tokens + the three IL levels) are cached per
// (analysis, function, type edits). Before the UI frees a generation, g_before_free_analysis waits for the worker to
// let go. Prototypes come from the session's database (db_decomp_proto): the UI thread holds the database lock
// (ui_db_lock) except while it waits for messages / vsync, and the worker takes it for each prototype lookup.
//
// Decompiler panel: Tab / F5 from the listing, C tokens colored by kind, click a token to highlight its uses
// (variables by id, names by address), double-click / Enter follows names, N renames functions / globals (variables:
// g_decomp_rename_var, M8), `;` adds a decompiler comment (shown as `// ...`), Up / Down / Left / Right move a line /
// token cursor, dragging selects text, Ctrl+C copies it (else the line). Lines map to code (DecompOut.lines [lo, hi)): moving / clicking a line moves
// the listing to its lo, and the line whose range holds the listing's cursor is marked (and scrolled to). Decompiler
// comments are CMT_DECOMP at the line's lo (the function start for lines without code); `M` on a constant opens the
// equate picker for the instruction operand it came from.
#include "app/find.h"
#include "app/settings.h"
#include "app/theme.h"
#include "arch/x86_ops.h"
#include "app/ui.h"
#include "core/json.h"
#include "db/db_types.h"
#include "db/lib_tables.h"
#include "decomp/decomp.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <windows.h>
#include <atomic>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool (*g_decomp_rename_var)(Rva func, u32 var, const char* name);

namespace {
struct DcResult {
    const Analysis* an;
    u32 func;
    u32 types_version;          // of the database when it was decompiled (prototype edits redo it)
    bool ok;
    DecompOut out;
    Vec<u32> line_first;        // token index where each line starts (one extra entry = token count)
    Vec<u8> comment_line;       // per line: 1 when it is the first line with its address (shows that comment)
    Vec<u32> il_lines[3];       // byte offset of each IL line
    u32 stamp;
};

struct DcWorker {
    HANDLE thread, wake;
    SRWLOCK lock;               // job / done slots
    SRWLOCK work;               // held while decompiling (and while the UI drops an analysis)
    bool started, quit;
    bool has_job;
    const Analysis* job_an;
    u32 job_func;
    Database* job_db;
    u32 job_types_version;
    u32 job_opts;                   // output options (pack_opts) at request time
    DecompTypeCache* job_types;     // the session's interprocedural type cache
    DcResult* done;             // finished, not yet taken by the UI
    Decompiler dc;
    const Analysis* dc_an;      // what `dc` was initialized for
    u32 dc_types_version;
    DecompTypeCache* dc_types;
    bool dc_ok;
};

struct DcView {
    i32 line, tok;              // cursor: line / token index in the line (-1 = none)
    u32 hl_kind;                // highlight: token class + ref, or text
    u32 hl_ref;
    char hl_text[64];
    bool scroll;                // bring the cursor line into view
    const DcResult* shown;
    u8 il_level;
    Rva synced;                 // listing cursor the view last scrolled to
    const Analysis* shown_an;   // function of the last shown result (kept when `shown` is freed)
    u32 shown_func;
    TextSel sel;                // selected text (block 0); dropped when the cursor or the result changes
};
}  // namespace

static constexpr u32 CACHE = 8;

// Background requests of the C listing (decomp_ui_request) and their results (decomp_ui_take), under s_w.lock.
namespace {
struct BgReq {
    const Analysis* an;
    u32 func;
    Database* db;
    u32 key;
    u32 opts;
    DecompTypeCache* types;
};
}  // namespace
static BgReq s_bg[48];
static u32 s_bg_count;
static const Analysis* s_bg_run_an;     // the background request being decompiled right now (null: none)
static u32 s_bg_run_func;
static struct DcResult* s_bg_done[64];
static u32 s_bg_done_count;
static SRWLOCK s_db_lock = SRWLOCK_INIT;
static bool s_db_locked;                // the UI thread holds s_db_lock
static std::atomic<bool> s_db_wanted;   // the UI thread waits for it: background threads stay away
static thread_local Arena t_names;      // parameter names copied out of the database, kept while the Decompiler lives

void ui_db_lock() {
    s_db_wanted.store(true, std::memory_order_relaxed);
    AcquireSRWLockExclusive(&s_db_lock);
    s_db_wanted.store(false, std::memory_order_relaxed);
    s_db_locked = true;
}

void ui_db_unlock() {
    s_db_locked = false;
    ReleaseSRWLockExclusive(&s_db_lock);
}

bool ui_db_held() { return s_db_locked; }

// SRW locks aren't fair: a thread that takes the lock again and again would starve the UI thread.
void ui_db_lock_bg() {
    while (s_db_wanted.load(std::memory_order_relaxed)) Sleep(0);
    AcquireSRWLockExclusive(&s_db_lock);
}

void ui_db_unlock_bg() { ReleaseSRWLockExclusive(&s_db_lock); }
void ui_db_wait(void* cv, u32 ms) { SleepConditionVariableSRW((CONDITION_VARIABLE*)cv, &s_db_lock, ms, 0); }

// Worker: typed member paths under the database lock.
static bool worker_field(void* db, const char* ptr_type, u32 off, u32 size, char* path, u32 cap) {
    AcquireSRWLockExclusive(&s_db_lock);
    const bool ok = db_decomp_field(db, ptr_type, off, size, path, cap);
    ReleaseSRWLockExclusive(&s_db_lock);
    return ok;
}

static thread_local const Program* s_vars_prog;       // of the function being decompiled

// Worker: tables of other programs (may analyse one of them, once): the project's under the database lock, else the DLL
// next to the binary.
static bool worker_table(void* db, Rva target, u32 off, char* name, u32 cap) {
    AcquireSRWLockExclusive(&s_db_lock);
    const bool ok = db_decomp_table(db, target, off, name, cap);
    ReleaseSRWLockExclusive(&s_db_lock);
    return ok || lib_table_member(s_vars_prog, target, off, name, cap);
}

// Worker: db_decomp_proto under the database lock; names are copied (the database's are valid until a type edit).
static bool worker_proto(void* db, Rva target, const char* name, DecompProto* out) {
    AcquireSRWLockExclusive(&s_db_lock);
    const bool ok = db_decomp_proto(db, target, name, out);
    if (ok)
        for (u32 i = 0; i < 16; ++i) {
            const char* n = out->arg_names[i];
            if (!n) continue;
            out->arg_names[i] = t_names.base ? arena_strdup(&t_names, n, strlen(n)) : nullptr;
        }
    ReleaseSRWLockExclusive(&s_db_lock);
    return ok;
}

// Worker: variable names of a function = the debug info's (PDB) with the user's stack variables (UT_STACKVAR) on
// top, matched by frame offset. Names are copied (the decompiler reads them right away, before the next call).
static thread_local char s_var_names[8192];

static u32 worker_vars(void* user, Rva func, DebugVar* out, u32 cap) {
    u32 n = s_vars_prog ? program_debug_vars(s_vars_prog, func, out, cap) : 0;
    if (n > cap) n = cap;
    AcquireSRWLockExclusive(&s_db_lock);
    const Database* db = (const Database*)user;
    u32 used = 0;
    const Vec<UserRec>& t = db->tables[UT_STACKVAR];
    for (u32 i = db_lower_bound(db, UT_STACKVAR, func); i < t.count && t.data[i].rva == func; ++i) {
        if (!t.data[i].v0) continue;
        const char* name = db_str(db, t.data[i].v0);
        const u32 len = (u32)strlen(name);
        if (used + len + 1 > sizeof(s_var_names)) break;
        char* copy = s_var_names + used;
        memcpy(copy, name, len + 1);
        used += len + 1;
        const i32 off = (i32)t.data[i].sub;
        u32 k = 0;
        while (k < n && !((out[k].flags & DV_STACK) && out[k].frame_off == off)) ++k;
        if (k == n) {
            if (n == cap) continue;
            out[n++] = DebugVar{};
            out[k].frame_off = off;
            out[k].flags = DV_STACK;
        }
        out[k].name = copy;
    }
    ReleaseSRWLockExclusive(&s_db_lock);
    return n;
}

// Worker: names of immediates from the user's equates (db_decomp_const_name, per instruction operand) under the
// lock; the text is copied into the decompiler's buffer.
static const char* worker_const_name(void* user, Rva insn, u8 operand, u64 value, u8 width, char* buf, u32 cap) {
    if (!cap) return nullptr;
    AcquireSRWLockExclusive(&s_db_lock);
    const char* n = db_decomp_const_name(user, insn, operand, value, width, buf, cap);
    if (n && n != buf) snprintf(buf, cap, "%s", n);
    ReleaseSRWLockExclusive(&s_db_lock);
    return n ? buf : nullptr;
}

// Worker: the user's inlining choices (UT_INLINE: `I` / Shift+I, set_inline) under the lock.
static u8 worker_inline(void* user, Rva at, bool func) {
    AcquireSRWLockExclusive(&s_db_lock);
    const u8 c = db_decomp_inline(user, at, func);
    ReleaseSRWLockExclusive(&s_db_lock);
    return c;
}

// Output options of the settings (Options menu) in one word: fold-off bits, declarations, inlining.
static u32 pack_opts() {
    return (g_settings.dc_fold_off & DFO_ALL) | (u32)g_settings.dc_decls << 16 | (u32)g_settings.dc_inline << 20;
}

u32 decomp_ui_opts() { return pack_opts(); }

static void unpack_opts(u32 v, DecompOptions* o) {
    o->fold_off = v & DFO_ALL;
    o->decls = (u8)((v >> 16) & 15);
    o->inline_mode = (u8)((v >> 20) & 15);
}

// Worker: the user's name of a decompiler variable by its key (UT_VARNAME, rename_var). Copied out under the lock;
// the decompiler copies it right away.
static thread_local char s_var_name[256];

static const char* worker_var_name(void* user, Rva func, const char* key) {
    AcquireSRWLockExclusive(&s_db_lock);
    const char* n = db_var_name((const Database*)user, func, key);
    if (n) snprintf(s_var_name, sizeof(s_var_name), "%s", n);
    ReleaseSRWLockExclusive(&s_db_lock);
    return n ? s_var_name : nullptr;
}

// Variable renames (UT_VARNAME), stack variables (UT_STACKVAR), equates (UT_EQUATE) and inlining choices (UT_INLINE)
// change the decompiler's output like type edits do: a fingerprint of those tables and of the output options joins the
// cache key.
static u32 stackvar_key(const Database* db) {
    u32 h = (db->types_version * 2654435761u) ^ (pack_opts() * 40503u) ^ (db->xtable ? db->xcount * 2246822519u : 0);
    static const u8 tables[] = { UT_STACKVAR, UT_VARNAME, UT_EQUATE, UT_INLINE };
    for (u8 tb : tables) {
        const Vec<UserRec>& t = db->tables[tb];
        for (u32 i = 0; i < t.count; ++i) h = (h ^ t.data[i].rva ^ (t.data[i].sub << 7) ^ (t.data[i].v0 << 13)) * 16777619u;
        h ^= tb;
    }
    return h;
}

// Renames decompiler variable `var` (token ref) of the shown result: a whole stack slot ("s-24") is a stack variable
// (UT_STACKVAR: the listing and the Stack frame panel show it too, its type stays), anything else a variable rename
// (UT_VARNAME through rename_var). Also the g_decomp_rename_var hook.
static const DcResult* shown_result();

static const char* var_key(const DcResult* r, u32 var) {
    if (!r || (u64)var * 2 + 1 >= r->out.var_keys.count) return nullptr;
    const u32 k = r->out.var_keys.data[var * 2];
    return k != NONE && k < r->out.pool.count ? r->out.pool.data + k : nullptr;
}

static bool stack_key(const char* key, i32* off) {
    if (key[0] != 's') return false;
    char* end = nullptr;
    const long v = strtol(key + 1, &end, 10);
    if (end == key + 1 || *end) return false;       // "s-24.2": a second web of the slot, renamed by key
    *off = (i32)v;
    return true;
}

static bool rename_var(Rva func, u32 var, const char* name) {
    const char* key = var_key(shown_result(), var);
    return key && decomp_rename_var_key(func, key, name);
}

bool decomp_rename_var_key(Rva func, const char* key, const char* name) {
    Session* s = ui_ses();
    if (!s || !key || !key[0]) return false;
    char fva[24];
    snprintf(fva, sizeof(fva), "0x%llX", (unsigned long long)ui_va(func));
    i32 off;
    if (stack_key(key, &off)) {
        char offs[16];
        snprintf(offs, sizeof(offs), "%d", off);
        const UserRec* sv = db_stack_var(&s->db, func, off);
        const char* type = sv && sv->v1 ? db_str(&s->db, sv->v1) : "";
        const char* argv[5] = { fva, offs, name, "--type", type };
        return ui_run_args("set_stack_var", type[0] ? 5 : 3, argv);
    }
    const char* argv[3] = { fva, key, name };
    return ui_run_args("rename_var", name[0] ? 3 : 2, argv);
}
static DcWorker s_w;
static DcResult* s_cache[CACHE];
static u32 s_stamp;
static DcView s_v = { -1, -1 };
static Vec<char> s_line;                // line_text's buffer
static const DcResult* shown_result() { return s_v.shown; }

static void result_free(DcResult* r) {
    if (!r) return;
    decomp_out_free(&r->out);
    vec_free(&r->line_first);
    vec_free(&r->comment_line);
    for (u32 i = 0; i < 3; ++i) vec_free(&r->il_lines[i]);
    free(r);
}

bool decomp_ui_init(Decompiler* dc, const Analysis* an, Database* db, DecompTypeCache* types, u32 key, u32 opts) {
    DecompOptions opt = {};
    opt.types = types;
    unpack_opts(opts, &opt);
    opt.stamp = key;
    if (db) {
        opt.proto = worker_proto;
        opt.vars = worker_vars;
        opt.var_name = worker_var_name;
        opt.const_name = worker_const_name;
        opt.const_user = db;
        opt.inline_choice = worker_inline;
        opt.field = worker_field;
        opt.table = worker_table;
        opt.user = db;
    }
    s_vars_prog = an->prog;
    if (t_names.base) arena_reset(&t_names);
    else arena_init(&t_names, 256 * MiB);
    return decomp_init(dc, an, &opt);
}

void decomp_ui_thread_end() {
    if (t_names.base) arena_free(&t_names);
    t_names = {};
}

static DWORD WINAPI worker(void*) {
    for (;;) {
        AcquireSRWLockExclusive(&s_w.lock);
        // The Decompiler panel's job first, then the C listing's requests (front = most wanted).
        bool quit = s_w.quit, has = s_w.has_job, bg = false;
        const Analysis* an = s_w.job_an;
        u32 func = s_w.job_func;
        Database* db = s_w.job_db;
        u32 types_version = s_w.job_types_version;
        u32 opts = s_w.job_opts;
        DecompTypeCache* types = s_w.job_types;
        s_w.has_job = false;
        if (!has && s_bg_count) {
            const BgReq q = s_bg[0];
            memmove(&s_bg[0], &s_bg[1], (--s_bg_count) * sizeof(BgReq));
            has = bg = true;
            an = q.an;
            func = q.func;
            db = q.db;
            types_version = q.key;
            opts = q.opts;
            types = q.types;
            s_bg_run_an = an;
            s_bg_run_func = func;
        }
        ReleaseSRWLockExclusive(&s_w.lock);
        if (quit) break;
        if (!has) { WaitForSingleObject(s_w.wake, INFINITE); continue; }
        AcquireSRWLockExclusive(&s_w.work);
        DcResult* r = (DcResult*)calloc(1, sizeof(DcResult));
        if (r && an) {
            if (an != s_w.dc_an || types_version != s_w.dc_types_version || types != s_w.dc_types) {
                if (s_w.dc_ok) decomp_free(&s_w.dc);
                s_w.dc_ok = decomp_ui_init(&s_w.dc, an, db, types, types_version, opts);
                s_w.dc_an = an;
                s_w.dc_types_version = types_version;
                s_w.dc_types = types;
            }
            r->an = an;
            r->func = func;
            r->types_version = types_version;
            r->ok = s_w.dc_ok && decomp_function(&s_w.dc, func, bg ? 0u : (u32)(DF_IL_LIFTED | DF_IL_SSA | DF_IL_FINAL), &r->out);
        }
        ReleaseSRWLockExclusive(&s_w.work);
        AcquireSRWLockExclusive(&s_w.lock);
        if (bg) {
            if (s_bg_done_count == ARRAY_COUNT(s_bg_done)) {       // nobody takes them: drop the oldest
                result_free(s_bg_done[0]);
                memmove(&s_bg_done[0], &s_bg_done[1], (--s_bg_done_count) * sizeof(DcResult*));
            }
            if (r) s_bg_done[s_bg_done_count++] = r;
            s_bg_run_an = nullptr;
        } else {
            result_free(s_w.done);              // never taken (the UI moved on)
            s_w.done = r;
        }
        ReleaseSRWLockExclusive(&s_w.lock);
        session_notify();
    }
    return 0;
}

// The UI is about to free `a`: wait for a running decompile, drop the Decompiler, jobs and results that use it.
// Waits until the worker is between jobs (it may wait for the database lock: let go of it meanwhile).
static void acquire_work() {
    const bool had_db = s_db_locked;
    if (had_db) ui_db_unlock();
    AcquireSRWLockExclusive(&s_w.work);
    if (had_db) ui_db_lock();
}

// Sessions that own a DecompTypeCache (dropped with their analysis generation in before_free).
static Session* s_type_owners[64];
static u32 s_type_owner_count;

// Frees a session's type cache; the worker must be idle (s_w.work held). The worker's Decompiler goes with it.
static void drop_types(Session* s) {
    if (!s->dc_types) return;
    if (s_w.dc_types == s->dc_types) {
        if (s_w.dc_ok) decomp_free(&s_w.dc);
        s_w.dc_ok = false;
        s_w.dc_an = nullptr;
        s_w.dc_types = nullptr;
    }
    decomp_types_free(s->dc_types);
    s->dc_types = nullptr;
    s->dc_types_an = nullptr;
    for (u32 i = 0; i < s_type_owner_count; ++i)
        if (s_type_owners[i] == s) { s_type_owners[i] = s_type_owners[--s_type_owner_count]; break; }
}

// The session's type cache for its current generation and type edits (a new one when either changed).
static DecompTypeCache* types_for(Session* s) {
    if (s->dc_types && s->dc_types_an == s->an && s->dc_types_version == s->db.types_version) return s->dc_types;
    if (s->dc_types) {
        acquire_work();
        drop_types(s);
        ReleaseSRWLockExclusive(&s_w.work);
    }
    if (s_type_owner_count == ARRAY_COUNT(s_type_owners)) return nullptr;
    s->dc_types = decomp_types_new(s->an);
    if (!s->dc_types) return nullptr;
    s->dc_types_an = s->an;
    s->dc_types_version = s->db.types_version;
    s_type_owners[s_type_owner_count++] = s;
    return s->dc_types;
}

static void before_free(const Analysis* a) {
    find_before_free(a);
    if (!s_w.started) return;
    acquire_work();
    if (s_w.dc_an == a) {
        if (s_w.dc_ok) decomp_free(&s_w.dc);
        s_w.dc_ok = false;
        s_w.dc_an = nullptr;
    }
    for (u32 i = s_type_owner_count; i-- > 0;)
        if (s_type_owners[i]->dc_types_an == a) drop_types(s_type_owners[i]);
    ReleaseSRWLockExclusive(&s_w.work);
    AcquireSRWLockExclusive(&s_w.lock);
    if (s_w.job_an == a) s_w.has_job = false;
    if (s_w.done && s_w.done->an == a) { result_free(s_w.done); s_w.done = nullptr; }
    for (u32 i = s_bg_count; i-- > 0;)
        if (s_bg[i].an == a) memmove(&s_bg[i], &s_bg[i + 1], (--s_bg_count - i) * sizeof(BgReq));
    for (u32 i = s_bg_done_count; i-- > 0;)
        if (s_bg_done[i]->an == a) {
            result_free(s_bg_done[i]);
            memmove(&s_bg_done[i], &s_bg_done[i + 1], (--s_bg_done_count - i) * sizeof(DcResult*));
        }
    ReleaseSRWLockExclusive(&s_w.lock);
    for (u32 i = 0; i < CACHE; ++i)
        if (s_cache[i] && s_cache[i]->an == a) {
            if (s_v.shown == s_cache[i]) s_v.shown = nullptr;
            result_free(s_cache[i]);
            s_cache[i] = nullptr;
        }
}

void decomp_ui_hook() { g_before_free_analysis = before_free; }

static void start() {
    if (s_w.started) return;
    s_w.lock = SRWLOCK_INIT;
    s_w.work = SRWLOCK_INIT;
    s_w.wake = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    s_w.thread = CreateThread(nullptr, 0, worker, nullptr, 0, nullptr);
    s_w.started = s_w.wake && s_w.thread;
    g_decomp_rename_var = rename_var;
    decomp_ui_hook();
}

void decomp_ui_shutdown() {
    if (!s_w.started) return;
    AcquireSRWLockExclusive(&s_w.lock);
    s_w.quit = true;
    ReleaseSRWLockExclusive(&s_w.lock);
    SetEvent(s_w.wake);
    WaitForSingleObject(s_w.thread, INFINITE);
    CloseHandle(s_w.thread);
    CloseHandle(s_w.wake);
    if (s_w.dc_ok) decomp_free(&s_w.dc);
    result_free(s_w.done);
    for (u32 i = 0; i < CACHE; ++i) { result_free(s_cache[i]); s_cache[i] = nullptr; }
    for (u32 i = 0; i < s_bg_done_count; ++i) result_free(s_bg_done[i]);
    s_bg_done_count = s_bg_count = 0;
    s_bg_run_an = nullptr;
    g_before_free_analysis = nullptr;
    vec_free(&s_line);
    s_w = {};
}

static Rva line_rva(const DcResult* r, u32 line);

static void index_lines(DcResult* r) {
    const Vec<DcTok>& t = r->out.toks;
    vec_push(&r->line_first, 0u);
    for (u32 i = 0; i < t.count; ++i)
        if (t.data[i].kind == DTK_NEWLINE) vec_push(&r->line_first, i + 1);
    if (r->line_first.data[r->line_first.count - 1] != t.count) vec_push(&r->line_first, t.count);
    // A comment shows once: at the first line keyed by its address (statements of one instruction range share it).
    const u32 nl = r->line_first.count - 1;
    Vec<Rva> keys = {};
    for (u32 i = 0; i < nl; ++i) vec_push(&keys, line_rva(r, i));
    for (u32 i = 0; i < nl && keys.count == nl; ++i) {
        u8 first = 1;
        for (u32 j = 0; j < i && first; ++j) first = keys.data[j] != keys.data[i];
        vec_push(&r->comment_line, first);
    }
    vec_free(&keys);
    for (u32 l = 0; l < 3; ++l) {
        const Vec<char>& il = r->out.il[l];
        vec_push(&r->il_lines[l], 0u);
        for (u32 i = 0; i < il.count; ++i)
            if (il.data[i] == '\n' && i + 1 < il.count) vec_push(&r->il_lines[l], i + 1);
    }
}

// The cached result for (a, f), else queue it. Takes a finished result from the worker first.
static const DcResult* result_for(Session* s, u32 f) {
    const Analysis* a = s->an;
    const u32 tv = stackvar_key(&s->db);    // type edits and stack variables
    start();
    AcquireSRWLockExclusive(&s_w.lock);
    DcResult* done = s_w.done;
    s_w.done = nullptr;
    ReleaseSRWLockExclusive(&s_w.lock);
    if (done) {
        index_lines(done);
        u32 slot = 0;
        for (u32 i = 0; i < CACHE; ++i) {
            if (!s_cache[i]) { slot = i; break; }
            if (s_cache[i]->stamp < s_cache[slot]->stamp) slot = i;
        }
        if (s_cache[slot] == s_v.shown) s_v.shown = nullptr;
        result_free(s_cache[slot]);
        s_cache[slot] = done;
        done->stamp = ++s_stamp;
    }
    for (u32 i = 0; i < CACHE; ++i)
        if (s_cache[i] && s_cache[i]->an == a && s_cache[i]->func == f && s_cache[i]->types_version == tv) {
            s_cache[i]->stamp = ++s_stamp;
            return s_cache[i];
        }
    DecompTypeCache* types = types_for(s);
    AcquireSRWLockExclusive(&s_w.lock);
    if (!(s_w.has_job && s_w.job_an == a && s_w.job_func == f && s_w.job_types_version == tv && s_w.job_types == types)) {
        s_w.has_job = true;
        s_w.job_an = a;
        s_w.job_func = f;
        s_w.job_db = &s->db;
        s_w.job_types_version = tv;
        s_w.job_opts = pack_opts();
        s_w.job_types = types;
        SetEvent(s_w.wake);
    }
    ReleaseSRWLockExclusive(&s_w.lock);
    return nullptr;
}

// Function of the active listing's cursor, or NONE.
static u32 current_func(Session** out) {
    Session* s = ui_ses();
    Nav* nv = ui_nav();
    *out = s;
    if (!s || !s->an || !nv) return NONE;
    return an_func_containing(s->an, nv->cursor);
}

const char* decomp_ui_state() {
    static char buf[200];
    const DcResult* r = s_v.shown;
    snprintf(buf, sizeof(buf), "decomp: func=%d tokens=%u lines=%u ok=%d line=%d tok=%d inlined=%u hl=\"%s\"", r ? (int)r->func : -1,
             r ? r->out.toks.count : 0, r && r->line_first.count ? r->line_first.count - 1 : 0, r ? r->ok : 0, s_v.line, s_v.tok,
             r ? r->out.stats.inlined : 0, s_v.hl_text);
    return buf;
}

// ---- tokens ----

static bool names_address(const DcTok& t) {
    return (t.kind == DTK_FUNC || t.kind == DTK_GLOBAL || t.kind == DTK_LABEL) && t.ref != NONE;
}

static ImU32 color_of(u8 kind) {
    switch (kind) {
        case DTK_KEYWORD: return g_syn.keyword;
        case DTK_TYPE: return g_syn.reg;
        case DTK_VAR: return g_syn.text;
        case DTK_PARAM: return g_syn.label;
        case DTK_FUNC: return g_syn.func;
        case DTK_GLOBAL: return g_syn.name;
        case DTK_NUMBER: return g_syn.num;
        case DTK_STRING: return g_syn.string;
        case DTK_LABEL: return g_syn.label;
        case DTK_COMMENT: return g_syn.comment;
        default: return g_syn.faint;
    }
}

// Display text: user names for addresses (the decompiler prints the analysis names). Equate names come from the
// decompiler itself (DecompOptions.const_name, per instruction operand).
static const char* tok_text(const Session* s, const DcResult* r, const DcTok& t, char* buf, u32 cap) {
    if (names_address(t) && s && s->an == r->an)
        if (const char* n = db_user_name(&s->db, t.ref)) return n;
    (void)buf;
    (void)cap;
    return decomp_tok_text(&r->out, &t);
}

// The instruction operand a constant token came from (its ref is the instruction): the immediate whose value matches
// the token's text; when the text is already an equate name, the operand with the equate (else the only immediate).
static bool const_operand(const Session* s, const DcResult* r, const DcTok& t, u8* operand, u64* value) {
    X86Ins in;
    if (!x86_decode_at(&r->an->prog->img, t.ref, &in)) return false;
    const char* text = decomp_tok_text(&r->out, &t);
    const bool numeric = (text[0] >= '0' && text[0] <= '9') || (text[0] == '-' && text[1] >= '0' && text[1] <= '9');
    i64 v = 0;
    if (numeric) v = text[0] == '-' ? (i64)_strtoi64(text, nullptr, 0) : (i64)_strtoui64(text, nullptr, 0);
    i32 only = -1, imms = 0;
    for (u32 k = 0; k < in.visible; ++k) {
        const X86Op& o = in.ops[k];
        if (o.type != XOP_IMM) continue;
        ++imms;
        only = (i32)k;
        const u32 bits = o.size ? o.size * 8u : 64u;
        const u64 mask = bits >= 64 ? ~0ull : (1ull << bits) - 1;
        if (numeric && (o.imm & mask) == ((u64)v & mask)) { *operand = (u8)k; *value = o.imm & mask; return true; }
        if (!numeric && db_find(&s->db, UT_EQUATE, t.ref, k)) { *operand = (u8)k; *value = o.imm & mask; return true; }
    }
    if (!numeric && imms == 1) {
        const X86Op& o = in.ops[only];
        const u32 bits = o.size ? o.size * 8u : 64u;
        *operand = (u8)only;
        *value = o.imm & (bits >= 64 ? ~0ull : (1ull << bits) - 1);
        return true;
    }
    return false;
}

static bool hl_match(const DcResult* r, const DcTok& t, const char* text) {
    if (!s_v.hl_text[0]) return false;
    if (t.kind == DTK_VAR || t.kind == DTK_PARAM) return s_v.hl_kind == 1 && t.ref == s_v.hl_ref;
    if (names_address(t)) return s_v.hl_kind == 2 && t.ref == s_v.hl_ref;
    (void)r;
    return s_v.hl_kind == 0 && t.kind != DTK_PUNCT && t.kind != DTK_SPACE && !strcmp(text, s_v.hl_text);
}

static void set_highlight(const DcResult* r, const DcTok& t, const char* text) {
    if (t.kind == DTK_PUNCT || t.kind == DTK_SPACE || t.kind == DTK_NEWLINE || t.kind == DTK_COMMENT) { s_v.hl_text[0] = 0; return; }
    s_v.hl_kind = (t.kind == DTK_VAR || t.kind == DTK_PARAM) ? 1 : names_address(t) ? 2 : 0;
    s_v.hl_ref = t.ref;
    strncpy_s(s_v.hl_text, text, _TRUNCATE);
    (void)r;
}

// The selectable tokens of a line (not spaces / punctuation / newlines).
static bool selectable(const DcTok& t) {
    return t.kind != DTK_SPACE && t.kind != DTK_NEWLINE && t.kind != DTK_PUNCT;
}

static const DcTok* cursor_tok(const DcResult* r) {
    if (!r || s_v.line < 0 || (u32)s_v.line + 1 >= r->line_first.count || s_v.tok < 0) return nullptr;
    const u32 i = r->line_first.data[s_v.line] + (u32)s_v.tok;
    return i < r->line_first.data[s_v.line + 1] ? &r->out.toks.data[i] : nullptr;
}

// The code address of a line (its lowest instruction, DecompOut.lines), else its label, else RVA_NONE.
static Rva line_code(const DcResult* r, u32 line) {
    if (line < r->out.lines.count && r->out.lines.data[line].lo != RVA_NONE) return r->out.lines.data[line].lo;
    if (line + 1 < r->line_first.count)
        for (u32 i = r->line_first.data[line]; i < r->line_first.data[line + 1]; ++i)
            if (r->out.toks.data[i].kind == DTK_LABEL && r->out.toks.data[i].ref != NONE) return r->out.toks.data[i].ref;
    return RVA_NONE;
}

// The address a line's comment is keyed by: its code, else the function start.
static Rva line_rva(const DcResult* r, u32 line) {
    const Rva c = line_code(r, line);
    return c != RVA_NONE ? c : r->an->funcs[r->func].start;
}

// The line whose code range holds `rva` (the narrowest), or -1.
static i32 line_of_rva(const DcResult* r, Rva rva) {
    i32 best = -1;
    u32 best_size = 0xFFFFFFFFu;
    for (u32 i = 0; i < r->out.lines.count; ++i) {
        const DecompLine& l = r->out.lines.data[i];
        if (l.lo == RVA_NONE || rva < l.lo || rva >= l.hi) continue;
        if (l.hi - l.lo < best_size) { best = (i32)i; best_size = l.hi - l.lo; }
    }
    return best;
}

// A line as shown (with its comment); valid until the next call.
static const char* line_text(const Session* s, const DcResult* r, u32 line, u32* len) {
    s_line.count = 0;
    char buf[256];
    for (u32 i = r->line_first.data[line]; i < r->line_first.data[line + 1]; ++i) {
        const DcTok& t = r->out.toks.data[i];
        if (t.kind == DTK_NEWLINE) break;
        const char* text = tok_text(s, r, t, buf, sizeof(buf));
        buf_append(&s_line, text, (u32)strlen(text));
    }
    if (line < r->comment_line.count && r->comment_line.data[line])
        if (const char* c = db_comment_at(&s->db, line_rva(r, line), CMT_DECOMP)) {
            buf_append(&s_line, "  // ", 5);
            buf_append(&s_line, c, (u32)strlen(c));
        }
    *len = s_line.count;
    return vec_push(&s_line, '\0') ? s_line.data : "";
}

// ---- options ----

// The Options button and its popup (Decompiler panel, C listing): output options, persisted in the ini. A change
// changes the cache key, so the shown function is decompiled again.
void decomp_options_button() {
    if (theme_tool_button("Options")) ImGui::OpenPopup("##dcopts");
    if (!ImGui::BeginPopup("##dcopts")) return;
    bool changed = false;
    ImGui::TextDisabled("Declarations");
    int decls = g_settings.dc_decls;
    changed |= ImGui::RadioButton("Where used", &decls, DDECL_SCOPE);
    ImGui::SameLine();
    changed |= ImGui::RadioButton("All at the top", &decls, DDECL_TOP);
    ImGui::TextDisabled("Inline callees");
    int inl = g_settings.dc_inline;
    changed |= ImGui::RadioButton("None", &inl, DINL_NONE);
    ImGui::SameLine();
    changed |= ImGui::RadioButton("Thunks, wrappers, getters", &inl, DINL_AUTO);
    ImGui::SameLine();
    changed |= ImGui::RadioButton("Small functions too", &inl, DINL_SMALL);
    ImGui::Separator();
    ImGui::TextDisabled("Readability passes");
    static const struct { u32 bit; const char* text; } passes[] = {
        { DFO_TEMPS, "Inline single-use temporaries (across blocks, alias-aware)" },
        { DFO_CONST, "Constant folding / comparison normalization" },
        { DFO_BOOL, "Boolean simplification (&&, ||, !, != 0)" },
        { DFO_COMPOUND, "Compound assignments (+=, ++)" },
        { DFO_FOR, "for loops" },
        { DFO_TERNARY, "Ternaries (?:)" },
        { DFO_ELSEIF, "else if chains" },
        { DFO_GUARD, "Guard clauses / no else after return" },
        { DFO_DEAD, "Drop dead stores and unused variables" },
        { DFO_INDEX, "Array indexing p[i]" },
        { DFO_CHAR, "Character literals 'c'" },
        { DFO_GOTO, "Fewer gotos" },
        { DFO_NAMES, "Role names for locals (fl1.. for bit flags)" },
    };
    for (const auto& p : passes) {
        bool on = !(g_settings.dc_fold_off & p.bit);
        if (ImGui::Checkbox(p.text, &on)) {
            g_settings.dc_fold_off = on ? g_settings.dc_fold_off & ~p.bit : g_settings.dc_fold_off | p.bit;
            changed = true;
        }
    }
    if (ImGui::SmallButton("All on")) { g_settings.dc_fold_off = 0; changed = true; }
    ImGui::SameLine();
    if (ImGui::SmallButton("All off")) { g_settings.dc_fold_off = DFO_ALL; changed = true; }
    if (changed) {
        g_settings.dc_decls = (u8)decls;
        g_settings.dc_inline = (u8)inl;
        settings_dirty();
    }
    ImGui::EndPopup();
}

const char* decomp_options_state() {
    static char buf[64];
    snprintf(buf, sizeof(buf), "dcopts fold_off=%X decls=%u inline=%u", g_settings.dc_fold_off, g_settings.dc_decls, g_settings.dc_inline);
    return buf;
}

// `I` / Shift+I on a token: inline this call (its name, or its "inlined from" marker) / always inline this function.
// Runs set_inline (an undoable UT_INLINE record).
bool decomp_inline_token(const Session* s, const DcTok* t, bool func) {
    if (!s || !t) { ui_status("Inline: put the token cursor on a call (or on an \"inlined from\" comment)."); return true; }
    const bool marker = t->kind == DTK_COMMENT && t->site != RVA_NONE;
    const bool call = t->kind == DTK_FUNC && t->site != RVA_NONE;
    if (func ? !(marker || t->kind == DTK_FUNC) || t->ref == NONE : !(marker || call)) {
        ui_status(func ? "Always inline: put the token cursor on a function name." : "Inline: put the token cursor on a call.");
        return true;
    }
    const Rva at = func ? t->ref : t->site;
    const u8 cur = db_inline_choice(&s->db, at, func);
    const char* mode = cur == INLC_ON ? "default" : marker && !func ? "off" : "on";
    char va[24];
    snprintf(va, sizeof(va), "0x%llX", (unsigned long long)ui_va(at));
    const char* argv[3] = { va, mode, "--site" };
    ui_run_args("set_inline", func ? 2 : 3, argv);
    ui_status(func ? "Every call to this function: %s." : "This call: %s.", !strcmp(mode, "on") ? "inline" : !strcmp(mode, "off") ? "never inline" : "default");
    return true;
}

// ---- panels ----

void decomp_view_draw() {
    if (!ui_begin_panel(PANEL_DECOMP)) return;
    Session* s;
    const u32 f = current_func(&s);
    if (!s || !s->an) { ui_waiting_text(); ImGui::End(); return; }
    if (f == NONE) { ImGui::TextDisabled("The cursor is not in a function."); ImGui::End(); return; }
    const DcResult* r = result_for(s, f);
    if (!r) { ImGui::TextDisabled("Decompiling..."); ImGui::End(); return; }
    if (r != s_v.shown) {       // a new result: keep the cursor line when it is the same function (an edit redid it)
        if (s_v.shown_an != r->an || s_v.shown_func != r->func) { s_v.line = -1; s_v.tok = -1; }
        const i32 lines = (i32)r->line_first.count - 1;
        if (s_v.line >= lines) s_v.line = lines - 1;
        s_v.tok = -1;
        s_v.sel = {};
        s_v.shown = r;
        s_v.shown_an = r->an;
        s_v.shown_func = r->func;
    }
    if (!r->ok) { ImGui::TextColored(g_pal.error, "Decompilation failed (out of memory?)"); ImGui::End(); return; }
    char name[256];
    decomp_options_button();
    ImGui::SameLine();
    ImGui::TextDisabled("%s  %.1f ms  %u insns, %u vars%s%s%s%s", db_func_name(&s->db, s->an, f, name, sizeof(name)), r->out.stats.ms_total,
                        r->out.stats.insns, r->out.stats.vars, r->out.stats.inlined ? ", calls inlined" : "",
                        session_is_preview(s) ? "  [preview]" : "", r->out.warn[0] ? "  " : "", r->out.warn);
    ImGui::PushFont(ui_mono(), 0.0f);
    const f32 cw = ImGui::CalcTextSize("0").x, lh = floorf(ImGui::GetFontSize() * 1.25f + 0.5f);
    const Nav* nv = ui_nav();
    // The statement at the listing's cursor: marked, and scrolled to when the listing moved (not while the
    // decompiler itself drives the cursor).
    const i32 cur_line = line_of_rva(r, nv->cursor);
    if (g_ui.focus == PANEL_DECOMP) s_v.synced = nv->cursor;
    else if (nv->cursor != s_v.synced) {
        s_v.synced = nv->cursor;
        s_v.sel = {};
        if (cur_line >= 0) { s_v.line = cur_line; s_v.tok = -1; s_v.scroll = true; }
    }
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0.0f, 0.0f));     // lines back to back, like the listing
    const bool child = ImGui::BeginChild("##c", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_HorizontalScrollbar);
    ImGui::PopStyleVar();
    if (child) {
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0.0f, 0.0f));
        const u32 lines = r->line_first.count ? r->line_first.count - 1 : 0;
        const ImVec2 mouse = ImGui::GetIO().MousePos;
        // The visible text as one item under the lines, so that drags select text (and never move the window).
        ImGuiWindow* win = ImGui::GetCurrentWindow();
        const ImRect area = win->InnerRect;
        const ImGuiID area_id = win->GetID("##text");
        bool hovered = false, held = false;
        ImGui::ItemAdd(area, area_id);
        ImGui::ButtonBehavior(area, area_id, &hovered, &held, ImGuiButtonFlags_MouseButtonLeft);
        const bool pressed = hovered && ImGui::IsMouseClicked(ImGuiMouseButton_Left);
        const bool rclicked = hovered && ImGui::IsMouseClicked(ImGuiMouseButton_Right);
        const bool extend = pressed && ImGui::GetIO().KeyShift;
        if (const i32 by = sel_autoscroll(&s_v.sel, area.Min.y, area.Max.y, lh)) ImGui::SetScrollY(ImGui::GetScrollY() + (f32)by * lh);
        if (lines) {
            const ImVec2 origin = ImGui::GetCursorScreenPos();
            const f32 my = mouse.y < area.Min.y ? area.Min.y : mouse.y > area.Max.y - 1.0f ? area.Max.y - 1.0f : mouse.y;
            const f32 row = (my - origin.y) / lh;
            SelPos at = { 0, row <= 0.0f ? 0 : row >= (f32)(lines - 1) ? lines - 1 : (u32)row, 0 };
            if (pressed || held) {
                u32 len;
                line_text(s, r, at.line, &len);
                const f32 col = (mouse.x - origin.x) / cw;
                at.col = col <= 0.0f ? 0 : col >= (f32)len ? len : (u32)(col + 0.5f);
            }
            sel_mouse(&s_v.sel, pressed, held, at, { 0, s_v.line < 0 ? at.line : (u32)s_v.line, 0 });
            if (rclicked && !sel_has_line(&s_v.sel, 0, at.line)) s_v.sel = {};
        }
        ImGuiListClipper clip;
        clip.Begin((int)lines, lh);
        if (s_v.scroll && s_v.line >= 0) clip.IncludeItemByIndex(s_v.line);
        ImDrawList* dl = ImGui::GetWindowDrawList();
        char buf[256];
        while (clip.Step()) {
            for (int ln = clip.DisplayStart; ln < clip.DisplayEnd; ++ln) {
                const ImVec2 p = ImGui::GetCursorScreenPos();
                const u32 a = r->line_first.data[ln], b = r->line_first.data[ln + 1];
                // The decompiler's cursor line, the statement holding the listing's cursor, or its label.
                bool at_cursor = ln == s_v.line || ln == cur_line;
                for (u32 i = a; i < b && !at_cursor; ++i)
                    at_cursor = r->out.toks.data[i].kind == DTK_LABEL && r->out.toks.data[i].ref == nv->cursor;
                const f32 w = ImGui::GetContentRegionAvail().x;
                if (at_cursor) dl->AddRectFilled(p, ImVec2(p.x + w, p.y + lh), g_syn.cursor_bg);
                if (sel_has_line(&s_v.sel, 0, (u32)ln)) {
                    u32 len;
                    line_text(s, r, (u32)ln, &len);
                    sel_draw_line(dl, &s_v.sel, 0, (u32)ln, len, p.x, p.y, cw, lh);
                }
                f32 x = p.x;
                i32 hit = -1;
                u32 k = 0;
                for (u32 i = a; i < b; ++i, ++k) {
                    const DcTok& t = r->out.toks.data[i];
                    if (t.kind == DTK_NEWLINE) break;
                    const char* text = tok_text(s, r, t, buf, sizeof(buf));
                    const f32 tw = (f32)strlen(text) * cw;
                    if (selectable(t) && mouse.y >= p.y && mouse.y < p.y + lh && mouse.x >= x && mouse.x < x + tw && hovered) hit = (i32)k;
                    if (ln == s_v.line && (i32)k == s_v.tok) dl->AddRectFilled(ImVec2(x - 1, p.y), ImVec2(x + tw + 1, p.y + lh), g_syn.token_bg, 2.0f);
                    else if (hl_match(r, t, text)) dl->AddRectFilled(ImVec2(x - 1, p.y), ImVec2(x + tw + 1, p.y + lh), g_syn.highlight_bg, 2.0f);
                    dl->AddText(ImVec2(x, p.y + 1), color_of(t.kind), text);
                    x += tw;
                }
                const Rva lr = line_rva(r, (u32)ln);
                if ((u32)ln < r->comment_line.count && r->comment_line.data[ln])
                    if (const char* c = db_comment_at(&s->db, lr, CMT_DECOMP)) {
                        snprintf(buf, sizeof(buf), "  // %s", c);
                        dl->AddText(ImVec2(x, p.y + 1), g_syn.comment, buf);
                        x += strlen(buf) * cw;
                    }
                ImGui::Dummy(ImVec2(x - p.x + cw, lh));
                if (s_v.scroll && ln == s_v.line) { ImGui::SetScrollHereY(0.3f); s_v.scroll = false; }
                const bool line_hovered = hovered && mouse.y >= p.y && mouse.y < p.y + lh;
                if (line_hovered && ((pressed && !extend) || rclicked)) {
                    s_v.line = ln;
                    s_v.tok = hit;
                    if (hit >= 0) {
                        const DcTok& t = r->out.toks.data[a + hit];
                        set_highlight(r, t, tok_text(s, r, t, buf, sizeof(buf)));
                    }
                    const Rva code = line_code(r, (u32)ln);
                    if (code != RVA_NONE) { ui_select(code); s_v.synced = code; }     // sync the listing
                }
                if (hit >= 0 && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) {
                    const DcTok& t = r->out.toks.data[a + hit];
                    if (names_address(t)) ui_navigate(t.ref);
                }
                if (hit >= 0 && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
                    const DcTok& t = r->out.toks.data[a + hit];
                    if (names_address(t)) listing_preview_tooltip(t.ref);
                }
            }
        }
        s_v.scroll = false;
        ImGui::PopStyleVar();
        if (rclicked) ImGui::OpenPopup("##decomp_menu");
        if (ImGui::BeginPopup("##decomp_menu")) {
            char keys[64];
            if (ImGui::MenuItem("Copy", cmd_keys(CMD_COPY, keys, sizeof(keys)))) decomp_ui_command(CMD_COPY);
            if (ImGui::MenuItem("Select function", cmd_keys(CMD_SELECT_FUNC, keys, sizeof(keys)))) decomp_ui_command(CMD_SELECT_FUNC);
            ImGui::EndPopup();
        }
    }
    ImGui::EndChild();
    ImGui::PopFont();
    ImGui::End();
}

bool decomp_ui_command(u8 cmd) {
    const DcResult* r = s_v.shown;
    Session* s = ui_ses();
    switch (cmd) {
        case CMD_TOGGLE_DECOMP: {
            const Doc* d = ui_doc();
            ui_focus_panel((u8)(PANEL_LISTING + (d ? d->active : 0)));
            if (Nav* nv = ui_nav()) nv->scroll = SCROLL_CENTER;
            return true;
        }
        default: break;
    }
    if (!r || !r->ok || !s || s->an != r->an) return false;
    const i32 lines = (i32)r->line_first.count - 1;
    auto line_len = [&](i32 l) { return (i32)(r->line_first.data[l + 1] - r->line_first.data[l]); };
    auto move_line = [&](i32 to) {
        s_v.line = to < 0 ? 0 : to >= lines ? lines - 1 : to;
        s_v.tok = -1;
        s_v.sel = {};
        s_v.scroll = true;
        const Rva code = line_code(r, (u32)s_v.line);
        if (code != RVA_NONE) { ui_select(code); s_v.synced = code; }     // the listing follows the statement
    };
    switch (cmd) {
        case CMD_UP: move_line(s_v.line - 1); return true;
        case CMD_DOWN: move_line(s_v.line + 1); return true;
        case CMD_PAGE_UP: move_line(s_v.line - 20); return true;
        case CMD_PAGE_DOWN: move_line(s_v.line + 20); return true;
        case CMD_HOME: case CMD_FIRST: move_line(0); return true;
        case CMD_END: case CMD_LAST: move_line(lines - 1); return true;
        case CMD_LEFT:
        case CMD_RIGHT: {
            if (s_v.line < 0) move_line(0);
            const i32 dir = cmd == CMD_RIGHT ? 1 : -1;
            for (i32 k = s_v.tok + dir; k >= 0 && k < line_len(s_v.line); k += dir) {
                const DcTok& t = r->out.toks.data[r->line_first.data[s_v.line] + k];
                if (!selectable(t)) continue;
                s_v.tok = k;
                char buf[256];
                set_highlight(r, t, tok_text(s, r, t, buf, sizeof(buf)));
                break;
            }
            return true;
        }
        case CMD_FOLLOW: {
            const DcTok* t = cursor_tok(r);
            if (t && names_address(*t)) ui_navigate(t->ref);
            return true;
        }
        case CMD_RENAME: {
            const DcTok* t = cursor_tok(r);
            if (t && (t->kind == DTK_FUNC || t->kind == DTK_GLOBAL) && t->ref != NONE) edit_ui_open_popup(EP_RENAME, t->ref);
            else if (t && (t->kind == DTK_VAR || t->kind == DTK_PARAM)) {
                char buf[256];
                const char* text = tok_text(s, r, *t, buf, sizeof(buf));
                const char* key = var_key(r, t->ref);
                if (!key) { ui_status("This variable has no key (temporary): it can't be renamed."); return true; }
                edit_ui_open_popup(EP_VAR, r->an->funcs[r->func].start, text, key);
            } else edit_ui_open_popup(EP_RENAME, r->an->funcs[r->func].start);
            return true;
        }
        case CMD_EQUATE: {
            const DcTok* t = cursor_tok(r);
            if (!t || t->kind != DTK_NUMBER || t->ref == NONE) {
                ui_status("Enum / constant: put the token cursor on a constant (Left / Right or click).");
                return true;
            }
            u8 operand;
            u64 value;
            if (!const_operand(s, r, *t, &operand, &value)) {
                ui_status("Enum / constant: no immediate operand of %llX matches this constant.", (unsigned long long)ui_va(t->ref));
                return true;
            }
            types_ui_equate_at(t->ref, operand, value);
            return true;
        }
        case CMD_COMMENT: case CMD_COMMENT_PRE:
            edit_ui_open_popup(EP_COMMENT_DECOMP, line_rva(r, s_v.line < 0 ? 0 : (u32)s_v.line));
            return true;
        case CMD_INLINE_CALL: case CMD_INLINE_FUNC: return decomp_inline_token(s, cursor_tok(r), cmd == CMD_INLINE_FUNC);
        case CMD_COPY: {
            u32 len;
            if (!sel_empty(&s_v.sel)) {
                SelPos first, last;
                sel_ends(&s_v.sel, &first, &last);
                Vec<char> out = {};
                for (u32 l = first.line; l <= last.line && (i32)l < lines; ++l) {
                    const char* text = line_text(s, r, l, &len);
                    if (!sel_append(&s_v.sel, 0, l, text, len, &out)) break;
                }
                sel_copy(&out);
            } else if (s_v.line >= 0) {
                ui_copy_text(line_text(s, r, (u32)s_v.line, &len));
            }
            return true;
        }
        case CMD_SELECT_FUNC:
            if (lines > 0) s_v.sel = { { 0, 0, 0 }, { 0, (u32)lines - 1, NONE }, true, false, 0, 0 };
            return true;
        default: return false;
    }
}

void il_view_draw() {
    if (!ui_begin_panel(PANEL_IL)) return;
    Session* s;
    const u32 f = current_func(&s);
    if (!s || !s->an) { ui_waiting_text(); ImGui::End(); return; }
    if (f == NONE) { ImGui::TextDisabled("The cursor is not in a function."); ImGui::End(); return; }
    const DcResult* r = result_for(s, f);
    if (!r) { ImGui::TextDisabled("Decompiling..."); ImGui::End(); return; }
    static const char* const levels[3] = { "Lifted", "SSA + optimized", "Final" };
    u32 level = s_v.il_level;
    if (theme_segmented("##il_level", levels, 3, &level)) s_v.il_level = (u8)level;
    const Vec<char>& il = r->out.il[s_v.il_level];
    const Vec<u32>& lines = r->il_lines[s_v.il_level];
    ImGui::PushFont(ui_mono(), 0.0f);
    if (ImGui::BeginChild("##il", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_HorizontalScrollbar)) {
        ImGuiListClipper clip;
        clip.Begin(il.count ? (int)lines.count : 0);
        while (clip.Step())
            for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                const u32 a = lines.data[i], b = (u32)i + 1 < lines.count ? lines.data[i + 1] - 1 : il.count;
                ImGui::TextUnformatted(il.data + a, il.data + (b > a ? b : a));
            }
    }
    ImGui::EndChild();
    ImGui::PopFont();
    ImGui::End();
}

// ---- C listing support (clisting_view.cpp) ----------------------------------------------------------------

u32 decomp_ui_key(const Session* s) { return stackvar_key(&s->db); }

void decomp_ui_request(Session* s, const u32* funcs, u32 count) {
    start();
    if (!s || !s->an) return;
    DecompTypeCache* types = types_for(s);
    const u32 key = stackvar_key(&s->db);
    // The queue becomes exactly this list (what is on screen now), minus what is being decompiled or done already.
    AcquireSRWLockExclusive(&s_w.lock);
    s_bg_count = 0;
    for (u32 i = 0; i < count && s_bg_count < ARRAY_COUNT(s_bg); ++i) {
        bool have = s_bg_run_an == s->an && s_bg_run_func == funcs[i];
        for (u32 k = 0; k < s_bg_done_count && !have; ++k)
            have = s_bg_done[k]->an == s->an && s_bg_done[k]->func == funcs[i] && s_bg_done[k]->types_version == key;
        if (!have) s_bg[s_bg_count++] = BgReq{ s->an, funcs[i], &s->db, key, pack_opts(), types };
    }
    const bool any = s_bg_count != 0;
    ReleaseSRWLockExclusive(&s_w.lock);
    if (any) SetEvent(s_w.wake);
}

u32 decomp_ui_take(DecompDoneFn fn, void* user) {
    if (!s_w.started) return 0;
    DcResult* got[64];
    AcquireSRWLockExclusive(&s_w.lock);
    const u32 n = s_bg_done_count;
    memcpy(got, s_bg_done, n * sizeof(DcResult*));
    s_bg_done_count = 0;
    ReleaseSRWLockExclusive(&s_w.lock);
    for (u32 i = 0; i < n; ++i) {
        fn(user, got[i]->an, got[i]->func, got[i]->types_version, got[i]->ok, &got[i]->out);     // takes `out`
        result_free(got[i]);
    }
    return n;
}

const char* decomp_ui_token_text(const Session* s, const DecompOut* o, const DcTok& t) {
    if (s && names_address(t))
        if (const char* n = db_user_name(&s->db, t.ref)) return n;
    return decomp_tok_text(o, &t);
}

u32 decomp_ui_token_color(u8 kind) { return color_of(kind); }
bool decomp_ui_token_names_address(const DcTok& t) { return names_address(t); }
