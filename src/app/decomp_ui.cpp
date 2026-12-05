// Decompiler and IL panels (M7, decomp/decomp.h). Results come from the shared multi-threaded decompile pool
// (app/decomp_pool.h); this file also hosts the GUI database lock (ui_db_lock) and the thread-safe Database callbacks
// used by pool workers. When a generation or session is retired, g_detach_analysis detaches UI / pool state on the UI
// thread in O(1) and g_free_detached waits for pool workers and frees buffers on the background reaper thread.
//
// Decompiler panel: Tab / F5 from the listing, C tokens colored by kind, click a token to highlight its uses
// (variables by id, names by address), double-click / Enter follows names, N renames functions / globals (variables:
// g_decomp_rename_var, M8), `;` adds a decompiler comment (shown as `// ...`), Up / Down / Left / Right move a line /
// token cursor, dragging selects text, Ctrl+C copies it (else the line). Lines map to code (DecompOut.lines [lo, hi)): moving / clicking a line moves
// the listing to its lo, and the line whose range holds the listing's cursor is marked (and scrolled to). Decompiler
// comments are CMT_DECOMP at the line's lo (the function start for lines without code); `M` on a constant opens the
// equate picker for the instruction operand it came from.
#include "app/crecompile_ui.h"
#include "app/decomp_pool.h"
#include "app/find.h"
#include "app/settings.h"
#include "app/theme.h"
#include "arch/x86_ops.h"
#include "app/ui.h"
#include "zc/json.h"
#include "db/db_types.h"
#include "db/lib_tables.h"
#include "decomp/class_fmt.h"
#include "decomp/decomp.h"
#include "fmt/vm/module.h"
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
    u32 types_version;          // decomp_ui_key it was indexed for
    u32 il_version;             // decomp_ui_key its IL was indexed for
    bool ok;
    bool has_il;
    const DecompOut* out;       // owned by decomp_pool (valid while ui_db_lock is held this frame)
    Vec<u32> line_first;        // token index where each line starts (one extra entry = token count)
    Vec<u8> comment_line;       // per line: 1 when it is the first line with its address (shows that comment)
    Vec<u32> il_lines[3];       // byte offset of each IL line
};

struct DcView {
    i32 line, tok;              // cursor: line / token index in the line (-1 = none)
    u32 hl_kind;                // highlight: token class + ref, or text
    u32 hl_ref;
    char hl_text[64];
    bool scroll;                // bring the cursor line into view
    const DcResult* shown;
    const DecompOut* shown_out; // pool pointer last shown (detects re-decompiles)
    u32 shown_key;
    u8 il_level;
    Rva synced;                 // listing cursor the view last scrolled to
    const Analysis* shown_an;   // function of the last shown result (kept when `shown` is cleared)
    u32 shown_func;
    TextSel sel;                // selected text (block 0); dropped when the cursor or the result changes
};
}  // namespace

static SRWLOCK s_db_lock = SRWLOCK_INIT;
static bool s_db_locked;                // the UI thread holds s_db_lock
static std::atomic<bool> s_db_wanted;   // the UI thread waits for it: background threads stay away
static thread_local char t_proto_names[4096]; // parameter names copied out during worker_proto (decomp_proto_ref copies into memo arena)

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
void ui_db_lock_shared() {
    while (s_db_wanted.load(std::memory_order_relaxed)) Sleep(0);
    AcquireSRWLockShared(&s_db_lock);
}
void ui_db_unlock_shared() { ReleaseSRWLockShared(&s_db_lock); }
bool ui_db_wanted() { return s_db_wanted.load(std::memory_order_relaxed); }
void ui_db_wait(void* cv, u32 ms) { SleepConditionVariableSRW((CONDITION_VARIABLE*)cv, &s_db_lock, ms, 0); }

// Worker: typed member paths under the database lock.
static bool worker_field(void* db, const char* ptr_type, u32 off, u32 size, char* path, u32 cap,
                         char* ftype, u32 ftype_cap) {
    ui_db_lock_bg();
    const bool ok = db_decomp_field(db, ptr_type, off, size, path, cap, ftype, ftype_cap);
    ui_db_unlock_bg();
    return ok;
}

// Worker: typed global data items under the database lock.
static bool worker_data_type(void* db, Rva rva, char* type_buf, u32 cap) {
    ui_db_lock_bg();
    const bool ok = db_decomp_data_type(db, rva, type_buf, cap);
    ui_db_unlock_bg();
    return ok;
}

static thread_local const Program* s_vars_prog;       // of the function being decompiled

// Worker: tables of other programs (may analyse one of them, once): the project's under the database lock, else the DLL
// next to the binary. When there is no project (db->xtable == null), worker_table_local skips the lock entirely.
static bool worker_table(void* db, Rva target, u32 off, char* name, u32 cap) {
    ui_db_lock_bg();
    const bool ok = db_decomp_table(db, target, off, name, cap);
    ui_db_unlock_bg();
    return ok || lib_table_member(s_vars_prog, target, off, name, cap);
}

static bool worker_table_local(void*, Rva target, u32 off, char* name, u32 cap) {
    return lib_table_member(s_vars_prog, target, off, name, cap);
}

// Worker: db_decomp_proto under the database lock; names are copied into thread scratch (decomp_proto_ref immediately
// copies them into its own memo arena).
static bool worker_proto(void* db, Rva target, const char* name, DecompProto* out) {
    ui_db_lock_bg();
    const bool ok = db_decomp_proto(db, target, name, out);
    if (ok) {
        u32 used = 0;
        for (u32 i = 0; i < 16; ++i) {
            const char* n = out->arg_names[i];
            if (!n) continue;
            const u32 len = (u32)strlen(n);
            if (used + len + 1 <= sizeof(t_proto_names)) {
                char* copy = t_proto_names + used;
                memcpy(copy, n, len + 1);
                used += len + 1;
                out->arg_names[i] = copy;
            } else {
                out->arg_names[i] = nullptr;
            }
        }
    }
    ui_db_unlock_bg();
    return ok;
}

// Worker: variable names of a function = the debug info's (PDB) with the user's stack variables (UT_STACKVAR) on
// top, matched by frame offset. Names are copied (the decompiler reads them right away, before the next call).
static thread_local char s_var_names[8192];

static u32 worker_vars(void* user, Rva func, DebugVar* out, u32 cap) {
    u32 n = s_vars_prog ? program_debug_vars(s_vars_prog, func, out, cap) : 0;
    if (n > cap) n = cap;
    ui_db_lock_shared();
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
    ui_db_unlock_shared();
    return n;
}

// Worker: names of immediates from the user's equates (db_decomp_const_name, per instruction operand) under the
// lock; the text is copied into the decompiler's buffer.
static const char* worker_const_name(void* user, Rva insn, u8 operand, u64 value, u8 width, char* buf, u32 cap) {
    if (!cap) return nullptr;
    ui_db_lock_bg();
    const char* n = db_decomp_const_name(user, insn, operand, value, width, buf, cap);
    if (n && n != buf) snprintf(buf, cap, "%s", n);
    ui_db_unlock_bg();
    return n ? buf : nullptr;
}

// Worker: the user's inlining choices (UT_INLINE: `I` / Shift+I, set_inline) under the shared lock.
static u8 worker_inline(void* user, Rva at, bool func) {
    ui_db_lock_shared();
    const u8 c = db_decomp_inline(user, at, func);
    ui_db_unlock_shared();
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

// Worker: the user's name of a decompiler variable by its key (UT_VARNAME, rename_var). Copied out under the shared
// lock; the decompiler copies it right away.
static thread_local char s_var_name[256];

static const char* worker_var_name(void* user, Rva func, const char* key) {
    ui_db_lock_shared();
    const char* n = db_var_name((const Database*)user, func, key);
    if (n) snprintf(s_var_name, sizeof(s_var_name), "%s", n);
    ui_db_unlock_shared();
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
    if (!r || !r->out || (u64)var * 2 + 1 >= r->out->var_keys.count) return nullptr;
    const u32 k = r->out->var_keys.data[var * 2];
    return k != NONE && k < r->out->pool.count ? r->out->pool.data + k : nullptr;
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

static DcResult s_res;                  // indexed view of the currently shown pool DecompOut
static DcView s_v = { -1, -1 };
static bool s_reveal;                   // decomp_ui_reveal: move to the listing cursor's line even while focused
static Vec<char> s_line;                // line_text's buffer

// ---- first-class language view state (class view, method signature, wasm export prefix, python summary) ----
namespace {
enum DcClsMode : u8 {
    DCC_NONE,
    DCC_CLASS,          // Java / Dalvik / C# full class view (body indented 4 spaces)
    DCC_METHOD,         // Java / Dalvik / C# single-method view with cf_method_signature (unindented)
    DCC_WASM,           // WebAssembly function with export prefix (unindented)
    DCC_PYTHON,         // Python code-object summary (disassembly-only)
};

enum DcClassRowKind : u8 {
    DCR_HEAD,           // line `sub` of DcClassDoc.head
    DCR_BLANK,          // blank line separating methods
    DCR_SIG,            // line `sub` of DcClassDoc.sigs[idx]
    DCR_BODY,           // DecompOut line `sub` of method DcClassDoc.funcs[idx]
    DCR_PENDING,        // placeholder while method DcClassDoc.funcs[idx] is decompiling (sub=0) or failed (sub=1)
    DCR_FOOT,           // line `sub` of DcClassDoc.foot
};

struct DcClassRow {
    u8 kind;
    u32 idx;            // method index in DcClassDoc.funcs (for DCR_SIG / DCR_BODY / DCR_PENDING)
    u32 sub;            // line index in CfDoc or DecompOut
};

struct DcClassDoc {
    const Analysis* an;
    u8 mode;            // DcClsMode
    u32 target_id;      // VmType id for DCC_CLASS, func id for DCC_METHOD / DCC_WASM / DCC_PYTHON
    u32 decomp_key;
    u32 pool_gen;
    u32 active_func;    // last active func (for decomp_ui_state)
    CfDoc head;
    CfDoc foot;
    Vec<u32> funcs;
    Vec<CfDoc> sigs;
    Vec<DcClassRow> rows;
};
}  // namespace

static bool s_class_mode = true;        // Java / Dalvik / C# Decompiler panel: Class view vs single-Method view
static DcClassDoc s_cls;

static void cls_doc_clear(DcClassDoc* c) {
    c->an = nullptr;
    c->mode = DCC_NONE;
    c->target_id = NONE;
    c->decomp_key = 0;
    c->pool_gen = 0;
    c->active_func = NONE;
    cf_doc_reset(&c->head);
    cf_doc_reset(&c->foot);
    c->funcs.count = 0;
    for (u32 i = 0; i < c->sigs.count; ++i) cf_doc_free(&c->sigs.data[i]);
    c->sigs.count = 0;
    c->rows.count = 0;
}

static void cls_doc_free(DcClassDoc* c) {
    cls_doc_clear(c);
    cf_doc_free(&c->head);
    cf_doc_free(&c->foot);
    vec_free(&c->funcs);
    vec_free(&c->sigs);
    vec_free(&c->rows);
}

static void result_clear(DcResult* r) {
    r->an = nullptr;
    r->func = NONE;
    r->out = nullptr;
    r->ok = r->has_il = false;
    r->line_first.count = 0;
    r->comment_line.count = 0;
    for (u32 i = 0; i < 3; ++i) r->il_lines[i].count = 0;
}

bool decomp_ui_init(Decompiler* dc, const Analysis* an, Database* db, DecompTypeCache* types, DecompSumCache* sums,
                    u32 key, u32 opts) {
    DecompOptions opt = {};
    opt.types = types;
    opt.sums = sums;
    unpack_opts(opts, &opt);
    opt.stamp = key;
    opt.frozen = true;                  // pool rebuilds `dc` whenever `key` / `opts` changes, so cached protos stay valid
    if (db) {
        ui_db_lock_shared();
        const bool has_stackvars = db->tables[UT_STACKVAR].count != 0;
        const bool has_varnames = db->tables[UT_VARNAME].count != 0;
        const bool has_equates = db->tables[UT_EQUATE].count != 0;
        const bool has_inlines = db->tables[UT_INLINE].count != 0;
        const bool has_xtable = db->xtable != nullptr;
        const bool has_fields = (an->prog && (an->prog->il2 != nullptr || an->prog->nao != nullptr ||
                                              an->prog->gvm != nullptr || an->prog->pdb != nullptr ||
                                              an->prog->dwarf != nullptr)) ||
                                db->tables[UT_TYPE].count != 0 || db->tables[UT_PROTO].count != 0 ||
                                db->tables[UT_DATATYPE].count != 0;
        ui_db_unlock_shared();
        opt.proto = worker_proto;
        opt.vars = has_stackvars ? worker_vars : nullptr;
        opt.var_name = has_varnames ? worker_var_name : nullptr;
        opt.const_name = has_equates ? worker_const_name : nullptr;
        opt.const_user = has_equates ? db : nullptr;
        opt.inline_choice = has_inlines ? worker_inline : nullptr;
        opt.field = has_fields ? worker_field : nullptr;
        opt.data_type = has_fields ? worker_data_type : nullptr;
        opt.table = has_xtable ? worker_table : worker_table_local;
        opt.user = db;
    }
    s_vars_prog = an->prog;
    return decomp_init(dc, an, &opt);
}

void decomp_ui_reset_scratch() {}
void decomp_ui_release_scratch() {}
void decomp_ui_thread_end() {}

static void detach_analysis(const Analysis* a, const Session* closing, SessionDetached* out) {
    if (closing) find_before_close_session(closing);
    if (a) {
        find_before_free(a);
        out->an = a;
        out->pool_store = decomp_pool_detach(a);
        out->clisting = clisting_detach(a);
        if (s_res.an == a) {
            result_clear(&s_res);
            s_v.shown = nullptr;
            s_v.shown_out = nullptr;
        }
        if (s_cls.an == a) cls_doc_clear(&s_cls);
    }
}

static void free_detached(SessionDetached* d) {
    if (!d) return;
    decomp_pool_wait_unused(d->an);
    decomp_pool_free_detached((DcPoolStore*)d->pool_store);
    clisting_free_detached(d->clisting);
    d->an = nullptr;
    d->pool_store = nullptr;
    d->clisting = nullptr;
}

static bool unlock_db_if_held() {
    if (!ui_db_held()) return false;
    ui_db_unlock();
    return true;
}

void decomp_ui_hook() {
    g_detach_analysis = detach_analysis;
    g_free_detached = free_detached;
    g_ui_db_unlock_if_held = unlock_db_if_held;
    g_ui_db_relock = ui_db_lock;
    g_decomp_rename_var = rename_var;
}

void decomp_ui_shutdown() {
    vec_free(&s_res.line_first);
    vec_free(&s_res.comment_line);
    for (u32 i = 0; i < 3; ++i) vec_free(&s_res.il_lines[i]);
    s_res = {};
    s_v = { -1, -1 };
    g_detach_analysis = nullptr;
    g_free_detached = nullptr;
    g_ui_db_unlock_if_held = nullptr;
    g_ui_db_relock = nullptr;
    vec_free(&s_line);
    cls_doc_free(&s_cls);
}

static Rva line_rva(const DcResult* r, u32 line);

static void index_lines(DcResult* r) {
    r->line_first.count = 0;
    r->comment_line.count = 0;
    for (u32 l = 0; l < 3; ++l) r->il_lines[l].count = 0;
    if (!r->out) return;
    const Vec<DcTok>& t = r->out->toks;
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
        const Vec<char>& il = r->out->il[l];
        vec_push(&r->il_lines[l], 0u);
        for (u32 i = 0; i < il.count; ++i)
            if (il.data[i] == '\n' && i + 1 < il.count) vec_push(&r->il_lines[l], i + 1);
    }
}

// Live pointer validation for commands/state (a pool eviction or re-decompile between frames can replace `out`).
static const DcResult* shown_result() {
    const Session* s = ui_ses();
    if (!s_v.shown || !s || !s->an || s_res.an != s->an || !s_res.ok) return nullptr;
    const DecompOut* o = decomp_pool_peek_out(s, s_res.func);
    if (!o || o != s_res.out) return nullptr;
    return &s_res;
}

// Looks up (s, f) in the shared pool (hinting it at immediate priority if missing/stale).
static const DcResult* result_for(Session* s, u32 f, bool need_il) {
    decomp_ui_hook();
    if (need_il) decomp_pool_request_il(s, f);
    else decomp_pool_hint(s, f, DCPRIO_IMMEDIATE);
    const u32 tv = stackvar_key(&s->db);
    u32 out_key = 0, il_key = 0;
    bool has_il = false;
    const DecompOut* o = decomp_pool_get_out(s, f, &out_key, &has_il, &il_key);
    const u8 st = decomp_pool_func_state(s, f);
    if (!o) {
        if (st == DPS_FAILED) {
            result_clear(&s_res);
            s_res.an = s->an;
            s_res.func = f;
            s_res.types_version = tv;
            s_res.ok = false;
            return &s_res;
        }
        return nullptr;
    }
    if (out_key != tv) return nullptr;
    if (need_il && (!has_il || il_key != tv)) return nullptr;
    const bool same = s_res.an == s->an && s_res.func == f && s_res.out == o && s_res.types_version == tv &&
                      (!need_il || (s_res.has_il && s_res.il_version == tv));
    if (!same) {
        s_res.an = s->an;
        s_res.func = f;
        s_res.types_version = tv;
        s_res.il_version = has_il ? il_key : 0;
        s_res.has_il = has_il;
        s_res.ok = true;
        s_res.out = o;
        index_lines(&s_res);
    }
    return &s_res;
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
    const Session* s = ui_ses();
    if (s && s->an && s_cls.an == s->an && s_cls.mode != DCC_NONE && s_cls.rows.count) {
        snprintf(buf, sizeof(buf), "decomp: func=%d tokens=%u lines=%u ok=1 line=%d tok=%d inlined=0 hl=\"%s\"",
                 s_cls.active_func != NONE ? (int)s_cls.active_func : -1, s_cls.head.toks.count, s_cls.rows.count,
                 s_v.line, s_v.tok, s_v.hl_text);
        return buf;
    }
    const DcResult* r = shown_result();
    snprintf(buf, sizeof(buf), "decomp: func=%d tokens=%u lines=%u ok=%d line=%d tok=%d inlined=%u hl=\"%s\"", r ? (int)r->func : -1,
             r && r->out ? r->out->toks.count : 0, r && r->line_first.count ? r->line_first.count - 1 : 0, r ? r->ok : 0, s_v.line, s_v.tok,
             r && r->out ? r->out->stats.inlined : 0, s_v.hl_text);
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
    return decomp_tok_text(r->out, &t);
}

// The instruction operand a constant token came from (its ref is the instruction): the immediate whose value matches
// the token's text; when the text is already an equate name, the operand with the equate (else the only immediate).
static bool const_operand(const Session* s, const DcResult* r, const DcTok& t, u8* operand, u64* value) {
    X86Ins in;
    if (!x86_decode_at(&r->an->prog->img, t.ref, &in)) return false;
    const char* text = decomp_tok_text(r->out, &t);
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
    if (!r || !r->out || s_v.line < 0 || (u32)s_v.line + 1 >= r->line_first.count || s_v.tok < 0) return nullptr;
    const u32 i = r->line_first.data[s_v.line] + (u32)s_v.tok;
    return i < r->line_first.data[s_v.line + 1] ? &r->out->toks.data[i] : nullptr;
}

// The code address of a line (its lowest instruction, DecompOut.lines), else its label, else RVA_NONE.
static Rva line_code(const DcResult* r, u32 line) {
    if (r->out && line < r->out->lines.count && r->out->lines.data[line].lo != RVA_NONE) return r->out->lines.data[line].lo;
    if (r->out && line + 1 < r->line_first.count)
        for (u32 i = r->line_first.data[line]; i < r->line_first.data[line + 1]; ++i)
            if (r->out->toks.data[i].kind == DTK_LABEL && r->out->toks.data[i].ref != NONE) return r->out->toks.data[i].ref;
    return RVA_NONE;
}

// The address a line's comment is keyed by: its code, else the function start.
static Rva line_rva(const DcResult* r, u32 line) {
    const Rva c = line_code(r, line);
    return c != RVA_NONE ? c : r->an->funcs[r->func].start;
}

// The best line in `r` for `rva` inside the decompiled function, or -1.
static i32 line_of_rva(const DcResult* r, Rva rva) {
    if (!r || !r->out || !r->an || r->func >= r->an->func_count) return -1;
    if (rva == r->an->funcs[r->func].start) return 0;
    const u32 i = decomp_line_for_rva(r->an, r->func, r->out, rva);
    return i != NONE ? (i32)i : -1;
}

// A line as shown (with its comment); valid until the next call.
static const char* line_text(const Session* s, const DcResult* r, u32 line, u32* len) {
    s_line.count = 0;
    char buf[256];
    for (u32 i = r->line_first.data[line]; i < r->line_first.data[line + 1]; ++i) {
        const DcTok& t = r->out->toks.data[i];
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

// Output options (Declarations, Inline callees, Readability passes; persisted in the ini): shared between the
// Decompiler/C-listing Options popup and the Settings window's Decompiler tab.
void decomp_draw_options_body() {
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
        { DFO_RUNTIME, "Collapse managed/AOT runtime guards & write barriers" },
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
}

// The Options button and its popup (Decompiler panel, C listing): output options, persisted in the ini. A change
// changes the cache key, so the shown function is decompiled again.
void decomp_options_button() {
    if (theme_tool_button("Options")) ImGui::OpenPopup("##dcopts");
    if (!ImGui::BeginPopup("##dcopts")) return;
    decomp_draw_options_body();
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

// ---- first-class class / method / wasm / python panel helpers -------------------------------------------

static const char* cf_tok_str(const Session* s, const CfDoc* cf, const DcTok& t) {
    if (s && names_address(t))
        if (const char* n = db_user_name(&s->db, t.ref)) return n;
    return t.text < cf->pool.count ? cf->pool.data + t.text : "";
}

static const char* var_key_out(const DecompOut* o, u32 var) {
    if (!o || (u64)var * 2 + 1 >= o->var_keys.count) return nullptr;
    const u32 k = o->var_keys.data[var * 2];
    return k != NONE && k < o->pool.count ? o->pool.data + k : nullptr;
}

static bool cls_hl_match(const DcTok& t, const char* text) {
    if (!s_v.hl_text[0]) return false;
    if (names_address(t)) return s_v.hl_kind == 2 && t.ref == s_v.hl_ref;
    if (t.kind == DTK_VAR || t.kind == DTK_PARAM)
        return (s_v.hl_kind == 1 || s_v.hl_kind == 0) && !strcmp(text, s_v.hl_text);
    return s_v.hl_kind == 0 && t.kind != DTK_PUNCT && t.kind != DTK_SPACE && !strcmp(text, s_v.hl_text);
}

static void cls_rebuild_rows(Session* s, DcClassDoc* c) {
    c->rows.count = 0;
    const Analysis* a = s->an;
    const u32 nf = c->funcs.count;
    while (c->sigs.count < nf) {
        CfDoc empty = {};
        if (!vec_push(&c->sigs, empty)) break;
    }
    for (u32 i = 0; i < c->head.lines.count; ++i)
        vec_push(&c->rows, DcClassRow{ DCR_HEAD, 0, i });
    for (u32 mi = 0; mi < nf; ++mi) {
        if (mi > 0 && c->mode == DCC_CLASS) vec_push(&c->rows, DcClassRow{ DCR_BLANK, mi, 0 });
        const u32 fn = c->funcs.data[mi];
        const DecompOut* o = decomp_pool_peek_out(s, fn);
        u32 sig_n = 0;
        if (c->mode == DCC_CLASS || c->mode == DCC_METHOD) {
            cf_doc_reset(&c->sigs.data[mi]);
            if (cf_method_signature(a, fn, o, &c->sigs.data[mi])) {
                sig_n = c->sigs.data[mi].lines.count;
                if (c->mode == DCC_METHOD) {
                    for (u32 k = 0; k < sig_n; ++k) c->sigs.data[mi].lines.data[k].indent = 0;
                }
                for (u32 k = 0; k < sig_n; ++k) vec_push(&c->rows, DcClassRow{ DCR_SIG, mi, k });
            }
        }
        if (o) {
            const u32 start_oi = (sig_n && (c->mode == DCC_CLASS || c->mode == DCC_METHOD)) ? 1u : 0u;
            for (u32 oi = start_oi; oi < o->lines.count; ++oi)
                vec_push(&c->rows, DcClassRow{ DCR_BODY, mi, oi });
        } else {
            const u32 failed = decomp_pool_func_state(s, fn) == DPS_FAILED ? 1u : 0u;
            vec_push(&c->rows, DcClassRow{ DCR_PENDING, mi, failed });
        }
    }
    for (u32 i = 0; i < c->foot.lines.count; ++i)
        vec_push(&c->rows, DcClassRow{ DCR_FOOT, 0, i });
}

static bool cls_sync(Session* s, u8 mode, u32 target_id, u32 active_func) {
    const Analysis* a = s->an;
    const u32 key = stackvar_key(&s->db);
    const u32 pgen = decomp_pool_out_gen(s);
    const bool same_target = s_cls.an == a && s_cls.mode == mode && s_cls.target_id == target_id;
    if (!same_target) {
        cls_doc_clear(&s_cls);
        s_cls.an = a;
        s_cls.mode = mode;
        s_cls.target_id = target_id;
        s_v.line = -1;
        s_v.tok = -1;
        s_v.sel = {};
        if (mode == DCC_CLASS) {
            const VmModule* m = a->prog->img.vm;
            if (!m || target_id >= m->type_count) return false;
            for (u32 f = 0; f < a->func_count; ++f) {
                const u32 mid = vm_method_at(m, a->funcs[f].start);
                if (mid != VM_NONE && m->methods[mid].type == target_id) vec_push(&s_cls.funcs, f);
            }
            cf_class_header(a, target_id, s_cls.funcs.count > 0, &s_cls.head);
            cf_class_footer(a, target_id, &s_cls.foot);
        } else if (mode == DCC_METHOD) {
            vec_push(&s_cls.funcs, target_id);
        } else if (mode == DCC_WASM) {
            cf_wasm_func_prefix(a, target_id, &s_cls.head);
            vec_push(&s_cls.funcs, target_id);
        } else if (mode == DCC_PYTHON) {
            cf_python_summary(a, target_id, &s_cls.head);
        }
    }
    s_cls.active_func = active_func;
    for (u32 mi = 0; mi < s_cls.funcs.count; ++mi) {
        const u32 fn = s_cls.funcs.data[mi];
        decomp_pool_hint(s, fn, fn == active_func ? DCPRIO_IMMEDIATE : DCPRIO_VISIBLE);
    }
    if (!same_target || s_cls.decomp_key != key || s_cls.pool_gen != pgen) {
        s_cls.decomp_key = key;
        s_cls.pool_gen = pgen;
        cls_rebuild_rows(s, &s_cls);
        if (s_v.line >= (i32)s_cls.rows.count) s_v.line = (i32)s_cls.rows.count - 1;
        s_v.tok = -1;
    }
    return s_cls.rows.count > 0;
}

static Rva cls_row_rva(const Session* s, const DcClassDoc* c, u32 row, bool code_only) {
    if (row >= c->rows.count) return RVA_NONE;
    const DcClassRow& r = c->rows.data[row];
    switch (r.kind) {
        case DCR_HEAD: {
            const Rva ar = r.sub < c->head.lines.count ? c->head.lines.data[r.sub].rva : RVA_NONE;
            if (ar != RVA_NONE) return ar;
            return !code_only && c->mode == DCC_CLASS ? cf_type_rva(s->an, c->target_id) : RVA_NONE;
        }
        case DCR_FOOT:
            return r.sub < c->foot.lines.count ? c->foot.lines.data[r.sub].rva : RVA_NONE;
        case DCR_SIG: {
            const u32 fn = c->funcs.data[r.idx];
            if (r.idx < c->sigs.count && r.sub < c->sigs.data[r.idx].lines.count &&
                c->sigs.data[r.idx].lines.data[r.sub].rva != RVA_NONE)
                return c->sigs.data[r.idx].lines.data[r.sub].rva;
            return s->an->funcs[fn].start;
        }
        case DCR_BODY: {
            const u32 fn = c->funcs.data[r.idx];
            const DecompOut* o = decomp_pool_peek_out(s, fn);
            if (o && r.sub < o->lines.count && o->lines.data[r.sub].lo != RVA_NONE) return o->lines.data[r.sub].lo;
            return code_only ? RVA_NONE : s->an->funcs[fn].start;
        }
        case DCR_PENDING:
            return s->an->funcs[c->funcs.data[r.idx]].start;
        default:
            return RVA_NONE;
    }
}

static const char* cls_row_comment(const Session* s, const DcClassDoc* c, u32 row) {
    if (row >= c->rows.count) return nullptr;
    const DcClassRow& r = c->rows.data[row];
    if (r.kind != DCR_BODY && r.kind != DCR_SIG) return nullptr;
    const u32 fn = c->funcs.data[r.idx];
    const Rva fstart = s->an->funcs[fn].start;
    if (r.kind == DCR_SIG) {
        const u32 last_sig = r.idx < c->sigs.count && c->sigs.data[r.idx].lines.count ? c->sigs.data[r.idx].lines.count - 1 : 0;
        return r.sub == last_sig ? db_comment_at(&s->db, fstart, CMT_DECOMP) : nullptr;
    }
    const Rva lo = cls_row_rva(s, c, row, true);
    if (lo == RVA_NONE || lo == fstart) return nullptr;
    for (u32 k = row > 256 ? row - 256 : 0; k < row; ++k)
        if (c->rows.data[k].kind == DCR_BODY && c->rows.data[k].idx == r.idx && cls_row_rva(s, c, k, true) == lo) return nullptr;
    return db_comment_at(&s->db, lo, CMT_DECOMP);
}

static const char* cls_row_text(const Session* s, const DcClassDoc* c, u32 row, u32* len) {
    s_line.count = 0;
    if (row < c->rows.count) {
        const DcClassRow& r = c->rows.data[row];
        const CfDoc* cf = nullptr;
        u32 cfl = 0;
        if (r.kind == DCR_HEAD) { cf = &c->head; cfl = r.sub; }
        else if (r.kind == DCR_FOOT) { cf = &c->foot; cfl = r.sub; }
        else if (r.kind == DCR_SIG && r.idx < c->sigs.count) { cf = &c->sigs.data[r.idx]; cfl = r.sub; }
        if (cf && cfl < cf->lines.count) {
            const CfLine& ln = cf->lines.data[cfl];
            for (u32 i = 0; i < ln.indent; ++i) vec_push(&s_line, ' ');
            for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < cf->toks.count; ++k) {
                const char* t = cf_tok_str(s, cf, cf->toks.data[k]);
                buf_append(&s_line, t, (u32)strlen(t));
            }
        } else if (r.kind == DCR_BODY) {
            const DecompOut* o = decomp_pool_peek_out(s, c->funcs.data[r.idx]);
            if (o && r.sub < o->lines.count) {
                if (c->mode == DCC_CLASS) buf_append(&s_line, "    ", 4);
                const DecompLine& ln = o->lines.data[r.sub];
                for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < o->toks.count; ++k) {
                    const DcTok& tk = o->toks.data[k];
                    if (tk.kind == DTK_NEWLINE) break;
                    const char* t = decomp_ui_token_text(s, o, tk);
                    buf_append(&s_line, t, (u32)strlen(t));
                }
            }
        } else if (r.kind == DCR_PENDING) {
            const char* msg = r.sub ? (c->mode == DCC_CLASS ? "    { /* decompilation failed */ }" : "{ /* decompilation failed */ }")
                                    : (c->mode == DCC_CLASS ? "    { /* decompiling... */ }" : "{ /* decompiling... */ }");
            buf_append(&s_line, msg, (u32)strlen(msg));
        }
        if (const char* cmt = cls_row_comment(s, c, row)) {
            buf_append(&s_line, "  // ", 5);
            buf_append(&s_line, cmt, (u32)strlen(cmt));
        }
    }
    *len = s_line.count;
    return vec_push(&s_line, '\0') ? s_line.data : "";
}

static i32 cls_row_of_rva(const Session* s, const DcClassDoc* c, Rva rva) {
    const u32 fn = an_func_containing(s->an, rva);
    if (fn != NONE) {
        u32 mi = NONE;
        for (u32 i = 0; i < c->funcs.count; ++i)
            if (c->funcs.data[i] == fn) { mi = i; break; }
        if (mi != NONE) {
            const DecompOut* o = decomp_pool_peek_out(s, fn);
            const u32 oi = (o && rva != s->an->funcs[fn].start) ? decomp_line_for_rva(s->an, fn, o, rva) : 0;
            if (oi != NONE && oi > 0) {
                for (u32 row = 0; row < c->rows.count; ++row)
                    if (c->rows.data[row].kind == DCR_BODY && c->rows.data[row].idx == mi && c->rows.data[row].sub == oi)
                        return (i32)row;
            }
            i32 last_sig = -1;
            for (u32 row = 0; row < c->rows.count; ++row) {
                const DcClassRow& r = c->rows.data[row];
                if (r.idx != mi) continue;
                if (r.kind == DCR_SIG) last_sig = (i32)row;
                else if (r.kind == DCR_BODY && r.sub == 0) return (i32)row;
                else if (r.kind == DCR_PENDING && last_sig < 0) return (i32)row;
            }
            if (last_sig >= 0) return last_sig;
        }
    }
    for (u32 row = 0; row < c->rows.count; ++row) {
        const DcClassRow& r = c->rows.data[row];
        if (r.kind == DCR_HEAD && r.sub < c->head.lines.count && c->head.lines.data[r.sub].rva == rva) return (i32)row;
    }
    return -1;
}

static const DcTok* cls_cursor_tok(const Session* s, const DcClassDoc* c, const DecompOut** out_o, const CfDoc** out_cf, u32* out_func) {
    *out_o = nullptr;
    *out_cf = nullptr;
    if (out_func) *out_func = NONE;
    if (s_v.line < 0 || (u32)s_v.line >= c->rows.count || s_v.tok < 0) return nullptr;
    const DcClassRow& r = c->rows.data[s_v.line];
    const CfDoc* cf = nullptr;
    u32 cfl = 0;
    if (r.kind == DCR_HEAD) { cf = &c->head; cfl = r.sub; }
    else if (r.kind == DCR_FOOT) { cf = &c->foot; cfl = r.sub; }
    else if (r.kind == DCR_SIG && r.idx < c->sigs.count) {
        cf = &c->sigs.data[r.idx]; cfl = r.sub;
        const u32 fn = c->funcs.data[r.idx];
        if (out_func) *out_func = fn;
        *out_o = decomp_pool_peek_out(s, fn);
    }
    if (cf && cfl < cf->lines.count) {
        const CfLine& ln = cf->lines.data[cfl];
        if ((u32)s_v.tok >= ln.tok_count || ln.first_tok + (u32)s_v.tok >= cf->toks.count) return nullptr;
        *out_cf = cf;
        return &cf->toks.data[ln.first_tok + (u32)s_v.tok];
    }
    if (r.kind == DCR_BODY) {
        const u32 fn = c->funcs.data[r.idx];
        if (out_func) *out_func = fn;
        const DecompOut* o = decomp_pool_peek_out(s, fn);
        if (!o || r.sub >= o->lines.count) return nullptr;
        const DecompLine& ln = o->lines.data[r.sub];
        if ((u32)s_v.tok >= ln.tok_count) return nullptr;
        *out_o = o;
        return &o->toks.data[ln.first_tok + (u32)s_v.tok];
    }
    return nullptr;
}

// ---- cursor for the command hooks (gui_hooks.cpp) ----

void decomp_ui_reveal() { s_reveal = true; }

bool decomp_ui_cursor(Rva* func, i32* line, Rva* rva, char* text, u32 cap) {
    *func = *rva = RVA_NONE;
    *line = -1;
    if (cap) text[0] = 0;
    Session* s = ui_ses();
    if (!s || !s->an) return false;
    const char* t = nullptr;
    u32 len = 0;
    if (s_cls.an == s->an && s_cls.mode != DCC_NONE && s_cls.rows.count) {
        if (s_cls.active_func < s->an->func_count) *func = s->an->funcs[s_cls.active_func].start;
        if (s_v.line >= 0 && (u32)s_v.line < s_cls.rows.count) {
            *line = s_v.line;
            *rva = cls_row_rva(s, &s_cls, (u32)s_v.line, true);
            t = cls_row_text(s, &s_cls, (u32)s_v.line, &len);
        }
    } else {
        const DcResult* r = shown_result();
        if (!r || !r->out || r->func >= r->an->func_count) return false;
        *func = r->an->funcs[r->func].start;
        if (s_v.line >= 0 && (u32)s_v.line + 1 < r->line_first.count) {
            *line = s_v.line;
            *rva = line_code(r, (u32)s_v.line);
            t = line_text(s, r, (u32)s_v.line, &len);
        }
    }
    if (t && cap) {
        if (len >= cap) len = cap - 1;
        memcpy(text, t, len);
        text[len] = 0;
    }
    return true;
}

static void draw_class_doc(Session* s, const ViewLangInfo* li) {
    const DcClassDoc* c = &s_cls;
    const Nav* nv = ui_nav();
    if (li->has_classes) {
        static const char* const scopes[2] = { "Class", "Method" };
        u32 sc = s_class_mode ? 0 : 1;
        if (theme_segmented("##dcscope", scopes, 2, &sc)) s_class_mode = (sc == 0);
        ImGui::SameLine();
    }
    if (li->has_decomp) {
        decomp_options_button();
        ImGui::SameLine();
    }
    if (c->mode == DCC_CLASS && s->prog.img.vm && c->target_id < s->prog.img.vm->type_count) {
        char tname[256];
        vm_type_display(s->prog.img.vm, c->target_id, tname, sizeof(tname));
        ImGui::TextDisabled("%s  (%u methods, %u fields)%s", tname, s->prog.img.vm->types[c->target_id].method_count,
                            s->prog.img.vm->types[c->target_id].field_count, session_is_preview(s) ? "  [preview]" : "");
    } else if (c->mode == DCC_PYTHON) {
        char name[256];
        ImGui::TextDisabled("%s  (Python bytecode — disassembly only)",
                            c->target_id < s->an->func_count ? db_func_name(&s->db, s->an, c->target_id, name, sizeof(name)) : "module");
    } else if (c->funcs.count) {
        const u32 fn = c->funcs.data[0];
        const DecompOut* o = decomp_pool_peek_out(s, fn);
        char name[256];
        if (o)
            ImGui::TextDisabled("%s  %.1f ms  %u insns, %u vars%s%s%s", db_func_name(&s->db, s->an, fn, name, sizeof(name)),
                                o->stats.ms_total, o->stats.insns, o->stats.vars, session_is_preview(s) ? "  [preview]" : "",
                                o->warn[0] ? "  " : "", o->warn);
        else
            ImGui::TextDisabled("%s  (decompiling...)", db_func_name(&s->db, s->an, fn, name, sizeof(name)));
    }

    ImGui::PushFont(ui_mono(), 0.0f);
    const f32 cw = ImGui::CalcTextSize("0").x, lh = floorf(ImGui::GetFontSize() * 1.25f + 0.5f);
    const i32 cur_line = nv ? cls_row_of_rva(s, c, nv->cursor) : -1;
    if (nv) {
        if (g_ui.focus == PANEL_DECOMP && !s_reveal) s_v.synced = nv->cursor;
        else if (nv->cursor != s_v.synced || s_reveal) {
            s_reveal = false;
            s_v.synced = nv->cursor;
            s_v.sel = {};
            if (cur_line >= 0) { s_v.line = cur_line; s_v.tok = -1; s_v.scroll = true; }
        }
    }
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0.0f, 0.0f));
    const bool child = ImGui::BeginChild("##c", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_HorizontalScrollbar);
    ImGui::PopStyleVar();
    if (child) {
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0.0f, 0.0f));
        const u32 lines = c->rows.count;
        const ImVec2 mouse = ImGui::GetIO().MousePos;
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
                cls_row_text(s, c, at.line, &len);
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
                const DcClassRow& row = c->rows.data[ln];
                const bool at_cursor = ln == s_v.line || ln == cur_line;
                const f32 w = ImGui::GetContentRegionAvail().x;
                if (at_cursor) dl->AddRectFilled(p, ImVec2(p.x + w, p.y + lh), g_syn.cursor_bg);
                if (sel_has_line(&s_v.sel, 0, (u32)ln)) {
                    u32 len;
                    cls_row_text(s, c, (u32)ln, &len);
                    sel_draw_line(dl, &s_v.sel, 0, (u32)ln, len, p.x, p.y, cw, lh);
                }
                f32 x = p.x;
                i32 hit = -1;
                DcTok hit_tk = {};
                char hit_str[64] = "";
                const CfDoc* cf = nullptr;
                u32 cfl = 0;
                if (row.kind == DCR_HEAD) { cf = &c->head; cfl = row.sub; }
                else if (row.kind == DCR_FOOT) { cf = &c->foot; cfl = row.sub; }
                else if (row.kind == DCR_SIG && row.idx < c->sigs.count) { cf = &c->sigs.data[row.idx]; cfl = row.sub; }
                if (cf && cfl < cf->lines.count) {
                    const CfLine& cln = cf->lines.data[cfl];
                    x += (f32)cln.indent * cw;
                    u32 k = 0;
                    for (u32 i = cln.first_tok; i < cln.first_tok + cln.tok_count && i < cf->toks.count; ++i, ++k) {
                        const DcTok& t = cf->toks.data[i];
                        if (t.kind == DTK_NEWLINE) break;
                        if (names_address(t)) decomp_pool_hint_rva(s, t.ref, DCPRIO_CLICKABLE);
                        const char* text = cf_tok_str(s, cf, t);
                        const f32 tw = (f32)strlen(text) * cw;
                        if (selectable(t) && mouse.y >= p.y && mouse.y < p.y + lh && mouse.x >= x && mouse.x < x + tw && hovered) {
                            hit = (i32)k; hit_tk = t; strncpy_s(hit_str, text, _TRUNCATE);
                        }
                        if (ln == s_v.line && (i32)k == s_v.tok) dl->AddRectFilled(ImVec2(x - 1, p.y), ImVec2(x + tw + 1, p.y + lh), g_syn.token_bg, 2.0f);
                        else if (cls_hl_match(t, text)) dl->AddRectFilled(ImVec2(x - 1, p.y), ImVec2(x + tw + 1, p.y + lh), g_syn.highlight_bg, 2.0f);
                        dl->AddText(ImVec2(x, p.y + 1), color_of(t.kind), text);
                        x += tw;
                    }
                } else if (row.kind == DCR_BODY) {
                    const DecompOut* o = decomp_pool_peek_out(s, c->funcs.data[row.idx]);
                    if (o && row.sub < o->lines.count) {
                        if (c->mode == DCC_CLASS) x += 4.0f * cw;
                        const DecompLine& dln = o->lines.data[row.sub];
                        u32 k = 0;
                        for (u32 i = dln.first_tok; i < dln.first_tok + dln.tok_count && i < o->toks.count; ++i, ++k) {
                            const DcTok& t = o->toks.data[i];
                            if (t.kind == DTK_NEWLINE) break;
                            if (names_address(t)) decomp_pool_hint_rva(s, t.ref, DCPRIO_CLICKABLE);
                            const char* text = decomp_ui_token_text(s, o, t);
                            const f32 tw = (f32)strlen(text) * cw;
                            if (selectable(t) && mouse.y >= p.y && mouse.y < p.y + lh && mouse.x >= x && mouse.x < x + tw && hovered) {
                                hit = (i32)k; hit_tk = t; strncpy_s(hit_str, text, _TRUNCATE);
                            }
                            if (ln == s_v.line && (i32)k == s_v.tok) dl->AddRectFilled(ImVec2(x - 1, p.y), ImVec2(x + tw + 1, p.y + lh), g_syn.token_bg, 2.0f);
                            else if (cls_hl_match(t, text)) dl->AddRectFilled(ImVec2(x - 1, p.y), ImVec2(x + tw + 1, p.y + lh), g_syn.highlight_bg, 2.0f);
                            dl->AddText(ImVec2(x, p.y + 1), color_of(t.kind), text);
                            x += tw;
                        }
                    }
                } else if (row.kind == DCR_PENDING) {
                    const char* msg = row.sub ? (c->mode == DCC_CLASS ? "    { /* decompilation failed */ }" : "{ /* decompilation failed */ }")
                                              : (c->mode == DCC_CLASS ? "    { /* decompiling... */ }" : "{ /* decompiling... */ }");
                    dl->AddText(ImVec2(x, p.y + 1), g_syn.comment, msg);
                    x += (f32)strlen(msg) * cw;
                }
                if (const char* cmt = cls_row_comment(s, c, (u32)ln)) {
                    snprintf(buf, sizeof(buf), "  // %s", cmt);
                    dl->AddText(ImVec2(x, p.y + 1), g_syn.comment, buf);
                    x += (f32)strlen(buf) * cw;
                }
                ImGui::Dummy(ImVec2(x - p.x + cw, lh));
                if (s_v.scroll && ln == s_v.line) { ImGui::SetScrollHereY(0.3f); s_v.scroll = false; }
                const bool line_hovered = hovered && mouse.y >= p.y && mouse.y < p.y + lh;
                if (line_hovered && ((pressed && !extend) || rclicked)) {
                    s_v.line = ln;
                    s_v.tok = hit;
                    if (hit >= 0) set_highlight(nullptr, hit_tk, hit_str);
                    const Rva code = cls_row_rva(s, c, (u32)ln, false);
                    if (code != RVA_NONE) { ui_select(code); s_v.synced = code; }
                }
                if (hit >= 0 && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && names_address(hit_tk))
                    ui_navigate(hit_tk.ref);
                if (hit >= 0 && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal) && names_address(hit_tk))
                    listing_preview_tooltip(hit_tk.ref);
            }
        }
        s_v.scroll = false;
        ImGui::PopStyleVar();
        if (rclicked) ImGui::OpenPopup("##decomp_menu");
        if (ImGui::BeginPopup("##decomp_menu")) {
            char keys[64];
            if (ImGui::MenuItem("Copy", cmd_keys(CMD_COPY, keys, sizeof(keys)))) decomp_ui_command(CMD_COPY);
            if (ImGui::MenuItem(c->mode == DCC_CLASS ? "Select class" : "Select function", cmd_keys(CMD_SELECT_FUNC, keys, sizeof(keys))))
                decomp_ui_command(CMD_SELECT_FUNC);
            ImGui::EndPopup();
        }
    }
    ImGui::EndChild();
    ImGui::PopFont();
}

static bool cls_ui_command(Session* s, u8 cmd) {
    const DcClassDoc* c = &s_cls;
    const i32 lines = (i32)c->rows.count;
    if (lines <= 0) return false;
    auto move_line = [&](i32 to) {
        s_v.line = to < 0 ? 0 : to >= lines ? lines - 1 : to;
        s_v.tok = -1;
        s_v.sel = {};
        s_v.scroll = true;
        const Rva code = cls_row_rva(s, c, (u32)s_v.line, false);
        if (code != RVA_NONE) { ui_select(code); s_v.synced = code; }
    };
    switch (cmd) {
        case CMD_UP: move_line(s_v.line - 1); return true;
        case CMD_DOWN: move_line(s_v.line + 1); return true;
        case CMD_PAGE_UP: move_line(s_v.line - 20); return true;
        case CMD_PAGE_DOWN: move_line(s_v.line + 20); return true;
        case CMD_HOME: case CMD_FIRST: move_line(0); return true;
        case CMD_END: case CMD_LAST: move_line(lines - 1); return true;
        case CMD_LEFT: case CMD_RIGHT: {
            if (s_v.line < 0) move_line(0);
            const i32 dir = cmd == CMD_RIGHT ? 1 : -1;
            const DcClassRow& r = c->rows.data[s_v.line];
            const CfDoc* cf = nullptr;
            u32 cfl = 0;
            if (r.kind == DCR_HEAD) { cf = &c->head; cfl = r.sub; }
            else if (r.kind == DCR_FOOT) { cf = &c->foot; cfl = r.sub; }
            else if (r.kind == DCR_SIG && r.idx < c->sigs.count) { cf = &c->sigs.data[r.idx]; cfl = r.sub; }
            if (cf && cfl < cf->lines.count) {
                const CfLine& ln = cf->lines.data[cfl];
                for (i32 k = s_v.tok + dir; k >= 0 && k < (i32)ln.tok_count; k += dir) {
                    const DcTok& t = cf->toks.data[ln.first_tok + k];
                    if (!selectable(t)) continue;
                    s_v.tok = k;
                    set_highlight(nullptr, t, cf_tok_str(s, cf, t));
                    break;
                }
            } else if (r.kind == DCR_BODY) {
                const DecompOut* o = decomp_pool_peek_out(s, c->funcs.data[r.idx]);
                if (o && r.sub < o->lines.count) {
                    const DecompLine& ln = o->lines.data[r.sub];
                    for (i32 k = s_v.tok + dir; k >= 0 && k < (i32)ln.tok_count; k += dir) {
                        const DcTok& t = o->toks.data[ln.first_tok + k];
                        if (!selectable(t)) continue;
                        s_v.tok = k;
                        set_highlight(nullptr, t, decomp_ui_token_text(s, o, t));
                        break;
                    }
                }
            }
            return true;
        }
        case CMD_FOLLOW: {
            const DecompOut* o = nullptr;
            const CfDoc* cf = nullptr;
            const DcTok* t = cls_cursor_tok(s, c, &o, &cf, nullptr);
            if (t && names_address(*t)) ui_navigate(t->ref);
            return true;
        }
        case CMD_RENAME: {
            const DecompOut* o = nullptr;
            const CfDoc* cf = nullptr;
            u32 fn = NONE;
            const DcTok* t = cls_cursor_tok(s, c, &o, &cf, &fn);
            if (t && (t->kind == DTK_FUNC || t->kind == DTK_GLOBAL) && t->ref != NONE) edit_ui_open_popup(EP_RENAME, t->ref);
            else if (t && (t->kind == DTK_VAR || t->kind == DTK_PARAM) && o && fn != NONE) {
                const char* text = cf ? cf_tok_str(s, cf, *t) : decomp_ui_token_text(s, o, *t);
                const char* key = var_key_out(o, t->ref);
                if (!key) { ui_status("This variable has no key (temporary): it can't be renamed."); return true; }
                edit_ui_open_popup(EP_VAR, s->an->funcs[fn].start, text, key);
            } else {
                const Rva r = s_v.line >= 0 ? cls_row_rva(s, c, (u32)s_v.line, false) : RVA_NONE;
                if (r != RVA_NONE) edit_ui_open_popup(EP_RENAME, r);
            }
            return true;
        }
        case CMD_COMMENT: case CMD_COMMENT_PRE: {
            const Rva r = s_v.line >= 0 ? cls_row_rva(s, c, (u32)s_v.line, false) : RVA_NONE;
            if (r != RVA_NONE) edit_ui_open_popup(EP_COMMENT_DECOMP, r);
            return true;
        }
        case CMD_INLINE_CALL: case CMD_INLINE_FUNC: {
            const DecompOut* o = nullptr;
            const CfDoc* cf = nullptr;
            return decomp_inline_token(s, cls_cursor_tok(s, c, &o, &cf, nullptr), cmd == CMD_INLINE_FUNC);
        }
        case CMD_COPY: {
            u32 len;
            if (!sel_empty(&s_v.sel)) {
                SelPos first, last;
                sel_ends(&s_v.sel, &first, &last);
                Vec<char> out = {};
                for (u32 l = first.line; l <= last.line && (i32)l < lines; ++l) {
                    const char* text = cls_row_text(s, c, l, &len);
                    if (!sel_append(&s_v.sel, 0, l, text, len, &out)) break;
                }
                sel_copy(&out);
            } else if (s_v.line >= 0) {
                ui_copy_text(cls_row_text(s, c, (u32)s_v.line, &len));
            }
            return true;
        }
        case CMD_SELECT_FUNC:
            s_v.sel = { { 0, 0, 0 }, { 0, (u32)lines - 1, NONE }, true, false, 0, 0 };
            return true;
        default: return false;
    }
}

// ---- panels ----

void decomp_view_draw() {
    if (!ui_begin_panel(PANEL_DECOMP)) return;
    Session* s;
    const u32 f = current_func(&s);
    if (!s || !s->an) { ui_waiting_text(); ImGui::End(); return; }
    const ViewLangInfo* li = view_lang_info(view_lang_program(&s->prog));
    const Nav* nv = ui_nav();

    // Disassembly-only format (Python): show code-object summary instead of failing decompilation.
    if (!li->has_decomp) {
        const u32 pyf = f != NONE ? f : (s->an->func_count ? 0 : NONE);
        if (pyf != NONE && cls_sync(s, DCC_PYTHON, pyf, pyf)) draw_class_doc(s, li);
        else ImGui::TextDisabled("%s is disassembly-only.", li->disasm_name);
        ImGui::End();
        return;
    }

    // Class-structured languages (Java, Dalvik, .NET C#): Class view (default) or Method view with language-native signature.
    if (li->has_classes) {
        u32 tid = nv ? cf_type_of_rva(s->an, nv->cursor) : VM_NONE;
        if (tid == VM_NONE && f != NONE && s->prog.img.vm) {
            const u32 mid = vm_method_at(s->prog.img.vm, s->an->funcs[f].start);
            if (mid != VM_NONE) tid = s->prog.img.vm->methods[mid].type;
        }
        if (s_class_mode && tid != VM_NONE && !cf_skip_type(s->an, tid) && cls_sync(s, DCC_CLASS, tid, f)) {
            draw_class_doc(s, li);
            ImGui::End();
            return;
        }
        if (!s_class_mode && f != NONE && view_lang_info(view_lang_func(s->an, f))->has_classes && cls_sync(s, DCC_METHOD, f, f)) {
            draw_class_doc(s, li);
            ImGui::End();
            return;
        }
    }

    // WebAssembly exported functions: show "// export ..." prefix above the decompiled C.
    if (li->has_module_header && f != NONE) {
        bool has_pfx = (s_cls.an == s->an && s_cls.mode == DCC_WASM && s_cls.target_id == f);
        if (!has_pfx) {
            static CfDoc s_wasm_probe;
            cf_doc_reset(&s_wasm_probe);
            has_pfx = cf_wasm_func_prefix(s->an, f, &s_wasm_probe) && s_wasm_probe.lines.count > 0;
        }
        if (has_pfx && cls_sync(s, DCC_WASM, f, f)) {
            draw_class_doc(s, li);
            ImGui::End();
            return;
        }
    }

    // Native C (and unexported Wasm / mixed-mode native functions): standard single-function view.
    if (s_cls.mode != DCC_NONE) cls_doc_clear(&s_cls);
    if (f == NONE) { ImGui::TextDisabled("The cursor is not in a function."); ImGui::End(); return; }
    const DcResult* r = result_for(s, f, false);
    if (!r) { ImGui::TextDisabled("Decompiling..."); ImGui::End(); return; }
    const bool changed = s_v.shown != r || s_v.shown_an != r->an || s_v.shown_func != r->func ||
                         s_v.shown_out != r->out || s_v.shown_key != r->types_version;
    if (changed) {       // a new result: keep the cursor line when it is the same function (an edit redid it)
        if (s_v.shown_an != r->an || s_v.shown_func != r->func) { s_v.line = -1; s_v.tok = -1; }
        const i32 lines = (i32)r->line_first.count - 1;
        if (s_v.line >= lines) s_v.line = lines - 1;
        s_v.tok = -1;
        s_v.sel = {};
        s_v.shown = r;
        s_v.shown_out = r->out;
        s_v.shown_key = r->types_version;
        s_v.shown_an = r->an;
        s_v.shown_func = r->func;
    }
    if (!r->ok || !r->out) { ImGui::TextColored(g_pal.error, "Decompilation failed for this function."); ImGui::End(); return; }
    char name[256];
    decomp_options_button();
    ImGui::SameLine();
    if (theme_tool_button("Edit function")) crecompile_ui_open(f);
    ImGui::SameLine();
    ImGui::TextDisabled("%s  %.1f ms  %u insns, %u vars%s%s%s%s", db_func_name(&s->db, s->an, f, name, sizeof(name)), r->out->stats.ms_total,
                        r->out->stats.insns, r->out->stats.vars, r->out->stats.inlined ? ", calls inlined" : "",
                        session_is_preview(s) ? "  [preview]" : "", r->out->warn[0] ? "  " : "", r->out->warn);
    ImGui::PushFont(ui_mono(), 0.0f);
    const f32 cw = ImGui::CalcTextSize("0").x, lh = floorf(ImGui::GetFontSize() * 1.25f + 0.5f);
    // The statement at the listing's cursor: marked, and scrolled to when the listing moved (not while the
    // decompiler itself drives the cursor).
    const i32 cur_line = line_of_rva(r, nv->cursor);
    if (g_ui.focus == PANEL_DECOMP && !s_reveal) s_v.synced = nv->cursor;
    else if (nv->cursor != s_v.synced || s_reveal) {
        s_reveal = false;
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
                    at_cursor = r->out->toks.data[i].kind == DTK_LABEL && r->out->toks.data[i].ref == nv->cursor;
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
                    const DcTok& t = r->out->toks.data[i];
                    if (t.kind == DTK_NEWLINE) break;
                    if (names_address(t)) decomp_pool_hint_rva(s, t.ref, DCPRIO_CLICKABLE);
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
                        const DcTok& t = r->out->toks.data[a + hit];
                        set_highlight(r, t, tok_text(s, r, t, buf, sizeof(buf)));
                    }
                    const Rva code = line_code(r, (u32)ln);
                    if (code != RVA_NONE) { ui_select(code); s_v.synced = code; }     // sync the listing
                }
                if (hit >= 0 && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) {
                    const DcTok& t = r->out->toks.data[a + hit];
                    if (names_address(t)) ui_navigate(t.ref);
                }
                if (hit >= 0 && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
                    const DcTok& t = r->out->toks.data[a + hit];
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
            ImGui::Separator();
            if (ImGui::MenuItem("Edit function...", cmd_keys(CMD_EDIT_FUNC, keys, sizeof(keys)))) crecompile_ui_open(f);
            ImGui::EndPopup();
        }
    }
    ImGui::EndChild();
    ImGui::PopFont();
    ImGui::End();
}

bool decomp_ui_command(u8 cmd) {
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
    if (s && s->an && s_cls.an == s->an && s_cls.mode != DCC_NONE && s_cls.rows.count)
        return cls_ui_command(s, cmd);
    const DcResult* r = shown_result();
    if (!r || !r->ok || !r->out || !s || s->an != r->an) return false;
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
                const DcTok& t = r->out->toks.data[r->line_first.data[s_v.line] + k];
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
    const ViewLangInfo* li = view_lang_info(view_lang_program(&s->prog));
    if (!li->has_decomp) {
        ImGui::TextDisabled("IL is not available for %s (disassembly only).", li->disasm_name);
        ImGui::End();
        return;
    }
    if (f == NONE) { ImGui::TextDisabled("The cursor is not in a function."); ImGui::End(); return; }
    const DcResult* r = result_for(s, f, true);
    if (!r) { ImGui::TextDisabled("Decompiling..."); ImGui::End(); return; }
    if (!r->ok || !r->out) { ImGui::TextColored(g_pal.error, "Decompilation failed for this function."); ImGui::End(); return; }
    static const char* const levels[3] = { "Lifted", "SSA + optimized", "Final" };
    u32 level = s_v.il_level;
    if (theme_segmented("##il_level", levels, 3, &level)) s_v.il_level = (u8)level;
    const Vec<char>& il = r->out->il[s_v.il_level];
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

// ---- shared helpers for C listing & decompile pool --------------------------------------------------------

u32 decomp_ui_key(const Session* s) { return stackvar_key(&s->db); }

const char* decomp_ui_token_text(const Session* s, const DecompOut* o, const DcTok& t) {
    if (s && names_address(t))
        if (const char* n = db_user_name(&s->db, t.ref)) return n;
    return decomp_tok_text(o, &t);
}

u32 decomp_ui_token_color(u8 kind) { return color_of(kind); }
bool decomp_ui_token_names_address(const DcTok& t) { return names_address(t); }

// ---- full C function text (C function editor) --------------------------------------------------------------

static bool sync_table(void* db, Rva target, u32 off, char* name, u32 cap) {
    return db_decomp_table(db, target, off, name, cap) || lib_table_member(s_vars_prog, target, off, name, cap);
}

static const char* sync_var_name(void* user, Rva func, const char* key) {
    return db_var_name((const Database*)user, func, key);
}

static u32 sync_vars(void* user, Rva func, DebugVar* out, u32 cap) {
    u32 n = s_vars_prog ? program_debug_vars(s_vars_prog, func, out, cap) : 0;
    if (n > cap) n = cap;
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
    return n;
}

static bool append_decomp_out(const Session* s, u32 func, const DecompOut* o, Vec<char>* out) {
    if (!o) return false;
    const Rva func_start = s->an->funcs[func].start;
    Vec<Rva> seen_cmt = {};
    u32 pos = 0, ln = 0;
    while (pos < o->toks.count) {
        u32 end = pos;
        while (end < o->toks.count && o->toks.data[end].kind != DTK_NEWLINE) ++end;
        Rva code = ln < o->lines.count ? o->lines.data[ln].lo : RVA_NONE;
        for (u32 i = pos; i < end; ++i) {
            const DcTok& t = o->toks.data[i];
            if (code == RVA_NONE && t.kind == DTK_LABEL && t.ref != NONE) code = t.ref;
            const char* text = decomp_ui_token_text(s, o, t);
            buf_append(out, text, (u32)strlen(text));
        }
        const Rva cmt_rva = code != RVA_NONE ? code : func_start;
        bool first_cmt = true;
        for (u32 i = 0; i < seen_cmt.count; ++i)
            if (seen_cmt.data[i] == cmt_rva) { first_cmt = false; break; }
        if (first_cmt) {
            vec_push(&seen_cmt, cmt_rva);
            if (const char* c = db_comment_at(&s->db, cmt_rva, CMT_DECOMP)) {
                buf_append(out, "  // ", 5);
                buf_append(out, c, (u32)strlen(c));
            }
        }
        if (!vec_push(out, '\n')) { vec_free(&seen_cmt); return false; }
        pos = end < o->toks.count ? end + 1 : end;
        ++ln;
    }
    vec_free(&seen_cmt);
    if (!vec_push(out, '\0')) return false;
    --out->count;
    return true;
}

bool decomp_ui_function_text(Session* s, u32 func, Vec<char>* out) {
    if (!out) return false;
    out->count = 0;
    if (!s || !s->an || func >= s->an->func_count) return false;
    const u32 tv = stackvar_key(&s->db);
    u32 out_key = 0;
    const DecompOut* cached = decomp_pool_get_out(s, func, &out_key, nullptr, nullptr);
    if (cached && out_key == tv) return append_decomp_out(s, func, cached, out);

    // Synchronous fallback on the UI thread (ui_db_lock is already held, so use direct non-locking db callbacks).
    DecompOptions opt = {};
    unpack_opts(pack_opts(), &opt);
    opt.stamp = tv;
    opt.frozen = true;
    Database* db = &s->db;
    const bool has_stackvars = db->tables[UT_STACKVAR].count != 0;
    const bool has_varnames = db->tables[UT_VARNAME].count != 0;
    const bool has_equates = db->tables[UT_EQUATE].count != 0;
    const bool has_inlines = db->tables[UT_INLINE].count != 0;
    const bool has_xtable = db->xtable != nullptr;
    const bool has_fields = (s->an->prog && (s->an->prog->il2 != nullptr || s->an->prog->nao != nullptr ||
                                             s->an->prog->gvm != nullptr || s->an->prog->pdb != nullptr ||
                                             s->an->prog->dwarf != nullptr)) ||
                            db->tables[UT_TYPE].count != 0 || db->tables[UT_PROTO].count != 0 ||
                            db->tables[UT_DATATYPE].count != 0;
    opt.proto = db_decomp_proto;
    opt.vars = has_stackvars ? sync_vars : nullptr;
    opt.var_name = has_varnames ? sync_var_name : nullptr;
    opt.const_name = has_equates ? db_decomp_const_name : nullptr;
    opt.const_user = has_equates ? db : nullptr;
    opt.inline_choice = has_inlines ? db_decomp_inline : nullptr;
    opt.field = has_fields ? db_decomp_field : nullptr;
    opt.data_type = has_fields ? db_decomp_data_type : nullptr;
    opt.table = has_xtable ? sync_table : worker_table_local;
    opt.user = db;
    s_vars_prog = s->an->prog;
    Decompiler dc;
    if (!decomp_init(&dc, s->an, &opt)) return false;
    DecompOut dout = {};
    const bool ok = decomp_function(&dc, func, 0, &dout) && append_decomp_out(s, func, &dout, out);
    decomp_out_free(&dout);
    decomp_free(&dc);
    return ok;
}
