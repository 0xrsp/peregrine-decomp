// Decompiler commands: `decompile` (C, or one IL level with --il) and `il`. Names come from the database (user
// renames), import prototypes from the bundled type libraries of the image's ABI.
#include "api/api.h"
#include "api/m11.h"
#include "db/db_types.h"
#include "db/lib_tables.h"
#include "decomp/decomp.h"
#include "types/types.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct TypeLibCache {
    TypeLibSet set;
    bool open;
};

struct DecompEnv {
    CmdCtx* ctx;
    const TypeLibSet* libs;
};
}  // namespace

static SRWLOCK s_typelib_lock = SRWLOCK_INIT;
static TypeLibCache s_typelibs[ABI_UEFI_ARM32 + 1];  // per Abi, opened on first use and kept for the process

static const TypeLibSet* typelibs_for(Abi abi) {
    if ((u32)abi >= ARRAY_COUNT(s_typelibs)) return nullptr;
    AcquireSRWLockExclusive(&s_typelib_lock);
    if (!s_typelibs[abi].open) {
        typelibs_open(&s_typelibs[abi].set, abi);
        s_typelibs[abi].open = true;
    }
    ReleaseSRWLockExclusive(&s_typelib_lock);
    return s_typelibs[abi].set.count ? &s_typelibs[abi].set : nullptr;
}

// Declared calling convention (types/) -> ABI row (arch/abi.h).
static u8 abi_cc_of(u8 cc, Arch arch, Abi abi) {
    const bool x64 = arch_is_64(arch);
    switch (cc) {
        case CC_CDECL: return x64 ? (u8)abi_default_cc(abi, arch) : ACC_CDECL;
        case CC_STDCALL: return x64 ? (u8)abi_default_cc(abi, arch) : ACC_STDCALL;
        case CC_FASTCALL: return x64 ? (u8)abi_default_cc(abi, arch) : ACC_FASTCALL;
        case CC_THISCALL: return x64 ? (u8)abi_default_cc(abi, arch) : ACC_THISCALL;
        case CC_VECTORCALL: return x64 ? ACC_VECTORCALL64 : ACC_VECTORCALL32;
        case CC_WIN64: return ACC_WIN64;
        case CC_SYSV: return x64 ? ACC_SYSV64 : ACC_SYSV32;
        default: return ACC_DEFAULT;
    }
}

static bool proto_from_typelib(void* user, Rva target, const char* name, DecompProto* out) {
    (void)target;
    const DecompEnv* e = (const DecompEnv*)user;
    if (!name || !e->libs) return false;
    const TypeTable* lib = nullptr;
    const u32 di = typelibs_find_proto(e->libs, name, &lib);
    if (!di || !lib) return false;
    const u32 ft = types_resolve(lib, lib->decls.data[di].type);
    const Type& t = lib->types.data[ft];
    if (t.kind != TK_FUNC) return false;
    const Image& img = e->ctx->prog->img;
    const u32 ptr = image_ptr_size(&img);
    out->cc = abi_cc_of(types_effective_cc(lib, ft), img.arch, img.abi);
    out->nargs = (u8)(t.count < 16 ? t.count : 16);
    for (u32 i = 0; i < out->nargs; ++i) {
        const Param& p = lib->params.data[t.first + i];
        const u32 pt = types_resolve(lib, p.type);
        const bool fl = lib->types.data[pt].kind == TK_FLOAT;
        const u32 size = type_size(lib, pt);
        out->arg_kind[i] = fl ? ARGK_FLOAT : ARGK_INT;
        out->arg_size[i] = (u8)(size && size <= 8 ? size : ptr);    // aggregates larger than 8 go by reference
        out->arg_names[i] = p.name ? lib->pool.data + p.name : nullptr;
        types_print(lib, p.type, nullptr, out->arg_type[i], sizeof(out->arg_type[i]));
    }
    types_print(lib, t.base, nullptr, out->ret_type, sizeof(out->ret_type));
    const u32 rt = types_resolve(lib, t.base);
    const u8 rk = lib->types.data[rt].kind;
    out->ret = rk == TK_VOID || !rt ? RET_VOID : rk == TK_FLOAT ? (arch_is_64(img.arch) || arch_is_arm(img.arch) ? RET_FLOAT : RET_X87) : RET_INT;
    const u32 rs = type_size(lib, rt);
    out->ret_size = (u8)(rs && rs <= 8 ? rs : 0);
    out->noreturn = (t.flags & TF_NORETURN) != 0;
    out->variadic = (t.flags & TF_VARARGS) != 0;
    return true;
}

// Database prototypes first (user prototypes, then the type libraries: db_decomp_proto); the type library adds the
// C type text of the arguments for variable declarations.
static bool proto_from_db(void* user, Rva target, const char* name, DecompProto* out) {
    const DecompEnv* e = (const DecompEnv*)user;
    if (e->ctx->db && db_decomp_proto(e->ctx->db, target, name, out)) {
        DecompProto t;
        memset(&t, 0, sizeof(t));
        if (proto_from_typelib(user, target, name, &t) && t.nargs == out->nargs) {
            memcpy(out->arg_type, t.arg_type, sizeof(out->arg_type));
            memcpy(out->ret_type, t.ret_type, sizeof(out->ret_type));
        }
        return true;
    }
    return proto_from_typelib(user, target, name, out);
}

static const char* name_from_db(void* user, Rva rva, bool func, char* buf, u32 cap) {
    const DecompEnv* e = (const DecompEnv*)user;
    const Analysis* a = e->ctx->an;
    if (func) {
        const u32 f = an_func_at(a, rva);
        if (f != NONE) return db_func_name(e->ctx->db, a, f, buf, cap);
    }
    return db_name_at(e->ctx->db, a, rva, buf, cap);
}

static int il_level(const char* s) {
    if (!s) return -1;
    if (!strcmp(s, "lifted")) return 0;
    if (!strcmp(s, "ssa")) return 1;
    if (!strcmp(s, "final")) return 2;
    return -2;
}

static const char* const IL_NAMES[3] = { "lifted", "ssa", "final" };

// Interprocedural type cache for the current analysis generation and database state (rebuilt when either changes).
// Decompile commands run one at a time per process, so one cache is enough. The analysis is recognized by its
// address: ctx_close / ctx_reanalyze drop the cache before freeing it (decomp_cmd_forget), since the next context's
// analysis often lives at the same address with the same function count.
static DecompTypeCache* s_types;
static const Analysis* s_types_an;
static u32 s_types_funcs, s_types_db_version;

void* decomp_cmd_detach(const Analysis* a) {
    if (!s_types || s_types_an != a) return nullptr;
    DecompTypeCache* t = s_types;
    s_types = nullptr;
    s_types_an = nullptr;
    return t;
}

void decomp_cmd_free_detached(void* detached) {
    if (detached) decomp_types_free((DecompTypeCache*)detached);
}

void decomp_cmd_forget(const Analysis* a) {
    decomp_cmd_free_detached(decomp_cmd_detach(a));
}

static DecompTypeCache* types_cache(CmdCtx* ctx) {
    const u32 dbv = ctx->db ? ctx->db->version : 0;
    if (!s_types || s_types_an != ctx->an || s_types_funcs != ctx->an->func_count || s_types_db_version != dbv) {
        decomp_types_free(s_types);
        s_types = decomp_types_new(ctx->an);
        s_types_an = ctx->an;
        s_types_funcs = ctx->an->func_count;
        s_types_db_version = dbv;
    }
    return s_types;
}

static const char* var_name_from_db(void* user, Rva func, const char* key) {
    const DecompEnv* e = (const DecompEnv*)user;
    return e->ctx->db ? db_var_name(e->ctx->db, func, key) : nullptr;
}

static bool field_from_db(void* user, const char* ptr_type, u32 off, u32 size, char* path, u32 cap,
                          char* ftype, u32 ftype_cap) {
    const DecompEnv* e = (const DecompEnv*)user;
    return db_decomp_field(e->ctx->db, ptr_type, off, size, path, cap, ftype, ftype_cap);
}

static bool data_type_from_db(void* user, Rva rva, char* type_buf, u32 cap) {
    const DecompEnv* e = (const DecompEnv*)user;
    return db_decomp_data_type(e->ctx->db, rva, type_buf, cap);
}

static bool table_from_db(void* user, Rva target, u32 off, char* name, u32 cap) {
    const CmdCtx* ctx = ((const DecompEnv*)user)->ctx;
    return db_decomp_table(ctx->db, target, off, name, cap) || lib_table_member(ctx->prog, target, off, name, cap);
}

static u8 inline_from_db(void* user, Rva at, bool func) {
    const DecompEnv* e = (const DecompEnv*)user;
    return db_decomp_inline(e->ctx->db, at, func);
}

// The decompiler options every command shares (database callbacks), then the output options of `args` when given.
static bool decomp_options(CmdCtx* ctx, DecompEnv* env, const CmdArgs* args, DecompOptions* opt, CmdOut* o) {
    memset(opt, 0, sizeof(*opt));
    opt->proto = proto_from_db;
    opt->name = name_from_db;
    opt->var_name = var_name_from_db;
    opt->types = types_cache(ctx);
    opt->const_name = db_decomp_const_name;
    opt->const_user = ctx->db;
    opt->inline_choice = inline_from_db;
    opt->field = field_from_db;
    opt->data_type = data_type_from_db;
    opt->table = table_from_db;
    opt->stamp = ctx->db ? ctx->db->version : 0;
    opt->frozen = true;                 // commands run one at a time: the database stays as it is while `opt` is used
    opt->user = env;
    if (!args) return true;
    if (const char* s = arg_str(args, "decls"))
        if (!decomp_parse_decls(s, &opt->decls)) return out_error(o, "--decls must be top or scope");
    if (const char* s = arg_str(args, "inline"))
        if (!decomp_parse_inline(s, &opt->inline_mode)) return out_error(o, "--inline must be none, auto or small");
    if (const char* s = arg_str(args, "fold")) {
        u32 on;
        if (!decomp_parse_fold(s, &on))
            return out_error(o, "--fold: unknown pass in '%s' (temps const compound for ternary elseif guard dead index char goto bool names runtime, all, none)", s);
        opt->fold_off = DFO_ALL & ~on;
    }
    if (arg_bool(args, "no_fold")) opt->fold_off = DFO_ALL;
    return true;
}

bool api_decomp_init(CmdCtx* ctx, Decompiler* d) {
    static DecompEnv env;               // the options point at it while `d` lives (commands run one at a time)
    env = { ctx, typelibs_for(ctx->prog->img.abi) };
    DecompOptions opt;
    decomp_options(ctx, &env, nullptr, &opt, nullptr);
    return decomp_init(d, ctx->an, &opt);
}

// A call (or a tail jump) from `rva` to a function.
static bool call_site(const Analysis* a, Rva rva) {
    u32 first;
    const u32 n = an_xrefs_from(a, rva, &first);
    for (u32 i = 0; i < n; ++i) {
        const Xref& x = a->xrefs[a->xrefs_by_from[first + i]];
        if ((x.kind == XREF_CALL || x.kind == XREF_JUMP) && an_func_at(a, x.to) != NONE) return true;
    }
    return false;
}

// Decompiles the function containing `address`; level -1 = C, else that IL level.
static bool run_decompile(CmdCtx* ctx, const CmdArgs* args, CmdOut* o, int level) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const Analysis* a = ctx->an;
    const u32 fi = an_func_containing(a, rva);
    if (fi == NONE) return out_error(o, "no function at %016llX", (unsigned long long)ctx_va(ctx, rva));
    DecompEnv env = { ctx, typelibs_for(ctx->prog->img.abi) };
    DecompOptions opt;
    if (!decomp_options(ctx, &env, args, &opt, o)) return false;
    Decompiler d;
    if (!decomp_init(&d, a, &opt)) return out_error(o, "out of memory");
    DecompOut dout = {};
    const u32 flags = level < 0 ? 0 : (DF_NO_C | (1u << level));
    const bool ok = decomp_function(&d, fi, flags, &dout);
    if (!ok) {
        char why[256];
        snprintf(why, sizeof(why), "%s", dout.warn);        // bytecode front ends say why (unsupported instruction ...)
        decomp_out_free(&dout);
        decomp_free(&d);
        return why[0] ? out_error(o, "decompilation failed: %s", why) : out_error(o, "decompilation failed");
    }
    char nb[256];
    const Func& fn = a->funcs[fi];
    out_json_str(o, "function", db_func_name(ctx->db, a, fi, nb, sizeof(nb)));
    if (o->json) out_hex(o, "address", ctx_va(ctx, fn.start));
    Vec<char> text = {};
    if (level < 0) {
        static const char* const rets[] = { "unknown", "void", "int", "float", "x87" };
        out_json_u64(o, "params", dout.nparams);
        out_json_str(o, "returns", rets[dout.ret < 5 ? dout.ret : 0]);
        if (dout.stats.inlined) out_json_u64(o, "inlined", dout.stats.inlined);
        decomp_join(&dout, &text);
        out_str(o, "code", text.data ? text.data : "");
        // struct proposals (also printed above the function in the code)
        if (dout.structs.count) out_json_str(o, "structs", dout.structs.data);
        // line -> instruction range map (1-based lines of `code`; lines without code are left out)
        if (o->json) {
            out_list_begin(o, "lines");
            for (u32 i = 0; i < dout.lines.count; ++i) {
                const DecompLine& ln = dout.lines.data[i];
                if (ln.lo == RVA_NONE) continue;
                out_obj_begin(o, nullptr);
                out_json_u64(o, "line", i + 1);
                out_hex(o, "lo", ctx_va(ctx, ln.lo));
                out_hex(o, "hi", ctx_va(ctx, ln.hi));
                out_obj_end(o);
            }
            out_list_end(o);
        }
    } else {
        out_json_str(o, "level", IL_NAMES[level]);
        const Vec<char>& il = dout.il[level];
        out_str(o, "il", il.count ? il.data : "");
    }
    if (dout.indirect.count) {
        out_list_begin(o, "indirect");
        for (u32 i = 0; i < dout.indirect.count; ++i) {
            const DecompIndirect& r = dout.indirect.data[i];
            out_obj_begin(o, nullptr);
            out_text(o, "// %s at ", r.is_call ? "indirect call" : "indirect jump");
            out_hex(o, "site", ctx_va(ctx, r.site));
            out_text(o, ":");
            out_list_begin(o, "targets");
            for (u32 k = 0; k < r.count; ++k) {
                out_text(o, " ");
                out_hex(o, nullptr, ctx_va(ctx, dout.targets.data[r.first + k]));
            }
            out_list_end(o);
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
    }
    if (dout.warn[0]) {
        out_text(o, "// warnings: ");
        out_str(o, "warnings", dout.warn);
        out_text(o, "\n");
    }
    vec_free(&text);
    decomp_out_free(&dout);
    decomp_free(&d);
    return true;
}

static const ArgDesc s_decompile_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function address or name (any address inside the function)" },
    { "il", ARG_STRING, 0, "Print this IL level instead of C: lifted, ssa or final" },
    { "decls", ARG_STRING, 0, "Variable declarations: scope (where used, default) or top (all at the top)" },
    { "inline", ARG_STRING, 0, "Inline callees: auto (thunks / wrappers / getters, default), none, small (small callees too)" },
    { "fold", ARG_STRING, 0, "Readability passes to run (comma list, default all): temps const compound for ternary elseif "
                             "guard dead index char goto bool names runtime" },
    { "no_fold", ARG_BOOL, 0, "No readability passes (structured output as built)" },
    { "project", ARG_BOOL, 0, "With names from the other programs of the project (implicit: the libraries next to the binary)" },
};

static bool cmd_decompile(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    if (arg_bool(args, "project") && !ctx_workspace(ctx, true)) return out_error(o, "no project for %s", ctx->prog->path);
    const int level = il_level(arg_str(args, "il"));
    if (level == -2) return out_error(o, "--il must be lifted, ssa or final");
    return run_decompile(ctx, args, o, level);
}

static const CmdDesc s_decompile = { "decompile", "decompile",
                                     "Decompile a function to C (structured, readability passes, declarations where used, "
                                     "trivial callees inlined), or one IL level", CG_CODE,
                                     CMD_ARGS(s_decompile_args), CMD_SLOW, cmd_decompile };
CMD_REGISTER(s_decompile);

static const ArgDesc s_il_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function address or name (any address inside the function)" },
    { "level", ARG_STRING, 0, "lifted (pre-SSA), ssa (SSA + data-flow passes, default) or final (variables, statements)" },
};

static bool cmd_il(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const int level = il_level(arg_str(args, "level", "ssa"));
    if (level < 0) return out_error(o, "--level must be lifted, ssa or final");
    return run_decompile(ctx, args, o, level);
}

static const CmdDesc s_il = { "get_il", "il", "Intermediate language (PIR) of a function at one of three levels", CG_CODE,
                              CMD_ARGS(s_il_args), CMD_SLOW, cmd_il };
CMD_REGISTER(s_il);

// Finds a variable of the decompiled function by its current name or by its key; writes its key into `key`.
static bool find_var_key(CmdCtx* ctx, u32 fi, const char* var, char* key, u32 cap) {
    DecompEnv env = { ctx, typelibs_for(ctx->prog->img.abi) };
    DecompOptions opt;
    decomp_options(ctx, &env, nullptr, &opt, nullptr);
    Decompiler d;
    if (!decomp_init(&d, ctx->an, &opt)) return false;
    DecompOut dout = {};
    bool found = false;
    if (decomp_function(&d, fi, 0, &dout))
        for (u32 i = 0; i + 1 < dout.var_keys.count && !found; i += 2) {
            const u32 k = dout.var_keys.data[i], n = dout.var_keys.data[i + 1];
            if (k == NONE) continue;
            const char* ks = dout.pool.data + k;
            if (!strcmp(ks, var) || (n != NONE && !strcmp(dout.pool.data + n, var))) {
                snprintf(key, cap, "%s", ks);
                found = true;
            }
        }
    decomp_out_free(&dout);
    decomp_free(&d);
    return found;
}

static const ArgDesc s_rename_var_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function address or name" },
    { "var", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Variable: its current name (a1, v3, var_18, ...) or key (p0, s-24, ...)" },
    { "name", ARG_STRING, ARGF_POSITIONAL, "New name; omit to restore the automatic name" },
};

static bool cmd_rename_var(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const u32 fi = an_func_containing(ctx->an, rva);
    if (fi == NONE) return out_error(o, "no function at %016llX", (unsigned long long)ctx_va(ctx, rva));
    const char* var = arg_str(args, "var", "");
    char key[80];
    if (!find_var_key(ctx, fi, var, key, sizeof(key))) return out_error(o, "no variable '%s' in this function", var);
    const char* name = arg_str(args, "name", "");
    if (!db_set_var_name(ctx->db, ctx->an->funcs[fi].start, key, name, ctx->source))
        return out_error(o, "invalid variable name '%s'", name);
    out_text(o, "%s -> %s\n", var, name[0] ? name : "(automatic)");
    out_json_str(o, "key", key);
    out_json_str(o, "name", name);
    return true;
}

static const CmdDesc s_rename_var = { "rename_variable", "rename_var", "Rename a decompiler variable (stored in the database)",
                                      CG_EDIT, CMD_ARGS(s_rename_var_args), CMD_MUTATES | CMD_SLOW, cmd_rename_var };
CMD_REGISTER(s_rename_var);

// ---- inlining choices (UT_INLINE) ----

static const ArgDesc s_set_inline_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "A call instruction (this call) or a function start / name (every call to it)" },
    { "mode", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "on (inline), off (never inline) or default (the --inline option decides)" },
    { "site", ARG_BOOL, 0, "The address is a call instruction even though a function starts there" },
};

static bool cmd_set_inline(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const char* mode = arg_str(args, "mode", "");
    u8 choice;
    if (!strcmp(mode, "on")) choice = INLC_ON;
    else if (!strcmp(mode, "off")) choice = INLC_OFF;
    else if (!strcmp(mode, "default")) choice = 0;
    else return out_error(o, "mode must be on, off or default");
    const Analysis* a = ctx->an;
    const bool func = !arg_bool(args, "site") && an_func_at(a, rva) != NONE;
    if (!func && !call_site(a, rva))
        return out_error(o, "%016llX is neither a function start nor a call to a function", (unsigned long long)ctx_va(ctx, rva));
    if (!db_set_inline(ctx->db, rva, func, choice, ctx->source)) return out_error(o, "edit failed");
    char nb[256];
    out_json_str(o, "scope", func ? "function" : "call");
    if (func) out_text(o, "every call to %s at ", db_func_name(ctx->db, a, an_func_at(a, rva), nb, sizeof(nb)));
    else out_text(o, "the call at ");
    out_hex(o, "address", ctx_va(ctx, rva));
    out_text(o, ": ");
    out_str(o, "mode", mode);
    out_text(o, "\n");
    return true;
}

static const CmdDesc s_set_inline = { "set_inline", "set_inline",
                                      "Decompiler inlining: inline this call / every call to this function, never inline it, "
                                      "or back to the default (undoable)", CG_EDIT, CMD_ARGS(s_set_inline_args), CMD_MUTATES,
                                      cmd_set_inline };
CMD_REGISTER(s_set_inline);
