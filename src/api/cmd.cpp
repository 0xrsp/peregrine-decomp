// Command registry, argument parsing (argv / JSON), the dual text / JSON output writer and paging.
#include "api/api.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- registry ----------------------------------------------------------------------------------------

static CmdReg* s_first;
static CmdReg* s_last;
static const CmdDesc* s_sorted[256];
static u32 s_count;
static bool s_sorted_ok;

void cmd_register(CmdReg* r) {
    if (s_last) s_last->next = r;
    else s_first = r;
    s_last = r;
    s_sorted_ok = false;
}

const char* cmd_cli_name(const CmdDesc* c) {
    return c->cli ? c->cli : c->name;
}

const char* cmd_group_name(u8 group) {
    static const char* const names[CG_COUNT] = { "Program", "Lists", "Code", "Edit", "Database", "Project" };
    return group < CG_COUNT ? names[group] : "Other";
}

static void sort_table() {
    if (s_sorted_ok) return;
    s_count = 0;
    for (CmdReg* r = s_first; r && s_count < ARRAY_COUNT(s_sorted); r = r->next) s_sorted[s_count++] = r->desc;
    // Insertion sort by (group, CLI name): a few dozen rows, done once.
    for (u32 i = 1; i < s_count; ++i) {
        const CmdDesc* x = s_sorted[i];
        u32 j = i;
        while (j > 0) {
            const CmdDesc* y = s_sorted[j - 1];
            if (y->group < x->group || (y->group == x->group && strcmp(cmd_cli_name(y), cmd_cli_name(x)) <= 0)) break;
            s_sorted[j] = y;
            --j;
        }
        s_sorted[j] = x;
    }
    s_sorted_ok = true;
}

u32 cmd_count() {
    sort_table();
    return s_count;
}

const CmdDesc* cmd_at(u32 i) {
    sort_table();
    return i < s_count ? s_sorted[i] : nullptr;
}

const CmdDesc* cmd_find(const char* name) {
    sort_table();
    for (u32 i = 0; i < s_count; ++i)
        if (!strcmp(s_sorted[i]->name, name) || !strcmp(cmd_cli_name(s_sorted[i]), name)) return s_sorted[i];
    return nullptr;
}

// ---- arguments ---------------------------------------------------------------------------------------

// Option names compare with '-' and '_' as the same character.
static bool same_name(const char* a, const char* b) {
    for (; *a && *b; ++a, ++b) {
        const char x = *a == '-' ? '_' : *a, y = *b == '-' ? '_' : *b;
        if (x != y) return false;
    }
    return *a == *b;
}

static u32 arg_index(const CmdDesc* c, const char* name) {
    for (u32 i = 0; i < c->arg_count && i < MAX_ARGS; ++i)
        if (same_name(c->args[i].name, name) || (c->args[i].alias && same_name(c->args[i].alias, name))) return i;
    return NONE;
}

static bool parse_u64(const char* s, u64* out) {
    while (*s == ' ') ++s;
    if (!*s || *s == '-') return false;
    const bool hex = s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
    char* end = nullptr;
    const u64 v = _strtoui64(hex ? s + 2 : s, &end, hex ? 16 : 10);
    if (!end || end == s || *end) return false;
    *out = v;
    return true;
}

static bool set_value(const ArgDesc& d, ArgVal* v, const char* text, char* err, u32 err_cap) {
    v->set = true;
    v->str = text;
    if (d.type == ARG_U32) {
        if (!parse_u64(text, &v->num) || v->num > 0xFFFFFFFFull) {
            snprintf(err, err_cap, "--%s expects a number, got '%s'", d.name, text);
            return false;
        }
    } else if (d.type == ARG_BOOL) {
        if (!_stricmp(text, "true") || !strcmp(text, "1") || !_stricmp(text, "yes")) v->num = 1;
        else if (!_stricmp(text, "false") || !strcmp(text, "0") || !_stricmp(text, "no")) v->num = 0;
        else {
            snprintf(err, err_cap, "--%s expects true or false, got '%s'", d.name, text);
            return false;
        }
    }
    return true;
}

bool cmd_parse_argv(const CmdDesc* c, int argc, char** argv, CmdArgs* args, char* err, u32 err_cap) {
    *args = {};
    args->cmd = c;
    u32 next_pos = 0;
    for (int i = 0; i < argc; ++i) {
        const char* s = argv[i];
        if (s[0] == '-' && s[1] == '-' && s[2]) {
            const char* name = s + 2;
            const char* eq = strchr(name, '=');
            char key[64];
            snprintf(key, sizeof(key), "%.*s", eq ? (int)(eq - name) : (int)strlen(name), name);
            const u32 k = arg_index(c, key);
            if (k == NONE) {
                snprintf(err, err_cap, "unknown option '--%s' for %s", key, cmd_cli_name(c));
                return false;
            }
            const ArgDesc& d = c->args[k];
            const char* value = eq ? eq + 1 : nullptr;
            if (!value && d.type == ARG_BOOL) value = "true";
            if (!value) {
                if (i + 1 >= argc) {
                    snprintf(err, err_cap, "--%s needs a value", key);
                    return false;
                }
                value = argv[++i];
            }
            if (!set_value(d, &args->v[k], value, err, err_cap)) return false;
            continue;
        }
        // "-x": a one-letter alias (sigs make ... -o out.pgsig).
        if (s[0] == '-' && s[1] && s[1] != '-' && !s[2]) {
            const char key[2] = { s[1], 0 };
            const u32 k = arg_index(c, key);
            if (k != NONE && c->args[k].type != ARG_BOOL) {
                if (i + 1 >= argc) {
                    snprintf(err, err_cap, "%s needs a value", s);
                    return false;
                }
                if (!set_value(c->args[k], &args->v[k], argv[++i], err, err_cap)) return false;
                continue;
            }
        }
        // Positional: the next positional argument not given by name yet (an ARGF_REST one keeps taking words).
        while (next_pos < c->arg_count && (!(c->args[next_pos].flags & ARGF_POSITIONAL) ||
                                           (args->v[next_pos].set && !(c->args[next_pos].flags & ARGF_REST))))
            ++next_pos;
        if (next_pos >= c->arg_count || next_pos >= MAX_ARGS) {
            snprintf(err, err_cap, "unexpected argument '%s' for %s", s, cmd_cli_name(c));
            return false;
        }
        ArgVal* v = &args->v[next_pos];
        if (c->args[next_pos].flags & ARGF_REST) {
            if (v->set && v->list && v->list + v->count == argv + i) {
                ++v->count;
                continue;
            }
            if (v->set) {
                snprintf(err, err_cap, "the words of <%s> must follow each other", c->args[next_pos].name);
                return false;
            }
            if (!set_value(c->args[next_pos], v, s, err, err_cap)) return false;
            v->list = argv + i;
            v->count = 1;
            continue;
        }
        if (!set_value(c->args[next_pos], v, s, err, err_cap)) return false;
    }
    return true;
}

bool cmd_parse_json(const CmdDesc* c, const JsonDoc* d, u32 obj, CmdArgs* args, char* err, u32 err_cap) {
    *args = {};
    args->cmd = c;
    if (obj == JSON_NONE || json_kind(d, obj) == JSON_NULL) return true;
    if (json_kind(d, obj) != JSON_OBJECT) {
        snprintf(err, err_cap, "arguments must be an object");
        return false;
    }
    for (u32 m = d->nodes.data[obj].first; m != JSON_NONE; m = d->nodes.data[m].next) {
        const char* key = json_key(d, m);
        if (!strcmp(key, "json")) continue;         // output format switch, handled by the MCP server
        const u32 k = arg_index(c, key);
        if (k == NONE) {
            snprintf(err, err_cap, "unknown argument '%s' for %s", key, c->name);
            return false;
        }
        const ArgDesc& ad = c->args[k];
        ArgVal* v = &args->v[k];
        const u8 kind = json_kind(d, m);
        if (kind == JSON_NULL) continue;
        if (ad.type == ARG_BOOL) {
            bool b;
            if (!json_bool(d, m, &b)) {
                if (kind != JSON_STRING || !set_value(ad, v, json_str(d, m), err, err_cap)) {
                    snprintf(err, err_cap, "'%s' must be a boolean", key);
                    return false;
                }
                continue;
            }
            v->set = true;
            v->num = b;
        } else if (ad.type == ARG_U32) {
            u64 n;
            if (!json_u64(d, m, &n) || n > 0xFFFFFFFFull) {
                snprintf(err, err_cap, "'%s' must be a non-negative integer", key);
                return false;
            }
            v->set = true;
            v->num = n;
            v->str = json_str(d, m);
        } else {
            if (kind != JSON_STRING && kind != JSON_NUMBER) {
                snprintf(err, err_cap, "'%s' must be a string", key);
                return false;
            }
            v->set = true;
            v->str = json_str(d, m);
        }
    }
    return true;
}

bool arg_has(const CmdArgs* a, const char* name) {
    const u32 k = arg_index(a->cmd, name);
    return k != NONE && a->v[k].set;
}

const char* arg_str(const CmdArgs* a, const char* name, const char* def) {
    const u32 k = arg_index(a->cmd, name);
    return k != NONE && a->v[k].set && a->v[k].str ? a->v[k].str : def;
}

u32 arg_u32(const CmdArgs* a, const char* name, u32 def) {
    const u32 k = arg_index(a->cmd, name);
    return k != NONE && a->v[k].set ? (u32)a->v[k].num : def;
}

bool arg_bool(const CmdArgs* a, const char* name) {
    const u32 k = arg_index(a->cmd, name);
    return k != NONE && a->v[k].set && a->v[k].num;
}

static u32 split_words(const char* s, void (*fn)(void*, const char*, u32), void* user) {
    u32 n = 0;
    while (*s) {
        while (*s && (u8)*s <= ' ') ++s;
        const char* w = s;
        while ((u8)*s > ' ') ++s;
        if (s > w) {
            fn(user, w, (u32)(s - w));
            ++n;
        }
    }
    return n;
}

u32 arg_words(const CmdArgs* a, const char* name, void (*fn)(void* user, const char* word, u32 len), void* user) {
    const u32 k = arg_index(a->cmd, name);
    if (k == NONE || !a->v[k].set) return 0;
    const ArgVal& v = a->v[k];
    if (!v.list) return v.str ? split_words(v.str, fn, user) : 0;
    for (u32 i = 0; i < v.count; ++i) fn(user, v.list[i], (u32)strlen(v.list[i]));     // argv words stay whole
    return v.count;
}

bool arg_addr(CmdCtx* ctx, const CmdArgs* a, const char* name, Rva* out_rva, CmdOut* o) {
    const char* text = arg_str(a, name);
    if (!text || !text[0]) return out_error(o, "missing %s", name);
    const Rva rva = db_resolve(ctx->db, ctx->an, text);
    if (rva == RVA_NONE) return out_error(o, "address or name not found in the image: %s", text);
    *out_rva = rva;
    return true;
}

bool text_matches(const char* text, const char* filter) {
    if (!filter || !filter[0]) return true;
    if (!text) return false;
    const size_t n = strlen(filter);
    for (const char* p = text; *p; ++p)
        if (!_strnicmp(p, filter, n)) return true;
    return false;
}

// ---- output ------------------------------------------------------------------------------------------

void out_init(CmdOut* o, bool json, u32 cap) {
    *o = {};
    o->json = json;
    o->cap = cap;
    jw_init(&o->jw, &o->buf);
    if (json) jw_obj_begin(&o->jw);
}

void out_free(CmdOut* o) {
    vec_free(&o->buf);
    *o = {};
}

void out_finish(CmdOut* o) {
    if (!o->json) return;
    if (o->error) {
        // Replace whatever was written with an error document.
        o->buf.count = 0;
        jw_init(&o->jw, &o->buf);
        jw_obj_begin(&o->jw);
        jw_key(&o->jw, "error");
        jw_str(&o->jw, o->err);
    }
    while (o->jw.depth) {
        if (o->jw.depth > 1) jw_arr_end(&o->jw);   // unbalanced lists: close as arrays (never happens normally)
        else jw_obj_end(&o->jw);
    }
}

bool out_error(CmdOut* o, const char* fmt, ...) {
    if (!o->error) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(o->err, sizeof(o->err), fmt, ap);
        va_end(ap);
    }
    o->error = true;
    return false;
}

void out_text(CmdOut* o, const char* fmt, ...) {
    if (o->json) return;
    char small[1024];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(small, sizeof(small), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n < (int)sizeof(small)) {
        buf_append(&o->buf, small, (u32)n);
        return;
    }
    if (!vec_reserve(&o->buf, o->buf.count + (u32)n + 1)) return;
    va_start(ap, fmt);
    vsnprintf(o->buf.data + o->buf.count, (size_t)n + 1, fmt, ap);
    va_end(ap);
    o->buf.count += (u32)n;
}

void out_str(CmdOut* o, const char* key, const char* s, int width) {
    if (!s) s = "";
    if (o->json) {
        if (key) jw_key(&o->jw, key);
        jw_str(&o->jw, s);
        return;
    }
    const int len = (int)strlen(s);
    const int w = width < 0 ? -width : width;
    if (width > 0) for (int i = len; i < w; ++i) buf_append(&o->buf, " ", 1);
    buf_append(&o->buf, s, (u32)len);
    if (width < 0) for (int i = len; i < w; ++i) buf_append(&o->buf, " ", 1);
}

void out_u64(CmdOut* o, const char* key, u64 v, int width) {
    if (o->json) {
        if (key) jw_key(&o->jw, key);
        jw_u64(&o->jw, v);
        return;
    }
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    out_str(o, key, tmp, width);
}

void out_hex(CmdOut* o, const char* key, u64 va) {
    if (o->json) {
        if (key) jw_key(&o->jw, key);
        jw_hex(&o->jw, va);
        return;
    }
    buf_printf(&o->buf, "%016llX", (unsigned long long)va);
}

void out_bool(CmdOut* o, const char* key, bool v) {
    if (!o->json) return;
    if (key) jw_key(&o->jw, key);
    jw_bool(&o->jw, v);
}

void out_json_str(CmdOut* o, const char* key, const char* s) {
    if (o->json) out_str(o, key, s);
}

void out_json_u64(CmdOut* o, const char* key, u64 v) {
    if (o->json) out_u64(o, key, v);
}

void out_list_begin(CmdOut* o, const char* key) {
    if (!o->json) return;
    if (key) jw_key(&o->jw, key);
    jw_arr_begin(&o->jw);
}

void out_list_end(CmdOut* o) {
    if (o->json) jw_arr_end(&o->jw);
}

void out_obj_begin(CmdOut* o, const char* key) {
    if (!o->json) return;
    if (key) jw_key(&o->jw, key);
    jw_obj_begin(&o->jw);
}

void out_obj_end(CmdOut* o) {
    if (o->json) jw_obj_end(&o->jw);
}

// ---- paging ------------------------------------------------------------------------------------------

void pager_init(Pager* pg, CmdCtx* ctx, const CmdArgs* args) {
    *pg = {};
    pg->cursor = arg_u32(args, "cursor", 0);
    pg->limit = arg_u32(args, "limit", ctx->default_limit);
}

bool pager_take(Pager* pg, const CmdOut* o) {
    const u32 i = pg->index++;
    if (i < pg->cursor) return false;
    if (pg->more) return false;
    if ((pg->limit && pg->shown >= pg->limit) || out_full(o)) {
        pg->more = true;
        pg->next = i;
        return false;
    }
    ++pg->shown;
    return true;
}

void pager_end(Pager* pg, CmdOut* o, const char* what, const char* extra) {
    if (o->json) {
        jw_key(&o->jw, "total");
        jw_u64(&o->jw, pg->index);
        jw_key(&o->jw, "shown");
        jw_u64(&o->jw, pg->shown);
        if (pg->more) {
            jw_key(&o->jw, "next_cursor");
            jw_u64(&o->jw, pg->next);
        }
        return;
    }
    out_text(o, "%u of %u %s%s%s\n", pg->shown, pg->index, what, extra ? "  " : "", extra ? extra : "");
    if (pg->more) out_text(o, "(truncated: more with --cursor %u)\n", pg->next);
}

// ---- invocation --------------------------------------------------------------------------------------

bool cmd_invoke(CmdCtx* ctx, const CmdDesc* c, const CmdArgs* args, CmdOut* out) {
    bool ok = true;
    for (u32 i = 0; i < c->arg_count && i < MAX_ARGS && ok; ++i)
        if ((c->args[i].flags & ARGF_REQUIRED) && !args->v[i].set) ok = out_error(out, "missing argument '%s'", c->args[i].name);
    if (ok && !(c->flags & CMD_NO_PROGRAM) && (!ctx->prog || !ctx->an || !ctx->db))
        ok = out_error(out, ctx->prog && ctx->db && !ctx->an ? "the program is still being analysed (gui_state shows when it is ready)"
                                                            : "no program is open (use open_binary first)");
    if (ok) ok = c->fn(ctx, args, out);
    // Patched bytes, memory map edits and the patch history (or undo / redo of them) are part of the image the
    // analysis sees.
    if (ok && !out->error && ctx_sync_image(ctx) && ctx->db) ctx->db->analysis_dirty = true;
    if (ok && !out->error && ctx->db && ctx->db->analysis_dirty && ctx->prog) {
        const bool re = ctx->reanalyze ? ctx->reanalyze(ctx) : ctx_reanalyze(ctx);
        if (!re) ok = out_error(out, "re-analysis failed");
    }
    if (out->error) ok = false;
    out_finish(out);
    return ok;
}

// Splits a line into arguments: whitespace separated, "double quotes" group (\" and \\ escapes inside).
static u32 split_line(const char* line, char* store, u32 store_cap, char** argv, u32 max) {
    u32 n = 0, used = 0;
    const char* p = line;
    for (;;) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p || n >= max) break;
        argv[n++] = store + used;
        const bool quoted = *p == '"';
        if (quoted) ++p;
        while (*p && (quoted ? *p != '"' : (*p != ' ' && *p != '\t'))) {
            char ch = *p++;
            if (quoted && ch == '\\' && (*p == '"' || *p == '\\')) ch = *p++;
            if (used + 1 < store_cap) store[used++] = ch;
        }
        if (quoted && *p == '"') ++p;
        if (used < store_cap) store[used++] = 0;
        else { store[store_cap - 1] = 0; break; }
    }
    return n;
}

bool cmd_run_line(CmdCtx* ctx, const char* line, CmdOut* out) {
    char store[4096];
    char* argv[64];
    const u32 argc = split_line(line, store, sizeof(store), argv, ARRAY_COUNT(argv));
    const CmdDesc* c = argc ? cmd_find(argv[0]) : nullptr;
    if (!c) {
        if (argc) out_error(out, "unknown command '%s'", argv[0]);
        else out_error(out, "empty command");
        out_finish(out);
        return false;
    }
    // --json anywhere switches the output format.
    u32 n = 0;
    bool json = out->json;
    for (u32 i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--json")) json = true;
        else argv[n++] = argv[i];
    }
    if (json != out->json) {
        const u32 cap = out->cap;
        out_free(out);
        out_init(out, json, cap);
    }
    CmdArgs args;
    char err[256];
    if (!cmd_parse_argv(c, (int)n, argv, &args, err, sizeof(err))) {
        out_error(out, "%s", err);
        out_finish(out);
        return false;
    }
    return cmd_invoke(ctx, c, &args, out);
}

void cmd_usage(const CmdDesc* c, Vec<char>* out) {
    buf_printf(out, "%s", cmd_cli_name(c));
    for (u32 i = 0; i < c->arg_count; ++i) {
        const ArgDesc& a = c->args[i];
        const bool req = (a.flags & ARGF_REQUIRED) != 0;
        const char* meta = a.type == ARG_U32 ? "N" : a.type == ARG_ADDR ? "addr" : "S";
        if (a.flags & ARGF_REST) buf_printf(out, req ? " <%s>..." : " [%s...]", a.name);
        else if (a.flags & ARGF_POSITIONAL) buf_printf(out, req ? " <%s>" : " [%s]", a.name);
        else if (a.type == ARG_BOOL) buf_printf(out, " [--%s]", a.name);
        else buf_printf(out, req ? " --%s <%s>" : " [--%s %s]", a.name, meta);
    }
}
