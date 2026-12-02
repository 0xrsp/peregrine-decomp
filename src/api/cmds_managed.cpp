// Managed / packaged formats (docs/MANAGED.md §2.6-2.7): `extract` (container members to disk), `manifest` (MfDoc of the
// providers), `metadata` (generic table view over the table providers), `resources` (resource providers), and the
// bytecode variant of `classes`. All generic over fmt/mf.h and fmt/ct.h: formats add providers, not commands.
#include "api/api.h"
#include "fmt/ct.h"
#include "fmt/mf.h"
#include "fmt/vm/module.h"
#include "core/decompress.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

// ---- file output ----

static bool is_dir(const char* path8) {
    wchar_t w[1100];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path8)) return false;
    const DWORD a = GetFileAttributesW(w);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

// Creates the parent directories of a path (UTF-8, '/' or '\').
static void make_parents(const char* path8) {
    char tmp[1100];
    strncpy_s(tmp, path8, _TRUNCATE);
    for (char* p = tmp; *p; ++p) {
        if ((*p != '/' && *p != '\\') || p == tmp || p[-1] == ':') continue;
        const char c = *p;
        *p = 0;
        wchar_t w[1100];
        if (wide_from_utf8(w, ARRAY_COUNT(w), tmp)) CreateDirectoryW(w, nullptr);
        *p = c;
    }
}

static bool write_file(const char* path8, const u8* d, u64 n, char* err, u32 err_cap) {
    make_parents(path8);
    wchar_t w[1100];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path8)) { snprintf(err, err_cap, "bad path"); return false; }
    HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { snprintf(err, err_cap, "%s: can't create (error %lu)", path8, GetLastError()); return false; }
    bool ok = true;
    for (u64 off = 0; off < n && ok;) {
        const DWORD chunk = n - off > (1u << 30) ? (1u << 30) : (DWORD)(n - off);
        DWORD wrote = 0;
        ok = WriteFile(h, d + off, chunk, &wrote, nullptr) && wrote == chunk;
        off += chunk;
    }
    CloseHandle(h);
    if (!ok) snprintf(err, err_cap, "%s: write failed", path8);
    return ok;
}

static void join(char* out, u32 cap, const char* dir, const char* rel) {
    const size_t n = strlen(dir);
    const bool sep = n && (dir[n - 1] == '/' || dir[n - 1] == '\\');
    snprintf(out, cap, "%s%s%s", dir, sep ? "" : "/", rel);
}

namespace {
struct InputFile {
    MappedFile f;
    Arena arena;
    bool ok;
};
}  // namespace

static bool open_input(InputFile* in, const char* path, CmdOut* o) {
    *in = {};
    wchar_t w[1024];
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    if (!file_map(&in->f, w)) return out_error(o, "%s: can't open the file", path);
    if (!arena_init(&in->arena, 64 * GiB)) { file_unmap(&in->f); return out_error(o, "out of address space"); }
    in->ok = true;
    return true;
}

static void close_input(InputFile* in) {
    if (!in->ok) return;
    arena_free(&in->arena);
    file_unmap(&in->f);
    *in = {};
}

// --member from the command's own argument (MCP) or the CLI load option (the CLI takes --member for every command).
static const char* member_arg(CmdCtx* ctx, const CmdArgs* args) {
    const char* m = arg_str(args, "member");
    if (m && *m) return m;
    return ctx->load.member && ctx->load.member[0] ? ctx->load.member : nullptr;
}

// ---- extract ----

static const ArgDesc s_extract_args[] = {
    { "path", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Container, installer or wrapped program" },
    { "out", ARG_STRING, ARGF_REQUIRED, "Output file or directory (required: nothing is written without it)" },
    { "member", ARG_STRING, 0, "Member path ('!' between nesting levels: a.xapk!base.apk!classes.dex)" },
    { "all", ARG_BOOL, 0, "Every member of the container (the one --member names, else the file's) into the --out directory" },
};

static bool cmd_extract(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* path = arg_str(args, "path");
    const char* out = arg_str(args, "out");
    const char* member = member_arg(ctx, args);
    const bool all = arg_bool(args, "all");
    if (!out || !*out) return out_error(o, "--out <file|dir> is required");
    if (!all && !member) return out_error(o, "give --member <path> (see `members`) or --all");
    InputFile in;
    if (!open_input(&in, path, o)) return false;
    char err[512];
    bool ok = true;
    if (!all) {
        const u8* d = nullptr;
        u64 n = 0;
        ok = ct_open_member(in.f.data, in.f.size, member, &in.arena, &d, &n, err, sizeof(err));
        char dest[1100];
        if (ok) {
            const size_t ol = strlen(out);
            if (is_dir(out) || out[ol - 1] == '/' || out[ol - 1] == '\\') {
                const char* leaf = strrchr(member, '!');
                leaf = leaf ? leaf + 1 : member;
                const char* slash = strrchr(leaf, '/');
                if (slash && slash[1]) leaf = slash + 1;
                char safe[512];
                if (!ct_sanitize_path(leaf, safe, sizeof(safe))) strcpy_s(safe, "member.bin");
                join(dest, sizeof(dest), out, safe);
            } else {
                strncpy_s(dest, out, _TRUNCATE);
            }
            ok = write_file(dest, d, n, err, sizeof(err));
        }
        if (!ok) out_error(o, "%s", err);
        else {
            out_text(o, "wrote %llu bytes to %s\n", (unsigned long long)n, dest);
            out_json_str(o, "file", dest);
            out_json_u64(o, "size", n);
        }
        close_input(&in);
        return ok;
    }
    ContainerList lists[8];
    const u32 nl = ct_lists_at(in.f.data, in.f.size, member, &in.arena, lists, ARRAY_COUNT(lists), err, sizeof(err));
    if (!nl) { close_input(&in); return out_error(o, "%s", err); }
    CtBudget budget = {};
    const bool mine = ct_budget_begin(&budget);
    u32 written = 0, failed = 0, skipped = 0;
    u64 bytes = 0;
    out_list_begin(o, "errors");
    for (u32 li = 0; li < nl; ++li) {
        for (u32 i = 0; i < lists[li].count; ++i) {
            const ContainerEntry& e = lists[li].entries[i];
            if (e.flags & CE_DIR && !e.data) continue;
            char rel[600], safe[600], dest[1100];
            if (nl > 1) snprintf(rel, sizeof(rel), "payload%u/%s", li, e.path ? e.path : "");
            else snprintf(rel, sizeof(rel), "%s", e.path ? e.path : "");
            if (!ct_sanitize_path(rel, safe, sizeof(safe))) snprintf(safe, sizeof(safe), "member%u_%u.bin", li, i);
            if (e.flags & (CE_ENCRYPTED | CE_UNSUPPORTED)) { ++skipped; continue; }
            const u8* d = nullptr;
            u64 n = 0;
            join(dest, sizeof(dest), out, safe);
            if (!container_extract(&lists[li], i, &in.arena, DEC_DEFAULT_CAP, &d, &n, err, sizeof(err)) ||
                !write_file(dest, d, n, err, sizeof(err))) {
                if (++failed <= 10) {
                    out_text(o, "  failed: %s\n", err);
                    if (o->json) jw_str(&o->jw, err);
                }
                if (budget.exceeded) break;
                continue;
            }
            ++written;
            bytes += n;
        }
    }
    out_list_end(o);
    if (mine) ct_budget_end(&budget);
    out_text(o, "wrote %u members (%llu bytes) to %s", written, (unsigned long long)bytes, out);
    if (skipped) out_text(o, ", %u encrypted / unsupported skipped", skipped);
    if (failed) out_text(o, ", %u failed", failed);
    out_text(o, "\n");
    out_json_u64(o, "written", written);
    out_json_u64(o, "bytes", bytes);
    out_json_u64(o, "skipped", skipped);
    out_json_u64(o, "failed", failed);
    close_input(&in);
    return true;
}

static const CmdDesc s_extract = { "extract_members", "extract",
                                   "Write container / installer / wrapper members to disk (--member or --all, --out required)",
                                   CG_PROGRAM, CMD_ARGS(s_extract_args), CMD_NO_PROGRAM | CMD_WRITES, cmd_extract };
CMD_REGISTER(s_extract);

// ---- manifest ----

static MfSource source_of(CmdCtx* ctx, Arena* scratch) {
    MfSource s = {};
    s.img = &ctx->prog->img;
    s.payloads = ctx->prog->payloads;
    s.payload_count = ctx->prog->payload_count;
    s.path = ctx->prog->path;
    s.arena = scratch;
    return s;
}

static void print_node_text(CmdOut* o, const MfDoc* d, u32 id, u32 depth) {
    if (depth > 32) return;
    for (u32 c = d->nodes.data[id].first_child; c != MF_NONE; c = d->nodes.data[c].next) {
        const MfNode& n = d->nodes.data[c];
        if (n.kind == MFN_SECTION) {
            out_text(o, "%*s%s\n", (int)depth * 2, "", n.key ? n.key : "");
            print_node_text(o, d, c, depth + 1);
        } else if (n.kind == MFN_LIST) {
            out_text(o, "%*s%s:\n", (int)depth * 2, "", n.key ? n.key : "");
            for (u32 k = n.first_child; k != MF_NONE; k = d->nodes.data[k].next)
                out_text(o, "%*s- %s\n", (int)depth * 2 + 2, "", d->nodes.data[k].value ? d->nodes.data[k].value : "");
        } else if (n.key) {
            out_text(o, "%*s%-*s %s\n", (int)depth * 2, "", 16, n.key, n.value ? n.value : "");
        } else {
            out_text(o, "%*s- %s\n", (int)depth * 2, "", n.value ? n.value : "");
        }
    }
}

static void print_node_json(JsonWriter* w, const MfDoc* d, u32 id, u32 depth) {
    jw_obj_begin(w);
    if (depth <= 32)
        for (u32 c = d->nodes.data[id].first_child; c != MF_NONE; c = d->nodes.data[c].next) {
            const MfNode& n = d->nodes.data[c];
            jw_key(w, n.key ? n.key : "");
            if (n.kind == MFN_SECTION) {
                print_node_json(w, d, c, depth + 1);
            } else if (n.kind == MFN_LIST) {
                jw_arr_begin(w);
                for (u32 k = n.first_child; k != MF_NONE; k = d->nodes.data[k].next) jw_str(w, d->nodes.data[k].value ? d->nodes.data[k].value : "");
                jw_arr_end(w);
            } else {
                jw_str(w, n.value ? n.value : "");
            }
        }
    jw_obj_end(w);
}

static bool cmd_manifest(CmdCtx* ctx, const CmdArgs*, CmdOut* o) {
    Arena scratch;
    if (!arena_init(&scratch, 16 * GiB)) return out_error(o, "out of address space");
    const MfSource src = source_of(ctx, &scratch);
    MfDoc doc;
    mf_init(&doc, &scratch);
    const u32 n = mf_build_manifest(&src, &doc);
    if (o->json) {
        jw_key(&o->jw, "manifest");
        print_node_json(&o->jw, &doc, MF_ROOT, 0);
    } else if (!n || doc.nodes.data[MF_ROOT].first_child == MF_NONE) {
        out_text(o, "no manifest information\n");
    } else {
        print_node_text(o, &doc, MF_ROOT, 0);
    }
    mf_free(&doc);
    arena_free(&scratch);
    return true;
}

static const CmdDesc s_manifest = { "manifest", "manifest",
                                    "The program's description of itself: module, entry, versions, dependencies, contained payloads",
                                    CG_PROGRAM, CMD_NO_ARGS, 0, cmd_manifest };
CMD_REGISTER(s_manifest);

// ---- metadata ----

static const ArgDesc s_metadata_args[] = {
    { "table", ARG_STRING, ARGF_POSITIONAL, "Table name (without it: the list of tables)" },
    { "filter", ARG_STRING, 0, "Only rows with a cell containing this text" },
    PAGING_ARGS,
};

static bool cmd_metadata(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* want = arg_str(args, "table");
    const char* filter = arg_str(args, "filter");
    Arena scratch;
    if (!arena_init(&scratch, 16 * GiB)) return out_error(o, "out of address space");
    const MfSource src = source_of(ctx, &scratch);
    bool found = false;
    if (!want) out_list_begin(o, "tables");
    for (u32 pi = 0; pi < mf_tables_count() && !found; ++pi) {
        const MfTableProvider* p = mf_tables_at(pi);
        if (p->applies && !p->applies(&src)) continue;
        void* pstate = nullptr;
        bool opened = false;
        const MfDynTable* dyn = nullptr;       // tables whose schema comes from the file (after `open`)
        u32 ndyn = 0;
        for (u32 ti = 0; !found; ++ti) {
            const bool is_dyn = ti >= p->table_count;
            if (is_dyn && !p->dyn_tables) break;
            if (is_dyn && ti == p->table_count) {
                if (!opened) { pstate = p->open ? p->open(&src) : nullptr; opened = true; }
                ndyn = p->dyn_tables(&src, pstate, &dyn);
            }
            if (is_dyn && ti - p->table_count >= ndyn) break;
            const MfTableDesc* t = is_dyn ? &dyn[ti - p->table_count].desc : &p->tables[ti];
            char qual[160];
            snprintf(qual, sizeof(qual), "%s.%s", p->name, t->name);
            if (want && _stricmp(want, t->name) && _stricmp(want, qual)) continue;
            if (!opened) { pstate = p->open ? p->open(&src) : nullptr; opened = true; }
            void* state = is_dyn ? dyn[ti - p->table_count].state : pstate;
            const u32 rows = t->rows ? t->rows(&src, state) : 0;
            if (!want) {
                out_obj_begin(o, nullptr);
                out_text(o, "  ");
                out_str(o, "table", t->name, -20);
                out_text(o, "  ");
                out_u64(o, "rows", rows, 8);
                out_text(o, "  ");
                out_str(o, "provider", p->name, -16);
                out_text(o, "  ");
                out_str(o, "help", t->help ? t->help : "");
                out_text(o, "\n");
                out_obj_end(o);
                continue;
            }
            found = true;
            out_json_str(o, "table", t->name);
            out_json_str(o, "provider", p->name);
            out_text(o, "%s (%s): %u rows\n ", t->name, p->name, rows);
            for (u32 c = 0; c < t->col_count; ++c) out_text(o, " %*s", (int)t->cols[c].width, t->cols[c].name);
            out_text(o, "\n");
            Pager pg;
            pager_init(&pg, ctx, args);
            out_list_begin(o, "rows");
            char bufs[16][512];
            char text[16][512];
            const u32 cols = t->col_count < 16 ? t->col_count : 16;
            for (u32 r = 0; r < rows; ++r) {
                MfCell cells[16];
                const char* shown[16];
                bool match = !filter;
                for (u32 c = 0; c < cols; ++c) {
                    cells[c] = {};
                    bufs[c][0] = 0;
                    if (!t->cell(&src, state, r, c, &cells[c], bufs[c], sizeof(bufs[c]))) { cells[c] = {}; cells[c].num = t->cols[c].type == MFC_RVA ? RVA_NONE : 0; }
                    shown[c] = mf_cell_text(&src, &t->cols[c], &cells[c], text[c], sizeof(text[c]));
                    if (!match && text_matches(shown[c], filter)) match = true;
                }
                if (!match || !pager_take(&pg, o)) continue;
                out_obj_begin(o, nullptr);
                out_text(o, " ");
                for (u32 c = 0; c < cols; ++c) {
                    out_text(o, " %*s", (int)t->cols[c].width, shown[c]);
                    if (!o->json) continue;
                    jw_key(&o->jw, t->cols[c].name);
                    switch (t->cols[c].type) {
                        case MFC_STR: jw_str(&o->jw, shown[c]); break;
                        case MFC_RVA: if ((Rva)cells[c].num == RVA_NONE) jw_null(&o->jw); else jw_hex(&o->jw, ctx_va(ctx, (Rva)cells[c].num)); break;
                        case MFC_HEX: jw_hex(&o->jw, cells[c].num); break;
                        case MFC_I64: jw_i64(&o->jw, (i64)cells[c].num); break;
                        default: jw_u64(&o->jw, cells[c].num); break;
                    }
                }
                out_text(o, "\n");
                out_obj_end(o);
            }
            out_list_end(o);
            pager_end(&pg, o, "rows");
        }
    }
    if (!want) out_list_end(o);
    arena_free(&scratch);
    if (want && !found) return out_error(o, "no table '%s' (run `metadata` without --table for the list)", want);
    return true;
}

static const CmdDesc s_metadata = { "metadata", "metadata",
                                    "Raw metadata tables of the format (.NET tables, constant pool, dex / wasm sections, MSI tables, "
                                    "installer entries, module tables, container members)",
                                    CG_LISTS, CMD_ARGS(s_metadata_args), CMD_PAGED, cmd_metadata };
CMD_REGISTER(s_metadata);

// ---- resources ----

static const ArgDesc s_res_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Only resources whose name or type contains this text" },
    PAGING_ARGS,
};

static bool cmd_resources(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* filter = arg_str(args, "filter");
    Arena scratch;
    if (!arena_init(&scratch, 16 * GiB)) return out_error(o, "out of address space");
    const MfSource src = source_of(ctx, &scratch);
    MfResList list = {};
    list.arena = &scratch;
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "resources");
    for (u32 pi = 0; pi < mf_res_count(); ++pi) {
        const MfResProvider* p = mf_res_at(pi);
        if (p->applies && !p->applies(&src)) continue;
        list.items.count = 0;
        if (!p->list(&src, &list)) continue;
        for (u32 i = 0; i < list.items.count; ++i) {
            const MfResource& r = list.items.data[i];
            if (filter && !text_matches(r.name, filter) && !text_matches(r.type, filter)) continue;
            if (!pager_take(&pg, o)) continue;
            out_obj_begin(o, nullptr);
            out_text(o, "  ");
            if (r.rva != RVA_NONE && r.data) out_hex(o, "address", ctx_va(ctx, r.rva));
            else out_text(o, "%16s", "-");
            out_text(o, "  ");
            out_u64(o, "size", r.size, 9);
            out_text(o, "  ");
            out_str(o, "type", r.type ? r.type : "", -18);
            out_text(o, "  ");
            out_str(o, "name", r.name ? r.name : "");
            if (r.note) { out_text(o, "  "); out_str(o, "note", r.note); }
            out_json_str(o, "provider", p->name);
            out_text(o, "\n");
            out_obj_end(o);
        }
    }
    out_list_end(o);
    pager_end(&pg, o, "resources");
    vec_free(&list.items);
    arena_free(&scratch);
    return true;
}

static const CmdDesc s_resources = { "list_resources", "resources",
                                     "Embedded resources (PE resources, .NET manifest resources, Android arsc, jar resources)",
                                     CG_LISTS, CMD_ARGS(s_res_args), CMD_PAGED, cmd_resources };
CMD_REGISTER(s_resources);

// ---- classes of a bytecode module (cmds_depth.cpp calls this when the image has module tables) ----

bool cmd_vm_classes(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const VmModule* m = ctx->prog->img.vm;
    const char* filter = arg_str(args, "filter");
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "classes");
    char name[512], base[512];
    for (u32 i = 0; i < m->type_count; ++i) {
        const VmType& t = m->types[i];
        vm_type_display(m, i, name, sizeof(name));
        if (!text_matches(name, filter) && !text_matches(vm_str(m, t.name), filter)) continue;
        if (!pager_take(&pg, o)) continue;
        vm_name_display(m, vm_str(m, t.base), base, sizeof(base));
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_str(o, "name", name);
        out_json_str(o, "raw", vm_str(m, t.name));
        if (base[0]) { out_text(o, " : "); out_str(o, "base", base); }
        out_text(o, "  (%u methods, %u fields)\n", t.method_count, t.field_count);
        out_json_u64(o, "methods", t.method_count);
        out_json_u64(o, "fields", t.field_count);
        out_json_u64(o, "flags", t.flags);
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "classes");
    return true;
}
