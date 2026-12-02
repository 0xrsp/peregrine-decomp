// Native-runtime metadata commands: the `info` lines for NativeAOT / GraalVM images and `runtime`, which lists
// the module sections, types (MethodTables / hubs), string literals and named methods (analysis/aot.h).
#include "analysis/aot.h"
#include "analysis/graalvm.h"
#include "analysis/nativeaot.h"
#include "api/api.h"
#include <stdio.h>
#include <string.h>

void info_aot_details(CmdCtx* ctx, CmdOut* o) {
    const Program* p = ctx->prog;
    if (const NaoInfo* n = p->nao) {
        if (o->json) {
            out_obj_begin(o, "nativeaot");
            out_json_u64(o, "dotnet", n->dotnet);
            out_json_str(o, "version", n->version);
            out_json_u64(o, "module_header_major", n->rtr_major);
            out_json_u64(o, "module_header_minor", n->rtr_minor);
            out_json_u64(o, "debug_header_major", n->dbg_major);
            out_json_u64(o, "sections", n->sec_count);
            out_json_u64(o, "hydrated_bytes", n->hydrated_size);
            out_json_u64(o, "method_tables", n->mt_count);
            out_json_u64(o, "named_types", n->named_types);
            out_json_u64(o, "frozen_objects", n->frozen_objects);
            out_json_u64(o, "strings", n->str_count);
            out_json_u64(o, "methods", n->method_count);
            out_json_str(o, "warnings", n->warnings);
            out_obj_end(o);
            return;
        }
        char ver[64];
        if (n->version[0]) snprintf(ver, sizeof(ver), ".NET %s", n->version);
        else if (n->dotnet) snprintf(ver, sizeof(ver), ".NET %u", n->dotnet);
        else snprintf(ver, sizeof(ver), "unknown .NET");
        out_text(o, "nativeaot   %s, module header %u.%u, debug header %u.%u, %u sections\n", ver, n->rtr_major, n->rtr_minor,
                 n->dbg_major, n->dbg_minor, n->sec_count);
        out_text(o, "            %u MethodTables (%u named), %u frozen objects, %u string literals, %u methods from "
                 "stack-trace metadata, %u bytes rehydrated%s\n", n->mt_count, n->named_types, n->frozen_objects, n->str_count,
                 n->method_count, n->hydrated_size, n->hydrated_written ? "" : " (kept as in the image)");
        if (n->warnings[0]) out_text(o, "            warnings: %s\n", n->warnings);
    }
    if (const GvmInfo* g = p->gvm) {
        if (o->json) {
            out_obj_begin(o, "graalvm");
            out_json_str(o, "graal_version", g->graal_version);
            out_json_str(o, "vm_version", g->vm_version);
            out_json_str(o, "java_version", g->java_version);
            out_bool(o, "shared_library", g->is_dll);
            out_json_u64(o, "heap_size", g->heap_size);
            out_json_u64(o, "classes", g->hub_count);
            out_json_u64(o, "strings", g->str_count);
            out_json_str(o, "warnings", g->warnings);
            out_obj_end(o);
            return;
        }
        out_text(o, "graalvm     %s%sJava %s (%s), %s, image heap %u bytes\n", g->graal_version, g->graal_version[0] ? ", " : "",
                 g->java_version[0] ? g->java_version : "?", g->vm_version[0] ? g->vm_version : "?", g->is_dll ? "shared library" : "executable",
                 g->heap_size);
        if (g->heap_base >= 0)
            out_text(o, "            %u classes (hubs), %u string literals; heap base %llX, hub shift %u, reference shift %u\n",
                     g->hub_count, g->str_count, (unsigned long long)(p->img.base + (u64)g->heap_base), g->hub_shift, g->ref_shift);
        if (g->warnings[0]) out_text(o, "            warnings: %s\n", g->warnings);
    }
}

static const ArgDesc s_runtime_args[] = {
    { "what", ARG_STRING, ARGF_POSITIONAL, "sections | types | strings | methods (default: sections)" },
    { "filter", ARG_STRING, 0, "Only items whose name / text contains this (case-insensitive)" },
    PAGING_ARGS,
};

static void string_text(const u8* data, u32 len, bool utf16, char* buf, u32 cap) {
    u32 n = 0;
    for (u32 i = 0; i < len && n + 8 < cap; ++i) {
        const u32 c = utf16 ? (u32)(data[2 * i] | data[2 * i + 1] << 8) : data[i];
        if (c == '"' || c == '\\') { buf[n++] = '\\'; buf[n++] = (char)c; }
        else if (c >= 0x20 && c < 0x7F) buf[n++] = (char)c;
        else n += (u32)snprintf(buf + n, cap - n, "\\u%04X", c);
    }
    buf[n] = 0;
}

static bool cmd_runtime(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Program* p = ctx->prog;
    const NaoInfo* n = p->nao;
    const GvmInfo* g = p->gvm;
    if (!n && !g) return out_error(o, "no NativeAOT / GraalVM native-image runtime metadata in this image");
    const char* what = arg_str(args, "what", "sections");
    const char* filter = arg_str(args, "filter");
    const u8* mem = p->img.mem;
    Pager pg;
    pager_init(&pg, ctx, args);
    char text[600];
    if (!strcmp(what, "sections")) {
        out_list_begin(o, "sections");
        for (u32 i = 0; n && i < n->sec_count; ++i) {
            const NaoSection& s = n->secs[i];
            const char* name = nao_section_name(s.id);
            if (!text_matches(name ? name : "", filter) || !pager_take(&pg, o)) continue;
            out_obj_begin(o, nullptr);
            out_u64(o, "id", (u64)s.id, 4);
            out_text(o, "  ");
            out_hex(o, "start", ctx_va(ctx, s.start));
            out_text(o, "  ");
            out_u64(o, "size", s.size, 8);
            out_text(o, "  ");
            out_str(o, "name", name ? name : "?");
            out_text(o, "\n");
            out_obj_end(o);
        }
        if (g && pager_take(&pg, o)) {
            out_obj_begin(o, nullptr);
            out_text(o, "heap  ");
            out_hex(o, "start", ctx_va(ctx, g->heap));
            out_text(o, "  ");
            out_u64(o, "size", g->heap_size, 8);
            out_text(o, "  ");
            out_str(o, "name", "image heap");
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
    } else if (!strcmp(what, "types")) {
        out_list_begin(o, "types");
        const u32 count = n ? n->mt_count : g->hub_count;
        for (u32 i = 0; i < count; ++i) {
            const Rva rva = n ? n->mts[i].rva : g->hubs[i].rva;
            const char* name = n ? n->mts[i].name : g->hubs[i].name;
            if (!text_matches(name ? name : "", filter) || !pager_take(&pg, o)) continue;
            out_obj_begin(o, nullptr);
            out_hex(o, "address", ctx_va(ctx, rva));
            out_text(o, "  ");
            if (n) {
                const NaoMethodTable& mt = n->mts[i];
                out_u64(o, "slots", mt.slots, 4);
                out_text(o, " slots ");
                out_u64(o, "interfaces", mt.ifaces, 2);
                out_text(o, " ifaces  base ");
                const NaoMethodTable* base = mt.related != RVA_NONE ? nao_mt_at(n, mt.related) : nullptr;
                if (base && base->name) out_str(o, "base", base->name, -24);
                else out_str(o, "base", "-", -24);
                out_text(o, "  ");
            }
            out_str(o, "name", name ? name : "?");
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
    } else if (!strcmp(what, "strings")) {
        out_list_begin(o, "strings");
        const u32 count = n ? n->str_count : g->str_count;
        for (u32 i = 0; i < count; ++i) {
            const Rva obj = n ? n->strs[i].obj : g->strs[i].obj;
            if (n) string_text(mem + n->strs[i].chars, n->strs[i].len, true, text, sizeof(text));
            else string_text(mem + g->strs[i].data, g->strs[i].len, g->strs[i].utf16, text, sizeof(text));
            if (!text_matches(text, filter) || !pager_take(&pg, o)) continue;
            out_obj_begin(o, nullptr);
            out_hex(o, "object", ctx_va(ctx, obj));
            out_text(o, "  \"");
            out_str(o, "text", text);
            out_text(o, "\"\n");
            out_obj_end(o);
        }
        out_list_end(o);
    } else if (!strcmp(what, "methods")) {
        out_list_begin(o, "methods");
        for (u32 i = 0; n && i < n->method_count; ++i) {
            if (!text_matches(n->methods[i].name, filter) || !pager_take(&pg, o)) continue;
            out_obj_begin(o, nullptr);
            out_hex(o, "address", ctx_va(ctx, n->methods[i].rva));
            out_text(o, "  ");
            out_str(o, "name", n->methods[i].name);
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
    } else {
        return out_error(o, "unknown list '%s' (sections, types, strings, methods)", what);
    }
    pager_end(&pg, o, what);
    return true;
}

static const CmdDesc s_runtime = { "runtime_metadata", "runtime",
                                   "NativeAOT / GraalVM native-image runtime metadata: module sections, types, string literals, methods",
                                   CG_LISTS, CMD_ARGS(s_runtime_args), CMD_PAGED, cmd_runtime };
CMD_REGISTER(s_runtime);
