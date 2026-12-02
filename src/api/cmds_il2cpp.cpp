// `il2cpp`: Unity IL2CPP metadata of the open program (fmt/il2cpp/il2.h): summary (metadata / Unity version, images,
// registrations, counts) or one list: images, classes, methods (body address + C# signature), strings (literals with
// the usage global that loads them), usages (metadata-usage globals). `info` shows the summary lines.
#include "api/cmds_il2cpp.h"
#include "fmt/il2cpp/il2.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

const char* const k_usage_kind[] = { "invalid", "typeinfo", "type", "methoddef", "fieldinfo", "string", "methodref", "fieldrva" };

void ver_line(const Il2Info* info, char* buf, u32 cap) {
    char v[16], lv[16];
    il2_ver_text(info->ver, v, sizeof(v));
    il2_ver_text(info->meta.ver, lv, sizeof(lv));
    snprintf(buf, cap, "metadata %s (file %u, layout %s)", v, info->meta.raw_version, lv);
}

// C# signature of a method: "static float Game.Player.get_Speed()" style.
void signature(const Il2Info* info, u32 mi, char* buf, u32 cap) {
    const Il2Meta& m = info->meta;
    const Il2Method& md = m.methods[mi];
    u32 n = 0;
    auto add = [&](const char* s) {
        while (*s && n + 1 < cap) buf[n++] = *s++;
        buf[n] = 0;
    };
    buf[0] = 0;
    char t[512];
    Il2Ty ty;
    if (md.flags & 0x10) add("static ");
    add(md.ret_type >= 0 && il2_read_type(info, (u32)md.ret_type, &ty) ? il2_ty_text(info, &ty, t, sizeof(t)) : "?");
    add(" ");
    add(il2_meta_str(&m, md.name));
    add("(");
    for (u32 k = 0; k < md.param_count && k < 64; ++k) {
        const u64 pi = (u64)(u32)md.param_start + k;
        if (md.param_start < 0 || pi >= m.param_count) break;
        if (k) add(", ");
        const Il2Param& p = m.params[pi];
        add(p.type >= 0 && il2_read_type(info, (u32)p.type, &ty) ? il2_ty_text(info, &ty, t, sizeof(t)) : "?");
        add(" ");
        add(il2_meta_str(&m, p.name));
    }
    add(")");
}

const char* kind_of(const Il2TypeDef& t) {
    if (t.bitfield & 2) return "enum";
    if (t.bitfield & 1) return "struct";
    if (t.flags & 0x20) return "interface";
    return "class";
}

}  // namespace

void il2_info_lines(const Program* p, CmdOut* o) {
    const Il2Info* info = p->il2;
    if (!info) return;
    char v[96];
    ver_line(info, v, sizeof(v));
    if (o->json) {
        JsonWriter* w = &o->jw;
        jw_key(w, "il2cpp"); jw_obj_begin(w);
        jw_key(w, "metadata"); jw_str(w, info->path);
        jw_key(w, "metadata_version"); jw_u64(w, info->meta.raw_version);
        jw_key(w, "version"); jw_str(w, il2_ver_text(info->ver, v, sizeof(v)));
        jw_key(w, "unity_version"); jw_str(w, info->unity_version);
        jw_key(w, "images"); jw_u64(w, info->meta.image_count);
        jw_key(w, "types"); jw_u64(w, info->meta.type_count);
        jw_key(w, "methods"); jw_u64(w, info->meta.method_count);
        jw_key(w, "bodies"); jw_u64(w, info->named_methods);
        jw_key(w, "generic_bodies"); jw_u64(w, info->generic_fn_count);
        jw_key(w, "usages"); jw_u64(w, info->usage_count);
        jw_obj_end(w);
        return;
    }
    out_text(o, "il2cpp      %s, Unity %s, %u images, %u types, %u methods (%u bodies, %u generic), %u usage globals\n", v,
             info->unity_version[0] ? info->unity_version : "?", info->meta.image_count, info->meta.type_count,
             info->meta.method_count, info->named_methods, info->generic_fn_count, info->usage_count);
    if (info->path[0]) out_text(o, "il2cpp meta %s\n", info->path);
}

static const ArgDesc s_il2_args[] = {
    { "list", ARG_STRING, ARGF_POSITIONAL, "What to list: images, classes, methods, strings, usages (default: summary)" },
    { "filter", ARG_STRING, 0, "Only items whose name / text contains this (case-insensitive)" },
    PAGING_ARGS,
};

static bool cmd_il2cpp(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Program* p = ctx->prog;
    const Il2Info* info = p->il2;
    if (!info) return out_error(o, "no IL2CPP metadata (needs GameAssembly.dll / libil2cpp.so with global-metadata.dat next to it, or --metadata <path>)");
    const Il2Meta& m = info->meta;
    const char* list = arg_str(args, "list", "");
    const char* filter = arg_str(args, "filter");
    char name[1024], text[1024];
    Pager pg;
    pager_init(&pg, ctx, args);
    if (!list[0]) {
        char v[96];
        ver_line(info, v, sizeof(v));
        out_text(o, "metadata    ");
        out_str(o, "metadata", info->path[0] ? info->path : "(buffer)");
        out_text(o, "\n");
        out_text(o, "version     "); out_str(o, "version", v); out_text(o, "\n");
        out_text(o, "unity       "); out_str(o, "unity_version", info->unity_version[0] ? info->unity_version : "?"); out_text(o, "\n");
        out_text(o, "registr.    code ");
        out_hex(o, "code_registration", info->code_reg);
        out_text(o, "  metadata ");
        out_hex(o, "metadata_registration", info->meta_reg);
        out_text(o, "\ncounts      ");
        out_u64(o, "images", m.image_count); out_text(o, " images, ");
        out_u64(o, "types", m.type_count); out_text(o, " types, ");
        out_u64(o, "methods", m.method_count); out_text(o, " methods, ");
        out_u64(o, "bodies", info->named_methods); out_text(o, " bodies, ");
        out_u64(o, "generic_bodies", info->generic_fn_count); out_text(o, " generic bodies, ");
        out_u64(o, "literals", m.strlit_count); out_text(o, " literals, ");
        out_u64(o, "usages", info->usage_count); out_text(o, " usage globals\n");
        if (!ctx->deterministic) out_text(o, "timings     parse %.1f ms, locate %.1f ms\n", info->parse_ms, info->locate_ms);
        if (info->meta.warnings[0] || info->warnings[0]) {
            out_text(o, "warnings    %s%s%s\n", info->meta.warnings, info->meta.warnings[0] && info->warnings[0] ? "; " : "", info->warnings);
            out_json_str(o, "warnings", info->warnings);
        }
        return true;
    }
    if (!strcmp(list, "images")) {
        out_list_begin(o, "images");
        for (u32 i = 0; i < m.image_count; ++i) {
            const char* n = il2_meta_str(&m, m.images[i].name);
            if (!text_matches(n, filter) || !pager_take(&pg, o)) continue;
            out_obj_begin(o, nullptr);
            out_str(o, "name", n, -40);
            out_text(o, "  ");
            out_u64(o, "types", m.images[i].type_count, 6);
            out_text(o, " types\n");
            out_obj_end(o);
        }
        out_list_end(o);
        pager_end(&pg, o, "images");
        return true;
    }
    if (!strcmp(list, "classes")) {
        out_list_begin(o, "classes");
        for (u32 i = 0; i < m.type_count; ++i) {
            il2_type_name(info, i, name, sizeof(name));
            if (!text_matches(name, filter) || !pager_take(&pg, o)) continue;
            const Il2TypeDef& t = m.types[i];
            out_obj_begin(o, nullptr);
            out_str(o, "kind", kind_of(t), -9);
            out_text(o, " ");
            out_str(o, "name", name);
            out_text(o, "  (");
            out_u64(o, "fields", t.field_count);
            out_text(o, " fields, ");
            out_u64(o, "methods", t.method_count);
            out_text(o, " methods, size ");
            out_u64(o, "size", il2_instance_size(info, i));
            out_text(o, ", ");
            out_str(o, "image", t.image < m.image_count ? il2_meta_str(&m, m.images[t.image].name) : "?");
            out_text(o, ")\n");
            out_obj_end(o);
        }
        out_list_end(o);
        pager_end(&pg, o, "classes");
        return true;
    }
    if (!strcmp(list, "methods")) {
        out_list_begin(o, "methods");
        for (u32 i = 0; i < m.method_count; ++i) {
            il2_method_name(info, i, name, sizeof(name));
            if (!text_matches(name, filter) || !pager_take(&pg, o)) continue;
            signature(info, i, text, sizeof(text));
            out_obj_begin(o, nullptr);
            const Rva r = info->method_rva[i];
            if (r != RVA_NONE) out_hex(o, "va", ctx_va(ctx, r));
            else out_text(o, "%16s", "-");
            out_text(o, "  ");
            out_str(o, "name", name);
            out_text(o, "  ");
            out_str(o, "signature", text);
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
        pager_end(&pg, o, "methods");
        return true;
    }
    if (!strcmp(list, "strings")) {
        // literal index -> the usage global that loads it (first one)
        u32* slot = (u32*)calloc(m.strlit_count ? m.strlit_count : 1, sizeof(u32));
        if (!slot) return out_error(o, "out of memory");
        for (u32 i = 0; i < info->usage_count; ++i)
            if (info->usages[i].kind == IL2U_STRING && !slot[info->usages[i].index]) slot[info->usages[i].index] = i + 1;
        out_list_begin(o, "strings");
        for (u32 i = 0; i < m.strlit_count; ++i) {
            const char* s;
            u32 len;
            if (!il2_meta_literal(&m, i, &s, &len)) continue;
            u32 n = 0;
            for (u32 k = 0; k < len && n + 8 < sizeof(text); ++k) {
                const char c = s[k];
                if (c == '\n') { text[n++] = '\\'; text[n++] = 'n'; }
                else if (c == '\r') { text[n++] = '\\'; text[n++] = 'r'; }
                else if (c == '\t') { text[n++] = '\\'; text[n++] = 't'; }
                else if ((u8)c < 0x20) text[n++] = '?';
                else text[n++] = c;
            }
            text[n] = 0;
            if (!text_matches(text, filter) || !pager_take(&pg, o)) continue;
            out_obj_begin(o, nullptr);
            out_u64(o, "index", i, -6);
            out_text(o, "  ");
            if (slot[i]) out_hex(o, "slot", ctx_va(ctx, info->usages[slot[i] - 1].slot));
            else out_text(o, "%16s", "-");
            out_text(o, "  \"");
            out_str(o, "text", text);
            out_text(o, "\"\n");
            out_obj_end(o);
        }
        out_list_end(o);
        free(slot);
        pager_end(&pg, o, "strings");
        return true;
    }
    if (!strcmp(list, "usages")) {
        out_list_begin(o, "usages");
        for (u32 i = 0; i < info->usage_count; ++i) {
            const Il2Usage& u = info->usages[i];
            il2_usage_name(info, &u, name, sizeof(name));
            if (!text_matches(name, filter) || !pager_take(&pg, o)) continue;
            out_obj_begin(o, nullptr);
            out_hex(o, "slot", ctx_va(ctx, u.slot));
            out_text(o, "  ");
            out_str(o, "kind", u.kind < ARRAY_COUNT(k_usage_kind) ? k_usage_kind[u.kind] : "?", -10);
            out_text(o, "  ");
            out_str(o, "name", name);
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
        pager_end(&pg, o, "usages");
        return true;
    }
    return out_error(o, "unknown list '%s' (images, classes, methods, strings, usages)", list);
}

static const CmdDesc s_il2cpp = { "il2cpp_info", "il2cpp",
                                  "Unity IL2CPP metadata: summary, or images / classes / methods / strings / usages",
                                  CG_PROGRAM, CMD_ARGS(s_il2_args), CMD_PAGED, cmd_il2cpp };
CMD_REGISTER(s_il2cpp);
