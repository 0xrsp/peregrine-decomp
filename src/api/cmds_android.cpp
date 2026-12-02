// `xml`: Android binary XML (AndroidManifest.xml, res/**/*.xml inside an apk, or a standalone binary XML file) as
// text XML, references named through the apk's resources.arsc (docs/MANAGED.md §3.3); --tree prints the aapt2
// `dump xmltree` view (resource ids, typed values, raw strings).
#include "api/api.h"
#include "fmt/android/apk.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include "core/file.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const ArgDesc s_xml_args[] = {
    { "path", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "apk / xapk / apks, or a binary XML file" },
    { "member", ARG_STRING, 0, "Binary XML member (default AndroidManifest.xml; '!' between nesting levels)" },
    { "tree", ARG_BOOL, 0, "aapt2 xmltree view: namespaces, elements, attributes with resource ids and typed values" },
};

static bool cmd_xml(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* path = arg_str(args, "path");
    const char* member = arg_str(args, "member");
    if ((!member || !*member) && ctx->load.member && ctx->load.member[0]) member = ctx->load.member;
    wchar_t w[1024];
    MappedFile f;
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path) || !file_map(&f, w)) return out_error(o, "%s: can't open the file", path);
    Arena arena;
    if (!arena_init(&arena, 16 * GiB)) { file_unmap(&f); return out_error(o, "out of address space"); }
    bool ok = false;
    char err[256] = "";
    const u8* d = f.data;
    u64 n = f.size;
    ApkView view = {};
    bool have_view = false;
    char shown[600];
    snprintf(shown, sizeof(shown), "%s", member && *member ? member : "AndroidManifest.xml");
    if (!axml_detect(d, n)) {
        // A container: the member (default: the manifest of the apk / base apk); references through its apk.
        have_view = apk_view_from_bytes(d, n, &arena, &view);
        if (member && *member) {
            const char* bang = strrchr(member, '!');
            if (bang) {                                         // resources of the apk the member is in
                char outer[512];
                snprintf(outer, sizeof(outer), "%.*s", (int)(bang - member), member);
                const u8* od;
                u64 on;
                ApkView inner;
                if (ct_open_member(f.data, f.size, outer, &arena, &od, &on, err, sizeof(err)) && apk_view_from_bytes(od, on, &arena, &inner)) {
                    view = inner;
                    have_view = true;
                }
            }
            if (!ct_open_member(f.data, f.size, member, &arena, &d, &n, err, sizeof(err))) goto done;
        } else if (have_view && view.have_manifest) {
            u64 len = 0;
            char* text = o->json || !arg_bool(args, "tree") ? axml_to_xml(&view.manifest, &len, view.have_arsc ? apk_resolve_ref : nullptr, &view.arsc)
                                                            : axml_to_tree(&view.manifest, &len);
            if (!text) { snprintf(err, sizeof(err), "out of memory"); goto done; }
            out_json_str(o, "member", shown);
            out_json_str(o, "xml", text);
            out_text(o, "%s", text);
            free(text);
            ok = true;
            goto done;
        } else {
            snprintf(err, sizeof(err), "no AndroidManifest.xml (give --member <binary xml member>)");
            goto done;
        }
    }
    {
        AxmlDoc doc;
        if (!axml_parse(d, n, &arena, &doc)) { snprintf(err, sizeof(err), "%s: not Android binary XML", shown); goto done; }
        u64 len = 0;
        char* text = arg_bool(args, "tree") ? axml_to_tree(&doc, &len)
                                            : axml_to_xml(&doc, &len, have_view && view.have_arsc ? apk_resolve_ref : nullptr, &view.arsc);
        if (!text) { snprintf(err, sizeof(err), "out of memory"); goto done; }
        out_json_str(o, "member", shown);
        out_json_str(o, "xml", text);
        if (doc.warnings[0]) out_json_str(o, "warnings", doc.warnings);
        out_text(o, "%s", text);
        if (doc.warnings[0]) out_text(o, "<!-- warnings: %s -->\n", doc.warnings);
        free(text);
        ok = true;
    }
done:
    arena_free(&arena);
    file_unmap(&f);
    return ok ? true : out_error(o, "%s", err[0] ? err : "failed");
}

static const CmdDesc s_xml = { "android_xml", "xml",
                               "Android binary XML (AndroidManifest.xml, res/*.xml) as text XML (--member, --tree for the aapt2 view)",
                               CG_PROGRAM, CMD_ARGS(s_xml_args), CMD_NO_PROGRAM, cmd_xml };
CMD_REGISTER(s_xml);
