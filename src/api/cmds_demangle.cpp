// demangle: MSVC / Itanium / Rust names and x86 C decorations to readable text (src/demangle). Needs no program.
#include "api/api.h"
#include "demangle/demangle.h"
#include <string.h>

static const ArgDesc s_demangle_args[] = {
    { "names", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST,
      "Mangled names, separated by spaces (MSVC ?..., Itanium _Z..., Rust _R... / _ZN...h<hash>E, _f@8)" },
    { "name_only", ARG_BOOL, 0, "Only the qualified name: no parameters, return type, calling convention or access" },
};

namespace {

struct DemangleCmdRun {
    CmdOut* o;
    u32 flags;
};

}  // namespace

static void demangle_one(void* user, const char* word, u32 len) {
    DemangleCmdRun* r = (DemangleCmdRun*)user;
    static thread_local char out[16384];
    const bool ok = demangle_n(word, len, out, sizeof(out), r->flags | DEM_TRUNCATE);
    char name[2048];
    const u32 n = len < sizeof(name) - 1 ? len : (u32)sizeof(name) - 1;
    memcpy(name, word, n);
    name[n] = 0;
    out_obj_begin(r->o, nullptr);
    out_json_str(r->o, "mangled", name);
    out_json_str(r->o, "kind", demangle_kind_name(ok ? demangle_kind(name) : DEM_NONE));
    out_bool(r->o, "ok", ok);
    out_str(r->o, "demangled", ok ? out : name);    // like c++filt: names it can't demangle pass through
    out_text(r->o, "\n");
    out_obj_end(r->o);
}

static bool cmd_demangle(CmdCtx*, const CmdArgs* args, CmdOut* o) {
    DemangleCmdRun r = { o, arg_bool(args, "name_only") ? (u32)DEM_NAME_ONLY : 0u };
    out_list_begin(o, "names");
    const u32 n = arg_words(args, "names", demangle_one, &r);
    out_list_end(o);
    if (!n) return out_error(o, "no names given");
    return true;
}

static const CmdDesc s_demangle = { "demangle", "demangle", "Demangle C++ (MSVC, Itanium) and Rust symbol names",
                                    CG_PROGRAM, CMD_ARGS(s_demangle_args), CMD_NO_PROGRAM, cmd_demangle };
CMD_REGISTER(s_demangle);
