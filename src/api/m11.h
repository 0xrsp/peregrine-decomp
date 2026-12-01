#pragma once
// Helpers shared by the search / patch / export command files (cmds_search.cpp, cmds_patch.cpp, cmds_export.cpp).
#include "api/api.h"
#include "core/file.h"
#include <stdio.h>
#include <string.h>

// Text of a string argument with its spacing kept: an MCP / --name string as is, CLI rest words joined by one space.
// Null when the argument isn't set.
inline const char* arg_text(const CmdArgs* a, const char* name, char* buf, u32 cap) {
    const CmdDesc* c = a->cmd;
    for (u32 k = 0; k < c->arg_count && k < MAX_ARGS; ++k) {
        if (strcmp(c->args[k].name, name)) continue;
        const ArgVal& v = a->v[k];
        if (!v.set) return nullptr;
        if (!v.list) return v.str;
        u32 n = 0;
        buf[0] = 0;
        for (u32 i = 0; i < v.count && n + 1 < cap; ++i)
            n += (u32)snprintf(buf + n, cap - n, "%s%s", i ? " " : "", v.list[i]);
        return buf;
    }
    return nullptr;
}

// Wide path of a UTF-8 argument.
inline void wide_path(const char* path, wchar_t* out, u32 cap) { wide_from_utf8(out, cap, path); }

// Writes an export to the `output` argument's file when given, else into the command output (text; JSON: a "text"
// member), cut at the context's output cap. cmds_export.cpp.
struct OutBuf;
bool m11_deliver(CmdCtx* ctx, const CmdArgs* args, OutBuf* ob, CmdOut* o, const char* what);

// ExportNames / CommentFn over the context's database (user names and comments win over the analysis').
const char* m11_name_at(void* user, Rva rva, char* buf, u32 cap);
const char* m11_func_name(void* user, u32 func, char* buf, u32 cap);
u32 m11_format_insn(void* user, Rva rva, char* buf, u32 cap);
const char* m11_comment(void* user, Rva rva, u8 kind);

// A decompiler set up like the `decompile` command (database / type-library prototypes, user names and variables,
// interprocedural types, inlining choices; default output options). cmds_decomp.cpp. False when out of memory.
struct Decompiler;
bool api_decomp_init(CmdCtx* ctx, Decompiler* d);
