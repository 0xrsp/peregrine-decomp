// ReadyToRun import cells: the ImportSections of the R2R header (READYTORUN_IMPORT_SECTION: cell range, flags, type,
// entry size, signature table; runtime readytorun.h) name every cell after its fixup signature (ReadyToRunFixupKind):
// method / virtual entries and P/Invoke targets by their MethodDef / MemberRef, type and field handles by their
// tokens, string handles by the literal, helpers by READYTORUN_HELPER_*. crossgen2 code calls every method and helper
// through such a cell (`call [rip+cell]`), so the names turn those calls into named calls (clr_load adds the cells as
// import symbols). Signatures use ECMA-335 compressed integers and type signatures; every read is bounds-checked and a
// cell whose signature does not decode keeps a generic name.
#include "fmt/dotnet/cli_module.h"
#include "fmt/dotnet/cli_sig.h"
#include "core/arena.h"
#include "core/vec.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 R2R_MAX_CELLS = 1u << 20;
constexpr u32 R2R_MAX_THUNKS = 1u << 16;

const u8* r2_at(const Image* img, Rva rva, u32 n) {
    return rva < img->mem_size && n <= img->mem_size - rva ? img->mem + rva : nullptr;
}

u32 r2_rd32(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }
u64 r2_rd64(const u8* p) { return (u64)r2_rd32(p) | (u64)r2_rd32(p + 4) << 32; }

// READYTORUN_HELPER_* names (audited against .NET 8/9/10 src/coreclr/inc/readytorun.h), null when unknown.
const char* helper_name(u32 id) {
    switch (id) {
        case 0x01: return "Module";
        case 0x02: return "GSCookie";
        case 0x03: return "IndirectTrapThreads";
        case 0x08: return "DelayLoad_MethodCall";
        case 0x10: return "DelayLoad_Helper";
        case 0x11: return "DelayLoad_Helper_Obj";
        case 0x12: return "DelayLoad_Helper_ObjObj";
        case 0x20: return "Throw";
        case 0x21: return "Rethrow";
        case 0x22: return "Overflow";
        case 0x23: return "RngChkFail";
        case 0x24: return "FailFast";
        case 0x25: return "ThrowNullRef";
        case 0x26: return "ThrowDivZero";
        case 0x27: return "ThrowExact";
        case 0x28: return "ThrowArgument";
        case 0x29: return "ThrowArgumentOutOfRange";
        case 0x2A: return "ThrowPlatformNotSupported";
        case 0x2B: return "ThrowNotImplemented";
        case 0x30: return "WriteBarrier";
        case 0x31: return "CheckedWriteBarrier";
        case 0x32: return "ByRefWriteBarrier";
        case 0x33: return "BulkWriteBarrier";
        case 0x38: return "Stelem_Ref";
        case 0x39: return "Ldelema_Ref";
        case 0x3E: return "MemZero";
        case 0x3F: return "MemSet";
        case 0x40: return "NativeMemSet";
        case 0x41: return "MemCpy";
        case 0x42: return "PInvokeBegin";
        case 0x43: return "PInvokeEnd";
        case 0x44: return "GCPoll";
        case 0x45: return "ReversePInvokeEnter";
        case 0x46: return "ReversePInvokeExit";
        case 0x47: return "DebugBreak";
        case 0x48: return "VerifyByRef";
        case 0x49: return "StackProbe";
        case 0x50: return "GetString";
        case 0x54: return "GetRuntimeTypeHandle";
        case 0x55: return "GetRuntimeMethodHandle";
        case 0x56: return "GetRuntimeFieldHandle";
        case 0x58: return "Box";
        case 0x59: return "Box_Nullable";
        case 0x5A: return "Unbox";
        case 0x5B: return "Unbox_Nullable";
        case 0x5C: return "NewMultiDimArr";
        case 0x5D: return "Unbox_TypeTest";
        case 0x60: return "NewObject";
        case 0x61: return "NewArray";
        case 0x62: return "CheckCastAny";
        case 0x63: return "CheckInstanceAny";
        case 0x64: return "GenericGcStaticBase";
        case 0x65: return "GenericNonGcStaticBase";
        case 0x66: return "GenericGcTlsBase";
        case 0x67: return "GenericNonGcTlsBase";
        case 0x68: return "VirtualFuncPtr";
        case 0x69: return "IsInstanceOfException";
        case 0x6A: return "NewMaybeFrozenArray";
        case 0x6B: return "NewMaybeFrozenObject";
        case 0xC0: return "LMul";
        case 0xC1: return "LMulOfv";
        case 0xC2: return "ULMulOvf";
        case 0xC3: return "LDiv";
        case 0xC4: return "LMod";
        case 0xC5: return "ULDiv";
        case 0xC6: return "ULMod";
        case 0xC7: return "LLsh";
        case 0xC8: return "LRsh";
        case 0xC9: return "LRsz";
        case 0xCA: return "Lng2Dbl";
        case 0xCB: return "ULng2Dbl";
        case 0xD0: return "Dbl2Int";
        case 0xD1: return "Dbl2IntOvf";
        case 0xD2: return "Dbl2Lng";
        case 0xD3: return "Dbl2LngOvf";
        case 0xD4: return "Dbl2UInt";
        case 0xD5: return "Dbl2UIntOvf";
        case 0xD6: return "Dbl2ULng";
        case 0xD7: return "Dbl2ULngOvf";
        case 0xE0: return "DblRem";
        case 0xE1: return "FltRem";
        case 0xF0: return "PersonalityRoutine";
        case 0xF1: return "PersonalityRoutineFilterFunclet";
        case 0xF8: return "MonitorEnter";
        case 0xF9: return "MonitorExit";
        case 0x100: return "WriteBarrier_EAX";
        case 0x101: return "WriteBarrier_EBX";
        case 0x102: return "WriteBarrier_ECX";
        case 0x103: return "WriteBarrier_ESI";
        case 0x104: return "WriteBarrier_EDI";
        case 0x105: return "WriteBarrier_EBP";
        case 0x106: return "CheckedWriteBarrier_EAX";
        case 0x107: return "CheckedWriteBarrier_EBX";
        case 0x108: return "CheckedWriteBarrier_ECX";
        case 0x109: return "CheckedWriteBarrier_ESI";
        case 0x10A: return "CheckedWriteBarrier_EDI";
        case 0x10B: return "CheckedWriteBarrier_EBP";
        case 0x112: return "GetCurrentManagedThreadId";
        default: return nullptr;
    }
}

// Fixup kinds by value 0x10 .. 0x36 (ReadyToRunFixupKind), for cells whose payload is not named further.
const char* const KIND_NAMES[] = {
    "TypeHandle", "MethodHandle", "FieldHandle", "MethodEntry", "MethodEntry_DefToken", "MethodEntry_RefToken",
    "VirtualEntry", "VirtualEntry_DefToken", "VirtualEntry_RefToken", "VirtualEntry_Slot", "Helper", "StringHandle",
    "NewObject", "NewArray", "IsInstanceOf", "ChkCast", "FieldAddress", "CctorTrigger", "StaticBaseNonGC",
    "StaticBaseGC", "ThreadStaticBaseNonGC", "ThreadStaticBaseGC", "FieldBaseOffset", "FieldOffset", "TypeDictionary",
    "MethodDictionary", "Check_TypeLayout", "Check_FieldOffset", "DelegateCtor", "DeclaringTypeHandle",
    "IndirectPInvokeTarget", "PInvokeTarget", "Check_InstructionSetSupport", "Verify_FieldOffset", "Verify_TypeLayout",
    "Check_VirtualFunctionOverride", "Verify_VirtualFunctionOverride", "Check_IL_Body", "Verify_IL_Body",
};

// Type name without the resolution scope ("System.String", "Peregrine.Hello.Person"); TypeSpecs as signatures.
void type_name(CliOut* o, const CliMeta* md, u32 tok) {
    const u8 t = cli_tok_table(tok);
    if ((t == CLT_TYPEDEF || t == CLT_TYPEREF) && cli_tok_valid(md, tok)) cli_type_fullname(o, md, tok);
    else if (cli_tok_valid(md, tok)) cli_type_tok(o, md, tok, nullptr);
    else cli_putf(o, "token_%08X", tok);
}

// "Owner::Name" of a MethodDef / Field / MemberRef token.
void member_name(CliOut* o, const CliModule* c, u32 tok) {
    const CliMeta* md = &c->meta;
    if (!cli_tok_valid(md, tok)) { cli_putf(o, "token_%08X", tok); return; }
    const u32 rid = cli_tok_rid(tok);
    switch (cli_tok_table(tok)) {
        case CLT_METHODDEF:
            if (const u32 t = c->method_type[rid - 1]) { type_name(o, md, cli_tok(CLT_TYPEDEF, t)); cli_put(o, "::"); }
            cli_put(o, cli_string(md, cli_cell(md, CLT_METHODDEF, rid, 3)));
            break;
        case CLT_FIELD:
            if (const u32 t = c->field_type[rid - 1]) { type_name(o, md, cli_tok(CLT_TYPEDEF, t)); cli_put(o, "::"); }
            cli_put(o, cli_string(md, cli_cell(md, CLT_FIELD, rid, 1)));
            break;
        case CLT_MEMBERREF: {
            const u32 parent = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(md, CLT_MEMBERREF, rid, 0));
            if (cli_tok_table(parent) == CLT_METHODDEF) { member_name(o, c, parent); break; }   // vararg call site
            if (parent && cli_tok_table(parent) != CLT_MODULEREF) { type_name(o, md, parent); cli_put(o, "::"); }
            cli_put(o, cli_string(md, cli_cell(md, CLT_MEMBERREF, rid, 1)));
            break;
        }
        default: cli_putf(o, "token_%08X", tok);
    }
}

// READYTORUN_METHOD_SIG_* / READYTORUN_FIELD_SIG_* flags.
enum : u32 {
    SIG_UNBOXING_STUB = 0x01,
    SIG_INSTANTIATING_STUB = 0x02,
    SIG_METHOD_INST = 0x04,
    SIG_SLOT_OR_INDEX = 0x08,
    SIG_MEMBERREF = 0x10,
    SIG_CONSTRAINED = 0x20,
    SIG_OWNER_TYPE = 0x40,
    SIG_UPDATE_CONTEXT = 0x80,
};

// External assembly name for a 1-based R2R module index (ModuleOverride / UpdateContext / MODULE_ZAPSIG):
// resolves via CLT_ASSEMBLYREF in the primary metadata first, then ManifestMetadata (section 112).
const char* module_name(const CliModule* c, u32 module, char* buf, u32 cap) {
    if (!module) return "";
    const u32 n_main = cli_rows(&c->meta, CLT_ASSEMBLYREF);
    if (module <= n_main) {
        const char* s = cli_string(&c->meta, cli_cell(&c->meta, CLT_ASSEMBLYREF, module, 6));
        if (s && s[0]) return s;
    } else if (c->has_r2r_manifest) {
        const u32 rem = module - n_main;
        if (rem <= cli_rows(&c->r2r_manifest, CLT_ASSEMBLYREF)) {
            const char* s = cli_string(&c->r2r_manifest, cli_cell(&c->r2r_manifest, CLT_ASSEMBLYREF, rem, 6));
            if (s && s[0]) return s;
        }
    }
    snprintf(buf, cap, "module%u", module);
    return buf;
}

// A type signature; ELEMENT_TYPE_MODULE_ZAPSIG (0x3F) + module index switches to another module's tokens.
bool type_sig(CliOut* o, const CliModule* c, const u8** p, const u8* end) {
    if (*p < end && **p == 0x3F) {
        ++*p;
        u32 module = 0;
        if (!cli_uncompress(p, end, &module)) return false;
        if (module) {
            char mb[64];
            const char* mname = module_name(c, module, mb, sizeof(mb));
            if (*p >= end) return false;
            const u8 et = *(*p)++;
            u32 coded = 0;
            if ((et == 0x11 || et == 0x12) && cli_uncompress(p, end, &coded)) {
                const u32 tok = cli_coded_token(CLC_TYPEDEFORREF, coded);
                cli_putf(o, "%s::type_%08X", mname, tok ? tok : coded);
                return true;
            }
            return false;
        }
    }
    return cli_sig_type(o, &c->meta, p, end, nullptr);
}

// A method (field = false) or field signature: flags [module] [owner type] (token | slot / index) [method inst] [constrained].
// The owner type, when present, replaces the token's own owner.
bool member_sig(CliOut* o, const CliModule* c, const u8** p, const u8* end, bool field) {
    u32 flags = 0, v = 0, mod_idx = 0;
    if (!cli_uncompress(p, end, &flags)) return false;
    if (flags & SIG_UPDATE_CONTEXT) {              // the tokens are another module's
        if (!cli_uncompress(p, end, &mod_idx)) return false;
    }
    char owner[400];
    CliOut ow = cli_out(owner, sizeof(owner));
    if ((flags & SIG_OWNER_TYPE) && !type_sig(&ow, c, p, end)) return false;
    if (!cli_uncompress(p, end, &v)) return false;
    if (flags & SIG_SLOT_OR_INDEX) {
        if (ow.n) cli_putf(o, "%s::%s_%u", owner, field ? "field" : "slot", v);
        else if (mod_idx) {
            char mb[64];
            cli_putf(o, "%s::%s_%u", module_name(c, mod_idx, mb, sizeof(mb)), field ? "field" : "slot", v);
        } else {
            cli_putf(o, "?::%s_%u", field ? "field" : "slot", v);
        }
    } else if (mod_idx) {
        char mb[64];
        const char* mname = module_name(c, mod_idx, mb, sizeof(mb));
        const u32 tok = cli_tok(flags & SIG_MEMBERREF ? CLT_MEMBERREF : field ? CLT_FIELD : CLT_METHODDEF, v);
        if (ow.n) cli_putf(o, "%s::%s_%08X", owner, mname, tok);
        else cli_putf(o, "%s::token_%08X", mname, tok);
    } else {
        const u32 tok = cli_tok(flags & SIG_MEMBERREF ? CLT_MEMBERREF : field ? CLT_FIELD : CLT_METHODDEF, v);
        if (!ow.n) {
            member_name(o, c, tok);
        } else {
            cli_put(o, owner);
            cli_put(o, "::");
            char m[400];
            CliOut mo = cli_out(m, sizeof(m));
            member_name(&mo, c, tok);
            const char* colon = strstr(m, "::");
            cli_put(o, colon ? colon + 2 : m);
        }
    }
    if (!field && (flags & SIG_METHOD_INST)) {
        u32 nargs = 0;
        if (!cli_uncompress(p, end, &nargs) || nargs > 32) return false;
        cli_put(o, "<");
        for (u32 i = 0; i < nargs; ++i) {
            if (i) cli_put(o, ", ");
            if (!type_sig(o, c, p, end)) return false;
        }
        cli_put(o, ">");
    }
    if (!field && (flags & SIG_CONSTRAINED)) {
        char cb[256];
        CliOut co = cli_out(cb, sizeof(cb));
        type_sig(&co, c, p, end);
    }
    return true;
}

// "aPeregrineHelloFixture": the analysis' naming of string literals, for the cell holding the literal's handle.
void string_name(CliOut* o, const CliMeta* md, u32 idx) {
    const u8* s;
    u32 units;
    if (!cli_us(md, idx, &s, &units)) { cli_putf(o, "StringHandle_%X", idx); return; }
    cli_put(o, "a");
    bool upper = true;
    u32 n = 0;
    for (u32 i = 0; i < units && n < 24; ++i) {
        const u16 ch = (u16)(s[i * 2] | s[i * 2 + 1] << 8);
        const bool alnum = (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
        if (!alnum) { upper = true; continue; }
        char x = (char)ch;
        if (upper && x >= 'a' && x <= 'z') x = (char)(x - 32);
        cli_put(o, &x, 1);
        upper = false;
        ++n;
    }
    if (!n) cli_putf(o, "sc_%X", idx);           // no letters: "asc_<offset>"
}

// Display form of a name: ilasm's "class " / "valuetype " and "[assembly]" scopes dropped
// ("System.Collections.Generic.List`1<Peregrine.Hello.Person>::Add").
u32 tidy(char* s) {
    char* w = s;
    for (const char* r = s; *r;) {
        if (!strncmp(r, "class ", 6)) { r += 6; continue; }
        if (!strncmp(r, "valuetype ", 10)) { r += 10; continue; }
        if (*r == '[') {
            const char* e = strchr(r, ']');
            const char c = r[1];
            const bool is_scope = e && e > r + 1 && ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_');
            if (is_scope) { r = e + 1; continue; }
        }
        *w++ = *r++;
    }
    *w = 0;
    return (u32)(w - s);
}

// Name of one cell from its fixup signature; *call = the code calls through it.
void cell_name(CliOut* o, const CliModule* c, const u8* p, const u8* end, bool* call) {
    *call = false;
    if (p >= end) return;
    u8 kind = *p++;
    if (kind & 0x80) {                           // READYTORUN_FIXUP_ModuleOverride: the tokens are another module's
        u32 module = 0;
        if (!cli_uncompress(&p, end, &module)) return;
        kind &= 0x7F;
        if (module) {
            char mb[64];
            const char* mname = module_name(c, module, mb, sizeof(mb));
            const char* kname = kind >= 0x10 && kind - 0x10 < ARRAY_COUNT(KIND_NAMES) ? KIND_NAMES[kind - 0x10] : "fixup";
            *call = (kind >= 0x13 && kind <= 0x19) || (kind >= 0x1C && kind <= 0x1F) || (kind >= 0x21 && kind <= 0x25) ||
                    kind == 0x2C || kind == 0x2F;
            u32 v = 0;
            if ((kind == 0x14 || kind == 0x15 || kind == 0x17 || kind == 0x18 || kind == 0x1B) && cli_uncompress(&p, end, &v))
                cli_putf(o, "%s::%s_%X", mname, kname, v);
            else
                cli_putf(o, "%s@%s", kname, mname);
            return;
        }
    }
    const CliMeta* md = &c->meta;
    const u32 start = o->n;
    u32 v;
    bool ok = false;
    switch (kind) {
        case 0x13: case 0x16:                    // MethodEntry / VirtualEntry: a method signature
            *call = true;
            ok = member_sig(o, c, &p, end, false);
            break;
        case 0x14: case 0x17:                    // ..._DefToken
            *call = true;
            if ((ok = cli_uncompress(&p, end, &v))) member_name(o, c, cli_tok(CLT_METHODDEF, v));
            break;
        case 0x15: case 0x18:                    // ..._RefToken
            *call = true;
            if ((ok = cli_uncompress(&p, end, &v))) member_name(o, c, cli_tok(CLT_MEMBERREF, v));
            break;
        case 0x2F:                               // PInvokeTarget
            *call = true;
            ok = member_sig(o, c, &p, end, false);
            break;
        case 0x2E:                               // IndirectPInvokeTarget: the cell holds the target's address
            if ((ok = member_sig(o, c, &p, end, false))) cli_put(o, "::$PInvokeTarget");
            break;
        case 0x1A:                               // Helper
            if ((ok = cli_uncompress(&p, end, &v))) {
                const char* h = helper_name(v);
                *call = v != 0x01 && v != 0x02 && v != 0x03;
                if (h) cli_putf(o, "R2R_%s", h);
                else cli_putf(o, "R2R_Helper_%02X", v);
            }
            break;
        case 0x1B:                               // StringHandle: #US offset
            if ((ok = cli_uncompress(&p, end, &v))) string_name(o, md, v);
            break;
        case 0x11:                               // MethodHandle
            if ((ok = member_sig(o, c, &p, end, false))) cli_put(o, "::$MethodHandle");
            break;
        case 0x12: case 0x20: case 0x26: case 0x27:      // FieldHandle / FieldAddress / FieldBaseOffset / FieldOffset
            if ((ok = member_sig(o, c, &p, end, true))) cli_putf(o, "::$%s", KIND_NAMES[kind - 0x10]);
            break;
        case 0x10: case 0x1C: case 0x1D: case 0x1E: case 0x1F: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25:
        case 0x28: case 0x2D:                    // type-handle family: a type signature
            // Allocation, cast, class-constructor and static-base cells are called (delay-load helpers per type).
            *call = (kind >= 0x1C && kind <= 0x1F) || (kind >= 0x21 && kind <= 0x25);
            if ((ok = type_sig(o, c, &p, end))) cli_putf(o, "::$%s", KIND_NAMES[kind - 0x10]);
            break;
        case 0x2C:                               // DelegateCtor: method signature + delegate type
            *call = true;
            if ((ok = member_sig(o, c, &p, end, false))) cli_put(o, "::$DelegateCtor");
            break;
        default: break;
    }
    if (!ok) {
        o->n = start;
        if (start < o->cap) o->buf[start] = 0;
        if (kind >= 0x10 && kind - 0x10 < ARRAY_COUNT(KIND_NAMES)) cli_putf(o, "R2R_%s", KIND_NAMES[kind - 0x10]);
        else cli_putf(o, "R2R_Fixup_%02X", kind);
    }
}

const CliR2rCell* find_cell(const CliR2rCell* cells, u32 ncells, Rva rva) {
    for (u32 i = 0; i < ncells; ++i)
        if (cells[i].rva == rva) return &cells[i];
    return nullptr;
}

bool in_exec_seg(const Image* img, Rva rva) {
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment& s = img->segs[i];
        if ((s.flags & SEG_EXEC) && rva >= s.rva && rva - s.rva < s.vsize) return true;
    }
    return false;
}

}  // namespace

u32 cli_r2r_cells(const CliModule* c, Arena* arena, CliR2rCell** out) {
    *out = nullptr;
    const Image* img = c->img;
    if (!c->r2r || !c->r2r_imports || !img) return 0;
    const u32 nsec = c->r2r_imports_size / 20;
    u64 total = 0;
    for (u32 s = 0; s < nsec && s < 256; ++s) {
        const u8* h = r2_at(img, c->r2r_imports + s * 20, 20);
        if (!h || !h[11] || !r2_rd32(h + 12)) continue;
        total += r2_rd32(h + 4) / h[11];
    }
    if (!total || total > R2R_MAX_CELLS) return 0;
    CliR2rCell* cells = arena_push_array<CliR2rCell>(arena, (u32)total);
    if (!cells) return 0;
    u32 n = 0;
    char buf[1024];
    for (u32 s = 0; s < nsec && s < 256; ++s) {
        const u8* h = r2_at(img, c->r2r_imports + s * 20, 20);
        if (!h) break;
        const Rva cell0 = r2_rd32(h), size = r2_rd32(h + 4), sigs = r2_rd32(h + 12);
        const u8 esize = h[11];
        if (!esize || !sigs) continue;
        for (u32 i = 0; i < size / esize && n < total; ++i) {
            const u64 sp_off = (u64)sigs + (u64)i * 4;
            const u64 cell_off = (u64)cell0 + (u64)i * esize;
            if (sp_off > img->mem_size || cell_off > img->mem_size) break;
            const u8* sp = r2_at(img, (Rva)sp_off, 4);
            if (!sp) break;
            const Rva sig = r2_rd32(sp);
            const u8* p = r2_at(img, sig, 1);
            if (!p || !r2_at(img, (Rva)cell_off, esize)) continue;
            const u8* end = img->mem + img->mem_size;
            if ((u64)(end - p) > 4096) end = p + 4096;
            CliOut o = cli_out(buf, sizeof(buf));
            bool call;
            cell_name(&o, c, p, end, &call);
            if (!o.n) continue;
            CliR2rCell& x = cells[n++];
            x.rva = (Rva)cell_off;
            x.call = call;
            const u32 len = tidy(buf);
            x.name = arena_strdup(arena, buf, len);
        }
    }
    *out = cells;
    return n;
}

u32 cli_r2r_thunks(const CliModule* c, const CliR2rCell* cells, u32 ncells, Arena* arena, CliR2rThunk** out) {
    *out = nullptr;
    const Image* img = c ? c->img : nullptr;
    if (!c || !c->r2r || !img || !cells || !ncells || img->arch != ARCH_X64) return 0;
    Vec<CliR2rThunk> thunks = {};
    char nb[1088];
    auto has_rva = [&](Rva r) {
        for (u32 i = 0; i < thunks.count; ++i)
            if (thunks.data[i].rva == r) return true;
        return false;
    };
    auto name_count = [&](const char* base) {
        u32 cnt = 0;
        const size_t bl = strlen(base);
        for (u32 i = 0; i < thunks.count; ++i)
            if (!strncmp(thunks.data[i].name, base, bl) && !strncmp(thunks.data[i].name + bl, "$thunk", 6)) ++cnt;
        return cnt;
    };
    // 1. DelayLoadMethodCallThunks (section 106): each x64 stub ends with `FF 25 <disp32>` (`jmp [rip+cell]`).
    if (c->r2r_thunks && c->r2r_thunks_size) {
        const u8* sec = r2_at(img, c->r2r_thunks, c->r2r_thunks_size);
        u32 off = 0;
        while (sec && off < c->r2r_thunks_size && thunks.count < R2R_MAX_THUNKS) {
            while (off < c->r2r_thunks_size && (sec[off] == 0xCC || sec[off] == 0x90)) ++off;
            if (off >= c->r2r_thunks_size) break;
            const u32 start = off;
            const u32 limit = start + 48 < c->r2r_thunks_size ? start + 48 : c->r2r_thunks_size;
            u32 found_end = 0;
            const CliR2rCell* target = nullptr;
            for (u32 pos = start; pos + 6 <= limit; ++pos) {
                if (sec[pos] != 0xFF || sec[pos + 1] != 0x25) continue;
                const i32 disp = (i32)r2_rd32(sec + pos + 2);
                const i64 cell_rva = (i64)c->r2r_thunks + (i64)pos + 6 + (i64)disp;
                if (cell_rva <= 0 || cell_rva >= (i64)img->mem_size) continue;
                target = find_cell(cells, ncells, (Rva)cell_rva);
                if (target && target->name && target->name[0]) {
                    found_end = pos + 6;
                    break;
                }
            }
            if (!found_end || !target) break;
            const u32 dup = name_count(target->name);
            if (!dup) snprintf(nb, sizeof(nb), "%s$thunk", target->name);
            else snprintf(nb, sizeof(nb), "%s$thunk_%u", target->name, dup);
            const char* nm = arena_strdup(arena, nb, strlen(nb));
            if (nm && !has_rva(c->r2r_thunks + start))
                vec_push(&thunks, CliR2rThunk{ c->r2r_thunks + start, found_end - start, nm });
            off = found_end;
        }
    }
    // 2. Unique per-cell delay-load stubs: cells whose initial 64-bit pointer uniquely targets an executable stub.
    if (c->r2r_imports && ncells <= R2R_MAX_CELLS) {
        struct StubRef { Rva target; u32 cell_idx; u32 count; };
        Vec<StubRef> refs = {};
        for (u32 i = 0; i < ncells; ++i) {
            if (!cells[i].call || !cells[i].name || !cells[i].name[0]) continue;
            const u8* cp = r2_at(img, cells[i].rva, 8);
            if (!cp) continue;
            const u64 va = r2_rd64(cp);
            if (va < img->base || va - img->base >= img->mem_size) continue;
            const Rva trva = (Rva)(va - img->base);
            if (has_rva(trva) || !in_exec_seg(img, trva)) continue;
            bool seen = false;
            for (u32 k = 0; k < refs.count; ++k)
                if (refs.data[k].target == trva) { ++refs.data[k].count; seen = true; break; }
            if (!seen && refs.count < R2R_MAX_THUNKS) vec_push(&refs, StubRef{ trva, i, 1 });
        }
        for (u32 k = 0; k < refs.count && thunks.count < R2R_MAX_THUNKS; ++k) {
            if (refs.data[k].count != 1) continue;       // shared helper stubs already named in step 1
            const CliR2rCell& cell = cells[refs.data[k].cell_idx];
            snprintf(nb, sizeof(nb), "%s$thunk", cell.name);
            const char* nm = arena_strdup(arena, nb, strlen(nb));
            if (nm) vec_push(&thunks, CliR2rThunk{ refs.data[k].target, 0, nm });
        }
        vec_free(&refs);
    }
    if (!thunks.count) { vec_free(&thunks); return 0; }
    CliR2rThunk* res = arena_push_array<CliR2rThunk>(arena, thunks.count);
    if (!res) { vec_free(&thunks); return 0; }
    memcpy(res, thunks.data, (size_t)thunks.count * sizeof(CliR2rThunk));
    const u32 n = thunks.count;
    vec_free(&thunks);
    *out = res;
    return n;
}
