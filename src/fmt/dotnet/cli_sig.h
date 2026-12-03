#pragma once
// ECMA-335 signatures (II.23.2) decoded on demand into ilasm syntax ("instance void [System.Console]System.Console::
// WriteLine(string)", "class Gen`1<int32>", "!!0[]"), type-name pretty printing for TypeDef / TypeRef / TypeSpec
// tokens, and custom-attribute value blobs (II.23.3: fixed + named arguments). Nothing is stored decoded; recursion
// (generic arguments, arrays, modifiers, function pointers, nested types) is capped.
#include "fmt/dotnet/cli_meta.h"

// Bounded text writer (truncates; `full` set when something didn't fit).
struct CliOut {
    char* buf;
    u32 cap, n;
    bool full;
};
inline CliOut cli_out(char* buf, u32 cap) { if (cap) buf[0] = 0; return CliOut{ buf, cap, 0, false }; }
void cli_put(CliOut* o, const char* s, u32 len = 0xFFFFFFFFu);
void cli_putf(CliOut* o, const char* fmt, ...);

// Generic context for !N / !!N names: the TypeDef and MethodDef rows whose GenericParam names apply (0 = none:
// printed as numbers, as ildasm does for member references).
struct CliGenCtx {
    u32 type_rid;
    u32 method_rid;
};

// Name of a TypeDef / TypeRef / TypeSpec / ExportedType token: "[mscorlib]System.Object", "Ns.Outer/Inner",
// TypeSpec: its signature ("class Gen`1<string>", "!!0[]"). `ctx` may be null.
void cli_type_tok(CliOut* o, const CliMeta* m, u32 tok, const CliGenCtx* ctx);
// Full name in reflection style for lookups ("Ns.Outer+Inner"), TypeDef / TypeRef only.
void cli_type_fullname(CliOut* o, const CliMeta* m, u32 tok);
// TypeDef row of the type enclosing `rid` (NestedClass), 0 if none.
u32 cli_enclosing(const CliMeta* m, u32 typedef_rid);

// One Type in a signature at *p (advanced past it). False when malformed (output may be partial).
bool cli_sig_type(CliOut* o, const CliMeta* m, const u8** p, const u8* end, const CliGenCtx* ctx);

enum CliCallConv : u8 {
    CLI_CC_DEFAULT = 0, CLI_CC_C = 1, CLI_CC_STDCALL = 2, CLI_CC_THISCALL = 3, CLI_CC_FASTCALL = 4, CLI_CC_VARARG = 5,
    CLI_CC_FIELD = 6, CLI_CC_LOCAL = 7, CLI_CC_PROPERTY = 8, CLI_CC_UNMANAGED = 9, CLI_CC_GENERICINST = 0x0A,
    CLI_CC_GENERIC = 0x10, CLI_CC_HASTHIS = 0x20, CLI_CC_EXPLICITTHIS = 0x40,
};

struct CliMethodSig {
    u8 conv;                    // first byte
    u32 gen_count;              // generic parameters (CLI_CC_GENERIC)
    u32 param_count;
    const u8* ret;              // return type
    const u8* end;
};
// Method / property / standalone method signature header. False when the blob isn't one.
bool cli_method_sig(const u8* p, u32 n, CliMethodSig* s);
// "instance vararg void " (calling convention + return type + space).
bool cli_sig_prefix(CliOut* o, const CliMeta* m, const CliMethodSig* s, const CliGenCtx* ctx);
// "(int32, string, ..., int32)" (parameters, vararg sentinel as "...").
bool cli_sig_params(CliOut* o, const CliMeta* m, const CliMethodSig* s, const CliGenCtx* ctx);
// Whole signature blob as text with `name` in the middle: "instance void Name(int32)" / field: "int32 Name" /
// locals: "(int32, object)" / typespec / methodspec "<int32>". Returns false when malformed (text so far kept).
bool cli_sig_text(CliOut* o, const CliMeta* m, const u8* p, u32 n, const char* name, const CliGenCtx* ctx);
// Same for a blob heap index.
bool cli_sig_blob(CliOut* o, const CliMeta* m, u32 blob, const char* name, const CliGenCtx* ctx);
// TypeSpec / bare type signature blob (parses directly as a Type without calling-convention guessing).
bool cli_type_sig_blob(CliOut* o, const CliMeta* m, u32 blob, const CliGenCtx* ctx);
// Element type of a field signature (first non-modifier byte), 0 when malformed.
u8 cli_field_elem(const CliMeta* m, u32 blob);

// Owner + member text of a MethodDef / MemberRef / MethodSpec / Field token as ildasm prints it in operands:
// "instance void [System.Console]System.Console::WriteLine(string)", "int32 Ns.T::field".
void cli_member_text(CliOut* o, const CliMeta* m, u32 tok, const CliGenCtx* ctx);

// Custom attribute value: "(string(\"x\"), int32(8)) {property P=bool(true)}" from the constructor token and value blob.
bool cli_ca_text(CliOut* o, const CliMeta* m, u32 ctor_tok, const u8* p, u32 n);
// First fixed argument of a custom attribute when it is a string (TargetFramework, InternalsVisibleTo ...).
bool cli_ca_first_string(const CliMeta* m, const u8* p, u32 n, char* buf, u32 cap);
// Type token of a custom attribute's constructor owner (TypeRef / TypeDef), 0 when unknown.
u32 cli_ca_type(const CliMeta* m, u32 ctor_tok);

// ilasm escaping of a UTF-16 string ("\n", "\"", non-ASCII as UTF-8) into `o`, quoted, at most max_units units.
void cli_put_utf16(CliOut* o, const u8* p, u32 units, u32 max_units);
