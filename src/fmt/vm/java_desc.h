#pragma once
// Java-family names, descriptors and generic signatures (JVM class files and dex share them; docs/MANAGED.md §2.5),
// as written in the file -> display form. Grammar: JVMS §4.2.1 (binary / internal names), §4.3 (descriptors),
// §4.7.9.1 (signatures). Every function bounds-checks its input, caps recursion and returns false (or 0) for malformed
// text; output is NUL-terminated and truncated to `cap`.
//
//   jd_type_display("java/lang/String")          -> java.lang.String
//   jd_type_display("Ljava/lang/String;")        -> java.lang.String
//   jd_type_display("[[I")                       -> int[][]
//   jd_method_desc("(I[Ljava/lang/String;)V", "main") -> void main(int, java.lang.String[])
//   jd_signature("<T:Ljava/lang/Object;>(Ljava/util/List<+TT;>;)TT;", JD_SIG_METHOD, "first")
//                                                -> <T extends java.lang.Object> T first(java.util.List<? extends T>)
#include "core/types.h"

enum JdSigKind : u8 { JD_SIG_CLASS, JD_SIG_METHOD, JD_SIG_FIELD };

// A class name as written: internal name ("java/lang/String", "a/b/Outer$Inner"), field descriptor
// ("Ljava/lang/String;", "[I", "J") or a dotted name. Returns the output length; 0 if malformed (output = input).
u32 jd_type_display(const char* s, u32 len, char* out, u32 cap);
// One field descriptor at the start of s: its display form; *consumed = chars used. False if malformed.
bool jd_field_desc(const char* s, u32 len, char* out, u32 cap, u32* consumed);
// Method descriptor "(params)ret" -> "ret name(params)" (name may be null: "ret (params)"). False if malformed.
bool jd_method_desc(const char* desc, u32 len, const char* name, char* out, u32 cap);
// Parameters of a method descriptor: count (0xFFFFFFFF if malformed); `slots` (may be null) = JVM argument slots
// (long / double take two); `ret` (may be null) = first char of the return descriptor ('V', 'I', 'L', '[' ...).
u32 jd_method_params(const char* desc, u32 len, u32* slots, char* ret);
// Generic signature (Signature attribute / dalvik.annotation.Signature) -> Java-like text:
//   class:  "<T extends B> extends S implements I1, I2" (prefixed by name when given)
//   method: "<T> R name(P1, P2) throws E"
//   field:  the type
bool jd_signature(const char* sig, u32 len, u8 kind, const char* name, char* out, u32 cap);
// Display name of a primitive descriptor char ('I' -> "int"), or null.
const char* jd_primitive_name(char c);
// Last component of a class name ("java/lang/String" -> "String", "Outer$Inner" stays), pointer into s.
const char* jd_simple_name(const char* s, u32 len, u32* out_len);
