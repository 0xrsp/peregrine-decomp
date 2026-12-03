// First-class language presentation for managed and bytecode formats (decomp/class_fmt.h).
#include "decomp/class_fmt.h"
#include "fmt/dotnet/cli_module.h"
#include "fmt/dotnet/cli_sig.h"
#include "fmt/java/jvm_module.h"
#include "fmt/python/pyc_internal.h"
#include "fmt/vm/dex.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/java_desc.h"
#include "fmt/vm/module.h"
#include "fmt/vm/reader.h"
#include "fmt/vm/wasm.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- ViewLang descriptor table ------------------------------------------------------------------------

static const ViewLangInfo s_lang_info[VLANG_COUNT] = {
    { VLANG_NATIVE, "Disassembly", "C", "C###Decompiler",
      "Find in the C code", "Search the C code: every function is decompiled in the background, results appear as it goes",
      true, true, false, false },
    { VLANG_JAVA, "JVM Bytecode", "Java", "Java###Decompiler",
      "Find in the Java code", "Search the Java code: every method is decompiled in the background, results appear as it goes",
      true, false, true, false },
    { VLANG_DALVIK, "Dalvik", "Java", "Java###Decompiler",
      "Find in the Java code", "Search the Java code: every method is decompiled in the background, results appear as it goes",
      true, true, true, false },
    { VLANG_CSHARP, "CIL", "C#", "C# ###Decompiler",
      "Find in the C# code", "Search the C# code: every method is decompiled in the background, results appear as it goes",
      true, true, true, false },
    { VLANG_WASM, "Wasm", "C", "C###Decompiler",
      "Find in the C code", "Search the C code: every function is decompiled in the background, results appear as it goes",
      true, true, false, true },
    { VLANG_PYTHON, "Python Bytecode", nullptr, "Python###Decompiler",
      "Find in the Python bytecode", "Python bytecode is disassembly-only",
      false, true, false, false },
};

static u8 lang_from_isa(u8 isa) {
    switch (isa) {
        case ISA_JVM: return VLANG_JAVA;
        case ISA_DALVIK: return VLANG_DALVIK;
        case ISA_CIL: return VLANG_CSHARP;
        case ISA_WASM: return VLANG_WASM;
        case ISA_PYC: return VLANG_PYTHON;
        default: return VLANG_NATIVE;
    }
}

u8 view_lang_program(const Program* p) {
    if (!p) return VLANG_NATIVE;
    if (p->img.vm) return lang_from_isa(p->img.vm->isa);
    return lang_from_isa(p->img.isa);
}

u8 view_lang_func(const Analysis* a, u32 func) {
    if (!a) return VLANG_NATIVE;
    if (func < a->func_count) return lang_from_isa(a->funcs[func].isa);
    return view_lang_program(a->prog);
}

const ViewLangInfo* view_lang_info(u8 lang) {
    return &s_lang_info[lang < VLANG_COUNT ? lang : VLANG_NATIVE];
}

// ---- CfDoc builder ------------------------------------------------------------------------------------

void cf_doc_reset(CfDoc* d) {
    d->lines.count = 0;
    d->toks.count = 0;
    d->pool.count = 0;
}

void cf_doc_free(CfDoc* d) {
    vec_free(&d->lines);
    vec_free(&d->toks);
    vec_free(&d->pool);
}

static bool cf_append(Vec<char>* v, const char* s, u32 n) {
    if (!n) return true;
    if (!vec_reserve(v, v->count + n)) return false;
    memcpy(v->data + v->count, s, n);
    v->count += n;
    return true;
}

void cf_line_text(const CfDoc* d, u32 line, Vec<char>* out) {
    if (!d || line >= d->lines.count) return;
    const CfLine& ln = d->lines.data[line];
    for (u32 i = 0; i < ln.indent; ++i) vec_push(out, ' ');
    for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < d->toks.count; ++k) {
        const DcTok& tk = d->toks.data[k];
        const char* s = d->pool.data + tk.text;
        const u32 n = tk.len != 0xFFFFu ? tk.len : (u32)strlen(s);
        cf_append(out, s, n);
    }
}

void cf_doc_join(const CfDoc* d, Vec<char>* out) {
    out->count = 0;
    if (!d) return;
    for (u32 i = 0; i < d->lines.count; ++i) {
        cf_line_text(d, i, out);
        vec_push(out, '\n');
    }
}

namespace {

struct CfBuild {
    CfDoc* d;
    u32 line_start;
    Rva line_rva;
    u8 line_indent;
    bool open;
};

void cb_init(CfBuild* b, CfDoc* d) {
    cf_doc_reset(d);
    b->d = d;
    b->line_start = 0;
    b->line_rva = RVA_NONE;
    b->line_indent = 0;
    b->open = false;
}

void cb_begin(CfBuild* b, Rva rva = RVA_NONE, u8 indent = 0) {
    b->line_start = b->d->toks.count;
    b->line_rva = rva;
    b->line_indent = indent;
    b->open = true;
}

void cb_end(CfBuild* b) {
    if (!b->open) return;
    const CfLine ln = { b->line_start, b->d->toks.count - b->line_start, b->line_rva, b->line_indent };
    vec_push(&b->d->lines, ln);
    b->open = false;
}

void cb_blank(CfBuild* b, Rva rva = RVA_NONE) {
    cb_begin(b, rva, 0);
    cb_end(b);
}

void cb_tok(CfBuild* b, u8 kind, const char* s, u32 ref = NONE, Rva site = RVA_NONE) {
    if (!s || !s[0]) return;
    const u32 len = (u32)strlen(s);
    const u32 off = b->d->pool.count;
    if (!cf_append(&b->d->pool, s, len + 1)) return;
    const DcTok tk = { kind, 0, len < 0xFFFFu ? (u16)len : (u16)0xFFFFu, off, ref, site };
    vec_push(&b->d->toks, tk);
}

void cb_tokn(CfBuild* b, u8 kind, const char* s, u32 len, u32 ref = NONE, Rva site = RVA_NONE) {
    if (!s || !len) return;
    const u32 off = b->d->pool.count;
    if (!cf_append(&b->d->pool, s, len)) return;
    vec_push(&b->d->pool, '\0');
    const DcTok tk = { kind, 0, len < 0xFFFFu ? (u16)len : (u16)0xFFFFu, off, ref, site };
    vec_push(&b->d->toks, tk);
}

void cb_tokf(CfBuild* b, u8 kind, u32 ref, const char* fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n > 0) cb_tok(b, kind, tmp, ref);
}

void cb_sp(CfBuild* b) { cb_tok(b, DTK_SPACE, " "); }
void cb_kw(CfBuild* b, const char* w) { cb_tok(b, DTK_KEYWORD, w); cb_sp(b); }

// Shorten a dotted type name to its simple class name ("java.lang.String" -> "String", "com.a.B$C" -> "B$C").
const char* dotted_simple(const char* s) {
    const char* last = s;
    for (const char* p = s; *p; ++p)
        if (*p == '.' || *p == '/') last = p + 1;
    return last;
}

// Split "pkg.sub.Class" into package ("pkg.sub") and simple name ("Class").
void split_pkg(const char* full, char* pkg, u32 pcap, char* name, u32 ncap) {
    u32 cut = 0;
    for (u32 i = 0; full[i]; ++i) {
        const char c = full[i];
        if (c == '/' || c == '<' || c == '(' || c == '[' || c == '`') break;
        if (c == '.') cut = i;
    }
    if (cut) {
        snprintf(pkg, pcap, "%.*s", (int)cut, full);
        snprintf(name, ncap, "%s", full + cut + 1);
    } else {
        pkg[0] = 0;
        snprintf(name, ncap, "%s", full);
    }
}

// Java descriptor ("I", "[B", "Ljava/lang/String;") -> short Java type ("int", "byte[]", "String").
void java_short_desc(const char* d, char* out, u32 cap) {
    if (!cap) return;
    out[0] = 0;
    if (!d || !d[0]) return;
    u32 dims = 0;
    while (*d == '[') { ++dims; ++d; }
    const char* prim = jd_primitive_name(*d);
    u32 n = 0;
    if (prim) {
        n = (u32)snprintf(out, cap, "%s", prim);
    } else if (*d == 'L') {
        const char* s = d + 1;
        const char* e = s;
        while (*e && *e != ';') ++e;
        const char* last = s;
        for (const char* q = s; q < e; ++q)
            if (*q == '/') last = q + 1;
        n = (u32)snprintf(out, cap, "%.*s", (int)(e - last), last);
    } else {
        n = (u32)snprintf(out, cap, "%s", dotted_simple(d));
    }
    if (n >= cap) n = cap - 1;
    for (u32 i = 0; i < dims && n + 2 < cap; ++i) { out[n++] = '['; out[n++] = ']'; out[n] = 0; }
}

// Shorten fully-qualified package prefixes inside a generic Java signature ("java.util.List<java.lang.String>" -> "List<String>").
void java_shorten_sig(const char* in, char* out, u32 cap) {
    if (!cap) return;
    u32 n = 0;
    for (const char* p = in; *p && n + 1 < cap;) {
        const bool id0 = (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || *p == '_' || *p == '$';
        if (!id0) { out[n++] = *p++; continue; }
        const char* start = p;
        const char* last_dot = nullptr;
        while ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') ||
               *p == '_' || *p == '$' || *p == '.') {
            if (*p == '.') last_dot = p;
            ++p;
        }
        const char* keep = last_dot && last_dot + 1 < p ? last_dot + 1 : start;
        const u32 klen = (u32)(p - keep);
        const u32 copy = klen < cap - 1 - n ? klen : cap - 1 - n;
        memcpy(out + n, keep, copy);
        n += copy;
    }
    out[n] = 0;
}

// Emits a tokenized Java/C# type expression ("List<String>", "byte[]", "int", "ref int") with proper DTK_TYPE/PUNCT colors.
void emit_type_expr(CfBuild* b, const char* s, u32 ref = NONE) {
    if (!s || !s[0]) return;
    for (const char* p = s; *p;) {
        if (*p == ' ') { cb_sp(b); ++p; continue; }
        if (*p == '<' || *p == '>' || *p == ',' || *p == '[' || *p == ']' || *p == '?' || *p == '&' || *p == '*') {
            cb_tokn(b, DTK_PUNCT, p, 1);
            ++p;
            continue;
        }
        const char* st = p;
        while (*p && *p != ' ' && *p != '<' && *p != '>' && *p != ',' && *p != '[' && *p != ']' && *p != '?' && *p != '&' && *p != '*')
            ++p;
        const u32 len = (u32)(p - st);
        const bool kw = (len == 7 && !memcmp(st, "extends", 7)) || (len == 5 && !memcmp(st, "super", 5)) ||
                        (len == 3 && !memcmp(st, "ref", 3)) || (len == 3 && !memcmp(st, "out", 3)) ||
                        (len == 2 && !memcmp(st, "in", 2));
        cb_tokn(b, kw ? DTK_KEYWORD : DTK_TYPE, st, len, kw ? NONE : ref);
    }
}

// Emit Java-style modifiers (kind: 0 class, 1 field, 2 method).
void emit_java_mods(CfBuild* b, u32 flags, u8 kind) {
    if (flags & JACC_PUBLIC) cb_kw(b, "public");
    else if (flags & JACC_PROTECTED) cb_kw(b, "protected");
    else if (flags & JACC_PRIVATE) cb_kw(b, "private");
    if (kind == 0) {
        if ((flags & JACC_ABSTRACT) && !(flags & (JACC_INTERFACE | JACC_ANNOTATION))) cb_kw(b, "abstract");
        if (flags & JACC_STATIC) cb_kw(b, "static");
        if ((flags & JACC_FINAL) && !(flags & JACC_ENUM)) cb_kw(b, "final");
    } else if (kind == 1) {
        if (flags & JACC_STATIC) cb_kw(b, "static");
        if (flags & JACC_FINAL) cb_kw(b, "final");
        if (flags & JACC_VOLATILE) cb_kw(b, "volatile");
        if (flags & JACC_TRANSIENT) cb_kw(b, "transient");
    } else {
        if (flags & JACC_STATIC) cb_kw(b, "static");
        if (flags & JACC_ABSTRACT) cb_kw(b, "abstract");
        if (flags & JACC_FINAL) cb_kw(b, "final");
        if (flags & JACC_SYNCHRONIZED) cb_kw(b, "synchronized");
        if (flags & JACC_NATIVE) cb_kw(b, "native");
    }
}

// Emit a formatted annotation line like `@Deprecated` or `@Retention(RUNTIME)` with shortened type name.
void emit_java_annot_line(CfBuild* b, const char* raw, Rva rva, u8 indent) {
    if (!raw || raw[0] != '@') return;
    // Skip internal synthetic annotations that clutter Java/Dalvik views.
    if (strstr(raw, "dalvik.annotation.Signature") || strstr(raw, "dalvik.annotation.Throws") ||
        strstr(raw, "dalvik.annotation.MemberClasses") || strstr(raw, "dalvik.annotation.EnclosingClass") ||
        strstr(raw, "dalvik.annotation.EnclosingMethod") || strstr(raw, "dalvik.annotation.InnerClass"))
        return;
    const char* lp = strchr(raw + 1, '(');
    char name[160];
    if (lp) snprintf(name, sizeof(name), "%.*s", (int)(lp - (raw + 1)), raw + 1);
    else snprintf(name, sizeof(name), "%s", raw + 1);
    cb_begin(b, rva, indent);
    cb_tok(b, DTK_COMMENT, "@");
    cb_tok(b, DTK_TYPE, dotted_simple(name));
    if (lp) cb_tok(b, DTK_COMMENT, lp);
    cb_end(b);
}

// Parse "(P1P2)R" into readable "(Type1 a1, Type2 a2)" tokens (when DecompOut is unavailable, e.g. abstract/native methods).
void emit_java_desc_params(CfBuild* b, const char* desc, const char* const* pnames, u32 npnames, bool varargs) {
    cb_tok(b, DTK_PUNCT, "(");
    if (desc && desc[0] == '(') {
        const char* p = desc + 1;
        u32 idx = 0;
        while (*p && *p != ')') {
            const char* s = p;
            while (*p == '[') ++p;
            if (*p == 'L') { while (*p && *p != ';') ++p; if (*p) ++p; }
            else if (*p) ++p;
            const bool last = (*p == ')');
            char one[128], ty[128];
            const u32 len = (u32)(p - s) < sizeof(one) - 1 ? (u32)(p - s) : (u32)sizeof(one) - 1;
            memcpy(one, s, len);
            one[len] = 0;
            java_short_desc(one, ty, sizeof(ty));
            if (idx) { cb_tok(b, DTK_PUNCT, ","); cb_sp(b); }
            const u32 tlen = (u32)strlen(ty);
            if (varargs && last && tlen >= 2 && ty[tlen - 2] == '[' && ty[tlen - 1] == ']') {
                ty[tlen - 2] = 0;
                emit_type_expr(b, ty);
                cb_tok(b, DTK_PUNCT, "...");
            } else {
                emit_type_expr(b, ty);
            }
            cb_sp(b);
            if (idx < npnames && pnames && pnames[idx] && pnames[idx][0]) cb_tok(b, DTK_PARAM, pnames[idx]);
            else cb_tokf(b, DTK_PARAM, NONE, "p%u", idx);
            ++idx;
        }
    }
    cb_tok(b, DTK_PUNCT, ")");
}

// Copy the parameter list tokens "(...)" from line 0 of a DecompOut, preserving parameter names, types and variable refs.
bool emit_params_from_out(CfBuild* b, const DecompOut* o) {
    if (!o || !o->lines.count) return false;
    const DecompLine& ln = o->lines.data[0];
    const u32 end = ln.first_tok + ln.tok_count < o->toks.count ? ln.first_tok + ln.tok_count : o->toks.count;
    u32 lp = NONE;
    for (u32 i = ln.first_tok; i < end; ++i) {
        const DcTok& tk = o->toks.data[i];
        if (tk.kind == DTK_PUNCT && !strcmp(decomp_tok_text(o, &tk), "(")) { lp = i; break; }
    }
    if (lp == NONE) return false;
    for (u32 i = lp; i < end; ++i) {
        const DcTok& tk = o->toks.data[i];
        if (tk.kind == DTK_NEWLINE) break;
        cb_tok(b, tk.kind, decomp_tok_text(o, &tk), tk.ref, tk.site);
    }
    return true;
}

// ---- JVM class header / footer ------------------------------------------------------------------------

void jvm_emit_annotations(CfBuild* b, const JvmClassFile* cf, const u8* d, u32 first, u32 count, Rva rva, u8 indent) {
    static const u8 kinds[2] = { JATTR_RT_VISIBLE_ANNOTATIONS, JATTR_RT_INVISIBLE_ANNOTATIONS };
    for (u8 k : kinds) {
        const JvmAttr* a = jvm_attr_find(cf, first, count, k);
        if (!a || a->len < 2 || a->off + a->len > cf->size) continue;
        const u16 n = jvm_be16(d + a->off);
        u32 pos = a->off + 2;
        char t[512];
        for (u32 i = 0; i < n && i < 16; ++i) {
            if (!jvm_annotation_text(cf, d, &pos, a->off + a->len, t, sizeof(t))) break;
            emit_java_annot_line(b, t, rva, indent);
        }
    }
}

void jvm_emit_const_val(CfBuild* b, const JvmClassFile* cf, const u8* d, u16 cp_idx, const char* desc) {
    const u8 tag = jvm_cp_tag(cf, cp_idx);
    char buf[256];
    if (tag == JCP_INTEGER) {
        const i32 v = (i32)jvm_cp_u32(cf, d, cp_idx);
        if (desc && desc[0] == 'Z') cb_tok(b, DTK_KEYWORD, v ? "true" : "false");
        else if (desc && desc[0] == 'C' && v >= 0x20 && v < 0x7F && v != '\'' && v != '\\') cb_tokf(b, DTK_STRING, NONE, "'%c'", (char)v);
        else cb_tokf(b, DTK_NUMBER, NONE, "%d", v);
    } else if (tag == JCP_LONG) {
        cb_tokf(b, DTK_NUMBER, NONE, "%lldL", (long long)jvm_cp_u64(cf, d, cp_idx));
    } else if (tag == JCP_FLOAT) {
        jvm_float_text(jvm_cp_u32(cf, d, cp_idx), buf, sizeof(buf));
        cb_tokf(b, DTK_NUMBER, NONE, "%sf", buf);
    } else if (tag == JCP_DOUBLE) {
        jvm_double_text(jvm_cp_u64(cf, d, cp_idx), buf, sizeof(buf));
        cb_tok(b, DTK_NUMBER, buf);
    } else if (tag == JCP_STRING) {
        u32 ulen = 0;
        const u8* s = jvm_cp_utf8(cf, d, jvm_cp_name_index(cf, d, cp_idx), &ulen);
        if (s) {
            jvm_escape(s, ulen, buf, sizeof(buf), 120);
            cb_tokf(b, DTK_STRING, NONE, "\"%s\"", buf);
        }
    }
}

void jvm_emit_throws(CfBuild* b, const JvmClassFile* cf, const u8* d, const JvmMember* jm) {
    const JvmAttr* ex = jvm_attr_find(cf, jm->attr_first, jm->attr_count, JATTR_EXCEPTIONS);
    if (!ex || ex->len < 2 || ex->off + ex->len > cf->size) return;
    const u16 n = jvm_be16(d + ex->off);
    if (!n) return;
    cb_sp(b);
    cb_kw(b, "throws");
    for (u32 i = 0; i < n && 2 + (i + 1) * 2 <= ex->len; ++i) {
        if (i) { cb_tok(b, DTK_PUNCT, ","); cb_sp(b); }
        char raw[256];
        jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, jvm_be16(d + ex->off + 2 + i * 2)), raw, sizeof(raw));
        cb_tok(b, DTK_TYPE, dotted_simple(raw));
    }
}

bool jvm_class_header(const Analysis* a, const VmModule* m, u32 type_id, bool has_code_methods, CfBuild* b) {
    const JvmClassInfo* ci = jvm_class_of_type(m, type_id);
    if (!ci || ci->base >= a->prog->img.mem_size) return false;
    const JvmClassFile* cf = &ci->cf;
    const u8* d = a->prog->img.mem + ci->base;
    const Rva base = cf_type_rva(a, type_id);

    char full[512], pkg[384], sname[256];
    vm_type_display(m, type_id, full, sizeof(full));
    split_pkg(full, pkg, sizeof(pkg), sname, sizeof(sname));

    if (pkg[0]) {
        cb_begin(b, base, 0);
        cb_kw(b, "package");
        cb_tok(b, DTK_GLOBAL, pkg);
        cb_tok(b, DTK_PUNCT, ";");
        cb_end(b);
        cb_blank(b, base);
    }

    // Class annotations
    jvm_emit_annotations(b, cf, d, cf->class_attr_first, cf->class_attr_count, base, 0);

    // Class declaration
    const JvmAttr* rec = jvm_class_attr(cf, JATTR_RECORD);
    const JvmAttr* perm = jvm_class_attr(cf, JATTR_PERMITTED_SUBCLASSES);
    const bool is_record = rec != nullptr;
    const bool is_sealed = perm && perm->len >= 2 && jvm_be16(d + perm->off) > 0;

    cb_begin(b, base, 0);
    emit_java_mods(b, cf->access, 0);
    if (is_sealed) cb_kw(b, "sealed");
    if (cf->access & JACC_ANNOTATION) cb_kw(b, "@interface");
    else if (cf->access & JACC_INTERFACE) cb_kw(b, "interface");
    else if (cf->access & JACC_ENUM) cb_kw(b, "enum");
    else if (is_record) cb_kw(b, "record");
    else cb_kw(b, "class");

    cb_tok(b, DTK_TYPE, sname);

    // Generic type parameters from class Signature attribute (leading "<...>")
    if (const JvmAttr* sig = jvm_class_attr(cf, JATTR_SIGNATURE); sig && sig->len >= 2 && sig->off + 2 <= cf->size) {
        char raw[1024], dec[1024], sh[1024];
        jvm_cp_str(cf, d, jvm_be16(d + sig->off), raw, sizeof(raw));
        if (raw[0] == '<' && jd_signature(raw, (u32)strlen(raw), JD_SIG_CLASS, nullptr, dec, sizeof(dec))) {
            // Print only the "<...>" portion from the generic signature
            const char* gt = dec;
            if (*gt == '<') {
                int dep = 0;
                while (*gt) {
                    if (*gt == '<') ++dep;
                    else if (*gt == '>' && --dep == 0) { ++gt; break; }
                    ++gt;
                }
                char gbuf[512];
                snprintf(gbuf, sizeof(gbuf), "%.*s", (int)(gt - dec), dec);
                java_shorten_sig(gbuf, sh, sizeof(sh));
                emit_type_expr(b, sh);
            }
        }
    }

    // Record components: `record Point(int x, int y)`
    if (is_record && rec->len >= 2 && rec->off + rec->len <= cf->size) {
        VmReader r = vr_make(d, (u64)rec->off + rec->len, rec->off);
        const u16 ncomp = vr_u16be(&r);
        cb_tok(b, DTK_PUNCT, "(");
        for (u32 i = 0; i < ncomp && !r.bad; ++i) {
            const u16 ni = vr_u16be(&r), di = vr_u16be(&r), ac = vr_u16be(&r);
            for (u32 k = 0; k < ac && !r.bad; ++k) { vr_u16be(&r); vr_skip(&r, vr_u32be(&r)); }
            if (r.bad) break;
            if (i) { cb_tok(b, DTK_PUNCT, ","); cb_sp(b); }
            char rdesc[256], ty[128], cname[128];
            jvm_cp_str(cf, d, di, rdesc, sizeof(rdesc));
            jvm_cp_str(cf, d, ni, cname, sizeof(cname));
            java_short_desc(rdesc, ty, sizeof(ty));
            emit_type_expr(b, ty);
            cb_sp(b);
            cb_tok(b, DTK_VAR, cname);
        }
        cb_tok(b, DTK_PUNCT, ")");
    }

    // extends Super
    if (cf->super_class && !(cf->access & (JACC_INTERFACE | JACC_ANNOTATION | JACC_ENUM)) && !is_record) {
        char sup[256];
        jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, cf->super_class), sup, sizeof(sup));
        if (sup[0] && strcmp(sup, "java/lang/Object") && strcmp(sup, "java/lang/Record")) {
            cb_sp(b);
            cb_kw(b, "extends");
            cb_tok(b, DTK_TYPE, dotted_simple(sup));
        }
    }

    // implements I1, I2
    if (cf->iface_count && cf->iface_off + (u64)cf->iface_count * 2 <= cf->size) {
        cb_sp(b);
        cb_kw(b, (cf->access & JACC_INTERFACE) ? "extends" : "implements");
        for (u32 i = 0; i < cf->iface_count; ++i) {
            if (i) { cb_tok(b, DTK_PUNCT, ","); cb_sp(b); }
            char iname[256];
            jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, jvm_be16(d + cf->iface_off + i * 2)), iname, sizeof(iname));
            cb_tok(b, DTK_TYPE, dotted_simple(iname));
        }
    }

    // permits S1, S2
    if (is_sealed && perm->off + perm->len <= cf->size) {
        const u16 np = jvm_be16(d + perm->off);
        cb_sp(b);
        cb_kw(b, "permits");
        for (u32 i = 0; i < np && 2 + (i + 1) * 2 <= perm->len; ++i) {
            if (i) { cb_tok(b, DTK_PUNCT, ","); cb_sp(b); }
            char pn[256];
            jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, jvm_be16(d + perm->off + 2 + i * 2)), pn, sizeof(pn));
            cb_tok(b, DTK_TYPE, dotted_simple(pn));
        }
    }

    cb_sp(b);
    cb_tok(b, DTK_PUNCT, "{");
    cb_end(b);

    // Fields
    bool any_member = false;
    for (u32 i = 0; i < cf->field_count; ++i) {
        const JvmMember& fl = cf->fields[i];
        const u32 fid = ci->first_field + i;
        const Rva frva = fid < m->field_count && m->fields[fid].data != RVA_NONE ? m->fields[fid].data : ci->base + fl.off;
        jvm_emit_annotations(b, cf, d, fl.attr_first, fl.attr_count, frva, 4);
        char fname[160], fdesc[256], ftype[256];
        jvm_cp_str(cf, d, fl.name, fname, sizeof(fname));
        jvm_cp_str(cf, d, fl.desc, fdesc, sizeof(fdesc));
        ftype[0] = 0;
        if (const JvmAttr* fsig = jvm_attr_find(cf, fl.attr_first, fl.attr_count, JATTR_SIGNATURE);
            fsig && fsig->len >= 2 && fsig->off + 2 <= cf->size) {
            char raw[512], dec[512];
            jvm_cp_str(cf, d, jvm_be16(d + fsig->off), raw, sizeof(raw));
            if (jd_signature(raw, (u32)strlen(raw), JD_SIG_FIELD, nullptr, dec, sizeof(dec)))
                java_shorten_sig(dec, ftype, sizeof(ftype));
        }
        if (!ftype[0]) java_short_desc(fdesc, ftype, sizeof(ftype));
        cb_begin(b, frva, 4);
        emit_java_mods(b, fl.flags, 1);
        emit_type_expr(b, ftype);
        cb_sp(b);
        cb_tok(b, DTK_GLOBAL, fname, frva != RVA_NONE ? frva : NONE);
        if (const JvmAttr* cv = jvm_attr_find(cf, fl.attr_first, fl.attr_count, JATTR_CONSTANT_VALUE);
            cv && cv->len >= 2 && cv->off + 2 <= cf->size) {
            cb_sp(b); cb_tok(b, DTK_PUNCT, "="); cb_sp(b);
            jvm_emit_const_val(b, cf, d, jvm_be16(d + cv->off), fdesc);
        }
        cb_tok(b, DTK_PUNCT, ";");
        if (fl.flags & JACC_SYNTHETIC) { cb_sp(b); cb_tok(b, DTK_COMMENT, "// synthetic"); }
        cb_end(b);
        any_member = true;
    }

    // Abstract / native / body-less methods
    bool any_abs = false;
    for (u32 i = 0; i < cf->method_count; ++i) {
        const JvmMember& jm = cf->methods[i];
        if (jm.code_len) continue;
        if (any_member && !any_abs) cb_blank(b, base);
        const Rva mrva = ci->base + jm.off;
        jvm_emit_annotations(b, cf, d, jm.attr_first, jm.attr_count, mrva, 4);
        char mname[160], mdesc[512], rtype[128];
        jvm_cp_str(cf, d, jm.name, mname, sizeof(mname));
        jvm_cp_str(cf, d, jm.desc, mdesc, sizeof(mdesc));
        const char* rp = strchr(mdesc, ')');
        java_short_desc(rp ? rp + 1 : "V", rtype, sizeof(rtype));
        // Parameter names from MethodParameters attribute if present
        char pnbuf[16][64];
        const char* pnames[16] = {};
        u32 npn = 0;
        if (const JvmAttr* mp = jvm_attr_find(cf, jm.attr_first, jm.attr_count, JATTR_METHOD_PARAMETERS);
            mp && mp->len >= 1 && mp->off + mp->len <= cf->size) {
            const u32 n = d[mp->off];
            for (u32 k = 0; k < n && k < 16 && 1 + (k + 1) * 4 <= mp->len; ++k) {
                const u16 ni = jvm_be16(d + mp->off + 1 + k * 4);
                pnbuf[k][0] = 0;
                if (ni) jvm_cp_str(cf, d, ni, pnbuf[k], sizeof(pnbuf[k]));
                pnames[k] = pnbuf[k];
                npn = k + 1;
            }
        }
        cb_begin(b, mrva, 4);
        emit_java_mods(b, jm.flags, 2);
        emit_type_expr(b, rtype);
        cb_sp(b);
        cb_tok(b, DTK_FUNC, mname);
        emit_java_desc_params(b, mdesc, pnames, npn, (jm.flags & JACC_VARARGS) != 0);
        jvm_emit_throws(b, cf, d, &jm);
        cb_tok(b, DTK_PUNCT, ";");
        cb_end(b);
        any_abs = true;
        any_member = true;
    }

    if (any_member && has_code_methods) cb_blank(b, base);
    return true;
}

// ---- Dalvik class header ------------------------------------------------------------------------------

const DexFile* dex_file_of_type(const DexModule* dm, u32 type_id, u32* class_def_out) {
    if (!dm) return nullptr;
    for (u32 fi = 0; fi < dm->file_count; ++fi) {
        const DexFile& df = dm->files[fi];
        if (df.first_type != VM_NONE && type_id >= df.first_type && type_id - df.first_type < df.class_count) {
            if (class_def_out) *class_def_out = type_id - df.first_type;
            return &df;
        }
    }
    return nullptr;
}

struct DexAnnotCbCtx {
    CfBuild* b;
    const u8* mem;
    const DexFile* df;
    Rva rva;
    u8 indent;
    u32 count;
};

void dex_annot_emit_cb(void* user, const DexAnnotation* an) {
    DexAnnotCbCtx* c = (DexAnnotCbCtx*)user;
    if (c->count >= 16 || an->target_kind != 0) return;
    char desc[256], disp[256], line[768];
    dex_type_text(c->mem, c->df, an->type_idx, desc, sizeof(desc));
    if (!jd_type_display(desc, (u32)strlen(desc), disp, sizeof(disp))) snprintf(disp, sizeof(disp), "%s", desc);
    if (an->text[0]) snprintf(line, sizeof(line), "@%s(%s)", disp, an->text);
    else snprintf(line, sizeof(line), "@%s", disp);
    emit_java_annot_line(c->b, line, c->rva, c->indent);
    ++c->count;
}

bool dalvik_class_header(const Analysis* a, const VmModule* m, u32 type_id, bool has_code_methods, CfBuild* b) {
    const DexModule* dm = dex_module(m);
    if (!dm || type_id >= m->type_count) return false;
    u32 cdef = 0;
    const DexFile* df = dex_file_of_type(dm, type_id, &cdef);
    const u8* mem = a->prog->img.mem;
    const VmType& vt = m->types[type_id];
    const Rva base = cf_type_rva(a, type_id);

    char full[512], pkg[384], sname[256];
    vm_type_display(m, type_id, full, sizeof(full));
    split_pkg(full, pkg, sizeof(pkg), sname, sizeof(sname));

    if (pkg[0]) {
        cb_begin(b, base, 0);
        cb_kw(b, "package");
        cb_tok(b, DTK_GLOBAL, pkg);
        cb_tok(b, DTK_PUNCT, ";");
        cb_end(b);
        cb_blank(b, base);
    }

    if (df) {
        DexAnnotCbCtx ctx = { b, mem, df, base, 0, 0 };
        dex_class_annotations(mem, df, cdef, dex_annot_emit_cb, &ctx, true);
    }

    // Class declaration
    cb_begin(b, base, 0);
    emit_java_mods(b, vt.flags, 0);
    if (vt.flags & JACC_ANNOTATION) cb_kw(b, "@interface");
    else if (vt.flags & JACC_INTERFACE) cb_kw(b, "interface");
    else if (vt.flags & JACC_ENUM) cb_kw(b, "enum");
    else cb_kw(b, "class");
    cb_tok(b, DTK_TYPE, sname);

    if (vt.base && !(vt.flags & (JACC_INTERFACE | JACC_ANNOTATION | JACC_ENUM))) {
        char sup[256];
        vm_name_display(m, vm_str(m, vt.base), sup, sizeof(sup));
        if (sup[0] && strcmp(sup, "java.lang.Object") && strcmp(sup, "java.lang.Record")) {
            cb_sp(b);
            cb_kw(b, "extends");
            cb_tok(b, DTK_TYPE, dotted_simple(sup));
        }
    }

    // Implemented interfaces + static_values_off from class_def_item (32 bytes per entry)
    u32 static_vals_off = 0;
    if (df && (u64)df->h.class_defs_off + (u64)(cdef + 1) * 32 <= df->size) {
        const u8* cd = mem + df->base + df->h.class_defs_off + (u64)cdef * 32;
        u32 iface_off = 0;
        memcpy(&iface_off, cd + 12, 4);
        memcpy(&static_vals_off, cd + 28, 4);
        if (iface_off && (u64)iface_off + 4 <= df->size) {
            u32 icnt = 0;
            memcpy(&icnt, mem + df->base + iface_off, 4);
            if (icnt && icnt <= 256 && (u64)iface_off + 4 + (u64)icnt * 2 <= df->size) {
                cb_sp(b);
                cb_kw(b, (vt.flags & JACC_INTERFACE) ? "extends" : "implements");
                for (u32 i = 0; i < icnt; ++i) {
                    if (i) { cb_tok(b, DTK_PUNCT, ","); cb_sp(b); }
                    u16 tidx = 0;
                    memcpy(&tidx, mem + df->base + iface_off + 4 + i * 2, 2);
                    char td[256], ts[128];
                    dex_type_text(mem, df, tidx, td, sizeof(td));
                    java_short_desc(td, ts, sizeof(ts));
                    cb_tok(b, DTK_TYPE, ts);
                }
            }
        }
    }

    cb_sp(b);
    cb_tok(b, DTK_PUNCT, "{");
    cb_end(b);

    // Prepare static initializers reader (static_values_off holds an encoded_array aligned with static fields in order)
    VmReader svr = {};
    u32 sv_count = 0, sv_pos = 0;
    if (df && static_vals_off && static_vals_off < df->size) {
        svr = vr_make(mem + df->base, df->size, static_vals_off);
        sv_count = vr_uleb(&svr);
        if (svr.bad || sv_count > 4096) sv_count = 0;
    }

    bool any_member = false;
    for (u32 i = 0; i < vt.field_count && vt.first_field + i < m->field_count; ++i) {
        const u32 fid = vt.first_field + i;
        const VmField& fl = m->fields[fid];
        const Rva frva = fl.data != RVA_NONE ? fl.data : base;
        char ftype[128];
        java_short_desc(vm_str(m, fl.sig), ftype, sizeof(ftype));
        cb_begin(b, frva, 4);
        emit_java_mods(b, fl.flags, 1);
        emit_type_expr(b, ftype);
        cb_sp(b);
        cb_tok(b, DTK_GLOBAL, vm_str(m, fl.name), frva != RVA_NONE ? frva : NONE);
        if ((fl.flags & JACC_STATIC) && sv_pos < sv_count && !svr.bad) {
            char vbuf[256];
            if (dex_encoded_value_text(mem, df, &svr, vbuf, sizeof(vbuf)) && vbuf[0]) {
                cb_sp(b); cb_tok(b, DTK_PUNCT, "="); cb_sp(b);
                const u8 vk = vbuf[0] == '"' ? DTK_STRING
                            : (!strcmp(vbuf, "true") || !strcmp(vbuf, "false") || !strcmp(vbuf, "null")) ? DTK_KEYWORD
                            : DTK_NUMBER;
                cb_tok(b, vk, vbuf);
            }
            ++sv_pos;
        }
        cb_tok(b, DTK_PUNCT, ";");
        if (fl.flags & JACC_SYNTHETIC) { cb_sp(b); cb_tok(b, DTK_COMMENT, "// synthetic"); }
        cb_end(b);
        any_member = true;
    }

    // Abstract / native methods
    bool any_abs = false;
    for (u32 i = 0; i < vt.method_count && vt.first_method + i < m->method_count; ++i) {
        const VmMethod& vm = m->methods[vt.first_method + i];
        if (vm.code != RVA_NONE) continue;
        if (any_member && !any_abs) cb_blank(b, base);
        const char* sig = vm_str(m, vm.sig);
        const char* rp = strchr(sig, ')');
        char rtype[128];
        java_short_desc(rp ? rp + 1 : "V", rtype, sizeof(rtype));
        cb_begin(b, base, 4);
        emit_java_mods(b, vm.flags, 2);
        emit_type_expr(b, rtype);
        cb_sp(b);
        cb_tok(b, DTK_FUNC, vm_str(m, vm.name));
        emit_java_desc_params(b, sig, nullptr, 0, (vm.flags & JACC_VARARGS) != 0);
        cb_tok(b, DTK_PUNCT, ";");
        cb_end(b);
        any_abs = true;
        any_member = true;
    }

    if (any_member && has_code_methods) cb_blank(b, base);
    return true;
}

// ---- .NET / C# class header & method signatures -------------------------------------------------------

const char* cs_system_prim(const char* ns, const char* name) {
    if (strcmp(ns, "System")) return nullptr;
    static const struct { const char* n; const char* c; } K[] = {
        { "Boolean", "bool" }, { "Char", "char" }, { "SByte", "sbyte" }, { "Byte", "byte" },
        { "Int16", "short" }, { "UInt16", "ushort" }, { "Int32", "int" }, { "UInt32", "uint" },
        { "Int64", "long" }, { "UInt64", "ulong" }, { "Single", "float" }, { "Double", "double" },
        { "String", "string" }, { "Object", "object" }, { "IntPtr", "nint" }, { "UIntPtr", "nuint" },
        { "Decimal", "decimal" }, { "Void", "void" },
    };
    for (const auto& x : K)
        if (!strcmp(name, x.n)) return x.c;
    return nullptr;
}

void cs_short_name(char* buf, u32 cap, const char* name) {
    u32 n = 0;
    for (const char* p = name; *p && *p != '`' && n + 1 < cap; ++p) buf[n++] = *p;
    buf[n] = 0;
}

const char* cs_generic_param_name(const CliMeta* m, u32 owner_tok, u32 num) {
    const u32 coded = cli_coded_value(CLC_TYPEORMETHODDEF, owner_tok);
    if (coded == 0xFFFFFFFFu) return nullptr;
    const u32 rows = cli_rows(m, CLT_GENERICPARAM);
    for (u32 r = cli_find_first(m, CLT_GENERICPARAM, 2, coded); r && r <= rows && cli_cell(m, CLT_GENERICPARAM, r, 2) == coded; ++r)
        if (cli_cell(m, CLT_GENERICPARAM, r, 0) == num) {
            const char* s = cli_string(m, cli_cell(m, CLT_GENERICPARAM, r, 3));
            return s[0] ? s : nullptr;
        }
    return nullptr;
}

bool cs_skip_type(const u8** p, const u8* end, u32 depth);

bool cs_type_tok_name(const CliMeta* m, u32 tok, u32 type_rid, u32 method_rid, char* buf, u32 cap, u32 depth);

bool cs_sig_type(const CliMeta* m, const u8** p, const u8* end, u32 type_rid, u32 method_rid, CliOut* o, u32 depth) {
    if (depth > 16 || *p >= end) return false;
    const u8 e = *(*p)++;
    static const char* const PRIM[] = { nullptr, "void", "bool", "char", "sbyte", "byte", "short",
                                        "ushort", "int", "uint", "long", "ulong", "float", "double", "string" };
    if (e >= 0x01 && e <= 0x0E) { cli_put(o, PRIM[e]); return true; }
    u32 x;
    switch (e) {
        case 0x18: cli_put(o, "nint"); return true;
        case 0x19: cli_put(o, "nuint"); return true;
        case 0x1C: cli_put(o, "object"); return true;
        case 0x16: cli_put(o, "TypedReference"); return true;
        case 0x0F: if (!cs_sig_type(m, p, end, type_rid, method_rid, o, depth + 1)) return false; cli_put(o, "*"); return true;
        case 0x10: cli_put(o, "ref "); return cs_sig_type(m, p, end, type_rid, method_rid, o, depth + 1);
        case 0x1D: if (!cs_sig_type(m, p, end, type_rid, method_rid, o, depth + 1)) return false; cli_put(o, "[]"); return true;
        case 0x45: return cs_sig_type(m, p, end, type_rid, method_rid, o, depth + 1);
        case 0x1F: case 0x20: return cli_uncompress(p, end, &x) && cs_sig_type(m, p, end, type_rid, method_rid, o, depth + 1);
        case 0x11: case 0x12: {
            if (!cli_uncompress(p, end, &x)) return false;
            char nb[128];
            cs_type_tok_name(m, cli_coded_token(CLC_TYPEDEFORREF, x), type_rid, method_rid, nb, sizeof(nb), depth + 1);
            cli_put(o, nb);
            return true;
        }
        case 0x13: case 0x1E: {
            if (!cli_uncompress(p, end, &x)) return false;
            const u32 owner = e == 0x13 ? (type_rid ? cli_tok(CLT_TYPEDEF, type_rid) : 0) : (method_rid ? cli_tok(CLT_METHODDEF, method_rid) : 0);
            const char* gn = owner ? cs_generic_param_name(m, owner, x) : nullptr;
            if (gn) cli_put(o, gn);
            else cli_putf(o, "%s%u", e == 0x13 ? "T" : "M", x);
            return true;
        }
        case 0x14: {
            if (!cs_sig_type(m, p, end, type_rid, method_rid, o, depth + 1)) return false;
            u32 rank = 0, n = 0;
            if (!cli_uncompress(p, end, &rank) || rank > 32) return false;
            if (!cli_uncompress(p, end, &n) || n > 64) return false;
            for (u32 i = 0; i < n; ++i) if (!cli_uncompress(p, end, &x)) return false;
            if (!cli_uncompress(p, end, &n) || n > 64) return false;
            i32 y;
            for (u32 i = 0; i < n; ++i) if (!cli_uncompress_signed(p, end, &y)) return false;
            cli_put(o, "[");
            for (u32 i = 1; i < rank; ++i) cli_put(o, ",");
            cli_put(o, "]");
            return true;
        }
        case 0x15: {
            if (*p >= end) return false;
            ++*p;
            if (!cli_uncompress(p, end, &x)) return false;
            char nb[128];
            cs_type_tok_name(m, cli_coded_token(CLC_TYPEDEFORREF, x), type_rid, method_rid, nb, sizeof(nb), depth + 1);
            cli_put(o, nb);
            u32 n = 0;
            if (!cli_uncompress(p, end, &n) || n > 64) return false;
            cli_put(o, "<");
            for (u32 i = 0; i < n; ++i) {
                if (i) cli_put(o, ", ");
                if (!cs_sig_type(m, p, end, type_rid, method_rid, o, depth + 1)) return false;
            }
            cli_put(o, ">");
            return true;
        }
        case 0x1B: {
            cli_put(o, "delegate*");
            if (*p >= end) return false;
            const u8 cc = *(*p)++;
            if ((cc & CLI_CC_GENERIC) && !cli_uncompress(p, end, &x)) return false;
            u32 n = 0;
            if (!cli_uncompress(p, end, &n) || n > 256) return false;
            for (u32 i = 0; i <= n; ++i) if (!cs_skip_type(p, end, depth + 1)) return false;
            return true;
        }
        default: cli_put(o, "?"); return true;
    }
}

bool cs_skip_type(const u8** p, const u8* end, u32 depth) {
    char dummy[8];
    CliOut o = cli_out(dummy, sizeof(dummy));
    return cs_sig_type(nullptr, p, end, 0, 0, &o, depth);
}

bool cs_type_tok_name(const CliMeta* m, u32 tok, u32 type_rid, u32 method_rid, char* buf, u32 cap, u32 depth) {
    buf[0] = 0;
    if (!m || !cli_tok_valid(m, tok) || depth > 16) { snprintf(buf, cap, "?"); return false; }
    const u32 rid = cli_tok_rid(tok);
    const u8 tt = cli_tok_table(tok);
    if (tt == CLT_TYPEDEF || tt == CLT_TYPEREF) {
        const char* nm = cli_string(m, cli_cell(m, tt, rid, 1));
        const char* ns = cli_string(m, cli_cell(m, tt, rid, 2));
        if (const char* c = cs_system_prim(ns, nm)) { snprintf(buf, cap, "%s", c); return true; }
        cs_short_name(buf, cap, nm);
        return true;
    }
    if (tt == CLT_TYPESPEC) {
        const u8* p = nullptr;
        u32 n = 0;
        if (!cli_blob(m, cli_cell(m, CLT_TYPESPEC, rid, 0), &p, &n)) { snprintf(buf, cap, "?"); return false; }
        CliOut o = cli_out(buf, cap);
        return cs_sig_type(m, &p, p + n, type_rid, method_rid, &o, depth + 1);
    }
    snprintf(buf, cap, "?");
    return false;
}

void cs_emit_type_mods(CfBuild* b, u32 flags, u8 kind) {
    const u32 vis = flags & 7u;
    switch (vis) {
        case 1: case 2: cb_kw(b, "public"); break;
        case 3: cb_kw(b, "private"); break;
        case 4: cb_kw(b, "protected"); break;
        case 5: cb_kw(b, "internal"); break;
        case 6: cb_kw(b, "private"); cb_kw(b, "protected"); break;
        case 7: cb_kw(b, "protected"); cb_kw(b, "internal"); break;
        default: cb_kw(b, "internal"); break;
    }
    // kind: 0 class, 1 struct, 2 interface, 3 enum, 4 delegate
    if (kind == 0) {
        if ((flags & 0x0080u) && (flags & 0x0100u)) cb_kw(b, "static");
        else {
            if (flags & 0x0080u) cb_kw(b, "abstract");
            if (flags & 0x0100u) cb_kw(b, "sealed");
        }
    }
}

void cs_emit_field_mods(CfBuild* b, u32 flags) {
    switch (flags & 7u) {
        case 1: cb_kw(b, "private"); break;
        case 2: cb_kw(b, "private"); cb_kw(b, "protected"); break;
        case 3: cb_kw(b, "internal"); break;
        case 4: cb_kw(b, "protected"); break;
        case 5: cb_kw(b, "protected"); cb_kw(b, "internal"); break;
        case 6: cb_kw(b, "public"); break;
        default: break;
    }
    if (flags & 0x0040u) { cb_kw(b, "const"); return; }         // Literal implies static
    if (flags & 0x0010u) cb_kw(b, "static");
    if (flags & 0x0020u) cb_kw(b, "readonly");
}

void cs_emit_method_mods(CfBuild* b, u32 flags, bool is_iface, bool is_pinvoke) {
    if (!is_iface) {
        switch (flags & 7u) {
            case 1: cb_kw(b, "private"); break;
            case 2: cb_kw(b, "private"); cb_kw(b, "protected"); break;
            case 3: cb_kw(b, "internal"); break;
            case 4: cb_kw(b, "protected"); break;
            case 5: cb_kw(b, "protected"); cb_kw(b, "internal"); break;
            case 6: cb_kw(b, "public"); break;
            default: break;
        }
    }
    if (flags & 0x0010u) cb_kw(b, "static");
    if (is_pinvoke) cb_kw(b, "extern");
    if (!is_iface) {
        if (flags & 0x0400u) cb_kw(b, "abstract");
        else if (flags & 0x0040u) {
            if (flags & 0x0020u) cb_kw(b, "sealed");
            if (!(flags & 0x0100u)) cb_kw(b, "override");
            else if (!(flags & 0x0020u)) cb_kw(b, "virtual");
        }
    }
}

void cs_emit_generic_params(CfBuild* b, const CliMeta* m, u32 owner_tok) {
    const u32 coded = cli_coded_value(CLC_TYPEORMETHODDEF, owner_tok);
    if (coded == 0xFFFFFFFFu) return;
    const u32 rows = cli_rows(m, CLT_GENERICPARAM);
    u32 r = cli_find_first(m, CLT_GENERICPARAM, 2, coded);
    if (!r || r > rows || cli_cell(m, CLT_GENERICPARAM, r, 2) != coded) return;
    cb_tok(b, DTK_PUNCT, "<");
    bool first = true;
    for (; r <= rows && cli_cell(m, CLT_GENERICPARAM, r, 2) == coded; ++r) {
        if (!first) { cb_tok(b, DTK_PUNCT, ","); cb_sp(b); }
        first = false;
        const char* gn = cli_string(m, cli_cell(m, CLT_GENERICPARAM, r, 3));
        cb_tok(b, DTK_TYPE, gn[0] ? gn : "T");
    }
    cb_tok(b, DTK_PUNCT, ">");
}

bool cs_emit_constant(CfBuild* b, const CliMeta* m, u32 parent_tok) {
    const u32 coded = cli_coded_value(CLC_HASCONSTANT, parent_tok);
    if (coded == 0xFFFFFFFFu) return false;
    const u32 r = cli_find_first(m, CLT_CONSTANT, 1, coded);
    if (!r || r > cli_rows(m, CLT_CONSTANT) || cli_cell(m, CLT_CONSTANT, r, 1) != coded) return false;
    const u16 etype = (u16)cli_cell(m, CLT_CONSTANT, r, 0);
    const u8* p = nullptr;
    u32 n = 0;
    if (!cli_blob(m, cli_cell(m, CLT_CONSTANT, r, 2), &p, &n)) return false;
    switch (etype) {
        case 0x02: if (n >= 1) { cb_tok(b, DTK_KEYWORD, p[0] ? "true" : "false"); return true; } break;
        case 0x03: if (n >= 2) {
            u16 c; memcpy(&c, p, 2);
            if (c >= 0x20 && c < 0x7F && c != '\'' && c != '\\') cb_tokf(b, DTK_STRING, NONE, "'%c'", (char)c);
            else cb_tokf(b, DTK_NUMBER, NONE, "'\\u%04X'", c);
            return true;
        } break;
        case 0x04: if (n >= 1) { cb_tokf(b, DTK_NUMBER, NONE, "%d", (int)(i8)p[0]); return true; } break;
        case 0x05: if (n >= 1) { cb_tokf(b, DTK_NUMBER, NONE, "%u", (unsigned)p[0]); return true; } break;
        case 0x06: if (n >= 2) { i16 v; memcpy(&v, p, 2); cb_tokf(b, DTK_NUMBER, NONE, "%d", (int)v); return true; } break;
        case 0x07: if (n >= 2) { u16 v; memcpy(&v, p, 2); cb_tokf(b, DTK_NUMBER, NONE, "%u", (unsigned)v); return true; } break;
        case 0x08: if (n >= 4) { i32 v; memcpy(&v, p, 4); cb_tokf(b, DTK_NUMBER, NONE, "%d", v); return true; } break;
        case 0x09: if (n >= 4) { u32 v; memcpy(&v, p, 4); cb_tokf(b, DTK_NUMBER, NONE, "%uu", v); return true; } break;
        case 0x0A: if (n >= 8) { i64 v; memcpy(&v, p, 8); cb_tokf(b, DTK_NUMBER, NONE, "%lldL", (long long)v); return true; } break;
        case 0x0B: if (n >= 8) { u64 v; memcpy(&v, p, 8); cb_tokf(b, DTK_NUMBER, NONE, "%lluUL", (unsigned long long)v); return true; } break;
        case 0x0C: if (n >= 4) { f32 v; memcpy(&v, p, 4); cb_tokf(b, DTK_NUMBER, NONE, "%gf", (double)v); return true; } break;
        case 0x0D: if (n >= 8) { f64 v; memcpy(&v, p, 8); cb_tokf(b, DTK_NUMBER, NONE, "%.17g", v); return true; } break;
        case 0x0E: {
            char buf[256];
            CliOut o = cli_out(buf, sizeof(buf));
            cli_put_utf16(&o, p, n / 2, 100);
            cb_tok(b, DTK_STRING, buf);
            return true;
        }
        case 0x12: cb_tok(b, DTK_KEYWORD, "null"); return true;
        default: break;
    }
    return false;
}

void cs_emit_attrs(CfBuild* b, const CliMeta* m, u32 parent_tok, Rva rva, u8 indent) {
    const u32 coded = cli_coded_value(CLC_HASCUSTOMATTRIBUTE, parent_tok);
    if (coded == 0xFFFFFFFFu) return;
    const u32 rows = cli_rows(m, CLT_CUSTOMATTRIBUTE);
    u32 shown = 0;
    for (u32 r = cli_find_first(m, CLT_CUSTOMATTRIBUTE, 0, coded);
         r && r <= rows && cli_cell(m, CLT_CUSTOMATTRIBUTE, r, 0) == coded && shown < 8; ++r) {
        const u32 ctor = cli_coded_token(CLC_CUSTOMATTRIBUTETYPE, cli_cell(m, CLT_CUSTOMATTRIBUTE, r, 1));
        const u32 atype = cli_ca_type(m, ctor);
        if (!atype) continue;
        char nm[128];
        cs_type_tok_name(m, atype, 0, 0, nm, sizeof(nm), 0);
        // Skip noisy compiler-only Roslyn nullability / safety attributes
        if (!strcmp(nm, "NullableContextAttribute") || !strcmp(nm, "NullableAttribute") ||
            !strcmp(nm, "RefSafetyRulesAttribute") || !strcmp(nm, "EmbeddedAttribute") ||
            !strcmp(nm, "IsReadOnlyAttribute"))
            continue;
        // Strip trailing "Attribute" suffix as C# does
        const size_t nlen = strlen(nm);
        if (nlen > 9 && !strcmp(nm + nlen - 9, "Attribute")) nm[nlen - 9] = 0;
        cb_begin(b, rva, indent);
        cb_tok(b, DTK_PUNCT, "[");
        cb_tok(b, DTK_TYPE, nm);
        const u8* vp = nullptr;
        u32 vn = 0;
        char vbuf[256];
        if (cli_blob(m, cli_cell(m, CLT_CUSTOMATTRIBUTE, r, 2), &vp, &vn) && vn > 4) {
            CliOut o = cli_out(vbuf, sizeof(vbuf));
            if (cli_ca_text(&o, m, ctor, vp, vn) && vbuf[0] && strcmp(vbuf, "()")) cb_tok(b, DTK_COMMENT, vbuf);
        }
        cb_tok(b, DTK_PUNCT, "]");
        cb_end(b);
        ++shown;
    }
}

// Operator name mapping for C# specialname methods (`op_Addition` -> `operator +`).
const char* cs_operator_symbol(const char* name) {
    static const struct { const char* m; const char* op; } OPS[] = {
        { "op_Addition", "+" }, { "op_Subtraction", "-" }, { "op_Multiply", "*" }, { "op_Division", "/" },
        { "op_Modulus", "%" }, { "op_BitwiseAnd", "&" }, { "op_BitwiseOr", "|" }, { "op_ExclusiveOr", "^" },
        { "op_LeftShift", "<<" }, { "op_RightShift", ">>" }, { "op_Equality", "==" }, { "op_Inequality", "!=" },
        { "op_LessThan", "<" }, { "op_GreaterThan", ">" }, { "op_LessThanOrEqual", "<=" },
        { "op_GreaterThanOrEqual", ">=" }, { "op_UnaryNegation", "-" }, { "op_UnaryPlus", "+" },
        { "op_LogicalNot", "!" }, { "op_OnesComplement", "~" }, { "op_Increment", "++" }, { "op_Decrement", "--" },
    };
    for (const auto& x : OPS)
        if (!strcmp(name, x.m)) return x.op;
    return nullptr;
}

bool cli_class_header(const Analysis* a, const VmModule* mod, u32 type_id, bool has_code_methods, CfBuild* b) {
    const CliModule* c = cli_module_of(&a->prog->img);
    if (!c || type_id >= mod->type_count) return false;
    const CliMeta* m = &c->meta;
    const u32 rid = type_id + 1;
    if (rid > cli_rows(m, CLT_TYPEDEF)) return false;

    const u32 flags = cli_cell(m, CLT_TYPEDEF, rid, 0);
    const char* raw_name = cli_string(m, cli_cell(m, CLT_TYPEDEF, rid, 1));
    const char* ns = cli_string(m, cli_cell(m, CLT_TYPEDEF, rid, 2));
    const u32 ext = cli_coded_token(CLC_TYPEDEFORREF, cli_cell(m, CLT_TYPEDEF, rid, 3));
    const Rva base = cf_type_rva(a, type_id);

    // Determine type kind (0 class, 1 struct, 2 interface, 3 enum, 4 delegate)
    char base_full[256] = "", base_short[128] = "";
    u8 kind = (flags & 0x0020u) ? 2 : 0;        // tdInterface
    if (ext && kind == 0) {
        CliOut bo = cli_out(base_full, sizeof(base_full));
        cli_type_fullname(&bo, m, ext);
        if (!strcmp(base_full, "System.Enum")) kind = 3;
        else if (!strcmp(base_full, "System.ValueType")) kind = 1;
        else if (!strcmp(base_full, "System.MulticastDelegate") || !strcmp(base_full, "System.Delegate")) kind = 4;
        cs_type_tok_name(m, ext, rid, 0, base_short, sizeof(base_short), 0);
    }

    if (ns[0]) {
        cb_begin(b, base, 0);
        cb_kw(b, "namespace");
        cb_tok(b, DTK_GLOBAL, ns);
        cb_tok(b, DTK_PUNCT, ";");
        cb_end(b);
        cb_blank(b, base);
    }

    cs_emit_attrs(b, m, cli_tok(CLT_TYPEDEF, rid), base, 0);

    // Type declaration
    char sname[160];
    cs_short_name(sname, sizeof(sname), raw_name);
    cb_begin(b, base, 0);
    cs_emit_type_mods(b, flags, kind);
    static const char* const KIND_KW[5] = { "class", "struct", "interface", "enum", "delegate" };
    cb_kw(b, KIND_KW[kind]);
    cb_tok(b, DTK_TYPE, sname);
    cs_emit_generic_params(b, m, cli_tok(CLT_TYPEDEF, rid));

    // Base class & implemented interfaces
    bool has_colon = false;
    auto put_base = [&](const char* tn) {
        if (!has_colon) { cb_sp(b); cb_tok(b, DTK_PUNCT, ":"); cb_sp(b); has_colon = true; }
        else { cb_tok(b, DTK_PUNCT, ","); cb_sp(b); }
        emit_type_expr(b, tn);
    };
    if (kind == 0 && ext && strcmp(base_full, "System.Object") && base_short[0]) put_base(base_short);
    if (kind == 3) {
        // Enum underlying type from `value__` field (omit default `int`)
        u32 ff, fe;
        cli_list(m, CLT_TYPEDEF, rid, 4, CLT_FIELD, &ff, &fe);
        for (u32 idx = ff; idx < fe; ++idx) {
            const u32 frid = cli_list_row(m, CLT_FIELD, idx);
            if (!strcmp(cli_string(m, cli_cell(m, CLT_FIELD, frid, 1)), "value__")) {
                const u8* fp = nullptr;
                u32 fn = 0;
                if (cli_blob(m, cli_cell(m, CLT_FIELD, frid, 2), &fp, &fn) && fn >= 2 && fp[0] == CLI_CC_FIELD) {
                    ++fp;
                    char ut[64];
                    CliOut uo = cli_out(ut, sizeof(ut));
                    if (cs_sig_type(m, &fp, fp + fn - 1, rid, 0, &uo, 0) && ut[0] && strcmp(ut, "int")) put_base(ut);
                }
                break;
            }
        }
    }
    const u32 irows = cli_rows(m, CLT_INTERFACEIMPL);
    for (u32 ir = cli_find_first(m, CLT_INTERFACEIMPL, 0, rid);
         ir && ir <= irows && cli_cell(m, CLT_INTERFACEIMPL, ir, 0) == rid; ++ir) {
        const u32 itok = cli_coded_token(CLC_TYPEDEFORREF, cli_cell(m, CLT_INTERFACEIMPL, ir, 1));
        char iname[160];
        if (cs_type_tok_name(m, itok, rid, 0, iname, sizeof(iname), 0) && iname[0]) put_base(iname);
    }

    cb_sp(b);
    cb_tok(b, DTK_PUNCT, "{");
    cb_end(b);

    // Fields (enum members vs regular fields)
    bool any_member = false;
    u32 ff, fe;
    cli_list(m, CLT_TYPEDEF, rid, 4, CLT_FIELD, &ff, &fe);
    for (u32 idx = ff; idx < fe; ++idx) {
        const u32 frid = cli_list_row(m, CLT_FIELD, idx);
        if (!frid || frid > cli_rows(m, CLT_FIELD)) continue;
        const u32 fflags = cli_cell(m, CLT_FIELD, frid, 0);
        const char* fname = cli_string(m, cli_cell(m, CLT_FIELD, frid, 1));
        const Rva frva = c->field_addr && frid <= cli_rows(m, CLT_FIELD) ? c->field_addr[frid - 1] : base;
        if (kind == 3) {
            if (!strcmp(fname, "value__")) continue;
            cb_begin(b, frva != RVA_NONE ? frva : base, 4);
            cb_tok(b, DTK_GLOBAL, fname, frva != RVA_NONE ? frva : NONE);
            cb_sp(b); cb_tok(b, DTK_PUNCT, "="); cb_sp(b);
            if (!cs_emit_constant(b, m, cli_tok(CLT_FIELD, frid))) cb_tok(b, DTK_NUMBER, "0");
            cb_tok(b, DTK_PUNCT, ",");
            cb_end(b);
            any_member = true;
            continue;
        }
        char ftype[160] = "?";
        const u8* fp = nullptr;
        u32 fn = 0;
        if (cli_blob(m, cli_cell(m, CLT_FIELD, frid, 2), &fp, &fn) && fn >= 2 && fp[0] == CLI_CC_FIELD) {
            const u8* p = fp + 1;
            CliOut fo = cli_out(ftype, sizeof(ftype));
            cs_sig_type(m, &p, fp + fn, rid, 0, &fo, 0);
        }
        cb_begin(b, frva != RVA_NONE ? frva : base, 4);
        cs_emit_field_mods(b, fflags);
        emit_type_expr(b, ftype);
        cb_sp(b);
        cb_tok(b, DTK_GLOBAL, fname, frva != RVA_NONE ? frva : NONE);
        if (fflags & 0x0040u) {
            cb_sp(b); cb_tok(b, DTK_PUNCT, "="); cb_sp(b);
            if (!cs_emit_constant(b, m, cli_tok(CLT_FIELD, frid))) cb_tok(b, DTK_NUMBER, "0");
        }
        cb_tok(b, DTK_PUNCT, ";");
        cb_end(b);
        any_member = true;
    }

    // Properties (from PropertyMap / Property / MethodSemantics)
    const u32 pm = cli_find_first(m, CLT_PROPERTYMAP, 0, rid);
    if (pm && pm <= cli_rows(m, CLT_PROPERTYMAP) && cli_cell(m, CLT_PROPERTYMAP, pm, 0) == rid) {
        u32 pf, pe;
        cli_list(m, CLT_PROPERTYMAP, pm, 1, CLT_PROPERTY, &pf, &pe);
        if (pf < pe && any_member) cb_blank(b, base);
        for (u32 idx = pf; idx < pe; ++idx) {
            const u32 prid = cli_list_row(m, CLT_PROPERTY, idx);
            if (!prid || prid > cli_rows(m, CLT_PROPERTY)) continue;
            const char* pname = cli_string(m, cli_cell(m, CLT_PROPERTY, prid, 1));
            const u8* pp = nullptr;
            u32 pn = 0;
            char ptype[160] = "object";
            CliMethodSig ps = {};
            if (cli_blob(m, cli_cell(m, CLT_PROPERTY, prid, 2), &pp, &pn) && cli_method_sig(pp, pn, &ps)) {
                const u8* q = ps.ret;
                CliOut po = cli_out(ptype, sizeof(ptype));
                cs_sig_type(m, &q, ps.end, rid, 0, &po, 0);
            }
            // Find getter / setter in MethodSemantics
            u32 get_rid = 0, set_rid = 0;
            const u32 assoc = cli_coded_value(CLC_HASSEMANTICS, cli_tok(CLT_PROPERTY, prid));
            const u32 msrows = cli_rows(m, CLT_METHODSEMANTICS);
            for (u32 sr = cli_find_first(m, CLT_METHODSEMANTICS, 2, assoc);
                 sr && sr <= msrows && cli_cell(m, CLT_METHODSEMANTICS, sr, 2) == assoc; ++sr) {
                const u16 sem = (u16)cli_cell(m, CLT_METHODSEMANTICS, sr, 0);
                const u32 mrid = cli_cell(m, CLT_METHODSEMANTICS, sr, 1);
                if (sem & 2u) get_rid = mrid;
                if (sem & 1u) set_rid = mrid;
            }
            const u32 first_m = get_rid ? get_rid : set_rid;
            const Rva grva = get_rid && get_rid <= cli_rows(m, CLT_METHODDEF) ? c->method_addr[get_rid - 1] : RVA_NONE;
            const Rva srva = set_rid && set_rid <= cli_rows(m, CLT_METHODDEF) ? c->method_addr[set_rid - 1] : RVA_NONE;
            const Rva prva = grva != RVA_NONE ? grva : srva != RVA_NONE ? srva : base;
            cb_begin(b, prva, 4);
            if (first_m && first_m <= cli_rows(m, CLT_METHODDEF))
                cs_emit_method_mods(b, cli_cell(m, CLT_METHODDEF, first_m, 2), kind == 2, false);
            emit_type_expr(b, ptype);
            cb_sp(b);
            cb_tok(b, DTK_FUNC, pname, prva != RVA_NONE ? prva : NONE);
            cb_sp(b); cb_tok(b, DTK_PUNCT, "{"); cb_sp(b);
            if (get_rid) { cb_tok(b, DTK_FUNC, "get", grva != RVA_NONE ? grva : NONE); cb_tok(b, DTK_PUNCT, ";"); cb_sp(b); }
            if (set_rid) { cb_tok(b, DTK_FUNC, "set", srva != RVA_NONE ? srva : NONE); cb_tok(b, DTK_PUNCT, ";"); cb_sp(b); }
            cb_tok(b, DTK_PUNCT, "}");
            cb_end(b);
            any_member = true;
        }
    }

    // Events (from EventMap / Event / MethodSemantics)
    const u32 em = cli_find_first(m, CLT_EVENTMAP, 0, rid);
    if (em && em <= cli_rows(m, CLT_EVENTMAP) && cli_cell(m, CLT_EVENTMAP, em, 0) == rid) {
        u32 ef, ee;
        cli_list(m, CLT_EVENTMAP, em, 1, CLT_EVENT, &ef, &ee);
        for (u32 idx = ef; idx < ee; ++idx) {
            const u32 erid = cli_list_row(m, CLT_EVENT, idx);
            if (!erid || erid > cli_rows(m, CLT_EVENT)) continue;
            const char* ename = cli_string(m, cli_cell(m, CLT_EVENT, erid, 1));
            const u32 etok = cli_coded_token(CLC_TYPEDEFORREF, cli_cell(m, CLT_EVENT, erid, 2));
            char etype[128];
            cs_type_tok_name(m, etok, rid, 0, etype, sizeof(etype), 0);
            u32 add_rid = 0;
            const u32 assoc = cli_coded_value(CLC_HASSEMANTICS, cli_tok(CLT_EVENT, erid));
            const u32 msrows = cli_rows(m, CLT_METHODSEMANTICS);
            for (u32 sr = cli_find_first(m, CLT_METHODSEMANTICS, 2, assoc);
                 sr && sr <= msrows && cli_cell(m, CLT_METHODSEMANTICS, sr, 2) == assoc; ++sr)
                if (cli_cell(m, CLT_METHODSEMANTICS, sr, 0) & 8u) { add_rid = cli_cell(m, CLT_METHODSEMANTICS, sr, 1); break; }
            const Rva erva = add_rid && add_rid <= cli_rows(m, CLT_METHODDEF) ? c->method_addr[add_rid - 1] : base;
            cb_begin(b, erva != RVA_NONE ? erva : base, 4);
            if (add_rid && add_rid <= cli_rows(m, CLT_METHODDEF))
                cs_emit_method_mods(b, cli_cell(m, CLT_METHODDEF, add_rid, 2), kind == 2, false);
            cb_kw(b, "event");
            emit_type_expr(b, etype);
            cb_sp(b);
            cb_tok(b, DTK_FUNC, ename, erva != RVA_NONE ? erva : NONE);
            cb_tok(b, DTK_PUNCT, ";");
            cb_end(b);
            any_member = true;
        }
    }

    // Abstract / extern (P/Invoke) / runtime methods without IL bodies
    u32 mf, me;
    cli_list(m, CLT_TYPEDEF, rid, 5, CLT_METHODDEF, &mf, &me);
    bool any_abs = false;
    for (u32 idx = mf; idx < me; ++idx) {
        const u32 mrid = cli_list_row(m, CLT_METHODDEF, idx);
        if (!mrid || mrid > cli_rows(m, CLT_METHODDEF)) continue;
        if (c->bodies && c->bodies[mrid - 1].hdr != RVA_NONE) continue;
        if (c->method_addr && c->method_addr[mrid - 1] != RVA_NONE && an_func_at(a, c->method_addr[mrid - 1]) != NONE) continue;
        const u32 mflags = cli_cell(m, CLT_METHODDEF, mrid, 2);
        const char* mname = cli_string(m, cli_cell(m, CLT_METHODDEF, mrid, 3));
        const bool pinvoke = (mflags & 0x2000u) != 0;
        const Rva mrva = c->method_addr ? c->method_addr[mrid - 1] : base;
        if (any_member && !any_abs) cb_blank(b, base);
        if (pinvoke) {
            const u32 coded = cli_coded_value(CLC_MEMBERFORWARDED, cli_tok(CLT_METHODDEF, mrid));
            const u32 ir = cli_find_first(m, CLT_IMPLMAP, 1, coded);
            if (ir && ir <= cli_rows(m, CLT_IMPLMAP) && cli_cell(m, CLT_IMPLMAP, ir, 1) == coded) {
                const u32 modref = cli_cell(m, CLT_IMPLMAP, ir, 3);
                const char* dll = modref && modref <= cli_rows(m, CLT_MODULEREF) ? cli_string(m, cli_cell(m, CLT_MODULEREF, modref, 0)) : "?";
                const char* imp = cli_string(m, cli_cell(m, CLT_IMPLMAP, ir, 2));
                cb_begin(b, mrva != RVA_NONE ? mrva : base, 4);
                cb_tok(b, DTK_PUNCT, "[");
                cb_tok(b, DTK_TYPE, "DllImport");
                cb_tok(b, DTK_PUNCT, "(");
                cb_tokf(b, DTK_STRING, NONE, "\"%s\"", dll);
                if (imp[0] && strcmp(imp, mname)) {
                    cb_tok(b, DTK_PUNCT, ","); cb_sp(b);
                    cb_tok(b, DTK_VAR, "EntryPoint"); cb_sp(b); cb_tok(b, DTK_PUNCT, "="); cb_sp(b);
                    cb_tokf(b, DTK_STRING, NONE, "\"%s\"", imp);
                }
                cb_tok(b, DTK_PUNCT, ")]");
                cb_end(b);
            }
        }
        const u8* sp = nullptr;
        u32 sn = 0;
        CliMethodSig ms = {};
        char rtype[128] = "void";
        const u8* pp = nullptr;
        if (cli_blob(m, cli_cell(m, CLT_METHODDEF, mrid, 4), &sp, &sn) && cli_method_sig(sp, sn, &ms)) {
            pp = ms.ret;
            CliOut ro = cli_out(rtype, sizeof(rtype));
            cs_sig_type(m, &pp, ms.end, rid, mrid, &ro, 0);
        }
        cb_begin(b, mrva != RVA_NONE ? mrva : base, 4);
        cs_emit_method_mods(b, mflags, kind == 2, pinvoke);
        if (!strcmp(mname, ".ctor")) {
            cb_tok(b, DTK_FUNC, sname, mrva != RVA_NONE ? mrva : NONE);
        } else {
            emit_type_expr(b, rtype);
            cb_sp(b);
            cb_tok(b, DTK_FUNC, mname, mrva != RVA_NONE ? mrva : NONE);
            cs_emit_generic_params(b, m, cli_tok(CLT_METHODDEF, mrid));
        }
        cb_tok(b, DTK_PUNCT, "(");
        for (u32 k = 0; pp && k < ms.param_count && k < 32; ++k) {
            if (k) { cb_tok(b, DTK_PUNCT, ","); cb_sp(b); }
            char pt[128];
            CliOut po = cli_out(pt, sizeof(pt));
            cs_sig_type(m, &pp, ms.end, rid, mrid, &po, 0);
            emit_type_expr(b, pt);
            cb_sp(b);
            const char* pn = cli_param_name(m, mrid, k + 1);
            if (pn && pn[0]) cb_tok(b, DTK_PARAM, pn);
            else cb_tokf(b, DTK_PARAM, NONE, "p%u", k);
        }
        cb_tok(b, DTK_PUNCT, ");");
        cb_end(b);
        any_abs = true;
        any_member = true;
    }

    if (any_member && has_code_methods) cb_blank(b, base);
    return true;
}

}  // namespace

// ---- public API ---------------------------------------------------------------------------------------

bool cf_skip_type(const Analysis* a, u32 type_id) {
    if (!a || !a->prog->img.vm || type_id >= a->prog->img.vm->type_count) return true;
    const VmModule* m = a->prog->img.vm;
    const VmType& t = m->types[type_id];
    if (m->isa == ISA_CIL && !strcmp(vm_str(m, t.name), "<Module>") && !t.field_count && !t.method_count) return true;
    return false;
}

bool cf_class_header(const Analysis* a, u32 type_id, bool has_code_methods, CfDoc* out) {
    CfBuild b;
    cb_init(&b, out);
    if (!a || !a->prog->img.vm || type_id >= a->prog->img.vm->type_count) return false;
    const VmModule* m = a->prog->img.vm;
    if (m->isa == ISA_JVM) return jvm_class_header(a, m, type_id, has_code_methods, &b);
    if (m->isa == ISA_DALVIK) return dalvik_class_header(a, m, type_id, has_code_methods, &b);
    if (m->isa == ISA_CIL) return cli_class_header(a, m, type_id, has_code_methods, &b);
    return false;
}

bool cf_class_footer(const Analysis* a, u32 type_id, CfDoc* out) {
    CfBuild b;
    cb_init(&b, out);
    if (!a || !a->prog->img.vm || type_id >= a->prog->img.vm->type_count) return false;
    const Rva r = cf_type_rva(a, type_id);
    cb_begin(&b, r, 0);
    cb_tok(&b, DTK_PUNCT, "}");
    cb_end(&b);
    cb_blank(&b, r);
    return true;
}

bool cf_method_signature(const Analysis* a, u32 func, const DecompOut* o, CfDoc* out) {
    CfBuild b;
    cb_init(&b, out);
    if (!a || func >= a->func_count || !a->prog->img.vm) return false;
    const VmModule* m = a->prog->img.vm;
    const Rva start = a->funcs[func].start;
    const u32 vmm = vm_method_starting(m, start);
    if (vmm == VM_NONE || vmm >= m->method_count) return false;
    const VmMethod& vm = m->methods[vmm];
    const char* mname = vm_str(m, vm.name);

    char sclass[160] = "";
    if (vm.type < m->type_count) {
        char full[512], pkg[384];
        vm_type_display(m, vm.type, full, sizeof(full));
        split_pkg(full, pkg, sizeof(pkg), sclass, sizeof(sclass));
        if (m->isa == ISA_CIL) {
            char tmp[160];
            cs_short_name(tmp, sizeof(tmp), sclass);
            snprintf(sclass, sizeof(sclass), "%s", tmp);
        }
    }

    if (m->isa == ISA_JVM || m->isa == ISA_DALVIK) {
        const JvmClassInfo* ci = m->isa == ISA_JVM ? jvm_class_of_method(m, vmm) : nullptr;
        const JvmMember* jm = ci && jvm_method_index(ci, vmm) < ci->cf.method_count ? &ci->cf.methods[jvm_method_index(ci, vmm)] : nullptr;
        if (ci && jm && ci->base < a->prog->img.mem_size)
            jvm_emit_annotations(&b, &ci->cf, a->prog->img.mem + ci->base, jm->attr_first, jm->attr_count, start, 4);
        cb_begin(&b, start, 4);
        if (!strcmp(mname, "<clinit>")) {
            cb_tok(&b, DTK_KEYWORD, "static", start);
            cb_end(&b);
            return true;
        }
        emit_java_mods(&b, vm.flags, 2);
        const char* sig = vm_str(m, vm.sig);
        if (!strcmp(mname, "<init>") && sclass[0]) {
            cb_tok(&b, DTK_FUNC, sclass, start);
        } else {
            const char* rp = strchr(sig, ')');
            char rtype[128];
            java_short_desc(rp ? rp + 1 : "V", rtype, sizeof(rtype));
            emit_type_expr(&b, rtype);
            cb_sp(&b);
            cb_tok(&b, DTK_FUNC, mname, start);
        }
        if (!emit_params_from_out(&b, o))
            emit_java_desc_params(&b, sig, nullptr, 0, (vm.flags & JACC_VARARGS) != 0);
        if (ci && jm && ci->base < a->prog->img.mem_size) jvm_emit_throws(&b, &ci->cf, a->prog->img.mem + ci->base, jm);
        cb_end(&b);
        return true;
    }

    if (m->isa == ISA_CIL) {
        const CliModule* c = cli_module_of(&a->prog->img);
        const u32 mrid = c && c->vm_method_rid ? c->vm_method_rid[vmm] : 0;
        const CliMeta* meta = c ? &c->meta : nullptr;
        const u32 trid = c && mrid && mrid <= cli_rows(meta, CLT_METHODDEF) ? c->method_type[mrid - 1] : 0;
        const bool is_iface = trid && (cli_cell(meta, CLT_TYPEDEF, trid, 0) & 0x0020u) != 0;
        if (meta && mrid) cs_emit_attrs(&b, meta, cli_tok(CLT_METHODDEF, mrid), start, 4);
        cb_begin(&b, start, 4);
        if (!strcmp(mname, ".cctor") && sclass[0]) {
            cb_kw(&b, "static");
            cb_tok(&b, DTK_FUNC, sclass, start);
            cb_tok(&b, DTK_PUNCT, "()");
            cb_end(&b);
            return true;
        }
        if (!strcmp(mname, "Finalize") && sclass[0] && !(vm.flags & 0x0010u)) {
            cb_tok(&b, DTK_PUNCT, "~");
            cb_tok(&b, DTK_FUNC, sclass, start);
            cb_tok(&b, DTK_PUNCT, "()");
            cb_end(&b);
            return true;
        }
        cs_emit_method_mods(&b, vm.flags, is_iface, (vm.flags & 0x2000u) != 0);
        if (!strcmp(mname, ".ctor") && sclass[0]) {
            cb_tok(&b, DTK_FUNC, sclass, start);
        } else {
            char rtype[128] = "void";
            if (meta && mrid) {
                const u8* sp = nullptr;
                u32 sn = 0;
                CliMethodSig ms = {};
                if (cli_blob(meta, cli_cell(meta, CLT_METHODDEF, mrid, 4), &sp, &sn) && cli_method_sig(sp, sn, &ms)) {
                    const u8* q = ms.ret;
                    CliOut ro = cli_out(rtype, sizeof(rtype));
                    cs_sig_type(meta, &q, ms.end, trid, mrid, &ro, 0);
                }
            }
            emit_type_expr(&b, rtype);
            cb_sp(&b);
            if (const char* op = cs_operator_symbol(mname)) {
                cb_kw(&b, "operator");
                cb_tok(&b, DTK_FUNC, op, start);
            } else {
                cb_tok(&b, DTK_FUNC, mname, start);
                if (meta && mrid) cs_emit_generic_params(&b, meta, cli_tok(CLT_METHODDEF, mrid));
            }
        }
        if (!emit_params_from_out(&b, o)) {
            cb_tok(&b, DTK_PUNCT, "(");
            if (meta && mrid) {
                const u8* sp = nullptr;
                u32 sn = 0;
                CliMethodSig ms = {};
                if (cli_blob(meta, cli_cell(meta, CLT_METHODDEF, mrid, 4), &sp, &sn) && cli_method_sig(sp, sn, &ms)) {
                    const u8* q = ms.ret;
                    cs_skip_type(&q, ms.end, 0);
                    for (u32 k = 0; k < ms.param_count && k < 32; ++k) {
                        if (k) { cb_tok(&b, DTK_PUNCT, ","); cb_sp(&b); }
                        char pt[128];
                        CliOut po = cli_out(pt, sizeof(pt));
                        cs_sig_type(meta, &q, ms.end, trid, mrid, &po, 0);
                        emit_type_expr(&b, pt);
                        cb_sp(&b);
                        const char* pn = cli_param_name(meta, mrid, k + 1);
                        if (pn && pn[0]) cb_tok(&b, DTK_PARAM, pn);
                        else cb_tokf(&b, DTK_PARAM, NONE, "p%u", k);
                    }
                }
            }
            cb_tok(&b, DTK_PUNCT, ")");
        }
        cb_end(&b);
        return true;
    }
    return false;
}

// ---- WebAssembly module header & export prefix --------------------------------------------------------

static const char* wasm_c_val(WasmVal v) {
    switch (wv_code(v)) {
        case 0x7F: return "int";
        case 0x7E: return "__int64";
        case 0x7D: return "float";
        case 0x7C: return "double";
        case 0x7B: return "v128_t";
        default: return "void *";
    }
}

bool cf_wasm_module_header(const Analysis* a, CfDoc* out) {
    CfBuild b;
    cb_init(&b, out);
    if (!a || !a->prog->img.vm) return false;
    const VmModule* m = a->prog->img.vm;
    const WasmInfo* w = wasm_info(m);
    if (!w) return false;

    const Rva top_rva = m->by_code_count ? m->methods[m->by_code[0]].code : 0;
    cb_begin(&b, top_rva, 0);
    if (w->module_name && vm_str(m, w->module_name)[0])
        cb_tokf(&b, DTK_COMMENT, NONE, "// WebAssembly module: %s  (%u functions, %u imports, %u exports)",
                vm_str(m, w->module_name), w->func_count - w->func_imports, w->import_count, w->export_count);
    else
        cb_tokf(&b, DTK_COMMENT, NONE, "// WebAssembly module  (%u functions, %u imports, %u exports)",
                w->func_count - w->func_imports, w->import_count, w->export_count);
    cb_end(&b);
    if (m->producer && m->producer[0]) {
        cb_begin(&b, top_rva, 0);
        cb_tokf(&b, DTK_COMMENT, NONE, "// Producer: %s", m->producer);
        cb_end(&b);
    }
    for (u32 i = 0; i < w->mem_count && i < 8; ++i) {
        const WasmLimits& lim = w->mems[i].lim;
        cb_begin(&b, w->mem_base != RVA_NONE ? w->mem_base : top_rva, 0);
        if (lim.flags & 1)
            cb_tokf(&b, DTK_COMMENT, NONE, "// memory %u: %llu..%llu pages%s%s", i, (unsigned long long)lim.min,
                    (unsigned long long)lim.max, (lim.flags & 4) ? " (memory64)" : "", (lim.flags & 2) ? " (shared)" : "");
        else
            cb_tokf(&b, DTK_COMMENT, NONE, "// memory %u: %llu pages%s%s", i, (unsigned long long)lim.min,
                    (lim.flags & 4) ? " (memory64)" : "", (lim.flags & 2) ? " (shared)" : "");
        cb_end(&b);
    }
    for (u32 i = 0; i < w->table_count && i < 8; ++i) {
        char vt[48];
        cb_begin(&b, top_rva, 0);
        cb_tokf(&b, DTK_COMMENT, NONE, "// table %u: %s (%llu entries)", i, wasm_val_name(w->tables[i].type, vt, sizeof(vt)),
                (unsigned long long)w->tables[i].lim.min);
        cb_end(&b);
    }

    // Imported functions
    bool any_imp = false;
    for (u32 i = 0; i < w->func_imports && i < w->func_count && i < 64; ++i) {
        const WasmFunc& wf = w->funcs[i];
        const Rva slot = wf.ref < m->ref_count ? m->refs[wf.ref].slot : RVA_NONE;
        if (!any_imp) { cb_blank(&b, slot != RVA_NONE ? slot : top_rva); any_imp = true; }
        cb_begin(&b, slot != RVA_NONE ? slot : top_rva, 0);
        cb_kw(&b, "extern");
        const WasmType* wt = wf.type < w->type_count ? &w->types[wf.type] : nullptr;
        cb_tok(&b, DTK_TYPE, wt && wt->results ? wasm_c_val(w->vals[wt->first + wt->params]) : "void");
        cb_sp(&b);
        char fn[160];
        wasm_func_name(m, i, fn, sizeof(fn));
        cb_tok(&b, DTK_FUNC, fn, slot != RVA_NONE ? slot : NONE);
        cb_tok(&b, DTK_PUNCT, "(");
        if (wt && wt->params) {
            for (u32 k = 0; k < wt->params; ++k) {
                if (k) { cb_tok(&b, DTK_PUNCT, ","); cb_sp(&b); }
                cb_tok(&b, DTK_TYPE, wasm_c_val(w->vals[wt->first + k]));
            }
        } else cb_tok(&b, DTK_TYPE, "void");
        cb_tok(&b, DTK_PUNCT, ");");
        cb_end(&b);
    }
    if (w->func_imports > 64) {
        cb_begin(&b, top_rva, 0);
        cb_tokf(&b, DTK_COMMENT, NONE, "// ... %u more imported functions (Imports panel)", w->func_imports - 64);
        cb_end(&b);
    }

    // Globals
    bool any_glob = false;
    for (u32 i = 0; i < w->global_count && i < 64; ++i) {
        const WasmGlobal& g = w->globals[i];
        const Rva grva = g.slot != RVA_NONE ? g.slot : top_rva;
        if (!any_glob) { cb_blank(&b, grva); any_glob = true; }
        cb_begin(&b, grva, 0);
        cb_kw(&b, g.ref != VM_NONE ? "extern" : g.mut ? "static" : "const");
        cb_tok(&b, DTK_TYPE, wasm_c_val(g.type));
        cb_sp(&b);
        char gn[128];
        if (g.name && vm_str(m, g.name)[0]) snprintf(gn, sizeof(gn), "%s", vm_str(m, g.name));
        else snprintf(gn, sizeof(gn), "g%u", i);
        cb_tok(&b, DTK_GLOBAL, gn, g.slot != RVA_NONE ? g.slot : NONE);
        if (g.init_kind == WINIT_CONST && g.ref == VM_NONE) {
            cb_sp(&b); cb_tok(&b, DTK_PUNCT, "="); cb_sp(&b);
            const u8 vc = wv_code(g.type);
            if (vc == 0x7D) { f32 fv; u32 u = (u32)g.init; memcpy(&fv, &u, 4); cb_tokf(&b, DTK_NUMBER, NONE, "%gf", (double)fv); }
            else if (vc == 0x7C) { f64 dv; memcpy(&dv, &g.init, 8); cb_tokf(&b, DTK_NUMBER, NONE, "%.17g", dv); }
            else if (vc == 0x7E) cb_tokf(&b, DTK_NUMBER, NONE, "%lld", (long long)g.init);
            else cb_tokf(&b, DTK_NUMBER, NONE, "%d", (i32)g.init);
        }
        cb_tok(&b, DTK_PUNCT, ";");
        cb_end(&b);
    }
    cb_blank(&b, top_rva);
    return true;
}

bool cf_wasm_func_prefix(const Analysis* a, u32 func, CfDoc* out) {
    CfBuild b;
    cb_init(&b, out);
    if (!a || func >= a->func_count || !a->prog->img.vm) return false;
    const VmModule* m = a->prog->img.vm;
    const WasmInfo* w = wasm_info(m);
    if (!w) return false;
    const Rva start = a->funcs[func].start;
    const u32 vmm = vm_method_starting(m, start);
    if (vmm == VM_NONE) return false;
    const u32 fi = wasm_func_of_method(w, vmm);
    if (fi >= w->func_count) return false;
    const WasmFunc& wf = w->funcs[fi];
    if (wf.export_name && vm_str(m, wf.export_name)[0]) {
        cb_begin(&b, start, 0);
        cb_tokf(&b, DTK_COMMENT, NONE, "// export \"%s\" (func[%u])", vm_str(m, wf.export_name), fi);
        cb_end(&b);
        return true;
    }
    return false;
}

// ---- Python code-object summary -----------------------------------------------------------------------

bool cf_python_summary(const Analysis* a, u32 func, CfDoc* out) {
    CfBuild b;
    cb_init(&b, out);
    if (!a || func >= a->func_count || !a->prog->img.vm) return false;
    const VmModule* mod = a->prog->img.vm;
    const Rva start = a->funcs[func].start;
    const u32 vmm = vm_method_starting(mod, start);
    if (vmm == VM_NONE) return false;
    u32 ci = 0;
    const PyFile* pf = py_file_of_method(mod, vmm, &ci);
    if (!pf) return false;
    const PyMarshal pm = py_file_marshal(pf, &a->prog->img);
    if (ci >= pm.code_count) return false;
    const PyCode& co = pm.codes[ci];

    char fname[256], qname[256];
    py_str_copy(&pm, co.filename, fname, sizeof(fname));
    py_str_copy(&pm, co.qualname != PY_NO_OBJ ? co.qualname : co.name, qname, sizeof(qname));
    if (!qname[0]) snprintf(qname, sizeof(qname), "%s", vm_str(mod, mod->methods[vmm].name));

    cb_begin(&b, start, 0);
    cb_tokf(&b, DTK_COMMENT, NONE, "# Python %u.%u bytecode (disassembly only — no decompiler front end)",
            pf->ver >> 8, pf->ver & 0xFF);
    cb_end(&b);
    if (fname[0]) {
        cb_begin(&b, start, 0);
        cb_tokf(&b, DTK_COMMENT, NONE, "# Source: %s:%d", fname, co.firstlineno);
        cb_end(&b);
    }
    cb_blank(&b, start);

    // Signature line: def name(a, b, *args, **kwargs):
    const u32 var_tup = co.varnames < pm.obj_count && pm.objs[co.varnames].kind == PYT_TUPLE ? co.varnames : PY_NO_OBJ;
    const u32 nvars = var_tup != PY_NO_OBJ ? pm.objs[var_tup].n : 0;
    const u32 var_at = var_tup != PY_NO_OBJ ? pm.objs[var_tup].at : 0;
    const u32 pos = co.argcount > 0 ? (u32)co.argcount : 0;
    const u32 kw = co.kwonlyargcount > 0 ? (u32)co.kwonlyargcount : 0;
    const bool has_vargs = (co.flags & 0x04u) != 0;
    const bool has_kwargs = (co.flags & 0x08u) != 0;

    cb_begin(&b, start, 0);
    if (!strcmp(qname, "<module>")) {
        cb_tok(&b, DTK_COMMENT, "# module body");
    } else {
        if (co.flags & 0x80u) cb_kw(&b, "async");
        cb_kw(&b, "def");
        cb_tok(&b, DTK_FUNC, qname, start);
        cb_tok(&b, DTK_PUNCT, "(");
        u32 idx = 0;
        bool first = true;
        auto put_arg = [&](const char* prefix) {
            if (idx >= nvars || var_at + idx >= pm.item_count) return;
            char an[96];
            py_str_copy(&pm, pm.items[var_at + idx], an, sizeof(an));
            if (!first) { cb_tok(&b, DTK_PUNCT, ","); cb_sp(&b); }
            first = false;
            if (prefix[0]) cb_tok(&b, DTK_PUNCT, prefix);
            cb_tok(&b, DTK_PARAM, an[0] ? an : "_");
            ++idx;
        };
        for (u32 i = 0; i < pos; ++i) put_arg("");
        if (has_vargs) put_arg("*");
        else if (kw) {
            if (!first) { cb_tok(&b, DTK_PUNCT, ","); cb_sp(&b); }
            cb_tok(&b, DTK_PUNCT, "*");
            first = false;
        }
        for (u32 i = 0; i < kw; ++i) put_arg("");
        if (has_kwargs) put_arg("**");
        cb_tok(&b, DTK_PUNCT, "):");
    }
    cb_end(&b);

    // Locals beyond parameters
    const u32 arg_total = pos + kw + (has_vargs ? 1u : 0u) + (has_kwargs ? 1u : 0u);
    if (nvars > arg_total) {
        cb_begin(&b, start, 4);
        cb_tok(&b, DTK_COMMENT, "# locals: ");
        for (u32 i = arg_total; i < nvars && i < arg_total + 32 && var_at + i < pm.item_count; ++i) {
            char ln[96];
            py_str_copy(&pm, pm.items[var_at + i], ln, sizeof(ln));
            if (i > arg_total) { cb_tok(&b, DTK_PUNCT, ","); cb_sp(&b); }
            cb_tok(&b, DTK_VAR, ln);
        }
        cb_end(&b);
    }

    // Constants
    if (co.consts < pm.obj_count && pm.objs[co.consts].kind == PYT_TUPLE && pm.objs[co.consts].n) {
        const PyObj& ct = pm.objs[co.consts];
        cb_blank(&b, start);
        cb_begin(&b, start, 4);
        cb_tokf(&b, DTK_COMMENT, NONE, "# constants (%u):", ct.n);
        cb_end(&b);
        for (u32 i = 0; i < ct.n && i < 24 && ct.at + i < pm.item_count; ++i) {
            char rb[160];
            PyOut po = py_out(rb, sizeof(rb));
            py_repr(&po, &pm, pm.items[ct.at + i], pf->ver);
            cb_begin(&b, start, 4);
            cb_tokf(&b, DTK_COMMENT, NONE, "#   [%u] = %s", i, rb);
            cb_end(&b);
        }
    }
    cb_blank(&b, start);
    cb_begin(&b, start, 4);
    cb_tok(&b, DTK_COMMENT, "# Switch to the Python Bytecode view (Tab / F5) to inspect instructions.");
    cb_end(&b);
    return true;
}

// ---- navigation & tree label helpers ------------------------------------------------------------------

u32 cf_type_of_rva(const Analysis* a, Rva rva) {
    if (!a || !a->prog->img.vm || rva == RVA_NONE) return VM_NONE;
    const VmModule* m = a->prog->img.vm;
    // 1. Inside a method's bytecode
    const u32 vmm = vm_method_at(m, rva);
    if (vmm != VM_NONE && m->methods[vmm].type < m->type_count) return m->methods[vmm].type;
    // 2. JVM: anywhere inside the class file's bytes
    if (m->isa == ISA_JVM) {
        if (const JvmClassInfo* ci = jvm_class_at(m, rva))
            if (ci->type < m->type_count) return ci->type;
    }
    // 3. .NET: TypeDef / Field / MethodDef .meta slot
    if (m->isa == ISA_CIL) {
        if (const CliModule* c = cli_module_of(&a->prog->img)) {
            const u32 nt = cli_rows(&c->meta, CLT_TYPEDEF);
            if (c->typedef_addr)
                for (u32 i = 0; i < nt && i < m->type_count; ++i)
                    if (c->typedef_addr[i] == rva) return i;
            const u32 nf = cli_rows(&c->meta, CLT_FIELD);
            if (c->field_addr && c->field_type)
                for (u32 i = 0; i < nf; ++i)
                    if (c->field_addr[i] == rva && c->field_type[i] && c->field_type[i] <= m->type_count)
                        return c->field_type[i] - 1;
            const u32 nm = cli_rows(&c->meta, CLT_METHODDEF);
            if (c->method_addr && c->method_type)
                for (u32 i = 0; i < nm; ++i)
                    if (c->method_addr[i] == rva && c->method_type[i] && c->method_type[i] <= m->type_count)
                        return c->method_type[i] - 1;
        }
    }
    // 4. Field data RVA
    for (u32 i = 0; i < m->field_count; ++i)
        if (m->fields[i].data == rva && m->fields[i].type < m->type_count) return m->fields[i].type;
    return VM_NONE;
}

Rva cf_type_rva(const Analysis* a, u32 type_id) {
    if (!a || !a->prog->img.vm || type_id >= a->prog->img.vm->type_count) return RVA_NONE;
    const VmModule* m = a->prog->img.vm;
    const VmType& t = m->types[type_id];
    for (u32 i = 0; i < t.method_count && t.first_method + i < m->method_count; ++i)
        if (m->methods[t.first_method + i].code != RVA_NONE) return m->methods[t.first_method + i].code;
    if (m->isa == ISA_JVM)
        if (const JvmClassInfo* ci = jvm_class_of_type(m, type_id)) return ci->base;
    if (m->isa == ISA_CIL)
        if (const CliModule* c = cli_module_of(&a->prog->img))
            if (c->typedef_addr && type_id < cli_rows(&c->meta, CLT_TYPEDEF) && c->typedef_addr[type_id] != RVA_NONE)
                return c->typedef_addr[type_id];
    for (u32 i = 0; i < t.field_count && t.first_field + i < m->field_count; ++i)
        if (m->fields[t.first_field + i].data != RVA_NONE) return m->fields[t.first_field + i].data;
    return RVA_NONE;
}

Rva cf_field_rva(const Analysis* a, u32 field_id) {
    if (!a || !a->prog->img.vm || field_id >= a->prog->img.vm->field_count) return RVA_NONE;
    const VmModule* m = a->prog->img.vm;
    const VmField& f = m->fields[field_id];
    if (f.data != RVA_NONE) return f.data;
    if (m->isa == ISA_JVM && f.type < m->type_count) {
        if (const JvmClassInfo* ci = jvm_class_of_type(m, f.type)) {
            const u32 idx = field_id - ci->first_field;
            if (idx < ci->cf.field_count) return ci->base + ci->cf.fields[idx].off;
            return ci->base;
        }
    }
    return f.type < m->type_count ? cf_type_rva(a, f.type) : RVA_NONE;
}

u32 cf_method_tree_label(const VmModule* m, u32 method_id, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (!m || method_id >= m->method_count) return 0;
    const VmMethod& x = m->methods[method_id];
    const char* name = vm_str(m, x.name);
    const char* sig = vm_str(m, x.sig);
    char display_name[128];
    snprintf(display_name, sizeof(display_name), "%s", name);
    bool is_ctor = false;
    if ((!strcmp(name, "<init>") || !strcmp(name, ".ctor")) && x.type < m->type_count) {
        char full[256], pkg[192], sn[128];
        vm_type_display(m, x.type, full, sizeof(full));
        split_pkg(full, pkg, sizeof(pkg), sn, sizeof(sn));
        if (m->isa == ISA_CIL) cs_short_name(display_name, sizeof(display_name), sn);
        else snprintf(display_name, sizeof(display_name), "%s", sn);
        is_ctor = true;
    } else if (!strcmp(name, "<clinit>") || !strcmp(name, ".cctor")) {
        return (u32)snprintf(buf, cap, "static { }");
    }

    if ((m->isa == ISA_JVM || m->isa == ISA_DALVIK) && sig[0] == '(') {
        char params[192] = "";
        u32 pn = 0;
        const char* p = sig + 1;
        while (*p && *p != ')') {
            const char* s = p;
            while (*p == '[') ++p;
            if (*p == 'L') { while (*p && *p != ';') ++p; if (*p) ++p; }
            else if (*p) ++p;
            char one[96], ty[96];
            const u32 len = (u32)(p - s) < sizeof(one) - 1 ? (u32)(p - s) : (u32)sizeof(one) - 1;
            memcpy(one, s, len);
            one[len] = 0;
            java_short_desc(one, ty, sizeof(ty));
            pn += (u32)snprintf(params + pn, sizeof(params) - pn, "%s%s", pn ? ", " : "", ty);
            if (pn >= sizeof(params) - 4) break;
        }
        if (is_ctor) return (u32)snprintf(buf, cap, "%s(%s)", display_name, params);
        char rt[64];
        java_short_desc(*p == ')' ? p + 1 : "V", rt, sizeof(rt));
        return (u32)snprintf(buf, cap, "%s(%s) : %s", display_name, params, rt);
    }

    if (m->isa == ISA_CIL) {
        const CliModule* c = (const CliModule*)m->user;
        if (c && c->vm_method_rid) {
            const u32 mrid = c->vm_method_rid[method_id];
            const CliMeta* meta = &c->meta;
            const u32 trid = mrid && mrid <= cli_rows(meta, CLT_METHODDEF) ? c->method_type[mrid - 1] : 0;
            const u8* sp = nullptr;
            u32 sn = 0;
            CliMethodSig ms = {};
            if (mrid && cli_blob(meta, cli_cell(meta, CLT_METHODDEF, mrid, 4), &sp, &sn) && cli_method_sig(sp, sn, &ms)) {
                const u8* q = ms.ret;
                char rt[64] = "void";
                CliOut ro = cli_out(rt, sizeof(rt));
                cs_sig_type(meta, &q, ms.end, trid, mrid, &ro, 0);
                char params[192] = "";
                u32 pn = 0;
                for (u32 k = 0; k < ms.param_count && k < 16; ++k) {
                    char pt[64];
                    CliOut po = cli_out(pt, sizeof(pt));
                    cs_sig_type(meta, &q, ms.end, trid, mrid, &po, 0);
                    pn += (u32)snprintf(params + pn, sizeof(params) - pn, "%s%s", pn ? ", " : "", pt);
                    if (pn >= sizeof(params) - 4) break;
                }
                if (is_ctor) return (u32)snprintf(buf, cap, "%s(%s)", display_name, params);
                return (u32)snprintf(buf, cap, "%s(%s) : %s", display_name, params, rt);
            }
        }
    }
    return (u32)snprintf(buf, cap, "%s", display_name);
}

u32 cf_field_tree_label(const VmModule* m, u32 field_id, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (!m || field_id >= m->field_count) return 0;
    const VmField& f = m->fields[field_id];
    const char* name = vm_str(m, f.name);
    if (m->isa == ISA_JVM || m->isa == ISA_DALVIK) {
        char ty[96];
        java_short_desc(vm_str(m, f.sig), ty, sizeof(ty));
        return (u32)snprintf(buf, cap, "%s : %s", name, ty);
    }
    if (m->isa == ISA_CIL) {
        const CliModule* c = (const CliModule*)m->user;
        if (c) {
            const CliMeta* meta = &c->meta;
            const u32 frid = field_id + 1;
            const u32 trid = frid <= cli_rows(meta, CLT_FIELD) && c->field_type ? c->field_type[frid - 1] : 0;
            const u8* fp = nullptr;
            u32 fn = 0;
            if (frid <= cli_rows(meta, CLT_FIELD) && cli_blob(meta, cli_cell(meta, CLT_FIELD, frid, 2), &fp, &fn) &&
                fn >= 2 && fp[0] == CLI_CC_FIELD) {
                const u8* q = fp + 1;
                char ty[96];
                CliOut fo = cli_out(ty, sizeof(ty));
                cs_sig_type(meta, &q, fp + fn, trid, 0, &fo, 0);
                return (u32)snprintf(buf, cap, "%s : %s", name, ty);
            }
        }
    }
    return (u32)snprintf(buf, cap, "%s", name);
}

u32 cf_ref_tree_label(const VmModule* m, u32 ref_id, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (!m || ref_id >= m->ref_count) return 0;
    const VmRef& r = m->refs[ref_id];
    const char* name = vm_str(m, r.name);
    const char* sig = vm_str(m, r.sig);
    if (r.kind == VREF_FIELD) {
        if ((m->isa == ISA_JVM || m->isa == ISA_DALVIK) && sig[0]) {
            char ty[96];
            java_short_desc(sig, ty, sizeof(ty));
            return (u32)snprintf(buf, cap, "%s : %s", name, ty);
        }
        return (u32)snprintf(buf, cap, "%s", name);
    }
    if (r.kind == VREF_METHOD) {
        char display_name[128];
        bool is_ctor = false;
        if (!strcmp(name, "<init>")) {
            const char* owner = dotted_simple(vm_str(m, r.owner));
            const char* dollar = strrchr(owner, '$');
            snprintf(display_name, sizeof(display_name), "%s", dollar && dollar[1] ? dollar + 1 : owner);
            is_ctor = true;
        } else if (!strcmp(name, "<clinit>")) {
            return (u32)snprintf(buf, cap, "static { }");
        } else {
            snprintf(display_name, sizeof(display_name), "%s", name);
        }
        if ((m->isa == ISA_JVM || m->isa == ISA_DALVIK) && sig[0] == '(') {
            char params[192] = "";
            u32 pn = 0;
            const char* p = sig + 1;
            while (*p && *p != ')') {
                const char* s = p;
                while (*p == '[') ++p;
                if (*p == 'L') { while (*p && *p != ';') ++p; if (*p) ++p; }
                else if (*p) ++p;
                char one[96], ty[96];
                const u32 len = (u32)(p - s) < sizeof(one) - 1 ? (u32)(p - s) : (u32)sizeof(one) - 1;
                memcpy(one, s, len);
                one[len] = 0;
                java_short_desc(one, ty, sizeof(ty));
                pn += (u32)snprintf(params + pn, sizeof(params) - pn, "%s%s", pn ? ", " : "", ty);
                if (pn >= sizeof(params) - 4) break;
            }
            if (is_ctor) return (u32)snprintf(buf, cap, "%s(%s)", display_name, params);
            char rt[64];
            java_short_desc(*p == ')' ? p + 1 : "V", rt, sizeof(rt));
            return (u32)snprintf(buf, cap, "%s(%s) : %s", display_name, params, rt);
        }
        return (u32)snprintf(buf, cap, "%s", display_name);
    }
    return (u32)snprintf(buf, cap, "%s", dotted_simple(name));
}
