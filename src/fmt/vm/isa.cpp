// ISA table (docs/MANAGED.md §2.4): registry, the x86 rows over Zydis, per-address context and the text formatter
// shared by listing / disasm / exports for every ISA.
#include "fmt/vm/isa.h"
#include "fmt/vm/module.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static const IsaDesc* s_rows[ISA_COUNT];

void isa_register(IsaReg* r) {
    if (r->desc && r->desc->isa < ISA_COUNT) s_rows[r->desc->isa] = r->desc;
}

const IsaDesc* isa_desc(u8 isa) { return isa < ISA_COUNT ? s_rows[isa] : nullptr; }

const char* isa_name(u8 isa) {
    if (const IsaDesc* d = isa_desc(isa)) return d->name;
    switch (isa) {
        case ISA_X86_16: return "x86-16";
        case ISA_X86:    return "x86";
        case ISA_X64:    return "x86-64";
        case ISA_ARM32:  return "ARM32";
        case ISA_THUMB:  return "Thumb";
        case ISA_ARM64:  return "ARM64";
        case ISA_WASM:   return "Wasm";
        case ISA_CIL:    return "CIL";
        case ISA_DALVIK: return "Dalvik";
        case ISA_JVM:    return "JVM";
        case ISA_PYC:    return "Python";
        case ISA_TEST:   return "test";
        default:         return "?";
    }
}

u8 image_isa_at(const Image* img, Rva rva) {
    u32 lo = 0, hi = img->isa_range_count;          // last range starting at or before rva
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (img->isa_ranges[mid].rva <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo) {
        const IsaRange& r = img->isa_ranges[lo - 1];
        if (rva - r.rva < r.size) return r.isa;
    }
    return img->isa;
}

// ---- tokens ----

bool vt_text(VmTokBuf* b, u8 kind, const char* s, u32 len) {
    if (b->count >= ARRAY_COUNT(b->toks) || len > sizeof(b->text) - b->used) { b->full = true; return false; }
    VmTok* t = &b->toks[b->count++];
    t->kind = kind;
    t->off = (u16)b->used;
    t->len = (u16)len;
    t->rva = RVA_NONE;
    memcpy(b->text + b->used, s, len);
    b->used += len;
    return true;
}

bool vt_put(VmTokBuf* b, u8 kind, const char* fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if (n >= (int)sizeof(tmp)) { n = (int)sizeof(tmp) - 1; b->full = true; }
    return vt_text(b, kind, tmp, (u32)n);
}

bool vt_addr(VmTokBuf* b, Rva rva) {
    if (!vt_text(b, VT_ADDR, "", 0)) return false;
    b->toks[b->count - 1].rva = rva;
    return true;
}

u32 vt_flatten(const VmTokBuf* t, const Image* img, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    if (!cap) return 0;
    u32 n = 0;
    auto put = [&](const char* s, u32 len) {
        if (n + 1 >= cap) return;
        if (len > cap - 1 - n) len = cap - 1 - n;
        memcpy(buf + n, s, len);
        n += len;
    };
    for (u32 i = 0; i < t->count; ++i) {
        const VmTok& k = t->toks[i];
        if (k.kind == VT_ADDR) {
            const u64 va = img->base + k.rva;
            const char* name = sym ? sym(user, va) : nullptr;
            char tmp[32];
            if (!name) { snprintf(tmp, sizeof(tmp), "0x%llX", (unsigned long long)va); name = tmp; }
            put(name, (u32)strlen(name));
        } else {
            put(t->text + k.off, k.len);
        }
        if (k.kind == VT_MNEMONIC && i + 1 < t->count) put(" ", 1);
    }
    if (t->full) put(" ...", 4);
    buf[n] = 0;
    return n;
}

// ---- context / dispatch ----

u8 isa_ctx_at(const Image* img, Rva rva, IsaCtx* out) {
    *out = {};
    out->img = img;
    out->mod = img->vm;
    out->method = 0xFFFFFFFFu;
    out->func = RVA_NONE;
    out->cs_base = X86_CS_UNKNOWN;
    const u8 isa = image_isa_at(img, rva);
    if (img->vm) {
        out->version = img->vm->version;
        const u32 m = vm_method_at(img->vm, rva);
        if (m != 0xFFFFFFFFu) {
            out->method = m;
            out->func = img->vm->methods[m].code;
            out->func_size = img->vm->methods[m].code_size;
        }
    }
    return isa;
}

static u32 avail_at(const IsaCtx* c, Rva rva, u32 max_len) {
    const Image* img = c->img;
    if (rva >= img->mem_size) return 0;
    u32 avail = img->mem_size - rva;
    if (c->func != RVA_NONE && c->func_size && rva >= c->func && rva - c->func < c->func_size)
        avail = c->func_size - (rva - c->func) < avail ? c->func_size - (rva - c->func) : avail;
    if (max_len && avail > max_len) avail = max_len;
    return avail;
}

bool isa_decode(const IsaCtx* c, u8 isa, Rva rva, VmInsn* out) {
    *out = {};
    out->rva = rva;
    out->len = 1;
    out->flow = FLOW_INVALID;
    out->target = out->ref = RVA_NONE;
    const IsaDesc* d = isa_desc(isa);
    const u32 avail = avail_at(c, rva, isa_is_x86(isa) ? 15 : isa_is_arm(isa) ? 4 : 0);
    if (!d || !d->decode || !avail) return false;
    out->flow = FLOW_NONE;                  // decoders only set what differs from a plain fall-through instruction
    if (!d->decode(c, c->img->mem + rva, avail, rva, out)) {
        out->len = 1;
        out->flow = FLOW_INVALID;
        return false;
    }
    if (!out->len || out->len > avail) { out->len = 1; out->flow = FLOW_INVALID; return false; }
    return true;
}

u32 isa_format_text(const IsaCtx* c, u8 isa, Rva rva, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    const IsaDesc* d = isa_desc(isa);
    VmInsn in;
    const bool ok = isa_decode(c, isa, rva, &in);
    if (!ok || !d) {
        if (rva < c->img->mem_size) snprintf(buf, cap, "db %02Xh", c->img->mem[rva]);
        else snprintf(buf, cap, "??");
        return 0;
    }
    if (d->format_text) return d->format_text(c, &in, buf, cap, sym, user) ? in.len : 0;
    VmTokBuf t;
    vt_reset(&t);
    if (d->format) d->format(c, &in, &t);
    if (!t.count) vt_put(&t, VT_MNEMONIC, "%s", d->op_name && d->op_name(in.op) ? d->op_name(in.op) : "?");
    vt_flatten(&t, c->img, buf, cap, sym, user);
    return in.len;
}

// ---- x86 rows (Zydis) ----

static Arch arch_of(u8 isa) { return isa == ISA_X86_16 ? ARCH_X86_16 : isa == ISA_X86 ? ARCH_X86 : ARCH_X64; }

static bool x86_row_decode(u8 isa, const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) {
    Insn in;
    const u32 len = x86_decode_cs(arch_of(isa), p, avail, c->img->base, rva, c->cs_base, &in);
    out->rva = rva;
    out->len = len ? len : 1;
    out->op = in.mnemonic;
    out->flow = in.flow;
    out->target = in.target;
    out->ref = RVA_NONE;
    return len != 0;
}

static u32 x86_row_format_text(u8 isa, const IsaCtx* c, const VmInsn* in, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    const Image* img = c->img;
    const u32 left = img->mem_size - in->rva;
    return x86_format_cs(arch_of(isa), img->mem + in->rva, left < 15 ? left : 15, img->base + in->rva, c->cs_base, buf, cap,
                         sym, user);
}

static u32 x86_row_format(u8 isa, const IsaCtx* c, const VmInsn* in, VmTokBuf* out) {
    char text[256];
    x86_row_format_text(isa, c, in, text, sizeof(text), nullptr, nullptr);
    vt_text(out, VT_TEXT, text, (u32)strlen(text));
    return out->count;
}

#define X86_ROW(NAME, ISA, LABEL)                                                                                    \
    static bool NAME##_decode(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) {                       \
        return x86_row_decode(ISA, c, p, avail, rva, out);                                                           \
    }                                                                                                                \
    static u32 NAME##_format(const IsaCtx* c, const VmInsn* in, VmTokBuf* out) { return x86_row_format(ISA, c, in, out); } \
    static u32 NAME##_text(const IsaCtx* c, const VmInsn* in, char* buf, u32 cap, SymbolizeFn sym, void* user) {     \
        return x86_row_format_text(ISA, c, in, buf, cap, sym, user);                                                 \
    }                                                                                                                \
    static const IsaDesc NAME = { ISA, LABEL, 15, NAME##_decode, NAME##_format, nullptr, x86_mnemonic_name,           \
                                  NAME##_text, nullptr };                                                            \
    ISA_REGISTER(NAME)

X86_ROW(s_isa_x86_16, ISA_X86_16, "x86-16");
X86_ROW(s_isa_x86, ISA_X86, "x86");
X86_ROW(s_isa_x64, ISA_X64, "x86-64");
