#include "arch/x86.h"
#include <Zydis.h>
#include <stdio.h>
#include <string.h>

static ZydisDecoder s_dec[2];       // [0] = 32-bit, [1] = 64-bit
static ZydisFormatter s_fmt;
static ZydisFormatterFunc s_print_address_abs;     // Zydis' default, called when no symbol matches

struct FmtUser {
    SymbolizeFn fn;
    void* user;
};

// Appends to a formatter string. The amalgamation doesn't contain Zycore's String.c (ZyanStringAppend), so this
// writes the vector directly: the formatter's string is a fixed-capacity view of our output buffer whose
// `size` counts the terminating NUL.
static ZyanStatus append(ZyanString* s, const char* text) {
    const ZyanUSize len = strlen(text);
    ZyanVector* v = &s->vector;
    if (v->size == 0 || v->size + len > v->capacity) return ZYAN_STATUS_INSUFFICIENT_BUFFER_SIZE;
    char* data = (char*)v->data;
    memcpy(data + v->size - 1, text, len);
    v->size += len;
    data[v->size - 1] = 0;
    return ZYAN_STATUS_SUCCESS;
}

// Formatter hook: absolute addresses (branch targets, rip-relative memory) print as symbol names when known.
static ZyanStatus print_address_abs(const ZydisFormatter* f, ZydisFormatterBuffer* buf, ZydisFormatterContext* ctx) {
    const FmtUser* u = (const FmtUser*)ctx->user_data;
    ZyanU64 addr = 0;
    if (u && u->fn && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(ctx->instruction, ctx->operand, ctx->runtime_address, &addr))) {
        if (const char* name = u->fn(u->user, addr)) {
            ZYAN_CHECK(ZydisFormatterBufferAppend(buf, ZYDIS_TOKEN_SYMBOL));
            ZyanString* s = nullptr;
            ZYAN_CHECK(ZydisFormatterBufferGetString(buf, &s));
            return append(s, name);
        }
    }
    return s_print_address_abs(f, buf, ctx);
}

void x86_init() {
    ZydisDecoderInit(&s_dec[0], ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    ZydisDecoderInit(&s_dec[1], ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatterInit(&s_fmt, ZYDIS_FORMATTER_STYLE_INTEL);
    s_print_address_abs = (ZydisFormatterFunc)&print_address_abs;
    ZydisFormatterSetHook(&s_fmt, ZYDIS_FORMATTER_FUNC_PRINT_ADDRESS_ABS, (const void**)&s_print_address_abs);
}

static u8 classify(const ZydisDecodedInstruction& in) {
    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_INT3:
        case ZYDIS_MNEMONIC_UD0:
        case ZYDIS_MNEMONIC_UD1:
        case ZYDIS_MNEMONIC_UD2:
        case ZYDIS_MNEMONIC_HLT:
            return FLOW_TRAP;
        case ZYDIS_MNEMONIC_INT:
            return in.raw.imm[0].value.u == 0x29 ? FLOW_TRAP : FLOW_NONE;     // __fastfail
        default: break;
    }
    const bool direct = in.raw.imm[0].is_relative;
    switch (in.meta.category) {
        case ZYDIS_CATEGORY_COND_BR: return FLOW_JCC;
        case ZYDIS_CATEGORY_UNCOND_BR: return direct ? FLOW_JMP : FLOW_JMP_IND;
        case ZYDIS_CATEGORY_CALL: return direct ? FLOW_CALL : FLOW_CALL_IND;
        case ZYDIS_CATEGORY_RET: return FLOW_RET;
        default: return FLOW_NONE;
    }
}

u32 x86_decode(Arch arch, const u8* code, u32 avail, u64 base, Rva rva, Insn* out) {
    *out = { rva, 1, FLOW_INVALID, 0, RVA_NONE, 0 };
    ZydisDecoderContext ctx;
    ZydisDecodedInstruction in;
    const bool x64 = arch == ARCH_X64;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&s_dec[x64], &ctx, code, avail, &in))) return 0;
    out->len = in.length;
    out->mnemonic = (u16)in.mnemonic;
    out->flow = classify(in);

    // Target without decoding operands: relative immediate, rip-relative (x64) or absolute disp32 (x86) memory.
    const u64 next = base + rva + in.length;
    u64 target = 0;
    bool has_target = false;
    if (in.raw.imm[0].is_relative) {
        target = next + (u64)in.raw.imm[0].value.s;
        has_target = true;
    } else if ((in.attributes & ZYDIS_ATTRIB_HAS_MODRM) && in.raw.modrm.mod == 0 && in.raw.modrm.rm == 5) {
        target = x64 ? next + (u64)in.raw.disp.value : (u64)(u32)in.raw.disp.value;
        has_target = true;
    }
    if (!x64) target &= 0xFFFFFFFFull;
    if (has_target && target >= base && target - base < RVA_NONE) out->target = (Rva)(target - base);
    return in.length;
}

u32 x86_format(Arch arch, const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!avail || !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&s_dec[arch == ARCH_X64], code, avail, &in, ops))) {
        if (avail) snprintf(buf, cap, "db 0x%02X", code[0]);
        else snprintf(buf, cap, "??");
        return 0;
    }
    FmtUser u = { sym, user };
    if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&s_fmt, &in, ops, in.operand_count_visible, buf, cap, va, &u)))
        snprintf(buf, cap, "%s ?", ZydisMnemonicGetString(in.mnemonic));
    return in.length;
}

const char* x86_mnemonic_name(u16 mnemonic) {
    const char* s = ZydisMnemonicGetString((ZydisMnemonic)mnemonic);
    return s ? s : "?";
}
