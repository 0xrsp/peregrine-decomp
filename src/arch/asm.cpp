// Intel-syntax assembler: lexer → per-statement parser → ZydisEncoderRequest (trying operand-size candidates where
// the text leaves them open) → bytes. Labels are resolved by repeating passes until every address is stable.
#include "arch/asm.h"
#include "arch/zyd.h"
#include "core/vec.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- mnemonic / register name tables (sorted once, binary search) ----

namespace {
struct NameId {
    const char* name;
    u16 id;
};
}  // namespace

namespace {
struct NameTables {
    NameId mn[ZYDIS_MNEMONIC_MAX_VALUE + 1];
    u32 mn_count;
    NameId reg[ZYDIS_REGISTER_MAX_VALUE + 1];
    u32 reg_count;
};
}  // namespace

static int cmp_name(const void* a, const void* b) { return strcmp(((const NameId*)a)->name, ((const NameId*)b)->name); }

static NameTables* tables() {
    static NameTables t;
    static const bool built = [] {
        for (u32 i = 1; i <= ZYDIS_MNEMONIC_MAX_VALUE; ++i)
            if (const char* s = ZydisMnemonicGetString((ZydisMnemonic)i)) t.mn[t.mn_count++] = { s, (u16)i };
        for (u32 i = 1; i <= ZYDIS_REGISTER_MAX_VALUE; ++i)
            if (const char* s = ZydisRegisterGetString((ZydisRegister)i)) t.reg[t.reg_count++] = { s, (u16)i };
        qsort(t.mn, t.mn_count, sizeof(NameId), cmp_name);
        qsort(t.reg, t.reg_count, sizeof(NameId), cmp_name);
        return true;
    }();
    (void)built;
    return &t;
}

static u16 find_name(const NameId* tab, u32 n, const char* key) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        const int c = strcmp(tab[mid].name, key);
        if (c == 0) return tab[mid].id;
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

// Condition-code aliases (je → jz ...), applied to the j / set / cmov families.
static const char* const s_cc_alias[][2] = {
    { "e", "z" }, { "ne", "nz" }, { "c", "b" }, { "nae", "b" }, { "nc", "nb" }, { "ae", "nb" }, { "na", "be" },
    { "a", "nbe" }, { "pe", "p" }, { "po", "np" }, { "nge", "l" }, { "ge", "nl" }, { "ng", "le" }, { "g", "nle" },
};

static ZydisMnemonic find_mnemonic(const char* lower) {
    NameTables* t = tables();
    u16 id = find_name(t->mn, t->mn_count, lower);
    if (id) return (ZydisMnemonic)id;
    static const char* const simple[][2] = { { "sal", "shl" }, { "retn", "ret" }, { "int1", "int1" }, { "icebp", "int1" } };
    for (u32 i = 0; i < ARRAY_COUNT(simple); ++i)
        if (!strcmp(lower, simple[i][0])) return (ZydisMnemonic)find_name(t->mn, t->mn_count, simple[i][1]);
    static const char* const fam[] = { "cmov", "set", "j" };
    for (u32 f = 0; f < ARRAY_COUNT(fam); ++f) {
        const size_t fl = strlen(fam[f]);
        if (strncmp(lower, fam[f], fl)) continue;
        for (u32 i = 0; i < ARRAY_COUNT(s_cc_alias); ++i) {
            if (strcmp(lower + fl, s_cc_alias[i][0])) continue;
            char buf[32];
            snprintf(buf, sizeof(buf), "%s%s", fam[f], s_cc_alias[i][1]);
            return (ZydisMnemonic)find_name(t->mn, t->mn_count, buf);
        }
    }
    return ZYDIS_MNEMONIC_INVALID;
}

static ZydisRegister find_register(const char* lower) {
    NameTables* t = tables();
    return (ZydisRegister)find_name(t->reg, t->reg_count, lower);
}

// ---- lexer ----

namespace { enum TokKind : u8 { TK_END, TK_ID, TK_NUM, TK_STR, TK_P, TK_DECOR }; }

namespace {
struct Tok {
    u8 kind;
    char p;             // TK_P: the character
    u16 pos, len;       // in the statement text (TK_STR / TK_DECOR: contents without quotes / braces)
    u64 num;
};
}  // namespace

constexpr u32 MAX_TOKS = 2048;     // long db / dq lists

namespace {
struct Label {
    char name[64];
    u64 va;
    bool known;
};
}  // namespace

namespace {
struct Asm {
    const AsmOpts* o;
    ZydisMachineMode mode;
    u32 bits;
    Vec<Label> labels;
    bool need_pass;         // a label was used before it had an address in this pass
    bool collecting;        // pre-pass: only collect label names
    bool failed;
    char* err;
    u32 err_cap;
    u32 line;
    // current statement
    const char* s;
    Tok t[MAX_TOKS];
    u32 n, i;
    u64 va;
};
}  // namespace

static bool fail(Asm* a, const char* fmt, ...) {
    if (a->failed) return false;
    a->failed = true;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(a->err, a->err_cap, fmt, ap);
    va_end(ap);
    return false;
}

static bool is_id_start(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '.' || c == '@' || c == '?' || c == '$'; }
static bool is_id_char(char c) { return is_id_start(c) || (c >= '0' && c <= '9'); }

static int digit_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    return 99;
}

// Number token text → value. 0x / 0b prefixes, h suffix, decimal.
static bool parse_number(const char* s, u32 len, u64* out) {
    u32 base = 10, b = 0, e = len;
    if (len > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; b = 2; }
    else if (len > 2 && s[0] == '0' && (s[1] == 'b' || s[1] == 'B') && digit_val(s[2]) < 2) {
        base = 2; b = 2;
        for (u32 i = 2; i < len; ++i) if (digit_val(s[i]) > 1) { base = 16; b = 0; e = len; break; }   // 0b1Fh etc.
    }
    if (base != 16 && (s[len - 1] == 'h' || s[len - 1] == 'H')) { base = 16; b = 0; e = len - 1; }
    if (b >= e) return false;
    u64 v = 0;
    for (u32 i = b; i < e; ++i) {
        const int d = digit_val(s[i]);
        if (d >= (int)base) return false;
        v = v * base + (u64)d;
    }
    *out = v;
    return true;
}

static bool lex(Asm* a, const char* s, u32 len) {
    a->s = s;
    a->n = a->i = 0;
    u32 p = 0;
    while (p < len) {
        const char c = s[p];
        if (c == ' ' || c == '\t' || c == '\r') { ++p; continue; }
        if (a->n >= MAX_TOKS - 1) return fail(a, "statement too long");
        Tok* t = &a->t[a->n++];
        *t = {};
        t->pos = (u16)p;
        if (c == '"' || c == '\'') {
            const u32 b = ++p;
            while (p < len && s[p] != c) p += s[p] == '\\' && p + 1 < len ? 2 : 1;
            if (p >= len) return fail(a, "unterminated string");
            t->kind = TK_STR;
            t->pos = (u16)b;
            t->len = (u16)(p - b);
            ++p;
        } else if (c == '{') {
            const u32 b = ++p;
            while (p < len && s[p] != '}') ++p;
            if (p >= len) return fail(a, "missing '}'");
            t->kind = TK_DECOR;
            t->pos = (u16)b;
            t->len = (u16)(p - b);
            ++p;
        } else if (c >= '0' && c <= '9') {
            const u32 b = p;
            while (p < len && is_id_char(s[p])) ++p;
            t->kind = TK_NUM;
            t->len = (u16)(p - b);
            if (!parse_number(s + b, p - b, &t->num)) return fail(a, "bad number '%.*s'", (int)(p - b), s + b);
        } else if (is_id_start(c)) {
            const u32 b = p;
            while (p < len && (is_id_char(s[p]) || (s[p] == ':' && p + 1 < len && s[p + 1] == ':'))) p += s[p] == ':' ? 2 : 1;
            t->kind = TK_ID;
            t->len = (u16)(p - b);
        } else if (strchr(",[]+-*:()", c)) {
            t->kind = TK_P;
            t->p = c;
            t->len = 1;
            ++p;
        } else {
            return fail(a, "unexpected '%c'", c);
        }
    }
    a->t[a->n] = {};
    a->t[a->n].kind = TK_END;
    return true;
}

static inline const Tok& cur(const Asm* a) { return a->t[a->i]; }
static inline bool at_p(const Asm* a, char c) { return cur(a).kind == TK_P && cur(a).p == c; }
static inline bool accept_p(Asm* a, char c) {
    if (!at_p(a, c)) return false;
    ++a->i;
    return true;
}

// Lowercase copy of an identifier token (empty when it doesn't fit).
static const char* lower_tok(const Asm* a, const Tok& t, char* buf, u32 cap) {
    if (t.kind != TK_ID || t.len >= cap) { buf[0] = 0; return buf; }
    for (u32 i = 0; i < t.len; ++i) {
        const char c = a->s[t.pos + i];
        buf[i] = c >= 'A' && c <= 'Z' ? (char)(c + 32) : c;
    }
    buf[t.len] = 0;
    return buf;
}

static bool tok_is(const Asm* a, const Tok& t, const char* word) {
    char buf[32];
    return t.kind == TK_ID && !strcmp(lower_tok(a, t, buf, sizeof(buf)), word);
}

// Register at token `t` (st(i) consumes 3 more tokens when `advance`). 0 if none.
static ZydisRegister reg_at(Asm* a, u32 idx, bool advance) {
    const Tok& t = a->t[idx];
    if (t.kind != TK_ID) return ZYDIS_REGISTER_NONE;
    char buf[32];
    lower_tok(a, t, buf, sizeof(buf));
    if (!strcmp(buf, "st") && a->t[idx + 1].kind == TK_P && a->t[idx + 1].p == '(' && a->t[idx + 2].kind == TK_NUM &&
        a->t[idx + 3].kind == TK_P && a->t[idx + 3].p == ')' && a->t[idx + 2].num < 8) {
        if (advance) a->i = idx + 4;
        return (ZydisRegister)(ZYDIS_REGISTER_ST0 + a->t[idx + 2].num);
    }
    const ZydisRegister r = find_register(buf);
    if (r && advance) a->i = idx + 1;
    return r;
}

// ---- symbols + expressions ----

static Label* find_label(Asm* a, const char* name, u32 len) {
    for (u32 i = 0; i < a->labels.count; ++i) {
        Label* l = &a->labels.data[i];
        if (strlen(l->name) == len && !memcmp(l->name, name, len)) return l;
    }
    return nullptr;
}

static bool symbol_value(Asm* a, const Tok& t, u64* v) {
    const char* name = a->s + t.pos;
    if (t.len == 1 && name[0] == '$') { *v = a->va; return true; }
    if (Label* l = find_label(a, name, t.len)) {
        if (l->known) *v = l->va;
        else { *v = a->va; a->need_pass = true; }
        return true;
    }
    char buf[256];
    if (t.len >= sizeof(buf)) return fail(a, "symbol name too long");
    memcpy(buf, name, t.len);
    buf[t.len] = 0;
    if (a->o->resolve && a->o->resolve(a->o->user, buf, v)) return true;
    if (a->collecting) { *v = a->va; return true; }
    return fail(a, "unknown symbol '%s'", buf);
}

static bool expr(Asm* a, u64* v);

static bool factor(Asm* a, u64* v) {
    const Tok& t = cur(a);
    if (accept_p(a, '-')) {
        if (!factor(a, v)) return false;
        *v = (u64)-(i64)*v;
        return true;
    }
    if (accept_p(a, '+')) return factor(a, v);
    if (accept_p(a, '(')) {
        if (!expr(a, v)) return false;
        if (!accept_p(a, ')')) return fail(a, "missing ')'");
        return true;
    }
    if (t.kind == TK_NUM) { *v = t.num; ++a->i; return true; }
    if (t.kind == TK_ID) {
        if (reg_at(a, a->i, false)) return fail(a, "register not allowed here");
        ++a->i;
        return symbol_value(a, t, v);
    }
    return fail(a, "expected a value");
}

static bool term(Asm* a, u64* v) {
    if (!factor(a, v)) return false;
    while (at_p(a, '*') && reg_at(a, a->i + 1, false) == ZYDIS_REGISTER_NONE) {
        ++a->i;
        u64 r;
        if (!factor(a, &r)) return false;
        *v *= r;
    }
    return true;
}

static bool expr(Asm* a, u64* v) {
    if (!term(a, v)) return false;
    for (;;) {
        u64 r;
        if (accept_p(a, '+')) { if (!term(a, &r)) return false; *v += r; }
        else if (accept_p(a, '-')) { if (!term(a, &r)) return false; *v -= r; }
        else return true;
    }
}

// ---- operands ----

namespace { enum OpndKind : u8 { OK_NONE, OK_REG, OK_MEM, OK_IMM, OK_PTR }; }

namespace {
struct Opnd {
    u8 kind;
    ZydisRegister reg;
    ZydisRegister base, index, seg;
    u8 scale;
    i64 disp;
    u16 size;               // explicit memory size in bytes, 0 = open
    bool riprel;            // written as [rip+disp]: displacement is relative
    u64 imm;
    u16 ptr_seg;
    u32 ptr_off;
    u8 bcst;                // {1toN}
    ZydisRegister mask;     // {kN}
};
}  // namespace

namespace {
struct Decor {
    bool zeroing, sae;
    ZydisRoundingMode rounding;
};
}  // namespace

static const struct { const char* name; u16 size; } s_sizes[] = {
    { "byte", 1 }, { "word", 2 }, { "dword", 4 }, { "fword", 6 }, { "qword", 8 }, { "tbyte", 10 }, { "tword", 10 },
    { "oword", 16 }, { "xmmword", 16 }, { "ymmword", 32 }, { "zmmword", 64 },
};

static bool parse_decorators(Asm* a, Opnd* op, Decor* d) {
    while (cur(a).kind == TK_DECOR) {
        const Tok& t = a->t[a->i++];
        char buf[16];
        if (t.len >= sizeof(buf)) return fail(a, "bad decorator");
        for (u32 i = 0; i < t.len; ++i) buf[i] = (char)(a->s[t.pos + i] | 0x20);
        buf[t.len] = 0;
        if (buf[0] == 'k' && buf[1] >= '0' && buf[1] <= '7' && !buf[2]) op->mask = (ZydisRegister)(ZYDIS_REGISTER_K0 + (buf[1] - '0'));
        else if (!strcmp(buf, "z")) d->zeroing = true;
        else if (!strcmp(buf, "sae")) d->sae = true;
        else if (!strcmp(buf, "rn-sae")) { d->rounding = ZYDIS_ROUNDING_MODE_RN; d->sae = true; }
        else if (!strcmp(buf, "rd-sae")) { d->rounding = ZYDIS_ROUNDING_MODE_RD; d->sae = true; }
        else if (!strcmp(buf, "ru-sae")) { d->rounding = ZYDIS_ROUNDING_MODE_RU; d->sae = true; }
        else if (!strcmp(buf, "rz-sae")) { d->rounding = ZYDIS_ROUNDING_MODE_RZ; d->sae = true; }
        else if (!strncmp(buf, "1to", 3) && atoi(buf + 3) >= 2 && atoi(buf + 3) <= 64) op->bcst = (u8)atoi(buf + 3);
        else return fail(a, "unknown decorator {%s}", buf);
    }
    return true;
}

static bool is_seg_reg(ZydisRegister r) { return r >= ZYDIS_REGISTER_ES && r <= ZYDIS_REGISTER_GS; }

static bool parse_memory(Asm* a, Opnd* op) {
    // '[' already consumed
    op->kind = OK_MEM;
    i64 sign = 1;
    for (;;) {
        const ZydisRegister r = reg_at(a, a->i, false);
        if (r && is_seg_reg(r) && a->t[a->i + 1].kind == TK_P && a->t[a->i + 1].p == ':') {
            op->seg = r;
            a->i += 2;
            continue;
        }
        if (r) {
            reg_at(a, a->i, true);
            if (accept_p(a, '*')) {
                u64 sc;
                if (!factor(a, &sc)) return false;
                if (op->index) return fail(a, "two index registers");
                op->index = r;
                op->scale = (u8)sc;
            } else if (r == ZYDIS_REGISTER_RIP || r == ZYDIS_REGISTER_EIP) {
                if (op->base || sign < 0) return fail(a, "bad rip-relative operand");
                op->base = r;
                op->riprel = true;
            } else if (!op->base && sign > 0) {
                op->base = r;
            } else if (!op->index && sign > 0) {
                op->index = r;
                op->scale = 1;
            } else {
                return fail(a, "bad memory operand");
            }
        } else if (cur(a).kind == TK_NUM && a->t[a->i + 1].kind == TK_P && a->t[a->i + 1].p == '*' && reg_at(a, a->i + 2, false)) {
            const u64 sc = cur(a).num;
            a->i += 2;
            const ZydisRegister ir = reg_at(a, a->i, true);
            if (op->index) return fail(a, "two index registers");
            op->index = ir;
            op->scale = (u8)sc;
        } else {
            u64 v;
            if (!term(a, &v)) return false;
            op->disp += sign * (i64)v;
        }
        if (accept_p(a, '+')) sign = 1;
        else if (accept_p(a, '-')) sign = -1;
        else if (accept_p(a, ']')) break;
        else return fail(a, "expected '+', '-' or ']'");
    }
    if (op->scale && op->scale != 1 && op->scale != 2 && op->scale != 4 && op->scale != 8) return fail(a, "scale must be 1, 2, 4 or 8");
    return true;
}

static bool parse_operand(Asm* a, Opnd* op, Decor* d) {
    *op = {};
    // size [ptr]
    char buf[32];
    lower_tok(a, cur(a), buf, sizeof(buf));
    for (u32 k = 0; k < ARRAY_COUNT(s_sizes); ++k) {
        if (strcmp(buf, s_sizes[k].name)) continue;
        op->size = s_sizes[k].size;
        ++a->i;
        if (tok_is(a, cur(a), "ptr")) ++a->i;
        break;
    }
    const ZydisRegister r = reg_at(a, a->i, false);
    if (r && is_seg_reg(r) && a->t[a->i + 1].kind == TK_P && a->t[a->i + 1].p == ':' && a->t[a->i + 2].kind == TK_P &&
        a->t[a->i + 2].p == '[') {
        op->seg = r;
        a->i += 3;
        const ZydisRegister seg = op->seg;
        if (!parse_memory(a, op)) return false;
        if (!op->seg) op->seg = seg;
    } else if (accept_p(a, '[')) {
        if (!parse_memory(a, op)) return false;
    } else if (op->size) {
        return fail(a, "expected a memory operand after the size");
    } else if (cur(a).kind == TK_DECOR) {
        op->kind = OK_NONE;             // decorator-only operand ({rn-sae})
    } else if (r) {
        reg_at(a, a->i, true);
        op->kind = OK_REG;
        op->reg = r;
    } else {
        u64 v;
        if (!expr(a, &v)) return false;
        if (accept_p(a, ':')) {
            u64 off;
            if (!expr(a, &off)) return false;
            op->kind = OK_PTR;
            op->ptr_seg = (u16)v;
            op->ptr_off = (u32)off;
        } else {
            op->kind = OK_IMM;
            op->imm = v;
        }
    }
    return parse_decorators(a, op, d);
}

// ---- encoding ----

static u16 reg_bytes(const Asm* a, ZydisRegister r) { return (u16)(ZydisRegisterGetWidth(a->mode, r) / 8); }

static ZydisInstructionAttributes seg_prefix(ZydisRegister seg) {
    switch (seg) {
        case ZYDIS_REGISTER_CS: return ZYDIS_ATTRIB_HAS_SEGMENT_CS;
        case ZYDIS_REGISTER_SS: return ZYDIS_ATTRIB_HAS_SEGMENT_SS;
        case ZYDIS_REGISTER_DS: return ZYDIS_ATTRIB_HAS_SEGMENT_DS;
        case ZYDIS_REGISTER_ES: return ZYDIS_ATTRIB_HAS_SEGMENT_ES;
        case ZYDIS_REGISTER_FS: return ZYDIS_ATTRIB_HAS_SEGMENT_FS;
        case ZYDIS_REGISTER_GS: return ZYDIS_ATTRIB_HAS_SEGMENT_GS;
        default: return 0;
    }
}

static i64 sext(u64 v, u32 bits) {
    if (bits >= 64) return (i64)v;
    const u64 m = 1ull << (bits - 1);
    v &= (1ull << bits) - 1;
    return (i64)((v ^ m) - m);
}

// Tried in order when the text leaves a memory size open: 32-bit first (the default operand size for most
// instructions in every mode), then 64-bit (push / call / jmp in 64-bit mode).
static const u16 s_mem_sizes[] = { 0, 4, 8, 2, 1, 16, 32, 64, 10, 6, 14, 28, 94, 108, 512 };

namespace {
struct Candidates {
    int mem[2];                 // request operand index of the first two memory operands, -1 = none
    u16 size[2][24];            // memory size candidates (bytes)
    u32 nsize[2];
    int imm;                    // request operand index of the (non-branch) immediate, -1 = none
    u64 imm_alt;                // the immediate sign-extended from the operand width (tried second)
    bool has_alt;
    // 32-bit mode, absolute address that fits in 16 bits: the encoder would pick 16-bit addressing (67 prefix).
    // It encodes a placeholder that needs 32 bits instead, which is then replaced by the real address.
    bool patch_disp;
    u32 disp;
};
}  // namespace

constexpr u32 DISP_PLACEHOLDER = 0x5AA5C33Cu;

// 64-bit mode: the encoder prefers `67 A0..A3 moffs32` (address-size override) for small absolute addresses
// like gs:[0x30]. Compilers emit `8A / 8B / 88 / 89 modrm=04 sib=25 disp32` there; rewrite to that form.
static u32 moffs32_to_sib(u8* out, u32 len) {
    u32 p = 0;
    bool asz = false;
    while (p < len && (out[p] == 0x67 || out[p] == 0x66 || out[p] == 0x64 || out[p] == 0x65 || out[p] == 0x2E ||
                       out[p] == 0x3E || out[p] == 0x26 || out[p] == 0x36 || out[p] == 0xF0 || out[p] == 0xF2 || out[p] == 0xF3)) {
        asz |= out[p] == 0x67;
        ++p;
    }
    if (!asz) return len;
    u32 op = p;
    if (op < len && (out[op] & 0xF0) == 0x40) ++op;                 // REX
    if (op >= len || out[op] < 0xA0 || out[op] > 0xA3 || len - op != 5) return len;
    if (out[op + 4] & 0x80) return len;         // moffs32 zero-extends, disp32 sign-extends
    static const u8 opcode[4] = { 0x8A, 0x8B, 0x88, 0x89 };
    u8 tmp[16];
    u32 n = 0;
    for (u32 i = 0; i < op; ++i)
        if (out[i] != 0x67) tmp[n++] = out[i];
    tmp[n++] = opcode[out[op] - 0xA0];
    tmp[n++] = 0x04;
    tmp[n++] = 0x25;
    memcpy(tmp + n, out + op + 1, 4);
    n += 4;
    memcpy(out, tmp, n);
    return n;
}

static void patch_placeholder(u8* out, u32 len, u32 value) {
    for (u32 i = 0; i + 4 <= len; ++i) {
        u32 v;
        memcpy(&v, out + i, 4);
        if (v == DISP_PLACEHOLDER) { memcpy(out + i, &value, 4); return; }
    }
}

// Tries the encoder with the candidates for open memory sizes, the immediate's sign-extended form and SAE on / off.
// Returns the length or 0.
static u32 try_encode(Asm* a, const ZydisEncoderRequest* base, bool absolute, const Candidates* c, u8* out) {
    const u32 n0 = c->mem[0] >= 0 ? c->nsize[0] : 1, n1 = c->mem[1] >= 0 ? c->nsize[1] : 1;
    for (u32 im = 0; im < (c->has_alt ? 2u : 1u); ++im) {
        for (u32 i = 0; i < n0; ++i) {
            for (u32 j = 0; j < n1; ++j) {
                for (u32 sae = 0; sae < 2; ++sae) {
                    ZydisEncoderRequest req = *base;
                    if (sae == 1) {
                        if (!req.evex.sae) break;
                        req.evex.sae = ZYAN_FALSE;
                    }
                    if (c->mem[0] >= 0) req.operands[c->mem[0]].mem.size = c->size[0][i];
                    if (c->mem[1] >= 0) req.operands[c->mem[1]].mem.size = c->size[1][j];
                    if (im) req.operands[c->imm].imm.u = c->imm_alt;
                    ZyanUSize len = ZYDIS_MAX_INSTRUCTION_LENGTH;
                    const ZyanStatus st = absolute ? ZydisEncoderEncodeInstructionAbsolute(&req, out, &len, a->va)
                                                   : ZydisEncoderEncodeInstruction(&req, out, &len);
                    if (ZYAN_SUCCESS(st)) {
                        if (c->patch_disp) patch_placeholder(out, (u32)len, c->disp);
                        if (a->bits == 64) len = moffs32_to_sib(out, (u32)len);
                        return (u32)len;
                    }
                }
            }
        }
    }
    return 0;
}

static u32 size_candidates(const Opnd& op, u16 hint, u16* out) {
    u32 n = 0;
    if (op.size) {
        if (op.bcst) out[n++] = (u16)(op.size * op.bcst);
        out[n++] = op.size;
        return n;
    }
    if (hint) out[n++] = hint;
    for (u32 k = 0; k < ARRAY_COUNT(s_mem_sizes); ++k)
        if (s_mem_sizes[k] != hint) out[n++] = s_mem_sizes[k];
    return n;
}

static ZydisBroadcastMode bcst_mode(u8 n) {
    switch (n) {
        case 2: return ZYDIS_BROADCAST_MODE_1_TO_2;
        case 4: return ZYDIS_BROADCAST_MODE_1_TO_4;
        case 8: return ZYDIS_BROADCAST_MODE_1_TO_8;
        case 16: return ZYDIS_BROADCAST_MODE_1_TO_16;
        case 32: return ZYDIS_BROADCAST_MODE_1_TO_32;
        case 64: return ZYDIS_BROADCAST_MODE_1_TO_64;
        default: return ZYDIS_BROADCAST_MODE_INVALID;
    }
}

static const struct { const char* name; ZydisInstructionAttributes attr; } s_prefixes[] = {
    { "lock", ZYDIS_ATTRIB_HAS_LOCK }, { "rep", ZYDIS_ATTRIB_HAS_REP }, { "repe", ZYDIS_ATTRIB_HAS_REPE },
    { "repz", ZYDIS_ATTRIB_HAS_REPE }, { "repne", ZYDIS_ATTRIB_HAS_REPNE }, { "repnz", ZYDIS_ATTRIB_HAS_REPNE },
    { "bnd", ZYDIS_ATTRIB_HAS_BND }, { "notrack", ZYDIS_ATTRIB_HAS_NOTRACK }, { "xacquire", ZYDIS_ATTRIB_HAS_XACQUIRE },
    { "xrelease", ZYDIS_ATTRIB_HAS_XRELEASE },
};

static bool put_bytes(Asm* a, u8* out, u32 cap, u32* size, const u8* b, u32 n) {
    if (*size + n > cap) return fail(a, "output buffer too small");
    memcpy(out + *size, b, n);
    *size += n;
    return true;
}

static void put_le(u8* b, u64 v, u32 n) {
    for (u32 i = 0; i < n; ++i) b[i] = (u8)(v >> (i * 8));
}

static bool data_directive(Asm* a, u32 unit, u8* out, u32 cap, u32* size) {
    for (;;) {
        const Tok& t = cur(a);
        if (t.kind == TK_STR) {
            if (unit != 1) return fail(a, "strings are only allowed in db");
            ++a->i;
            for (u32 k = 0; k < t.len; ++k) {
                u8 c = (u8)a->s[t.pos + k];
                if (c == '\\' && k + 1 < t.len) {
                    const char e = a->s[t.pos + ++k];
                    c = e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e == '0' ? 0 : (u8)e;
                }
                if (!put_bytes(a, out, cap, size, &c, 1)) return false;
            }
        } else {
            u64 v;
            if (!expr(a, &v)) return false;
            if (unit < 8) {
                const u64 hi = v >> (unit * 8);
                const bool fits = hi == 0 || sext(v, unit * 8) == (i64)v;
                if (!fits) return fail(a, "value 0x%llX doesn't fit in %u bytes", (unsigned long long)v, unit);
            }
            u8 b[8];
            put_le(b, v, unit);
            if (!put_bytes(a, out, cap, size, b, unit)) return false;
        }
        if (accept_p(a, ',')) continue;
        if (cur(a).kind != TK_END) return fail(a, "expected ','");
        return true;
    }
}

// One lexed statement at a->va. Appends its bytes.
static bool statement(Asm* a, u8* out, u32 cap, u32* size) {
    // label definitions
    while (cur(a).kind == TK_ID && a->t[a->i + 1].kind == TK_P && a->t[a->i + 1].p == ':' &&
           !reg_at(a, a->i, false)) {
        const Tok& t = cur(a);
        Label* l = find_label(a, a->s + t.pos, t.len);
        if (!l) {
            if (t.len >= sizeof(l->name)) return fail(a, "label name too long");
            l = vec_push(&a->labels);
            if (!l) return fail(a, "out of memory");
            memcpy(l->name, a->s + t.pos, t.len);
        } else if (a->collecting) {
            return fail(a, "label '%.*s' defined twice", (int)t.len, a->s + t.pos);
        }
        if (!a->collecting) {
            if (!l->known || l->va != a->va) a->need_pass = true;
            l->va = a->va;
            l->known = true;
        }
        a->i += 2;
    }
    if (cur(a).kind == TK_END) return true;
    if (cur(a).kind != TK_ID) return fail(a, "expected a mnemonic");

    char word[32];
    lower_tok(a, cur(a), word, sizeof(word));
    static const char* const data[] = { "db", "dw", "dd", "dq" };
    for (u32 k = 0; k < 4; ++k)
        if (!strcmp(word, data[k])) {
            ++a->i;
            return data_directive(a, 1u << k, out, cap, size);
        }

    ZydisEncoderRequest req;
    memset(&req, 0, sizeof(req));
    req.machine_mode = a->mode;
    // No MVEX (Knights Corner): its zmm forms would otherwise win for some AVX-512 requests.
    req.allowed_encodings = (ZydisEncodableEncoding)(ZYDIS_ENCODABLE_ENCODING_LEGACY | ZYDIS_ENCODABLE_ENCODING_3DNOW |
        ZYDIS_ENCODABLE_ENCODING_XOP | ZYDIS_ENCODABLE_ENCODING_VEX | ZYDIS_ENCODABLE_ENCODING_EVEX);
    for (;;) {                                          // prefixes
        lower_tok(a, cur(a), word, sizeof(word));
        bool hit = false;
        for (u32 k = 0; k < ARRAY_COUNT(s_prefixes); ++k)
            if (!strcmp(word, s_prefixes[k].name)) {
                req.prefixes |= s_prefixes[k].attr;
                hit = true;
                break;
            }
        if (!hit) break;
        ++a->i;
        if (cur(a).kind == TK_END) {                    // a prefix alone: emit the byte
            return fail(a, "prefix without an instruction");
        }
    }
    lower_tok(a, cur(a), word, sizeof(word));
    req.mnemonic = find_mnemonic(word);
    if (req.mnemonic == ZYDIS_MNEMONIC_INVALID) return fail(a, "unknown mnemonic '%.*s'", (int)cur(a).len, a->s + cur(a).pos);
    ++a->i;
    // branch qualifiers
    for (;;) {
        if (tok_is(a, cur(a), "short")) { req.branch_type = ZYDIS_BRANCH_TYPE_SHORT; req.branch_width = ZYDIS_BRANCH_WIDTH_8; }
        else if (tok_is(a, cur(a), "near")) req.branch_type = ZYDIS_BRANCH_TYPE_NEAR;
        else if (tok_is(a, cur(a), "far")) req.branch_type = ZYDIS_BRANCH_TYPE_FAR;
        else break;
        ++a->i;
    }

    Opnd ops[ZYDIS_ENCODER_MAX_OPERANDS];
    u32 nops = 0;
    Decor d = {};
    while (cur(a).kind != TK_END) {
        Opnd op;
        if (!parse_operand(a, &op, &d)) return false;
        if (op.kind != OK_NONE) {
            if (nops >= ZYDIS_ENCODER_MAX_OPERANDS - 1) return fail(a, "too many operands");
            ops[nops++] = op;
        }
        if (cur(a).kind == TK_END) break;
        if (!accept_p(a, ',')) return fail(a, "expected ','");
    }

    // Operand size hint for open memory sizes: the first register operand.
    u16 hint = 0;
    for (u32 k = 0; k < nops; ++k)
        if (ops[k].kind == OK_REG && !is_seg_reg(ops[k].reg)) { hint = reg_bytes(a, ops[k].reg); break; }
    const bool stack_op = req.mnemonic == ZYDIS_MNEMONIC_CALL || req.mnemonic == ZYDIS_MNEMONIC_JMP ||
                          req.mnemonic == ZYDIS_MNEMONIC_PUSH || req.mnemonic == ZYDIS_MNEMONIC_POP;
    if (!hint && stack_op && req.branch_type != ZYDIS_BRANCH_TYPE_FAR) hint = (u16)(a->bits / 8);   // not m16:xx

    bool absolute = true;
    Candidates cand = {};
    cand.mem[0] = cand.mem[1] = cand.imm = -1;
    u32 nmem = 0;
    u16 width = hint;                   // operand width for the immediate's sign extension
    for (u32 k = 0; k < nops && !width; ++k)
        if (ops[k].kind == OK_MEM) width = ops[k].size;
    for (u32 k = 0; k < nops; ++k) {
        const Opnd& op = ops[k];
        if (req.operand_count >= ZYDIS_ENCODER_MAX_OPERANDS) return fail(a, "too many operands");
        ZydisEncoderOperand* e = &req.operands[req.operand_count++];
        switch (op.kind) {
            case OK_REG:
                e->type = ZYDIS_OPERAND_TYPE_REGISTER;
                e->reg.value = op.reg;
                break;
            case OK_IMM: {
                e->type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
                e->imm.u = op.imm;
                // 0xFFFFFFFF for a 32-bit operand means -1 to the encoder (which wants imm sign-extended to 64).
                const u32 w = width ? width * 8u : a->bits < 64 ? a->bits : 0u;
                if (cand.imm < 0 && w && w < 64 && op.imm >> w == 0 && (op.imm >> (w - 1)) & 1) {
                    cand.imm = (int)(req.operand_count - 1);
                    cand.imm_alt = (u64)sext(op.imm, w);
                    cand.has_alt = true;
                }
                break;
            }
            case OK_PTR:
                e->type = ZYDIS_OPERAND_TYPE_POINTER;
                e->ptr.segment = op.ptr_seg;
                e->ptr.offset = op.ptr_off;
                break;
            case OK_MEM: {
                e->type = ZYDIS_OPERAND_TYPE_MEMORY;
                e->mem.base = op.base;
                e->mem.index = op.index;
                e->mem.scale = op.index ? op.scale : 0;
                i64 disp = op.disp;
                if (op.riprel) {
                    absolute = false;                   // relative displacement as written
                } else if (!op.base && !op.index) {
                    if (a->bits == 64) {
                        // fs: / gs: addresses are offsets into the TEB / TLS block, never rip-relative.
                        const i64 rel = (i64)((u64)disp - (a->va + 16));
                        const bool tls = op.seg == ZYDIS_REGISTER_FS || op.seg == ZYDIS_REGISTER_GS;
                        if (!tls && rel >= INT32_MIN + 32 && rel <= INT32_MAX - 32) e->mem.base = ZYDIS_REGISTER_RIP;
                    } else {
                        disp = sext((u64)disp, a->bits);
                        bool clash = false;             // an immediate that looks like the placeholder
                        for (u32 q = 0; q < nops; ++q) clash |= ops[q].kind == OK_IMM && (u32)ops[q].imm == DISP_PLACEHOLDER;
                        if (a->bits == 32 && disp >= -0x8000 && disp <= 0xFFFF && !cand.patch_disp && !clash) {
                            cand.patch_disp = true;
                            cand.disp = (u32)disp;
                            disp = (i64)DISP_PLACEHOLDER;
                        }
                    }
                } else {
                    const ZydisRegister ar = op.base ? op.base : op.index;
                    const u32 abits = ZydisRegisterGetWidth(a->mode, ar);
                    if (abits < 64 && (u64)disp >> abits == 0) disp = sext((u64)disp, abits);
                }
                e->mem.displacement = disp;
                if (op.seg) {
                    const bool stack = op.base == ZYDIS_REGISTER_RSP || op.base == ZYDIS_REGISTER_RBP ||
                                       op.base == ZYDIS_REGISTER_ESP || op.base == ZYDIS_REGISTER_EBP ||
                                       op.base == ZYDIS_REGISTER_SP || op.base == ZYDIS_REGISTER_BP;
                    const ZydisRegister def = stack ? ZYDIS_REGISTER_SS : ZYDIS_REGISTER_DS;
                    if (op.seg != def && !(op.seg == ZYDIS_REGISTER_ES && (req.mnemonic == ZYDIS_MNEMONIC_STOSB ||
                        req.mnemonic == ZYDIS_MNEMONIC_STOSW || req.mnemonic == ZYDIS_MNEMONIC_STOSD ||
                        req.mnemonic == ZYDIS_MNEMONIC_STOSQ || req.mnemonic == ZYDIS_MNEMONIC_MOVSB ||
                        req.mnemonic == ZYDIS_MNEMONIC_MOVSW || req.mnemonic == ZYDIS_MNEMONIC_MOVSD ||
                        req.mnemonic == ZYDIS_MNEMONIC_MOVSQ || req.mnemonic == ZYDIS_MNEMONIC_SCASB ||
                        req.mnemonic == ZYDIS_MNEMONIC_SCASW || req.mnemonic == ZYDIS_MNEMONIC_SCASD ||
                        req.mnemonic == ZYDIS_MNEMONIC_SCASQ || req.mnemonic == ZYDIS_MNEMONIC_CMPSB ||
                        req.mnemonic == ZYDIS_MNEMONIC_CMPSW || req.mnemonic == ZYDIS_MNEMONIC_CMPSD ||
                        req.mnemonic == ZYDIS_MNEMONIC_CMPSQ || req.mnemonic == ZYDIS_MNEMONIC_INSB ||
                        req.mnemonic == ZYDIS_MNEMONIC_INSW || req.mnemonic == ZYDIS_MNEMONIC_INSD)))
                        req.prefixes |= seg_prefix(op.seg);
                }
                if (op.bcst) req.evex.broadcast = bcst_mode(op.bcst);
                if (nmem < 2) {
                    cand.mem[nmem] = (int)(req.operand_count - 1);
                    cand.nsize[nmem] = size_candidates(op, hint, cand.size[nmem]);
                    ++nmem;
                }
                break;
            }
            default: break;
        }
        if (op.mask) {
            if (req.operand_count >= ZYDIS_ENCODER_MAX_OPERANDS) return fail(a, "too many operands");
            ZydisEncoderOperand* m = &req.operands[req.operand_count++];
            m->type = ZYDIS_OPERAND_TYPE_REGISTER;
            m->reg.value = op.mask;
        }
    }
    req.evex.zeroing_mask = d.zeroing;
    req.evex.sae = d.sae;
    req.evex.rounding = d.rounding;

    u8 buf[ZYDIS_MAX_INSTRUCTION_LENGTH];
    u32 len = try_encode(a, &req, absolute, &cand, buf);
    if (!len && nops >= 2 && !ops[0].mask && req.operand_count < ZYDIS_ENCODER_MAX_OPERANDS) {
        // EVEX forms list the (k0) mask operand explicitly.
        ZydisEncoderRequest r2 = req;
        memmove(&r2.operands[2], &r2.operands[1], sizeof(ZydisEncoderOperand) * (r2.operand_count - 1));
        r2.operands[1] = {};
        r2.operands[1].type = ZYDIS_OPERAND_TYPE_REGISTER;
        r2.operands[1].reg.value = ZYDIS_REGISTER_K0;
        ++r2.operand_count;
        Candidates c2 = cand;
        for (u32 k = 0; k < 2; ++k)
            if (c2.mem[k] > 0) ++c2.mem[k];
        if (c2.imm > 0) ++c2.imm;
        len = try_encode(a, &r2, absolute, &c2, buf);
    }
    if (!len) return fail(a, "can't encode this instruction");
    return put_bytes(a, out, cap, size, buf, len);
}

// Calls fn(a, text, len) for every statement of the source (split at newlines and ';', comments removed).
template <class Fn> static bool each_statement(Asm* a, const char* text, Fn fn) {
    a->line = 1;
    const char* p = text;
    while (*p) {
        const char* b = p;
        char quote = 0;
        const char* end = nullptr;
        while (*p) {
            const char c = *p;
            if (quote) {
                if (c == '\\' && p[1]) { p += 2; continue; }
                if (c == quote) quote = 0;
            } else if (c == '"' || c == '\'') {
                quote = c;
            } else if (c == '\n' || c == ';') {
                break;
            } else if (!end && (c == '#' || (c == '/' && p[1] == '/'))) {
                end = p;
            }
            ++p;
        }
        if (!end) end = p;
        if (!fn(a, b, (u32)(end - b))) return false;
        if (*p == '\n') ++a->line;
        if (*p) ++p;
    }
    return true;
}

static bool run_pass(Asm* a, const char* text, u8* out, u32 cap, u32* size, u32* stmts) {
    a->va = a->o->va;
    *size = 0;
    *stmts = 0;
    return each_statement(a, text, [&](Asm* x, const char* s, u32 len) -> bool {
        if (len > 4000) return fail(x, "statement too long");
        if (!lex(x, s, len)) return false;
        const u32 before = *size;
        if (!statement(x, out, cap, size)) return false;
        if (*size != before) ++*stmts;
        x->va += *size - before;
        return true;
    });
}

bool asm_assemble(const AsmOpts* o, const char* text, u8* out, u32 cap, AsmResult* res) {
    memset(res, 0, sizeof(*res));
    Asm a = {};
    a.o = o;
    a.mode = zyd_mode(o->arch);
    a.bits = arch_bits(o->arch);
    a.err = res->err;
    a.err_cap = sizeof(res->err);
    // Pre-pass: collect label names (so labels shadow resolver symbols), with a scratch output.
    u8* scratch = (u8*)malloc(cap ? cap : 1);
    bool ok = scratch != nullptr;
    u32 size = 0, stmts = 0;
    if (ok) {
        a.collecting = true;
        ok = run_pass(&a, text, scratch, cap, &size, &stmts);
        a.collecting = false;
    }
    free(scratch);
    for (u32 pass = 0; ok; ++pass) {
        if (pass == 16) { ok = fail(&a, "label addresses don't converge"); break; }
        a.need_pass = false;
        ok = run_pass(&a, text, out, cap, &size, &stmts);
        if (ok && !a.need_pass) break;
    }
    vec_free(&a.labels);
    if (!ok) {
        res->err_line = a.line;
        if (!res->err[0]) snprintf(res->err, sizeof(res->err), "out of memory");
        return false;
    }
    res->size = size;
    res->statements = stmts;
    return true;
}

u32 asm_one(Arch arch, u64 va, const char* text, u8* out, u32 cap, char* err, u32 err_cap) {
    Asm a = {};
    AsmOpts o;
    o.arch = arch;
    o.va = va;
    a.o = &o;
    a.mode = zyd_mode(arch);
    a.bits = arch_bits(arch);
    a.va = va;
    a.err = err;
    a.err_cap = err_cap;
    if (err_cap) err[0] = 0;
    u32 size = 0;
    const u32 len = (u32)strlen(text);
    const bool ok = len <= 4000 && lex(&a, text, len) && statement(&a, out, cap, &size);
    vec_free(&a.labels);
    if (!ok) {
        if (err_cap && !err[0]) snprintf(err, err_cap, "statement too long");
        return 0;
    }
    return size;
}
