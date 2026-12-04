// Decoding a function with full operands, lazy-flag liveness and abstract stack tracking (stack pointer delta,
// frame registers, x87 TOP) per block. Shared by the lifter and the callee summaries.
#include "ir/x86_code.h"
#include "core/hashmap.h"
#include <windows.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct Decoders {
    ZydisDecoder d32, d64;
};
}  // namespace

static Decoders make_decoders() {
    Decoders d;
    ZydisDecoderInit(&d.d32, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    ZydisDecoderInit(&d.d64, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    return d;
}

const ZydisDecoder* decoder_for(Arch arch) {
    static const Decoders s = make_decoders();      // thread-safe static init
    return arch == ARCH_X64 ? &s.d64 : &s.d32;
}

static int gpr_slow(ZydisRegister r, u32* size, u32* off) {
    *off = 0;
    switch (r) {
        case ZYDIS_REGISTER_AH: *size = 1; *off = 1; return 0;
        case ZYDIS_REGISTER_CH: *size = 1; *off = 1; return 1;
        case ZYDIS_REGISTER_DH: *size = 1; *off = 1; return 2;
        case ZYDIS_REGISTER_BH: *size = 1; *off = 1; return 3;
        default: break;
    }
    const ZydisRegisterClass cls = ZydisRegisterGetClass(r);
    if (cls != ZYDIS_REGCLASS_GPR8 && cls != ZYDIS_REGCLASS_GPR16 && cls != ZYDIS_REGCLASS_GPR32 &&
        cls != ZYDIS_REGCLASS_GPR64)
        return -1;
    *size = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, r) / 8;
    const ZydisRegister full = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
    const int id = ZydisRegisterGetId(full);
    return id >= 0 && id < 16 ? id : -1;
}

static GprInfo make_gpr_info() {
    GprInfo t;
    for (u32 r = 0; r <= ZYDIS_REGISTER_MAX_VALUE; ++r) {
        u32 size = 0, off = 0;
        const int g = gpr_slow((ZydisRegister)r, &size, &off);
        int rb = g;
        if (rb < 0) {
            const ZydisRegisterClass cls = ZydisRegisterGetClass((ZydisRegister)r);
            if (cls == ZYDIS_REGCLASS_XMM || cls == ZYDIS_REGCLASS_YMM || cls == ZYDIS_REGCLASS_ZMM) {
                const int id = ZydisRegisterGetId((ZydisRegister)r);
                if (id >= 0 && id < 32) rb = 16 + id;
            }
        }
        t.e[r] = GprInfoEntry{ (i8)g, g >= 0 ? (u8)size : (u8)0, g >= 0 ? (u8)off : (u8)0, (i8)rb };
    }
    return t;
}

// Built before main (Zydis' register tables are constant data): operand registers are classified for every
// instruction of every summary and lift, and a plain global needs no initialization guard.
const GprInfo g_gpr_info = make_gpr_info();

bool is_x87_push(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_FLD: case ZYDIS_MNEMONIC_FILD: case ZYDIS_MNEMONIC_FBLD: case ZYDIS_MNEMONIC_FLD1:
        case ZYDIS_MNEMONIC_FLDZ: case ZYDIS_MNEMONIC_FLDPI: case ZYDIS_MNEMONIC_FLDL2E: case ZYDIS_MNEMONIC_FLDL2T:
        case ZYDIS_MNEMONIC_FLDLG2: case ZYDIS_MNEMONIC_FLDLN2: case ZYDIS_MNEMONIC_FXTRACT: case ZYDIS_MNEMONIC_FPTAN:
        case ZYDIS_MNEMONIC_FSINCOS:
            return true;
        default: return false;
    }
}

int x87_pops(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_FSTP: case ZYDIS_MNEMONIC_FISTP: case ZYDIS_MNEMONIC_FISTTP: case ZYDIS_MNEMONIC_FBSTP:
        case ZYDIS_MNEMONIC_FCOMP: case ZYDIS_MNEMONIC_FUCOMP: case ZYDIS_MNEMONIC_FICOMP: case ZYDIS_MNEMONIC_FCOMIP:
        case ZYDIS_MNEMONIC_FUCOMIP: case ZYDIS_MNEMONIC_FADDP: case ZYDIS_MNEMONIC_FSUBP: case ZYDIS_MNEMONIC_FSUBRP:
        case ZYDIS_MNEMONIC_FMULP: case ZYDIS_MNEMONIC_FDIVP: case ZYDIS_MNEMONIC_FDIVRP: case ZYDIS_MNEMONIC_FFREEP:
        case ZYDIS_MNEMONIC_FYL2X: case ZYDIS_MNEMONIC_FYL2XP1: case ZYDIS_MNEMONIC_FPATAN:
            return 1;
        case ZYDIS_MNEMONIC_FCOMPP: case ZYDIS_MNEMONIC_FUCOMPP:
            return 2;
        default: return 0;
    }
}

bool zero_idiom(const DInsn& d) {
    if ((d.in.mnemonic == ZYDIS_MNEMONIC_OR || d.in.mnemonic == ZYDIS_MNEMONIC_AND) && d.in.operand_count_visible == 2 &&
        d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
        return d.in.mnemonic == ZYDIS_MNEMONIC_OR ? d.op[1].imm.value.s == -1 : d.op[1].imm.value.u == 0;
    switch (d.in.mnemonic) {
        case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_SBB: case ZYDIS_MNEMONIC_PXOR:
        case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_VPXOR: case ZYDIS_MNEMONIC_VXORPS:
        case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_PCMPEQD: case ZYDIS_MNEMONIC_PCMPEQB:
            break;
        default: return false;
    }
    const u32 n = d.in.operand_count_visible;
    if (n < 2) return false;
    const XOp& a = d.op[n - 2];
    const XOp& b = d.op[n - 1];
    return a.type == ZYDIS_OPERAND_TYPE_REGISTER && b.type == ZYDIS_OPERAND_TYPE_REGISTER && a.reg.value == b.reg.value;
}

// ---- code cache ----
// The same functions are loaded over and over: by callee summaries (every nested decompiler starts with an empty
// summary table) and by the lifter of nested callee / caller / inlining decompilations. The root decompiler keeps each
// decoded function (compact instruction records, flag liveness, callee lookups) within a budget, evicting with a
// clock; loads hand out pointers into it (pinned until code_release). On x64 the stack states depend on nothing but the
// analysis too and are kept with it (x86 asks callee summaries for stdcall pops: tracked again per load). The one side
// effect of tracking, callee_of remembering the first cookie check it meets, is recorded per entry.

namespace {
constexpr u64 CODE_CACHE_BUDGET = 64ull << 20;
constexpr u32 MIN_OPS = 3;              // operands readable per instruction (op[0..2], zeroed past the count)
}  // namespace

struct CodeEntry {
    u64 size;
    u32 func, pins;
    bool loose;                     // not in the cache (too large): freed on the last release
    u32 count, nblocks;
    DInsn* insns;
    u32* blk_insn;
    Track* entry;                   // x64: stack states (valid when tracked), else null
    bool tracked;
    bool none_known;                // tracked once without a cookie check known: ck_after_none is valid
    Rva ck_after_none;              // the cookie check that tracking set then (RVA_NONE: none)
    u32 conflicts, bad_rets, nzones;
    Rva zone_site[SP_ZONE_MAX];
    CodeSaves saves;                // x64: n = NONE until the lifter fills it
};

struct DcCodeCache {
    u32 count;
    CodeEntry** data;               // per function
    u8* ref;                        // clock: used since the hand last passed
    u32* ring;                      // cached functions in insertion order (head, n)
    u32 head, n;
    u64 bytes;
    HashMap imports;                // IAT slot -> import index + 1 (the first import of a slot)
    Vec<Rva> iat_sorted;            // sorted unique IAT slot RVAs for O(1)/O(log N) readonly_addr checks
    Rva iat_lo, iat_hi;             // [iat_lo, iat_hi): half-open byte range covering all 8-byte IAT slots
    bool imports_ok;
    Vec<DInsn> dscratch;            // a function being decoded
    Vec<XOp> oscratch;
    Vec<u32> ofirst;
    u64 budget;                     // bytes kept (Decompiler.code_budget, 0 = CODE_CACHE_BUDGET)
    HANDLE heap;                    // the entries: a heap of the root's own (one thread; freed at once)
    bool own_heap;
};

void code_cache_free(DcCodeCache* cc) {
    if (!cc) return;
    if (cc->own_heap) HeapDestroy(cc->heap);
    else
        for (u32 i = 0; i < cc->count; ++i)
            if (cc->data[i]) HeapFree(cc->heap, 0, cc->data[i]);
    free(cc->data);
    free(cc->ref);
    free(cc->ring);
    hm_free(&cc->imports);
    vec_free(&cc->iat_sorted);
    vec_free(&cc->dscratch);
    vec_free(&cc->oscratch);
    vec_free(&cc->ofirst);
    free(cc);
}

static DcCodeCache* code_cache(Decompiler* dc) {
    Decompiler* r = dc->root ? dc->root : dc;
    if (r->codes) return r->codes;
    DcCodeCache* cc = (DcCodeCache*)calloc(1, sizeof(DcCodeCache));
    if (!cc) return nullptr;
    cc->count = dc->an->func_count ? dc->an->func_count : 1;
    cc->data = (CodeEntry**)calloc(cc->count, sizeof(CodeEntry*));
    cc->ref = (u8*)calloc(cc->count, 1);
    cc->ring = (u32*)calloc(cc->count, sizeof(u32));
    cc->budget = r->code_budget ? r->code_budget : CODE_CACHE_BUDGET;
    cc->heap = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
    cc->own_heap = cc->heap != nullptr;
    if (!cc->heap) cc->heap = GetProcessHeap();
    if (!cc->data || !cc->ref || !cc->ring) {
        code_cache_free(cc);
        return nullptr;
    }
    r->codes = cc;
    return cc;
}

static int cmp_rva(const void* a, const void* b) {
    const Rva x = *(const Rva*)a, y = *(const Rva*)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

static void init_imports(DcCodeCache* cc, const Image* img) {
    hm_clear(&cc->imports);
    cc->iat_sorted.count = 0;
    Rva lo = RVA_NONE, hi = 0;
    if (img->import_count && vec_reserve(&cc->iat_sorted, img->import_count)) {
        for (u32 i = img->import_count; i-- > 0;) {
            const Rva iat = img->imports[i].iat;
            hm_put(&cc->imports, iat, i + 1);    // first one wins
            cc->iat_sorted.data[cc->iat_sorted.count++] = iat;
            if (iat < lo) lo = iat;
            if (iat + 8 > hi) hi = iat + 8;
        }
        qsort(cc->iat_sorted.data, cc->iat_sorted.count, sizeof(Rva), cmp_rva);
        u32 n = 0;
        for (u32 i = 0; i < cc->iat_sorted.count; ++i)
            if (!n || cc->iat_sorted.data[n - 1] != cc->iat_sorted.data[i]) cc->iat_sorted.data[n++] = cc->iat_sorted.data[i];
        cc->iat_sorted.count = n;
    } else {
        for (u32 i = img->import_count; i-- > 0;) {
            const Rva iat = img->imports[i].iat;
            hm_put(&cc->imports, iat, i + 1);
            if (iat < lo) lo = iat;
            if (iat + 8 > hi) hi = iat + 8;
        }
    }
    cc->iat_lo = lo;
    cc->iat_hi = hi;
    cc->imports_ok = true;
}

const Import* import_at(Decompiler* dc, Rva slot) {
    const Image* img = &dc->an->prog->img;
    if (!img->import_count) return nullptr;
    DcCodeCache* cc = code_cache(dc);
    if (cc && !cc->imports_ok) init_imports(cc, img);
    if (cc) {
        if (slot < cc->iat_lo || slot >= cc->iat_hi) return nullptr;
        u32 v;
        return hm_get(&cc->imports, slot, &v) && v - 1 < img->import_count ? &img->imports[v - 1] : nullptr;
    }
    for (u32 i = 0; i < img->import_count; ++i)
        if (img->imports[i].iat == slot) return &img->imports[i];
    return nullptr;
}

bool import_overlaps(Decompiler* dc, Rva rva, u32 size) {
    const Image* img = &dc->an->prog->img;
    if (img->iat_size && rva < (u64)img->iat_rva + img->iat_size && img->iat_rva < (u64)rva + size) return true;
    if (!img->import_count) return false;
    DcCodeCache* cc = dc ? code_cache(dc) : nullptr;
    if (cc && !cc->imports_ok) init_imports(cc, img);
    if (cc && cc->iat_sorted.count) {
        if (rva + size <= cc->iat_lo || rva >= cc->iat_hi) return false;
        // Find first IAT slot with iat + 8 > rva (i.e. iat > rva - 8).
        const Rva* a = cc->iat_sorted.data;
        const u32 n = cc->iat_sorted.count;
        const Rva min_iat = rva > 7 ? rva - 7 : 0;
        u32 lo = 0, hi = n;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (a[mid] < min_iat) lo = mid + 1;
            else hi = mid;
        }
        return lo < n && a[lo] < rva + size;
    }
    for (u32 i = 0; i < img->import_count; ++i) {
        const Rva iat = img->imports[i].iat;
        if (rva < iat + 8 && iat < rva + size) return true;
    }
    return false;
}

static bool bytes_at(const Image* img, Rva rva, const u8* pat, u32 n) {
    return rva < img->mem_size && img->mem_size - rva >= n && !memcmp(img->mem + rva, pat, n);
}

static bool name_has(const char* name, const char* part) { return name && strstr(name, part); }

static const char* func_or_sym_name(const Analysis* a, Rva rva) {
    if (const Symbol* s = program_symbol_at(a->prog, rva))
        if (s->name && s->name[0]) return s->name;
    const u32 fi = an_func_at(a, rva);
    if (fi != NONE && a->funcs[fi].name && a->funcs[fi].name[0]) return a->funcs[fi].name;
    return nullptr;
}

// __chkstk / _alloca_probe: probes the stack for a large frame (x86: also moves esp down by eax).
static bool is_chkstk(const Analysis* a, Rva rva) {
    static const u8 x64[] = { 0x48, 0x83, 0xEC, 0x10, 0x4C, 0x89, 0x14, 0x24, 0x4C, 0x89, 0x5C, 0x24, 0x08 };
    static const u8 x86[] = { 0x51, 0x8D, 0x4C, 0x24, 0x04, 0x2B, 0xC8, 0x1B, 0xC0 };
    const Image* img = &a->prog->img;
    if (img->arch == ARCH_X64 ? bytes_at(img, rva, x64, sizeof(x64)) : bytes_at(img, rva, x86, sizeof(x86))) return true;
    if (const char* nm = func_or_sym_name(a, rva))
        if (name_has(nm, "chkstk") || name_has(nm, "alloca_probe")) return true;
    // Structural check: tiny leaf loop probing pages with 0x1000 steps (`sub eax, 1000h; test [eax], eax` / `[esp-1000h]`).
    if (rva >= img->mem_size || img->mem_size - rva < 8) return false;
    const u32 fi = an_func_at(a, rva);
    if (fi != NONE && a->funcs[fi].insn_count > 40) return false;
    const ZydisDecoder* dec = decoder_for(img->arch);
    Rva pos = rva;
    const Rva end = img->mem_size - rva > 96 ? rva + 96 : img->mem_size;
    bool has_page = false, has_probe = false, has_back = false;
    for (u32 step = 0; step < 28 && pos < end; ++step) {
        ZydisDecodedInstruction zi;
        ZydisDecodedOperand zo[ZYDIS_MAX_OPERAND_COUNT];
        ZydisDecoderContext ctx;
        const u32 avail = img->mem_size - pos < 15 ? img->mem_size - pos : 15;
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(dec, &ctx, img->mem + pos, avail, &zi)) ||
            !ZYAN_SUCCESS(ZydisDecoderDecodeOperands(dec, &ctx, &zi, zo, zi.operand_count)))
            break;
        if (zi.meta.category == ZYDIS_CATEGORY_CALL) return false;
        const u32 nv = zi.operand_count_visible;
        if ((zi.mnemonic == ZYDIS_MNEMONIC_SUB || zi.mnemonic == ZYDIS_MNEMONIC_CMP || zi.mnemonic == ZYDIS_MNEMONIC_ADD) &&
            nv >= 2 && zo[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const i64 iv = zo[1].imm.is_signed ? zo[1].imm.value.s : (i64)zo[1].imm.value.u;
            if (iv == 0x1000 || iv == -0x1000) has_page = true;
        }
        if (zi.mnemonic == ZYDIS_MNEMONIC_LEA && nv >= 2 && zo[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            (zo[1].mem.disp.value == -0x1000 || zo[1].mem.disp.value == 0x1000))
            has_page = true;
        if (zi.mnemonic == ZYDIS_MNEMONIC_TEST && nv >= 2 &&
            ((zo[0].type == ZYDIS_OPERAND_TYPE_MEMORY && zo[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ||
             (zo[1].type == ZYDIS_OPERAND_TYPE_MEMORY && zo[0].type == ZYDIS_OPERAND_TYPE_REGISTER))) {
            const ZydisDecodedOperand& mo = zo[0].type == ZYDIS_OPERAND_TYPE_MEMORY ? zo[0] : zo[1];
            if (mo.mem.base != ZYDIS_REGISTER_NONE && mo.mem.base != ZYDIS_REGISTER_RIP &&
                (mo.mem.disp.value == 0 || mo.mem.disp.value == -0x1000)) {
                has_probe = true;
                if (mo.mem.disp.value == -0x1000) has_page = true;
            }
        } else if (zi.mnemonic == ZYDIS_MNEMONIC_OR && nv >= 2 && zo[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                   zo[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && zo[1].imm.value.u == 0 &&
                   zo[0].mem.base != ZYDIS_REGISTER_NONE && zo[0].mem.base != ZYDIS_REGISTER_RIP) {
            has_probe = true;
            if (zo[0].mem.disp.value == -0x1000) has_page = true;
        }
        if (zi.meta.category == ZYDIS_CATEGORY_COND_BR && nv >= 1 && zo[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const i64 rel = zo[0].imm.is_signed ? zo[0].imm.value.s : (i64)zo[0].imm.value.u;
            const i64 dst = (i64)pos + (i64)zi.length + rel;
            if (rel < 0 && dst >= (i64)rva && dst < (i64)pos) has_back = true;
        }
        pos += zi.length;
        if (zi.mnemonic == ZYDIS_MNEMONIC_RET && has_page && has_probe && has_back) return true;
    }
    return has_page && has_probe && has_back;
}

// x86-32 __SEH_prolog4 / __EH_prolog: establishes ebp = entry_sp - 4 and installs the SEH registration record.
static bool is_seh_prolog_call(const Analysis* a, const DInsn* d) {
    const Image* img = &a->prog->img;
    if (img->arch == ARCH_X64) return false;
    if (const char* nm = func_or_sym_name(a, d->target))
        if (name_has(nm, "SEH_prolog") || name_has(nm, "EH_prolog")) return true;
    // Structural callee bytes: `push offset _except_handler4; mov eax, fs:[0]; push eax`
    static const u8 fs0_push_a1[] = { 0x64, 0xA1, 0x00, 0x00, 0x00, 0x00, 0x50 };
    static const u8 fs0_push_8b[] = { 0x64, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00, 0x50 };
    if (d->target < img->mem_size && img->mem_size - d->target >= 12 && img->mem[d->target] == 0x68 &&
        (bytes_at(img, d->target + 5, fs0_push_a1, sizeof(fs0_push_a1)) ||
         bytes_at(img, d->target + 5, fs0_push_8b, sizeof(fs0_push_8b))))
        return true;
    // Structural caller pattern (frames.cpp): SEH metadata / FRF_SEH + `push imm32` (scopetable) right before the call.
    const u32 fi = an_func_containing(a, d->rva);
    if (fi != NONE && d->rva >= a->funcs[fi].start + 5 && d->rva - a->funcs[fi].start <= 16 &&
        d->rva < img->mem_size && img->mem[d->rva - 5] == 0x68) {
        const EhFunc* eh = an_eh_of(a, a->funcs[fi].start);
        if (eh && (eh->kind == EHK_SEH4 || eh->kind == EHK_SEH3)) {
            u32 abs = 0;
            memcpy(&abs, img->mem + d->rva - 4, 4);
            if (image_rva(img, abs) == eh->data) return true;
        }
        const Frame* fr = an_frame_of(a, fi);
        if (fr && (fr->flags & FRF_SEH) && d->rva >= a->funcs[fi].start + 7) {
            const u8 b2 = img->mem[d->rva - 7];
            const u8 b5 = d->rva >= a->funcs[fi].start + 10 ? img->mem[d->rva - 10] : 0;
            if (b2 == 0x6A || b5 == 0x68) return true;
        }
    }
    return false;
}

// x86-32 __SEH_epilog4 / __EH_epilog: restores fs:[0], callee-saved regs, esp and ebp.
static bool is_seh_epilog_call(const Analysis* a, const DInsn* d) {
    const Image* img = &a->prog->img;
    if (img->arch == ARCH_X64) return false;
    if (const char* nm = func_or_sym_name(a, d->target))
        if (name_has(nm, "SEH_epilog") || name_has(nm, "EH_epilog")) return true;
    static const u8 ep4[] = { 0x8B, 0x4D, 0xF0, 0x64, 0x89, 0x0D, 0x00, 0x00, 0x00, 0x00 };
    return bytes_at(img, d->target, ep4, sizeof(ep4));
}

// __security_check_cookie: starts with `cmp rcx, [__security_cookie]` (x86: `cmp ecx, [abs]`).
static bool is_cookie_check(const Analysis* a, Rva rva) {
    const Image* img = &a->prog->img;
    if (rva >= img->mem_size || img->mem_size - rva < 12) return false;
    const u8* p = img->mem + rva;
    Rva slot = RVA_NONE;
    u32 len = 0;
    if (img->arch == ARCH_X64 && p[0] == 0x48 && p[1] == 0x3B && p[2] == 0x0D) {
        i32 disp;
        memcpy(&disp, p + 3, 4);
        slot = rva + 7 + (u32)disp;
        len = 7;
    } else if (img->arch != ARCH_X64 && p[0] == 0x3B && p[1] == 0x0D) {
        u32 abs;
        memcpy(&abs, p + 2, 4);
        slot = image_rva(img, abs);
        len = 6;
    } else {
        return false;
    }
    if (img->security_cookie != RVA_NONE) return slot == img->security_cookie;
    return p[len] == 0x75 || (p[len] == 0xF2 && p[len + 1] == 0x75);
}

u32 code_cookie_candidates(const Analysis* a) {
    Rva first = RVA_NONE;
    for (u32 i = 0; i < a->insn_count; ++i) {
        const Rva t = a->insns[i].target;
        if (t == RVA_NONE || t == first || !is_cookie_check(a, t)) continue;
        if (first != RVA_NONE) return 2;
        first = t;
    }
    return first != RVA_NONE;
}

// The parts of callee_of that depend on nothing but the instruction, looked up once per decoded instruction.
static void resolve_callee(Decompiler* dc, DInsn* d) {
    const Analysis* a = dc->an;
    d->callee = CALLEE_UNKNOWN;
    d->cfunc = NONE;
    const XOp& o = d->op[0];
    if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        if (is_chkstk(a, d->target)) { d->callee = CALLEE_CHKSTK; return; }
        if (is_seh_prolog_call(a, d)) { d->callee = CALLEE_SEH_PROLOG; return; }
        if (is_seh_epilog_call(a, d)) { d->callee = CALLEE_SEH_EPILOG; return; }
        d->cookie_like = is_cookie_check(a, d->target);
        d->cfunc = an_func_at(a, d->target);
        d->callee = d->cfunc != NONE ? CALLEE_FUNC : CALLEE_UNKNOWN;
        return;
    }
    if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        const Image* img = &a->prog->img;
        if (img->guard_dispatch_slot && d->target == img->guard_dispatch_slot) { d->callee = CALLEE_GUARD_DISPATCH; return; }
        if (img->guard_xfg_dispatch_slot && d->target == img->guard_xfg_dispatch_slot) { d->callee = CALLEE_GUARD_DISPATCH; return; }
        if (img->guard_check_slot && d->target == img->guard_check_slot) { d->callee = CALLEE_GUARD_CHECK; return; }
        if (img->guard_xfg_check_slot && d->target == img->guard_xfg_check_slot) { d->callee = CALLEE_GUARD_CHECK; return; }
        if (const Import* imp = import_at(dc, d->target)) {
            d->callee = CALLEE_IMPORT;
            d->cfunc = (u32)(imp - img->imports);
        }
        // A pointer to a function in the image (x86 `call [abs]` through a function-pointer variable is left alone).
    }
}

u8 callee_of(Decompiler* dc, const DInsn* d, u32* func, const Import** imp) {
    *func = NONE;
    *imp = nullptr;
    if (!d->ok || d->target == RVA_NONE) return CALLEE_UNKNOWN;
    if (d->callee == 0xFF) resolve_callee(dc, (DInsn*)d);      // the root's cached record: filled on first use
    switch (d->callee) {
        case CALLEE_FUNC: case CALLEE_UNKNOWN:
            if (d->op[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return CALLEE_UNKNOWN;
            if (d->target == dc->cookie_check || (dc->cookie_check == RVA_NONE && d->cookie_like)) {
                dc->cookie_check = d->target;
                return CALLEE_COOKIE;
            }
            *func = d->cfunc;
            return d->callee;
        case CALLEE_IMPORT:
            *imp = &dc->an->prog->img.imports[d->cfunc];
            return CALLEE_IMPORT;
        default: return d->callee;
    }
}

static u8 fbits(u32 m) {
    u8 r = 0;
    if (m & ZYDIS_CPUFLAG_CF) r |= FB_CF;
    if (m & ZYDIS_CPUFLAG_PF) r |= FB_PF;
    if (m & ZYDIS_CPUFLAG_ZF) r |= FB_ZF;
    if (m & ZYDIS_CPUFLAG_SF) r |= FB_SF;
    if (m & ZYDIS_CPUFLAG_OF) r |= FB_OF;
    return r;
}

bool track_call_returns_x87(Decompiler* dc, const DInsn* d, const DInsn* rest, u32 rest_count) {
    for (u32 i = 0; i < rest_count; ++i) {
        const DInsn& r = rest[i];
        if (!r.ok) break;
        if (r.in.meta.category == ZYDIS_CATEGORY_CALL) break;
        if (r.in.meta.isa_ext != ZYDIS_ISA_EXT_X87) continue;
        switch (r.in.mnemonic) {
            case ZYDIS_MNEMONIC_FNINIT: case ZYDIS_MNEMONIC_FLDCW: case ZYDIS_MNEMONIC_FNSTCW: case ZYDIS_MNEMONIC_FWAIT:
            case ZYDIS_MNEMONIC_FNCLEX:
                continue;
            default: break;
        }
        return !is_x87_push(r.in.mnemonic);
    }
    u32 fn;
    const Import* imp;
    if (callee_of(dc, d, &fn, &imp) == CALLEE_FUNC) {
        const FuncSummary* s = decomp_summary(dc, fn);
        return s && s->ret == RET_X87;
    }
    return false;
}

i32 track_call_pop(Decompiler* dc, const FuncCode* c, const Track* t, const DInsn* d, const DInsn* next) {
    const Analysis* a = dc->an;
    if (a->prog->img.arch == ARCH_X64) return 0;
    u32 fn;
    const Import* imp;
    const u8 kind = callee_of(dc, d, &fn, &imp);
    if (kind == CALLEE_CHKSTK || kind == CALLEE_SEH_PROLOG || kind == CALLEE_SEH_EPILOG) return 0;
    if (kind == CALLEE_COOKIE || kind == CALLEE_GUARD_CHECK) return 0;     // the check is __fastcall (ecx)
    const Rva target = kind == CALLEE_FUNC ? a->funcs[fn].start : kind == CALLEE_IMPORT ? imp->iat : RVA_NONE;
    if (const DecompProto* p = target != RVA_NONE ? decomp_proto_ref(dc, target) : nullptr) {
        if (p->stack_pop != 0xFFFF) return p->stack_pop;
        const CallConvDesc* cc = abi_cc(p->cc == ACC_DEFAULT ? dc->cc : (AbiCc)p->cc);
        if (!cc->callee_pops) return 0;
        if (p->nargs != 0xFF) {
            u32 bytes = 0;
            for (u32 i = cc->int_arg_count; i < p->nargs && i < 16; ++i) bytes += p->arg_size[i] > 4 ? 8 : 4;
            return (i32)bytes;
        }
    }
    if (kind == CALLEE_FUNC) {
        const FuncSummary* s = decomp_summary(dc, fn);
        if (s && s->state == 2) return s->ret_pop;
    }
    if (c->unknown_pops_zero) return 0;
    if (next && next->ok && next->in.mnemonic == ZYDIS_MNEMONIC_ADD && next->op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        next->op[0].reg.value == ZYDIS_REGISTER_ESP)
        return 0;
    return t->pushed > 0 ? t->pushed : 0;
}

static AbsVal abs_of_operand(const Track* t, const XOp& o, u8 ptr, u64 next_va) {
    AbsVal r = { 0, AV_UNK };
    if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        r.kind = AV_CONST;
        r.v = o.imm.is_signed ? o.imm.value.s : (i64)o.imm.value.u;
        return r;
    }
    if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        u32 size, off;
        const int g = gpr_of(o.reg.value, &size, &off);
        if (g < 0 || off) return r;
        const AbsVal& s = t->r[g];
        if (size == ptr) return s;
        if (size == 4 && s.kind == AV_CONST) { r.kind = AV_CONST; r.v = (i64)(u32)s.v; }
        return r;
    }
    if (o.type == ZYDIS_OPERAND_TYPE_MEMORY && o.mem.type == ZYDIS_MEMOP_TYPE_AGEN) {
        // lea: base + index * scale + disp
        i64 v = o.mem.disp.value;
        bool sp = false;
        if (o.mem.base == ZYDIS_REGISTER_RIP || o.mem.base == ZYDIS_REGISTER_EIP) {
            v += (i64)next_va;
        } else if (o.mem.base != ZYDIS_REGISTER_NONE) {
            u32 size, off;
            const int g = gpr_of(o.mem.base, &size, &off);
            if (g < 0 || t->r[g].kind == AV_UNK) return r;
            sp = t->r[g].kind == AV_SP;
            v += t->r[g].v;
        }
        if (o.mem.index != ZYDIS_REGISTER_NONE) {
            u32 size, off;
            const int g = gpr_of(o.mem.index, &size, &off);
            if (g < 0 || t->r[g].kind != AV_CONST) return r;
            v += t->r[g].v * o.mem.scale;
        }
        r.kind = sp ? AV_SP : AV_CONST;
        r.v = v;
    }
    return r;
}

// `sub rsp, reg` (any size register; the stack pointer itself at full width).
static bool is_sub_sp_reg(const DInsn* d) {
    const XIn& in = d->in;
    if (in.mnemonic != ZYDIS_MNEMONIC_SUB || in.operand_count_visible < 2 || d->op[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
        d->op[1].type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    u32 s, off;
    return gpr_of(d->op[0].reg.value, &s, &off) == AR_SP && s * 8 == in.stack_width;
}

u32 track_dyn_alloc(Decompiler* dc, const FuncCode* c, const Track* t, const DInsn* d) {
    if (!d->ok || t->r[AR_SP].kind != AV_SP || !c->nzones) return 0;
    if (is_sub_sp_reg(d)) {
        u32 s, off;
        const int g = gpr_of(d->op[1].reg.value, &s, &off);
        if (g < 0 || t->r[g].kind != AV_UNK) return 0;     // a constant size is a fixed frame (__chkstk)
    } else if (d->in.mnemonic == ZYDIS_MNEMONIC_CALL && d->in.machine_mode != ZYDIS_MACHINE_MODE_LONG_64) {
        u32 fn;
        const Import* imp;
        if (t->r[AR_AX].kind == AV_CONST || callee_of(dc, d, &fn, &imp) != CALLEE_CHKSTK) return 0;
    } else {
        return 0;
    }
    for (u32 i = 0; i < c->nzones; ++i)
        if (c->zone_site[i] == d->rva) return i + 1;
    return 0;
}

// Mnemonics whose first operand may get a known value (track_insn's switch): tracked in full.
static bool tracks_value(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_MOV: case ZYDIS_MNEMONIC_LEA: case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB:
        case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_AND: case ZYDIS_MNEMONIC_OR: case ZYDIS_MNEMONIC_INC:
        case ZYDIS_MNEMONIC_DEC:
            return true;
        default: return false;
    }
}

void track_insn(Decompiler* dc, const FuncCode* c, Track* t, const DInsn* d, const DInsn* next) {
    if (!d->ok) return;
    const XIn& in = d->in;
    const XOp* op = d->op;
    const bool x64 = in.machine_mode == ZYDIS_MACHINE_MODE_LONG_64;
    const u8 ptr = x64 ? 8 : 4;
    AbsVal& sp = t->r[AR_SP];
    const u32 w = in.operand_width / 8;
    if (const u32 z = track_dyn_alloc(dc, c, t, d)) {
        // alloca: the stack pointer continues in the site's zone (x86 __alloca_probe returns with eax clobbered)
        sp = { sp_zone_base(z), AV_SP };
        if (in.mnemonic == ZYDIS_MNEMONIC_CALL) t->r[AR_AX].kind = AV_UNK;
        t->pushed = 0;
        return;
    }

    if (in.meta.isa_ext == ZYDIS_ISA_EXT_X87) {
        if (in.mnemonic == ZYDIS_MNEMONIC_FNINIT) t->ftop = 0;
        else t->ftop = (i8)(t->ftop - (is_x87_push(in.mnemonic) ? 1 : 0) + x87_pops(in.mnemonic));
    }

    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_PUSH:
            if (sp.kind == AV_SP) sp.v -= w;
            t->pushed += (i32)w;
            return;
        case ZYDIS_MNEMONIC_POP: {
            u32 size, off;
            const int g = op[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? gpr_of(op[0].reg.value, &size, &off) : -1;
            if (sp.kind == AV_SP) sp.v += w;
            if (g >= 0 && g != AR_SP) t->r[g].kind = AV_UNK;
            if (g == AR_SP) sp.kind = AV_UNK;
            t->pushed -= (i32)w;
            return;
        }
        case ZYDIS_MNEMONIC_PUSHF: case ZYDIS_MNEMONIC_PUSHFD: case ZYDIS_MNEMONIC_PUSHFQ:
            if (sp.kind == AV_SP) sp.v -= w;
            return;
        case ZYDIS_MNEMONIC_POPF: case ZYDIS_MNEMONIC_POPFD: case ZYDIS_MNEMONIC_POPFQ:
            if (sp.kind == AV_SP) sp.v += w;
            return;
        case ZYDIS_MNEMONIC_PUSHA: case ZYDIS_MNEMONIC_PUSHAD:
            if (sp.kind == AV_SP) sp.v -= 8 * w;
            return;
        case ZYDIS_MNEMONIC_POPA: case ZYDIS_MNEMONIC_POPAD:
            for (u32 i = 0; i < 8; ++i)
                if (i != AR_SP) t->r[i].kind = AV_UNK;
            if (sp.kind == AV_SP) sp.v += 8 * w;
            return;
        case ZYDIS_MNEMONIC_CALL: {
            u32 fn;
            const Import* imp;
            const u8 kind = callee_of(dc, d, &fn, &imp);
            if (kind == CALLEE_GUARD_CHECK) return;      // CFG target check: registers and stack unchanged
            if (kind == CALLEE_SEH_PROLOG) {
                // push N; push scopetable; call __SEH_prolog4: ebp = entry_sp - 4, esp = entry_sp - 0x18 - N.
                i64 n = -1;
                if (c && c->insns && d >= c->insns + 2 && d < c->insns + c->count &&
                    d[-1].ok && d[-2].ok && d[-1].rva < d->rva && d[-2].rva < d[-1].rva &&
                    d[-1].in.mnemonic == ZYDIS_MNEMONIC_PUSH && d[-2].in.mnemonic == ZYDIS_MNEMONIC_PUSH &&
                    d[-2].op[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    const i64 v = d[-2].op[0].imm.is_signed ? d[-2].op[0].imm.value.s : (i64)d[-2].op[0].imm.value.u;
                    if (v >= 0 && v < 0x1000000) n = v;
                }
                t->r[AR_BP] = { -4, AV_SP };
                sp = n >= 0 ? AbsVal{ -0x18 - n, AV_SP } : AbsVal{ 0, AV_UNK };
                t->r[AR_AX].kind = t->r[AR_CX].kind = t->r[AR_DX].kind = AV_UNK;
                t->pushed = 0;
                return;
            }
            if (kind == CALLEE_SEH_EPILOG) {
                sp = { 0, AV_SP };
                t->r[AR_BP].kind = AV_UNK;
                t->r[AR_CX].kind = AV_UNK;
                t->pushed = 0;
                return;
            }
            const i32 pop = track_call_pop(dc, c, t, d, next);
            if (kind == CALLEE_CHKSTK && !x64 && t->r[AR_AX].kind == AV_CONST && sp.kind == AV_SP) sp.v -= t->r[AR_AX].v;
            // x64 __chkstk only probes: it preserves every register but r10 / r11
            const u64 vol = kind == CALLEE_CHKSTK && x64 ? (1ull << AR_R10) | (1ull << AR_R11)
                            : dc->f.cc                   ? dc->f.cc->volatile_mask
                                                         : abi_cc(dc->cc)->volatile_mask;
            for (u32 i = 0; i < 16; ++i)
                if ((vol >> i) & 1 && !(kind == CALLEE_CHKSTK && i == AR_AX)) t->r[i].kind = AV_UNK;
            if (sp.kind == AV_SP) sp.v += pop;
            t->pushed = 0;
            const u32 rest = (u32)(c->insns + c->count - (d + 1));
            u32 lim = 0;
            while (lim < rest && d[1 + lim].rva > d->rva && lim < 32) ++lim;
            if (!x64 && track_call_returns_x87(dc, d, d + 1, lim)) t->ftop = (i8)(t->ftop - 1);
            return;
        }
        case ZYDIS_MNEMONIC_LEAVE:
            if (t->r[AR_BP].kind == AV_SP) sp = { t->r[AR_BP].v + ptr, AV_SP };
            else sp.kind = AV_UNK;
            t->r[AR_BP].kind = AV_UNK;
            return;
        case ZYDIS_MNEMONIC_ENTER:
            if (sp.kind == AV_SP) {
                sp.v -= ptr;
                t->r[AR_BP] = sp;
                sp.v -= (i64)op[0].imm.value.u;
            }
            return;
        case ZYDIS_MNEMONIC_RET:
            return;
        default: break;
    }

    const u64 next_va = dc->an->prog->img.base + d->rva + in.length;
    for (u32 i = 0; i < in.operand_count; ++i) {
        const XOp& o = op[i];
        if (o.type != ZYDIS_OPERAND_TYPE_REGISTER || !(o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
        u32 size, off;
        const int g = gpr_of(o.reg.value, &size, &off);
        if (g < 0) continue;
        AbsVal nv = { 0, AV_UNK };
        const bool full = !off && (size == ptr || (x64 && size == 4));
        if (i == 0 && full && in.operand_count_visible >= 1) {
            const AbsVal cur = t->r[g];
            const AbsVal src = in.operand_count_visible >= 2 ? abs_of_operand(t, op[1], ptr, next_va) : AbsVal{ 0, AV_UNK };
            const bool same_reg = in.operand_count_visible >= 2 && op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                                  op[1].reg.value == o.reg.value;
            switch (in.mnemonic) {
                case ZYDIS_MNEMONIC_MOV: case ZYDIS_MNEMONIC_LEA: nv = src; break;
                case ZYDIS_MNEMONIC_ADD:
                    if (src.kind == AV_CONST && cur.kind != AV_UNK) nv = { cur.v + src.v, cur.kind };
                    break;
                case ZYDIS_MNEMONIC_SUB:
                    if (same_reg) nv = { 0, AV_CONST };
                    else if (src.kind == AV_CONST && cur.kind != AV_UNK) nv = { cur.v - src.v, cur.kind };
                    break;
                case ZYDIS_MNEMONIC_XOR:
                    if (same_reg) nv = { 0, AV_CONST };
                    else if (src.kind == AV_CONST && cur.kind == AV_CONST) nv = { cur.v ^ src.v, AV_CONST };
                    break;
                case ZYDIS_MNEMONIC_AND:
                    if (src.kind == AV_CONST && cur.kind == AV_CONST) nv = { cur.v & src.v, AV_CONST };
                    // stack realignment (and esp, -16): keep tracking as if the entry stack pointer were aligned;
                    // locals below are then addressed consistently through the realigned pointer. Below an alloca
                    // the realignment may go through another register (`mov edi, esp; and edi, -16; mov esp, edi`).
                    else if (src.kind == AV_CONST && cur.kind == AV_SP && (g == AR_SP || sp_zone_of(cur.v)))
                        nv = { cur.v & src.v, AV_SP };
                    break;
                case ZYDIS_MNEMONIC_OR:
                    if (src.kind == AV_CONST && cur.kind == AV_CONST) nv = { cur.v | src.v, AV_CONST };
                    break;
                case ZYDIS_MNEMONIC_INC: if (cur.kind == AV_CONST) nv = { cur.v + 1, AV_CONST }; break;
                case ZYDIS_MNEMONIC_DEC: if (cur.kind == AV_CONST) nv = { cur.v - 1, AV_CONST }; break;
                default: break;
            }
            if (size == 4 && x64) {            // 32-bit writes zero-extend; stack addresses don't survive that
                if (nv.kind == AV_CONST) nv.v = (i64)(u32)nv.v;
                else nv.kind = AV_UNK;
            } else if (!x64 && nv.kind == AV_CONST) {
                nv.v = (i64)(u32)nv.v;
            }
        }
        t->r[g] = nv;
    }
}

// What track_insn does with an instruction when that is only "these registers become unknown" (TRK_KILL; x87 TOP
// moves by a constant): most instructions. Everything that may move the stack pointer, call, or produce a known value
// keeps TRK_FULL.
static void classify_track(DInsn* d, bool x64) {
    d->trk = TRK_KILL;
    d->kill = 0;
    d->ftop = 0;
    if (!d->ok) return;
    const XIn& in = d->in;
    if (is_sub_sp_reg(d) || in.mnemonic == ZYDIS_MNEMONIC_FNINIT) { d->trk = TRK_FULL; return; }
    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_PUSH: case ZYDIS_MNEMONIC_POP: case ZYDIS_MNEMONIC_PUSHF: case ZYDIS_MNEMONIC_PUSHFD:
        case ZYDIS_MNEMONIC_PUSHFQ: case ZYDIS_MNEMONIC_POPF: case ZYDIS_MNEMONIC_POPFD: case ZYDIS_MNEMONIC_POPFQ:
        case ZYDIS_MNEMONIC_PUSHA: case ZYDIS_MNEMONIC_PUSHAD: case ZYDIS_MNEMONIC_POPA: case ZYDIS_MNEMONIC_POPAD:
        case ZYDIS_MNEMONIC_CALL: case ZYDIS_MNEMONIC_LEAVE: case ZYDIS_MNEMONIC_ENTER:
            d->trk = TRK_FULL;
            return;
        default: break;
    }
    if (in.meta.isa_ext == ZYDIS_ISA_EXT_X87) d->ftop = (i8)(x87_pops(in.mnemonic) - (is_x87_push(in.mnemonic) ? 1 : 0));
    if (in.mnemonic == ZYDIS_MNEMONIC_RET) return;
    const u8 ptr = x64 ? 8 : 4;
    // a loaded source (`mov rax, [rcx]`, `add rax, [rcx]`) is unknown, and so is the result: a plain kill
    const bool loaded = in.operand_count_visible >= 2 && d->op[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                        d->op[1].mem.type != ZYDIS_MEMOP_TYPE_AGEN && in.mnemonic != ZYDIS_MNEMONIC_LEA;
    for (u32 i = 0; i < in.operand_count; ++i) {
        const XOp& o = d->op[i];
        if (o.type != ZYDIS_OPERAND_TYPE_REGISTER || !(o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
        u32 size, off;
        const int g = gpr_of(o.reg.value, &size, &off);
        if (g < 0) continue;
        const bool full = !off && (size == ptr || (x64 && size == 4));
        if (i == 0 && full && in.operand_count_visible >= 1 && tracks_value(in.mnemonic) && !loaded) { d->trk = TRK_FULL; return; }
        d->kill |= (u16)(1u << g);
    }
}

// Registers an instruction writes (any width), reads and writes whole outside of calls / jumps (decomp/calls.cpp
// use_def: x64 32 bits or more).
static void insn_regs(DInsn* d, bool x64) {
    d->wr = d->use = d->def = 0;
    if (!d->ok) return;
    for (u32 i = 0; i < d->in.operand_count; ++i) {
        const XOp& o = d->op[i];
        if (o.type != ZYDIS_OPERAND_TYPE_REGISTER || !(o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
        const int bit = reg_bit(o.reg.value);           // a GPR, or xmm / ymm / zmm 0..31 at AR_XMM0
        if (bit >= 0) d->wr |= 1ull << bit;
    }
    if (d->in.mnemonic == ZYDIS_MNEMONIC_PUSH) return;        // register saves are not argument uses
    const bool zero = zero_idiom(*d);
    for (u32 i = 0; i < d->in.operand_count; ++i) {
        const XOp& o = d->op[i];
        if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            const int b = reg_bit(o.mem.base), x = reg_bit(o.mem.index);
            if (b >= 0) d->use |= 1ull << b;
            if (x >= 0) d->use |= 1ull << x;
            continue;
        }
        if (o.type != ZYDIS_OPERAND_TYPE_REGISTER) continue;
        const int bit = reg_bit(o.reg.value);
        if (bit < 0 || bit == AR_SP) continue;
        if ((o.actions & (ZYDIS_OPERAND_ACTION_MASK_READ)) && !zero) d->use |= 1ull << bit;
        if (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) {
            u32 size = 0, off = 0;
            const bool g = gpr_of(o.reg.value, &size, &off) >= 0;
            if (!g || size >= 4 || (!x64 && size == 4)) d->def |= 1ull << bit;
        }
    }
}

// Flags read later (backward liveness over the blocks). Calls clobber every flag.
static void flag_liveness(const Analysis* a, u32 first_block, u32 nblocks, const u32* blk_insn, DInsn* insns, u8* live_in) {
    memset(live_in, 0, nblocks);
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = nblocks; b-- > 0;) {
            const Block& blk = a->blocks[first_block + b];
            u8 live = 0;
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - first_block;
                if (to < nblocks) live |= live_in[to];
            }
            for (u32 i = blk_insn[b + 1]; i-- > blk_insn[b];) {
                DInsn& d = insns[i];
                d.live_after = live;
                live = (u8)((live & ~d.fl_write) | d.fl_read);
            }
            if (live != live_in[b]) { live_in[b] = live; changed = true; }
        }
        if (!changed) break;
    }
}

// Round-based (rounds in block order, at most 16, conflicts counted in the first): a block whose entry state did not
// change since it was last simulated is skipped, since merging the same exit state again changes nothing.
static void track_blocks(Decompiler* dc, FuncCode* c, u8* dirty) {
    const Analysis* a = dc->an;
    memset(c->entry, 0, c->nblocks * sizeof(Track));
    memset(dirty, 1, c->nblocks);
    c->conflicts = c->bad_rets = 0;
    const u32 entry = a->funcs[c->func].entry_block - c->first_block;
    if (entry >= c->nblocks) return;
    Track& e = c->entry[entry];
    e.valid = 1;
    e.r[AR_SP] = { 0, AV_SP };
    for (u32 iter = 0; iter < 16; ++iter) {
        bool changed = false;
        for (u32 b = 0; b < c->nblocks; ++b) {
            if (!c->entry[b].valid || !dirty[b]) continue;
            dirty[b] = 0;
            Track t = c->entry[b];
            t.pushed = 0;
            const u32 end = c->blk_insn[b + 1];
            for (u32 i = c->blk_insn[b]; i < end; ++i) {
                const DInsn& d = c->insns[i];
                track_step(dc, c, &t, &d, i + 1 < end ? &c->insns[i + 1] : nullptr);
                if (iter == 0 && d.ok && d.in.mnemonic == ZYDIS_MNEMONIC_RET && t.r[AR_SP].kind == AV_SP && t.r[AR_SP].v != 0)
                    ++c->bad_rets;
            }
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 k = 0; k < blk.edge_count; ++k) {
                const u32 to = a->edges[blk.first_edge + k].to - c->first_block;
                if (to >= c->nblocks) continue;
                Track& s = c->entry[to];
                if (!s.valid) { s = t; s.valid = 1; changed = true; dirty[to] = 1; continue; }
                for (u32 r = 0; r < 16; ++r) {
                    if (r == AR_SP && s.r[r].kind == AV_UNK && t.r[r].kind == AV_SP) {
                        s.r[r] = t.r[r];    // a known delta beats one lost on another path
                        changed = true;
                        dirty[to] = 1;
                        continue;
                    }
                    if (s.r[r].kind == AV_UNK) continue;
                    if (s.r[r].kind != t.r[r].kind || s.r[r].v != t.r[r].v) {
                        if (r == AR_SP) {
                            // keep the first delta seen; a join of paths with and without an alloca is expected
                            const bool dyn = t.r[r].kind == AV_SP && (sp_zone_of(s.r[r].v) || sp_zone_of(t.r[r].v));
                            if (iter == 0 && !dyn) ++c->conflicts;
                            continue;
                        }
                        s.r[r].kind = AV_UNK;
                        changed = true;
                        dirty[to] = 1;
                    }
                }
            }
        }
        if (!changed) break;
    }
}

constexpr u64 align8(u64 x) { return (x + 7) & ~7ull; }

static void cache_remove(DcCodeCache* cc, u32 f) {
    CodeEntry* e = cc->data[f];
    cc->bytes -= e->size;
    cc->data[f] = nullptr;
    if (e->pins) e->loose = true;               // still in use: freed on its last release
    else HeapFree(cc->heap, 0, e);
}

// Makes room for `size` bytes: second chance for recently used entries, pinned ones are skipped (they stay).
static void cache_evict(DcCodeCache* cc, u64 size) {
    for (u32 tries = 2 * cc->n + 1; cc->bytes + size > cc->budget && cc->n && tries; --tries) {
        const u32 f = cc->ring[cc->head];
        cc->head = (cc->head + 1) % cc->count;
        --cc->n;
        if (cc->ref[f] || cc->data[f]->pins) {                   // second chance
            cc->ref[f] = 0;
            cc->ring[(cc->head + cc->n++) % cc->count] = f;
            continue;
        }
        cache_remove(cc, f);
    }
}

// Fast-path x86-64 decoder for the ~85% of common non-prefixed / REX-only instructions, producing DInsn + XOp
// fields identical to Zydis without running the full Zydis decoder. Any prefix (66/67/F0/F2/F3/seg), VEX/EVEX,
// SIMD/x87, or uncommon opcode returns false and falls back to Zydis.
static constexpr ZydisRegister kFastReg64[16] = {
    ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_RBX,
    ZYDIS_REGISTER_RSP, ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_RSI, ZYDIS_REGISTER_RDI,
    ZYDIS_REGISTER_R8,  ZYDIS_REGISTER_R9,  ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11,
    ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13, ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15,
};
static constexpr ZydisRegister kFastReg32[16] = {
    ZYDIS_REGISTER_EAX,  ZYDIS_REGISTER_ECX,  ZYDIS_REGISTER_EDX,  ZYDIS_REGISTER_EBX,
    ZYDIS_REGISTER_ESP,  ZYDIS_REGISTER_EBP,  ZYDIS_REGISTER_ESI,  ZYDIS_REGISTER_EDI,
    ZYDIS_REGISTER_R8D,  ZYDIS_REGISTER_R9D,  ZYDIS_REGISTER_R10D, ZYDIS_REGISTER_R11D,
    ZYDIS_REGISTER_R12D, ZYDIS_REGISTER_R13D, ZYDIS_REGISTER_R14D, ZYDIS_REGISTER_R15D,
};
static constexpr ZydisRegister kFastReg16[16] = {
    ZYDIS_REGISTER_AX,   ZYDIS_REGISTER_CX,   ZYDIS_REGISTER_DX,   ZYDIS_REGISTER_BX,
    ZYDIS_REGISTER_SP,   ZYDIS_REGISTER_BP,   ZYDIS_REGISTER_SI,   ZYDIS_REGISTER_DI,
    ZYDIS_REGISTER_R8W,  ZYDIS_REGISTER_R9W,  ZYDIS_REGISTER_R10W, ZYDIS_REGISTER_R11W,
    ZYDIS_REGISTER_R12W, ZYDIS_REGISTER_R13W, ZYDIS_REGISTER_R14W, ZYDIS_REGISTER_R15W,
};
static constexpr ZydisRegister kFastReg8Rex[16] = {
    ZYDIS_REGISTER_AL,   ZYDIS_REGISTER_CL,   ZYDIS_REGISTER_DL,   ZYDIS_REGISTER_BL,
    ZYDIS_REGISTER_SPL,  ZYDIS_REGISTER_BPL,  ZYDIS_REGISTER_SIL,  ZYDIS_REGISTER_DIL,
    ZYDIS_REGISTER_R8B,  ZYDIS_REGISTER_R9B,  ZYDIS_REGISTER_R10B, ZYDIS_REGISTER_R11B,
    ZYDIS_REGISTER_R12B, ZYDIS_REGISTER_R13B, ZYDIS_REGISTER_R14B, ZYDIS_REGISTER_R15B,
};
static constexpr ZydisRegister kFastReg8NoRex[8] = {
    ZYDIS_REGISTER_AL, ZYDIS_REGISTER_CL, ZYDIS_REGISTER_DL, ZYDIS_REGISTER_BL,
    ZYDIS_REGISTER_AH, ZYDIS_REGISTER_CH, ZYDIS_REGISTER_DH, ZYDIS_REGISTER_BH,
};
static constexpr ZydisMnemonic kFastAluMnem[8] = {
    ZYDIS_MNEMONIC_ADD, ZYDIS_MNEMONIC_OR,  ZYDIS_MNEMONIC_ADC, ZYDIS_MNEMONIC_SBB,
    ZYDIS_MNEMONIC_AND, ZYDIS_MNEMONIC_SUB, ZYDIS_MNEMONIC_XOR, ZYDIS_MNEMONIC_CMP,
};
static constexpr ZydisInstructionCategory kFastAluCat[8] = {
    ZYDIS_CATEGORY_BINARY,  ZYDIS_CATEGORY_LOGICAL, ZYDIS_CATEGORY_BINARY,  ZYDIS_CATEGORY_BINARY,
    ZYDIS_CATEGORY_LOGICAL, ZYDIS_CATEGORY_BINARY,  ZYDIS_CATEGORY_LOGICAL, ZYDIS_CATEGORY_BINARY,
};
static constexpr ZydisMnemonic kFastJccMnem[16] = {
    ZYDIS_MNEMONIC_JO,  ZYDIS_MNEMONIC_JNO, ZYDIS_MNEMONIC_JB,  ZYDIS_MNEMONIC_JNB,
    ZYDIS_MNEMONIC_JZ,  ZYDIS_MNEMONIC_JNZ, ZYDIS_MNEMONIC_JBE, ZYDIS_MNEMONIC_JNBE,
    ZYDIS_MNEMONIC_JS,  ZYDIS_MNEMONIC_JNS, ZYDIS_MNEMONIC_JP,  ZYDIS_MNEMONIC_JNP,
    ZYDIS_MNEMONIC_JL,  ZYDIS_MNEMONIC_JNL, ZYDIS_MNEMONIC_JLE, ZYDIS_MNEMONIC_JNLE,
};
static constexpr ZydisMnemonic kFastSetccMnem[16] = {
    ZYDIS_MNEMONIC_SETO,  ZYDIS_MNEMONIC_SETNO, ZYDIS_MNEMONIC_SETB,  ZYDIS_MNEMONIC_SETNB,
    ZYDIS_MNEMONIC_SETZ,  ZYDIS_MNEMONIC_SETNZ, ZYDIS_MNEMONIC_SETBE, ZYDIS_MNEMONIC_SETNBE,
    ZYDIS_MNEMONIC_SETS,  ZYDIS_MNEMONIC_SETNS, ZYDIS_MNEMONIC_SETP,  ZYDIS_MNEMONIC_SETNP,
    ZYDIS_MNEMONIC_SETL,  ZYDIS_MNEMONIC_SETNL, ZYDIS_MNEMONIC_SETLE, ZYDIS_MNEMONIC_SETNLE,
};
static constexpr ZydisMnemonic kFastCmovccMnem[16] = {
    ZYDIS_MNEMONIC_CMOVO,  ZYDIS_MNEMONIC_CMOVNO, ZYDIS_MNEMONIC_CMOVB,  ZYDIS_MNEMONIC_CMOVNB,
    ZYDIS_MNEMONIC_CMOVZ,  ZYDIS_MNEMONIC_CMOVNZ, ZYDIS_MNEMONIC_CMOVBE, ZYDIS_MNEMONIC_CMOVNBE,
    ZYDIS_MNEMONIC_CMOVS,  ZYDIS_MNEMONIC_CMOVNS, ZYDIS_MNEMONIC_CMOVP,  ZYDIS_MNEMONIC_CMOVNP,
    ZYDIS_MNEMONIC_CMOVL,  ZYDIS_MNEMONIC_CMOVNL, ZYDIS_MNEMONIC_CMOVLE, ZYDIS_MNEMONIC_CMOVNLE,
};
static constexpr u8 kFastCcFlags[16] = {
    FB_OF, FB_OF, FB_CF, FB_CF, FB_ZF, FB_ZF, FB_CF | FB_ZF, FB_CF | FB_ZF,
    FB_SF, FB_SF, FB_PF, FB_PF, FB_SF | FB_OF, FB_SF | FB_OF, FB_ZF | FB_SF | FB_OF, FB_ZF | FB_SF | FB_OF,
};

FORCE_INLINE ZydisRegister fast_reg(u32 idx, u16 bits, bool has_rex) {
    if (bits == 64) return kFastReg64[idx];
    if (bits == 32) return kFastReg32[idx];
    if (bits == 16) return kFastReg16[idx];
    return has_rex ? kFastReg8Rex[idx] : kFastReg8NoRex[idx & 7];
}

FORCE_INLINE void fast_set_reg(XOp* x, ZydisRegister r, u16 bits, u8 actions,
                               ZydisOperandVisibility vis = ZYDIS_OPERAND_VISIBILITY_EXPLICIT) {
    x->type = ZYDIS_OPERAND_TYPE_REGISTER;
    x->visibility = vis;
    x->actions = actions;
    x->size = bits;
    x->reg.value = r;
}

FORCE_INLINE void fast_set_imm(XOp* x, u16 bits, u64 val, bool is_signed) {
    x->type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
    x->visibility = ZYDIS_OPERAND_VISIBILITY_EXPLICIT;
    x->actions = ZYDIS_OPERAND_ACTION_READ;
    x->size = bits;
    x->imm.is_signed = is_signed ? 1 : 0;
    x->imm.value.u = val;
}

FORCE_INLINE void fast_set_stack_mem(XOp* x, u8 actions) {
    x->type = ZYDIS_OPERAND_TYPE_MEMORY;
    x->visibility = ZYDIS_OPERAND_VISIBILITY_HIDDEN;
    x->actions = actions;
    x->size = 64;
    x->mem.type = ZYDIS_MEMOP_TYPE_MEM;
    x->mem.scale = 0;
    x->mem.segment = ZYDIS_REGISTER_SS;
    x->mem.base = ZYDIS_REGISTER_RSP;
    x->mem.index = ZYDIS_REGISTER_NONE;
    x->mem.disp.value = 0;
}

static bool fast_modrm64(const u8* p, u32 avail, u32* pos_io, u8 rex, bool has_rex,
                         u16 bits, u8 actions, bool is_agen, XOp* out, u32* reg_out) {
    u32 pos = *pos_io;
    if (pos >= avail) return false;
    const u8 modrm = p[pos++];
    const u32 mod = modrm >> 6;
    *reg_out = ((modrm >> 3) & 7u) | ((rex & 4u) ? 8u : 0u);
    const u32 rm_low = modrm & 7u;
    const u32 rm = rm_low | ((rex & 1u) ? 8u : 0u);
    if (mod == 3) {
        if (is_agen) return false;
        fast_set_reg(out, fast_reg(rm, bits, has_rex), bits, actions);
        *pos_io = pos;
        return true;
    }
    out->type = ZYDIS_OPERAND_TYPE_MEMORY;
    out->visibility = ZYDIS_OPERAND_VISIBILITY_EXPLICIT;
    out->actions = actions;
    out->size = bits;
    out->mem.type = is_agen ? ZYDIS_MEMOP_TYPE_AGEN : ZYDIS_MEMOP_TYPE_MEM;
    out->mem.scale = 0;
    out->mem.index = ZYDIS_REGISTER_NONE;
    out->mem.disp.value = 0;
    u32 disp_len = mod == 1 ? 1u : mod == 2 ? 4u : 0u;
    if (rm_low == 4) {
        if (pos >= avail) return false;
        const u8 sib = p[pos++];
        const u32 idx = ((sib >> 3) & 7u) | ((rex & 2u) ? 8u : 0u);
        const u32 base_low = sib & 7u;
        const u32 base = base_low | ((rex & 1u) ? 8u : 0u);
        if (idx != 4) {
            out->mem.index = kFastReg64[idx];
            out->mem.scale = (u8)(1u << (sib >> 6));
        }
        if (mod == 0 && base_low == 5) {
            out->mem.base = ZYDIS_REGISTER_NONE;
            disp_len = 4;
        } else {
            out->mem.base = kFastReg64[base];
        }
    } else if (mod == 0 && rm_low == 5) {
        out->mem.base = ZYDIS_REGISTER_RIP;
        disp_len = 4;
    } else {
        out->mem.base = kFastReg64[rm];
    }
    if (disp_len == 1) {
        if (pos + 1 > avail) return false;
        out->mem.disp.value = (i8)p[pos++];
    } else if (disp_len == 4) {
        if (pos + 4 > avail) return false;
        i32 d32;
        memcpy(&d32, p + pos, 4);
        pos += 4;
        out->mem.disp.value = d32;
    }
    out->mem.segment = (out->mem.base == ZYDIS_REGISTER_RSP || out->mem.base == ZYDIS_REGISTER_RBP)
                           ? ZYDIS_REGISTER_SS
                           : ZYDIS_REGISTER_DS;
    *pos_io = pos;
    return true;
}

static bool fast_decode64(const u8* p, u32 avail, DInsn* d, XOp xo[4], u32* nops_out) {
    if (!avail) return false;
    u32 pos = 0;
    u8 rex = 0;
    bool has_rex = false;
    if ((p[0] & 0xF0u) == 0x40u) {
        rex = p[0];
        has_rex = true;
        pos = 1;
        if (pos >= avail) return false;
    }
    const u8 op = p[pos++];
    const bool rexW = (rex & 8u) != 0;
    const u16 wbits = rexW ? 64u : 32u;

    auto finish = [&](ZydisMnemonic mnem, ZydisInstructionCategory cat, u8 opw, u8 nops, u8 nvis, u8 flr, u8 flw) -> bool {
        d->ok = 1;
        d->in.mnemonic = mnem;
        d->in.encoding = ZYDIS_INSTRUCTION_ENCODING_LEGACY;
        d->in.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
        d->in.meta.category = cat;
        d->in.meta.isa_ext = ZYDIS_ISA_EXT_BASE;
        d->in.attributes = 0;
        d->in.length = (u8)pos;
        d->in.operand_width = opw;
        d->in.stack_width = 64;
        d->in.operand_count = nops;
        d->in.operand_count_visible = nvis;
        d->fl_read = flr;
        d->fl_write = flw;
        *nops_out = nops;
        return true;
    };

    // MOV r/m <-> r (88/89/8A/8B)
    if ((op & 0xFCu) == 0x88u) {
        const bool is8 = (op & 1u) == 0;
        const bool to_reg = (op & 2u) != 0;
        const u16 bits = is8 ? 8u : wbits;
        u32 reg = 0;
        XOp rm_op = {};
        if (!fast_modrm64(p, avail, &pos, rex, has_rex, bits,
                          to_reg ? ZYDIS_OPERAND_ACTION_READ : ZYDIS_OPERAND_ACTION_WRITE, false, &rm_op, &reg))
            return false;
        if (to_reg) {
            fast_set_reg(&xo[0], fast_reg(reg, bits, has_rex), bits, ZYDIS_OPERAND_ACTION_WRITE);
            xo[1] = rm_op;
        } else {
            xo[0] = rm_op;
            fast_set_reg(&xo[1], fast_reg(reg, bits, has_rex), bits, ZYDIS_OPERAND_ACTION_READ);
        }
        return finish(ZYDIS_MNEMONIC_MOV, ZYDIS_CATEGORY_DATAXFER, (u8)bits, 2, 2, 0, 0);
    }

    // LEA r32/64, m (8D)
    if (op == 0x8Du) {
        u32 reg = 0;
        XOp mem_op = {};
        if (!fast_modrm64(p, avail, &pos, rex, has_rex, 64, 0, true, &mem_op, &reg)) return false;
        fast_set_reg(&xo[0], fast_reg(reg, wbits, has_rex), wbits, ZYDIS_OPERAND_ACTION_WRITE);
        xo[1] = mem_op;
        return finish(ZYDIS_MNEMONIC_LEA, ZYDIS_CATEGORY_MISC, (u8)wbits, 2, 2, 0, 0);
    }

    // ALU r/m <-> r: 00..03, 08..0B, 10..13, 18..1B, 20..23, 28..2B, 30..33, 38..3B
    if (op < 0x40u && (op & 4u) == 0) {
        const u32 alu = (op >> 3) & 7u;
        const bool is8 = (op & 1u) == 0;
        const bool to_reg = (op & 2u) != 0;
        const u16 bits = is8 ? 8u : wbits;
        const u8 dst_act = alu == 7u ? ZYDIS_OPERAND_ACTION_READ : (ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE);
        u32 reg = 0;
        XOp rm_op = {};
        if (!fast_modrm64(p, avail, &pos, rex, has_rex, bits, to_reg ? ZYDIS_OPERAND_ACTION_READ : dst_act, false, &rm_op, &reg))
            return false;
        if (to_reg) {
            fast_set_reg(&xo[0], fast_reg(reg, bits, has_rex), bits, dst_act);
            xo[1] = rm_op;
        } else {
            xo[0] = rm_op;
            fast_set_reg(&xo[1], fast_reg(reg, bits, has_rex), bits, ZYDIS_OPERAND_ACTION_READ);
        }
        return finish(kFastAluMnem[alu], kFastAluCat[alu], (u8)bits, 2, 2, (alu == 2u || alu == 3u) ? FB_CF : 0, FB_ALL);
    }

    // ALU r/m, imm (80/81/83)
    if (op == 0x80u || op == 0x81u || op == 0x83u) {
        const bool is8 = op == 0x80u;
        const u16 bits = is8 ? 8u : wbits;
        u32 alu = 0;
        XOp rm_op = {};
        if (!fast_modrm64(p, avail, &pos, rex, has_rex, bits, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                          false, &rm_op, &alu))
            return false;
        alu &= 7u;
        if (alu == 7u) rm_op.actions = ZYDIS_OPERAND_ACTION_READ;
        xo[0] = rm_op;
        if (op == 0x83u) {
            if (pos + 1 > avail) return false;
            const i64 sv = (i8)p[pos++];
            fast_set_imm(&xo[1], 8, (u64)sv, true);
        } else if (op == 0x80u) {
            if (pos + 1 > avail) return false;
            fast_set_imm(&xo[1], 8, (u64)(i64)(i8)p[pos++], true);
        } else {
            if (pos + 4 > avail) return false;
            i32 iv;
            memcpy(&iv, p + pos, 4);
            pos += 4;
            fast_set_imm(&xo[1], 32, (u64)(i64)iv, true);
        }
        return finish(kFastAluMnem[alu], kFastAluCat[alu], (u8)bits, 2, 2, (alu == 2u || alu == 3u) ? FB_CF : 0, FB_ALL);
    }

    // TEST r/m, r (84/85)
    if (op == 0x84u || op == 0x85u) {
        const u16 bits = op == 0x84u ? 8u : wbits;
        u32 reg = 0;
        if (!fast_modrm64(p, avail, &pos, rex, has_rex, bits, ZYDIS_OPERAND_ACTION_READ, false, &xo[0], &reg)) return false;
        fast_set_reg(&xo[1], fast_reg(reg, bits, has_rex), bits, ZYDIS_OPERAND_ACTION_READ);
        return finish(ZYDIS_MNEMONIC_TEST, ZYDIS_CATEGORY_LOGICAL, (u8)bits, 2, 2, 0, FB_ALL);
    }

    // PUSH / POP r64 (50..5F)
    if ((op & 0xF0u) == 0x50u) {
        const u32 reg = (op & 7u) | ((rex & 1u) ? 8u : 0u);
        const bool is_pop = (op & 8u) != 0;
        fast_set_reg(&xo[0], kFastReg64[reg], 64, is_pop ? ZYDIS_OPERAND_ACTION_WRITE : ZYDIS_OPERAND_ACTION_READ);
        fast_set_reg(&xo[1], ZYDIS_REGISTER_RSP, 64, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                     ZYDIS_OPERAND_VISIBILITY_HIDDEN);
        fast_set_stack_mem(&xo[2], is_pop ? ZYDIS_OPERAND_ACTION_READ : ZYDIS_OPERAND_ACTION_WRITE);
        return finish(is_pop ? ZYDIS_MNEMONIC_POP : ZYDIS_MNEMONIC_PUSH,
                      is_pop ? ZYDIS_CATEGORY_POP : ZYDIS_CATEGORY_PUSH, 64, 3, 1, 0, 0);
    }

    // CALL rel32 (E8)
    if (op == 0xE8u && !rexW) {
        if (pos + 4 > avail) return false;
        i32 rel;
        memcpy(&rel, p + pos, 4);
        pos += 4;
        fast_set_imm(&xo[0], 32, (u64)(i64)rel, true);
        fast_set_reg(&xo[1], ZYDIS_REGISTER_RIP, 64, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                     ZYDIS_OPERAND_VISIBILITY_HIDDEN);
        fast_set_reg(&xo[2], ZYDIS_REGISTER_RSP, 64, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                     ZYDIS_OPERAND_VISIBILITY_HIDDEN);
        fast_set_stack_mem(&xo[3], ZYDIS_OPERAND_ACTION_WRITE);
        return finish(ZYDIS_MNEMONIC_CALL, ZYDIS_CATEGORY_CALL, 64, 4, 1, 0, FB_ALL);
    }

    // JMP rel8 / rel32 (EB / E9)
    if ((op == 0xEBu || op == 0xE9u) && !rexW) {
        const bool is8 = op == 0xEBu;
        i64 rel = 0;
        if (is8) {
            if (pos + 1 > avail) return false;
            rel = (i8)p[pos++];
        } else {
            if (pos + 4 > avail) return false;
            i32 r32;
            memcpy(&r32, p + pos, 4);
            pos += 4;
            rel = r32;
        }
        fast_set_imm(&xo[0], is8 ? 8 : 32, (u64)rel, true);
        fast_set_reg(&xo[1], ZYDIS_REGISTER_RIP, 64, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                     ZYDIS_OPERAND_VISIBILITY_HIDDEN);
        return finish(ZYDIS_MNEMONIC_JMP, ZYDIS_CATEGORY_UNCOND_BR, 64, 2, 1, 0, 0);
    }

    // Jcc rel8 (70..7F)
    if ((op & 0xF0u) == 0x70u && !rexW) {
        if (pos + 1 > avail) return false;
        const i64 rel = (i8)p[pos++];
        const u32 cc = op & 15u;
        fast_set_imm(&xo[0], 8, (u64)rel, true);
        fast_set_reg(&xo[1], ZYDIS_REGISTER_RIP, 64, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                     ZYDIS_OPERAND_VISIBILITY_HIDDEN);
        return finish(kFastJccMnem[cc], ZYDIS_CATEGORY_COND_BR, 64, 2, 1, kFastCcFlags[cc], 0);
    }

    // RET (C3)
    if (op == 0xC3u && !has_rex) {
        fast_set_reg(&xo[0], ZYDIS_REGISTER_RIP, 64, ZYDIS_OPERAND_ACTION_WRITE, ZYDIS_OPERAND_VISIBILITY_HIDDEN);
        fast_set_reg(&xo[1], ZYDIS_REGISTER_RSP, 64, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                     ZYDIS_OPERAND_VISIBILITY_HIDDEN);
        fast_set_stack_mem(&xo[2], ZYDIS_OPERAND_ACTION_READ);
        return finish(ZYDIS_MNEMONIC_RET, ZYDIS_CATEGORY_RET, 64, 3, 0, 0, 0);
    }

    // MOV r32/64, imm32/64 (B8..BF)
    if ((op & 0xF8u) == 0xB8u) {
        const u32 reg = (op & 7u) | ((rex & 1u) ? 8u : 0u);
        u64 imm = 0;
        if (rexW) {
            if (pos + 8 > avail) return false;
            memcpy(&imm, p + pos, 8);
            pos += 8;
            fast_set_reg(&xo[0], kFastReg64[reg], 64, ZYDIS_OPERAND_ACTION_WRITE);
            fast_set_imm(&xo[1], 64, imm, true);
        } else {
            if (pos + 4 > avail) return false;
            i32 iv;
            memcpy(&iv, p + pos, 4);
            pos += 4;
            fast_set_reg(&xo[0], kFastReg32[reg], 32, ZYDIS_OPERAND_ACTION_WRITE);
            fast_set_imm(&xo[1], 32, (u64)(i64)iv, true);
        }
        return finish(ZYDIS_MNEMONIC_MOV, ZYDIS_CATEGORY_DATAXFER, (u8)wbits, 2, 2, 0, 0);
    }

    // MOV r/m8, imm8 (C6 /0) and MOV r/m32/64, imm32 (C7 /0)
    if (op == 0xC6u || op == 0xC7u) {
        const bool is8 = op == 0xC6u;
        const u16 bits = is8 ? 8u : wbits;
        u32 reg = 0;
        if (!fast_modrm64(p, avail, &pos, rex, has_rex, bits, ZYDIS_OPERAND_ACTION_WRITE, false, &xo[0], &reg)) return false;
        if ((reg & 7u) != 0) return false;
        if (is8) {
            if (pos + 1 > avail) return false;
            fast_set_imm(&xo[1], 8, (u64)(i64)(i8)p[pos++], true);
        } else {
            if (pos + 4 > avail) return false;
            i32 iv;
            memcpy(&iv, p + pos, 4);
            pos += 4;
            fast_set_imm(&xo[1], 32, (u64)(i64)iv, true);
        }
        return finish(ZYDIS_MNEMONIC_MOV, ZYDIS_CATEGORY_DATAXFER, (u8)bits, 2, 2, 0, 0);
    }

    // MOVSXD r32/64, r/m32 (63)
    if (op == 0x63u) {
        u32 reg = 0;
        if (!fast_modrm64(p, avail, &pos, rex, has_rex, 32, ZYDIS_OPERAND_ACTION_READ, false, &xo[1], &reg)) return false;
        fast_set_reg(&xo[0], fast_reg(reg, wbits, has_rex), wbits, ZYDIS_OPERAND_ACTION_WRITE);
        return finish(ZYDIS_MNEMONIC_MOVSXD, ZYDIS_CATEGORY_DATAXFER, (u8)wbits, 2, 2, 0, 0);
    }

    // NOP (90, no REX.B) / INT3 (CC)
    if (op == 0x90u && !(rex & 1u)) return finish(ZYDIS_MNEMONIC_NOP, ZYDIS_CATEGORY_NOP, 32, 0, 0, 0, 0);
    if (op == 0xCCu && !has_rex) return finish(ZYDIS_MNEMONIC_INT3, ZYDIS_CATEGORY_INTERRUPT, 32, 0, 0, 0, 0);

    // Group 5 (FF): /0 INC, /1 DEC, /2 CALL r/m64, /4 JMP r/m64, /6 PUSH r/m64
    if (op == 0xFFu) {
        if (pos >= avail) return false;
        const u32 sub = (p[pos] >> 3) & 7u;
        u32 reg = 0;
        if (sub == 2u) {
            if (!fast_modrm64(p, avail, &pos, rex, has_rex, 64, ZYDIS_OPERAND_ACTION_READ, false, &xo[0], &reg)) return false;
            fast_set_reg(&xo[1], ZYDIS_REGISTER_RIP, 64, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                         ZYDIS_OPERAND_VISIBILITY_HIDDEN);
            fast_set_reg(&xo[2], ZYDIS_REGISTER_RSP, 64, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                         ZYDIS_OPERAND_VISIBILITY_HIDDEN);
            fast_set_stack_mem(&xo[3], ZYDIS_OPERAND_ACTION_WRITE);
            return finish(ZYDIS_MNEMONIC_CALL, ZYDIS_CATEGORY_CALL, 64, 4, 1, 0, FB_ALL);
        }
        if (sub == 4u) {
            if (!fast_modrm64(p, avail, &pos, rex, has_rex, 64, ZYDIS_OPERAND_ACTION_READ, false, &xo[0], &reg)) return false;
            fast_set_reg(&xo[1], ZYDIS_REGISTER_RIP, 64, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                         ZYDIS_OPERAND_VISIBILITY_HIDDEN);
            return finish(ZYDIS_MNEMONIC_JMP, ZYDIS_CATEGORY_UNCOND_BR, 64, 2, 1, 0, 0);
        }
        if (sub == 0u || sub == 1u) {
            if (!fast_modrm64(p, avail, &pos, rex, has_rex, wbits, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                              false, &xo[0], &reg))
                return false;
            return finish(sub == 0u ? ZYDIS_MNEMONIC_INC : ZYDIS_MNEMONIC_DEC, ZYDIS_CATEGORY_BINARY, (u8)wbits,
                          1, 1, 0, FB_PF | FB_ZF | FB_SF | FB_OF);
        }
        return false;
    }

    // TEST r/m, imm (F6 /0, F7 /0)
    if (op == 0xF6u || op == 0xF7u) {
        if (pos >= avail || ((p[pos] >> 3) & 7u) != 0) return false;
        const bool is8 = op == 0xF6u;
        const u16 bits = is8 ? 8u : wbits;
        u32 reg = 0;
        if (!fast_modrm64(p, avail, &pos, rex, has_rex, bits, ZYDIS_OPERAND_ACTION_READ, false, &xo[0], &reg)) return false;
        if (is8) {
            if (pos + 1 > avail) return false;
            fast_set_imm(&xo[1], 8, (u64)(i64)(i8)p[pos++], true);
        } else {
            if (pos + 4 > avail) return false;
            i32 iv;
            memcpy(&iv, p + pos, 4);
            pos += 4;
            fast_set_imm(&xo[1], 32, (u64)(i64)iv, true);
        }
        return finish(ZYDIS_MNEMONIC_TEST, ZYDIS_CATEGORY_LOGICAL, (u8)bits, 2, 2, 0, FB_ALL);
    }

    // SHL/SHR/SAR r/m32/64, imm8 (C1 /4, /5, /7)
    if (op == 0xC1u) {
        if (pos >= avail) return false;
        const u32 sub = (p[pos] >> 3) & 7u;
        if (sub != 4u && sub != 5u && sub != 7u) return false;
        u32 reg = 0;
        if (!fast_modrm64(p, avail, &pos, rex, has_rex, wbits, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                          false, &xo[0], &reg))
            return false;
        if (pos + 1 > avail) return false;
        fast_set_imm(&xo[1], 8, p[pos++], false);
        const ZydisMnemonic mnem = sub == 4u ? ZYDIS_MNEMONIC_SHL : sub == 5u ? ZYDIS_MNEMONIC_SHR : ZYDIS_MNEMONIC_SAR;
        return finish(mnem, ZYDIS_CATEGORY_SHIFT, (u8)wbits, 2, 2, 0, FB_ALL);
    }

    // Two-byte opcodes (0F xx)
    if (op == 0x0Fu) {
        if (pos >= avail) return false;
        const u8 op2 = p[pos++];
        // Jcc rel32 (0F 80..8F)
        if ((op2 & 0xF0u) == 0x80u && !rexW) {
            if (pos + 4 > avail) return false;
            i32 rel;
            memcpy(&rel, p + pos, 4);
            pos += 4;
            const u32 cc = op2 & 15u;
            fast_set_imm(&xo[0], 32, (u64)(i64)rel, true);
            fast_set_reg(&xo[1], ZYDIS_REGISTER_RIP, 64, ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_WRITE,
                         ZYDIS_OPERAND_VISIBILITY_HIDDEN);
            return finish(kFastJccMnem[cc], ZYDIS_CATEGORY_COND_BR, 64, 2, 1, kFastCcFlags[cc], 0);
        }
        // MOVZX / MOVSX (0F B6 / B7 / BE / BF)
        if (op2 == 0xB6u || op2 == 0xB7u || op2 == 0xBEu || op2 == 0xBFu) {
            const u16 sbits = (op2 & 1u) ? 16u : 8u;
            u32 reg = 0;
            if (!fast_modrm64(p, avail, &pos, rex, has_rex, sbits, ZYDIS_OPERAND_ACTION_READ, false, &xo[1], &reg))
                return false;
            fast_set_reg(&xo[0], fast_reg(reg, wbits, has_rex), wbits, ZYDIS_OPERAND_ACTION_WRITE);
            return finish((op2 & 8u) ? ZYDIS_MNEMONIC_MOVSX : ZYDIS_MNEMONIC_MOVZX, ZYDIS_CATEGORY_DATAXFER,
                          (u8)wbits, 2, 2, 0, 0);
        }
        // SETcc r/m8 (0F 90..9F)
        if ((op2 & 0xF0u) == 0x90u) {
            u32 reg = 0;
            if (!fast_modrm64(p, avail, &pos, rex, has_rex, 8, ZYDIS_OPERAND_ACTION_WRITE, false, &xo[0], &reg))
                return false;
            const u32 cc = op2 & 15u;
            return finish(kFastSetccMnem[cc], ZYDIS_CATEGORY_SETCC, 8, 1, 1, kFastCcFlags[cc], 0);
        }
        // CMOVcc r32/64, r/m32/64 (0F 40..4F)
        if ((op2 & 0xF0u) == 0x40u) {
            u32 reg = 0;
            if (!fast_modrm64(p, avail, &pos, rex, has_rex, wbits, ZYDIS_OPERAND_ACTION_READ, false, &xo[1], &reg))
                return false;
            fast_set_reg(&xo[0], fast_reg(reg, wbits, has_rex), wbits, ZYDIS_OPERAND_ACTION_CONDWRITE);
            const u32 cc = op2 & 15u;
            return finish(kFastCmovccMnem[cc], ZYDIS_CATEGORY_CMOV, (u8)wbits, 2, 2, kFastCcFlags[cc], 0);
        }
    }
    return false;
}

__attribute__((noinline))
static u32 decode_zydis(const ZydisDecoder* dec, const u8* bytes, u32 avail, DInsn* d, Vec<XOp>* oscratch, u32 first) {
    ZydisDecodedInstruction zi;
    ZydisDecodedOperand zo[ZYDIS_MAX_OPERAND_COUNT];
    ZydisDecoderContext ctx;
    d->ok = ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(dec, &ctx, bytes, avail, &zi)) &&
            ZYAN_SUCCESS(ZydisDecoderDecodeOperands(dec, &ctx, &zi, zo, zi.operand_count));
    u32 nops = 0;
    if (d->ok) {
        nops = zi.operand_count;
        d->in.mnemonic = zi.mnemonic;
        d->in.encoding = zi.encoding;
        d->in.machine_mode = zi.machine_mode;
        d->in.meta.category = zi.meta.category;
        d->in.meta.isa_ext = zi.meta.isa_ext;
        d->in.attributes = zi.attributes;
        d->in.length = zi.length;
        d->in.operand_width = zi.operand_width;
        d->in.stack_width = zi.stack_width;
        d->in.operand_count = zi.operand_count;
        d->in.operand_count_visible = zi.operand_count_visible;
        if (zi.cpu_flags) {
            d->fl_read = fbits(zi.cpu_flags->tested);
            d->fl_write = fbits(zi.cpu_flags->modified | zi.cpu_flags->set_0 | zi.cpu_flags->set_1 | zi.cpu_flags->undefined);
        }
        if (zi.meta.category == ZYDIS_CATEGORY_CALL) { d->fl_read = 0; d->fl_write = FB_ALL; }
    }
    const u32 room = nops > MIN_OPS ? nops : MIN_OPS;
    if (!vec_reserve(oscratch, first + room)) return NONE;
    XOp* xo = oscratch->data + first;
    memset(xo, 0, room * sizeof(XOp));
    for (u32 o = 0; o < nops; ++o) {
        const ZydisDecodedOperand& z = zo[o];
        XOp& x = xo[o];
        x.type = z.type;
        x.visibility = z.visibility;
        x.actions = z.actions;
        x.size = z.size;
        if (z.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            x.reg.value = z.reg.value;
        } else if (z.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            x.mem.type = z.mem.type;
            x.mem.scale = z.mem.scale;
            x.mem.segment = z.mem.segment;
            x.mem.base = z.mem.base;
            x.mem.index = z.mem.index;
            x.mem.disp.value = z.mem.disp.value;
        } else if (z.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            x.imm.is_signed = z.imm.is_signed;
            x.imm.value.u = z.imm.value.u;
        }
    }
    oscratch->count = first + room;
    return room;
}

// Decodes `func` into a new entry (cached when it fits the budget).
static CodeEntry* decode(Decompiler* dc, DcCodeCache* cc, u32 func) {
    const Analysis* a = dc->an;
    const Image* img = &a->prog->img;
    const bool x64 = img->arch == ARCH_X64;
    const Func& F = a->funcs[func];
    const u32 nb = F.block_count;
    u32 count = 0;
    for (u32 b = 0; b < nb; ++b) count += a->blocks[F.first_block + b].insn_count;
    cc->dscratch.count = cc->oscratch.count = cc->ofirst.count = 0;
    if (!vec_reserve(&cc->dscratch, count + 1) || !vec_reserve(&cc->ofirst, count + 1) ||
        !vec_reserve(&cc->oscratch, count * MIN_OPS + 16))
        return nullptr;
    const u64 mark = dc->arena.used;
    u32* blk_insn = arena_push_array_raw<u32>(&dc->arena, nb + 1);
    u8* live_in = (u8*)arena_push(&dc->arena, nb + 1, 1);
    if (!blk_insn || !live_in) return nullptr;
    const ZydisDecoder* dec = decoder_for(img->arch);
    u32 k = 0;
    for (u32 b = 0; b < nb; ++b) {
        const Block& blk = a->blocks[F.first_block + b];
        blk_insn[b] = k;
        for (u32 i = 0; i < blk.insn_count; ++i) {
            const Insn& in = a->insns[blk.first_insn + i];
            DInsn& d = cc->dscratch.data[k];
            memset(&d, 0, sizeof(d));
            d.rva = in.rva;
            d.flow = in.flow;
            d.target = in.target;
            d.callee = 0xFF;
            const u32 first = cc->oscratch.count;
            cc->ofirst.data[k++] = first;
            XOp* xo = nullptr;
            if (in.rva < img->mem_size) {
                const u32 avail = img->mem_size - in.rva < 15 ? img->mem_size - in.rva : 15;
                if (x64) {
                    if (!vec_reserve(&cc->oscratch, first + 4)) { dc->arena.used = mark; return nullptr; }
                    XOp* fast_xo = cc->oscratch.data + first;
                    memset(fast_xo, 0, 4 * sizeof(XOp));
                    u32 nops = 0;
                    if (fast_decode64(img->mem + in.rva, avail, &d, fast_xo, &nops)) {
                        const u32 room = nops > MIN_OPS ? nops : MIN_OPS;
                        cc->oscratch.count = first + room;
                        xo = fast_xo;
                    }
                }
                if (!xo) {
                    const u32 room = decode_zydis(dec, img->mem + in.rva, avail, &d, &cc->oscratch, first);
                    if (room == NONE) { dc->arena.used = mark; return nullptr; }
                    xo = cc->oscratch.data + first;
                }
            } else {
                if (!vec_reserve(&cc->oscratch, first + MIN_OPS)) { dc->arena.used = mark; return nullptr; }
                xo = cc->oscratch.data + first;
                memset(xo, 0, MIN_OPS * sizeof(XOp));
                cc->oscratch.count = first + MIN_OPS;
            }
            d.op = xo;                                          // for the facts below; rebased when copied
            classify_track(&d, x64);
            insn_regs(&d, x64);
        }
    }
    blk_insn[nb] = k;
    flag_liveness(a, F.first_block, nb, blk_insn, cc->dscratch.data, live_in);
    const u32 nops = cc->oscratch.count;
    const u64 size = align8(sizeof(CodeEntry)) + align8((u64)(nb + 1) * sizeof(u32)) + align8((u64)k * sizeof(DInsn)) +
                     align8((u64)nops * sizeof(XOp)) + (x64 ? (u64)nb * sizeof(Track) : 0);
    const bool fits = size <= cc->budget / 8;
    if (fits) cache_evict(cc, size);
    u8* p = (u8*)HeapAlloc(cc->heap, 0, size);
    if (!p) { dc->arena.used = mark; return nullptr; }
    CodeEntry* e = (CodeEntry*)p;
    memset(e, 0, sizeof(*e));
    e->size = size;
    e->func = func;
    e->count = k;
    e->nblocks = nb;
    e->saves.n = NONE;
    u8* q = p + align8(sizeof(CodeEntry));
    e->blk_insn = (u32*)q;
    memcpy(e->blk_insn, blk_insn, (nb + 1) * sizeof(u32));
    q += align8((u64)(nb + 1) * sizeof(u32));
    e->insns = (DInsn*)q;
    memcpy(e->insns, cc->dscratch.data, (u64)k * sizeof(DInsn));
    q += align8((u64)k * sizeof(DInsn));
    XOp* ops = (XOp*)q;
    memcpy(ops, cc->oscratch.data, (u64)nops * sizeof(XOp));
    q += align8((u64)nops * sizeof(XOp));
    for (u32 i = 0; i < k; ++i) e->insns[i].op = ops + cc->ofirst.data[i];
    e->entry = x64 ? (Track*)q : nullptr;
    dc->arena.used = mark;
    if (fits) {
        cc->data[func] = e;
        cc->bytes += size;
        cc->ring[(cc->head + cc->n++) % cc->count] = func;
    } else {
        e->loose = true;
    }
    return e;
}

bool code_load(Decompiler* dc, u32 func, FuncCode* c) {
    const Analysis* a = dc->an;
    memset(c, 0, sizeof(*c));
    if (func >= a->func_count) return false;
    DcCodeCache* cc = code_cache(dc);
    if (!cc) return false;
    CodeEntry* e = cc->data[func];
    if (!e && !(e = decode(dc, cc, func))) return false;
    ++e->pins;
    cc->ref[func] = 1;
    const Func& F = a->funcs[func];
    const bool x64 = a->prog->img.arch == ARCH_X64;
    c->func = func;
    c->first_block = F.first_block;
    c->nblocks = e->nblocks;
    c->insns = e->insns;
    c->count = e->count;
    c->blk_insn = e->blk_insn;
    c->ent = e;
    if (x64) c->saves = &e->saves;
    if (x64 && e->tracked && (dc->cookie_check != RVA_NONE || e->none_known)) {
        c->entry = e->entry;
        c->conflicts = e->conflicts;
        c->bad_rets = e->bad_rets;
        c->nzones = e->nzones;
        memcpy(c->zone_site, e->zone_site, sizeof(c->zone_site));
        if (dc->cookie_check == RVA_NONE) dc->cookie_check = e->ck_after_none;
        return true;
    }
    const Rva ck = dc->cookie_check;
    c->entry = arena_push_array<Track>(&dc->arena, c->nblocks ? c->nblocks : 1);
    u8* dirty = (u8*)arena_push(&dc->arena, c->nblocks + 1, 1);
    if (!c->entry || !dirty) { code_release(dc, c); return false; }
    // candidate dynamic stack allocation sites (zones); track_dyn_alloc decides per state
    for (u32 i = 0; i < c->count && c->nzones < SP_ZONE_MAX; ++i) {
        const DInsn& d = c->insns[i];
        if (!d.ok) continue;
        u32 fn;
        const Import* imp;
        if (is_sub_sp_reg(&d) || (!x64 && d.in.mnemonic == ZYDIS_MNEMONIC_CALL && callee_of(dc, &d, &fn, &imp) == CALLEE_CHKSTK))
            c->zone_site[c->nzones++] = d.rva;
    }
    track_blocks(dc, c, dirty);
    if (!x64 && (c->conflicts || c->bad_rets)) {
        // Second attempt: unknown callees are cdecl. Keep it if it is more consistent.
        Track* first = arena_push_array<Track>(&dc->arena, c->nblocks ? c->nblocks : 1);
        if (first) {
            memcpy(first, c->entry, c->nblocks * sizeof(Track));
            const u32 conflicts = c->conflicts, bad_rets = c->bad_rets;
            c->unknown_pops_zero = true;
            track_blocks(dc, c, dirty);
            if (c->conflicts + c->bad_rets > conflicts + bad_rets) {
                memcpy(c->entry, first, c->nblocks * sizeof(Track));
                c->unknown_pops_zero = false;
                c->conflicts = conflicts;
                c->bad_rets = bad_rets;
            }
        }
    }
    if (x64 && !e->tracked) {
        memcpy(e->entry, c->entry, c->nblocks * sizeof(Track));
        e->conflicts = c->conflicts;
        e->bad_rets = c->bad_rets;
        e->nzones = c->nzones;
        memcpy(e->zone_site, c->zone_site, sizeof(e->zone_site));
        e->tracked = true;
        e->none_known = ck == RVA_NONE;
        e->ck_after_none = e->none_known ? dc->cookie_check : RVA_NONE;
    } else if (x64 && ck == RVA_NONE && !e->none_known) {
        e->none_known = true;
        e->ck_after_none = dc->cookie_check;
    }
    return true;
}

void code_release(Decompiler* dc, FuncCode* c) {
    CodeEntry* e = c->ent;
    c->ent = nullptr;
    if (!e || !e->pins) return;
    if (--e->pins == 0 && e->loose) HeapFree(code_cache(dc)->heap, 0, e);
}
