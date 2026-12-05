// Comparer of the emulator lockstep harness (tests/emu_lockstep.h): the native tracer steps a real process, the
// emulator's raw core runs the same instruction from the same state, the results are compared field by field.
#include "emu_lockstep.h"
#include "emu_diff.h"
#include "test.h"
#include "arch/x86.h"
#include "zc/hashmap.h"
#include "emu/cpuid.h"
#include "emu/emu.h"
#include "emu/ops_xsave.h"
#include <windows.h>
#include <intrin.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 LK_PG_GUARD = 1;          // page state (LkRun.pages): the host page still has its guard bit (not fetched)
constexpr u32 LK_MAX_RANGES = 64;       // memory ranges one instruction writes (beyond: not compared)
constexpr u32 LK_HISTORY = 16;          // free_run: instructions shown before the first divergence
constexpr u32 LK_RANGE_MAX = 4096;      // bytes compared per range
constexpr u32 LK_STATUS_GUARD_PAGE = 0x80000001;
constexpr u32 LK_STATUS_SINGLE_STEP = 0x80000004;
constexpr u32 LK_STATUS_STACK_OVERFLOW = 0xC00000FD;
constexpr u32 LK_STATUS_IN_PAGE_ERROR = 0xC0000006;
constexpr u32 LK_STATUS_FASTFAIL = 0xC0000409;
constexpr u32 LK_STATUS_ASSERTION = 0xC0000420;

const char* const LK_GPR[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                 "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15" };

// RFLAGS bits compared (TF, RF and the instruction's undefined flags never; IOPL / VM / VIF / VIP can't change in
// user mode).
constexpr u64 LK_FLAGS = EMU_STATUS_FLAGS | EMU_DF | EMU_IF | EMU_AC | EMU_ID | EMU_FLAGS_FIXED;

// ---- outcome kinds (as tests/emu_diff.cpp maps them) ----

enum LkKind : u8 { LKK_NONE, LKK_PF_READ, LKK_PF_WRITE, LKK_PF_EXEC, LKK_GP, LKK_DE, LKK_UD, LKK_BP, LKK_DB, LKK_FP,
                   LKK_FASTFAIL, LKK_ASSERT, LKK_OTHER };
const char* const LK_KIND_NAMES[] = { "none", "#PF read", "#PF write", "#PF exec", "#GP", "#DE", "#UD", "#BP",
                                      "#DB", "#XM/#MF", "fast fail", "assertion", "other" };

u8 lk_native_kind(const LkEvent& e) {
    if (e.kind != LK_EV_EXCEPTION) return LKK_NONE;
    switch (e.code) {
        case EXCEPTION_ACCESS_VIOLATION:
            if (e.info[1] == ~0ull) return LKK_GP;
            return e.info[0] == 1 ? LKK_PF_WRITE : e.info[0] == 8 ? LKK_PF_EXEC : LKK_PF_READ;
        case EXCEPTION_PRIV_INSTRUCTION: return LKK_GP;
        case EXCEPTION_INT_DIVIDE_BY_ZERO: case EXCEPTION_INT_OVERFLOW: return LKK_DE;
        case EXCEPTION_ILLEGAL_INSTRUCTION: return LKK_UD;
        case EXCEPTION_BREAKPOINT: return LKK_BP;
        case LK_STATUS_SINGLE_STEP: return LKK_NONE;        // the program's own TF: the instruction completed
        case LK_STATUS_FASTFAIL: return LKK_FASTFAIL;
        case LK_STATUS_ASSERTION: return LKK_ASSERT;
        case 0xC00002B4: case 0xC00002B5:                   // STATUS_FLOAT_MULTIPLE_FAULTS / TRAPS
        case 0xC000008D: case 0xC000008E: case 0xC000008F: case 0xC0000090: case 0xC0000091: case 0xC0000093:
            return LKK_FP;
    }
    return LKK_OTHER;
}

u8 lk_emu_kind(const EmuException& x) {
    switch (x.vector) {
        case EMU_EXC_PF: return x.access == EMU_ACC_WRITE || x.access == EMU_ACC_RMW ? LKK_PF_WRITE
                              : x.access == EMU_ACC_EXEC ? LKK_PF_EXEC : LKK_PF_READ;
        case EMU_EXC_GP: return LKK_GP;
        case EMU_EXC_DE: return LKK_DE;
        case EMU_EXC_UD: return LKK_UD;
        case EMU_EXC_BP: return LKK_BP;
        case EMU_EXC_DB: return LKK_DB;
        case EMU_EXC_XM: case EMU_EXC_MF: return LKK_FP;
        case 0x29: return LKK_FASTFAIL;
        case 0x2C: return LKK_ASSERT;
    }
    return LKK_OTHER;
}

// Host exceptions that come from memory state the cache doesn't mirror (guard pages, stack limits, paging errors):
// the step is a sync point.
bool lk_unmirrored(const LkEvent& e) {
    return e.kind == LK_EV_EXCEPTION &&
           (e.code == LK_STATUS_GUARD_PAGE || e.code == LK_STATUS_STACK_OVERFLOW || e.code == LK_STATUS_IN_PAGE_ERROR);
}

// ---- run state ----

struct LkRange {
    u64 va;
    u32 size;
    u8 pre_len;
    u8 pre[32];             // the bytes before the instruction (for the report)
};

struct LkHist {
    u64 step, rip;
    u8 bytes[16];
    u8 len;
};

enum LkSync : u8 { LKS_NONE, LKS_SYSCALL, LKS_CPUID, LKS_XGETBV, LKS_MACHINE };

struct LkRun {
    const LkOpts* o;
    LkReport* r;
    LkNative* n;
    Emu emu;
    bool emu_ok;
    HashMap pages;          // page number -> LK_PG_* for every page mapped in the emulator
    LkRange ranges[LK_MAX_RANGES];
    u32 range_count;
    bool recording;         // the write hook records ranges
    u16 mn_syscall, mn_int, mn_cpuid, mn_xgetbv, mn_machine[5];
    LkHist hist[LK_HISTORY];
    u32 hist_count;
    u32 max_reports;
    u64 lock_slots;         // the TEB's lock-owner slots (host artifact, see lk_lock_slots)
    u64 ign_va;             // memory bytes not compared this step (vendor-specific contents)
    u32 ign_len;
    u32 xsave_size;         // XSAVE standard area size from the host CPUID model's leaf 0xD (at least 512)
    u16 mn_fxsave, mn_fxsave64, mn_xsave[6];
};

u32 lk_mn_index(u16 mn) { return mn < LK_MNEMONICS ? mn : 0; }

// ---- host artifacts ----
//
// TEB+0x1850 points to 8 qword slots where ntdll records the locks the thread owns (`mov [slot], lock` in the SRW
// lock paths, read back with `cmp [slot], lock` and `cmp byte [slot+7], 0`). The kernel sets and clears bit 63 of an
// occupied slot on its own: ReadProcessMemory between steps mostly returns lock | 1 << 63 while the program's load at
// the next step gets lock, but sometimes the program sees the bit too (measured on build 26300, sort.exe). An access
// to the slots is a machine result like a clock read: a sync point.
constexpr u64 LK_TEB_LOCK_SLOTS = 0x1850;

bool lk_lock_slots(const LkRun* k, u64 va, u32 size) {
    return k->lock_slots && va < k->lock_slots + 64 && va + (size ? size : 1) > k->lock_slots;
}

void lk_slots_update(LkRun* k, u64 teb) {
    u64 p = 0;
    if (teb && lk_native_read(k->n, teb + LK_TEB_LOCK_SLOTS, &p, 8) == 8) k->lock_slots = p;
}

// ---- emulator memory as a cache of the host process ----

u8 lk_prot(u32 p) {
    switch (p & 0xFF) {
        case PAGE_READONLY: return EMU_PROT_R;
        case PAGE_READWRITE: case PAGE_WRITECOPY: return EMU_PROT_RW;
        case PAGE_EXECUTE: case PAGE_EXECUTE_READ: return EMU_PROT_RX;    // x64 pages are always readable
        case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY: return EMU_PROT_RWX;
    }
    return EMU_PROT_NONE;
}

// Pokes `size` host bytes at va into the emulator when they differ (a poke on a page with decoded code drops its
// blocks, so unchanged code is never re-decoded).
void lk_sync_bytes(LkRun* k, u64 va, const u8* host, u64 size) {
    u8 cur[EMU_PAGE];
    while (size) {
        const u64 piece = size < EMU_PAGE ? size : EMU_PAGE;
        const u64 got = emu_mem_peek(&k->emu.mem, va, cur, piece);
        if (got != piece || memcmp(cur, host, piece)) emu_mem_poke(&k->emu.mem, va, host, piece);
        va += piece;
        host += piece;
        size -= piece;
    }
}

// (Re)loads the page at `page` from the host: protection always, contents when `fetch` or when it is new. False when
// the host page isn't committed (the emulator page is dropped then).
bool lk_page_load(LkRun* k, u64 page, bool fetch) {
    EmuMem* m = &k->emu.mem;
    u32 st = 0;
    const bool have = hm_get(&k->pages, page >> 12, &st);
    LkRegion rg;
    if (!lk_native_query(k->n, page, &rg) || rg.state != MEM_COMMIT) {
        if (have) {
            emu_mem_release(m, page);
            hm_remove(&k->pages, page >> 12);
        }
        return false;
    }
    const u8 prot = lk_prot(rg.protect);
    const bool guard = (rg.protect & PAGE_GUARD) != 0;
    if (!have) {
        if (emu_mem_map(m, page, EMU_PAGE, prot) != EMU_MEM_OK) return false;
        ++k->r->mem_pages;
        fetch = true;
    } else {
        EmuMemInfo mi;
        if (emu_mem_query(m, page, &mi) && mi.prot != prot) emu_mem_protect(m, page, EMU_PAGE, prot, nullptr);
    }
    if (fetch && !guard) {      // a guard page is never read: the read could consume the guard
        u8 buf[EMU_PAGE];
        const u64 got = lk_native_read(k->n, page, buf, EMU_PAGE);
        if (got) lk_sync_bytes(k, page, buf, got);
    }
    hm_put(&k->pages, page >> 12, guard ? LK_PG_GUARD : 0);
    return true;
}

// Brings [va, va + size) of the emulator up to date with the host (pages mapped on first use).
void lk_refresh(LkRun* k, u64 va, u64 size) {
    if (!size || va >= EMU_VA_LIMIT) return;
    if (size > EMU_VA_LIMIT - va) size = EMU_VA_LIMIT - va;
    u8 buf[EMU_PAGE];
    for (u64 at = va; at < va + size;) {
        const u64 page = emu_page_down(at);
        const u64 piece = (page + EMU_PAGE < va + size ? page + EMU_PAGE : va + size) - at;
        u32 st = 0;
        if (!hm_get(&k->pages, page >> 12, &st) || (st & LK_PG_GUARD)) {
            lk_page_load(k, page, true);        // new page (whole page fetched), or still waiting for its guard to go
        } else {
            const u64 got = lk_native_read(k->n, at, buf, piece);
            if (got) lk_sync_bytes(k, at, buf, got);
        }
        at += piece;
    }
}

// Effective address of a memory operand from the registers.
u64 lk_ea(const EmuCpu& c, const EmuMemOpInfo& m) {
    u64 a = (u64)m.disp;
    if (m.base != EMU_NOREG) a += c.gpr[m.base];
    if (m.index != EMU_NOREG) a += c.gpr[m.index] * m.scale;
    if (m.addr32) a = (u32)a;
    if (m.seg == EMU_FS) a += c.fs_base;
    else if (m.seg == EMU_GS) a += c.gs_base;
    return a;
}

// The bytes operand `m` may touch: hidden operands (push / pop slots, string elements) one element on either side,
// since Zydis names the slot by the register before the instruction moves it.
void lk_op_range(const LkRun* k, const EmuCpu& c, const EmuMemOpInfo& m, u64* va, u32* size) {
    const u32 sz = m.size == 255 ? k->xsave_size : m.size ? m.size : 1; // fxsave / xsave areas: size saturated at 255
    u64 a = lk_ea(c, m);
    u32 n = sz;
    if (m.hidden) {
        a -= sz;
        n = 2 * sz;
    }
    *va = a;
    *size = n;
}

void lk_add_range(LkRun* k, u64 va, u32 size) {
    if (!size) return;
    if (size > LK_RANGE_MAX) size = LK_RANGE_MAX;
    for (u32 i = 0; i < k->range_count; ++i) {
        LkRange& r = k->ranges[i];
        if (va >= r.va && va + size <= r.va + r.size) return;       // already covered
    }
    if (k->range_count >= LK_MAX_RANGES) return;
    LkRange& r = k->ranges[k->range_count++];
    r.va = va;
    r.size = size;
    r.pre_len = (u8)emu_mem_peek(&k->emu.mem, va, r.pre, size < sizeof(r.pre) ? size : sizeof(r.pre));
}

// Memory hook: called before every emulator write (the old bytes are still there).
void lk_on_write(void* user, u64 va, u32 size, u8 access, const void*) {
    LkRun* k = (LkRun*)user;
    if (k->recording && (access & EMU_ACC_WRITE)) lk_add_range(k, va, size);
}

// ---- host CPUID model: the emulator gates instructions as the host reports them (KUSER_SHARED_DATA of the real
// process enables the host's extended state whatever cpuid says), cpuid / xgetbv answers come from the emulator's
// default model unless host_cpuid ----

// ---- report helpers ----

struct LkDiff {
    char* buf;
    u32 cap, len;
    u32 count;
};

__attribute__((format(printf, 2, 3))) void lk_diff(LkDiff* d, const char* fmt, ...) {
    ++d->count;
    if (!d->buf || d->len + 2 >= d->cap) return;
    va_list ap;
    va_start(ap, fmt);
    const int w = vsnprintf(d->buf + d->len, d->cap - d->len - 1, fmt, ap);
    va_end(ap);
    if (w > 0) d->len += (u32)w < d->cap - d->len - 1 ? (u32)w : d->cap - d->len - 2;
    d->buf[d->len++] = '\n';
    d->buf[d->len] = 0;
}

void lk_hex(char* out, u32 cap, const u8* p, u32 n) {
    u32 at = 0;
    if (cap) out[0] = 0;
    for (u32 i = 0; i < n && at + 3 < cap; ++i) at += (u32)snprintf(out + at, cap - at, "%02x", p[i]);
}

void lk_vec_str(char* out, u32 cap, const u8* p, u32 n) {
    u32 at = 0;
    if (cap) out[0] = 0;
    for (u32 i = n; i-- > 0 && at + 3 < cap;) at += (u32)snprintf(out + at, cap - at, "%02x", p[i]);
}

void lk_disasm(const u8* code, u32 len, u64 va, char* buf, u32 cap) {
    if (!len) {
        snprintf(buf, cap, "(unreadable)");
        return;
    }
    x86_format(ARCH_X64, code, len, va, buf, cap, nullptr, nullptr);
}

// Field-by-field comparison of the host and emulator states after the step. Returns the number of differences.
u32 lk_compare(LkRun* k, const EmuCpu& pre, const EmuCpu& nat, const EmuCpu& emu, u64 undef, LkDiff* d) {
    const u32 before = d->count;
    for (u32 i = 0; i < 16; ++i)
        if (nat.gpr[i] != emu.gpr[i])
            lk_diff(d, "%s: pre %llx host %llx emu %llx", LK_GPR[i], (unsigned long long)pre.gpr[i],
                    (unsigned long long)nat.gpr[i], (unsigned long long)emu.gpr[i]);
    if (nat.rip != emu.rip)
        lk_diff(d, "rip: pre %llx host %llx emu %llx", (unsigned long long)pre.rip, (unsigned long long)nat.rip,
                (unsigned long long)emu.rip);
    const u64 fm = LK_FLAGS & ~undef;
    if ((nat.rflags ^ emu.rflags) & fm)
        lk_diff(d, "rflags: pre %llx host %llx emu %llx (compared %llx)", (unsigned long long)(pre.rflags & LK_FLAGS),
                (unsigned long long)(nat.rflags & LK_FLAGS), (unsigned long long)(emu.rflags & LK_FLAGS),
                (unsigned long long)fm);
    const u64 xcr0 = emu_xcr0(&k->emu);
    const u32 vbytes = (xcr0 & EMU_XCR0_ZMM_HI256) ? 64 : (xcr0 & EMU_XCR0_AVX) ? 32 : 16;
    const u32 vcount = (xcr0 & EMU_XCR0_HI16_ZMM) ? 32 : 16;
    for (u32 i = 0; i < vcount; ++i) {
        EmuZmm pz, nz, ez;
        emu_vreg_get(&pre, i, &pz);
        emu_vreg_get(&nat, i, &nz);
        emu_vreg_get(&emu, i, &ez);
        const u32 n = i >= 16 ? 64 : vbytes;
        if (!memcmp(nz.b, ez.b, n)) continue;
        const bool hi_z = i >= 16 || (n > 32 && memcmp(nz.b + 32, ez.b + 32, 32) != 0);
        const bool hi_y = !hi_z && n > 16 && memcmp(nz.b + 16, ez.b + 16, 16) != 0;
        const u32 show = hi_z ? 64 : hi_y ? 32 : 16;
        char a[136], b[136], c[136];
        lk_vec_str(a, sizeof(a), pz.b, show);
        lk_vec_str(b, sizeof(b), nz.b, show);
        lk_vec_str(c, sizeof(c), ez.b, show);
        lk_diff(d, "%cmm%u: pre %s host %s emu %s", hi_z ? 'z' : hi_y ? 'y' : 'x', i, a, b, c);
    }
    if (xcr0 & EMU_XCR0_OPMASK)
        for (u32 i = 0; i < 8; ++i)
            if (nat.k[i] != emu.k[i])
                lk_diff(d, "k%u: pre %llx host %llx emu %llx", i, (unsigned long long)pre.k[i],
                        (unsigned long long)nat.k[i], (unsigned long long)emu.k[i]);
    if (nat.mxcsr != emu.mxcsr) lk_diff(d, "mxcsr: pre %x host %x emu %x", pre.mxcsr, nat.mxcsr, emu.mxcsr);
    if (nat.fcw != emu.fcw) lk_diff(d, "fcw: pre %x host %x emu %x", pre.fcw, nat.fcw, emu.fcw);
    if (nat.fsw != emu.fsw) lk_diff(d, "fsw: pre %x host %x emu %x", pre.fsw, nat.fsw, emu.fsw);
    if (nat.ftw != emu.ftw) lk_diff(d, "ftw: pre %x host %x emu %x", pre.ftw, nat.ftw, emu.ftw);
    for (u32 i = 0; i < 8; ++i)
        if (memcmp(nat.st[i], emu.st[i], 10)) {
            char a[24], b[24], c[24];
            lk_hex(a, sizeof(a), pre.st[i], 10);
            lk_hex(b, sizeof(b), nat.st[i], 10);
            lk_hex(c, sizeof(c), emu.st[i], 10);
            lk_diff(d, "st%u: pre %s host %s emu %s", i, a, b, c);
        }
    // memory the emulator wrote or the operands may write
    static u8 hb[LK_RANGE_MAX], eb[LK_RANGE_MAX];
    for (u32 i = 0; i < k->range_count; ++i) {
        const LkRange& r = k->ranges[i];
        const u64 hn = lk_native_read(k->n, r.va, hb, r.size);
        const u64 en = emu_mem_peek(&k->emu.mem, r.va, eb, r.size);
        const u64 n = hn < en ? hn : en;
        auto same = [&](u64 j) {
            return hb[j] == eb[j] || (r.va + j >= k->ign_va && r.va + j < k->ign_va + k->ign_len);
        };
        u64 j = 0;
        while (j < n && same(j)) ++j;
        if (j == n) continue;
        const u32 show = (u32)(n - j < 16 ? n - j : 16);
        char a[72], b[40], c[40];
        if (j < r.pre_len) lk_hex(a, sizeof(a), r.pre + j, (u32)(r.pre_len - j < show ? r.pre_len - j : show));
        else snprintf(a, sizeof(a), "?");
        lk_hex(b, sizeof(b), hb + j, show);
        lk_hex(c, sizeof(c), eb + j, show);
        lk_diff(d, "mem %llx (+%llu of %u): pre %s host %s emu %s", (unsigned long long)(r.va + j), (unsigned long long)j,
                r.size, a, b, c);
    }
    return d->count - before;
}

LkMismatch* lk_new_report(LkRun* k, u64 step, u64 rip, const u8* code, u32 len, u16 mn) {
    if (k->r->report_count >= k->max_reports) return nullptr;
    LkMismatch* m = &k->r->reports[k->r->report_count++];
    memset(m, 0, sizeof(*m));
    m->step = step;
    m->rip = rip;
    m->len = (u8)(len < sizeof(m->bytes) ? len : sizeof(m->bytes));
    memcpy(m->bytes, code, m->len);
    m->mnemonic = mn;
    lk_native_symbol(k->n, rip, m->where, sizeof(m->where));
    lk_disasm(code, len, rip, m->text, sizeof(m->text));
    return m;
}

void lk_mismatch_print(const LkMismatch& m) {
    char hex[40];
    lk_hex(hex, sizeof(hex), m.bytes, m.len);
    printf("  step %llu  %s  %s  [%s]\n", (unsigned long long)m.step, m.where, m.text, hex);
    const char* s = m.diff;
    while (*s) {
        const char* nl = strchr(s, '\n');
        const int len = nl ? (int)(nl - s) : (int)strlen(s);
        printf("      %.*s\n", len, s);
        s += len + (nl ? 1 : 0);
    }
}

void lk_history_note(LkRun* k, u64 step, u64 rip, const u8* code, u32 len) {
    LkHist& h = k->hist[k->hist_count++ % LK_HISTORY];
    h.step = step;
    h.rip = rip;
    h.len = (u8)(len < 16 ? len : 16);
    memcpy(h.bytes, code, h.len);
}

void lk_history_dump(LkRun* k) {
    char* out = k->r->free_history;
    const u32 cap = sizeof(k->r->free_history);
    u32 at = 0;
    const u32 n = k->hist_count < LK_HISTORY ? k->hist_count : LK_HISTORY;
    for (u32 i = 0; i < n && at + 8 < cap; ++i) {
        const LkHist& h = k->hist[(k->hist_count - n + i) % LK_HISTORY];
        char where[96], text[96];
        lk_native_symbol(k->n, h.rip, where, sizeof(where));
        lk_disasm(h.bytes, h.len, h.rip, text, sizeof(text));
        const int w = snprintf(out + at, cap - at, "step %llu  %s  %s\n", (unsigned long long)h.step, where, text);
        if (w <= 0) break;
        at += (u32)w < cap - at ? (u32)w : cap - at - 1;
    }
}

// ---- one step ----

// KUSER_SHARED_DATA's clocks (InterruptTime, SystemTime at 0x08..0x1F, TickCount at 0x320..0x32F) change under the
// program at any moment: a read of them is a machine result like rdtsc (measured: SystemTime moved between the
// refresh and the instruction).
bool lk_kuser_clock(u64 va, u32 size) {
    const u64 base = 0x7FFE0000;
    const u64 end = va + (size ? size : 1);
    return (va < base + 0x20 && end > base + 0x08) || (va < base + 0x330 && end > base + 0x320);
}
LkSync lk_sync_kind(const LkRun* k, const EmuInsnInfo& info, const u8* code) {
    const u16 mn = info.mnemonic;
    if (mn == k->mn_syscall) return LKS_SYSCALL;
    if (mn == k->mn_int && info.len >= 2 && code[info.len - 1] == 0x2E) return LKS_SYSCALL;
    if (mn == k->mn_cpuid) return LKS_CPUID;
    if (mn == k->mn_xgetbv) return LKS_XGETBV;
    for (u32 i = 0; i < ARRAY_COUNT(k->mn_machine); ++i)
        if (mn == k->mn_machine[i]) return LKS_MACHINE;
    return LKS_NONE;
}

// Runs the emulator for one step from `start` (memory already refreshed). An emulator page fault re-reads that page
// from the host (protection + bytes) and runs once more: the cache may be stale where the host changed protections.
u8 lk_emu_step(LkRun* k, const EmuCpu& start, const EmuInsnInfo& info, bool* retried) {
    for (u32 attempt = 0;; ++attempt) {
        k->emu.cpu = start;
        k->range_count = 0;
        for (u32 i = 0; i < info.mem_count; ++i) {      // operand write ranges are compared even if not written
            if (!(info.mem[i].access & EMU_ACC_WRITE)) continue;
            u64 va;
            u32 size;
            lk_op_range(k, start, info.mem[i], &va, &size);
            lk_add_range(k, va, size);
        }
        k->recording = true;
        const u8 why = emu_step(&k->emu);
        k->recording = false;
        if (why != EMU_STOP_EXCEPTION || attempt || k->emu.stop.exc.vector != EMU_EXC_PF) return why;
        lk_page_load(k, emu_page_down(k->emu.stop.exc.va), true);
        *retried = true;
    }
}

}  // namespace

LkReport* lk_run(const LkOpts* o) {
    LkReport* r = (LkReport*)calloc(1, sizeof(LkReport));
    if (!r) return nullptr;
    LkRun* k = (LkRun*)calloc(1, sizeof(LkRun));
    if (!k) {
        r->error = true;
        snprintf(r->error_msg, sizeof(r->error_msg), "out of memory");
        return r;
    }
    k->o = o;
    k->r = r;
    k->max_reports = o->max_reports < LK_MAX_REPORTS ? o->max_reports : LK_MAX_REPORTS;
    const double t0 = (double)GetTickCount64();

    // the executable: a path, or a fixture name
    char path[1024];
    snprintf(path, sizeof(path), "%s", o->exe ? o->exe : "");
    if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) fixture_path(o->exe ? o->exe : "", path, sizeof(path));
    wchar_t wexe[1024], wargs[2048];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wexe, ARRAY_COUNT(wexe));
    wargs[0] = 0;
    if (o->args) MultiByteToWideChar(CP_UTF8, 0, o->args, -1, wargs, ARRAY_COUNT(wargs));

    EmuConfig cfg = {};
    cfg.mem_limit = 4 * GiB;
    k->emu_ok = emu_init(&k->emu, &cfg);
    LkNativeOpts no = {};
    no.exe = wexe;
    no.args = o->args && o->args[0] ? wargs : nullptr;
    no.pin = o->pin;
    if (k->emu_ok) k->n = lk_native_start(&no, r->error_msg, sizeof(r->error_msg));
    else snprintf(r->error_msg, sizeof(r->error_msg), "emu_init failed");
    if (!k->n) {
        r->error = true;
        if (k->emu_ok) emu_free(&k->emu);
        free(k);
        return r;
    }
    emu_hook_mem(&k->emu, 0, EMU_VA_LIMIT, EMU_ACC_WRITE, lk_on_write, k);
    k->emu.cpuid = emu_test_host_model();
    EmuXsaveLayout xsl;
    emu_xsave_layout(k->emu.cpuid, &xsl);
    k->xsave_size = xsl.std_size > 512 ? xsl.std_size : 512;
    k->mn_syscall = emu_mnemonic_find("syscall");
    k->mn_int = emu_mnemonic_find("int");
    k->mn_cpuid = emu_mnemonic_find("cpuid");
    k->mn_xgetbv = emu_mnemonic_find("xgetbv");
    k->mn_fxsave = emu_mnemonic_find("fxsave");
    k->mn_fxsave64 = emu_mnemonic_find("fxsave64");
    const char* const xsaves[] = { "xsave", "xsave64", "xsaveopt", "xsaveopt64", "xsavec", "xsavec64" };
    for (u32 i = 0; i < ARRAY_COUNT(xsaves); ++i) k->mn_xsave[i] = emu_mnemonic_find(xsaves[i]);
    const char* const machine[] = { "rdtsc", "rdtscp", "rdrand", "rdseed", "rdpid" };
    for (u32 i = 0; i < ARRAY_COUNT(machine); ++i) k->mn_machine[i] = emu_mnemonic_find(machine[i]);

    LkNative* n = k->n;
    if (o->start != LK_FROM_INITBP) {
        const u64 va = o->start == LK_FROM_ENTRY ? lk_native_entry(n)
                     : o->start == LK_FROM_ENTRY_REL ? lk_native_entry(n) + o->start_va : o->start_va;
        const LkEvent e = lk_native_run_to(n, va);
        if (e.kind != LK_EV_BREAKPOINT) {
            r->error = e.kind != LK_EV_EXIT;
            r->exited = e.kind == LK_EV_EXIT;
            r->exit_code = e.exit_code;
            snprintf(r->error_msg, sizeof(r->error_msg), "start address %llx not reached (event %u) %s",
                     (unsigned long long)va, e.kind, lk_native_error(n));
        }
    }

    EmuCpu pre = {}, nat = {}, emu_regs = {};
    bool have_pre = !r->error && !r->exited && lk_native_get(n, &pre);
    if (!have_pre && !r->error && !r->exited) {
        r->error = true;
        snprintf(r->error_msg, sizeof(r->error_msg), "no registers: %s", lk_native_error(n));
    }
    bool dispatch = false;          // the last event was an exception: the next step passes it to the program
    bool emu_in_sync = false;       // free_run: emu_regs holds the emulator's own state
    bool first_divergence = true;
    static char diffbuf[1024];
    while (have_pre) {
        if (o->max_steps && r->steps >= o->max_steps) {
            r->limited = true;
            break;
        }
        if (o->max_ms && (double)GetTickCount64() - t0 >= o->max_ms) {
            r->limited = true;
            break;
        }
        u8 code[16] = {};
        const u32 got = (u32)lk_native_read(n, pre.rip, code, sizeof(code));
        EmuInsnInfo info;
        const bool decoded = got && emu_insn_info(code, got, pre.rip, &info);
        if (!decoded) memset(&info, 0, sizeof(info));
        const u32 len = decoded ? info.len : got;
        const u32 mi = lk_mn_index(info.mnemonic);
        const u64 step = r->steps;

        // sync points: the host step only, the emulator takes its results
        LkSync sync = decoded ? lk_sync_kind(k, info, code) : LKS_NONE;
        if (!k->lock_slots) lk_slots_update(k, pre.gs_base);
        for (u32 i = 0; i < info.mem_count && sync == LKS_NONE; ++i) {
            const u64 ea = lk_ea(pre, info.mem[i]);
            if (((info.mem[i].access & EMU_ACC_READ) && lk_kuser_clock(ea, info.mem[i].size)) ||
                lk_lock_slots(k, ea, info.mem[i].size))
                sync = LKS_MACHINE;
        }
        if (dispatch || sync != LKS_NONE) {
            const u32 leaf = (u32)pre.gpr[EMU_RAX], sub = (u32)pre.gpr[EMU_RCX];
            const LkEvent e = lk_native_step(n);
            ++r->steps;
            if (e.kind == LK_EV_EXIT || e.kind == LK_EV_ERROR) {
                r->exited = e.kind == LK_EV_EXIT;
                r->exit_code = e.exit_code;
                break;
            }
            ++r->synced;
            if (!dispatch) ++r->tally[mi].synced;
            dispatch = e.kind == LK_EV_EXCEPTION;
            if (dispatch && o->verbose) {
                char where[96];
                lk_native_symbol(n, e.address, where, sizeof(where));
                printf("  step %llu  %s  host exception 0x%08x on a sync step\n", (unsigned long long)step, where, e.code);
            }
            if (!lk_native_get(n, &pre)) break;
            if (!dispatch && e.kind == LK_EV_STEP && !o->host_cpuid &&
                (sync == LKS_CPUID || (sync == LKS_XGETBV && sub == 0))) {
                // the program sees the emulator's CPU model: it takes the code paths that model supports
                const u64 xcr0 = emu_xcr0_of(emu_cpuid_default());
                u32 out[4] = { (u32)xcr0, 0, 0, (u32)(xcr0 >> 32) };
                if (sync == LKS_CPUID) emu_cpuid_query(emu_cpuid_default(), leaf, sub, out);
                pre.gpr[EMU_RAX] = out[0];
                pre.gpr[EMU_RDX] = out[3];
                if (sync == LKS_CPUID) {
                    pre.gpr[EMU_RBX] = out[1];
                    pre.gpr[EMU_RCX] = out[2];
                }
                if (!lk_native_set(n, &pre) || !lk_native_get(n, &pre)) break;
            }
            lk_slots_update(k, pre.gs_base);
            emu_in_sync = false;
            continue;
        }

        // a compared step: the emulator from the host's pre-state (free_run: its own registers)
        EmuCpu start = o->free_run && emu_in_sync ? emu_regs : pre;
        // TF / RF are the tracer's; bit 1 reads back clear from some CONTEXTs (after a landing / NtContinue) although
        // the CPU always has it set
        start.rflags = (start.rflags & ~(EMU_TF | (1ull << 16))) | EMU_FLAGS_FIXED;
        // x87 FIP / FDP / FOP: the CONTEXT holds the kernel's CS / DS in the selector halves; the hardware value (AMD)
        // is 0 without a pending x87 exception, and the emulator never updates them
        start.fip = start.fdp = 0;
        start.fop = 0;
        start.fs_base = pre.fs_base;
        start.gs_base = pre.gs_base;
        lk_refresh(k, pre.rip, len ? len : 1);
        for (u32 i = 0; i < info.mem_count; ++i) {
            const EmuMemOpInfo& m = info.mem[i];
            if (!m.access) continue;
            u64 va;
            u32 size;
            lk_op_range(k, start, m, &va, &size);
            lk_refresh(k, va, size);
        }
        // what the read operands held before the step (for the report)
        struct { u64 va; u32 n; u8 b[16]; } seen[4];
        u32 seen_count = 0;
        for (u32 i = 0; i < info.mem_count; ++i) {
            const EmuMemOpInfo& m = info.mem[i];
            if (!(m.access & EMU_ACC_READ) || m.hidden) continue;
            const u64 va = lk_ea(start, m);
            const u32 sz = m.size && m.size <= 16 ? m.size : 16;
            seen[seen_count].va = va;
            seen[seen_count].n = (u32)emu_mem_peek(&k->emu.mem, va, seen[seen_count].b, sz);
            ++seen_count;
        }
        // fxsave / xsave MXCSR_MASK (bytes 28..31) is the vendor's: AMD Zen 0x2FFFF (MM), Intel and the emulator 0xFFFF
        k->ign_va = k->ign_len = 0;
        bool is_save = info.mnemonic == k->mn_fxsave || info.mnemonic == k->mn_fxsave64;
        for (u32 i = 0; i < ARRAY_COUNT(k->mn_xsave) && !is_save; ++i) is_save = info.mnemonic == k->mn_xsave[i];
        if (is_save && info.mem_count) {
            k->ign_va = lk_ea(start, info.mem[0]) + 28;
            k->ign_len = 4;
        }
        bool retried = false;
        u8 why = lk_emu_step(k, start, info, &retried);
        if (o->tamper && why == EMU_STOP_INSN_LIMIT) o->tamper(&k->emu, step, code, o->tamper_user);

        // other threads must not write memory between the refresh and the instruction
        bool shared = false;
        for (u32 i = 0; i < info.mem_count; ++i) shared |= info.mem[i].access && info.mem[i].base != EMU_RSP;
        const LkEvent e = shared && lk_native_threads(n) ? lk_native_step_alone(n) : lk_native_step(n);
        ++r->steps;
        if (e.kind == LK_EV_EXIT || e.kind == LK_EV_ERROR) {
            r->exited = e.kind == LK_EV_EXIT;
            r->exit_code = e.exit_code;
            break;
        }
        dispatch = e.kind == LK_EV_EXCEPTION;
        if (!lk_native_get(n, &nat)) break;
        if (nat.fip != pre.fip || nat.fdp != pre.fdp || nat.fop != pre.fop) ++r->fpu_ptr_changes;

        if (why == EMU_STOP_UNIMPLEMENTED) {
            ++r->unimplemented;
            ++r->tally[mi].unimplemented;
            if (o->verbose) {
                char where[96];
                lk_native_symbol(n, pre.rip, where, sizeof(where));
                printf("  step %llu  %s  unimplemented: %s\n", (unsigned long long)step, where, k->emu.stop.msg);
            }
            pre = nat;
            emu_in_sync = false;
            continue;
        }
        if (lk_unmirrored(e)) {
            ++r->synced;
            ++r->tally[mi].synced;
            pre = nat;
            emu_in_sync = false;
            continue;
        }

        u8 nk = lk_native_kind(e);
        u8 ek = why == EMU_STOP_EXCEPTION ? lk_emu_kind(k->emu.stop.exc) : LKK_NONE;
        // the host faulted where the emulator ran on: the cached protection may be stale; re-read it, put back what
        // the emulator wrote (the host wrote nothing) and run again
        if (nk >= LKK_PF_READ && nk <= LKK_PF_EXEC && ek == LKK_NONE && why == EMU_STOP_INSN_LIMIT) {
            static u8 hb[LK_RANGE_MAX];
            for (u32 i = 0; i < k->range_count; ++i) {
                const u64 hn = lk_native_read(k->n, k->ranges[i].va, hb, k->ranges[i].size);
                if (hn) emu_mem_poke(&k->emu.mem, k->ranges[i].va, hb, hn);
            }
            lk_page_load(k, emu_page_down(e.info[1]), false);
            why = lk_emu_step(k, start, info, &retried);
            retried = true;
            ek = why == EMU_STOP_EXCEPTION ? lk_emu_kind(k->emu.stop.exc) : LKK_NONE;
        }

        ++r->compared;
        if (e.kind == LK_EV_EXCEPTION && nk != LKK_NONE) ++r->exceptions;
        LkDiff d = { diffbuf, sizeof(diffbuf), 0, 0 };
        diffbuf[0] = 0;
        if (why != EMU_STOP_INSN_LIMIT && why != EMU_STOP_EXCEPTION) {
            lk_diff(&d, "emulator stopped: %s (%s)", emu_stop_name(why), k->emu.stop.msg);
        } else if (nk != ek) {
            lk_diff(&d, "outcome: host %s (code %x addr %llx info %llx %llx) emu %s (%s)", LK_KIND_NAMES[nk], e.code,
                    (unsigned long long)e.address, (unsigned long long)e.info[0], (unsigned long long)e.info[1],
                    LK_KIND_NAMES[ek], ek ? k->emu.stop.msg : "ran");
        } else {
            if (nk >= LKK_PF_READ && nk <= LKK_PF_EXEC && e.info[1] != k->emu.stop.exc.va)
                lk_diff(&d, "fault address: host %llx emu %llx", (unsigned long long)e.info[1],
                        (unsigned long long)k->emu.stop.exc.va);
            if (nk != LKK_NONE && e.address != k->emu.stop.exc.rip)
                lk_diff(&d, "exception address: host %llx emu %llx", (unsigned long long)e.address,
                        (unsigned long long)k->emu.stop.exc.rip);
            lk_compare(k, pre, nat, k->emu.cpu, info.flags_undefined, &d);
        }
        if (d.count)
            for (u32 i = 0; i < seen_count; ++i) {
                u8 now[16];
                const u32 hn = (u32)lk_native_read(k->n, seen[i].va, now, seen[i].n);
                char a[40], b[40];
                lk_hex(a, sizeof(a), seen[i].b, seen[i].n);
                lk_hex(b, sizeof(b), now, hn);
                lk_diff(&d, "read %llx: before %s host after %s", (unsigned long long)seen[i].va, a, b);
            }

        if (!d.count) {
            ++r->matched;
            ++r->tally[mi].matched;
            r->retries += retried;
            if ((nat.rflags ^ k->emu.cpu.rflags) & info.flags_undefined & LK_FLAGS) {
                ++r->undef_flag_diffs;
                ++r->tally[mi].undef_flags;
            }
            if (o->free_run) {
                // undefined flags are not part of the carried state: they take the host's values (the emulator's own
                // choice, e.g. AF = 0 after a shift where Zen keeps it, would otherwise show up at the next compare)
                emu_regs = k->emu.cpu;
                const u64 keep = info.flags_undefined & LK_FLAGS;
                emu_regs.rflags = (emu_regs.rflags & ~keep) | (nat.rflags & keep);
                emu_in_sync = !dispatch;
                lk_history_note(k, step, pre.rip, code, len);
            }
        } else {
            ++r->mismatched;
            ++r->tally[mi].mismatched;
            if (o->free_run && first_divergence) {
                first_divergence = false;
                lk_history_dump(k);
            }
            LkMismatch* m = lk_new_report(k, step, pre.rip, code, len, info.mnemonic);
            if (m) snprintf(m->diff, sizeof(m->diff), "%s", diffbuf);
            if (o->verbose) {
                LkMismatch tmp;
                memset(&tmp, 0, sizeof(tmp));
                tmp.step = step;
                tmp.len = (u8)(len < 16 ? len : 16);
                memcpy(tmp.bytes, code, tmp.len);
                lk_native_symbol(n, pre.rip, tmp.where, sizeof(tmp.where));
                lk_disasm(code, len, pre.rip, tmp.text, sizeof(tmp.text));
                snprintf(tmp.diff, sizeof(tmp.diff), "%s", diffbuf);
                lk_mismatch_print(tmp);
            }
            emu_in_sync = false;
        }
        pre = nat;
    }
    if (!r->exited && !r->limited && !r->error) {
        r->error = true;
        snprintf(r->error_msg, sizeof(r->error_msg), "tracer: %s", lk_native_error(n));
    }
    r->ms = (double)GetTickCount64() - t0;
    lk_native_close(n);
    emu_free(&k->emu);
    hm_free(&k->pages);
    free(k);
    return r;
}

void lk_report_free(LkReport* r) {
    free(r);
}

double lk_accuracy(const LkReport* r) {
    const u64 all = r->matched + r->mismatched + r->unimplemented;
    return all ? (double)r->matched / (double)all : 1.0;
}

void lk_report_print(const LkReport* r, u32 top) {
    printf("emu-lockstep: %llu steps in %.1f s (%.0f steps/s), compared %llu: matched %llu, mismatched %llu, "
           "unimplemented %llu; synced %llu, exceptions %llu, retries %llu, %llu pages; accuracy %.4f%%\n",
           (unsigned long long)r->steps, r->ms / 1000.0, r->ms > 0 ? r->steps * 1000.0 / r->ms : 0.0,
           (unsigned long long)r->compared, (unsigned long long)r->matched, (unsigned long long)r->mismatched,
           (unsigned long long)r->unimplemented, (unsigned long long)r->synced, (unsigned long long)r->exceptions,
           (unsigned long long)r->retries, (unsigned long long)r->mem_pages, lk_accuracy(r) * 100.0);
    if (r->exited) printf("  process exited, code %u\n", r->exit_code);
    else if (r->limited) printf("  stopped at the step / time budget\n");
    if (r->error) printf("  error: %s\n", r->error_msg);
    if (r->undef_flag_diffs) printf("  undefined flags differ from the host's in %llu matched steps (not compared)\n",
                                    (unsigned long long)r->undef_flag_diffs);
    if (r->fpu_ptr_changes) printf("  host x87 FIP / FDP / FOP changed in %llu steps (not compared)\n",
                                   (unsigned long long)r->fpu_ptr_changes);
    // top mnemonics by mismatches, unimplemented, matched
    for (u32 pass = 0; pass < 4; ++pass) {
        bool used[LK_MNEMONICS] = {};
        bool header = false;
        for (u32 t = 0; t < top; ++t) {
            u32 best = 0, best_v = 0;
            for (u32 i = 0; i < LK_MNEMONICS; ++i) {
                const LkTally& c = r->tally[i];
                const u32 v = pass == 0   ? c.mismatched
                              : pass == 1 ? c.unimplemented
                              : pass == 2 ? c.undef_flags
                                          : c.matched;
                if (!used[i] && v > best_v) {
                    best_v = v;
                    best = i;
                }
            }
            if (!best_v) break;
            used[best] = true;
            static const char* const titles[] = { "mismatched", "unimplemented", "undefined flags unlike the host",
                                                  "most matched" };
            if (!header) printf("  %s:", titles[pass]);
            header = true;
            printf(" %s %u", best ? emu_mnemonic_name((u16)best) : "(undecodable)", best_v);
        }
        if (header) printf("\n");
    }
    if (r->free_history[0]) printf("  before the first divergence:\n%s", r->free_history);
    for (u32 i = 0; i < r->report_count; ++i) lk_mismatch_print(r->reports[i]);
}

int run_emu_lockstep(int argc, char** argv) {
    LkOpts o = {};
    o.max_reports = 10;
    o.pin = true;
    static char args[4096];
    u32 alen = 0;
    args[0] = 0;
    for (int i = 0; i < argc; ++i) {
        const char* a = argv[i];
        if (!strcmp(a, "--count") && i + 1 < argc) o.max_steps = strtoull(argv[++i], nullptr, 10);
        else if (!strcmp(a, "--ms") && i + 1 < argc) o.max_ms = (u32)strtoul(argv[++i], nullptr, 10);
        else if (!strcmp(a, "--reports") && i + 1 < argc) o.max_reports = (u32)strtoul(argv[++i], nullptr, 10);
        else if (!strcmp(a, "--free")) o.free_run = true;
        else if (!strcmp(a, "--host-cpuid")) o.host_cpuid = true;
        else if (!strcmp(a, "-v")) o.verbose = g_verbose = true;
        else if (!strcmp(a, "--from") && i + 1 < argc) {
            const char* f = argv[++i];
            if (!strcmp(f, "initbp")) o.start = LK_FROM_INITBP;
            else if (!strcmp(f, "entry")) o.start = LK_FROM_ENTRY;
            else {
                o.start = LK_FROM_VA;
                o.start_va = strtoull(f, nullptr, 16);
            }
        } else if (!o.exe) {
            o.exe = a;
        } else {
            const bool quote = strchr(a, ' ') != nullptr;
            const int w = snprintf(args + alen, sizeof(args) - alen, "%s%s%s%s", alen ? " " : "", quote ? "\"" : "", a,
                                   quote ? "\"" : "");
            if (w > 0 && alen + (u32)w < sizeof(args)) alen += (u32)w;
        }
    }
    if (!o.exe) {
        printf("usage: --emu-lockstep <exe|fixture> [args...] [--count N] [--ms N] [--from initbp|entry|<hexva>] "
               "[--free] [--host-cpuid] [--reports N] [-v]\n");
        return 2;
    }
    o.args = alen ? args : nullptr;
    LkReport* r = lk_run(&o);
    if (!r) return 2;
    lk_report_print(r, 12);
    const int rc = r->error ? 2 : r->mismatched ? 1 : 0;
    lk_report_free(r);
    return rc;
}