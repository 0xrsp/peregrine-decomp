// Function mode: image mapping, import stubs, calling one function (func.h).
#include "emu/func.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u64 STUB_SIZE = 16;
constexpr u64 STACK_SIZE = 1 * MiB;
constexpr u64 LOW = 0x10000;            // keep the null page region free
constexpr u64 GRAN = 0x10000;           // allocation granularity

bool fail(char* err, u32 cap, const char* msg) {
    if (cap) snprintf(err, cap, "%s", msg);
    return false;
}

u64 alloc_region(Emu* e, u64 size, u8 prot) {
    u64 va;
    size = emu_page_up(size);
    if (!emu_mem_find_free(&e->mem, LOW, EMU_VA_LIMIT, size, GRAN, false, &va)) return 0;
    return emu_mem_map(&e->mem, va, size, prot) == EMU_MEM_OK ? va : 0;
}

u8 seg_prot(u32 flags) {
    u8 p = 0;
    if (flags & (SEG_READ | SEG_IDATA | SEG_UDATA)) p |= EMU_PROT_R;
    if (flags & SEG_WRITE) p |= EMU_PROT_W;
    if (flags & (SEG_EXEC | SEG_CODE)) p |= EMU_PROT_X | EMU_PROT_R;
    return p ? p : EMU_PROT_R;
}

EmuImport* find_stub(EmuFunc* f, u64 va) {
    if (va >= f->stub_base && va < f->stub_base + (u64)f->image_imports * STUB_SIZE) {
        if ((va - f->stub_base) % STUB_SIZE) return nullptr;
        return &f->imports.data[(va - f->stub_base) / STUB_SIZE];
    }
    for (u32 i = f->image_imports; i < f->imports.count; ++i)
        if (f->imports.data[i].stub == va) return &f->imports.data[i];
    return nullptr;
}

u32 stub_hook(Emu* e, u64 va, void* user) {
    EmuFunc* f = (EmuFunc*)user;
    if (va == f->sentinel) {
        emu_stop_set(e, EMU_STOP_RETURNED, "returned 0x%llX", (unsigned long long)e->cpu.gpr[EMU_RAX]);
        return EMU_HOOK_STOP;
    }
    EmuImport* imp = find_stub(f, va);
    if (!imp) return EMU_HOOK_CONTINUE;
    ++imp->calls;
    if (f->on_import) f->on_import(f, imp, f->on_import_user);
    u32 r;
    if (imp->fn) {
        r = imp->fn(e, imp, imp->user);
    } else if (imp->hooked) {
        e->cpu.gpr[EMU_RAX] = imp->ret;
        r = EMU_HOOK_CONTINUE;
    } else if (f->unhooked_returns) {
        e->cpu.gpr[EMU_RAX] = f->unhooked_ret;
        r = EMU_HOOK_CONTINUE;
    } else {
        // Resuming runs the stub's `ret`: set rax first to answer the call by hand.
        if (imp->name) emu_stop_set(e, EMU_STOP_HOOK, "call to unhooked import %s!%s", imp->dll ? imp->dll : "?", imp->name);
        else emu_stop_set(e, EMU_STOP_HOOK, "call to unhooked import %s!#%u", imp->dll ? imp->dll : "?", imp->ordinal);
        return EMU_HOOK_STOP;
    }
    if (r != EMU_HOOK_CONTINUE) return r;
    u64 ret;
    if (!emu_mem_read(&e->mem, e->cpu.gpr[EMU_RSP], &ret, 8)) {
        emu_stop_set(e, EMU_STOP_ERROR, "stub at 0x%llX: return address unreadable", (unsigned long long)va);
        return EMU_HOOK_STOP;
    }
    e->cpu.gpr[EMU_RSP] += 8;
    e->cpu.rip = ret;
    return EMU_HOOK_JUMP;
}

constexpr u32 MAX_WRITE_RANGES = 1u << 16;

int cmp_range(const void* a, const void* b) {
    const u64 x = ((const EmuWriteRange*)a)->va, y = ((const EmuWriteRange*)b)->va;
    return x < y ? -1 : x > y;
}

// Sorts the write log and merges overlapping / adjacent ranges.
void compact_writes(EmuFunc* f) {
    Vec<EmuWriteRange>& w = f->writes;
    if (w.count < 2) return;
    qsort(w.data, w.count, sizeof(EmuWriteRange), cmp_range);
    u32 k = 0;
    for (u32 i = 1; i < w.count; ++i) {
        EmuWriteRange& last = w.data[k];
        const EmuWriteRange& r = w.data[i];
        if (r.va <= last.va + last.size) {
            if (r.va + r.size > last.va + last.size) last.size = r.va + r.size - last.va;
        } else {
            w.data[++k] = r;
        }
    }
    w.count = k + 1;
}

void on_write(void* user, u64 va, u32 size, u8, const void*) {
    EmuFunc* f = (EmuFunc*)user;
    if (va >= f->stack_lo && va < f->stack_hi) return;
    if (f->writes.count) {
        EmuWriteRange& last = f->writes.data[f->writes.count - 1];
        if (va >= last.va && va <= last.va + last.size) {
            if (va + size > last.va + last.size) last.size = va + size - last.va;
            return;
        }
    }
    if (f->writes.count >= MAX_WRITE_RANGES) {      // scattered writes: merge, and stop logging when still full
        compact_writes(f);
        if (f->writes.count >= MAX_WRITE_RANGES / 2) {
            ++f->writes_dropped;
            return;
        }
    }
    vec_push(&f->writes, EmuWriteRange{ va, size });
}

bool dll_eq(const char* a, const char* want, u32 want_len) {
    u32 n = (u32)strlen(a);
    if (n >= 4 && !_stricmp(a + n - 4, ".dll")) n -= 4;
    u32 w = want_len;
    if (w >= 4 && !_strnicmp(want + w - 4, ".dll", 4)) w -= 4;
    return n == w && !_strnicmp(a, want, n);
}

}  // namespace

bool emu_func_init(EmuFunc* f, Emu* e, const Image* img, u64 base, char* err, u32 err_cap) {
    memset(f, 0, sizeof(*f));
    f->e = e;
    f->img = img;
    if (img->arch != ARCH_X64) return fail(err, err_cap, "function mode needs an x64 image");
    if (!base) base = img->base;
    const u64 size = emu_page_up(img->mem_size);
    if (!size || (base & EMU_PAGE_MASK) || base >= EMU_VA_LIMIT || size > EMU_VA_LIMIT - base)
        return fail(err, err_cap, "image base / size out of range");
    if (emu_mem_map(&e->mem, base, size, EMU_PROT_RW, EMU_MEM_IMAGE) != EMU_MEM_OK)
        return fail(err, err_cap, "image range is not free in guest memory");
    f->base = base;
    emu_mem_poke(&e->mem, base, img->mem, img->mem_size);
    const u64 delta = base - img->base;
    if (delta)
        for (u32 i = 0; i < img->reloc_count; ++i) {
            const Rva site = img->relocs[i];
            if (site > img->mem_size || img->mem_size - site < 8) continue;
            u64 v;
            if (emu_mem_peek(&e->mem, base + site, &v, 8) != 8) continue;
            v += delta;
            emu_mem_poke(&e->mem, base + site, &v, 8);
        }

    // Import stubs (`ret`, answered by the code hook) and the sentinel (`int3`) after them.
    f->image_imports = img->import_count;
    f->stub_size = emu_page_up(((u64)img->import_count + 1) * STUB_SIZE);
    f->stub_base = alloc_region(e, f->stub_size, EMU_PROT_RW);
    if (!f->stub_base) return fail(err, err_cap, "no room for import stubs");
    for (u64 off = 0; off < f->stub_size; off += STUB_SIZE) {
        u8 fill[STUB_SIZE];
        memset(fill, 0xC3, sizeof(fill));
        emu_mem_poke(&e->mem, f->stub_base + off, fill, sizeof(fill));
    }
    f->sentinel = f->stub_base + (u64)img->import_count * STUB_SIZE;
    const u8 int3 = 0xCC;
    emu_mem_poke(&e->mem, f->sentinel, &int3, 1);
    emu_mem_protect(&e->mem, f->stub_base, f->stub_size, EMU_PROT_RX, nullptr);
    for (u32 i = 0; i < img->import_count; ++i) {
        const Import& im = img->imports[i];
        EmuImport* r = vec_push(&f->imports);
        if (!r) return fail(err, err_cap, "out of memory");
        r->dll = im.dll;
        r->name = im.name;
        r->ordinal = im.ordinal;
        r->slot = base + im.iat;
        r->stub = f->stub_base + (u64)i * STUB_SIZE;
        if (im.iat <= img->mem_size && img->mem_size - im.iat >= 8) emu_mem_poke(&e->mem, r->slot, &r->stub, 8);
    }

    // Section protections (headers and gaps read-only).
    emu_mem_protect(&e->mem, base, size, EMU_PROT_R, nullptr);
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment& s = img->segs[i];
        if (!s.vsize || s.rva >= size) continue;
        const u64 lo = emu_page_down(s.rva), hi = emu_page_up((u64)s.rva + s.vsize);
        emu_mem_protect(&e->mem, base + lo, (hi < size ? hi : size) - lo, seg_prot(s.flags), nullptr);
    }

    f->stack_lo = alloc_region(e, STACK_SIZE, EMU_PROT_RW);
    f->teb = alloc_region(e, 0x2000, EMU_PROT_RW);
    if (!f->stack_lo || !f->teb) return fail(err, err_cap, "no room for stack / TEB");
    f->stack_hi = f->stack_lo + STACK_SIZE;
    // NT_TIB: StackBase (+8), StackLimit (+0x10), Self (+0x30).
    emu_mem_poke(&e->mem, f->teb + 0x08, &f->stack_hi, 8);
    emu_mem_poke(&e->mem, f->teb + 0x10, &f->stack_lo, 8);
    emu_mem_poke(&e->mem, f->teb + 0x30, &f->teb, 8);
    e->cpu.gs_base = f->teb;
    f->code_hook = emu_hook_code(e, f->stub_base, f->sentinel + 1, stub_hook, f);
    return f->code_hook != 0 || fail(err, err_cap, "out of memory");
}

void emu_func_free(EmuFunc* f) {
    if (f->e) {
        if (f->code_hook) emu_hook_code_remove(f->e, f->code_hook);
        // address hooks were registered with the same callback / user: remove them by scanning
        for (u32 i = 0; i < f->e->code_hooks.count;) {
            const EmuCodeHook& h = f->e->code_hooks.data[i];
            if (h.fn == stub_hook && h.user == f) emu_hook_code_remove(f->e, h.id);
            else ++i;
        }
        if (f->write_hook) emu_hook_mem_remove(f->e, f->write_hook);
    }
    vec_free(&f->imports);
    vec_free(&f->writes);
    memset(f, 0, sizeof(*f));
}

bool emu_func_hook_import(EmuFunc* f, const char* name, u64 ret, EmuImportFn fn, void* user) {
    const char* bang = strchr(name, '!');
    const char* fname = bang ? bang + 1 : name;
    const bool by_ord = fname[0] == '#';
    const u32 ord = by_ord ? (u32)strtoul(fname + 1, nullptr, 0) : 0;
    bool any = false;
    for (u32 i = 0; i < f->image_imports; ++i) {
        EmuImport& im = f->imports.data[i];
        if (bang && (!im.dll || !dll_eq(im.dll, name, (u32)(bang - name)))) continue;
        if (by_ord ? (im.name || im.ordinal != ord) : (!im.name || strcmp(im.name, fname))) continue;
        im.ret = ret;
        im.fn = fn;
        im.user = user;
        im.hooked = true;
        any = true;
    }
    return any;
}

bool emu_func_hook_addr(EmuFunc* f, u64 va, u64 ret, EmuImportFn fn, void* user) {
    EmuImport* r = vec_push(&f->imports);
    if (!r) return false;
    r->stub = va;
    r->ret = ret;
    r->fn = fn;
    r->user = user;
    r->hooked = true;
    return emu_hook_code(f->e, va, va + 1, stub_hook, f) != 0;
}

u64 emu_func_alloc(EmuFunc* f, u64 size, u8 prot) { return size ? alloc_region(f->e, size, prot) : 0; }

u64 emu_func_arg(Emu* e, u8 abi, u32 i) {
    static const u8 win[4] = { EMU_RCX, EMU_RDX, EMU_R8, EMU_R9 };
    static const u8 sysv[6] = { EMU_RDI, EMU_RSI, EMU_RDX, EMU_RCX, EMU_R8, EMU_R9 };
    u64 at;
    if (abi == ABI_SYSV64) {
        if (i < 6) return e->cpu.gpr[sysv[i]];
        at = e->cpu.gpr[EMU_RSP] + 8 + 8 * (u64)(i - 6);
    } else {
        if (i < 4) return e->cpu.gpr[win[i]];
        at = e->cpu.gpr[EMU_RSP] + 8 + 0x20 + 8 * (u64)(i - 4);
    }
    u64 v = 0;
    emu_mem_peek(&e->mem, at, &v, 8);
    return v;
}

void emu_func_prepare(EmuFunc* f, u64 fn, const EmuCallArgs* a) {
    Emu* e = f->e;
    const u8 abi = a->abi ? a->abi : ABI_WIN64;
    const u32 argc = a->argc < 16 ? a->argc : 16;
    const u32 nreg = abi == ABI_SYSV64 ? 6 : 4;
    const u32 nstack = argc > nreg ? argc - nreg : 0;
    const u64 home = abi == ABI_SYSV64 ? 0 : 0x20;
    // Stack: [A - 8] return address (rsp at entry, rsp + 8 16-byte aligned), Win64 home space, then stack arguments.
    const u64 A = (f->stack_hi - 0x100 - home - 8 * (u64)nstack) & ~15ull;
    for (u32 i = 0; i < nstack; ++i) emu_mem_poke(&e->mem, A + home + 8 * (u64)i, &a->args[nreg + i], 8);
    emu_mem_poke(&e->mem, A - 8, &f->sentinel, 8);
    for (u32 i = 0; i < EMU_GPR_COUNT; ++i) e->cpu.gpr[i] = 0;
    static const u8 win[4] = { EMU_RCX, EMU_RDX, EMU_R8, EMU_R9 };
    static const u8 sysv[6] = { EMU_RDI, EMU_RSI, EMU_RDX, EMU_RCX, EMU_R8, EMU_R9 };
    for (u32 i = 0; i < argc && i < nreg; ++i) e->cpu.gpr[abi == ABI_SYSV64 ? sysv[i] : win[i]] = a->args[i];
    e->cpu.gpr[EMU_RSP] = A - 8;
    e->cpu.rflags = EMU_FLAGS_INIT;
    e->cpu.rip = fn;
    e->cpu.gs_base = f->teb;
    e->resume_va = EMU_NO_ADDR;     // a breakpoint at the entry fires

    f->writes.count = 0;
    f->writes_dropped = 0;
    if (f->write_hook) {
        emu_hook_mem_remove(e, f->write_hook);
        f->write_hook = 0;
    }
    if (a->log_writes) f->write_hook = emu_hook_mem(e, 0, EMU_VA_LIMIT, EMU_ACC_WRITE, on_write, f);
    f->call_start = e->icount;
}

void emu_func_collect(EmuFunc* f, EmuCallResult* r) {
    Emu* e = f->e;
    memset(r, 0, sizeof(*r));
    if (f->write_hook) {
        emu_hook_mem_remove(e, f->write_hook);
        f->write_hook = 0;
    }
    r->stop = e->stop.reason;
    r->ret = e->cpu.gpr[EMU_RAX];
    r->ret2 = e->cpu.gpr[EMU_RDX];
    r->xmm0 = e->cpu.xmm[0];
    r->insns = e->icount - f->call_start;
    compact_writes(f);
    r->writes = f->writes.data;
    r->write_count = f->writes.count;
    r->writes_dropped = f->writes_dropped;
}

bool emu_func_call(EmuFunc* f, u64 fn, const EmuCallArgs* a, EmuCallResult* r) {
    emu_func_prepare(f, fn, a);
    EmuRunOpts o = {};
    o.max_insns = a->max_insns;
    o.time_ms = a->time_ms;
    emu_run(f->e, &o);
    emu_func_collect(f, r);
    return r->stop == EMU_STOP_RETURNED;
}
