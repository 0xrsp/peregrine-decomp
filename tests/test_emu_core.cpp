// Emulator core: guest memory, block cache, run loop, hooks, stops, first instruction set (src/emu/).
#include "test.h"
#include "arch/asm.h"
#include "emu/emu.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u64 CODE = 0x10000, DATA = 0x20000, STACK = 0x30000;

// Fresh machine: code RX at CODE (assembled from `text`), data RW at DATA, 64 KiB stack.
bool setup(Emu* e, const char* text, u8 code_prot = EMU_PROT_RX) {
    if (!emu_init(e, nullptr)) return false;
    u8 buf[4096];
    AsmOpts o;
    o.va = CODE;
    AsmResult r;
    if (!asm_assemble(&o, text, buf, sizeof(buf), &r)) {
        printf("  asm error line %u: %s\n", r.err_line, r.err);
        return false;
    }
    CHECK(emu_mem_map(&e->mem, CODE, 0x1000, EMU_PROT_RWX) == EMU_MEM_OK);
    CHECK(emu_mem_poke(&e->mem, CODE, buf, r.size) == r.size);
    CHECK(emu_mem_protect(&e->mem, CODE, 0x1000, code_prot, nullptr) == EMU_MEM_OK);
    CHECK(emu_mem_map(&e->mem, DATA, 0x2000, EMU_PROT_RW) == EMU_MEM_OK);
    CHECK(emu_mem_map(&e->mem, STACK, 0x10000, EMU_PROT_RW) == EMU_MEM_OK);
    e->cpu.rip = CODE;
    e->cpu.gpr[EMU_RSP] = STACK + 0x10000 - 0x100;
    return true;
}

u64 peek64(Emu* e, u64 va) {
    u64 v = 0;
    emu_mem_peek(&e->mem, va, &v, 8);
    return v;
}

}  // namespace

TEST(test_emu_mem_regions, "emu: memory regions") {
    EmuMem m;
    CHECK(emu_mem_init(&m, 16 * MiB));
    CHECK(emu_mem_reserve(&m, 0x100000, 0x10000, EMU_PROT_RW, EMU_MEM_PRIVATE) == EMU_MEM_OK);
    CHECK(emu_mem_reserve(&m, 0x108000, 0x1000, EMU_PROT_RW, EMU_MEM_PRIVATE) == EMU_MEM_E_CONFLICT);
    CHECK(emu_mem_reserve(&m, 0x100001, 0x1000, EMU_PROT_RW, EMU_MEM_PRIVATE) == EMU_MEM_E_ARGS);
    CHECK(emu_mem_reserve(&m, EMU_VA_LIMIT - 0x1000, 0x2000, EMU_PROT_RW, EMU_MEM_PRIVATE) == EMU_MEM_E_ARGS);
    u8 b = 1;
    CHECK(!emu_mem_read(&m, 0x100000, &b, 1));                      // reserved, not committed
    CHECK(m.fault.kind == EMU_FAULT_UNMAPPED && m.fault.va == 0x100000);
    CHECK(emu_mem_commit(&m, 0x102000, 0x2000, EMU_PROT_RW) == EMU_MEM_OK);
    CHECK(emu_mem_read(&m, 0x102010, &b, 1) && b == 0);             // demand-zero
    CHECK(m.pool->live == 0);                                       // no frame until written
    u64 v = 0x1122334455667788ull;
    CHECK(emu_mem_write(&m, 0x102FFC, &v, 8));                      // page-crossing write
    u64 w = 0;
    CHECK(emu_mem_read(&m, 0x102FFC, &w, 8) && w == v);
    CHECK(m.pool->live == 2);

    EmuMemInfo qi;
    CHECK(emu_mem_query(&m, 0x100000, &qi) && qi.state == EMU_PAGE_RESERVED && qi.size == 0x2000 && qi.alloc_base == 0x100000);
    CHECK(emu_mem_query(&m, 0x102345, &qi) && qi.state == EMU_PAGE_COMMITTED && qi.base == 0x102000 && qi.size == 0x2000 &&
          qi.prot == EMU_PROT_RW);
    CHECK(emu_mem_query(&m, 0x110000, &qi) && qi.state == EMU_PAGE_FREE && qi.size == EMU_VA_LIMIT - 0x110000);
    CHECK(emu_mem_query(&m, 0x1000, &qi) && qi.state == EMU_PAGE_FREE && qi.size == 0x100000 - 0x1000);

    u8 old = 0;
    CHECK(emu_mem_protect(&m, 0x103000, 0x10, EMU_PROT_R, &old) == EMU_MEM_OK && old == EMU_PROT_RW);
    CHECK(!emu_mem_write(&m, 0x102FFC, &v, 8));                     // second page read-only: nothing written
    CHECK(m.fault.kind == EMU_FAULT_PROT && m.fault.va == 0x103000 && m.fault.access == EMU_ACC_WRITE);
    CHECK(emu_mem_protect(&m, 0x100000, 0x1000, EMU_PROT_R, &old) == EMU_MEM_E_NOT_COMMITTED);

    // guard page: first access faults and clears the guard
    CHECK(emu_mem_protect(&m, 0x102000, 0x1000, EMU_PROT_RW | EMU_PROT_GUARD, nullptr) == EMU_MEM_OK);
    CHECK(!emu_mem_read(&m, 0x102000, &b, 1) && m.fault.kind == EMU_FAULT_GUARD);
    CHECK(emu_mem_read(&m, 0x102000, &b, 1));

    // find free
    u64 at = 0;
    CHECK(emu_mem_find_free(&m, 0x100000, 0x200000, 0x10000, 0x10000, false, &at) && at == 0x110000);
    CHECK(emu_mem_find_free(&m, 0x100000, 0x200000, 0x10000, 0x10000, true, &at) && at == 0x1F0000);
    CHECK(!emu_mem_find_free(&m, 0x100000, 0x110000, 0x1000, 0x1000, false, &at));

    // non-canonical
    CHECK(!emu_mem_read(&m, 0xFFFF800000000000ull, &b, 1) && m.fault.kind == EMU_FAULT_NONCANON);
    CHECK(!emu_mem_read(&m, EMU_VA_LIMIT - 4, &w, 8) && m.fault.kind == EMU_FAULT_NONCANON);

    CHECK(emu_mem_decommit(&m, 0x102000, 0x2000) == EMU_MEM_OK);
    CHECK(m.pool->live == 0);
    CHECK(emu_mem_release(&m, 0x101000) == EMU_MEM_E_NOT_BASE);
    CHECK(emu_mem_release(&m, 0x100000) == EMU_MEM_OK);
    CHECK(emu_mem_query(&m, 0x100000, &qi) && qi.state == EMU_PAGE_FREE);
    CHECK(emu_mem_reserve(&m, 0x100000, 0x10000, EMU_PROT_RW, EMU_MEM_PRIVATE) == EMU_MEM_OK);
    emu_mem_free(&m);
}

TEST(test_emu_mem_cow, "emu: copy-on-write clones, limits, hooks") {
    EmuMem a;
    CHECK(emu_mem_init(&a, 64 * KiB));                              // 16 frames
    CHECK(emu_mem_map(&a, 0x10000, 0x100000, EMU_PROT_RW) == EMU_MEM_OK);   // reserve is free, frames are not
    u64 v = 42;
    CHECK(emu_mem_write(&a, 0x10000, &v, 8));
    EmuMem b;
    CHECK(emu_mem_clone(&b, &a));
    CHECK(a.pool->live == 1);
    u64 x = 7;
    CHECK(emu_mem_write(&a, 0x10000, &x, 8));                       // a copies, b keeps 42
    u64 r = 0;
    CHECK(emu_mem_read(&b, 0x10000, &r, 8) && r == 42);
    CHECK(emu_mem_read(&a, 0x10000, &r, 8) && r == 7);
    CHECK(a.pool->live == 2);
    emu_mem_free(&b);
    CHECK(a.pool->live == 1);

    // memory limit: 16 frames in all
    u32 ok = 0;
    for (u64 p = 0; p < 32; ++p) ok += emu_mem_write(&a, 0x20000 + p * 0x1000, &v, 8);
    CHECK(ok == 15);
    CHECK(a.fault.kind == EMU_FAULT_LIMIT);

    struct Seen { u32 n; u64 va; u64 val; } seen = {};
    const u32 id = emu_mem_hook_add(&a, 0x10000, 0x10010, EMU_ACC_WRITE, [](void* u, u64 va, u32, u8, const void* d) {
        Seen* s = (Seen*)u;
        ++s->n;
        s->va = va;
        memcpy(&s->val, d, 8);
    }, &seen);
    CHECK(id != 0);
    v = 99;
    CHECK(emu_mem_write(&a, 0x10008, &v, 8));
    CHECK(emu_mem_write(&a, 0x10010, &v, 8));                       // outside the range
    CHECK(seen.n == 1 && seen.va == 0x10008 && seen.val == 99);
    CHECK(emu_mem_hook_remove(&a, id));
    CHECK(emu_mem_write(&a, 0x10008, &v, 8) && seen.n == 1);
    emu_mem_free(&a);
}

TEST(test_emu_run_basic, "emu: run loop + core instructions") {
    Emu e;
    const char* prog =
        "  mov ecx, 10\n"
        "  xor eax, eax\n"
        "loop:\n"
        "  add eax, ecx\n"
        "  dec ecx\n"
        "  jnz loop\n"                          // eax = 55
        "  mov rbx, 0x20000\n"
        "  mov [rbx + 8], rax\n"
        "  push rax\n"
        "  call fn\n"
        "  pop rdx\n"
        "  movzx esi, byte ptr [rbx + 8]\n"
        "  movsx rdi, byte ptr [rbx + 16]\n"
        "  lea r8, [rbx + rcx*4 + 0x100]\n"
        "  cmp eax, 55\n"
        "  sete r9b\n"
        "  mov r10, -1\n"
        "  mov r10d, 5\n"                       // zero-extends
        "  mov r11, -1\n"
        "  mov r11w, 5\n"                       // merges
        "  cmovz r12, r10\n"
        "  int3\n"
        "fn:\n"
        "  mov byte ptr [rbx + 16], 0x80\n"
        "  ret\n";
    if (!setup(&e, prog)) return;
    const u8 why = emu_run(&e, nullptr);
    CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_BP, "%s: %s", emu_stop_name(why), e.stop.msg);
    CHECK(e.cpu.gpr[EMU_RAX] == 55);
    CHECK(e.cpu.gpr[EMU_RDX] == 55);
    CHECK(peek64(&e, DATA + 8) == 55);
    CHECK(e.cpu.gpr[EMU_RSI] == 55);
    CHECK(e.cpu.gpr[EMU_RDI] == 0xFFFFFFFFFFFFFF80ull);
    CHECK(e.cpu.gpr[EMU_R8] == DATA + 0x100);
    CHECK(e.cpu.gpr[EMU_R9] == 1);
    CHECK(e.cpu.gpr[EMU_R10] == 5);
    CHECK(e.cpu.gpr[EMU_R11] == 0xFFFFFFFFFFFF0005ull);
    CHECK(e.cpu.gpr[EMU_R12] == 5);
    CHECK(e.cpu.gpr[EMU_RSP] == STACK + 0x10000 - 0x100);
    CHECK(e.stop.exc.rip == e.cpu.rip - 1);                         // trap: rip past the int3
    CHECK(e.icount == 50);
    emu_free(&e);
}

TEST(test_emu_faults, "emu: faults, stops, limits") {
    Emu e;
    // write into the read-only code page
    if (!setup(&e, "mov eax, 0x10000\nmov byte ptr [rax], 1\nnop")) return;
    u8 why = emu_run(&e, nullptr);
    CHECK(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_PF && e.stop.exc.access == EMU_ACC_WRITE &&
          e.stop.exc.va == CODE && e.cpu.rip == CODE + 5 && e.stop.exc.rip == CODE + 5 && e.icount == 1);
    emu_free(&e);

    // jump to unmapped memory: fetch fault at the target
    if (!setup(&e, "mov rax, 0x5000000\njmp rax")) return;
    why = emu_run(&e, nullptr);
    CHECK(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_PF && e.stop.exc.access == EMU_ACC_EXEC &&
          e.cpu.rip == 0x5000000);
    emu_free(&e);

    // syscall without a hook: stop past it with rcx / r11 set
    if (!setup(&e, "mov eax, 0x55\nsyscall\nnop")) return;
    why = emu_run(&e, nullptr);
    CHECK(why == EMU_STOP_SYSCALL && e.cpu.rip == CODE + 7 && e.cpu.gpr[EMU_RCX] == CODE + 7);
    emu_free(&e);

    // unimplemented (encls) and its #UD option; invalid encoding -> #UD
    if (!setup(&e, "nop\ndb 0x0F, 0x01, 0xCF")) return;
    why = emu_run(&e, nullptr);
    CHECKF(why == EMU_STOP_UNIMPLEMENTED && e.cpu.rip == CODE + 1 && strstr(e.stop.msg, "encls"), "%s", e.stop.msg);
    e.ud_on_unimplemented = true;
    why = emu_run(&e, nullptr);
    CHECK(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_UD && e.cpu.rip == CODE + 1);
    emu_free(&e);
    if (!setup(&e, "db 0x06")) return;                                 // push es: invalid in 64-bit mode
    why = emu_run(&e, nullptr);
    CHECK(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_UD);
    emu_free(&e);

    // instruction limit, then resume; until address
    if (!setup(&e, "l: inc rax\njmp l")) return;
    EmuRunOpts o = {};
    o.max_insns = 1001;
    why = emu_run(&e, &o);
    CHECK(why == EMU_STOP_INSN_LIMIT && e.cpu.gpr[EMU_RAX] == 501 && e.cpu.rip == CODE + 3);
    o.max_insns = 1;
    why = emu_run(&e, &o);
    CHECK(why == EMU_STOP_INSN_LIMIT && e.cpu.rip == CODE);
    o.max_insns = 0;
    o.until = CODE + 3;
    why = emu_run(&e, &o);
    CHECK(why == EMU_STOP_UNTIL && e.cpu.gpr[EMU_RAX] == 502 && e.cpu.rip == CODE + 3);
    o.until = CODE + 3;                                                // resuming at the until address doesn't re-stop
    why = emu_run(&e, &o);
    CHECK(why == EMU_STOP_UNTIL && e.cpu.gpr[EMU_RAX] == 503);
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT && e.cpu.rip == CODE);
    emu_free(&e);

    // memory limit as a stop, not an exception
    EmuConfig cfg = {};
    cfg.mem_limit = 64 * KiB;
    CHECK(emu_init(&e, &cfg));
    u8 code[64];
    char err[128];
    const u32 n = asm_one(ARCH_X64, CODE, "mov [rax], rax", code, sizeof(code), err, sizeof(err));
    const u32 n2 = asm_one(ARCH_X64, CODE + n, "add rax, 0x1000", code + n, sizeof(code) - n, err, sizeof(err));
    const u32 n3 = asm_one(ARCH_X64, CODE + n + n2, "jmp 0x10000", code + n + n2, sizeof(code) - n - n2, err, sizeof(err));
    CHECK(n && n2 && n3);
    CHECK(emu_mem_map(&e.mem, CODE, 0x1000, EMU_PROT_RWX) == EMU_MEM_OK);
    emu_mem_poke(&e.mem, CODE, code, n + n2 + n3);
    CHECK(emu_mem_map(&e.mem, 0x1000000, 0x1000000, EMU_PROT_RW) == EMU_MEM_OK);
    e.cpu.rip = CODE;
    e.cpu.gpr[EMU_RAX] = 0x1000000;
    why = emu_run(&e, nullptr);
    CHECK(why == EMU_STOP_MEM_LIMIT && e.cpu.rip == CODE);
    emu_free(&e);
}

TEST(test_emu_smc, "emu: self-modifying code") {
    Emu e;
    // Patches the immediate of the `mov eax, 1` that runs next (same block), then runs it again after a loop.
    const char* prog =
        "  xor ecx, ecx\n"
        "again:\n"
        "  mov byte ptr [rip + 1], 7\n"
        "  mov eax, 1\n"
        "  inc ecx\n"
        "  cmp ecx, 2\n"
        "  jne again\n"
        "  int3\n";
    if (!setup(&e, prog, EMU_PROT_RWX)) return;
    const u8 why = emu_run(&e, nullptr);
    CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_BP, "%s", e.stop.msg);
    CHECK(e.cpu.gpr[EMU_RAX] == 7);
    CHECK(e.bc.invalidated >= 1);
    emu_free(&e);
}

TEST(test_emu_hooks, "emu: code / memory / exception / syscall hooks") {
    Emu e;
    if (!setup(&e, "mov ebx, 0x20000\nmov [rbx], rbx\nsyscall\nnop\nnop\nint3\nnop")) return;
    struct Ctx { u32 code_hits; u32 writes; u32 syscalls; u32 excs; } c = {};
    const u32 hid = emu_hook_code(&e, CODE + 5, CODE + 6, [](Emu*, u64, void* u) -> u32 {
        ++((Ctx*)u)->code_hits;
        return EMU_HOOK_STOP;
    }, &c);
    emu_hook_mem(&e, DATA, DATA + 8, EMU_ACC_WRITE, [](void* u, u64, u32, u8, const void*) { ++((Ctx*)u)->writes; }, &c);
    e.syscall_hook = [](Emu* em, void* u) -> u32 {
        ++((Ctx*)u)->syscalls;
        em->cpu.gpr[EMU_RAX] = 0xC0000001;
        return EMU_HOOK_CONTINUE;
    };
    e.syscall_user = &c;
    e.exc_hook = [](Emu* em, EmuException* x, void* u) -> u32 {
        ++((Ctx*)u)->excs;
        if (x->vector != EMU_EXC_BP) return EMU_HOOK_STOP;
        em->cpu.gpr[EMU_RDX] = 0xBEEF;             // handled: continue after the int3
        return EMU_HOOK_CONTINUE;
    };
    e.exc_user = &c;
    u8 why = emu_run(&e, nullptr);                  // stops at the hooked `mov [rbx], rbx` (CODE + 5)
    CHECK(why == EMU_STOP_HOOK && e.cpu.rip == CODE + 5 && c.code_hits == 1 && c.writes == 0);
    emu_hook_code_remove(&e, hid);
    EmuRunOpts o = {};
    o.until = CODE + 13;                            // the last nop
    why = emu_run(&e, &o);
    CHECKF(why == EMU_STOP_UNTIL, "%s %s", emu_stop_name(why), e.stop.msg);
    CHECK(c.writes == 1 && c.syscalls == 1 && c.excs == 1);
    CHECK(e.cpu.gpr[EMU_RAX] == 0xC0000001 && e.cpu.gpr[EMU_RDX] == 0xBEEF);
    emu_free(&e);
}

TEST(test_emu_regs, "emu: register table") {
    EmuCpu c;
    emu_cpu_reset(&c);
    c.gpr[EMU_RAX] = ~0ull;
    const EmuRegDesc* d = emu_reg_find("EAX");
    CHECK(d && d->size == 4);
    const u32 v = 7;
    emu_reg_set(&c, d, &v);
    CHECK(c.gpr[EMU_RAX] == 7);
    const EmuRegDesc* ah = emu_reg_find("ah");
    const u8 b = 0x12;
    emu_reg_set(&c, ah, &b);
    CHECK(c.gpr[EMU_RAX] == 0x1207);
    CHECK(emu_reg_find("xmm15") && emu_reg_find("xmm15")->size == 16);
    CHECK(emu_reg_find("rip") && emu_reg_find("fs_base") && !emu_reg_find("bogus"));
    CHECK(emu_reg_count() > 40);
    char dups[256];
    CHECKF(emu_ops_duplicates(dups, sizeof(dups)) == 0, "duplicate handler rows: %s", dups);
    CHECK(emu_ops_has(emu_mnemonic_find("add")) && emu_ops_has(emu_mnemonic_find("cmovnz")));
}
