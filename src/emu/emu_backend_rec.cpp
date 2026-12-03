// Emulator backend recorder (target/tg_emu.h): import calls (always), and with tg_emu_record a per-instruction code
// hook that resolves indirect call / jump targets, traces instructions and counts blocks. The hook classifies each
// instruction once (flow + length, cached by address) and looks at the previous one when the next runs: a
// discontinuity or a branch starts a block, an indirect branch yields (site, target).
#include "arch/x86.h"
#include "target/tg_emu.h"
#include <string.h>

void tg_emu_rec_free(TgEmu* b);
void tg_emu_on_import(EmuFunc* f, EmuImport* imp, void* user);
void tg_emu_rec_resume(TgEmu* b);
void tg_emu_rec_finish(TgEmu* b);

namespace {

constexpr u32 MAX_CALLS = 100000;
constexpr u32 MAX_INDIRECT = 100000;
constexpr u32 MAX_BLOCKS = 1000000;
constexpr u32 MAX_CLS = 1u << 18;

u64 pair_key(u64 site, u64 target) {
    const u64 k[2] = { site, target };
    return hash64(k, sizeof(k));
}

void add_indirect(TgEmu* b, u64 site, u64 target, u8 flow, u32 import) {
    TgEmuRec* r = &b->rec;
    const u64 key = pair_key(site, target);
    u32 idx;
    if (hm_get(&b->ind_map, key, &idx) && idx < r->indirect.count && r->indirect.data[idx].site == site &&
        r->indirect.data[idx].target == target) {
        ++r->indirect.data[idx].hits;
        return;
    }
    if (r->indirect.count >= MAX_INDIRECT) return;
    TgIndirect* x = vec_push(&r->indirect);
    if (!x) return;
    x->site = site;
    x->target = target;
    x->hits = 1;
    x->import = import;
    x->kind = flow == FLOW_CALL_IND ? TG_IND_CALL : TG_IND_JUMP;
    hm_put(&b->ind_map, key, r->indirect.count - 1);
}

bool is_indirect(u8 flow) { return flow == FLOW_JMP_IND || flow == FLOW_CALL_IND || flow == FLOW_JMP_TABLE; }

// Flow class and length of the instruction at va (cached; 0 length when unreadable).
void classify(TgEmu* b, u64 va, u8* flow, u8* len, u8* bytes, u32* nbytes) {
    u32 v;
    if (!bytes && hm_get(&b->cls, va, &v)) {
        *flow = (u8)v;
        *len = (u8)(v >> 8);
        return;
    }
    u8 code[16];
    u8* c = bytes ? bytes : code;
    const u32 n = (u32)emu_mem_peek(&b->e.mem, va, c, 16);
    if (nbytes) *nbytes = n;
    Insn in = {};
    *len = n ? (u8)x86_decode(ARCH_X64, c, n, 0, 0, &in) : 0;
    *flow = *len ? in.flow : FLOW_INVALID;
    if (b->cls.count >= MAX_CLS) hm_clear(&b->cls);
    hm_put(&b->cls, va, (u32)*flow | ((u32)*len << 8));
}

void enter_block(TgEmu* b, u64 va) {
    TgEmuRec* r = &b->rec;
    u32 idx;
    if (!hm_get(&b->blk_map, va, &idx)) {
        if (r->blocks.count >= MAX_BLOCKS) {
            b->cur_block = TG_NONE;
            return;
        }
        TgBlockHit* h = vec_push(&r->blocks);
        if (!h) {
            b->cur_block = TG_NONE;
            return;
        }
        h->va = va;
        idx = r->blocks.count - 1;
        hm_put(&b->blk_map, va, idx);
    }
    ++r->blocks.data[idx].hits;
    b->cur_block = idx;
    if (r->block_seq.count < r->cap) vec_push(&r->block_seq, idx);
    else ++r->block_seq_dropped;
}

u32 rec_hook(Emu* e, u64 va, void* user) {
    TgEmu* b = (TgEmu*)user;
    TgEmuRec* r = &b->rec;
    if (b->pending_ret != TG_NONE) {
        if (b->pending_ret < r->calls.count) r->calls.data[b->pending_ret].ret = e->cpu.gpr[EMU_RAX];
        b->pending_ret = TG_NONE;
    }
    bool new_block = true;
    if (b->prev_va != EMU_NO_ADDR) {
        const bool seq = va == b->prev_va + b->prev_len;
        if ((r->flags & TG_REC_INDIRECT) && is_indirect(b->prev_flow)) add_indirect(b, b->prev_va, va, b->prev_flow, TG_NONE);
        new_block = !seq || flow_ends_block(b->prev_flow);
    }
    u8 flow, len;
    if ((r->flags & TG_REC_TRACE) && r->trace.count < r->cap) {
        TgTraceInsn* ti = vec_push(&r->trace);
        u8 bytes[16];
        u32 n = 0;
        classify(b, va, &flow, &len, bytes, &n);
        if (ti) {
            ti->va = va;
            ti->icount = e->icount;
            ti->len = len ? len : (u8)(n < 15 ? n : 15);
            memcpy(ti->bytes, bytes, ti->len);
        }
    } else {
        if (r->flags & TG_REC_TRACE) ++r->trace_dropped;
        classify(b, va, &flow, &len, nullptr, nullptr);
    }
    if (r->flags & TG_REC_BLOCKS) {
        if (new_block || b->cur_block == TG_NONE) enter_block(b, va);
        if (b->cur_block != TG_NONE) ++r->blocks.data[b->cur_block].insns;
    }
    b->prev_va = va;
    b->prev_flow = flow;
    b->prev_len = len;
    return EMU_HOOK_CONTINUE;
}

void clear_results(TgEmuRec* r) {
    r->calls.count = 0;
    r->calls_dropped = 0;
    r->indirect.count = 0;
    r->trace.count = 0;
    r->trace_dropped = 0;
    r->blocks.count = 0;
    r->block_seq.count = 0;
    r->block_seq_dropped = 0;
}

}  // namespace

void tg_emu_on_import(EmuFunc* f, EmuImport* imp, void* user) {
    TgEmu* b = (TgEmu*)user;
    TgEmuRec* r = &b->rec;
    const u32 idx = (u32)(imp - f->imports.data);
    // The stub hook runs before the recorder's (it was registered first): the indirect call / jump that got here is
    // recorded now, and the recorder starts over at the return address.
    if (b->rec_hook && (r->flags & TG_REC_INDIRECT) && b->prev_va != EMU_NO_ADDR && is_indirect(b->prev_flow))
        add_indirect(b, b->prev_va, imp->stub, b->prev_flow, idx);
    b->prev_va = EMU_NO_ADDR;
    const bool answered = imp->fn || imp->hooked || f->unhooked_returns;
    if (!answered) b->import_stop = idx;
    if (r->calls.count >= MAX_CALLS) {
        ++r->calls_dropped;
        return;
    }
    TgImportCall* c = vec_push(&r->calls);
    if (!c) return;
    Emu* e = f->e;
    c->import = idx;
    c->answered = answered;
    emu_mem_peek(&e->mem, e->cpu.gpr[EMU_RSP], &c->from, 8);
    for (u32 i = 0; i < 4; ++i) c->args[i] = emu_func_arg(e, b->abi ? b->abi : ABI_WIN64, i);
    c->icount = e->icount;
    if (imp->fn) b->pending_ret = r->calls.count - 1;     // the callback sets rax: read it at the next instruction
    else c->ret = imp->hooked ? imp->ret : f->unhooked_returns ? f->unhooked_ret : 0;
}

bool tg_emu_record(TgTarget* t, u32 flags, u32 cap) {
    TgEmu* b = tg_emu(t);
    if (!b) return false;
    clear_results(&b->rec);
    hm_clear(&b->ind_map);
    hm_clear(&b->blk_map);
    b->rec.flags = flags;
    b->rec.cap = cap ? cap : 10000;
    b->prev_va = EMU_NO_ADDR;
    b->cur_block = TG_NONE;
    if (!flags || b->rec_hook) return true;
    // The recorder must run before breakpoint hooks at the same address (a stop there skips the remaining hooks
    // and resuming skips them all once): re-arm the breakpoints after it.
    for (u32 i = 0; i < t->bps.count; ++i)
        if (t->bps.data[i].enabled) t->ops->bp_disarm(t, &t->bps.data[i]);
    b->rec_hook = emu_hook_code(&b->e, 0, EMU_VA_LIMIT, rec_hook, b);
    for (u32 i = 0; i < t->bps.count; ++i)
        if (t->bps.data[i].enabled) t->ops->bp_arm(t, &t->bps.data[i]);
    return b->rec_hook != 0;
}

void tg_emu_record_stop(TgTarget* t) {
    TgEmu* b = tg_emu(t);
    if (!b) return;
    if (b->rec_hook) emu_hook_code_remove(&b->e, b->rec_hook);
    b->rec_hook = 0;
    b->rec.flags = 0;
}

void tg_emu_rec_free(TgEmu* b) {
    TgEmuRec* r = &b->rec;
    vec_free(&r->calls);
    vec_free(&r->indirect);
    vec_free(&r->trace);
    vec_free(&r->blocks);
    vec_free(&r->block_seq);
    hm_free(&b->cls);
    hm_free(&b->ind_map);
    hm_free(&b->blk_map);
}

// Before a run: resuming at an address where the last run stopped skips every code hook once (emu.h), so after a
// run-to stop the recorder sees that instruction here. (After a breakpoint stop it already saw it: it runs first.)
void tg_emu_rec_resume(TgEmu* b) {
    if (b->rec_hook && b->last_stop == EMU_STOP_UNTIL && b->e.resume_va == b->e.cpu.rip) rec_hook(&b->e, b->e.cpu.rip, b);
}

void tg_emu_rec_finish(TgEmu* b) {
    if (b->pending_ret != TG_NONE && b->pending_ret < b->rec.calls.count) {
        b->rec.calls.data[b->pending_ret].ret = b->e.cpu.gpr[EMU_RAX];
        b->pending_ret = TG_NONE;
    }
    // Code may change between runs (the caller writes memory): forget the classifications.
    hm_clear(&b->cls);
}
