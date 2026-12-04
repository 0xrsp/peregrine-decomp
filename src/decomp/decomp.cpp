// Decompiler driver: runs the PIR pipeline for one function and produces C tokens + IL text.
#include "decomp/trace.h"
#include "ir/x86_code.h"
#include "core/timer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Resources of a freed nested decompiler, kept by the root for the next one (callee / caller / inlining decompilations
// come and go many times per function; a fresh arena, PIR and emitter state each time was a large part of their cost).
struct DcSpare {
    Arena arena;
    PirFunc f;
    OutState* out;
    DecompOut tmp_out;
    DcSpare* next;
};

static bool init(Decompiler* d, const Analysis* a, const DecompOptions* opt, Decompiler* parent) {
    memset(d, 0, sizeof(*d));
    d->an = a;
    if (opt) d->opt = *opt;
    d->cc = abi_default_cc(a->prog->img.abi, a->prog->img.arch);
    d->cookie_check = RVA_NONE;
    const u32 n = a->func_count ? a->func_count : 1;
    Decompiler* root = parent ? (parent->root ? parent->root : parent) : nullptr;
    if (root) {
        DcSpare* sp = root->spares;
        if (sp) {
            root->spares = sp->next;
            sp->next = nullptr;
            d->arena = sp->arena;
            arena_reset(&d->arena);
            d->f = sp->f;
            d->out = sp->out;
        } else {
            sp = (DcSpare*)calloc(1, sizeof(DcSpare));
            if (!sp || !arena_init(&d->arena, 16 * GiB)) { free(sp); return false; }
            d->out = out_new();
        }
        d->spare_node = sp;
        d->tmp_out = &sp->tmp_out;
    } else {
        if (!arena_init(&d->arena, 16 * GiB)) return false;
        d->out = out_new();
    }
    d->root = root;
    if (root) {
        // one summary table per root: a nested decompiler (inlining, funclets, interprocedural types) summarizes
        // nothing its root already did, and sees the same cookie check
        if (!root->sum_seen) root->sum_seen = (u32*)calloc((size_t)n + 1, sizeof(u32));
        d->sums = root->sums;
        d->sum_seen = root->sum_seen;
        d->sums_shared = true;
        d->cookie_check = parent->cookie_check;
    } else {
        d->sums = (FuncSummary*)calloc(n, sizeof(FuncSummary));
        d->sum_seen = (u32*)calloc((size_t)n + 1, sizeof(u32));
    }
    return d->sums && d->sum_seen && d->out && decomp_sums_init(d, parent);
}

bool decomp_init(Decompiler* d, const Analysis* a, const DecompOptions* opt) { return init(d, a, opt, nullptr); }

bool decomp_init_nested(Decompiler* d, Decompiler* parent, const DecompOptions* opt) {
    if (!init(d, parent->an, opt, parent)) return false;
    d->nest = parent->nest + 1;
    d->parent = parent;
    d->tr = parent->tr;
    d->tr_mode = parent->tr_mode;
    d->spec = parent->spec;
    return true;
}

u32 decomp_debug_vars(Decompiler* d, Rva func, DebugVar* out, u32 cap) {
    if (d->opt.no_debug_vars) return 0;
    if (d->opt.vars) return d->opt.vars(d->opt.user, func, out, cap);
    return program_debug_vars(d->an->prog, func, out, cap);
}

void decomp_free(Decompiler* d) {
    if (d->tr) dc_trace_drop(d);
    if (d->inl) {
        decomp_inline_free_all(d->inl, d->an->func_count);
        free(d->inl);
    }
    decomp_sums_free(d);
    if (d->root && d->root->cookie_check == RVA_NONE) d->root->cookie_check = d->cookie_check;
    if (!d->sums_shared) {
        free(d->sums);
        free(d->sum_seen);
    }
    DcSpare* sp = d->root && d->arena.base && d->out ? d->spare_node : nullptr;
    if (sp) {                                   // back to the root's pool without freeing DcSpare
        sp->arena = d->arena;
        sp->f = d->f;
        sp->out = d->out;
        sp->next = d->root->spares;
        d->root->spares = sp;
    } else {
        pir_free(&d->f);
        arena_free(&d->arena);
        out_free(d->out);
        if (d->spare_node) {
            decomp_out_free(&d->spare_node->tmp_out);
            free(d->spare_node);
        }
    }
    code_cache_free(d->codes);
    dc_sum_rec_free(d);
    while (DcSpare* x = d->spares) {
        d->spares = x->next;
        pir_free(&x->f);
        arena_free(&x->arena);
        out_free(x->out);
        decomp_out_free(&x->tmp_out);
        free(x);
    }
    memset(d, 0, sizeof(*d));
}

void decomp_out_reset(DecompOut* o) {
    o->toks.count = o->pool.count = o->lines.count = 0;
    for (u32 i = 0; i < 3; ++i) o->il[i].count = 0;
    o->indirect.count = o->targets.count = o->structs.count = o->var_keys.count = 0;
    memset(&o->stats, 0, sizeof(o->stats));
    o->nparams = 0;
    o->ret = RET_UNKNOWN;
    o->warn[0] = 0;
}

void decomp_out_free(DecompOut* o) {
    vec_free(&o->toks);
    vec_free(&o->lines);
    vec_free(&o->pool);
    for (u32 i = 0; i < 3; ++i) vec_free(&o->il[i]);
    vec_free(&o->indirect);
    vec_free(&o->targets);
    vec_free(&o->structs);
    vec_free(&o->var_keys);
}

void decomp_join(const DecompOut* o, Vec<char>* text) {
    text->count = 0;
    const u32 nt = o->toks.count;
    if (!vec_reserve(text, nt * 4 + 64)) return;
    const DcTok* toks = o->toks.data;
    const char* pool = o->pool.data;
    char* dst = text->data;
    u32 cap = text->cap;
    u32 pos = 0;
    for (u32 i = 0; i < nt; ++i) {
        const DcTok& tk = toks[i];
        const char* s = pool + tk.text;
        const u32 n = tk.len != 0xFFFFu ? (u32)tk.len : (u32)strlen(s);
        if (pos + n + 1 > cap) {
            text->count = pos;
            if (!vec_reserve(text, pos + n + 1)) return;
            dst = text->data;
            cap = text->cap;
        }
        memcpy(dst + pos, s, n);
        pos += n;
    }
    dst[pos] = 0;
    text->count = pos;
}

// ---- options ----

static const char* const FOLD_NAMES[] = { "temps", "const", "compound", "for", "ternary", "elseif", "guard", "dead",
                                          "index", "char", "goto", "bool", "names", "runtime" };
static_assert(ARRAY_COUNT(FOLD_NAMES) == 14 && DFO_ALL == (1u << 14) - 1, "one name per DecompFold bit");

const char* decomp_fold_name(u32 bit) {
    for (u32 i = 0; i < ARRAY_COUNT(FOLD_NAMES); ++i)
        if (bit == (1u << i)) return FOLD_NAMES[i];
    return "?";
}

bool decomp_parse_fold(const char* list, u32* bits) {
    *bits = 0;
    if (!list) return true;
    if (!strcmp(list, "all")) { *bits = DFO_ALL; return true; }
    if (!strcmp(list, "none") || !list[0]) return true;
    const char* p = list;
    while (*p) {
        const char* e = p;
        while (*e && *e != ',') ++e;
        bool found = false;
        for (u32 i = 0; i < ARRAY_COUNT(FOLD_NAMES); ++i)
            if (strlen(FOLD_NAMES[i]) == (size_t)(e - p) && !strncmp(p, FOLD_NAMES[i], e - p)) { *bits |= 1u << i; found = true; }
        if (!found && e > p) return false;
        p = *e ? e + 1 : e;
    }
    return true;
}

bool decomp_parse_decls(const char* s, u8* out) {
    if (!strcmp(s, "scope")) { *out = DDECL_SCOPE; return true; }
    if (!strcmp(s, "top")) { *out = DDECL_TOP; return true; }
    return false;
}

bool decomp_parse_inline(const char* s, u8* out) {
    if (!strcmp(s, "auto")) { *out = DINL_AUTO; return true; }
    if (!strcmp(s, "none")) { *out = DINL_NONE; return true; }
    if (!strcmp(s, "small")) { *out = DINL_SMALL; return true; }
    return false;
}

u32 decomp_options_key(const DecompOptions* o) {
    u32 h = 2166136261u;
    const u32 parts[] = { o->fold_off, o->decls, o->inline_mode, o->stamp, o->no_idioms, o->no_debug_vars };
    for (u32 p : parts) h = (h ^ p) * 16777619u;
    return h;
}

void decomp_il_text(const PirFunc* f, Vec<char>* dst) {
    PirText t;
    t.buf = *dst;
    t.buf.count = 0;
    pir_print(f, &t);
    if (vec_reserve(&t.buf, t.buf.count + 1)) t.buf.data[t.buf.count] = 0;
    *dst = t.buf;
}

namespace {
// Lightweight pre-lift scan over FuncCode to pre-seed f->escapes and f->esc_objs before pass 0 of pir_lift,
// eliminating most relifts on stack-escaped functions while keeping pir_find_escapes() as the safety net.
void pre_scan_escapes(Decompiler* d, PirFunc* f, u32 func) {
    if (!arch_is_x86(d->an->prog->img.arch)) return;
    const u64 mark = d->arena.used;
    FuncCode c;
    if (!code_load(d, func, &c)) {
        d->arena.used = mark;
        return;
    }
    const Analysis* a = d->an;
    const CallConvDesc* cc = abi_cc(d->cc);
    const u8 ptr = (u8)image_ptr_size(&a->prog->img);
    static const u8 fast[2] = { AR_CX, AR_DX };
    const u8* iregs = cc->int_arg_count ? cc->int_args : fast;
    const u32 niregs = cc->int_arg_count ? cc->int_arg_count : 2u;

    auto add_esc = [&](i64 off) {
        if (off <= -0x1000000 || off >= 0x1000000 || sp_zone_of(off)) return;
        const i32 o32 = (i32)off;
        for (u32 e = 0; e < f->escapes.count; ++e)
            if (f->escapes.data[e] == o32) return;
        vec_push(&f->escapes, o32);
    };
    auto add_esc_obj = [&](i64 off, u32 obj_sz) {
        if (!obj_sz || off <= -0x1000000 || off >= 0x1000000 || sp_zone_of(off)) return;
        if (off >= 0 && off < (i64)ptr) return;
        u32 sz = obj_sz;
        if (off < 0) {
            if ((i64)sz > -off) sz = (u32)(-off);
        } else if (off + (i64)sz > 0x1000000) {
            sz = (u32)(0x1000000 - off);
        }
        if (!sz) return;
        const i32 o32 = (i32)off;
        for (u32 e = 0; e < f->esc_objs.count; ++e) {
            PirEscObj& cur = f->esc_objs.data[e];
            if (cur.off <= o32 && (i64)o32 + (i64)sz <= (i64)cur.off + (i64)cur.size) return;
            if (cur.off == o32) {
                if (sz > cur.size) cur.size = sz;
                return;
            }
        }
        vec_push(&f->esc_objs, PirEscObj{ o32, sz });
    };

    for (u32 b = 0; b < c.nblocks; ++b) {
        Track t = c.entry[b];
        if (!t.valid) continue;
        bool has_addr[16] = {};
        i64 addr_off[16] = {};
        for (u32 g = 0; g < 16; ++g) {
            if (g != AR_SP && g != AR_BP && t.r[g].kind == AV_SP && !sp_zone_of(t.r[g].v)) {
                has_addr[g] = true;
                addr_off[g] = t.r[g].v;
            }
        }
        const u32 end = c.blk_insn[b + 1];
        for (u32 i = c.blk_insn[b]; i < end; ++i) {
            const DInsn& in = c.insns[i];
            const DInsn* next = i + 1 < end ? &c.insns[i + 1] : nullptr;
            if (!in.ok) {
                memset(has_addr, 0, sizeof(has_addr));
                continue;
            }
            const ZydisInstructionCategory cat = in.in.meta.category;
            // 1. Indexed stack memory operands (`[rsp + rcx*4 + disp]`).
            for (u32 k = 0; k < in.in.operand_count; ++k) {
                const XOp& o = in.op[k];
                if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.type == ZYDIS_MEMOP_TYPE_AGEN ||
                    o.mem.type == ZYDIS_MEMOP_TYPE_MIB)
                    continue;
                if (o.mem.segment == ZYDIS_REGISTER_FS || o.mem.segment == ZYDIS_REGISTER_GS) continue;
                if (o.mem.index == ZYDIS_REGISTER_NONE) continue;
                u32 bsz = 0, boff = 0, isz = 0, ioff = 0;
                const int gb = gpr_of(o.mem.base, &bsz, &boff);
                const int gi = gpr_of(o.mem.index, &isz, &ioff);
                if (gb >= 0 && t.r[gb].kind == AV_SP && (gb == AR_SP || !sp_zone_of(t.r[gb].v)) &&
                    !(gi >= 0 && t.r[gi].kind == AV_CONST)) {
                    add_esc(t.r[gb].v + o.mem.disp.value);
                }
            }
            // 2. String operations using stack pointers in rdi/rsi.
            if (cat == ZYDIS_CATEGORY_STRINGOP) {
                if (has_addr[AR_DI]) add_esc(addr_off[AR_DI]);
                if (has_addr[AR_SI]) add_esc(addr_off[AR_SI]);
            }
            // 3. Calls and tail jumps passing stack addresses in ABI argument registers.
            if (cat == ZYDIS_CATEGORY_CALL || cat == ZYDIS_CATEGORY_UNCOND_BR || cat == ZYDIS_CATEGORY_COND_BR) {
                u32 fn;
                const Import* imp;
                const u8 kind = callee_of(d, &in, &fn, &imp);
                const FuncSummary* sum = nullptr;
                if (cat == ZYDIS_CATEGORY_CALL || (kind == CALLEE_FUNC && fn != func) || kind == CALLEE_IMPORT) {
                    if (kind != CALLEE_GUARD_CHECK && kind != CALLEE_CHKSTK && kind != CALLEE_COOKIE) {
                        bool any_arg = false;
                        for (u32 k = 0; k < niregs; ++k)
                            if (has_addr[iregs[k]]) { any_arg = true; break; }
                        if (any_arg) {
                            const Rva target = kind == CALLEE_FUNC ? a->funcs[fn].start
                                             : (kind == CALLEE_IMPORT && imp) ? imp->iat
                                                                              : RVA_NONE;
                            const DecompProto* proto = target != RVA_NONE ? decomp_proto_ref(d, target) : nullptr;
                            if (kind == CALLEE_FUNC && fn != func) {
                                sum = decomp_summary(d, fn);
                                if (sum && sum->state != 2) sum = nullptr;
                            }
                            if (proto && proto->nargs != 0xFF && !proto->variadic) {
                                const CallConvDesc* ccc = proto->cc != ACC_DEFAULT ? abi_cc((AbiCc)proto->cc) : cc;
                                const u8* pregs = ccc->int_arg_count ? ccc->int_args : fast;
                                const u32 npregs = ccc->int_arg_count ? ccc->int_arg_count : 2u;
                                u32 regi = 0, flti = 0;
                                for (u32 arg = 0; arg < proto->nargs && arg < 16; ++arg) {
                                    const bool fl = proto->arg_kind[arg] == ARGK_FLOAT;
                                    const u32 pos = ccc->positional ? arg : (fl ? flti : regi);
                                    if (fl && pos < ccc->float_arg_count) {
                                        ++flti;
                                    } else if (!fl && pos < npregs) {
                                        const u8 reg = pregs[pos];
                                        if (has_addr[reg]) {
                                            add_esc(addr_off[reg]);
                                            if (sum && pos < 6 && pos < niregs && pregs[pos] == iregs[pos] && sum->arg_extent[pos])
                                                add_esc_obj(addr_off[reg], sum->arg_extent[pos]);
                                        }
                                        ++regi;
                                    }
                                }
                            } else if (sum) {
                                const u32 sum_nr = cc->positional && sum->stack_args ? niregs
                                                 : (sum->int_args < niregs ? sum->int_args : niregs);
                                for (u32 k = 0; k < sum_nr && k < 6; ++k) {
                                    if (cc->positional && ((sum->float_mask >> k) & 1)) continue;
                                    if (!sum->variadic && sum->int_mask && !((sum->int_mask >> k) & 1)) continue;
                                    const u8 reg = iregs[k];
                                    if (has_addr[reg]) {
                                        add_esc(addr_off[reg]);
                                        if (sum->arg_extent[k]) add_esc_obj(addr_off[reg], sum->arg_extent[k]);
                                    }
                                }
                            } else {
                                for (u32 k = 0; k < niregs; ++k)
                                    if (has_addr[iregs[k]]) add_esc(addr_off[iregs[k]]);
                            }
                        }
                    }
                }
                if (cat == ZYDIS_CATEGORY_CALL) {
                    const u64 clob = (kind == CALLEE_GUARD_CHECK) ? 0ull
                                   : (sum ? (sum->written & cc->volatile_mask) : cc->volatile_mask);
                    for (u32 g = 0; g < 16; ++g)
                        if ((clob >> g) & 1) has_addr[g] = false;
                    track_step(d, &c, &t, &in, next);
                    continue;
                }
            }
            // 4. Storing or pushing a stack address to memory / outgoing stack argument.
            if (in.in.mnemonic == ZYDIS_MNEMONIC_PUSH && in.in.operand_count_visible >= 1 &&
                in.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                u32 ssz = 0, soff = 0;
                const int gs = gpr_of(in.op[0].reg.value, &ssz, &soff);
                if (gs >= 0 && gs != AR_BP && has_addr[gs]) add_esc(addr_off[gs]);
            } else if (in.in.operand_count_visible >= 2 && in.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       in.op[0].mem.type != ZYDIS_MEMOP_TYPE_AGEN && in.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                u32 ssz = 0, soff = 0;
                const int gs = gpr_of(in.op[1].reg.value, &ssz, &soff);
                if (gs >= 0 && !soff && ssz == ptr && has_addr[gs]) add_esc(addr_off[gs]);
            }
            // 5. Non-pointer-tracking value uses (cmp / sub / cmov / xchg / non-imm add).
            const bool is_imm_addsub = (in.in.mnemonic == ZYDIS_MNEMONIC_ADD || in.in.mnemonic == ZYDIS_MNEMONIC_SUB) &&
                                       in.in.operand_count_visible >= 2 && in.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
            if (in.in.mnemonic != ZYDIS_MNEMONIC_MOV && in.in.mnemonic != ZYDIS_MNEMONIC_LEA &&
                in.in.mnemonic != ZYDIS_MNEMONIC_PUSH && !is_imm_addsub) {
                for (u32 k = 0; k < in.in.operand_count; ++k) {
                    const XOp& o = in.op[k];
                    if (o.type != ZYDIS_OPERAND_TYPE_REGISTER || !(o.actions & ZYDIS_OPERAND_ACTION_MASK_READ)) continue;
                    u32 ssz = 0, soff = 0;
                    const int gs = gpr_of(o.reg.value, &ssz, &soff);
                    if (gs >= 0 && gs != AR_SP && gs != AR_BP && !soff && ssz == ptr && has_addr[gs])
                        add_esc(addr_off[gs]);
                }
            }
            // 6. Track stack addresses through LEA / MOV / ADD imm / SUB imm.
            bool handled = false;
            if (in.in.operand_count_visible >= 2 && in.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                u32 dsz = 0, doff = 0;
                const int gd = gpr_of(in.op[0].reg.value, &dsz, &doff);
                if (gd >= 0 && gd != AR_SP && gd != AR_BP && !doff && dsz == ptr) {
                    if (in.in.mnemonic == ZYDIS_MNEMONIC_LEA && in.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                        u32 bsz = 0, boff = 0, isz = 0, ioff = 0;
                        const int gb = gpr_of(in.op[1].mem.base, &bsz, &boff);
                        const int gi = in.op[1].mem.index != ZYDIS_REGISTER_NONE ? gpr_of(in.op[1].mem.index, &isz, &ioff) : -1;
                        if (in.op[1].mem.index == ZYDIS_REGISTER_NONE) {
                            if (gb >= 0 && t.r[gb].kind == AV_SP) {
                                const i64 off = t.r[gb].v + in.op[1].mem.disp.value;
                                has_addr[gd] = !sp_zone_of(off);
                                addr_off[gd] = off;
                            } else if (gb >= 0 && has_addr[gb]) {
                                const i64 off = addr_off[gb] + in.op[1].mem.disp.value;
                                has_addr[gd] = !sp_zone_of(off);
                                addr_off[gd] = off;
                            } else {
                                has_addr[gd] = false;
                            }
                        } else if (gb >= 0 && t.r[gb].kind == AV_SP) {
                            if (gi >= 0 && t.r[gi].kind == AV_CONST) {
                                const i64 off = t.r[gb].v + in.op[1].mem.disp.value + t.r[gi].v * in.op[1].mem.scale;
                                has_addr[gd] = !sp_zone_of(off);
                                addr_off[gd] = off;
                            } else {
                                add_esc(t.r[gb].v + in.op[1].mem.disp.value);
                                has_addr[gd] = false;
                            }
                        } else {
                            has_addr[gd] = false;
                        }
                        handled = true;
                    } else if (in.in.mnemonic == ZYDIS_MNEMONIC_MOV && in.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        u32 ssz = 0, soff = 0;
                        const int gs = gpr_of(in.op[1].reg.value, &ssz, &soff);
                        if (gs >= 0 && !soff && ssz == ptr) {
                            if (gs == AR_SP && t.r[AR_SP].kind == AV_SP && !sp_zone_of(t.r[AR_SP].v)) {
                                has_addr[gd] = true;
                                addr_off[gd] = t.r[AR_SP].v;
                            } else if (has_addr[gs]) {
                                has_addr[gd] = true;
                                addr_off[gd] = addr_off[gs];
                            } else {
                                has_addr[gd] = false;
                            }
                            handled = true;
                        }
                    } else if (is_imm_addsub) {
                        if (has_addr[gd]) {
                            const i64 iv = in.op[1].imm.is_signed ? in.op[1].imm.value.s : (i64)in.op[1].imm.value.u;
                            const i64 noff = in.in.mnemonic == ZYDIS_MNEMONIC_ADD ? addr_off[gd] + iv : addr_off[gd] - iv;
                            if (noff > -0x1000000 && noff < 0x1000000 && !sp_zone_of(noff)) addr_off[gd] = noff;
                            else has_addr[gd] = false;
                        }
                        handled = true;
                    }
                }
            }
            if (!handled) {
                for (u32 m = (u32)(in.wr & 0xFFFFu); m; m &= m - 1) has_addr[__builtin_ctz(m)] = false;
            }
            track_step(d, &c, &t, &in, next);
        }
        // Cross-block escape: stack address live into a successor that does not track it as AV_SP (e.g. loop pointer).
        const Block& blk = a->blocks[c.first_block + b];
        for (u32 g = 0; g < 16; ++g) {
            if (!has_addr[g] || g == AR_SP || g == AR_BP) continue;
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c.first_block;
                if (to >= c.nblocks || !c.entry[to].valid || c.entry[to].r[g].kind == AV_SP) continue;
                bool used = false;
                for (u32 j = c.blk_insn[to]; j < c.blk_insn[to + 1]; ++j) {
                    if ((c.insns[j].use >> g) & 1) { used = true; break; }
                    if ((c.insns[j].def >> g) & 1) break;
                }
                if (used) { add_esc(addr_off[g]); break; }
            }
        }
    }
    code_release(d, &c);
    d->arena.used = mark;
}
}  // namespace

bool decomp_function(Decompiler* d, u32 func, u32 flags, DecompOut* out) {
    decomp_out_reset(out);
    const Analysis* a = d->an;
    if (func >= a->func_count) return false;
    if (!isa_is_native(a->funcs[func].isa)) {               // MANAGED.md §2.8 (vl_decomp.cpp)
        if (d->tr && d->tr_mode == DTM_RECORD) d->tr->bad = true;       // not traced
        return decomp_function_vm(d, func, flags, out);
    }
    const bool want_stats = !d->root && !(flags & DF_TYPES_ONLY);
    arena_reset(&d->arena);
    if (!d->root) decomp_calls_begin(d);
    decomp_types_begin(d, func);
    if (d->tr)
        if (const int r = dc_trace_enter(d, func, flags, out)) return r > 0;
    const f64 t0 = want_stats ? timer_now() : 0.0;
    PirFunc* f = &d->f;
    f64 t_lift = 0, t_ssa = 0, t_opt = 0;
    if (!d->tr || !dc_trace_pir_load(d, f)) {
        f->escapes.count = 0;
        f->esc_objs.count = 0;
        pre_scan_escapes(d, f, func);
        for (u32 relift = 0;; ++relift) {
            f64 t = want_stats ? timer_now() : 0.0;
            if (!pir_lift(f, d, func)) return false;
            if (want_stats) t_lift += timer_now() - t;
            if (flags & DF_IL_LIFTED) decomp_il_text(f, &out->il[0]);
            if (want_stats) t = timer_now();
            if (!f->vm) pir_split_irreducible(f);
            pir_build_ssa(f);
            if (want_stats) { t_ssa += timer_now() - t; t = timer_now(); }
            pir_optimize(f);
            if (pir_prune_calls(f)) pir_optimize(f);
            if (!d->opt.no_idioms && pir_idioms(f)) pir_optimize(f);
            if (!f->vm && pir_prop_conds(f)) pir_optimize(f);
            if (want_stats) t_opt += timer_now() - t;
            out->stats.relifts = relift;
            if (relift < 2 && pir_find_escapes(f)) continue;
            break;
        }
        const f64 t = want_stats ? timer_now() : 0.0;
        const DecompProto* proto = (flags & DF_FORCE_VOID) ? nullptr : decomp_proto_ref(d, a->funcs[func].start);
        bool ret_chg = (flags & DF_FORCE_VOID) ? pir_fix_returns(f, RET_VOID, 0)
                     : proto                   ? pir_fix_returns(f, proto->ret, proto->ret_size)
                                               : pir_fix_returns(f, RET_UNKNOWN, 0);
        if (ret_chg) {
            pir_opt_reset(f);
            pir_dce(f);
        }
        ret_chg |= pir_join_call_outputs(f);
        if (ret_chg || f->ret_kind) pir_optimize(f);
        const u32 fold = DFO_ALL & ~d->opt.fold_off;
        if (pir_fold_readable(f, (fold & DFO_CONST) != 0, (fold & DFO_BOOL) != 0)) pir_optimize(f, false);
        if ((fold & DFO_GOTO) && !f->vm && pir_thread_jumps(f)) pir_optimize(f, false);
        pir_vsa(f);
        if (want_stats) t_opt += timer_now() - t;
        if (d->tr) dc_trace_pir_save(d, f, flags);
    }
    for (u32 i = 0; i < f->indirect.count; ++i) {
        const PirIndirect& r = f->indirect.data[i];
        DecompIndirect* o = vec_push(&out->indirect);
        if (!o) break;
        o->site = r.site;
        o->is_call = r.is_call;
        o->first = out->targets.count;
        o->count = r.count;
        for (u32 k = 0; k < r.count; ++k) vec_push(&out->targets, f->ind_targets.data[r.first + k]);
    }
    if (flags & DF_IL_SSA) decomp_il_text(f, &out->il[1]);
    DcCalleeSpec* cspec = nullptr;
    if (!d->root && !d->tr && !d->spec && d->opt.types && d->opt.threads > 1 &&
        (!(flags & DF_NO_C) || (flags & DF_IL_FINAL)) && isa_is_native(a->funcs[func].isa)) {
        cspec = decomp_speculate_callees(d, func);
    }
    const f64 t = want_stats ? timer_now() : 0.0;
    if (flags & DF_IL_FINAL) emit_function(d, out, true, &out->il[2]);
    if (!(flags & DF_NO_C)) emit_function(d, out, false, nullptr, (flags & DF_TYPES_ONLY) != 0);
    if (cspec) decomp_speculate_callees_end(d, cspec);
    if (want_stats) {
        const f64 t_emit = timer_now() - t;
        out->stats.ms_lift = t_lift * 1000.0;
        out->stats.ms_ssa = t_ssa * 1000.0;
        out->stats.ms_opt = t_opt * 1000.0;
        out->stats.ms_emit = t_emit * 1000.0;
        out->stats.ms_total = (timer_now() - t0) * 1000.0;
    }
    out->stats.insns = a->funcs[func].insn_count;
    out->stats.blocks = f->blocks.count;
    u32 live = 0;
    for (u32 i = 0; i < f->ops.count; ++i) live += !(f->ops.data[i].flags & OPF_DEAD);
    out->stats.ops = live;
    out->stats.values = f->vals.count;
    snprintf(out->warn, sizeof(out->warn), "%s", f->warn);
    if (d->tr) dc_trace_leave(d, out);
    return true;
}

u32 decomp_line_for_rva(const Analysis* an, u32 func, const DecompOut* o, Rva rva) {
    if (!o || !o->lines.count || rva == RVA_NONE) return NONE;
    const u32 nlines = o->lines.count;
    const u32 ntoks = o->toks.count;

    // Basic block containing `rva` (blocks of a function are contiguous and sorted by start).
    Rva bb_lo = RVA_NONE, bb_hi = 0;
    if (an && func < an->func_count) {
        const Func& fn = an->funcs[func];
        u32 lo = 0, hi = fn.block_count;
        while (lo < hi) {
            const u32 mid = lo + (hi - lo) / 2;
            const Block& b = an->blocks[fn.first_block + mid];
            if (rva < b.start) hi = mid;
            else if (rva >= b.start + b.size) lo = mid + 1;
            else { bb_lo = b.start; bb_hi = b.start + b.size; break; }
        }
    }

    // 1. Exact token provenance: call/inlined-call site (`tk.site == rva`) or immediate operand (`DTK_NUMBER` `tk.ref == rva`).
    for (u32 i = 0; i < nlines; ++i) {
        const DecompLine& ln = o->lines.data[i];
        const u32 end = ln.first_tok + ln.tok_count < ntoks ? ln.first_tok + ln.tok_count : ntoks;
        for (u32 k = ln.first_tok; k < end; ++k) {
            const DcTok& tk = o->toks.data[k];
            if (tk.site == rva || (tk.kind == DTK_NUMBER && tk.ref == rva)) return i;
        }
    }

    // Outgoing non-jump xrefs from `rva` (e.g. `lea reg, [rip+data]` folded into V_CONST in a later statement).
    Rva xto[8];
    u32 nxto = 0;
    if (an) {
        u32 first = 0;
        const u32 n = an_xrefs_from(an, rva, &first);
        for (u32 i = 0; i < n && nxto < ARRAY_COUNT(xto); ++i) {
            const Xref& x = an->xrefs[an->xrefs_by_from[first + i]];
            if (x.kind == XREF_JUMP || x.to == RVA_NONE) continue;
            xto[nxto++] = x.to;
        }
    }

    auto line_mentions_xto = [&](u32 i) -> bool {
        if (!nxto) return false;
        const DecompLine& ln = o->lines.data[i];
        if (i == 0 && ln.lo == RVA_NONE) return false;      // skip function signature
        const u32 end = ln.first_tok + ln.tok_count < ntoks ? ln.first_tok + ln.tok_count : ntoks;
        for (u32 k = ln.first_tok; k < end; ++k) {
            const DcTok& tk = o->toks.data[k];
            if (tk.kind != DTK_GLOBAL && tk.kind != DTK_STRING && tk.kind != DTK_FUNC && tk.kind != DTK_LABEL) continue;
            for (u32 j = 0; j < nxto; ++j)
                if (tk.ref == xto[j]) return true;
        }
        return false;
    };

    // 2. Exact narrowest `[lo, hi)` containment.
    u32 exact = NONE, exact_sz = 0xFFFFFFFFu;
    for (u32 i = 0; i < nlines; ++i) {
        const DecompLine& ln = o->lines.data[i];
        if (ln.lo == RVA_NONE || rva < ln.lo || rva >= ln.hi || ln.hi - ln.lo >= exact_sz) continue;
        exact = i;
        exact_sz = ln.hi - ln.lo;
    }
    if (exact != NONE && (!nxto || line_mentions_xto(exact))) return exact;

    // 3. Outgoing xref target match (resolves folded `lea`/`mov` xrefs, phi copies with lo == RVA_NONE, and
    // interleaved or compound statements whose [lo, hi) span covers `rva` without mentioning `x.to`).
    if (nxto) {
        const bool exact_is_own_stmt = exact != NONE && o->lines.data[exact].lo == rva && exact_sz <= 15;
        u32 best = NONE;
        bool best_in = false, best_bb = false, best_fwd = false;
        u32 best_dist = 0xFFFFFFFFu, best_sz = 0xFFFFFFFFu;
        for (u32 i = 0; i < nlines; ++i) {
            if (!line_mentions_xto(i)) continue;
            const DecompLine& ln = o->lines.data[i];
            const bool has_addr = ln.lo != RVA_NONE;
            const bool contains = has_addr && rva >= ln.lo && rva < ln.hi;
            // If `rva` is the exact start of a single-instruction statement, only override it with another
            // line that also contains `rva` and mentions the xref target.
            if (exact_is_own_stmt && !contains) continue;
            const u32 sz = has_addr && ln.hi > ln.lo ? ln.hi - ln.lo : 0xFFFFFFFFu;
            const bool in_bb = has_addr && bb_lo != RVA_NONE && ln.lo >= bb_lo && ln.lo < bb_hi;
            u32 dist = 0x7FFFFFFFu;
            bool fwd = false;
            if (has_addr) {
                if (contains) { dist = 0; fwd = true; }
                else if (ln.lo >= rva) { dist = ln.lo - rva; fwd = true; }
                else { dist = rva - ln.hi + 1; fwd = false; }
            }
            bool better = best == NONE;
            if (!better && contains != best_in) better = contains;
            else if (!better && in_bb != best_bb) better = in_bb;
            else if (!better && dist != best_dist) better = dist < best_dist;
            else if (!better && fwd != best_fwd) better = fwd;
            else if (!better && sz < best_sz) better = true;
            if (better) { best = i; best_in = contains; best_bb = in_bb; best_dist = dist; best_fwd = fwd; best_sz = sz; }
        }
        if (best != NONE) return best;
    }

    if (exact != NONE) return exact;

    // 4. Nearest statement line by address: prefer same basic block, and lines at/after `rva` (setup precedes use).
    u32 best = NONE;
    bool best_bb = false, best_fwd = false;
    u32 best_dist = 0xFFFFFFFFu;
    for (u32 i = 0; i < nlines; ++i) {
        const DecompLine& ln = o->lines.data[i];
        if (ln.lo == RVA_NONE) continue;
        const bool in_bb = bb_lo != RVA_NONE && ln.lo >= bb_lo && ln.lo < bb_hi;
        const bool fwd = ln.lo >= rva;
        const u32 dist = fwd ? ln.lo - rva : (rva >= ln.hi ? rva - ln.hi + 1 : 0);
        bool better = best == NONE;
        if (!better && in_bb != best_bb) better = in_bb;
        else if (!better && in_bb && fwd != best_fwd) better = fwd;
        else if (!better && dist != best_dist) better = dist < best_dist;
        else if (!better && fwd != best_fwd) better = fwd;
        if (better) { best = i; best_bb = in_bb; best_fwd = fwd; best_dist = dist; }
    }
    return best;
}
