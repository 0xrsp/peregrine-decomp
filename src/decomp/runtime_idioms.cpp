// Shared native-runtime CTree readability pass (runtime_idioms.h, DFO_RUNTIME):
//   1. Single-use metadata / class-constructor init guards:
//        if (!byte_X) { il2cpp_codegen_initialize_*(...); byte_X = 1; }
//        RhpEnsureClassConstructorRun(...);
//   2. Pure noreturn null / bounds / type-check throw guards:
//        if (!x) il2cpp_codegen_raise_null_reference_exception();
//        if (i >= n) RhpThrowIndexOutOfRange();
//        if (i >= n) ImplicitExceptions.throwIndexOutOfBounds();
//   3. GraalVM card-table byte-store write barriers:
//        *(uint8_t *)((ptr >> 9) + base) = 0;
#include "decomp/runtime_idioms.h"
#include <string.h>

namespace {

constexpr u32 MAX_DEPTH = 256;

const char* tok_text(const CTree* t, u32 k) {
    return t->pool->data + t->toks.data[k].text;
}

bool tok_is_ws(const DcTok& tk) {
    return tk.kind == DTK_SPACE || tk.kind == DTK_NEWLINE || tk.kind == DTK_COMMENT;
}

bool tok_eq(const CTree* t, u32 k, const char* s) {
    return !strcmp(tok_text(t, k), s);
}

const char* strip_sym_prefix(const char* name) {
    if (!name) return "";
    if (!strncmp(name, "__imp_", 6)) name += 6;
    else if (!strncmp(name, "imp_", 4)) name += 4;
    if (!strncmp(name, "j_", 2)) name += 2;
    while (*name == '_') ++name;
    return name;
}

bool is_init_helper_name(const char* raw) {
    if (!raw || !raw[0]) return false;
    const char* s = strip_sym_prefix(raw);
    if (!strncmp(s, "il2cpp_codegen_initialize_", 26) || !strncmp(s, "il2cpp_codegen_init_", 20) ||
        !strcmp(s, "il2cpp_runtime_class_init") || !strncmp(s, "il2cpp_runtime_class_init_", 26))
        return true;
    if (!strcmp(s, "RhpEnsureClassConstructorRun") || !strncmp(s, "RhpEnsureClassConstructorRun", 28) ||
        strstr(s, "EnsureClassConstructorRun") != nullptr || strstr(s, "RunClassConstructor") != nullptr)
        return true;
    return false;
}

bool is_implicit_throw_name(const char* raw) {
    if (!raw || !raw[0]) return false;
    const char* s = strip_sym_prefix(raw);
    if (!strncmp(s, "il2cpp_codegen_raise_null_reference", 35) ||
        !strncmp(s, "il2cpp_codegen_raise_index_out_of_range", 39) ||
        !strncmp(s, "il2cpp_codegen_raise_out_of_bounds", 34) ||
        !strncmp(s, "il2cpp_codegen_raise_divide_by_zero", 35) ||
        !strncmp(s, "il2cpp_codegen_raise_overflow", 29) ||
        !strncmp(s, "il2cpp_codegen_raise_invalid_cast", 33) ||
        !strncmp(s, "il2cpp_codegen_raise_array_type_mismatch", 40) ||
        strstr(s, "raise_null_ref") != nullptr)
        return true;
    if (!strcmp(s, "RhpThrowIndexOutOfRange") || !strcmp(s, "RhpThrowNullReference") ||
        !strcmp(s, "RhpThrowOverflow") || !strcmp(s, "RhpThrowDivideByZero") ||
        !strcmp(s, "RhpThrowInvalidCast") || !strcmp(s, "RhpThrowArrayTypeMismatch") ||
        !strcmp(s, "CORINFO_HELP_RNGCHKFAIL") || !strcmp(s, "CORINFO_HELP_OVERFLOW") ||
        !strcmp(s, "JIT_RngChkFail") ||
        strstr(s, "ThrowIndexOutOfRangeException") != nullptr ||
        strstr(s, "ThrowNullReferenceException") != nullptr)
        return true;
    if (strstr(s, "ImplicitExceptions") != nullptr && strstr(s, "throw") != nullptr)
        return true;
    if (strstr(s, "throwIndexOutOfBounds") != nullptr || strstr(s, "throwNullPointerException") != nullptr ||
        strstr(s, "throwArrayIndexOutOfBounds") != nullptr || strstr(s, "throwClassCastException") != nullptr ||
        strstr(s, "throwDivisionByZero") != nullptr)
        return true;
    return false;
}

// Extracts the sole called function name in a token run (returns null if 0 or >1 calls).
const char* sole_call_name(const CTree* t, u32 run) {
    if (run == NONE) return nullptr;
    const CRun& r = t->runs.data[run];
    const char* found = nullptr;
    for (u32 k = r.t0; k < r.t1; ++k) {
        const DcTok& tk = t->toks.data[k];
        if (tk.kind == DTK_FUNC) {
            if (found) return nullptr;
            found = tok_text(t, k);
        }
    }
    return found;
}

struct FlagRef {
    u8 kind;            // DTK_GLOBAL or DTK_VAR
    u32 ref;
    const char* name;
};

bool same_flag(const FlagRef& a, const CTree* t, u32 k) {
    const DcTok& tk = t->toks.data[k];
    if (tk.kind != a.kind) return false;
    if (a.ref != NONE && tk.ref != NONE) return a.ref == tk.ref;
    return a.name && !strcmp(a.name, tok_text(t, k));
}

bool is_zero_tok(const CTree* t, u32 k) {
    const DcTok& tk = t->toks.data[k];
    if (tk.kind != DTK_NUMBER && tk.kind != DTK_KEYWORD) return false;
    const char* s = tok_text(t, k);
    return !strcmp(s, "0") || !strcmp(s, "0x0") || !strcmp(s, "0u") || !strcmp(s, "0U") ||
           !strcmp(s, "0L") || !strcmp(s, "0ULL") || !strcmp(s, "false") || !strcmp(s, "'\\0'");
}

bool is_one_tok(const CTree* t, u32 k) {
    const DcTok& tk = t->toks.data[k];
    if (tk.kind != DTK_NUMBER && tk.kind != DTK_KEYWORD) return false;
    const char* s = tok_text(t, k);
    return !strcmp(s, "1") || !strcmp(s, "0x1") || !strcmp(s, "1u") || !strcmp(s, "1U") || !strcmp(s, "true");
}

// Checks if `run` is a simple zero-test of a single flag variable/global:
// `!flag`, `flag == 0`, `0 == flag`, `!(flag & 1)`, `(flag & 1) == 0`.
bool extract_init_guard_flag(const CTree* t, u32 run, FlagRef* out) {
    if (run == NONE || ct_run_has_call(t, run)) return false;
    const CRun& r = t->runs.data[run];
    u32 idx[16];
    u32 n = 0;
    for (u32 k = r.t0; k < r.t1; ++k) {
        if (tok_is_ws(t->toks.data[k])) continue;
        if (n >= ARRAY_COUNT(idx)) return false;
        idx[n++] = k;
    }
    // Strip matching outer parentheses.
    u32 lo = 0, hi = n;
    while (hi - lo >= 2 && tok_eq(t, idx[lo], "(") && tok_eq(t, idx[hi - 1], ")")) {
        int depth = 0;
        bool wraps = true;
        for (u32 i = lo; i + 1 < hi; ++i) {
            if (tok_eq(t, idx[i], "(")) ++depth;
            else if (tok_eq(t, idx[i], ")")) { --depth; if (depth == 0) { wraps = false; break; } }
        }
        if (!wraps) break;
        ++lo; --hi;
    }
    const u32 len = hi - lo;
    auto set_flag = [&](u32 k) -> bool {
        const DcTok& tk = t->toks.data[k];
        if (tk.kind != DTK_GLOBAL && tk.kind != DTK_VAR) return false;
        *out = { tk.kind, tk.ref, tok_text(t, k) };
        return true;
    };
    // `!flag`
    if (len == 2 && tok_eq(t, idx[lo], "!")) return set_flag(idx[lo + 1]);
    // `flag == 0` or `0 == flag`
    if (len == 3 && tok_eq(t, idx[lo + 1], "==")) {
        if (is_zero_tok(t, idx[lo + 2])) return set_flag(idx[lo]);
        if (is_zero_tok(t, idx[lo])) return set_flag(idx[lo + 2]);
    }
    // `!(flag & 1)` or `(flag & 1) == 0`
    if (len == 6 && tok_eq(t, idx[lo], "!") && tok_eq(t, idx[lo + 1], "(") &&
        tok_eq(t, idx[lo + 3], "&") && is_one_tok(t, idx[lo + 4]) && tok_eq(t, idx[lo + 5], ")"))
        return set_flag(idx[lo + 2]);
    if (len == 7 && tok_eq(t, idx[lo], "(") && tok_eq(t, idx[lo + 2], "&") && is_one_tok(t, idx[lo + 3]) &&
        tok_eq(t, idx[lo + 4], ")") && tok_eq(t, idx[lo + 5], "==") && is_zero_tok(t, idx[lo + 6]))
        return set_flag(idx[lo + 1]);
    return false;
}

// Counts occurrences of `flag` in `node` and its descendants, skipping subtree `skip`.
u32 count_flag_outside(const CTree* t, u32 node, u32 skip, const FlagRef& flag, u32 depth = 0) {
    if (node == NONE || node == skip || depth > MAX_DEPTH) return 0;
    u32 hits = 0;
    const CNode& cn = t->nodes.data[node];
    for (u32 i = 0; i < 3; ++i) {
        if (cn.e[i] == NONE) continue;
        const CRun& r = t->runs.data[cn.e[i]];
        for (u32 k = r.t0; k < r.t1; ++k)
            if (same_flag(flag, t, k)) ++hits;
    }
    for (u32 c = ct_first_live(t, node); c != NONE; c = ct_next_live(t, c))
        hits += count_flag_outside(t, c, skip, flag, depth + 1);
    return hits;
}

bool is_flag_set_stmt(const CTree* t, const CNode& st, const FlagRef& flag) {
    if (st.kind != CS_STMT || st.e[0] == NONE || st.e[1] == NONE || st.e[2] == NONE) return false;
    if (ct_run_has_call(t, st.e[0]) || ct_run_has_call(t, st.e[2])) return false;
    // LHS must be just `flag`.
    const CRun& lhs = t->runs.data[st.e[0]];
    u32 lcnt = 0, ltok = 0;
    for (u32 k = lhs.t0; k < lhs.t1; ++k) {
        if (tok_is_ws(t->toks.data[k])) continue;
        ltok = k;
        ++lcnt;
    }
    if (lcnt != 1 || !same_flag(flag, t, ltok)) return false;
    // Op must be `=` or `|=`.
    const CRun& op = t->runs.data[st.e[1]];
    u32 ocnt = 0;
    bool ok_op = false;
    for (u32 k = op.t0; k < op.t1; ++k) {
        if (tok_is_ws(t->toks.data[k])) continue;
        ok_op = tok_eq(t, k, "=") || tok_eq(t, k, "|=");
        ++ocnt;
    }
    if (ocnt != 1 || !ok_op) return false;
    // RHS must be `1` / `true`.
    const CRun& rhs = t->runs.data[st.e[2]];
    u32 rcnt = 0, rtok = 0;
    for (u32 k = rhs.t0; k < rhs.t1; ++k) {
        if (tok_is_ws(t->toks.data[k])) continue;
        rtok = k;
        ++rcnt;
    }
    return rcnt == 1 && is_one_tok(t, rtok);
}

bool is_init_guard_if(const CTree* t, u32 body_root, u32 if_node) {
    const CNode& cn = t->nodes.data[if_node];
    if (cn.kind != CS_IF) return false;
    const u32 nx = ct_next_live(t, if_node);
    if (nx != NONE && t->nodes.data[nx].kind == CS_ELSE && ct_live_count(t, nx) > 0) return false;
    FlagRef flag = {};
    if (!extract_init_guard_flag(t, cn.e[0], &flag)) return false;
    u32 nstmts = 0, ninit = 0;
    for (u32 c = ct_first_live(t, if_node); c != NONE; c = ct_next_live(t, c)) {
        if (++nstmts > 8) return false;
        const CNode& st = t->nodes.data[c];
        if (st.kind != CS_STMT) return false;
        if (is_flag_set_stmt(t, st, flag)) continue;
        if (st.e[0] == NONE && st.e[2] != NONE) {
            const char* fn = sole_call_name(t, st.e[2]);
            if (fn && is_init_helper_name(fn)) { ++ninit; continue; }
        }
        return false;
    }
    if (!ninit) return false;
    return count_flag_outside(t, body_root, if_node, flag) == 0;
}

bool is_standalone_init_stmt(const CTree* t, u32 node) {
    const CNode& st = t->nodes.data[node];
    if (st.kind != CS_STMT || st.e[0] != NONE || st.e[2] == NONE) return false;
    const char* fn = sole_call_name(t, st.e[2]);
    return fn && is_init_helper_name(fn);
}

bool is_pure_throw_guard(const CTree* t, u32 if_node) {
    const CNode& cn = t->nodes.data[if_node];
    if (cn.kind != CS_IF || cn.e[0] == NONE || ct_run_has_call(t, cn.e[0])) return false;
    u32 nstmts = 0;
    u32 last = NONE;
    for (u32 c = ct_first_live(t, if_node); c != NONE; c = ct_next_live(t, c)) {
        if (++nstmts > 3) return false;
        const CNode& st = t->nodes.data[c];
        if (st.kind != CS_STMT) return false;
        last = c;
    }
    if (last == NONE) return false;
    // Preceding statements (if any) must be pure local variable assignments (no calls, no memory writes).
    for (u32 c = ct_first_live(t, if_node); c != last; c = ct_next_live(t, c)) {
        const CNode& st = t->nodes.data[c];
        if (!(st.flags & CSF_SET) || ct_run_has_call(t, st.e[2])) return false;
    }
    const CNode& tail = t->nodes.data[last];
    if (tail.e[0] != NONE || tail.e[2] == NONE) return false;
    const char* fn = sole_call_name(t, tail.e[2]);
    if (!fn || !is_implicit_throw_name(fn)) return false;
    return (tail.flags & CSF_NORET) != 0 || nstmts == 1;
}

bool is_zero_rhs(const CTree* t, u32 run) {
    if (run == NONE || ct_run_has_call(t, run)) return false;
    const CRun& r = t->runs.data[run];
    // Allow `0` or `(uint8_t)0` / `(unsigned char)0`.
    u32 last = NONE;
    bool has_op = false;
    for (u32 k = r.t0; k < r.t1; ++k) {
        const DcTok& tk = t->toks.data[k];
        if (tok_is_ws(tk)) continue;
        if (tk.kind == DTK_VAR || tk.kind == DTK_PARAM || tk.kind == DTK_GLOBAL || tk.kind == DTK_FUNC) return false;
        if (tk.kind == DTK_PUNCT) {
            const char* s = tok_text(t, k);
            if (strcmp(s, "(") && strcmp(s, ")") && strcmp(s, "*")) has_op = true;
        }
        last = k;
    }
    return !has_op && last != NONE && is_zero_tok(t, last);
}

// Matches GraalVM card-table dirtying byte store: `*(uint8_t *)((ptr >> 9) + base) = 0;` or `base[ptr >> 9] = 0;`.
bool is_card_table_barrier(const CTree* t, u32 node) {
    const CNode& st = t->nodes.data[node];
    if (st.kind != CS_STMT || st.e[0] == NONE || st.e[1] == NONE || st.e[2] == NONE) return false;
    if (ct_run_has_call(t, st.e[0]) || ct_run_has_call(t, st.e[2])) return false;
    // Operator must be `=`.
    const CRun& op = t->runs.data[st.e[1]];
    u32 ocnt = 0;
    bool eq = false;
    for (u32 k = op.t0; k < op.t1; ++k) {
        if (tok_is_ws(t->toks.data[k])) continue;
        eq = tok_eq(t, k, "=");
        ++ocnt;
    }
    if (ocnt != 1 || !eq || !is_zero_rhs(t, st.e[2])) return false;
    // LHS must be a byte dereference / index with `>> 9` (or `>> 0x9`).
    const CRun& lhs = t->runs.data[st.e[0]];
    bool has_shr9 = false, has_byte_type = false, has_deref_or_idx = false;
    for (u32 k = lhs.t0; k < lhs.t1; ++k) {
        const DcTok& tk = t->toks.data[k];
        if (tok_is_ws(tk)) continue;
        const char* s = tok_text(t, k);
        if (tk.kind == DTK_PUNCT && (!strcmp(s, "*") || !strcmp(s, "["))) has_deref_or_idx = true;
        if (tk.kind == DTK_TYPE || tk.kind == DTK_KEYWORD) {
            if (!strcmp(s, "uint8_t") || !strcmp(s, "int8_t") || !strcmp(s, "char") ||
                !strcmp(s, "unsigned char") || !strcmp(s, "signed char") || !strcmp(s, "u8") || !strcmp(s, "BYTE"))
                has_byte_type = true;
        }
        if (tk.kind == DTK_PUNCT && !strcmp(s, ">>")) {
            u32 j = k + 1;
            while (j < lhs.t1 && tok_is_ws(t->toks.data[j])) ++j;
            if (j < lhs.t1 && t->toks.data[j].kind == DTK_NUMBER) {
                const char* ns = tok_text(t, j);
                if (!strcmp(ns, "9") || !strcmp(ns, "0x9") || !strcmp(ns, "0x09") || !strcmp(ns, "9u"))
                    has_shr9 = true;
            }
        }
    }
    return has_shr9 && has_deref_or_idx && (has_byte_type || ct_run_reads_memory(t, st.e[0]));
}

bool walk(CTree* t, u32 body_root, u32 parent, u32 depth) {
    if (parent == NONE || depth > MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        const CNode& cn = t->nodes.data[c];
        if (cn.kind == CS_IF) {
            if (is_init_guard_if(t, body_root, c)) {
                if (nx != NONE && t->nodes.data[nx].kind == CS_ELSE) ct_unlink(t, nx);
                ct_unlink(t, c);
                changed = true;
                c = ct_first_live(t, parent);       // restart scan safely after unlinking c (+ optional else)
                continue;
            }
            if (is_pure_throw_guard(t, c)) {
                if (nx != NONE && t->nodes.data[nx].kind == CS_ELSE) {
                    const u32 prev = ct_prev_live(t, c);
                    ct_unlink(t, nx);
                    ct_move_children(t, nx, parent, prev);
                }
                ct_unlink(t, c);
                changed = true;
                c = ct_first_live(t, parent);
                continue;
            }
            const u32 had_children = ct_live_count(t, c);
            if (walk(t, body_root, c, depth + 1)) changed = true;
            // If card-table / init folding emptied a side-effect-free `if` with no `else`, drop the empty `if`.
            const u32 nx2 = ct_next_live(t, c);
            if (had_children && ct_live_count(t, c) == 0 && (nx2 == NONE || t->nodes.data[nx2].kind != CS_ELSE) &&
                !ct_run_has_call(t, t->nodes.data[c].e[0])) {
                ct_unlink(t, c);
                changed = true;
                c = nx2;
                continue;
            }
            c = nx2;
            continue;
        }
        if (cn.kind == CS_STMT) {
            if (is_standalone_init_stmt(t, c) || is_card_table_barrier(t, c)) {
                ct_unlink(t, c);
                changed = true;
                c = nx;
                continue;
            }
        } else {
            if (walk(t, body_root, c, depth + 1)) changed = true;
        }
        c = nx;
    }
    return changed;
}

}  // namespace

bool cpass_runtime_idioms(CTree* t, u32 body) {
    if (!t || t->il || body == NONE || body >= t->nodes.count) return false;
    return walk(t, body, body, 0);
}
