#pragma once
// Internal to decomp/: the statement tree between structuring and printing (DESIGN.md §6.6 "Output passes").
// The structurer (emit.cpp) builds nodes whose expressions are token runs; the readability passes (cpasses.cpp)
// rewrite the tree (for loops, ternaries, guard clauses, gotos, declaration placement); the printer (ctree.cpp) lays
// it out as DecompOut tokens + lines (indentation, braces, else-if chains, the line map).
#include "decomp/decomp.h"

enum CsKind : u8 {
    CS_ROOT,                        // children at depth 0, no braces (struct definitions, header, body)
    CS_BLOCK,                       // { children }
    CS_STMT,                        // e0 e1 e2 ;  (assignment: lhs, operator, rhs; expression statement: e2 only)
    CS_RETURN,                      // return e0;
    CS_GOTO,                        // goto e0;  (target = block)
    CS_BREAK, CS_CONTINUE,
    CS_LABEL,                       // e0:  (target = block), column 0
    CS_IF,                          // if (e0) { children }   e1 = the negated condition; an ELSE sibling may follow
    CS_ELSE,                        // else { children }
    CS_WHILE,                       // while (e0) { children }
    CS_DO,                          // do { children } while (e0);
    CS_FOR,                         // for (e0; e1; e2) { children }
    CS_SWITCH,                      // switch (e0) { children: CASE nodes }
    CS_CASE,                        // e0: then the children one level deeper (no braces)
    CS_TRY,                         // e0 { children }  (try / __try), HANDLER siblings follow
    CS_HANDLER,                     // } e0 { children }  (catch (T) / __except (f) / __finally)
    CS_COMMENT,                     // e0 (one line)
    CS_RAW,                         // e0 printed as is, `indent` extra levels (header, struct definitions, inlined text)
    CS_DECL,                        // declaration of `var`
};

enum CsFlags : u16 {
    CSF_SET = 2,                    // STMT: `var = e2`, the lhs is exactly the variable
    CSF_STEP = 4,                   // STMT: var++ / var-- / var += c / var -= c
    CSF_NORET = 8,                  // STMT: a call that does not return (ends the path like a jump)
    CSF_ONELINE = 16,               // CASE: its single child on the case line
    CSF_BLANK = 32,                 // a blank line before the node
    CSF_DECL = 64,                  // STMT (CSF_SET) / FOR (init): printed as the declaration of `var`
    CSF_IMPURE = 128,               // runs contain calls (side effects)
    CSF_BRACES = 256,               // IF: never the one-line form
    CSF_INLINED = 512,              // BLOCK / RAW: text of an inlined callee
    CSF_CHAIN = 1024,               // ELSE: may print as `else if` (DFO_ELSEIF)
};

enum CsVarFlags : u8 {
    CVF_TOP = 1,                    // declared at the top of the function (address taken, array, pinned)
    CVF_PARAM = 2,                  // declared in the header
    CVF_PREDECL = 4,                // declared by text spliced in (inlined callee bodies)
    CVF_USED = 8,                   // occurs in the output (declaration placement)
    CVF_SLOT = 16,                  // a stack slot other variables name too (its stores are never dead)
    CVF_FNPTR = 32,                 // function-pointer decl: type ends at '*', suffix is ')(...)' (no space before name)
};

struct CNode {
    u8 kind;                        // CsKind
    u16 flags;                      // CsFlags
    u32 parent, first, last, next, prev;
    u32 e[3];                       // token runs (CTree.runs) or NONE
    u32 tail;                       // run printed after the statement on the same line (comments)
    u32 var;                        // STMT with CSF_SET / CSF_STEP, FOR (its init's variable), DECL
    u32 target;                     // GOTO / LABEL: block id; WHILE / DO / FOR: loop header block
    u32 indent;                     // RAW: extra levels
    Rva lo, hi;                     // instruction range of the line (statement / header), RVA_NONE = none
    Rva tlo, thi;                   // DO: the `} while (c);` line
    Rva il_addr;                    // IL text: address column of the statement
};

struct CRun {
    u32 t0, t1;                     // CTree.toks[t0, t1)
};

struct CVar {
    u8 flags;                       // CsVarFlags
    u32 type;                       // run: declared type tokens
    u32 name;                       // run: the name token
    u32 suffix;                     // run: array suffix ("[64]") or NONE
    u32 cmt;                        // run: comment after a top declaration ("// [sp-18h]") or NONE
    u32 phi_first, phi_count;       // CTree.phi_blocks: blocks where the variable's web has a live phi
};

struct CtIntern {                   // a short text already in the pool (CTree.intern)
    u64 key;                        // its bytes, zero-padded (at most 7)
    u32 off;                        // pool offset
    u32 gen;                        // CTree.gen it belongs to (older ones are stale)
};

struct CtDeclScratch {             // ct_place_decls' tables, kept between functions
    Vec<u32> pre, post, order, first, scope, occ, occ_first, occ_count, pairs, gotos, label_node, top_vars;
    Vec<u8> in_try, in_handler, eh;
};

struct CTree {
    Vec<CNode> nodes;
    Vec<CRun> runs;
    Vec<DcTok> toks;                // tokens of every run; text in *pool
    Vec<CVar> vars;                 // per decompiler variable id
    Vec<u32> phi_blocks;
    Vec<char>* pool;                // DecompOut.pool
    u32 root, body;                 // CS_ROOT, the function body (CS_BLOCK)
    u32 cur;                        // building: the node new children go to
    bool il;                        // IL text: flat, every label printed, address column
    u32 gen;                        // bumped by ct_reset: the pool may be another one
    CtIntern intern[256];           // short token texts (punctuation, keywords, small numbers) shared in the pool
    CtDeclScratch ds;
};

void ct_reset(CTree* t, Vec<char>* pool, bool il);
void ct_free(CTree* t);

// ---- building ----
u32 ct_text_n(CTree* t, const char* s, u32 n);                          // pool offset of the n bytes at s (short ones shared)
void ct_tok_n(CTree* t, u8 kind, const char* s, u32 n, u32 ref = NONE, Rva site = RVA_NONE);
inline u32 ct_text(CTree* t, const char* s) { return ct_text_n(t, s, (u32)strlen(s)); }
inline void ct_tok(CTree* t, u8 kind, const char* s, u32 ref = NONE, Rva site = RVA_NONE) {
    ct_tok_n(t, kind, s, (u32)strlen(s), ref, site);
}
u32 ct_add(CTree* t, u8 kind);                                          // new last child of t->cur
u32 ct_new(CTree* t, u8 kind);                                          // detached node
void ct_push(CTree* t, u32 node);                                       // children go to `node`
void ct_pop(CTree* t);
inline u32 ct_mark(const CTree* t) { return t->toks.count; }
u32 ct_run(CTree* t, u32 from);                                          // run of the tokens since `from`, NONE if empty
u32 ct_run_copy(CTree* t, u32 run);                                      // a copy at the end of toks
// tree edits
void ct_unlink(CTree* t, u32 n);
void ct_insert_before(CTree* t, u32 at, u32 n);
void ct_insert_after(CTree* t, u32 at, u32 n);
void ct_append(CTree* t, u32 parent, u32 n);
void ct_move_children(CTree* t, u32 from, u32 to_parent, u32 after);   // after = NONE: at the front
// Children in order (removed nodes are unlinked: every linked node is live).
inline u32 ct_first_live(const CTree* t, u32 parent) { return t->nodes.data[parent].first; }
inline u32 ct_last_live(const CTree* t, u32 parent) { return t->nodes.data[parent].last; }
inline u32 ct_next_live(const CTree* t, u32 n) { return t->nodes.data[n].next; }
inline u32 ct_prev_live(const CTree* t, u32 n) { return t->nodes.data[n].prev; }
u32 ct_live_count(const CTree* t, u32 parent);

// ---- run queries ----
inline u32 ct_run_len(const CTree* t, u32 run) { return run == NONE ? 0 : t->runs.data[run].t1 - t->runs.data[run].t0; }
bool ct_run_has_var(const CTree* t, u32 run, u32 var);
bool ct_run_has_call(const CTree* t, u32 run);                           // a function call (side effects)
bool ct_run_reads_memory(const CTree* t, u32 run);                       // a dereference / field / index
bool ct_runs_equal(const CTree* t, u32 a, u32 b);
int ct_run_prec(const CTree* t, u32 run);                                // precedence of the outermost operator (emit.cpp Prec)
u32 ct_run_chars(const CTree* t, u32 run);
bool ct_node_has_var(const CTree* t, u32 n, u32 var);                    // in the node's own runs

// ---- passes (cpasses.cpp) and printing ----
void ct_passes(CTree* t, u32 fold);                                       // DecompFold bits that are on
void ct_place_decls(CTree* t, bool top, bool keep_unused);    // keep_unused: unused variables declared at the top
void ct_print(CTree* t, DecompOut* out);
