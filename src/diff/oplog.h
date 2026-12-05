#pragma once
// Collaboration without a server (DESIGN.md §6.17): two users' annotation op logs (exported from their databases)
// are merged by (rva, kind). Ops both logs contain (shared history) count once; a key that both users changed
// independently to different final values is a conflict, resolved last-writer-wins and listed for the user.
#include "core/types.h"
#include "zc/vec.h"

struct AnnOp {
    u64 time;                     // timestamp (any monotonic unit, e.g. FILETIME)
    Rva rva;
    u8 kind;                      // AnnKind (diff.h) or a database op kind; only compared for equality
    const char* author;
    const char* value;            // null = annotation removed
};

struct OpConflict {
    Rva rva;
    u8 kind;
    u8 winner;                    // 0 = a, 1 = b (later op, ties by author / value)
    AnnOp a, b;                   // each side's final op for the key
};

struct OpMerge {
    Vec<AnnOp> ops;               // union of both logs without duplicates, ordered by (time, author, rva, kind)
    Vec<OpConflict> conflicts;    // ordered by (rva, kind)
    u32 shared;                   // ops present in both logs
};

// Pointers inside the result refer to the input strings. Deterministic.
bool oplog_merge(const AnnOp* a, u32 na, const AnnOp* b, u32 nb, OpMerge* out);
void oplog_merge_free(OpMerge* m);
// Final value per (rva, kind) after replaying `ops` in order: the last op of each key, sorted by (rva, kind).
// Removed annotations (value null) are dropped unless keep_removed. Returns the count written to `out` (room for n).
u32 oplog_final_state(const AnnOp* ops, u32 n, AnnOp* out, bool keep_removed = false);
