#pragma once
// Annotation porting between two program databases over a DiffResult (Ghidra Version Tracking style): the user names,
// comments and prototypes of one side's database are mapped with diff_port_annotations and written into the other
// side's database as one undo step. Used by the port_annotations command and the GUI Diff window.
#include "db/db.h"
#include "diff/diff.h"

enum PortAction : u8 {
    PA_SET,               // target has nothing (or only an automatic name): will be / was written
    PA_SAME,              // target already shows this value
    PA_CONFLICT,          // target has a different user value (written only with `overwrite`)
    PA_NAME_TAKEN,        // the name already belongs to another address in the target
    PA_UNMAPPED,          // no counterpart in the target
    PA_COUNT
};
const char* port_action_name(u8 action);

struct PortItem {
    Rva src, dst;                 // dst = RVA_NONE when unmapped
    u8 table, sub;                // UserTableId (UT_NAME / UT_COMMENT / UT_PROTO), comment kind
    u8 status;                    // PortStatus (exact / changed / unmapped)
    u8 action;                    // PortAction
    f32 confidence;
    const char* text;             // value in the source database
    const char* existing;         // target's current user value (PA_CONFLICT), else null
};

struct DbPort {
    Vec<PortItem> items;          // in source table order (names, comments, prototypes; by address)
    u32 counts[PA_COUNT];
    u32 applied;                  // edits written (0 without `apply`)
};

// Ports from side A's database to side B's (from_b = false), or from B to A (from_b = true). `src_db` belongs to the
// source side, `dst_db` to the target side; both must describe the analyses in `r` (same binaries). With `apply`,
// PA_SET items (and PA_CONFLICT ones when `overwrite`) are written to dst_db as one undo step with source `src`.
bool diff_port_db(const DiffResult* r, bool from_b, const Database* src_db, Database* dst_db, bool apply, bool overwrite, u8 src,
                  DbPort* out);
void diff_port_db_free(DbPort* p);

// A copy of `r` with the sides exchanged (A <-> B), sharing the feature sets. Free with diff_swapped_free (not diff_free).
void diff_swapped(const DiffResult* r, DiffResult* out);
void diff_swapped_free(DiffResult* s);
