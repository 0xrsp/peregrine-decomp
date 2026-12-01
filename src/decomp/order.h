#pragma once
// Internal to decomp/: the block order the structurer walks (DESIGN.md §6.6 "Structuring").
#include "ir/pir.h"

// Reorders `order` (the reachable blocks, entry first) for structuring: a topological order of the forward edges
// (every block after all of its non-loop predecessors) with loop bodies contiguous after their header and a loop's
// exit from its last block right after it. Among the blocks that may come next: one testing the same `key` value as
// a predecessor (compare trees stay together), then the most `group` bits shared with the previous block (EH regions
// stay together), then the one whose immediate dominator came last (a region is finished before its siblings), then
// the lowest block index (address order).
// `live`: per PirFunc.succs slot, whether the edge is taken at all. `group` (per block, may be null): bit sets of
// regions to keep together. `key` (per block, may be null): an id of the compare tree the block belongs to, NONE.
void dc_structure_order(const PirFunc* f, const u8* live, const u32* group, const u32* key, Vec<u32>* order);
