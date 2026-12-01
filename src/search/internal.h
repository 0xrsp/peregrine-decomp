#pragma once
// Shared helpers of the search/ files: address ranges to scan and the capped hit sink.
#include "search/search.h"

struct ByteRange {
    Rva begin, end;     // [begin, end)
};

// Mapped segment ranges matching the scope, merged, sorted, clipped to [max(from, cursor), to).
void search_ranges(const Image* img, const SearchOpts* o, Vec<ByteRange>* out);
inline Rva search_start(const SearchOpts* o) { return o->cursor > o->from ? o->cursor : o->from; }

struct HitSink {
    SearchResult* r;
    u32 max;
    bool full;
};

inline HitSink sink_begin(SearchResult* r, const SearchOpts* o) {
    r->hits.count = 0;
    r->next = 0xFFFFFFFFu;
    return { r, o->max_hits ? o->max_hits : 1, false };
}

// Appends a hit; when the page is full, records `cursor` (where the next page resumes) and returns false.
inline bool sink_add(HitSink* s, Rva rva, u32 len, u32 aux, u8 kind, u32 cursor) {
    if (s->r->hits.count >= s->max) {
        s->r->next = cursor;
        s->full = true;
        return false;
    }
    SearchHit* h = vec_push(&s->r->hits);
    if (!h) { s->full = true; return false; }
    *h = { rva, len, aux, kind };
    return true;
}

inline bool search_scope_ok(const Image* img, Rva rva, u8 scope) {
    if (scope == SCOPE_ALL) return true;
    const bool exec = image_is_exec(img, rva);
    return scope == SCOPE_CODE ? exec : !exec;
}
