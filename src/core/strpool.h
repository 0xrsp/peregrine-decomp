#pragma once
// String pool: one growable buffer of NUL-terminated UTF-8 strings; entities store the u32 offset (DESIGN.md §5).
// Offset 0 is always the empty string. Strings are never freed individually, so an offset stays valid for the
// pool's lifetime (the undo log keeps old values by offset). The buffer is saved as one blob in the database.
#include "core/hashmap.h"

struct StrPool {
    char* data;
    u32 size;           // bytes used (data[0] == 0 once initialized)
    u32 cap;
    HashMap interned;   // hash64(text) -> offset, for strpool_intern
};

bool strpool_init(StrPool* p);
void strpool_free(StrPool* p);
// Appends a copy of s[0..len) (len = -1: strlen). Returns its offset; 0 for an empty string or out of memory.
u32 strpool_add(StrPool* p, const char* s, u32 len = 0xFFFFFFFFu);
// Same, but returns the existing offset when the same text was interned before (tags, repeated names).
u32 strpool_intern(StrPool* p, const char* s, u32 len = 0xFFFFFFFFu);
inline const char* strpool_get(const StrPool* p, u32 off) { return off < p->size ? p->data + off : ""; }
// Replaces the contents with a loaded blob (must end in NUL); false if malformed or out of memory.
bool strpool_assign(StrPool* p, const char* blob, u32 size);
