#include "core/hashmap.h"
#include <stdlib.h>
#include <string.h>

static u32 slot_of(u64 key, u32 cap) {
    u64 h = key * 0x9E3779B97F4A7C15ull;
    return (u32)(h >> 32) & (cap - 1);
}

static bool grow(HashMap* m) {
    const u32 cap = m->cap ? m->cap * 2 : 64;
    if (cap < m->cap) return false;
    u64* keys = (u64*)malloc((size_t)cap * sizeof(u64));
    u32* vals = (u32*)malloc((size_t)cap * sizeof(u32));
    if (!keys || !vals) { free(keys); free(vals); return false; }
    memset(keys, 0xFF, (size_t)cap * sizeof(u64));
    for (u32 i = 0; i < m->cap; ++i) {
        if (m->keys[i] == HM_EMPTY) continue;
        u32 s = slot_of(m->keys[i], cap);
        while (keys[s] != HM_EMPTY) s = (s + 1) & (cap - 1);
        keys[s] = m->keys[i];
        vals[s] = m->vals[i];
    }
    free(m->keys);
    free(m->vals);
    m->keys = keys;
    m->vals = vals;
    m->cap = cap;
    return true;
}

bool hm_put(HashMap* m, u64 key, u32 val) {
    if (key == HM_EMPTY) return false;
    if (((u64)m->count + 1) * 4 > (u64)m->cap * 3 && !grow(m)) return false;     // load factor <= 0.75
    u32 s = slot_of(key, m->cap);
    while (m->keys[s] != HM_EMPTY && m->keys[s] != key) s = (s + 1) & (m->cap - 1);
    if (m->keys[s] == HM_EMPTY) ++m->count;
    m->keys[s] = key;
    m->vals[s] = val;
    return true;
}

bool hm_get(const HashMap* m, u64 key, u32* val) {
    if (!m->cap || key == HM_EMPTY) return false;
    for (u32 s = slot_of(key, m->cap);; s = (s + 1) & (m->cap - 1)) {
        if (m->keys[s] == HM_EMPTY) return false;
        if (m->keys[s] == key) {
            *val = m->vals[s];
            return true;
        }
    }
}

bool hm_remove(HashMap* m, u64 key) {
    if (!m->cap || key == HM_EMPTY) return false;
    const u32 mask = m->cap - 1;
    u32 s = slot_of(key, m->cap);
    while (m->keys[s] != key) {
        if (m->keys[s] == HM_EMPTY) return false;
        s = (s + 1) & mask;
    }
    // Shift later members of the probe run back so lookups never stop early at the hole.
    for (u32 next = (s + 1) & mask; m->keys[next] != HM_EMPTY; next = (next + 1) & mask) {
        const u32 home = slot_of(m->keys[next], m->cap);
        const bool movable = s <= next ? (home <= s || home > next) : (home <= s && home > next);
        if (!movable) continue;
        m->keys[s] = m->keys[next];
        m->vals[s] = m->vals[next];
        s = next;
    }
    m->keys[s] = HM_EMPTY;
    --m->count;
    return true;
}

void hm_clear(HashMap* m) {
    if (m->cap) memset(m->keys, 0xFF, (size_t)m->cap * sizeof(u64));
    m->count = 0;
}

void hm_free(HashMap* m) {
    free(m->keys);
    free(m->vals);
    *m = {};
}

u64 hash64(const void* data, u64 len) {
    const u8* p = (const u8*)data;
    u64 h = 0xCBF29CE484222325ull;
    for (u64 i = 0; i < len; ++i) h = (h ^ p[i]) * 0x100000001B3ull;
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCDull;
    h ^= h >> 33;
    return h == HM_EMPTY ? 0 : h;
}

u64 hash64_str(const char* s) {
    return hash64(s, strlen(s));
}
