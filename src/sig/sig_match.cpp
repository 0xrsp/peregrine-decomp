// Signature matching (one function start at a time) and the process-wide cache of opened sets.
#include "sig/internal.h"
#include "core/embedded.h"
#include "core/sort.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Body hash of the binary's bytes with the signature's relocated fields zeroed (fixups sorted by offset).
static u64 masked_hash(const u8* code, u32 n, const u32* fixes, u32 nfix) {
    u64 h = 0xCBF29CE484222325ull;
    u32 f = 0, wild_end = 0;
    for (u32 i = 0; i < n; ++i) {
        while (f < nfix && sig_fix_offset(fixes[f]) <= i) {
            const u32 e = sig_fix_offset(fixes[f]) + sig_fix_width(fixes[f]);
            if (e > wild_end) wild_end = e;
            ++f;
        }
        h = (h ^ (i < wild_end ? 0 : code[i])) * 0x100000001B3ull;
    }
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCDull;
    h ^= h >> 33;
    return h;
}

static bool pattern_ok(const SigFunc& f, const u8* code) {
    const u32 n = f.len < SIG_PATTERN ? f.len : SIG_PATTERN;
    for (u32 i = 0; i < n; ++i)
        if ((f.mask >> i & 1) && code[i] != f.pat[i]) return false;
    return true;
}

namespace {

struct SigMatchCand {
    const SigSet* set;
    const SigFunc* f;
};

}  // namespace

// Target of a relocated field in the binary: pc-relative rel32 or an absolute pointer.
static Rva field_target(const Image* img, Rva site, u32 fix) {
    const u32 w = sig_fix_width(fix);
    if (site > img->mem_size || w > img->mem_size - site) return RVA_NONE;
    const u8* p = img->mem + site;
    if (sig_fix_pcrel(fix)) {
        if (w != 4) return RVA_NONE;
        i32 d;
        memcpy(&d, p, 4);
        return (Rva)(site + 4 + d);
    }
    u64 v = 0;
    if (w == 8) memcpy(&v, p, 8);
    else if (w == 4) { u32 x; memcpy(&x, p, 4); v = x; }
    else return RVA_NONE;
    return image_rva(img, v);
}

// +1 per ref whose target in the binary has the expected name, -1 per one with another known name.
static i32 ref_score(const SigMatchCand& c, const Image* img, Rva rva, SigNameFn name_at, void* user) {
    if (!name_at) return 0;
    i32 score = 0;
    const SigFunc& f = *c.f;
    for (u32 i = 0; i < f.ref_count; ++i) {
        const SigRef& r = c.set->refs[f.first_ref + i];
        u32 fix = 0;
        bool found = false;
        for (u32 k = 0; k < f.fix_count && !found; ++k) {
            fix = c.set->fixes[f.first_fix + k];
            found = sig_fix_offset(fix) == r.offset;
        }
        if (!found || r.offset >= f.len) continue;
        const Rva t = field_target(img, rva + r.offset, fix);
        if (t == RVA_NONE) continue;
        const char* have = name_at(user, t);
        if (!have) continue;
        score += strcmp(have, sig_str(c.set, r.name)) == 0 ? 1 : -1;
    }
    return score;
}

// Byte mask (0xFF per fixed byte) for 4 mask bits.
static const u32 NIBBLE_MASK[16] = {
    0x00000000, 0x000000FF, 0x0000FF00, 0x0000FFFF, 0x00FF0000, 0x00FF00FF, 0x00FFFF00, 0x00FFFFFF,
    0xFF000000, 0xFF0000FF, 0xFF00FF00, 0xFF00FFFF, 0xFFFF0000, 0xFFFF00FF, 0xFFFFFF00, 0xFFFFFFFF,
};

bool sig_match(const SigSet* const* sets, u32 set_count, const Image* img, Rva rva, Rva func_end, SigNameFn name_at,
               void* user, SigHit* out, bool* ambiguous) {
    if (ambiguous) *ambiguous = false;
    if (rva >= img->mem_size) return false;
    // Bytes available: up to the end of the segment holding rva.
    u32 avail = img->mem_size - rva;
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment& s = img->segs[i];
        if (rva >= s.rva && rva - s.rva < s.vsize) {
            const u64 end = (u64)s.rva + s.vsize;
            avail = (u32)((end < img->mem_size ? end : img->mem_size) - rva);
            break;
        }
    }
    if (avail < 4) return false;
    const u8* code = img->mem + rva;
    u32 key;
    memcpy(&key, code, 4);
    u8 prefix[SIG_PREFIX] = {};
    memcpy(prefix, code, avail < SIG_PREFIX ? avail : SIG_PREFIX);
    constexpr u32 MAX_CANDS = 32;
    SigMatchCand cands[MAX_CANDS];
    u32 nc = 0, best_len = 0;
    u32 w1 = 0, w2 = 0;
    if (avail >= 12) {
        memcpy(&w1, code + 4, 4);
        memcpy(&w2, code + 8, 4);
    }
    auto check = [&](const SigSet* s, const SigFunc& f) {
        if (f.len > avail || f.len < best_len) return;
        if (f.len >= 12) {                              // quick reject on bytes 4..11 before the full pattern
            u32 p1, p2;
            memcpy(&p1, f.pat + 4, 4);
            memcpy(&p2, f.pat + 8, 4);
            if (((w1 ^ p1) & NIBBLE_MASK[(f.mask >> 4) & 15]) | ((w2 ^ p2) & NIBBLE_MASK[(f.mask >> 8) & 15])) return;
        }
        if (!pattern_ok(f, code)) return;
        // A short signature must cover the whole function: its bytes are too common otherwise.
        if (f.len < SIG_PATTERN && func_end != RVA_NONE && func_end > rva + f.len) return;
        const u32 hashed = f.len < SIG_MAX_HASHED ? f.len : SIG_MAX_HASHED;
        if (masked_hash(code, hashed, s->fixes + f.first_fix, f.fix_count) != f.hash) return;
        if (f.len > best_len) {
            best_len = f.len;
            nc = 0;
        }
        if (nc < MAX_CANDS) cands[nc++] = { s, &f };
    };
    for (u32 si = 0; si < set_count; ++si) {
        const SigSet* s = sets[si];
        if (!s->prefix) {                                   // no index (allocation failed): linear
            u32 lo = 0, hi = s->head_end;
            while (lo < hi) {
                const u32 mid = (lo + hi) / 2;
                if (s->funcs[mid].key < key) lo = mid + 1;
                else hi = mid;
            }
            for (u32 i = lo; i < s->head_end && s->funcs[i].key == key; ++i) check(s, s->funcs[i]);
            for (u32 i = s->head_end; i < s->func_count; ++i) check(s, s->funcs[i]);
            continue;
        }
        // Only signatures whose checked prefix bytes equal the code's can pass pattern_ok; they are visited in index
        // order, the order of the linear scan (head keys sorted, then the wild-head tail): candidates decide ties.
        u64 code_lo;
        u32 code_hi;
        memcpy(&code_lo, prefix, 8);
        memcpy(&code_hi, prefix + 8, 4);
        constexpr u32 MAX_SURVIVORS = 1024;
        u32 surv[MAX_SURVIVORS];
        u32 ns = 0;
        bool overflow = false;
        for (u32 g = 0; g < s->prefix_group_count && !overflow; ++g) {
            const SigPrefixGroup& pg = s->prefix_groups[g];
            const u64 wlo = code_lo & pg.mask_lo;
            const u32 whi = code_hi & pg.mask_hi;
            if (pg.filter) {
                const u32 slot = sig_prefix_slot(wlo, whi);
                if (!(pg.filter[slot >> 6] >> (slot & 63) & 1)) continue;
            }
            const SigPrefixEntry* e = s->prefix + pg.first;
            u32 a = 0, z = pg.count;
            while (a < z) {
                const u32 mid = (a + z) / 2;
                if (e[mid].lo < wlo || (e[mid].lo == wlo && e[mid].hi < whi)) a = mid + 1;
                else z = mid;
            }
            for (; a < pg.count && e[a].lo == wlo && e[a].hi == whi; ++a) {
                if (ns == MAX_SURVIVORS) { overflow = true; break; }
                surv[ns++] = e[a].func;
            }
        }
        if (overflow) {
            u32 lo = 0, hi = s->head_end;
            while (lo < hi) {
                const u32 mid = (lo + hi) / 2;
                if (s->funcs[mid].key < key) lo = mid + 1;
                else hi = mid;
            }
            for (u32 i = lo; i < s->head_end && s->funcs[i].key == key; ++i) check(s, s->funcs[i]);
            for (u32 i = s->head_end; i < s->func_count; ++i) check(s, s->funcs[i]);
            continue;
        }
        if (ns > 1) {
            if (ns <= 32) {
                for (u32 i = 1; i < ns; ++i) {
                    const u32 v = surv[i];
                    u32 j = i;
                    while (j > 0 && surv[j - 1] > v) { surv[j] = surv[j - 1]; --j; }
                    surv[j] = v;
                }
            } else {
                u32 tmp[MAX_SURVIVORS];
                radix_sort(surv, tmp, ns, [](u32 v) { return v; });
            }
        }
        for (u32 i = 0; i < ns; ++i) check(s, s->funcs[surv[i]]);
    }
    if (!nc) return false;
    // One name (several sets / duplicates agree), or the refs decide.
    u32 pick = 0;
    bool same = true;
    for (u32 i = 1; i < nc && same; ++i) same = !strcmp(sig_str(cands[i].set, cands[i].f->display), sig_str(cands[0].set, cands[0].f->display));
    if (!same) {
        i32 best = -1000000;
        u32 best_count = 0;
        for (u32 i = 0; i < nc; ++i) {
            const i32 sc = ref_score(cands[i], img, rva, name_at, user);
            if (sc > best) {
                best = sc;
                best_count = 1;
                pick = i;
            } else if (sc == best && strcmp(sig_str(cands[i].set, cands[i].f->display), sig_str(cands[pick].set, cands[pick].f->display))) {
                ++best_count;
            }
        }
        if (best_count != 1 || best <= 0) {
            if (ambiguous) *ambiguous = true;
            return false;
        }
    }
    const SigMatchCand& c = cands[pick];
    memset(out, 0, sizeof(*out));   // padding too: hits are hashed and cached as bytes
    out->rva = rva;
    out->len = c.f->len;
    out->name = sig_str(c.set, c.f->name);
    out->display = sig_str(c.set, c.f->display);
    out->lib = sig_str(c.set, c.f->lib);
    out->flags = c.f->flags;
    if (same)
        for (u32 i = 0; i < nc; ++i) out->flags |= cands[i].f->flags & SF_NORETURN;
    return true;
}

// ---- cache ----

namespace {

struct SigCacheEntry {
    char path[520];
    SigSet set;
    DecBuf owned;                       // decompressed buffer for embedded resources
    bool ok;
};

constexpr u32 MAX_CACHED = 128;
SRWLOCK g_lock = SRWLOCK_INIT;
SigCacheEntry* g_entries[MAX_CACHED];
u32 g_entry_count;

INIT_ONCE g_default_once = INIT_ONCE_STATIC_INIT;
const SigSet* g_defaults[MAX_CACHED];
u32 g_default_count;
char g_default_dir[520];

}  // namespace

const SigSet* sig_cache_open(const char* path, char* err, u32 err_cap) {
    AcquireSRWLockExclusive(&g_lock);
    const SigSet* found = nullptr;
    bool known = false;
    for (u32 i = 0; i < g_entry_count; ++i) {
        if (!_stricmp(g_entries[i]->path, path)) {
            known = true;
            found = g_entries[i]->ok ? &g_entries[i]->set : nullptr;
            break;
        }
    }
    if (!known) {
        SigCacheEntry* e = (SigCacheEntry*)calloc(1, sizeof(SigCacheEntry));
        if (e && g_entry_count < MAX_CACHED) {
            strncpy_s(e->path, path, _TRUNCATE);
            e->ok = sig_open_file(&e->set, path, err, err_cap);
            g_entries[g_entry_count++] = e;
            found = e->ok ? &e->set : nullptr;
        } else {
            free(e);
            snprintf(err, err_cap, "too many signature sets");
        }
    } else if (!found) {
        snprintf(err, err_cap, "%s: not a usable signature set", path);
    }
    ReleaseSRWLockExclusive(&g_lock);
    return found;
}

const SigSet* sig_cache_open_embedded(const char* res_name, char* err, u32 err_cap) {
    if (!res_name || !res_name[0]) return nullptr;
    char key[128];
    snprintf(key, sizeof(key), "embedded:%s", res_name);
    AcquireSRWLockExclusive(&g_lock);
    const SigSet* found = nullptr;
    bool known = false;
    for (u32 i = 0; i < g_entry_count; ++i) {
        if (!_stricmp(g_entries[i]->path, key)) {
            known = true;
            found = g_entries[i]->ok ? &g_entries[i]->set : nullptr;
            break;
        }
    }
    if (!known) {
        SigCacheEntry* e = (SigCacheEntry*)calloc(1, sizeof(SigCacheEntry));
        if (e && g_entry_count < MAX_CACHED) {
            strncpy_s(e->path, key, _TRUNCATE);
            if (embedded_data_load(res_name, &e->owned)) {
                e->ok = sig_open_memory(&e->set, e->owned.data, e->owned.size, err, err_cap);
                if (!e->ok) dec_free(&e->owned);
            } else if (err && err_cap) {
                snprintf(err, err_cap, "%s: embedded resource unavailable", res_name);
            }
            g_entries[g_entry_count++] = e;
            found = e->ok ? &e->set : nullptr;
        } else {
            free(e);
            if (err && err_cap) snprintf(err, err_cap, "too many signature sets");
        }
    } else if (!found && err && err_cap) {
        snprintf(err, err_cap, "%s: embedded resource unavailable", res_name);
    }
    ReleaseSRWLockExclusive(&g_lock);
    return found;
}

static bool dir_exists(const wchar_t* d) {
    const DWORD a = GetFileAttributesW(d);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

static BOOL CALLBACK load_defaults(PINIT_ONCE, PVOID, PVOID*) {
    wchar_t dir[1024] = {};
    wchar_t env[1024];
    const DWORD n = GetEnvironmentVariableW(L"PEREGRINE_SIGS", env, 1024);
    if (n && n < 1024) {
        wcscpy_s(dir, env);
    } else {
        wchar_t exe[1024];
        const DWORD len = GetModuleFileNameW(nullptr, exe, 1024);
        if (!len || len >= 1024) return TRUE;
        wchar_t* slash = wcsrchr(exe, L'\\');
        if (!slash) return TRUE;
        *slash = 0;
        static const wchar_t* const rel[] = { L"data\\sigs", L"..\\data\\sigs", L"..\\..\\data\\sigs" };
        for (const wchar_t* r : rel) {
            wchar_t cand[1100];
            swprintf(cand, 1100, L"%ls\\%ls", exe, r);
            if (dir_exists(cand)) {
                wchar_t full[1100];
                if (GetFullPathNameW(cand, 1100, full, nullptr)) wcscpy_s(dir, full);
                break;
            }
        }
    }
    if (!dir[0]) return TRUE;
    utf8_from_wide(g_default_dir, sizeof(g_default_dir), dir);
    wchar_t pat[1100];
    swprintf(pat, 1100, L"%ls\\*.pgsig", dir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return TRUE;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        wchar_t full[1100];
        swprintf(full, 1100, L"%ls\\%ls", dir, fd.cFileName);
        char u[1100], err[300];
        utf8_from_wide(u, sizeof(u), full);
        if (const SigSet* s = sig_cache_open(u, err, sizeof(err)))
            if (g_default_count < MAX_CACHED) g_defaults[g_default_count++] = s;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return TRUE;
}

u32 sig_default_sets(Arch arch, u8 family, const SigSet** out, u32 max) {
    InitOnceExecuteOnce(&g_default_once, load_defaults, nullptr, nullptr);
    u32 n = 0;
    for (u32 i = 0; i < g_default_count && n < max; ++i)
        if (g_defaults[i]->hdr->arch == arch && g_defaults[i]->hdr->family == family) out[n++] = g_defaults[i];
    if (!n && !g_default_dir[0] && max && family == SIGF_COFF) {
        const char* res = arch == ARCH_X64 ? "PGDATA_SIG_MSVC_X64" : arch == ARCH_X86 ? "PGDATA_SIG_MSVC_X86" : nullptr;
        char err[200];
        if (const SigSet* s = res ? sig_cache_open_embedded(res, err, sizeof(err)) : nullptr)
            if (s->hdr->arch == arch && s->hdr->family == family) out[n++] = s;
    }
    return n;
}

const char* sig_default_dir() {
    InitOnceExecuteOnce(&g_default_once, load_defaults, nullptr, nullptr);
    return g_default_dir;
}
