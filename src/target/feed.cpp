// Run results for static analysis and readers of guest memory (target/tg_emu.h): resolved indirect targets as
// program RVAs / AnalysisOptions inputs, printable strings in target memory.
#include "analysis/analysis.h"
#include "target/tg_emu.h"
#include <stdlib.h>
#include <string.h>

namespace {

bool printable(u32 c) { return (c >= 0x20 && c < 0x7F) || c == '\t' || c == '\n' || c == '\r'; }

int cmp_resolved(const void* a, const void* b) {
    const TgResolved* x = (const TgResolved*)a;
    const TgResolved* y = (const TgResolved*)b;
    if (x->site != y->site) return x->site < y->site ? -1 : 1;
    if (x->target != y->target) return x->target < y->target ? -1 : 1;
    return 0;
}

int cmp_rva(const void* a, const void* b) {
    const Rva x = *(const Rva*)a, y = *(const Rva*)b;
    return x < y ? -1 : x > y;
}

int cmp_hint(const void* a, const void* b) {
    const UserFuncHint* x = (const UserFuncHint*)a;
    const UserFuncHint* y = (const UserFuncHint*)b;
    return x->start < y->start ? -1 : x->start > y->start;
}

// UTF-8 of printable ASCII is the bytes themselves; the scan only accepts printable ASCII characters.
void emit(char* text, u32 chars, u64 va, u8 enc, void (*fn)(void*, u64, u8, const char*, u32), void* user) {
    text[chars < 255 ? chars : 255] = 0;
    fn(user, va, enc, text, chars);
}

}  // namespace

u32 tg_resolved_targets(const TgTarget* t, const TgIndirect* ind, u32 n, u32 module, Vec<TgResolved>* out) {
    if (module >= t->modules.count) return 0;
    const TgModule& m = t->modules.data[module];
    const u32 first = out->count;
    for (u32 i = 0; i < n; ++i) {
        const TgIndirect& x = ind[i];
        if (x.import != TG_NONE) continue;
        if (x.site < m.base || x.site - m.base >= m.size || x.target < m.base || x.target - m.base >= m.size) continue;
        TgResolved* r = vec_push(out);
        if (!r) break;
        r->site = (Rva)(x.site - m.base);
        r->target = (Rva)(x.target - m.base);
        r->kind = x.kind;
        r->hits = x.hits;
    }
    qsort(out->data + first, out->count - first, sizeof(TgResolved), cmp_resolved);
    return out->count - first;
}

void tg_resolved_options(const TgResolved* r, u32 n, Vec<Rva>* code, Vec<UserFuncHint>* funcs) {
    for (u32 i = 0; i < n; ++i) {
        if (r[i].kind == TG_IND_CALL) {
            UserFuncHint* h = vec_push(funcs);
            if (h) {
                h->start = r[i].target;
                h->end = RVA_NONE;
            }
        } else {
            vec_push(code, r[i].target);
        }
    }
    qsort(code->data, code->count, sizeof(Rva), cmp_rva);
    vec_unique(code);
    qsort(funcs->data, funcs->count, sizeof(UserFuncHint), cmp_hint);
    u32 k = 0;
    for (u32 i = 0; i < funcs->count; ++i)
        if (!k || funcs->data[k - 1].start != funcs->data[i].start) funcs->data[k++] = funcs->data[i];
    funcs->count = k;
}

u32 tg_strings_in(TgTarget* t, u64 va, u64 size, u32 min_len, void (*fn)(void* user, u64 va, u8 enc, const char* text, u32 chars),
                  void* user) {
    if (size > 16 * MiB) size = 16 * MiB;
    if (!size) return 0;
    if (!min_len) min_len = 1;
    u8* buf = (u8*)malloc(size);
    if (!buf) return 0;
    // page by page: unreadable pages read as zeros (a range may start or end next to unmapped memory)
    u64 got = 0;
    while (got < size) {
        const u64 chunk = 0x1000 - ((va + got) & 0xFFF) < size - got ? 0x1000 - ((va + got) & 0xFFF) : size - got;
        if (tg_read(t, va + got, buf + got, chunk) != chunk) memset(buf + got, 0, chunk);
        got += chunk;
    }
    u32 found = 0;
    char text[256];
    // ASCII runs
    for (u64 i = 0; i < got;) {
        if (!printable(buf[i])) {
            ++i;
            continue;
        }
        u64 j = i;
        while (j < got && printable(buf[j])) {
            if (j - i < 255) text[j - i] = (char)buf[j];
            ++j;
        }
        if (j - i >= min_len) {
            emit(text, (u32)(j - i), va + i, TG_STR_ASCII, fn, user);
            ++found;
        }
        i = j;
    }
    // UTF-16LE runs (printable ASCII range), both alignments
    for (u64 i = 0; i + 1 < got;) {
        if (!(printable(buf[i]) && buf[i + 1] == 0)) {
            ++i;
            continue;
        }
        u64 j = i;
        u32 chars = 0;
        while (j + 1 < got && printable(buf[j]) && buf[j + 1] == 0) {
            if (chars < 255) text[chars] = (char)buf[j];
            ++chars;
            j += 2;
        }
        if (chars >= min_len && chars >= 2) {
            emit(text, chars, va + i, TG_STR_UTF16, fn, user);
            ++found;
        }
        i = j > i ? j : i + 1;
    }
    free(buf);
    return found;
}

bool tg_string_at(TgTarget* t, u64 va, u32 min_len, char* out, u32 cap, u8* enc) {
    if (!cap) return false;
    out[0] = 0;
    u8 b[512];
    const u32 n = (u32)tg_read(t, va, b, sizeof(b));
    if (!min_len) min_len = 1;
    u32 k = 0;
    while (k < n && printable(b[k])) ++k;
    if (k >= min_len && k < n && b[k] == 0) {
        const u32 m = k < cap - 1 ? k : cap - 1;
        memcpy(out, b, m);
        out[m] = 0;
        if (enc) *enc = TG_STR_ASCII;
        return true;
    }
    u32 c = 0;
    while (2 * c + 1 < n && printable(b[2 * c]) && b[2 * c + 1] == 0) ++c;
    if (c >= min_len && 2 * c + 1 < n && b[2 * c] == 0 && b[2 * c + 1] == 0) {
        const u32 m = c < cap - 1 ? c : cap - 1;
        for (u32 i = 0; i < m; ++i) out[i] = (char)b[2 * i];
        out[m] = 0;
        if (enc) *enc = TG_STR_UTF16;
        return true;
    }
    return false;
}
