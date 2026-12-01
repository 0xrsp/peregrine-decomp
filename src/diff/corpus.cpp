// Similarity corpus: one file of function feature vectors from many programs (see corpus.h).
// File: CorpusHeader, CorpusProg[prog_count], CorpusEntry[entry_count], names[names_size] (little-endian POD).
#include "diff/corpus.h"
#include "diff/internal.h"
#include "core/file.h"
#include "core/sort.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char CORPUS_MAGIC[8] = { 'P', 'G', 'S', 'I', 'M', 'C', '1', 0 };
constexpr u32 CORPUS_VERSION = 1;
constexpr u32 LSH_BANDS = 16, LSH_ROWS = DIFF_MINHASH / LSH_BANDS;
constexpr u32 LSH_BUCKET_CAP = 1024;          // entries taken from one bucket (tiny functions collide a lot)

namespace {
struct CorpusHeader {
    char magic[8];
    u32 version;
    u32 entry_size;
    u32 prog_count;
    u32 entry_count;
    u32 names_size;
    u32 minhash;
};
}   // namespace

static u32 add_name(Corpus* c, const char* s) {
    if (!s || !*s) return 0;
    const u32 off = c->names.count;
    const u32 len = (u32)strlen(s);
    if (!vec_reserve(&c->names, c->names.count + len + 1)) return 0;
    memcpy(c->names.data + off, s, len + 1);
    c->names.count += len + 1;
    return off;
}

void corpus_init(Corpus* c) {
    *c = {};
    vec_push(&c->names, '\0');
}

void corpus_free(Corpus* c) {
    vec_free(&c->entries);
    vec_free(&c->progs);
    vec_free(&c->names);
    vec_free(&c->lsh);
    *c = {};
}

void corpus_entry_from(CorpusEntry* e, const FeatSet* fs, u32 func) {
    const FuncFeat& f = fs->f[func];
    *e = {};
    e->va = fs->a->prog->img.base + f.start;
    e->insn_count = f.insn_count;
    e->bytes = f.bytes;
    e->block_count = (u16)(f.block_count < 0xFFFF ? f.block_count : 0xFFFF);
    e->edge_count = (u16)(f.edge_count < 0xFFFF ? f.edge_count : 0xFFFF);
    e->loop_count = (u16)(f.loop_count < 0xFFFF ? f.loop_count : 0xFFFF);
    e->h_masked = f.h_masked;
    e->h_cfg = f.h_cfg;
    memcpy(e->cls, f.cls, sizeof(e->cls));
    memcpy(e->minhash, feat_minhash(fs, func), sizeof(e->minhash));
}

bool corpus_add(Corpus* c, const FeatSet* fs, const char* label, u32 min_insns) {
    if (!c->names.count && !vec_push(&c->names, '\0')) return false;
    CorpusProg p = {};
    p.name = add_name(c, label);
    p.base = fs->a->prog->img.base;
    p.arch = fs->a->prog->img.arch;
    const u32 prog = c->progs.count;
    for (u32 i = 0; i < fs->count; ++i) {
        if (fs->f[i].insn_count < min_insns) continue;
        CorpusEntry* e = vec_push(&c->entries);
        if (!e) return false;
        corpus_entry_from(e, fs, i);
        e->prog = prog;
        e->name = add_name(c, fs->f[i].name);
        ++p.func_count;
    }
    return vec_push(&c->progs, p);
}

static bool write_all(HANDLE h, const void* data, u64 size) {
    const u8* p = (const u8*)data;
    while (size) {
        const DWORD chunk = size > (1u << 30) ? (1u << 30) : (DWORD)size;
        DWORD done = 0;
        if (!WriteFile(h, p, chunk, &done, nullptr) || done != chunk) return false;
        p += chunk;
        size -= chunk;
    }
    return true;
}

bool corpus_save(const Corpus* c, const wchar_t* path) {
    wchar_t tmp[1100];
    if (wcslen(path) > 1000) return false;
    swprintf(tmp, 1100, L"%s.tmp", path);
    HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CorpusHeader hdr = {};
    memcpy(hdr.magic, CORPUS_MAGIC, 8);
    hdr.version = CORPUS_VERSION;
    hdr.entry_size = sizeof(CorpusEntry);
    hdr.prog_count = c->progs.count;
    hdr.entry_count = c->entries.count;
    hdr.names_size = c->names.count;
    hdr.minhash = DIFF_MINHASH;
    bool ok = write_all(h, &hdr, sizeof(hdr)) && write_all(h, c->progs.data, (u64)c->progs.count * sizeof(CorpusProg)) &&
              write_all(h, c->entries.data, (u64)c->entries.count * sizeof(CorpusEntry)) &&
              write_all(h, c->names.data, c->names.count);
    CloseHandle(h);
    if (ok) ok = MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING) != 0;
    if (!ok) DeleteFileW(tmp);
    return ok;
}

bool corpus_load(Corpus* c, const wchar_t* path, char* err, u32 err_cap) {
    *c = {};
    MappedFile f = {};
    if (!file_map(&f, path)) { snprintf(err, err_cap, "cannot open corpus"); return false; }
    bool ok = false;
    do {
        CorpusHeader hdr;
        if (f.size < sizeof(hdr)) { snprintf(err, err_cap, "corpus too small"); break; }
        memcpy(&hdr, f.data, sizeof(hdr));
        if (memcmp(hdr.magic, CORPUS_MAGIC, 8) || hdr.version != CORPUS_VERSION || hdr.entry_size != sizeof(CorpusEntry) ||
            hdr.minhash != DIFF_MINHASH) {
            snprintf(err, err_cap, "not a corpus file (or another version)");
            break;
        }
        const u64 need = sizeof(hdr) + (u64)hdr.prog_count * sizeof(CorpusProg) + (u64)hdr.entry_count * sizeof(CorpusEntry) +
                         hdr.names_size;
        if (need > f.size || !hdr.names_size) { snprintf(err, err_cap, "corpus truncated"); break; }
        const u8* p = f.data + sizeof(hdr);
        const char* names = (const char*)(p + (u64)hdr.prog_count * sizeof(CorpusProg) + (u64)hdr.entry_count * sizeof(CorpusEntry));
        if (names[hdr.names_size - 1] != 0) { snprintf(err, err_cap, "corpus names not terminated"); break; }
        if (!vec_reserve(&c->progs, hdr.prog_count + 1) || !vec_reserve(&c->entries, hdr.entry_count + 1) ||
            !vec_reserve(&c->names, hdr.names_size)) {
            snprintf(err, err_cap, "out of memory");
            break;
        }
        memcpy(c->progs.data, p, (u64)hdr.prog_count * sizeof(CorpusProg));
        memcpy(c->entries.data, p + (u64)hdr.prog_count * sizeof(CorpusProg), (u64)hdr.entry_count * sizeof(CorpusEntry));
        memcpy(c->names.data, names, hdr.names_size);
        c->progs.count = hdr.prog_count;
        c->entries.count = hdr.entry_count;
        c->names.count = hdr.names_size;
        bool valid = true;
        for (u32 i = 0; i < c->progs.count && valid; ++i) valid = c->progs.data[i].name < hdr.names_size;
        for (u32 i = 0; i < c->entries.count && valid; ++i)
            valid = c->entries.data[i].name < hdr.names_size && c->entries.data[i].prog < hdr.prog_count;
        if (!valid) { snprintf(err, err_cap, "corpus has out-of-range references"); break; }
        ok = true;
    } while (false);
    file_unmap(&f);
    if (!ok) corpus_free(c);
    return ok;
}

static u64 band_key(const u32* minhash, u32 band) {
    u64 h = band + 1;
    for (u32 q = 0; q < LSH_ROWS; ++q) h = hash_combine(h, minhash[band * LSH_ROWS + q]);
    return h;
}

bool corpus_index(Corpus* c) {
    c->lsh.count = 0;
    const u64 n = (u64)c->entries.count * LSH_BANDS;
    if (n > 0xFFFFFFFFull || !vec_reserve(&c->lsh, (u32)n + 1)) return false;
    for (u32 i = 0; i < c->entries.count; ++i)
        for (u32 band = 0; band < LSH_BANDS; ++band) c->lsh.data[c->lsh.count++] = { band_key(c->entries.data[i].minhash, band), i, 0 };
    LshSlot* tmp = (LshSlot*)malloc(((size_t)c->lsh.count + 1) * sizeof(LshSlot));
    if (!tmp) return false;
    radix_sort(c->lsh.data, tmp, c->lsh.count, [](const LshSlot& s) { return s.key; });
    free(tmp);
    return true;
}

f32 corpus_similarity(const CorpusEntry* x, const CorpusEntry* y) {
    if (x->h_masked == y->h_masked && x->h_cfg == y->h_cfg && x->insn_count == y->insn_count) return 1.0f;
    const f32 cfg = (ratio_sim(x->block_count, y->block_count) + ratio_sim(x->edge_count, y->edge_count) +
                     ratio_sim(x->loop_count, y->loop_count) + (x->h_cfg == y->h_cfg ? 1.0f : 0.0f)) * 0.25f;
    const f32 s = 3.0f * minhash_similarity(x->minhash, y->minhash) + 1.5f * hist_similarity(x->cls, y->cls, DIFF_CLASSES) +
                  1.0f * ratio_sim(x->insn_count, y->insn_count) + 1.5f * cfg;
    return s / 7.0f * 0.999f;         // only identical functions reach 1
}

u32 corpus_query(const Corpus* c, const CorpusEntry* q, CorpusHit* out, u32 k, f32 min_score) {
    if (!k || !c->lsh.count) return 0;
    Vec<u32> cand = {};
    for (u32 band = 0; band < LSH_BANDS; ++band) {
        const u64 key = band_key(q->minhash, band);
        u32 lo = 0, hi = c->lsh.count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (c->lsh.data[mid].key < key) lo = mid + 1;
            else hi = mid;
        }
        for (u32 i = lo, taken = 0; i < c->lsh.count && c->lsh.data[i].key == key && taken < LSH_BUCKET_CAP; ++i, ++taken)
            vec_push(&cand, c->lsh.data[i].entry);
    }
    u32 found = 0;
    if (cand.count) {
        u32* tmp = (u32*)malloc(cand.count * sizeof(u32));
        if (tmp) radix_sort_u32(cand.data, tmp, cand.count);
        free(tmp);
        vec_unique(&cand);
    }
    for (u32 i = 0; i < cand.count; ++i) {
        const f32 s = corpus_similarity(q, &c->entries.data[cand.data[i]]);
        if (s < min_score) continue;
        // insert into the sorted top-k (strictly better moves up: ties keep the lower entry index first)
        u32 pos = found < k ? found : k;
        while (pos > 0 && out[pos - 1].score < s) --pos;
        if (pos >= k) continue;
        const u32 last = found < k ? found : k - 1;
        for (u32 j = last; j > pos; --j) out[j] = out[j - 1];
        out[pos] = { cand.data[i], s };
        if (found < k) ++found;
    }
    vec_free(&cand);
    return found;
}
