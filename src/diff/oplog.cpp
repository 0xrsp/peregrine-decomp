// Annotation op-log merge (see oplog.h).
#include "diff/oplog.h"
#include <stdlib.h>
#include <string.h>

namespace {
struct TaggedOp {
    AnnOp op;
    u32 side;                     // bit 0: in a, bit 1: in b
};
}   // namespace

static int str_cmp(const char* x, const char* y) {
    if (x == y) return 0;
    if (!x) return -1;
    if (!y) return 1;
    return strcmp(x, y);
}

static int cmp_key_time(const AnnOp& x, const AnnOp& y) {
    if (x.rva != y.rva) return x.rva < y.rva ? -1 : 1;
    if (x.kind != y.kind) return x.kind < y.kind ? -1 : 1;
    if (x.time != y.time) return x.time < y.time ? -1 : 1;
    if (int c = str_cmp(x.author, y.author)) return c;
    return str_cmp(x.value, y.value);
}

static int cmp_time(const AnnOp& x, const AnnOp& y) {
    if (x.time != y.time) return x.time < y.time ? -1 : 1;
    if (int c = str_cmp(x.author, y.author)) return c;
    if (x.rva != y.rva) return x.rva < y.rva ? -1 : 1;
    if (x.kind != y.kind) return x.kind < y.kind ? -1 : 1;
    return str_cmp(x.value, y.value);
}

static int qs_key_time(const void* x, const void* y) { return cmp_key_time(((const TaggedOp*)x)->op, ((const TaggedOp*)y)->op); }
static int qs_time(const void* x, const void* y) { return cmp_time(*(const AnnOp*)x, *(const AnnOp*)y); }

bool oplog_merge(const AnnOp* a, u32 na, const AnnOp* b, u32 nb, OpMerge* out) {
    *out = {};
    const u64 n = (u64)na + nb;
    TaggedOp* all = (TaggedOp*)malloc((n + 1) * sizeof(TaggedOp));
    if (!all) return false;
    for (u32 i = 0; i < na; ++i) all[i] = { a[i], 1 };
    for (u32 i = 0; i < nb; ++i) all[na + i] = { b[i], 2 };
    qsort(all, (size_t)n, sizeof(TaggedOp), qs_key_time);

    // Collapse duplicates (shared history), keeping which sides had them.
    u32 m = 0;
    for (u32 i = 0; i < n; ++i) {
        if (m && cmp_key_time(all[m - 1].op, all[i].op) == 0) {
            if ((all[m - 1].side | all[i].side) == 3 && all[m - 1].side != 3) ++out->shared;
            all[m - 1].side |= all[i].side;
            continue;
        }
        all[m++] = all[i];
    }

    bool ok = true;
    for (u32 i = 0; i < m;) {
        u32 j = i;
        bool only_a = false, only_b = false;
        const TaggedOp* last_a = nullptr;
        const TaggedOp* last_b = nullptr;
        while (j < m && all[j].op.rva == all[i].op.rva && all[j].op.kind == all[i].op.kind) {
            only_a |= all[j].side == 1;
            only_b |= all[j].side == 2;
            if (all[j].side & 1) last_a = &all[j];
            if (all[j].side & 2) last_b = &all[j];
            ok &= vec_push(&out->ops, all[j].op);
            ++j;
        }
        if (only_a && only_b && last_a && last_b && str_cmp(last_a->op.value, last_b->op.value) != 0) {
            OpConflict c = {};
            c.rva = all[i].op.rva;
            c.kind = all[i].op.kind;
            c.a = last_a->op;
            c.b = last_b->op;
            c.winner = cmp_time(last_a->op, last_b->op) < 0 ? 1 : 0;
            ok &= vec_push(&out->conflicts, c);
        }
        i = j;
    }
    free(all);
    if (out->ops.count > 1) qsort(out->ops.data, out->ops.count, sizeof(AnnOp), qs_time);
    if (!ok) oplog_merge_free(out);
    return ok;
}

void oplog_merge_free(OpMerge* m) {
    vec_free(&m->ops);
    vec_free(&m->conflicts);
    *m = {};
}

namespace {
struct OrderedOp {
    AnnOp op;
    u32 order;
};
}   // namespace

static int qs_key_order(const void* x, const void* y) {
    const OrderedOp* p = (const OrderedOp*)x;
    const OrderedOp* q = (const OrderedOp*)y;
    if (p->op.rva != q->op.rva) return p->op.rva < q->op.rva ? -1 : 1;
    if (p->op.kind != q->op.kind) return p->op.kind < q->op.kind ? -1 : 1;
    return p->order < q->order ? -1 : p->order > q->order;
}

u32 oplog_final_state(const AnnOp* ops, u32 n, AnnOp* out, bool keep_removed) {
    OrderedOp* t = (OrderedOp*)malloc(((size_t)n + 1) * sizeof(OrderedOp));
    if (!t) return 0;
    for (u32 i = 0; i < n; ++i) t[i] = { ops[i], i };
    qsort(t, n, sizeof(OrderedOp), qs_key_order);
    u32 k = 0;
    for (u32 i = 0; i < n; ++i) {
        const bool last = i + 1 == n || t[i + 1].op.rva != t[i].op.rva || t[i + 1].op.kind != t[i].op.kind;
        if (last && (t[i].op.value || keep_removed)) out[k++] = t[i].op;
    }
    free(t);
    return k;
}
