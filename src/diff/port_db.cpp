// Database-to-database annotation porting over a diff (see port_db.h).
#include "diff/port_db.h"
#include <stdlib.h>
#include <string.h>

static const char* s_actions[PA_COUNT] = { "set", "same", "conflict", "name-taken", "unmapped" };
const char* port_action_name(u8 action) { return action < PA_COUNT ? s_actions[action] : "?"; }

void diff_swapped(const DiffResult* r, DiffResult* out) {
    *out = *r;
    out->a = r->b;
    out->b = r->a;
    out->fa = r->fb;
    out->fb = r->fa;
    out->a_to_b = r->b_to_a;
    out->b_to_a = r->a_to_b;
    out->unmatched_a = r->unmatched_b;
    out->unmatched_b = r->unmatched_a;
    out->matches = {};
    if (vec_reserve(&out->matches, r->matches.count + 1))
        for (u32 i = 0; i < r->matches.count; ++i) {
            DiffMatch m = r->matches.data[i];
            const u32 t = m.a;
            m.a = m.b;
            m.b = t;
            out->matches.data[out->matches.count++] = m;
        }
}

void diff_swapped_free(DiffResult* s) {
    vec_free(&s->matches);
    *s = {};
}

namespace {

// Which kind of annotation a user record is, judged on the source analysis.
u8 ann_kind(const Analysis* a, u8 table, Rva rva, u8 sub) {
    const bool code = rva < a->prog->img.mem_size && (a->bytes[rva] & BF_CODE);
    switch (table) {
        case UT_NAME: return an_func_at(a, rva) != NONE ? ANN_FUNC_NAME : code ? ANN_LABEL : ANN_DATA_NAME;
        case UT_PROTO: return ANN_PROTO;
        default: return sub == CMT_FUNC ? ANN_FUNC_COMMENT : code ? ANN_COMMENT : ANN_DATA_COMMENT;
    }
}

}   // namespace

bool diff_port_db(const DiffResult* r, bool from_b, const Database* src_db, Database* dst_db, bool apply, bool overwrite, u8 src,
                  DbPort* out) {
    *out = {};
    DiffResult swapped = {};
    if (from_b) diff_swapped(r, &swapped);
    const DiffResult* d = from_b ? &swapped : r;
    if (from_b && swapped.matches.count != r->matches.count) { diff_swapped_free(&swapped); return false; }

    // Source annotations: names, comments, prototypes.
    const u8 tables[] = { UT_NAME, UT_COMMENT, UT_PROTO };
    Vec<Annotation> anns = {};
    Vec<PortItem> items = {};
    bool ok = true;
    for (u8 t : tables) {
        const Vec<UserRec>& recs = src_db->tables[t];
        for (u32 i = 0; i < recs.count; ++i) {
            const UserRec& u = recs.data[i];
            const char* text = db_str(src_db, u.v0);
            if (!text || !text[0]) continue;
            PortItem it = {};
            it.src = u.rva;
            it.table = t;
            it.sub = (u8)u.sub;
            it.text = text;
            ok &= vec_push(&anns, Annotation{ u.rva, ann_kind(d->a, t, u.rva, (u8)u.sub), text }) && vec_push(&items, it);
        }
    }
    PortedAnnotation* ported = (PortedAnnotation*)malloc(((size_t)anns.count + 1) * sizeof(PortedAnnotation));
    ok &= ported != nullptr;
    if (ok) diff_port_annotations(d, anns.data, anns.count, ported);

    Vec<TextEdit> edits = {};
    for (u32 i = 0; ok && i < items.count; ++i) {
        PortItem& it = items.data[i];
        const PortedAnnotation& p = ported[i];
        it.dst = p.dst;
        it.status = p.status;
        it.confidence = p.confidence;
        if (p.status == PORT_UNMAPPED || p.dst == RVA_NONE) {
            it.action = PA_UNMAPPED;
        } else if (it.table == UT_NAME) {
            const char* user = db_user_name(dst_db, p.dst);
            char buf[256];
            const char* shown = db_name_at(dst_db, d->b, p.dst, buf, sizeof(buf));
            const Rva taken = db_resolve(dst_db, d->b, it.text);
            if (shown && !strcmp(shown, it.text)) it.action = PA_SAME;
            else if (taken != RVA_NONE && taken != p.dst) it.action = PA_NAME_TAKEN;
            else if (user) { it.action = PA_CONFLICT; it.existing = user; }
            else it.action = PA_SET;
        } else {
            const UserRec* cur = db_find(dst_db, it.table, p.dst, it.sub);
            const char* now = cur ? db_str(dst_db, cur->v0) : nullptr;
            if (now && !strcmp(now, it.text)) it.action = PA_SAME;
            else if (now && now[0]) { it.action = PA_CONFLICT; it.existing = now; }
            else it.action = PA_SET;
        }
        ++out->counts[it.action];
        if (it.action == PA_SET || (it.action == PA_CONFLICT && overwrite))
            ok &= vec_push(&edits, TextEdit{ it.dst, it.table, it.sub, it.text });
    }
    if (ok && apply && edits.count) out->applied = db_set_texts(dst_db, edits.data, edits.count, src);
    free(ported);
    vec_free(&anns);
    vec_free(&edits);
    if (from_b) diff_swapped_free(&swapped);
    out->items = items;
    if (!ok) diff_port_db_free(out);
    return ok;
}

void diff_port_db_free(DbPort* p) {
    vec_free(&p->items);
    *p = {};
}
