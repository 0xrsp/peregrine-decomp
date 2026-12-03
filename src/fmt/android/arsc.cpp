// resources.arsc reader (arsc.h): ResTable_header -> global string pool + ResTable_package chunks (type / key
// string pools, ResTable_typeSpec, ResTable_type with dense / 16-bit offset / sparse entry tables, simple, compact
// and bag entries). Layouts from the platform's ResourceTypes.h; every size is clipped to its parent chunk.
#include "fmt/android/arsc.h"
#include "core/arena.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

u16 rd16(const u8* p) { return (u16)(p[0] | p[1] << 8); }
u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }

template <class T> bool apush(Arena* a, T** data, u32* count, u32* cap, const T& x) {
    if (*count == *cap) {
        if (*cap > 0x7FFFFFFFu) return false;
        const u32 n = *cap ? *cap * 2 : 64;
        T* p = arena_push_array<T>(a, n);
        if (!p) return false;
        if (*count) memcpy(p, *data, (size_t)*count * sizeof(T));
        *data = p;
        *cap = n;
    }
    (*data)[(*count)++] = x;
    return true;
}

constexpr u32 MAX_ENTRIES = 1u << 22;
constexpr u32 MAX_MAPS = 1u << 22;

struct Parse {
    ArscTable* t;
    Arena* arena;
    u32 pkg_cap, entry_cap, map_cap, config_cap;
    u32 nwarn;
    void warn(const char* what, u32 at) {
        if (nwarn++ >= 4) return;
        const size_t used = strlen(t->warnings);
        snprintf(t->warnings + used, sizeof(t->warnings) - used, "%s%s at 0x%X", used ? "; " : "", what, at);
    }
};

// Index of a configuration by its text (configs are few).
u32 config_index(Parse* P, const char* name) {
    for (u32 i = 0; i < P->t->config_count; ++i)
        if (!strcmp(P->t->configs[i].name, name)) return i;
    ArscConfig c = {};
    snprintf(c.name, sizeof(c.name), "%s", name);
    return apush(P->arena, &P->t->configs, &P->t->config_count, &P->config_cap, c) ? P->t->config_count - 1 : 0;
}

void read_entry(Parse* P, const u8* c, u32 size, u32 at, u32 id, u32 cfg, u32 pkg) {
    if (P->t->entry_count >= MAX_ENTRIES) return;
    if (at + 8 > size) { P->warn("entry past its chunk", at); return; }
    const u8* e = c + at;
    ArscEntry x = {};
    x.id = id;
    x.config = cfg;
    x.pkg = pkg;
    x.flags = rd16(e + 2);
    if (x.flags & 0x8) {                                    // compact: key in the size slot, type in the flags
        x.key = rd16(e);
        x.value.type = (u8)(x.flags >> 8);
        x.value.data = rd32(e + 4);
        x.flags &= 0xFF;
    } else {
        const u32 esize = rd16(e);
        x.key = rd32(e + 4);
        if (x.flags & 0x1) {                                // bag
            if (at + 16 > size || esize < 16) { P->warn("bad bag entry", at); return; }
            x.parent = rd32(e + 8);
            const u32 count = rd32(e + 12);
            x.first_map = P->t->map_count;
            for (u32 i = 0; i < count && i < 65536; ++i) {
                if (P->t->map_count >= MAX_MAPS) break;
                const u64 m = (u64)at + esize + (u64)i * 12;
                if (m + 12 > size) { P->warn("bag past its chunk", at); break; }
                ArscMap mp = {};
                mp.name = rd32(c + m);
                mp.value.type = c[m + 7];
                mp.value.data = rd32(c + m + 8);
                if (!apush(P->arena, &P->t->maps, &P->t->map_count, &P->map_cap, mp)) break;
                ++x.map_count;
            }
        } else {
            if (esize < 8) { P->warn("bad entry size", at); return; }
            const u64 v = (u64)at + esize;
            if (v + 8 > size) { P->warn("value past its chunk", at); return; }
            x.value.type = c[v + 3];
            x.value.data = rd32(c + v + 4);
        }
    }
    apush(P->arena, &P->t->entries, &P->t->entry_count, &P->entry_cap, x);
}

void read_type(Parse* P, const u8* c, u32 size, u32 pkg_index, u32 pkg_id) {
    const u32 hsize = rd16(c + 2);
    if (size < 20 || hsize < 20 || hsize > size) { P->warn("bad type chunk", 0); return; }
    const u8 type_id = c[8], flags = c[9];
    const u32 count = rd32(c + 12), entries_start = rd32(c + 16);
    char cfg[96] = "";
    if (hsize > 20) arsc_config_text(c + 20, hsize - 20, cfg, sizeof(cfg));
    const u32 ci = config_index(P, cfg);
    const bool sparse = flags & 1, off16 = (flags & 2) != 0;
    const u32 item = sparse ? 4 : off16 ? 2 : 4;
    if ((u64)hsize + (u64)count * item > size || entries_start > size) { P->warn("type entry table past its chunk", 0); return; }
    for (u32 i = 0; i < count && i < 65536 && P->t->entry_count < MAX_ENTRIES; ++i) {
        const u8* o = c + hsize + (u64)i * item;
        u32 idx = i, off;
        if (sparse) { idx = rd16(o); off = rd16(o + 2) * 4u; }
        else if (off16) { off = rd16(o); if (off == 0xFFFF) continue; off *= 4; }
        else { off = rd32(o); if (off == 0xFFFFFFFFu) continue; }
        const u32 id = pkg_id << 24 | (u32)type_id << 16 | (idx & 0xFFFF);
        if ((u64)entries_start + off >= size) { P->warn("entry offset past its chunk", i); continue; }
        read_entry(P, c, size, entries_start + off, id, ci, pkg_index);
    }
}

void read_package(Parse* P, const u8* c, u32 size) {
    const u32 hsize = rd16(c + 2);
    if (size < 284 || hsize < 284 || hsize > size) { P->warn("bad package chunk", 0); return; }
    ArscPackage pk = {};
    pk.id = rd32(c + 8);
    u32 n = 0;
    for (u32 i = 0; i < 128 && n + 4 < sizeof(pk.name); ++i) {
        const u16 ch = rd16(c + 12 + 2 * i);
        if (!ch) break;
        pk.name[n++] = ch < 0x80 ? (char)ch : '?';
    }
    const u32 type_strings = rd32(c + 268), key_strings = rd32(c + 276);
    pk.type_id_offset = hsize >= 288 ? rd32(c + 284) : 0;
    if (type_strings && type_strings < size) axml_pool_init(c + type_strings, size - type_strings, &pk.types);
    if (key_strings && key_strings < size) axml_pool_init(c + key_strings, size - key_strings, &pk.keys);
    if (!apush(P->arena, &P->t->pkgs, &P->t->pkg_count, &P->pkg_cap, pk)) return;
    const u32 pi = P->t->pkg_count - 1;
    for (u32 pos = hsize, guard = 0; pos + 8 <= size && guard < (1u << 20); ++guard) {
        const u8* ch = c + pos;
        u32 csize = rd32(ch + 4);
        if (csize < 8) { P->warn("chunk size below 8", pos); break; }
        if (csize > size - pos) { P->warn("chunk past the package, clipped", pos); csize = size - pos; }
        if (rd16(ch) == AXC_TABLE_TYPE) read_type(P, ch, csize, pi, pk.id & 0xFF);
        pos += csize;
    }
}

int cmp_entry(const void* a, const void* b) {
    const ArscEntry* x = (const ArscEntry*)a;
    const ArscEntry* y = (const ArscEntry*)b;
    if (x->id != y->id) return x->id < y->id ? -1 : 1;
    return x->config < y->config ? -1 : x->config > y->config ? 1 : 0;
}

}  // namespace

bool arsc_detect(const u8* d, u64 n) { return n >= 12 && rd16(d) == AXC_TABLE && rd16(d + 2) >= 12 && rd16(d + 2) <= n; }

bool arsc_parse(const u8* d, u64 n64, Arena* arena, ArscTable* out) {
    *out = {};
    if (n64 < 12 || rd16(d) != AXC_TABLE) return false;
    const u32 n = n64 > 0x7FFFFFFF ? 0x7FFFFFFF : (u32)n64;
    Parse P = { out, arena, 0, 0, 0, 0, 0 };
    config_index(&P, "");                                   // config 0 = default
    u32 hsize = rd16(d + 2);
    if (hsize < 12 || hsize > n) hsize = 12;
    if (rd32(d + 4) != n) P.warn("table size differs from the file", 4);
    bool have_pool = false;
    for (u32 pos = hsize, guard = 0; pos + 8 <= n && guard < (1u << 20); ++guard) {
        const u8* c = d + pos;
        u32 size = rd32(c + 4);
        if (size < 8) { P.warn("chunk size below 8", pos); break; }
        if (size > n - pos) { P.warn("chunk past the end, clipped", pos); size = n - pos; }
        const u16 type = rd16(c);
        if (type == AXC_STRING_POOL && !have_pool) have_pool = axml_pool_init(c, size, &out->strings);
        else if (type == AXC_TABLE_PACKAGE) read_package(&P, c, size);
        pos += size;
    }
    if (out->entry_count > 1) qsort(out->entries, out->entry_count, sizeof(ArscEntry), cmp_entry);
    if (P.nwarn > 4) {
        const size_t used = strlen(out->warnings);
        snprintf(out->warnings + used, sizeof(out->warnings) - used, "; %u more", P.nwarn - 4);
    }
    return out->pkg_count > 0;
}

u32 arsc_find(const ArscTable* t, u32 id) {
    u32 lo = 0, hi = t->entry_count;
    while (lo < hi) {
        const u32 mid = lo + (hi - lo) / 2;
        if (t->entries[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    return lo < t->entry_count && t->entries[lo].id == id ? lo : AXML_NONE;
}

u32 arsc_type_name(const ArscTable* t, const ArscEntry* e, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (e->pkg >= t->pkg_count) return 0;
    const u32 type = (e->id >> 16) & 0xFF;
    const u32 off = t->pkgs[e->pkg].type_id_offset;
    return type > off ? axml_pool_str(&t->pkgs[e->pkg].types, type - 1 - off, buf, cap) : 0;
}

u32 arsc_name(const ArscTable* t, u32 id, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    const u32 i = arsc_find(t, id);
    if (i == AXML_NONE) return 0;
    const ArscEntry* e = &t->entries[i];
    char ty[64], key[256];
    arsc_type_name(t, e, ty, sizeof(ty));
    axml_pool_str(&t->pkgs[e->pkg].keys, e->key, key, sizeof(key));
    const int k = e->pkg ? snprintf(buf, cap, "%s:%s/%s", t->pkgs[e->pkg].name, ty, key) : snprintf(buf, cap, "%s/%s", ty, key);
    return k > 0 ? ((u32)k < cap ? (u32)k : cap - 1) : 0;
}

u32 arsc_value_text(const ArscTable* t, const AxmlValue& v, bool quote, char* buf, u32 cap) {
    if (!cap) return 0;
    if (v.type == AXV_REFERENCE && v.data) {
        char nm[300];
        if (arsc_name(t, v.data, nm, sizeof(nm))) {
            const int k = snprintf(buf, cap, "@%s", nm);
            return k > 0 ? ((u32)k < cap ? (u32)k : cap - 1) : 0;
        }
    }
    return axml_value_text(v, &t->strings, quote, buf, cap);
}

u32 arsc_resolve_text(const ArscTable* t, u32 id, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    for (u32 depth = 0; depth < 8; ++depth) {
        const u32 i = arsc_find(t, id);
        if (i == AXML_NONE) return 0;
        const ArscEntry* e = &t->entries[i];       // sorted by config: config 0 (default) first when present
        if (e->flags & 1) return 0;
        if (e->value.type == AXV_REFERENCE && e->value.data) { id = e->value.data; continue; }
        return axml_value_text(e->value, &t->strings, false, buf, cap);
    }
    return 0;
}

u32 arsc_config_text(const u8* c, u32 size, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    u8 cfg[64] = {};
    const u32 declared = size >= 4 ? rd32(c) : 0;
    const u32 n = declared < size ? declared : size;
    memcpy(cfg, c, n < sizeof(cfg) ? n : sizeof(cfg));
    u32 len = 0;
    auto add = [&](const char* fmt, auto... args) {
        if (len && len + 1 < cap) buf[len++] = '-';
        const int k = snprintf(buf + len, cap - len, fmt, args...);
        if (k > 0) len = (u32)k < cap - len ? len + (u32)k : cap - 1;
        buf[len] = 0;
    };
    const u16 mcc = rd16(cfg + 4), mnc = rd16(cfg + 6);
    if (mcc) add("mcc%u", mcc);
    if (mnc) add("mnc%u", mnc == 0xFFFF ? 0 : mnc);
    auto unpack = [](const u8* in, char base, char* out) {      // 2-letter or packed 3-letter code
        if (!in[0]) { out[0] = 0; return; }
        if (in[0] & 0x80) {
            out[0] = (char)(base + (in[1] & 0x1F));
            out[1] = (char)(base + (((in[1] & 0xE0) >> 5) | ((in[0] & 0x03) << 3)));
            out[2] = (char)(base + ((in[0] & 0x7C) >> 2));
            out[3] = 0;
        } else {
            out[0] = (char)in[0];
            out[1] = (char)in[1];
            out[2] = 0;
        }
    };
    char lang[4], region[4];
    unpack(cfg + 8, 'a', lang);
    unpack(cfg + 10, '0', region);
    char script[5] = {}, variant[9] = {};
    for (u32 i = 0; i < 4 && cfg[36 + i]; ++i) script[i] = (char)cfg[36 + i];
    for (u32 i = 0; i < 8 && cfg[40 + i]; ++i) variant[i] = (char)cfg[40 + i];
    if (script[0] || variant[0]) {
        if (lang[0] && script[0] && region[0]) add("b+%s+%s+%s", lang, script, region);
        else if (lang[0] && script[0]) add("b+%s+%s", lang, script);
        else if (lang[0] && variant[0]) add("b+%s+%s", lang, variant);
        else if (lang[0]) add("%s", lang);
    } else if (lang[0] && region[0]) {
        add("%s-r%s", lang, region);
    } else if (lang[0]) {
        add("%s", lang);
    }
    const u8 layout = cfg[28], ui = cfg[29], layout2 = cfg[48], color = cfg[49];
    if ((layout & 0xC0) == 0x40) add("%s", "ldltr");
    else if ((layout & 0xC0) == 0x80) add("%s", "ldrtl");
    if (rd16(cfg + 30)) add("sw%udp", rd16(cfg + 30));
    if (rd16(cfg + 32)) add("w%udp", rd16(cfg + 32));
    if (rd16(cfg + 34)) add("h%udp", rd16(cfg + 34));
    static const char* const sizes[] = { nullptr, "small", "normal", "large", "xlarge" };
    if ((layout & 0x0F) && (layout & 0x0F) <= 4) add("%s", sizes[layout & 0x0F]);
    if ((layout & 0x30) == 0x10) add("%s", "notlong");
    else if ((layout & 0x30) == 0x20) add("%s", "long");
    if ((layout2 & 3) == 1) add("%s", "notround");
    else if ((layout2 & 3) == 2) add("%s", "round");
    if ((color & 3) == 1) add("%s", "nowidecg");
    else if ((color & 3) == 2) add("%s", "widecg");
    if ((color & 0x0C) == 0x04) add("%s", "lowdr");
    else if ((color & 0x0C) == 0x08) add("%s", "highdr");
    static const char* const orient[] = { nullptr, "port", "land", "square" };
    if (cfg[12] && cfg[12] <= 3) add("%s", orient[cfg[12]]);
    static const char* const modes[] = { nullptr, nullptr, "desk", "car", "television", "appliance", "watch", "vrheadset" };
    if ((ui & 0x0F) >= 2 && (ui & 0x0F) <= 7) add("%s", modes[ui & 0x0F]);
    if ((ui & 0x30) == 0x10) add("%s", "notnight");
    else if ((ui & 0x30) == 0x20) add("%s", "night");
    const u16 density = rd16(cfg + 14);
    switch (density) {
        case 0: break;
        case 120: add("%s", "ldpi"); break;
        case 160: add("%s", "mdpi"); break;
        case 213: add("%s", "tvdpi"); break;
        case 240: add("%s", "hdpi"); break;
        case 320: add("%s", "xhdpi"); break;
        case 480: add("%s", "xxhdpi"); break;
        case 640: add("%s", "xxxhdpi"); break;
        case 0xFFFE: add("%s", "anydpi"); break;
        case 0xFFFF: add("%s", "nodpi"); break;
        default: add("%udpi", density); break;
    }
    static const char* const touch[] = { nullptr, "notouch", "stylus", "finger" };
    if (cfg[13] && cfg[13] <= 3) add("%s", touch[cfg[13]]);
    const u8 input = cfg[18];
    if ((input & 3) == 1) add("%s", "keysexposed");
    else if ((input & 3) == 2) add("%s", "keyshidden");
    else if ((input & 3) == 3) add("%s", "keyssoft");
    static const char* const keys[] = { nullptr, "nokeys", "qwerty", "12key" };
    if (cfg[16] && cfg[16] <= 3) add("%s", keys[cfg[16]]);
    if ((input & 0x0C) == 0x04) add("%s", "navexposed");
    else if ((input & 0x0C) == 0x08) add("%s", "navhidden");
    static const char* const nav[] = { nullptr, "nonav", "dpad", "trackball", "wheel" };
    if (cfg[17] && cfg[17] <= 4) add("%s", nav[cfg[17]]);
    if (rd16(cfg + 20) && rd16(cfg + 22)) add("%ux%u", rd16(cfg + 20), rd16(cfg + 22));
    if (rd16(cfg + 24)) add("v%u", rd16(cfg + 24));
    if (rd16(cfg + 26)) add("minor%u", rd16(cfg + 26));
    if (cfg[52] & 3) add("gram%u", cfg[52] & 3);
    return len;
}
