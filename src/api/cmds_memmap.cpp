// memmap: the memory map editor as a command (DESIGN.md §9). Each edit is validated against the current segments,
// then recorded as an undoable UT_MEMMAP record in the spec grammar of db_apply_memmap_edit (db/image_edits.cpp);
// cmd_invoke's ctx_sync_image (CLI / MCP) or session_sync_image (GUI) reopens the program, replays every edit and
// re-runs the analysis.
#include "api/api.h"
#include "zc/str.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static constexpr u64 MM_MAX_SPAN = 0xFFFFF000ull;      // memmap_add_block's limit on the mapped span
static constexpr u32 MM_NAME_MAX = 11;                 // Segment::name holds 11 bytes + NUL

// Hex number, "0x" optional (the spec's notation; addresses are VAs).
static bool parse_hex64(const char* s, u64* out) {
    if (!s) return false;
    while (*s == ' ') ++s;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    u64 v = 0;
    u32 n = 0;
    for (; *s; ++s, ++n) {
        const char c = *s;
        u32 d;
        if (c >= '0' && c <= '9') d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (u32)(c - 'A' + 10);
        else return false;
        if (n >= 16) return false;
        v = v << 4 | d;
    }
    if (!n) return false;
    *out = v;
    return true;
}

// "rwx", "r-x", "rw", "---", "-": SegFlags. Execute also sets SEG_CODE, as the GUI editor does.
static bool parse_perms(const char* s, u32* out) {
    u32 f = 0;
    u32 n = 0;
    for (; s && *s; ++s, ++n) {
        u32 bit;
        switch (*s) {
            case 'r': case 'R': bit = SEG_READ; break;
            case 'w': case 'W': bit = SEG_WRITE; break;
            case 'x': case 'X': bit = SEG_EXEC | SEG_CODE; break;
            case '-': continue;
            default: return false;
        }
        if (f & bit) return false;
        f |= bit;
    }
    if (!n || n > 3) return false;
    *out = f;
    return true;
}

static void perms_text(u32 flags, char* out) {
    out[0] = (flags & SEG_READ) ? 'r' : '-';
    out[1] = (flags & SEG_WRITE) ? 'w' : '-';
    out[2] = (flags & SEG_EXEC) ? 'x' : '-';
    out[3] = 0;
}

// Segment names are one word in the spec: spaces become '_', cut to what Segment::name holds (at a UTF-8 boundary).
// False for control characters or an empty result.
static bool clean_name(const char* in, char* out) {
    u32 n = 0;
    for (const u8* p = (const u8*)in; *p && n < MM_NAME_MAX; ++p) {
        if (*p < 0x20 || *p == 0x7F) return false;
        out[n++] = *p == ' ' || *p == '\t' ? '_' : (char)*p;
    }
    if (((u8)in[n] & 0xC0) == 0x80) {           // cut inside a character: drop its bytes
        while (n && ((u8)out[n - 1] & 0xC0) == 0x80) --n;
        if (n) --n;
    }
    out[n] = 0;
    return n > 0;
}

// Reject UNC (\\server\share, //server/share) and device / extended (\??\, \\?\, \\.\) paths, like the replay does.
static bool unsafe_path(const char* p) {
    if (!p || !p[0]) return true;
    if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/')) return true;
    if ((p[0] == '\\' || p[0] == '/') && p[1] == '?' && p[2] == '?' && (p[3] == '\\' || p[3] == '/')) return true;
    return false;
}

static const char* seg_name_of(const Image* img, u32 i) { return seg_display_name(&img->segs[i]); }

// A segment by name (exact, case-sensitive; must be unique), by a VA inside it, or by a symbol name inside it.
static bool find_segment(CmdCtx* ctx, const char* text, u32* out, CmdOut* o) {
    const Image* img = &ctx->prog->img;
    if (!text || !text[0]) return out_error(o, "missing address (a segment name or an address inside the segment)");
    u32 hits = 0, hit = 0;
    for (u32 i = 0; i < img->seg_count; ++i)
        if (!strcmp(img->segs[i].name, text) || (img->segs[i].long_name && !strcmp(img->segs[i].long_name, text))) {
            if (!hits) hit = i;
            ++hits;
        }
    if (hits > 1) return out_error(o, "%u segments are named '%s': give an address inside one", hits, text);
    if (hits) { *out = hit; return true; }
    u64 va;
    Rva rva = RVA_NONE;
    if (parse_hex64(text, &va)) rva = image_rva(img, va);
    else rva = db_resolve(ctx->db, ctx->an, text);
    if (rva != RVA_NONE)
        for (u32 i = 0; i < img->seg_count; ++i)
            if (rva >= img->segs[i].rva && rva - img->segs[i].rva < img->segs[i].vsize) { *out = i; return true; }
    return out_error(o, "no segment named or containing '%s' (list_segments shows them)", text);
}

// The checks memmap_add_block makes on replay: no overlap, no wrap, mapped span within 4 GiB.
static bool check_block(const Image* img, u64 va, u64 size, CmdOut* o) {
    if (!size) return out_error(o, "the block size must not be 0");
    if (size > MM_MAX_SPAN) return out_error(o, "block of 0x%llX bytes is too large", (unsigned long long)size);
    if (va + size < va) return out_error(o, "0x%llX + 0x%llX wraps the address space", (unsigned long long)va, (unsigned long long)size);
    for (u32 i = 0; i < img->seg_count; ++i) {
        const u64 lo = img->base + img->segs[i].rva, hi = lo + img->segs[i].vsize;
        if (va < hi && va + size > lo)
            return out_error(o, "0x%llX..0x%llX overlaps segment %s (0x%llX..0x%llX)", (unsigned long long)va,
                             (unsigned long long)(va + size), seg_name_of(img, i), (unsigned long long)lo, (unsigned long long)hi);
    }
    if (img->mem) {
        const u64 lo = va < img->base ? va : img->base;
        const u64 old_hi = img->base + img->mem_size;
        const u64 hi = va + size > old_hi ? va + size : old_hi;
        if (((hi - lo + 0xFFF) & ~0xFFFull) > MM_MAX_SPAN)
            return out_error(o, "the image would span more than 4 GiB (base %llX, block at %llX)", (unsigned long long)img->base,
                             (unsigned long long)va);
    }
    return true;
}

// Records the spec and confirms it (text: two lines; JSON: ok / edit / index / result).
static bool record(CmdCtx* ctx, CmdOut* o, const char* spec, const char* what) {
    if (!db_add_memmap_edit(ctx->db, spec, ctx->source)) return out_error(o, "invalid memory map edit '%s' (or out of memory)", spec);
    const u32 index = ctx->db->tables[UT_MEMMAP].count - 1;
    out_text(o, "%s\nrecorded memory map edit #%u: %s (undoable; the program is reloaded and re-analysed)\n", what, index, spec);
    out_bool(o, "ok", true);
    out_json_u64(o, "index", index);
    out_json_str(o, "edit", spec);
    out_json_str(o, "result", what);
    return true;
}

static bool mm_list(CmdCtx* ctx, CmdOut* o) {
    const Database* db = ctx->db;
    const Vec<UserRec>& t = db->tables[UT_MEMMAP];
    out_text(o, "%u memory map edit%s (replayed in order when the file is opened; undoable)\n", t.count, t.count == 1 ? "" : "s");
    out_list_begin(o, "edits");
    for (u32 i = 0; i < t.count; ++i) {
        out_obj_begin(o, nullptr);
        out_text(o, "  #%-3u ", i);
        out_json_u64(o, "index", i);
        out_str(o, "edit", db_str(db, t.data[i].v0));
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    if (db->warning[0] && strstr(db->warning, "memory map")) {
        out_text(o, "warning: %s\n", db->warning);
        out_json_str(o, "warning", db->warning);
    }
    return true;
}

static bool mm_add(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Image* img = &ctx->prog->img;
    u64 va;
    if (!parse_hex64(arg_str(args, "address"), &va)) return out_error(o, "add: address must be a hex VA");
    if (!arg_has(args, "size")) return out_error(o, "add: missing size");
    const u64 size = arg_u32(args, "size", 0);
    u32 flags = SEG_READ | SEG_WRITE;
    if (arg_has(args, "perms") && !parse_perms(arg_str(args, "perms"), &flags))
        return out_error(o, "perms: use r, w, x and - (e.g. rw-, r-x)");
    char name[16];
    if (!clean_name(arg_str(args, "name", "block"), name)) return out_error(o, "invalid segment name");
    if (!check_block(img, va, size, o)) return false;
    char spec[128], what[160], pm[4];
    snprintf(spec, sizeof(spec), "add %llX %llX %X %s", (unsigned long long)va, (unsigned long long)size, flags, name);
    perms_text(flags, pm);
    snprintf(what, sizeof(what), "new segment %s %016llX..%016llX %s, zero-filled", name, (unsigned long long)va,
             (unsigned long long)(va + size), pm);
    return record(ctx, o, spec, what);
}

static bool mm_file(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Image* img = &ctx->prog->img;
    u64 va;
    if (!parse_hex64(arg_str(args, "address"), &va)) return out_error(o, "file: address must be a hex VA");
    if (arg_has(args, "size")) return out_error(o, "file: maps the whole file (size is not supported)");
    const char* path = arg_str(args, "path");
    if (!path || !path[0]) return out_error(o, "file: missing path");
    if (unsafe_path(path)) return out_error(o, "file: UNC and device paths are not allowed");
    wchar_t wpath[1024], full[1024];
    if (!wide_from_utf8(wpath, ARRAY_COUNT(wpath), path)) return out_error(o, "file: invalid path");
    const DWORD n = GetFullPathNameW(wpath, ARRAY_COUNT(full), full, nullptr);
    if (!n || n >= ARRAY_COUNT(full)) return out_error(o, "file: invalid path");
    char full8[1024];
    if (!utf8_from_wide(full8, sizeof(full8), full) || unsafe_path(full8)) return out_error(o, "file: UNC and device paths are not allowed");
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExW(full, GetFileExInfoStandard, &fa) || (fa.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        return out_error(o, "file: not an existing file: %s", full8);
    const u64 size = (u64)fa.nFileSizeHigh << 32 | fa.nFileSizeLow;
    if (!size) return out_error(o, "file: %s is empty", full8);
    u32 flags = SEG_READ | SEG_EXEC;
    if (arg_has(args, "perms") && !parse_perms(arg_str(args, "perms"), &flags))
        return out_error(o, "perms: use r, w, x and - (e.g. rw-, r-x)");
    // Default name: the file name.
    const char* base = full8;
    for (const char* p = full8; *p; ++p)
        if (*p == '\\' || *p == '/') base = p + 1;
    char name[16];
    if (!clean_name(arg_str(args, "name", base), name)) return out_error(o, "invalid segment name");
    if (!check_block(img, va, size, o)) return false;
    char spec[1100], what[1200], pm[4];
    snprintf(spec, sizeof(spec), "file %llX %X %s %s", (unsigned long long)va, flags, name, full8);
    if (strlen(spec) > 1000) return out_error(o, "file: path too long");
    perms_text(flags, pm);
    snprintf(what, sizeof(what), "new segment %s %016llX..%016llX %s, 0x%llX bytes of %s", name, (unsigned long long)va,
             (unsigned long long)(va + size), pm, (unsigned long long)size, full8);
    return record(ctx, o, spec, what);
}

static bool mm_split(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Image* img = &ctx->prog->img;
    const char* text = arg_str(args, "address");
    if (!text || !text[0]) return out_error(o, "split: missing address");
    u64 va;
    if (!parse_hex64(text, &va)) {
        const Rva r = db_resolve(ctx->db, ctx->an, text);
        if (r == RVA_NONE) return out_error(o, "split: '%s' is not a hex VA or a known name", text);
        va = ctx_va(ctx, r);
    }
    const Rva cut = image_rva(img, va);
    u32 seg = img->seg_count;
    for (u32 i = 0; cut != RVA_NONE && i < img->seg_count; ++i)
        if (cut > img->segs[i].rva && cut - img->segs[i].rva < img->segs[i].vsize) { seg = i; break; }
    if (seg == img->seg_count)
        return out_error(o, "split: %llX is not inside a segment (or is a segment's first byte)", (unsigned long long)va);
    char name[16] = "-";
    if (arg_has(args, "name") && !clean_name(arg_str(args, "name"), name)) return out_error(o, "invalid segment name");
    char spec[64], what[160];
    snprintf(spec, sizeof(spec), "split %llX %s", (unsigned long long)va, name);
    snprintf(what, sizeof(what), "segment %s split at %016llX; the upper part is %s", seg_name_of(img, seg), (unsigned long long)va,
             strcmp(name, "-") ? name : img->segs[seg].name);
    return record(ctx, o, spec, what);
}

static bool mm_rebase(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Image* img = &ctx->prog->img;
    u64 base;
    if (!parse_hex64(arg_str(args, "address"), &base)) return out_error(o, "rebase: address must be the new base (hex)");
    if (base == img->base) return out_error(o, "rebase: the image is already at %llX", (unsigned long long)base);
    if (base + img->mem_size < base) return out_error(o, "rebase: base + image size wraps the address space");
    char spec[64], what[128];
    snprintf(spec, sizeof(spec), "rebase %llX", (unsigned long long)base);
    snprintf(what, sizeof(what), "image base %016llX -> %016llX", (unsigned long long)img->base, (unsigned long long)base);
    return record(ctx, o, spec, what);
}

static bool mm_segment_edit(CmdCtx* ctx, const char* action, const CmdArgs* args, CmdOut* o) {
    const Image* img = &ctx->prog->img;
    u32 seg;
    if (!find_segment(ctx, arg_str(args, "address"), &seg, o)) return false;
    const Segment& s = img->segs[seg];
    char spec[64], what[160];
    if (!strcmp(action, "flags")) {
        u32 perms;
        if (!arg_has(args, "perms") || !parse_perms(arg_str(args, "perms"), &perms))
            return out_error(o, "flags: perms must be r, w, x and - (e.g. rw-, r-x)");
        const u32 flags = (s.flags & ~(u32)(SEG_READ | SEG_WRITE | SEG_EXEC | SEG_CODE)) | perms;
        char was[4], now[4];
        perms_text(s.flags, was);
        perms_text(flags, now);
        if (flags == s.flags) {
            out_text(o, "segment %s is already %s: nothing recorded\n", s.name, now);
            out_bool(o, "ok", true);
            out_json_str(o, "result", "unchanged");
            return true;
        }
        snprintf(spec, sizeof(spec), "flags %X %X", seg, flags);
        snprintf(what, sizeof(what), "segment %s: %s -> %s", s.name, was, now);
    } else if (!strcmp(action, "rename")) {
        char name[16];
        if (!clean_name(arg_str(args, "name", ""), name)) return out_error(o, "rename: missing or invalid name");
        snprintf(spec, sizeof(spec), "rename %X %s", seg, name);
        snprintf(what, sizeof(what), "segment %s at %016llX renamed to %s", s.name, (unsigned long long)ctx_va(ctx, s.rva), name);
    } else {
        snprintf(spec, sizeof(spec), "remove %X", seg);
        snprintf(what, sizeof(what), "segment %s %016llX..%016llX removed (its bytes read as zero)", s.name,
                 (unsigned long long)ctx_va(ctx, s.rva), (unsigned long long)ctx_va(ctx, s.rva) + s.vsize);
    }
    return record(ctx, o, spec, what);
}

static const ArgDesc s_memmap_args[] = {
    { "action", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "add | file | split | rebase | flags | rename | remove | list" },
    { "address", ARG_STRING, ARGF_POSITIONAL,
      "add / file: VA of the new block (hex); split: VA (or name) to cut at; rebase: the new base; flags / rename / remove: "
      "the segment (name, or an address inside it)" },
    { "size", ARG_U32, 0, "add: block size in bytes (decimal or 0x hex)" },
    { "perms", ARG_STRING, 0, "add / file / flags: permissions as rwx, r-x, rw-, ... (add default rw-, file default r-x)" },
    { "name", ARG_STRING, 0, "add / file / split: name of the new segment; rename: the new name (11 bytes max, spaces -> _)" },
    { "path", ARG_STRING, 0, "file: local file whose bytes are mapped (whole file; no UNC / device paths)" },
};

static bool cmd_memmap(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* action = arg_str(args, "action", "");
    if (!strcmp(action, "list")) return mm_list(ctx, o);
    if (!strcmp(action, "add")) return mm_add(ctx, args, o);
    if (!strcmp(action, "file")) return mm_file(ctx, args, o);
    if (!strcmp(action, "split")) return mm_split(ctx, args, o);
    if (!strcmp(action, "rebase")) return mm_rebase(ctx, args, o);
    if (!strcmp(action, "flags") || !strcmp(action, "rename") || !strcmp(action, "remove")) return mm_segment_edit(ctx, action, args, o);
    return out_error(o, "unknown action '%s' (add, file, split, rebase, flags, rename, remove, list)", action);
}

static const CmdDesc s_memmap = { "memmap", "memmap",
                                  "Edit the memory map: add a zero block or a file's bytes, split / rename / remove a segment, change "
                                  "permissions, rebase; list the recorded edits. Undoable; the program is reloaded and re-analysed",
                                  CG_EDIT, CMD_ARGS(s_memmap_args), CMD_MUTATES, cmd_memmap };
CMD_REGISTER(s_memmap);
