// Generic loaders for managed / bytecode modules (vm_format.h): flat-file and bundle-image layouts, image hooks.
#include "fmt/vm/vm_format.h"
#include "fmt/container.h"
#include "fmt/raw.h"
#include "core/arena.h"
#include "core/decompress.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

// ---- registries (sorted once, independent of static-init order) ----

static VmFormatReg* s_formats;
static VmHookReg* s_hooks;

void vm_format_register(VmFormatReg* r) { r->next = s_formats; s_formats = r; }
void vm_hook_register(VmHookReg* r) { r->next = s_hooks; s_hooks = r; }

namespace {
struct FormatTable {
    const VmFormatDesc* rows[64];
    u32 count;
};
struct HookTable {
    const VmImageHook* rows[16];
    u32 count;
};

const FormatTable* formats() {
    static const FormatTable t = [] {
        FormatTable x = {};
        for (VmFormatReg* r = s_formats; r && x.count < ARRAY_COUNT(x.rows); r = r->next)
            if (r->desc) x.rows[x.count++] = r->desc;
        for (u32 i = 1; i < x.count; ++i)
            for (u32 j = i; j > 0; --j) {
                const VmFormatDesc* a = x.rows[j - 1];
                const VmFormatDesc* b = x.rows[j];
                if (a->format < b->format || (a->format == b->format && strcmp(a->name, b->name) <= 0)) break;
                x.rows[j - 1] = b;
                x.rows[j] = a;
            }
        return x;
    }();
    return &t;
}

const HookTable* hooks() {
    static const HookTable t = [] {
        HookTable x = {};
        for (VmHookReg* r = s_hooks; r && x.count < ARRAY_COUNT(x.rows); r = r->next)
            if (r->desc) x.rows[x.count++] = r->desc;
        for (u32 i = 1; i < x.count; ++i)
            for (u32 j = i; j > 0 && strcmp(x.rows[j - 1]->name, x.rows[j]->name) > 0; --j) {
                const VmImageHook* a = x.rows[j - 1];
                x.rows[j - 1] = x.rows[j];
                x.rows[j] = a;
            }
        return x;
    }();
    return &t;
}
}  // namespace

u32 vm_format_count() { return formats()->count; }
const VmFormatDesc* vm_format_at(u32 i) { return i < formats()->count ? formats()->rows[i] : nullptr; }

const VmFormatDesc* vm_format_detect(const u8* d, u64 n) {
    const FormatTable* t = formats();
    for (u32 i = 0; i < t->count; ++i)
        if (t->rows[i]->detect && t->rows[i]->load && t->rows[i]->detect(d, n)) return t->rows[i];
    return nullptr;
}

const VmFormatDesc* vm_format_of(u8 format) {
    const FormatTable* t = formats();
    for (u32 i = 0; i < t->count; ++i)
        if (t->rows[i]->format == format) return t->rows[i];
    return nullptr;
}

void vm_warn(VmLoadCtx* c, const char* fmt, ...) {
    char tmp[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    img_warn(c->img, "%s", tmp);
}

static bool alloc_mem(Image* img, u64 size, char* err, u32 err_cap) {
    if (size > VM_IMAGE_MAX) { snprintf(err, err_cap, "too large for a bytecode image (%llu bytes)", (unsigned long long)size); return false; }
    img->mem = (u8*)VirtualAlloc(nullptr, size ? size : 1, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img->mem) { snprintf(err, err_cap, "out of memory"); return false; }
    img->mem_size = (u32)size;
    return true;
}

Rva vm_add_segment(VmLoadCtx* c, const char* name, const char* long_name, u32 size, u32 flags) {
    Image* img = c->img;
    const u64 start = ((u64)img->mem_size + VM_BUNDLE_ALIGN - 1) & ~(u64)(VM_BUNDLE_ALIGN - 1);
    const u64 end = start + size;
    if (end > VM_IMAGE_MAX) return RVA_NONE;
    u8* mem = (u8*)VirtualAlloc(nullptr, end ? end : 1, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    Segment* segs = arena_push_array<Segment>(c->arena, (u64)img->seg_count + 1);
    if (!mem || !segs) { if (mem) VirtualFree(mem, 0, MEM_RELEASE); return RVA_NONE; }
    if (img->mem) {
        memcpy(mem, img->mem, img->mem_size);
        VirtualFree(img->mem, 0, MEM_RELEASE);
    }
    img->mem = mem;
    img->mem_size = (u32)end;
    if (img->seg_count) memcpy(segs, img->segs, (size_t)img->seg_count * sizeof(Segment));
    Segment* s = &segs[img->seg_count];
    *s = {};
    s->rva = (Rva)start;
    s->vsize = size;
    s->flags = flags;
    strncpy_s(s->name, name ? name : "seg", _TRUNCATE);
    if (long_name) s->long_name = arena_strdup(c->arena, long_name, strlen(long_name));
    img->segs = segs;
    ++img->seg_count;
    return (Rva)start;
}

static void init_vm_image(Image* img, const u8* file, u64 size, u8 format, u8 isa, u8 layout) {
    *img = {};
    img->file = file;
    img->file_size = size;
    img->entry = RVA_NONE;
    img->arch = ARCH_NONE;
    img->abi = ABI_NONE;
    img->format = (Format)format;
    img->isa = isa;
    img->layout = layout;
    img->layout_version = VM_LAYOUT_VERSION;
    img->security_cookie = RVA_NONE;
}

static bool finish(VmModule* m, Image* img, Arena* arena, char* err, u32 err_cap) {
    if (!vm_module_finish(m, img, arena, err, err_cap)) {
        vm_module_discard(m);
        image_free(img);
        return false;
    }
    return true;
}

bool vm_load_flat(const VmFormatDesc* row, Image* img, Arena* arena, const u8* d, u64 n, const LoadOptions* opts,
                  char* err, u32 err_cap) {
    init_vm_image(img, d, n, row->format, row->isa, LAYOUT_FLAT);
    if (!n) { snprintf(err, err_cap, "empty file"); return false; }
    if (!alloc_mem(img, n, err, err_cap)) return false;
    memcpy(img->mem, d, n);
    img->segs = arena_push_array<Segment>(arena, 1);
    VmModule* m = vm_module_new(arena, row->isa, row->style, row->format);
    if (!img->segs || !m) { image_free(img); snprintf(err, err_cap, "out of memory"); return false; }
    Segment* s = &img->segs[0];
    s->rva = 0;
    s->vsize = s->file_size = (u32)n;
    s->file_off = 0;
    s->flags = SEG_READ | SEG_CODE | SEG_IDATA;
    strncpy_s(s->name, row->name, _TRUNCATE);
    img->seg_count = 1;
    VmLoadCtx c = { img, arena, m, opts, nullptr, 0, 1 };
    if (!row->load(&c, 0, (u32)n)) {
        snprintf(err, err_cap, "%s: malformed file%s%s", row->name, img->warnings[0] ? ": " : "", img->warnings);
        vm_module_discard(m);
        image_free(img);
        return false;
    }
    return finish(m, img, arena, err, err_cap);
}

namespace {
struct BundlePick {
    u32 entry;
    const VmFormatDesc* row;
};
}  // namespace

// The row a member belongs to: name filter first (cheap), content check when the member's bytes are known.
static const VmFormatDesc* bundle_row_for(const ContainerEntry& e) {
    if (e.flags & (CE_DIR | CE_ENCRYPTED | CE_UNSUPPORTED) || !e.path) return nullptr;
    const FormatTable* t = formats();
    for (u32 i = 0; i < t->count; ++i) {
        const VmFormatDesc* r = t->rows[i];
        if (!(r->flags & VFF_BUNDLE) || !r->load) continue;
        if (r->bundle_member ? r->bundle_member(e.path) : (e.data && r->detect && r->detect(e.data, e.size))) return r;
    }
    return nullptr;
}

u32 vm_bundle_count(const ContainerList* list) {
    u32 n = 0;
    for (u32 i = 0; i < list->count; ++i) n += bundle_row_for(list->entries[i]) != nullptr;
    return n;
}

bool vm_load_bundle(Image* img, Arena* arena, const ContainerList* list, const LoadOptions* opts, char* err, u32 err_cap) {
    u32 count = 0;
    BundlePick* picks = arena_push_array<BundlePick>(arena, list->count ? list->count : 1);
    if (!picks) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < list->count && count < VM_BUNDLE_MAX_MEMBERS; ++i)
        if (const VmFormatDesc* r = bundle_row_for(list->entries[i])) picks[count++] = { i, r };
    if (!count) { snprintf(err, err_cap, "no bytecode members"); return false; }
    // Every member's bytes first (the layout needs the sizes); members that fail to extract are skipped.
    const u8** data = arena_push_array<const u8*>(arena, count);
    u64* sizes = arena_push_array<u64>(arena, count);
    if (!data || !sizes) { snprintf(err, err_cap, "out of memory"); return false; }
    // The most common row decides the image's format / ISA (an apk: dex; a jar: class).
    const VmFormatDesc* main = picks[0].row;
    u64 total = 0;
    u32 skipped = 0;
    char first_err[160] = {};
    for (u32 k = 0; k < count; ++k) {
        char e[160];
        if (!container_extract(list, picks[k].entry, arena, DEC_DEFAULT_CAP, &data[k], &sizes[k], e, sizeof(e)) ||
            (picks[k].row->detect && !picks[k].row->detect(data[k], sizes[k]))) {
            if (!skipped && e[0]) snprintf(first_err, sizeof(first_err), "%s", e);
            data[k] = nullptr;
            sizes[k] = 0;
            ++skipped;
            continue;
        }
        total = ((total + VM_BUNDLE_ALIGN - 1) & ~(u64)(VM_BUNDLE_ALIGN - 1)) + sizes[k];
        if (total > VM_IMAGE_MAX) { snprintf(err, err_cap, "bundle too large (over %llu bytes)", (unsigned long long)VM_IMAGE_MAX); return false; }
    }
    if (skipped == count) { snprintf(err, err_cap, "no loadable bytecode members%s%s", first_err[0] ? ": " : "", first_err); return false; }
    init_vm_image(img, list->src, list->src_size, FMT_BUNDLE, main->isa, LAYOUT_BUNDLE);
    if (!alloc_mem(img, total, err, err_cap)) return false;
    img->segs = arena_push_array<Segment>(arena, count - skipped);
    VmModule* m = vm_module_new(arena, main->isa, main->style, FMT_BUNDLE);
    if (!img->segs || !m) { image_free(img); snprintf(err, err_cap, "out of memory"); return false; }
    u64 at = 0;
    u32 loaded = 0, failed = 0;
    for (u32 k = 0; k < count; ++k) {
        if (!data[k]) continue;
        at = (at + VM_BUNDLE_ALIGN - 1) & ~(u64)(VM_BUNDLE_ALIGN - 1);
        memcpy(img->mem + at, data[k], sizes[k]);
        const ContainerEntry& e = list->entries[picks[k].entry];
        Segment* s = &img->segs[img->seg_count];
        *s = {};
        s->rva = (Rva)at;
        s->vsize = s->file_size = (u32)sizes[k];
        s->file_off = (u32)at;                  // offset in the bundle image (the members are not 1:1 in the file)
        s->flags = SEG_READ | SEG_CODE | SEG_IDATA;
        snprintf(s->name, sizeof(s->name), "m%u", img->seg_count);
        s->long_name = e.path;
        VmLoadCtx c = { img, arena, m, opts, e.path, img->seg_count, count - skipped };
        ++img->seg_count;
        if (picks[k].row->load(&c, (Rva)at, (u32)sizes[k])) ++loaded;
        else ++failed;
        at += sizes[k];
    }
    if (skipped) img_warn(img, "%u bytecode members not loaded%s%s", skipped, first_err[0] ? ": " : "", first_err);
    if (failed) img_warn(img, "%u of %u members malformed", failed, loaded + failed);
    return finish(m, img, arena, err, err_cap);
}

void vm_run_image_hooks(Image* img, Arena* arena, const LoadOptions* opts) {
    const HookTable* t = hooks();
    for (u32 i = 0; i < t->count && !img->vm; ++i) {
        const VmImageHook* h = t->rows[i];
        if (!h->applies || !h->load || !h->applies(img)) continue;
        VmModule* m = vm_module_new(arena, h->isa, h->style, img->format);
        if (!m) return;
        VmLoadCtx c = { img, arena, m, opts, nullptr, 0, 1 };
        char err[160];
        if (!h->load(&c)) {
            img_warn(img, "%s: not loaded", h->name);
            vm_module_discard(m);
            continue;
        }
        if (!vm_module_finish(m, img, arena, err, sizeof(err))) {
            img_warn(img, "%s: %s", h->name, err);
            vm_module_discard(m);
            img->vm = nullptr;
        }
    }
}
