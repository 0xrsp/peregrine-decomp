#include "fmt/ldutil.h"
#include "core/arena.h"
#include "core/sort.h"
#include "core/vec.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

void img_warn(Image* img, const char* fmt, ...) {
    const size_t len = strlen(img->warnings);
    if (len + 4 >= sizeof(img->warnings)) return;
    char* p = img->warnings + len;
    size_t cap = sizeof(img->warnings) - len;
    if (len) { memcpy(p, "; ", 2); p += 2; cap -= 2; }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(p, cap, fmt, ap);
    va_end(ap);
}

void ld_set_fixups(Image* img, Arena* arena, Vec<ObjFixup>* fixups) {
    const u32 n = fixups->count;
    if (n) {
        ObjFixup* tmp = (ObjFixup*)malloc((size_t)n * sizeof(ObjFixup));
        if (tmp) radix_sort(fixups->data, tmp, n, [](const ObjFixup& f) { return f.site; });
        free(tmp);
        img->fixups = arena_push_array<ObjFixup>(arena, n);
        if (img->fixups) {
            memcpy(img->fixups, fixups->data, (size_t)n * sizeof(ObjFixup));
            img->fixup_count = n;
        }
    }
    vec_free(fixups);
}

u32 ld_sort_unique(Rva* v, u32 n) {
    if (n < 2) return n;
    Rva* tmp = (Rva*)malloc((size_t)n * sizeof(Rva));
    if (!tmp) return n;
    radix_sort_u32(v, tmp, n);
    free(tmp);
    u32 m = 1;
    for (u32 i = 1; i < n; ++i)
        if (v[i] != v[m - 1]) v[m++] = v[i];
    return m;
}
