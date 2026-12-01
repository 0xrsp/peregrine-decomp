#include "core/sort.h"

void radix_sort_u32(u32* a, u32* tmp, u32 n) {
    radix_sort(a, tmp, n, [](u32 x) { return x; });
}
