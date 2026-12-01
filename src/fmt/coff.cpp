// COFF object / archive loader (PLAN.md §6.10). Stub until its milestone lands.
#include "fmt/image.h"
#include <stdio.h>

bool coff_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    (void)img; (void)arena; (void)data; (void)size; (void)opts;
    snprintf(err, err_cap, "COFF object / archive files are not supported yet");
    return false;
}
