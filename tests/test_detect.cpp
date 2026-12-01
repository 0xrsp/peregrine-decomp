// Format detection (fmt/load.cpp).
#include "test.h"
#include <string.h>

TEST(test_detect_formats, "format detection") {
    u8 buf[64] = {};
    CHECK(image_detect(buf, 0) == FMT_UNKNOWN);
    memcpy(buf, "MZ", 2);
    CHECK(image_detect(buf, sizeof(buf)) == FMT_PE);
    memset(buf, 0, sizeof(buf));
    memcpy(buf, "\x7F" "ELF", 4);
    buf[16] = 2;                                    // ET_EXEC
    CHECK(image_detect(buf, sizeof(buf)) == FMT_ELF);
    buf[16] = 1;                                    // ET_REL
    CHECK(image_detect(buf, sizeof(buf)) == FMT_ELF_REL);
    memset(buf, 0, sizeof(buf));
    const u32 mh64 = 0xFEEDFACF;
    memcpy(buf, &mh64, 4);
    CHECK(image_detect(buf, sizeof(buf)) == FMT_MACHO);
    memcpy(buf, "!<arch>\n", 8);
    CHECK(image_detect(buf, sizeof(buf)) == FMT_COFF_OBJ);
    CHECK(!strcmp(format_name(FMT_MACHO), "Mach-O"));
    CHECK(!strcmp(arch_name(ARCH_X86_16), "x86-16"));
}
