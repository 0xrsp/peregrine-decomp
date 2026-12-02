#pragma once
// Helpers shared by tests/test_jswrap.cpp and tests/test_jswrap_corpus.cpp (JS / Perl / Ruby wrappers).
#include "fmt/container.h"
#include "fmt/mf.h"

struct Arena;

u8* jw_read_file(const char* path, u64* size);              // malloc'd, null when missing
void jw_sha256_hex(const u8* p, u64 n, char out[65]);
u32 jw_find(const ContainerList* l, const char* path);       // entry index or CE_NONE
bool jw_member(const ContainerList* l, const char* path, Arena* a, const u8** out, u64* size);
// Checks members prefix + path against a "path<TAB>size<TAB>sha256" truth file (all rows, or only `only`). Returns
// the number of rows matched.
u32 jw_check_tree(const ContainerList* l, const char* truth, const char* prefix, Arena* a, const char* const* only,
                  u32 only_count);
const char* jw_manifest_value(const MfDoc* d, const char* section, const char* key);
