#pragma once
// Fixed-width types and build macros come from libzcomms; only the PE-specific address type lives here.
#include "zc/types.h"

// Image-relative address. PE images are < 4 GiB, so tables store RVAs; u64 VAs only at the API boundary.
typedef u32 Rva;
constexpr Rva RVA_NONE = 0xFFFFFFFFu;
