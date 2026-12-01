#pragma once
// objc_msgSend call sites with a known selector (DESIGN.md §6.5 Mach-O, §6.6 ObjC sends): for the listing and the
// decompiler. Built at the end of analysis_run for Mach-O images with ObjC metadata.
#include "analysis/analysis.h"

enum ObjcSendFlags : u8 {
    OBJC_SEND_TAIL = 1,             // jmp (tail call) rather than call
    OBJC_SEND_SUPER = 2,            // objc_msgSendSuper / objc_msgSendSuper2
    OBJC_SEND_STUB = 4,             // through an objc_msgSend$sel selector stub (selector from the stub)
};

struct ObjcSend {
    Rva call;                       // the call / jmp instruction
    Rva selref;                     // __objc_selrefs slot the selector was loaded from (RVA_NONE for stubs)
    const char* sel;
    u8 flags;                       // ObjcSendFlags
};

// Fills a->objc_sends (sorted by call). Called by analysis_run; no-op for images without ObjC metadata.
bool objc_resolve_sends(Analysis* a);
const ObjcSend* an_objc_send_at(const Analysis* a, Rva call);     // null if none
