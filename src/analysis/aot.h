#pragma once
// Program and analysis integration of native-runtime metadata: .NET NativeAOT (nativeaot.h) and GraalVM
// native-image (graalvm.h), MANAGED.md group B. Method names become SYM_DEBUG symbols and seeds, rebuilt pointer
// fields become relocation sites, runtime string literals become strings with xrefs, MethodTables / hubs labels.
#include "core/types.h"

struct Program;
struct Builder;
struct SigSet;

// program_open / program_open_buffer, after the debug info: detects and parses the runtime metadata.
void program_attach_aot(Program* p);
void program_detach_aot(Program* p);

// Analysis hooks (analysis/*.cpp passes):
void aot_add_signature_sets(Builder* b);  // sigpass.cpp: runtime helper sets (data/sigs/runtime/) for these images
const SigSet* aot_signature_set(const Program* p);     // that set (also part of the analysis-cache key), or null
bool aot_add_xrefs(Builder* b);         // xrefs.cpp, before sorting: references to string objects -> their text
bool aot_add_strings(Builder* b);       // after find_strings: string literals the scan missed (exact lengths)
void aot_add_labels(Builder* b);        // before sort_labels: MethodTables / hubs / string objects / headers

// One line for Summary / info: ".NET 10.0.15 NativeAOT, 1 234 MethodTables (276 named), ..." or null.
const char* aot_summary(const Program* p, char* buf, u32 cap);
