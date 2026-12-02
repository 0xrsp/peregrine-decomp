#pragma once
// Executes decompiler output (docs/MANAGED.md §5 "Semantic fixtures"): an interpreter over the C token stream of
// bytecode functions (DecompOut.toks). The fixtures are real modules built by the real toolchains; next to each one is
// a truth file written by the same program running on its own runtime. A case passes when the decompiled text,
// executed, returns what the runtime returned (or throws the same exception): wrong constants, lost switch cases,
// swapped operands, dropped handlers and bad structuring all fail, however plausible the text looks.
//
// Truth file: UTF-8, LF, '#' comments, one case per line:
//     <function>|<arg>;<arg>;...|<result>
// <function>  analysis display name up to its '(' (JVM / Dalvik "com.peregrine.sem.Arith.shifts", CIL
//             "Peregrine.Sem.Arith::Shifts", wasm "shifts"). Static functions, one overload per name.
// values      i:-5    32-bit int (also bool / byte / short / char, as a number)     u:5     32-bit unsigned
//             l:-5    64-bit int                                                    L:5     64-bit unsigned
//             f:3F800000    f32 bits, hex (any NaN = 7FC00000)
//             d:3FF0000000000000    f64 bits, hex (any NaN = 7FF8000000000000)
//             s:68656C6C6F    string, hex of its UTF-8 (lone surrogates: not supported)
//             b:00FF10    byte array, hex       I:1,-2,3    int array       J:1,2    long array       n:    null
// results     the same, or `void`, or `!Name` = throws an exception with that simple class name
#include "test_vl.h"

struct VeStats {
    u32 cases, pass;
    u32 wrong;                  // ran and gave another result (a decompiler bug, or an evaluator bug)
    u32 unsupported;            // the function didn't decompile or the text uses something the evaluator doesn't know
    u32 funcs;                  // distinct functions named by the truth file
};

// Runs every case of `truth_path` against the module at `module_path`. Every wrong / unsupported case is a failed check
// with the case, both results and (first case per function) the decompiled text.
VeStats ve_run_truth(const char* label, const char* module_path, const char* truth_path);
// The same for a loaded module (a jar / apk member, a module opened another way).
VeStats ve_run_truth_on(const char* label, VlLoaded* l, const char* truth_path);
