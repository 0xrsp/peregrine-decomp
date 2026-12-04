#pragma once
// Java / Dalvik CTree readability idiom passes (docs/HANDOFF_PLAN.md §1 A.4.2 & A.4.5):
//   - synchronized (lock) { ... }  from __monitor_enter + try/catch(__monitor_exit; throw)
//   - duplicated finally factoring (catch (Throwable t) { CLEANUP; throw t; } -> finally { CLEANUP; })
//   - try-with-resources           (primary/suppressed exception + close() / $closeResource -> try (T r = expr) { ... })
//   - String switches              (two-stage s.hashCode() + s.equals("...") -> switch (s) { case "...": ... })
//   - Enum switches                ($SwitchMap$... / $EnumSwitchMapping$0 <clinit> -> switch (e) { case CONST: ... })
//   - Lambdas                      (__lambda(impl, captures...) -> (p0, p1) -> expr / Owner::method)
//   - Synthetic accessors          (access$NNN(...) -> obj.field / obj.field = val / obj.method(...))
#include "decomp/ctree.h"

struct Program;

struct JavaIdiomCtx {
    const Program* prog;            // optional: enables bytecode inspection for enum switches, lambdas, access$NNN
    u8 isa;                         // ISA_JVM or ISA_DALVIK (0 = generic)
};

// Runs all Java/Dalvik CTree idiom passes on `t` (no-op if t->il or t->body == NONE).
// Returns true if any transformation modified the tree.
bool ct_java_idioms(CTree* t, const JavaIdiomCtx* ctx = nullptr);

// Individual idiom passes (also callable directly for targeted testing / staged wiring):
bool ct_java_synchronized(CTree* t);
bool ct_java_finally(CTree* t);
bool ct_java_try_with_resources(CTree* t);
bool ct_java_string_switch(CTree* t);
bool ct_java_enum_switch(CTree* t, const JavaIdiomCtx* ctx);
bool ct_java_lambdas(CTree* t, const JavaIdiomCtx* ctx);
bool ct_java_accessors(CTree* t, const JavaIdiomCtx* ctx);
