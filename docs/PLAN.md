# peregrine-decomp — What's left

Milestones M0–M12 are done (relative parity with Ghidra / Binary Ninja for x86 in native formats). This file lists
only the work that remains; remove items as they land. Architecture, decisions and measurements:
[DESIGN.md](DESIGN.md). Managed / bytecode formats: the draft in [MANAGED.md](MANAGED.md).

## Later (in scope, not started)

Designed in DESIGN.md §6.16, §6.18, §6.19.

- **Scripting + plugins**: `peregrine_core.dll` C API, plugin DLLs (commands, passes, loaders, type libraries,
  views), Python package over the C API via `ctypes`, `batch` mode. C API versioning decided then.
- **Emulator sandbox** (x64 Windows first; design in DESIGN.md §6.18), in this order:
  1. CPU core: own x86-64 interpreter on Zydis with a decoded-block cache (integer, control flow, string ops,
     SSE2; CPUID without AVX), differential tests against the host CPU in the fuzz harness; ship function mode
     (run a function / range with hooks: string decryption, unpacking stubs).
  2. Target model shared with the debugger (processes, threads, modules, breakpoints, registers, memory).
  3. Windows process bring-up: real `ntdll` / `kernel32` / `kernelbase` from a DLL folder, PEB / TEB /
     `KUSER_SHARED_DATA` / ApiSet / NLS, start at `LdrInitializeThunk`, the first `Nt*` syscalls (numbers read from
     `ntdll`), exceptions through `KiUserExceptionDispatcher`, a fake console; done when a console hello world
     reaches `main`.
  4. Sandbox environment: virtual file system, registry hive, fake network (DNS sinkhole), instruction-count clock,
     deterministic thread scheduler, API trace typed from the type libraries, DLL-boundary stubs for win32k / AFD /
     ALPC.
  5. App integration: debugger-style panels, coverage overlay, resolved indirect targets fed back to analysis,
     dump unpacked memory as a new program, CLI / MCP commands, copy-on-write snapshots.
  6. Later: WHPX backend, AVX / x87, 32-bit x86 (SysWOW64 DLLs, trap `Wow64Transition`), Linux ELF personality.
- **Debugger**: target model, local Win32 backend, gdb-remote client, debugger panels synced with the static views,
  MCP debugger tools. Agents may use every debugger action through MCP without a GUI confirmation (decided
  2026-12-01).
- **Network symbol lookups**: Microsoft symbol server, debuginfod (today only local paths).

## Open items

- **GUI**: rebindable keys; search over the decompiler output; saving moved graph nodes / views in the database;
  graph node grouping.
- **MCP**: record a session with Claude Code as the client; `open_binary` from an agent opening a visible GUI tab.
- **Analysis**: feed VSA results back into the analysis (indirect jumps / calls); jump-reached fragments that analysis
  splits into their own function (deadlock.exe sub_140011B60) should belong to their parent.
- **Run-time imports** (DESIGN.md §6.5):
  - Other API-hash schemes: ROR13 (shellcode), CRC32, djb2, FNV-1a 64, and hashes computed through shift-add
    sequences instead of `imul`.
  - Names held in a table and resolved in a loop (`try_get_function_slow`, CRT `module_names` arrays).
  - Names from stack strings or decrypted at run time (xorstr): needs the emulator's function mode.
  - `LdrGetProcedureAddress` / `MmGetSystemRoutineAddress` (`ANSI_STRING` / `UNICODE_STRING` arguments).
  - x86 resolver wrappers without an `ebp` frame (stack arguments tracked through `esp`).
  - Pointers spilled to the stack before their call.
  - `project_add_dependencies` (image only) doesn't see run-time libraries of programs it adds: only implicit
    projects do.
- **Projects (GUI)**: remove a program, add files through a dialog, show `dyn_` links in the callers table with
  their kind.
- **Debug info / formats**: `.dwp` packages; DWARF in relocatable `.o` (relocations not applied); ObjC1 protocols /
  properties; cross-image direct branches in dyld shared caches (stubs only); slide info v1 / v3+.
- **Signatures**: ELF / Mach-O sets (need static glibc / libstdc++ / libc++ archives); CRT version hints; fuzzy
  (mnemonic) matching.
- **Diffing**: graph and decompiler side-by-side diffs.

## Decompiler leftovers

From the two sweeps over deadlock.exe (DESIGN.md §14: gotos 1 540 → 523, `__insert` 233 → 18, `in_` reads 235 → 10).

- **Structuring**: ~290 forward skips out of nested ifs into multi-predecessor joins (incl. `__crt_strtox` digit-range
  chains that need IR-level reverse jump threading), ~80 multi-exit loop exits, `sub ecx, 1; jz` switch chains through
  a phi not seen as compare trees, shared return tails over the copy limit; irreducible regions (no node splitting);
  `__except` handlers inside the function and Itanium landing pads inlined (still references); x86 SEH try levels as
  blocks; `call f; int3` after a returning function prints `__debugbreak()`; an inlined `__finally` printing
  `return f(...)`.
- **Data flow**: 18 `__insert` (16-byte struct values built on the stack, partial writes before an `int` argument,
  `_alloca_probe`); 47 locals read before assignment (`_ReturnAddress()` as `arg_0`, values only known from a branch
  condition); x86 `_SEH_prolog4` frames give ~3 000 `in_ebp` in SysWOW64 kernel32; x86 inlined /GS with `push eax`;
  `fldcw` dropped (rounding mode); x86 64-bit returns in edx:eax lose the high half.
- **Types / expressions**: variadic signatures print spilled registers instead of `...`; function-pointer parameters
  print as invalid C (`long long (*)(void) a1`); double parameters as `__int64`; 38 `return 0xFFFFFFFF` in functions
  whose return was voted unsigned; 347 `(char *)p + n` that match no field; a stack local named like a parameter
  (`arg_20`); x86 `ja` bound checks printed signed.
- **Calls**: SysV x86-64 va_start (register save area) not detected; argument positions a callee doesn't read print
  whatever the register holds; one over-approximated summary (sub_14001F978); x86 two-level switch not resolved in
  `__libm_error_support`.
- **Intrinsics**: `rdrand`, `rdtscp`, `rdpmc`, `lock cmpxchg16b` (`_InterlockedCompareExchange128`), `repe cmps` /
  `scas`, `lsl`.
- **Speed**: the target is < 50 ms per large function; ntdll sub_1801152C4 (9 162 instructions) takes ~110–150 ms
  (optimizer sweeps over ~29 k ops, twice because of the re-lift; needs a worklist optimizer), sub_18010F59C 67–88 ms.

## Open questions

- GitHub remote: same account as ez-pc-bench, public or private? (All work stays on `dev`; `main` only on request.)
- Icon / branding (ez-pc-bench has `assets/icon.svg` + `tools/make_icon.ps1`).
- Managed / bytecode / packaged formats: adopt, trim or drop the draft in [MANAGED.md](MANAGED.md) (DESIGN.md §1.2
  lists these formats as left out)?
