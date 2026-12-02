# peregrine-decomp — What's left

Milestones M0–M12 are done (relative parity with Ghidra / Binary Ninja for x86 in native formats), and so are the
managed / bytecode / packaged formats M13–M18 + T4 for group A (as built: [MANAGED.md](MANAGED.md)) and the emulator
sandbox (steps 1–5). This file lists only the work that remains; remove items as they land. Architecture, decisions
and measurements: [DESIGN.md](DESIGN.md).

## Later (in scope, not started)

Designed in DESIGN.md §6.16, §6.18, §6.19.

- **Scripting + plugins**: `peregrine_core.dll` C API, plugin DLLs (commands, passes, loaders, type libraries,
  views), Python package over the C API via `ctypes`, `batch` mode. C API versioning decided then.
- **Debugger backends**: local Win32 backend, gdb-remote client (the target model, panels, sessions and MCP tools
  exist: DESIGN.md §6.19). Agents may use every debugger action through MCP without a GUI confirmation (decided
  2026-12-01).
- **Emulator step 6**: WHPX backend, 32-bit x86 (SysWOW64 DLLs, trap `Wow64Transition`), Linux ELF personality.
- **Network symbol lookups**: Microsoft symbol server, debuginfod (today only local paths).

## Emulator lockstep harness leftovers

Tracer, comparer and tests are built (DESIGN.md §11, §14; contract `tests/emu_lockstep.h`), with full XState (`ymm` / `zmm` / `k0–7`) comparison and 0 unimplemented instructions on all fixtures and System32 console tools (with and without `--host-cpuid`). Left:

- **An Intel host run**: undefined-flag behaviour, `emms` TOP clearing, SHA `m128` alignment, x87 FIP / FDP and `rcpps` / `rsqrtps` differ by vendor; only one AMD Zen 4 host has been traced.
- **Other threads**: only the main thread is stepped (worker threads run natively).

## Emulator sandbox leftovers

Built 2026-12-02 (DESIGN.md §6.18 / §6.19 / §14); verified on one AMD Zen 4 host with the 26100 DLLs only.

- **CPU**: register table rows for `ftw` / `st0–7` / `ymm` / `zmm` / `k0–7`; `#AC` alignment checks; TF traps once per rep chunk, not per iteration; `mov gs, ax` / `pop fs` don't reload the base; `rcpps` / `rsqrtps` differ between vendors and AVX-512-only FP ops without software fallbacks (`vrcp14*`, `vrsqrt14*`, `vgetexp*`, `vgetmant*`, `vrndscale*`, `vreduce*`, `vrange*`, `vscalef*`, AVX-512 int↔float) require host AVX-512; 3DNow! / AVX-512 FP16 / AMX / FMA4 / XOP / TBM not modeled.
- **CPU speed**: more fixed-form handlers (cmovcc, setcc, movsxd, call / ret, imul r, r/m, movdqa / movdqu / pxor; 8 /
  16-bit forms); block chaining or lazy flags; bulk rep paths for DF = 1, lods, 0x67; a per-address code-hook index
  in the core (the API trace costs ~3–4x because the hook list is walked per hooked instruction).
- **Intel host run** of all sweeps (undefined results, `emms` TOP=0, SHA `m128` alignment, enter's stack probe, far jmp / call m16:64).
- **Windows**: APC delivery (NtQueueApcThread, alertable waits, timer / I/O APCs); asynchronous file / socket / HTTP
  I/O completes synchronously with no completion-port packets; `QueueUserWorkItem` items never run (ntdll's
  idle-worker accounting needs more of the worker factory); CSR calls that return data (process creation, SxS, NLS
  cache) get zeros; SxS activation contexts and a process default context (GetVersionEx says 10.0 where Windows
  says 6.2), shim data, ApiSet schema extensions; shared-memory sections, `SEC_BASED`, growing mapped views;
  registry symbolic links / notifications / transactions / security descriptors; system information class 197;
  DVRT relocations.
- **Services behind RPC / ALPC**: COM / WMI (tasklist, systeminfo, getmac, driverquery, schtasks), the service
  control manager RPC, `LsaConnectUntrusted` / Kerberos (`whoami /all` claims), CryptoAPI services (certutil).
- **Processes and GUI**: child processes are refused (net → net1, cmd running programs): emulate nested processes;
  no windows / GDI (window procedures never run; `NtUserGetThreadState`, `NtGdiInit2`, `NtGetMUIRegistryInfo`
  unimplemented; SERVERINFO metrics zero); services created by the guest never run.
- **Network**: `GetAddrInfoExW` async callbacks, `WSAAsyncSelect`, `WSAIoctl` ConnectEx / AcceptEx pointers (Go /
  .NET async sockets), DNS over TCP and non-A answers; JSON of untyped API calls lists registers as objects.
- **Target model / app**: sandbox snapshots (copy the Windows personality's tables), first-chance exception /
  module-load / thread-create events and per-thread stepping in the sandbox backend; conditional breakpoints / log
  points, hardware breakpoints limited to 4; breakpoints on function-mode import stubs never fire (stepping into a
  stub answers it); sessions and breakpoints saved with the database; a "dynamic xrefs" table; import reconstruction
  for dumps; typed arguments for function-mode import calls; code changed during a run is classified by its first
  decode in traces.

## Open items

- **GUI**: rebindable keys; search over the decompiler output; saving moved graph nodes / views in the database;
  graph node grouping; first-frame `members_view` cost (~230 ms on libcef.dll).
- **MCP**: record a session with Claude Code as the client; `open_binary` from an agent opening a visible GUI tab.
- **Analysis**: feed VSA results back into the analysis (indirect jumps / calls); jump-reached fragments that analysis
  splits into their own function (deadlock.exe sub_140011B60) should belong to their parent.
- **Program main** (DESIGN.md §6.5):
  - `main` / `wmain` prototypes (`int main(int argc, char** argv, char** envp)`) in the ucrt / posix type libraries.
    Today only WinMain / wWinMain get typed parameters. Needs a `typelibs` regeneration.
  - DllMain behind `_DllMainCRTStartup` / `dllmain_dispatch`.
  - Static-CRT main with no signature names on the helpers is taken as narrow; the helpers' code doesn't show it.
  - Delphi, Go and Rust entry points (`main.main` / `std::rt::lang_start`), and x86 ELF PIE when the GOT slot isn't
    resolved.
- **Run-time imports** (DESIGN.md §6.5):
  - API hashing left over (the catalog covers the rest, DESIGN.md §12 2026-12-02):
    - Algorithms outside the catalog: run the walker in the emulator's function mode (x64) against a fake PEB whose
      loader list holds the real System32 DLLs mapped at their bases; the export address table read it makes
      names the export, whatever the hash. Would also run SysWhispers / RecycledGate stubs up to the `syscall`.
    - Data-only hashes: donut's instance (`iv`, then `maru(api) ^ maru(dll)` per API, plaintext before the encrypted
      part); hash arrays walked by a loop (a table of dwords passed to the resolver).
    - SysWhispers 1: per-build SSN chains (`cmp [rax+120h], build` ... `mov eax, ssn`) against j00ru's tables.
    - Hell's Gate `HellDescent(...)` calls named through `HellsGate(table.X.wSystemCall)` (the entry's hash).
    - Plain-string walkers (peb_lookup, FreshyCalls' `CallSyscall("NtX")`, BananaPhone's `GetSysID("NtX")`) as
      resolvers by name; HashDB rows not ported (chrysalis, d0nut, danabot, single_camper, murmur2_lummas, crc64).
    - CallObfuscator (`.cobf` TLS callback rewriting the IAT) and VMProtect / Themida import stubs.
    - Big programs that only look like API hashing: libcef.dll still finds ~3.9 k uncracked candidates in
      ~4.2 k "lookups" (`dynimports --all`) and tries 1.03 M schemes (~2 s of crack). Fewer hash functions (a hash
      loop next to an export walker it is reached from), or a cap on seeds / XOR keys per group.
  - Names held in a table and resolved in a loop (`try_get_function_slow`, CRT `module_names` arrays).
  - Names from stack strings or decrypted at run time (xorstr): needs the emulator's function mode.
  - `LdrGetProcedureAddress` / `MmGetSystemRoutineAddress` (`ANSI_STRING` / `UNICODE_STRING` arguments).
  - Calls through an ordinal lookup (`GetProcAddress(h, (LPCSTR)9)`) are unnamed in decompiled C
    (`an_dynimport_use` needs a name); no delay-load fixture (the no-CRT link has no delayimp helper).
  - x86 stdcall pops are known only for the resolver functions: after any other stdcall call without `add esp` the
    esp offset is unknown (dynimp.c x86 /O2 `fx_from_built`: `swprintf_s` pops merged into a later `add esp`).
  - Handles that meet at a join (`h = Plat_FindModuleByName("engine2"); if (!h) h = Plat_LoadModule("engine2")`) and
    looked-up library loaders by name (`*LoadModule`): deadlock.exe's `Source2Main` has no library.
  - `project_add_dependencies` (image only) doesn't see run-time libraries of programs it adds: only implicit
    projects do.
- **Projects (GUI)**: remove a program, add files through a dialog, show `dyn_` links in the callers table with
  their kind.
- **Debug info / formats**: `.dwp` packages; DWARF in relocatable `.o` (relocations not applied); ObjC1 protocols /
  properties; cross-image direct branches in dyld shared caches (stubs only); slide info v1 / v3+.
- **Signatures**: ELF / Mach-O sets (need static glibc / libstdc++ / libc++ archives); CRT version hints; fuzzy
  (mnemonic) matching.
- **Diffing**: graph and decompiler side-by-side diffs.

## Managed formats

Leftovers of M13–M18 + T4 ([MANAGED.md](MANAGED.md) §3 per format; units' notes folded 2026-12-02).

- **Foundations**: bundle layout migration by `(member, offset)` (only a warning today); `vm_add_segment` /
  `vm_module_finish` reallocate `Image.mem` and leave PE import / export name pointers dangling — the .NET hook copies
  them (`detach_mem_strings`), pyc re-reads through `py_file_marshal`: move the copy into `vm_run_image_hooks` /
  `vm_module_finish`; user analysis edits (create / delete function, define data) are ignored for bytecode
  functions; `resources --out`; `extract --prefix` (one folder of a container, also for the GUI); `extract --member
  "#5"` writes a file named `#5`; MSI names starting with `#` clash with the `#index` member syntax; literal strings
  ending exactly at the image end fail the analysis-cache bounds check (cache rebuilt); config split apks (no
  `classes.dex`) are labelled `jar` (`zip_subkind` needs an `AndroidManifest.xml` rule); two marshal readers (pyc
  loader, wrapper TOC reader) to unify.
- **Flat images**: a PE section's VirtualSize still commits `Image.mem` + the analysis byte map (~2× VirtualSize):
  lazily committed image memory + sparse byte map.
- **Decoders**: bzip2 randomised blocks (≤ 0.9.0); streaming bzip2 / Brotli; LZX DELTA / WIM / CHM; Quantum; CAB
  `CFDATA` checksums; `brotli_dict.inc` regeneration needs a binary embedding the dictionary.
- **.NET**: portable-PDB sequence points into `program_line_at` / listing lines; R2R InstanceMethodEntryPoints,
  delay-load thunks, hidden generic-context argument in prototypes; `nint` arithmetic of AnyCPU modules (width
  unknowable) and generic math (`Sum<T>` over `INumberBase<T>`) are left out of the semantic fixtures; decompiler
  types: a merge of different reference types is declared too narrow (`Tri v1 = "x"`), a string variable can be
  declared `int`, some edge copies print twice, parameters narrowed to their used width (`ToSByte(char x)`); linked manifest
  resources; external-enum custom-attribute args assumed int32; fixtures for mixed-mode C++/CLI, real obfuscated
  assemblies, compiler-written `#-`, external portable PDB, `.resources` v1 / serialized types, bundle v1–2,
  non-Windows / composite R2R.
- **JVM**: real Launch4j / exe4j / JSmooth / WinRun4J samples (WinRun4J type 688 unverified), exe4j encrypted jars;
  StackMapTable decoding; jar signature verification; Kotlin `d1` / Scala / Groovy metadata; optionally merge Spring
  Boot `BOOT-INF/lib` / war `WEB-INF/lib` classes into the outer bundle; record components printed without a space.
- **Dalvik / Android**: dex 040 / 041 fixtures (041 containers only tested at header level); APK signature
  verification, SourceStamp, v3.1 lineage, multi-signer v4; Kotlin `@Metadata`, `dalvik.annotation.Signature` in
  symbols; odex-only opcodes decode as invalid (by design).
- **Wasm**: `call_indirect` targets from element segments; data segments with non-constant offsets / other memories /
  passive segments; `.memory` sized from `__heap_base`; external DWARF / source maps; DWARF globals into `.memory`,
  DWARF locals; component model (nested modules, WIT); GC field names, stringref / stack switching; escaped
  `"\x00asm"` JS literals, `fetch` URL following; opening a whole-file registry container (`.js`) without `--member`.
- **Python**: no 2.7 / 3.0–3.4 interpreters for ground truth; pre-release magics decode with the final table; 3.14
  `show_positions`; Nuitka onefile < 4.x and module names of Nuitka-compiled code; PyInstaller 3.x CFB8 only on
  crafted archives; Python 2 wrappers untested; py2exe `bundle_files` 1 / 2 python DLL as a member.
- **NSIS**: BCJ-filtered LZMA; NSIS 1.x / 2.0 betas; non-default header layouts (install types / dir); strings of
  languages other than the first; non-linear `$OUTDIR` tracking.
- **Inno**: 6.1–6.6 layouts (no installers to verify), < 5.5.7, disk spanning (`setup-1` slices), wizard images /
  ISCrypt / decompressor DLLs as members, hash mismatch report in `extract`, ANSI ISCC builds only synthetic,
  encrypted fixtures (need `ISCrypt.dll` in `.toolchains` or `PG_ISCRYPT`).
- **MSI / CAB / MSIX**: transform (`.mst`) row decoding and applying transforms / patches; multi-cabinet spans;
  external cabinets opened from disk; MSIX block-map / signature verification, `.appinstaller` / `.emsix`; IExpress /
  SFX version label overridden by the cabinet's method text.
- **Node / Perl / Ruby**: real fixtures for SEA on ELF / Mach-O, Bun appended trailer and < 1.1 layouts, Deno 1.x eszip
  (listed raw) and the 2.0 VFS spelling, nexe 2–4, vercel pkg, classic OCRA 1.3, perl2exe / PerlApp / Tebako / Ruby
  Packer markers (unverified); Bun module-format names; `manifest` / `info` on big runtimes wait for the x86
  analysis of the runtime (minutes) — a manifest without analysis.
- **IL2CPP**: metadata 104+ and < 24; encrypted metadata (warned only); `il2cpp_init` xref fallback; runtime idioms
  (`il2cpp_codegen_initialize_runtime_metadata`, null / bounds checks, helper names); field / global types of loaded
  values in the decompiler; enum constants; typed struct-pointer parameters for PDB / DWARF programs (changes
  goldens); fixture rebuild on `il2cpp_model.h` changes.
- **NativeAOT / GraalVM**: generic-instantiation MethodTable names, reflection `InvokeMap` names (methods with
  reflection metadata, e.g. `Program::Main`, are not in the stack-trace map), MethodTables → types / vtables
  (virtual-call naming), win-x86 / .NET 7 fixtures; GraalVM method names of stripped images (CodeInfo), Linux ELF /
  shared libraries / uncompressed references, vtables via hubs; GraalVM heap references print as `in_r14 + 0x22E3E0`
  though the analysis has the xref, and Graal's calling convention is not modelled (uninitialized `v2` as first
  arguments); runtime idioms. ReadyToRun helpers 0x54 / 0xF0 / 0xF1 unnamed (`R2R_Helper_XX`), import cells behind a
  module override / UpdateContext keep a generic name.
- **T4 (group A)**: wasm EH arms / `try_table`, SIMD folding, stripped `__stack_pointer`; CIL `lock` / `using` /
  `foreach`, multi-block filters, `stobj` / `initobj` intrinsics; Dalvik / JVM lambdas as `() -> …`, javac / d8
  idioms printed as Java (duplicated `finally`, string / enum switches, try-with-resources, synthetic accessors: right
  but literal today), `synchronized` regions starting mid-block, StackMapTable / Kotlin types; JVM `jsr` / `ret`;
  `tableswitch` case labels print `x - lo` indexes; a variable assigned a String typed `Integer` (`castFail`).
  Dalvik try regions not single-entry, skipped in `test_sem_dalvik.cpp`: d8's nested try-with-resources (the outer
  catch-all region doesn't nest around the inner try, `Exc.resources`), a try / catch / finally inside another try
  in d8 debug builds (`Exc.nestedTry`). The CIL / wasm lifters still copy parameters at an entry that can be a loop
  header (ssa.cpp's pre-entry block covers it).
- **GUI**: Resources panel; Members expansions forgotten on tab switch, no listing-cursor → member-row sync; check the
  Members tree on NSIS / Inno / MSI / PyInstaller nesting and the Types tree on jar / apk / pyc; no automated GUI tests.
- **CLI cosmetics**: `disasm` repeats `ldc` / `const-string` literals as a string comment; `xrefs <file> add` parses a
  hex-like name as an address; `an_resolve` doesn't search MetaLabels (`xrefs aWithArea`); `strings` prints UTF-16
  characters above 0xFF as single bytes.
- **Tests**: no ASan preset (recipe in DESIGN.md §11), longer ASan fuzz runs; bomb tests for NSIS /
  Inno / CAB streams; IL2CPP / NativeAOT / GraalVM have no `test_hd_fuzz` targets; the debug `fixtures` test peaks
  at ~16 GB working set.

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
- **Role names** (`DFO_NAMES`, flag words `fl<n>` done): loop counters / indexes, booleans, lengths / sizes; stack
  slots without debug names (`var_18` used as flags); flag words split by a `(int)` truncation get two names (`fl1` /
  `fl2` in an x64 /O2 loop).
- **Calls**: SysV x86-64 va_start (register save area) not detected; argument positions a callee doesn't read print
  whatever the register holds; one over-approximated summary (sub_14001F978); x86 two-level switch not resolved in
  `__libm_error_support`.
- **Intrinsics**: `rdrand`, `rdtscp`, `rdpmc`, `lock cmpxchg16b` (`_InterlockedCompareExchange128`), `repe cmps` /
  `scas`, `lsl`.
- **Speed**: the target is < 50 ms per large function; ntdll sub_1801152C4 (9 162 instructions) takes ~110–150 ms
  (optimizer sweeps over ~29 k ops, twice because of the re-lift; the optimizer is incremental since 2026-12-02, not
  re-measured per function), sub_18010F59C 67–88 ms.
- **Speed, after the profiler pass** (DESIGN.md §12 / §14, 2026-12-02): the parallel export's main thread spends ~1/3
  waiting and the rest emitting refed functions and replaying; ideas: PIR snapshots in memos (a failed nested replay
  skips the PIR stage), claims so two workers don't infer the same callee, the segment heap (CRT heap contention).
  The single-function `decompile` / GUI path gets no threads yet (nested type decompiles could be speculated the same
  way). The emitter still copies prototypes through `decomp_proto` (~1 %; `decomp_proto_ref` exists). `open` is
  1.1–1.5 s for 16 DLLs, the largest share in cfg and discovery.

## Open questions

- GitHub remote: same account as ez-pc-bench, public or private? (All work stays on `dev`; `main` only on request.)
- Icon / branding (ez-pc-bench has `assets/icon.svg` + `tools/make_icon.ps1`).
- Managed formats: build the bundle layout migration (user records by `(member, offset)`) before the first
  `VM_LAYOUT_VERSION` change, or keep the warning? Rename the IL2CPP `--metadata` load option (same name as the
  `metadata` command) to `--il2cpp-metadata`?
- Emulator: the CPUID model reports 4 logical processors, the OS layer 1 (PEB, KUSER, system information) — a
  detection vector; which side changes? The sandbox fingerprint (user `User`, computer `DESKTOP-PG01`, the honest CPU
  brand "Peregrine Emulated x86-64 CPU", 8 GiB, the sample on the Desktop): keep honest values or imitate a real
  machine?
