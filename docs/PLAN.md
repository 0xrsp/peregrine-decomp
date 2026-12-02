# peregrine-decomp — What's left

Milestones M0–M12 and the emulator sandbox (steps 1–5) are done (relative parity with Ghidra / Binary Ninja for x86
in native formats). This file lists only the work that remains; remove items as they land. Architecture, decisions
and measurements: [DESIGN.md](DESIGN.md). Managed / bytecode formats: the draft in [MANAGED.md](MANAGED.md).

## Later (in scope, not started)

Designed in DESIGN.md §6.16, §6.18, §6.19.

- **Scripting + plugins**: `peregrine_core.dll` C API, plugin DLLs (commands, passes, loaders, type libraries,
  views), Python package over the C API via `ctypes`, `batch` mode. C API versioning decided then.
- **Debugger backends**: local Win32 backend, gdb-remote client (the target model, panels, sessions and MCP tools
  exist: DESIGN.md §6.19). Agents may use every debugger action through MCP without a GUI confirmation (decided
  2026-12-01).
- **Emulator step 6**: WHPX backend, 32-bit x86 (SysWOW64 DLLs, trap `Wow64Transition`), Linux ELF personality.
- **Network symbol lookups**: Microsoft symbol server, debuginfod (today only local paths).

## Emulator sandbox leftovers

Built 2026-12-02 (DESIGN.md §6.18 / §6.19 / §14); verified on one AMD Zen host with the 26100 DLLs only.

- **CPU**: x87 arithmetic / compares / transcendentals, fnstenv / fldenv / fnsave / frstor, FIP / FDP / FOP; MMX
  register forms; AVX / VEX (then report it in CPUID), AES-NI, SHA, SSE4a; register table rows for ftw / st0–7; #AC
  alignment checks; TF traps once per rep chunk, not per iteration; `mov gs, ax` / `pop fs` don't reload the base;
  rcpps / rsqrtps differ between vendors (table model of one vendor if replays must match across hosts).
- **CPU speed**: more fixed-form handlers (cmovcc, setcc, movsxd, call / ret, imul r, r/m, movdqa / movdqu / pxor; 8 /
  16-bit forms); block chaining or lazy flags; bulk rep paths for DF = 1, lods, 0x67; a per-address code-hook index
  in the core (the API trace costs ~3–4x because the hook list is walked per hooked instruction).
- **Intel host run** of all sweeps (undefined results, enter's stack probe, far jmp / call m16:64).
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
  graph node grouping.
- **MCP**: record a session with Claude Code as the client; `open_binary` from an agent opening a visible GUI tab.
- **Analysis**: feed VSA results back into the analysis (indirect jumps / calls); jump-reached fragments that analysis
  splits into their own function (deadlock.exe sub_140011B60) should belong to their parent.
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
- Emulator: the CPUID model reports 4 logical processors, the OS layer 1 (PEB, KUSER, system information) — a
  detection vector; which side changes? The sandbox fingerprint (user `User`, computer `DESKTOP-PG01`, the honest CPU
  brand "Peregrine Emulated x86-64 CPU", 8 GiB, the sample on the Desktop): keep honest values or imitate a real
  machine?
