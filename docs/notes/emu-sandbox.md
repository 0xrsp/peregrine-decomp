# Emulator sandbox environment (emu-sandbox, 2026-12-01)

Step 4 of the emulator sandbox (DESIGN.md §6.18, PLAN.md "Emulator sandbox"), on top of the bring-up (`int/emu` +
`wt/emu-bringup`): a fake network stubbed at the DLL boundary (ws2_32 / mswsock / dnsapi / wininet / winhttp / urlmon),
DLL-boundary stubs for win32k (user32), COM / RPC basics (combase / ole32 / rpcrt4) and process creation, the API trace
typed from the bundled Win32 type libraries (with return values), a run report (`emu_run --report`, text + JSON), the
deterministic scheduler checked end to end, three fixtures and their tests. For the integrator: "Decisions" and
"Measured" go to DESIGN.md §12 / §14; PLAN.md step 4 is done apart from "Known gaps" (the VFS, registry hive and
instruction clock were already there from the system call part / bring-up).

## File map

| File | What |
|---|---|
| `src/emu/win/sandbox.h` | `WinSandboxConfig` (sinkhole, canned replies, API trace mode / limit), `WinSandbox` (per-process state behind `WinBoot.sandbox`), report events (`WinSbEvent`, kinds), text pool, guest heap, hooks the bring-up calls |
| `src/emu/win/report.cpp` | Setup hook (`WIN_SETUP_LATE`) creating the sandbox state (replies copied, API trace started when configured), event log, text pool, guest heap for stub results, exception hook |
| `src/emu/win/net_int.h` | Fake-network internals shared by the two net files (names, sockets, HTTP handles) |
| `src/emu/win/net.cpp` | ws2_32 (sockets, connect / send / recv / sendto / recvfrom / WSASend / WSARecv, select / WSAPoll / WSAEventSelect, getaddrinfo / GetAddrInfoW / GetAddrInfoExW / gethostbyname / gethostname / getnameinfo / WSAAddressToString / inet_ntoa ...), DNS queries sent over UDP to port 53 answered, mswsock (AcceptEx, TransmitFile), dnsapi (DnsQuery_A / W / UTF8), iphlpapi ICMP echo (IcmpSendEcho*: ping); the name table and `win_net_resolve` / `win_net_reply` |
| `src/emu/win/stubs_svc.cpp` | sechost service control manager: OpenSCManager, CreateService / OpenService / StartService / ControlService / DeleteService / ChangeServiceConfig / QueryServiceStatus (services created in this run exist), StartServiceCtrlDispatcher fails as outside the SCM |
| `src/emu/win/net_http.cpp` | wininet (InternetOpen / Connect / OpenUrl, HttpOpenRequest / SendRequest(Ex) / QueryInfo, InternetReadFile ...), winhttp (WinHttpOpen ... ReadData / QueryHeaders), urlmon (URLDownloadToFile / ToCacheFile: the body lands in the VFS) |
| `src/emu/win/stubs_win32k.cpp` | user32: window classes, CreateWindowEx / dialogs fail, message loops end, FindWindow finds nothing, GetSystemMetrics (1920x1080), GetCursorPos (moves with the clock), SetWindowsHookEx (logged), keyboard layout, clipboard ... |
| `src/emu/win/stubs_com.cpp` | combase / ole32: CoInitialize(Ex) / OleInitialize / CoUninitialize, CoInitializeSecurity, CoCreateInstance(Ex) / CoGetClassObject / CoGetObject fail and are logged, CLSIDFromProgID logged; rpcrt4: UuidCreate / UuidCreateSequential deterministic |
| `src/emu/win/stubs_proc.cpp` | kernelbase!CreateProcessInternalW and shell32!ShellExecute(Ex)(A/W): logged, refused; CreateRemoteThreadEx / ntdll!RtlCreateUserThread observed (real code runs) |
| `src/emu/win/apitrace.h/.cpp` | Rewritten: typed arguments (name, C type, value: strings, `sockaddr`, GUIDs, enums, floats), return values, stub-answered calls, sample mode includes code outside images |
| `src/api/emu_report.h`, `cmds_emu_report.cpp` | Run report output (text + JSON), API trace output, `--net-reply` parser, System32 tools (curl, ping, nslookup, hostname, sc create) |
| `src/api/cmds_emu_run.cpp` | + `--report`, `--sinkhole`, `--net-reply`, `--quantum`; `--trace api` goes through the sandbox's trace |
| `tests/test_emu_sandbox.cpp` | 7 tests: emu_net end to end (stdout, every event kind, VFS / registry changes, typed trace lines), sinkhole + canned replies, HTTP (wininet + winhttp), determinism (emu_sched twice identical, other quantum differs; emu_net twice identical), stub fuzz (every stub, hostile arguments; `PG_EMU_STUB_FUZZ=N` rounds), `--net-reply` parser, System32 tools (curl, ping, nslookup, hostname, sc create) |
| `tests/fixtures/emu_sandbox.cmake`, `emu_net.c`, `emu_inet.c`, `emu_sched.c` | Downloader-like program (DNS, TCP request, file, registry read / Run key, thread with UDP, message box, COM, window, child process, service; exit 17); wininet + winhttp downloads (exit 23); two unsynchronized threads appending to one buffer (exit 19) |

Small edits in other units' files: `boot.h` (forward declarations, `WinProcessOpts.sandbox`, `WinBoot.sandbox`),
`apistub.h/.cpp` (`win_api_stub_list`, the trace notification before a stub runs, 12 arguments instead of 8 for IcmpSendEcho2Ex / CreateService), `except.cpp` (one call:
exceptions to the report), `stub_user.cpp` (message boxes to the report), `reg_seed.cpp` (an empty Winsock catalog).

## How to use

CLI / MCP (`emu_run` command):

```
peregrine-cli emu-run sample.exe --report                     # report: network, files, registry, processes, threads, COM / UI, exceptions, API calls
peregrine-cli emu-run sample.exe --report --json              # the same as JSON ("report": { "network": [...], "files": [...], "api": [...] ... })
peregrine-cli emu-run sample.exe --trace api                  # typed API trace of the sample's calls (api-all: every cross-module call)
peregrine-cli emu-run sample.exe --report --sinkhole 10.0.0.5 # every name resolves to one address
peregrine-cli emu-run sample.exe --report --net-reply "c2.example.com:443=HTTP/1.1 200 OK\r\n\r\n{\"cmd\":1};;53=@dns.bin"
peregrine-cli emu-run sample.exe --report --quantum 5000      # smaller time slices (deterministic either way)
```

`--net-reply`: entries `SPEC=TEXT` separated by `;;`; SPEC = `port`, `host`, `host:port` or `*`; TEXT with `\r \n \t \\
\xNN \0` escapes, or `@file` (a host file read by the command, never by the guest). First match wins; TCP connections
without a match get `WIN_NET_DEFAULT_REPLY` (a 2-byte "OK" HTTP 200 reply), UDP gets nothing (receives time out).

In code:

```c++
WinSandboxConfig sc = {};
sc.api_trace = WIN_TRACE_SAMPLE;           // or WIN_TRACE_ALL; trace_limit (default 5000)
sc.replies = rep;  sc.reply_count = n;     // copied at process creation
WinProcessOpts o = {};  o.sandbox = &sc;  o.quantum = 0;
win_process_create(&p, &e, exe, size, L"sample.exe", &o, err, sizeof(err));
win_process_run(&p, &ro);
const WinSandbox* s = win_sandbox(&p);     // s->events (WinSbEvent, win_sb_str for texts), s->trace (WinApiTrace)
win_api_call_format(s->trace, &s->trace->calls.data[i], line, sizeof(line));
emu_report_out(cmd_out, &p, why);          // api/emu_report.h: the whole report
```

## How to extend

- **Another DLL-boundary stub**: `WIN_API_STUB(id, "dll.dll", "Export") { ... }` in a `stubs_*.cpp` (any file under
  `src/emu/win/`); `c->arg[0..7]`, guest memory only through `win_read / win_write / win_sb_read_str`; set the last error
  with `win_api_set_last_error`; return `true` with `c->ret` to answer, `false` to run the real export (observers). The
  stub is attached when the DLL is mapped; a forwarded export must be stubbed in the DLL that implements it
  (`ole32!CoCreateInstance` -> `combase.dll`). The fuzz test calls every stub with hostile arguments automatically.
- **A report event**: `WinSbEvent* ev = win_sb_event(p, WIN_SB_KIND); ev->text = win_sb_text(p, "...");` (tid and
  instruction count are filled in); add a kind to `WinSbEventKind` + its name in `report.cpp` and a section in
  `cmds_emu_report.cpp` if it is a new category.
- **Stub results in guest memory**: `win_sb_alloc(p, size)` (zeroed, from a 1 MiB sandbox region; blocks of a freed size
  are reused) and `win_sb_free`.
- **More network protocols**: a stub resolves names with `win_net_resolve(p, name, api)` (DNS event + sinkhole address)
  and asks `win_net_reply(p, name_text, port, udp, &size)` for the canned bytes.

## Decisions (with reasons)

- **Sandbox state behind `WinBoot.sandbox`, created by a `WIN_SETUP_LATE` setup hook** for every bring-up process:
  stubs and the report need per-process state; one pointer in the bring-up's struct is the smallest shared edit, and the
  config travels in `WinProcessOpts.sandbox` (copied, so callers need not keep it).
- **Real WSAStartup / WSACleanup run** (only counted by observer stubs): they work without AFD once the Winsock catalog
  keys exist; the real code keeps ws2_32's own state consistent (inet_ntop, WSAGetLastError ...). Everything that would
  reach `\Device\Afd` or the DNS client service is stubbed. **The Winsock catalog is seeded empty** in the registry
  (`reg_seed.cpp`): otherwise WSAStartup creates it and the report's "registry written" shows 16 system writes.
- **One sinkhole address per name** (192.0.2.1, .2 ... in TEST-NET-1) by default instead of a single address, so a
  connection can be attributed to the name that produced it (the report prints `192.0.2.1:80 (c2.example.com)`);
  `--sinkhole a.b.c.d` gives the single-address behaviour. `localhost` is 127.0.0.1; numeric hosts are themselves;
  IPv6-only lookups fail (WSAHOST_NOT_FOUND) after logging the DNS event.
- **Canned replies served on receive, independent of what was sent** (server-first protocols work; a request/response
  pairing per send would need protocol knowledge). After the reply a TCP receive returns 0 (peer closed); UDP without a
  reply fails with WSAETIMEDOUT instead of blocking forever.
- **Default reply = a tiny HTTP 200 "OK"**: most samples speak HTTP; a raw protocol sees a short answer and decides.
- **Nobody ever connects in**: `listen` is logged (bind-shell port in the report), `accept` fails (WSAEWOULDBLOCK when
  non-blocking, WSAEINTR when blocking) rather than blocking the thread forever.
- **Overlapped socket / HTTP calls complete synchronously** (OVERLAPPED fields and event set, return success); no
  completion-port packets (gap).
- **HTTP APIs see plain text**: TLS never happens, so HTTPS requests (wininet / winhttp) are logged with method, URL,
  request body; replies starting with `HTTP/` give status + headers, others are a 200 body. Handles are small opaque
  values (`0xCC0004`...), not pointers.
- **URLDownloadToFile writes the body into the VFS** (the report shows it as a created file).
- **Child processes refused at the DLL boundary** (`CreateProcessInternalW` -> FALSE, ERROR_ACCESS_DENIED; ShellExecute
  -> SE_ERR_ACCESSDENIED), logged with the full command line; consistent with the system call layer's refusal. A fake
  "started" child (signalled process handle) was considered: it would need a process object the system call layer
  understands; left for later.
- **Threads observed, not stubbed**: `CreateRemoteThreadEx` / `RtlCreateUserThread` observer stubs record start address
  + parameter, then the real code creates the thread on the deterministic scheduler.
- **win32k answers**: window classes register (fake atoms 0xC000+), `CreateWindowEx` and dialogs fail with
  ERROR_ACCESS_DENIED (a desktop the process may not use), `GetMessage` returns WM_QUIT, `PeekMessage` FALSE,
  `FindWindow` NULL (logged: debugger-window checks show up in the report), screen 1920x1080 / one monitor / mouse
  present (user32's own GetSystemMetrics reads the zero SERVERINFO), cursor position moves slowly with the instruction
  clock (deterministic; "mouse never moves" checks see movement), keyboard layout en-US, clipboard unavailable, hooks
  given a handle but never called.
- **COM**: apartments work per thread (S_OK, then S_FALSE); every activation fails with REGDB_E_CLASSNOTREG
  (CO_E_NOTINITIALIZED without CoInitialize) and is logged with CLSID / IID or the moniker (`CoGetObject("winmgmts:")`
  -> MK_E_SYNTAX). No in-process COM servers are loaded even when registered (the sandbox registry has none anyway).
- **rpcrt4 basics = deterministic UUIDs**: `UuidCreate` (v4 from splitmix64 over a counter) and `UuidCreateSequential`
  (v1 from the instruction clock, fixed node D4-5D-64-1A-2B-3C, not a VM vendor prefix); the RPC runtime itself stays
  real and fails like on a machine without the service (ALPC port not found -> RPC exception).
- **API trace**: one code hook over the user range (as the bring-up's); a call = execution entering an export of another
  module (or of any module from code outside images in sample mode: unpacked / injected code counts as the sample).
  Prototypes come from `typelibs_find_proto` (win32 + ucrt libraries, opened once per trace), cached per export.
  **Strings are read only behind const pointers** for arguments (output buffers are not filled at entry) and always
  for return values. Returns are caught when execution comes back to the return address with rsp = entry rsp + 8;
  frames abandoned by unwinding / longjmp are dropped. Stub-answered calls are reported by the stub hook (its hook may
  run before the trace's and skip the export).
- **Report text vs JSON**: one function writes both through `CmdOut` (text lines + JSON keys), so CLI and MCP agree.
- **DNS sent over UDP port 53 is answered** when no reply is configured for it (nslookup and own resolvers): the query
  is parsed (one question), logged as a DNS event, and an A answer with the sinkhole address (other types: empty NOERROR)
  is served to the next receive.
- **ICMP echo always answered** (IcmpSendEcho / 2 / 2Ex: 1 ms, TTL 128, data echoed), logged as an icmp send.
- **Service control manager**: services created in the run exist for the rest of it (open / start / control / delete
  succeed, all logged: persistence and driver loading are visible in the report); others do not exist; a sample that
  expects to be a service gets ERROR_FAILED_SERVICE_CONTROLLER_CONNECT (as when started outside the SCM) and the
  report notes it. Stubbed in sechost (advapi32 calls into it).
- **Determinism was already structural** (instruction-count clock, slice scheduler, KUSER clock per slice); this unit
  added the end-to-end proof: identical hashes of stdout + instruction count + every API call line + every event over
  two runs of a 3-thread and a 2-thread fixture, and a different interleaving with another quantum.

## Measured (2026-12-01, release, machine shared with ~15 agent builds, host DLLs of Windows 11 26100.9974)

| Run | Instructions | Wall (CLI, incl. process creation) |
|---|---|---|
| emu_net, no trace | 14.7 M | 0.18 s |
| emu_net `--report` (sample trace, 434 calls) | 14.7 M | 0.69 s |
| emu_net `--trace api-all` | 14.7 M | 0.70 s |
| emu_inet `--report` | 9.7 M | — |
| curl -s http://example.com/ (3 threads) | 13.1 M | — |
| ping -n 1 example.com | 8.8 M | — |
| nslookup example.com | 14.1 M | — |

- The API trace costs ~3.8x: it is a code hook over the whole user range, and the core walks its code-hook list for every
  hooked instruction; with ws2_32 / user32 / combase / ... mapped, 156 hooks are registered (mostly the stubs). A
  per-address hook index in the core (or the hook id in the decoded record) would make the trace nearly free.
- `peregrine-tests sandbox` (6 sandbox tests + the system call part's sandbox test): 4.4 s; the System32 tools test 0.7 s.
- Stub fuzz: 49 stubs x 24 rounds by default (~4 900 hostile calls); `PG_EMU_STUB_FUZZ=400`: 78 400 calls, no crash.
- Determinism: emu_sched (3 threads, 80 unsynchronized appends) and emu_net (2 threads) hash identically over two runs
  (stdout + instruction count + every typed API call line with its icount / tid + every event); quantum 7 000 instead of
  100 000 interleaves `aababab...` instead of `aaaaaaaaaaaabbbb...`.
- Full `peregrine-tests`: 885 412 checks, 0 failed (45 s).

## Known gaps

- `GetAddrInfoExW` with an OVERLAPPED / completion routine completes synchronously (returns 0, never calls back).
- No completion-port packets for overlapped socket / HTTP operations; `WSAAsyncSelect` messages never arrive (no windows).
- `WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)` (ConnectEx / AcceptEx pointers) fails with WSAEOPNOTSUPP: runtimes that
  require ConnectEx (Go, .NET async sockets) will not connect.
- DNS over TCP and DNS answers other than A records (AAAA / MX / TXT get an empty NOERROR answer) are not modelled.
- Services the guest creates are never started as processes; no task scheduler, no WMI (COM activation fails by design).
- Child processes are refused, not emulated (no nested process).
- GUI: no windows, no GDI; window procedures never run.
- The API trace costs one hook call per instruction (see Measured); a per-export breakpoint table in the core would make
  it nearly free.
