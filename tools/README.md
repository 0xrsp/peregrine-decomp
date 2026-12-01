# Offline tools

Generators whose output is committed as data. Built with everything (so they keep compiling); run on demand.

## pg-mktypelib: bundled type libraries (`data/typelibs/*.pgtypes`)

`tools/mktypelib.cpp` parses C headers with the own parser (`src/types/`) and writes a `.pgtypes` archive. The
`typelibs` target regenerates every bundled library and checks each one against clang's record layouts of the same
input (`--verify`; any difference fails the build step):

```
cmake --preset release
cmake --build --preset release --target typelibs
```

| Library | Input | How | ABI |
|---|---|---|---|
| `win32-x64`, `win32-x86` | `tools/typelibs/win32.h`: windows.h (full) + winsock2 / ws2tcpip / mswsock, ntstatus, winternl, shlwapi, tlhelp32, psapi, dbghelp, crypto (wincrypt / bcrypt / ncrypt / dpapi / wintrust), wininet / winhttp / urlmon, icmpapi, wtsapi32, lm, sddl / aclapi / ntsecapi / security / wincred, ... | `clang -E -dD --target=x86_64 / i686-pc-windows-msvc`, then `--preprocessed` | Win64 / Win32 |
| `ucrt-x64`, `ucrt-x86` | `tools/typelibs/ucrt.h`: the C runtime headers + vcruntime + intrin.h | same | Win64 / Win32 |
| `posix-x64`, `posix-x86` | `tools/typelibs/posix.h`: hand-written glibc subset (no Linux sysroot here) | own preprocessor (`--source`) | SysV x86-64 / i386 |
| `uefi-x64` | `tools/typelibs/uefi.h`: hand-written UEFI 2.10 core (no EDK2 here) | own preprocessor | UEFI (= MSVC x64 layout) |

Inputs come from the Windows SDK and MSVC headers that clang finds on its own (the same ones the build uses; SDK
10.0.26100.0 when last generated). Intermediate files (`*.i`, clang layout dumps, the exported headers `*.h`) go to
`build/<preset>/typelibs-gen/`.

Size budget: the committed archives stay under ~10 MB in total (8.8 MB when last generated: 4.0 MB per Win32
library, 0.4 MB per UCRT library, < 50 KB for the others). Headers left out of `win32.h` for size, with their cost
in the x64 library: shlobj (~1 MB, COM shell interfaces), iphlpapi (~0.4 MB), wlanapi (~0.35 MB), setupapi
(~0.25 MB), wbemidl (~0.23 MB), taskschd (~0.19 MB), dwmapi / uxtheme / commctrl (~0.15 MB each), ETW (evntrace /
tdh, ~0.13 MB). Users can parse any header into a project table at run time (`types_parse_file`).

Manual use:

```
pg-mktypelib --abi win64|win32|sysv64|sysv32|darwin64|darwin32|uefi --name NAME --out FILE.pgtypes
             [--preprocessed FILE.i]... [--source FILE.h]... [-I DIR]... [-D NAME[=VALUE]]...
             [--header OUT.h] [--verify CLANG_LAYOUT_DUMP] [-v]
```

`--header` writes the library back as C (the export that `types_export_header` produces), handy for reviewing
what a library contains.
