// Input of the win32-x64 / win32-x86 type libraries: preprocessed with `clang -E -dD` for each target
// (cmake/types_tools.cmake), then parsed by pg-mktypelib. Order matters: winsock2.h before windows.h,
// ntstatus.h with the WIN32_NO_STATUS dance.
// Selection: windows.h (full) plus the APIs common in reverse engineering. Left out for size (~0.2-1 MB each, see
// tools/README.md): COM-heavy shlobj / wbemidl / taskschd, iphlpapi, wlanapi, setupapi, commctrl, dwmapi, uxtheme,
// ETW (evntrace / tdh).
#define UNICODE 1
#define _UNICODE 1
#define WIN32_NO_STATUS
#define SECURITY_WIN32
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <mstcpip.h>
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <winternl.h>
#include <winioctl.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <dbghelp.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <dpapi.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <wininet.h>
#include <winhttp.h>
#include <urlmon.h>
#include <ipexport.h>
#include <icmpapi.h>
#include <wtsapi32.h>
#include <lm.h>
#include <sddl.h>
#include <aclapi.h>
#define _NTDEF_                 // UNICODE_STRING / STRING / NTSTATUS already come from winternl.h
#include <ntsecapi.h>
#include <security.h>
#include <wincred.h>
#include <processsnapshot.h>
#include <pathcch.h>

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved);
