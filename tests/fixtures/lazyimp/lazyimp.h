// Shared declarations of the lazyimp fixture program (lazyimp.cpp, lazyimp_ci.cpp): the system headers, prototypes of
// the ntdll exports the SDK headers don't declare (only decltype'd by LI_FN, never linked), and the truth rows each site
// function fills in.
#pragma once
#define WIN32_LEAN_AND_MEAN
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#ifdef _MSC_VER
#pragma warning(disable : 4996)      // GetVersion
#endif
#ifdef __GNUC__
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif

#if defined(_MSC_VER)
#define SITE extern "C" __declspec(noinline)
#else
#define SITE extern "C" __attribute__((noinline, noipa))
#endif

extern "C" {
LONG NTAPI RtlGetVersion(RTL_OSVERSIONINFOW* info);
ULONG NTAPI RtlComputeCrc32(ULONG initial, const void* data, ULONG size);
LONG NTAPI NtYieldExecution(void);
ULONG NTAPI RtlNtStatusToDosError(LONG status);
LONG NTAPI NtQueryInformationProcess(HANDLE process, ULONG cls, PVOID info, ULONG size, PULONG ret);
LONG NTAPI NtAllocateVirtualMemory(HANDLE process, PVOID* base, ULONG_PTR zero_bits, PSIZE_T size, ULONG type, ULONG protect);
LONG NTAPI NtFreeVirtualMemory(HANDLE process, PVOID* base, PSIZE_T size, ULONG type);
LONG NTAPI NtClose(HANDLE h);
ULONG NTAPI NtGetTickCount(void);
ULONG NTAPI RtlRandomEx(PULONG seed);
}

// Truth row kinds (the analysis's DynImport kinds): an export found by its hash, a module found by the hash of its
// name, a library loaded through a hashed LoadLibraryA.
enum { K_HASH, K_MODHASH, K_MODULE };
// Row flags: the site calls the result (`use`), stores it in a global (`slot`, the row's slot), keeps it in the
// variant's cache static, follows forwarders, hashes case-insensitively.
enum { F_CALL = 1, F_SLOT = 2, F_CACHE = 4, F_FWD = 8, F_NOCASE = 16 };

struct Row {
    unsigned char kind;
    unsigned char flags;
    const char* dll;
    const char* name;           // export (K_HASH), null for modules
    void* const* slot;          // F_SLOT: the global
};

// What a site function stores in out[k] for row k: the pointer it resolved, the module base it found, or LI_OK when it
// called the export and checked the result itself (operator() sites).
#define LI_OK ((void*)1)
typedef void (*site_fn)(void** out);

extern unsigned g_sum;          // checksum of the deterministic results
inline void li_add(unsigned v) { g_sum = g_sum * 31u + v; }

void run_site(site_fn fn, const char* name, const Row* rows, unsigned n);
#define RUN(fn, rows) run_site(fn, #fn, rows, sizeof(rows) / sizeof(rows[0]))

void run_ci_sites();            // lazyimp_ci.cpp
