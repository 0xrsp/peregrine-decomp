// lazy_importer.h: run-time import resolution by FNV-1a hashes of export names, for the lazyimp fixtures.
//
// Our own code, written in the API and code shape of the public lazy_importer library (LI_FN / LI_MODULE, a constexpr
// FNV-1a "khash" with a per-call-site randomised offset basis, a PEB -> Ldr -> InLoadOrderModuleList walk and an
// export-directory scan, everything force-inlined into the call site), so the analysis sees what binaries built with
// that library contain. Differences on purpose: the per-site basis is derived from a fixed seed plus __LINE__ /
// __COUNTER__ (never __TIME__ / __DATE__), so builds are reproducible; no STL headers (the fixtures link without a CRT).
//
//   LI_FN(name)                       lazy_function for `name` (its type from decltype(&name)); LI_FN_DEF(type) names
//                                     the type directly.
//   LI_FN(f)(args...)                 resolve (get()) and call.
//   .get() / .get<T>()                walk every loaded module (unsafe: no end-of-list check, like the library).
//   .safe()                           stops at the end of the list and at modules without a base.
//   .cached() / .safe_cached()        remember the result in a static of the instantiation.
//   .forwarded() / .forwarded_safe() / .forwarded_cached() / .forwarded_safe_cached()
//                                     follow forwarders ("NTDLL.RtlAllocateHeap"): module name and export hashed at run
//                                     time with the same basis, the walk restarts.
//   .in(m) / .in_safe(m) / .in_cached(m) / .in_safe_cached(m)
//                                     search the exports of one module (base address).
//   .nt() / .nt_safe() / .nt_cached() / .nt_safe_cached()
//                                     ntdll: the second entry of the load-order list.
//   LI_MODULE("x.dll").get() / .safe() / .cached() / .in(ldr_entry) / .in_cached(ldr_entry)
//                                     a module base by the hash of its BaseDllName (always case-insensitive).
//
// Configuration (define before including):
//   LAZY_IMPORTER_CASE_INSENSITIVE      fold A-Z of export names to lower case on both sides.
//   LAZY_IMPORTER_HARDENED_MODULE_CHECKS skip list entries without a DllBase or a FullDllName.
//   LAZY_IMPORTER_SEED                  string mixed into every per-site basis (default "peregrine-lazyimp").
#pragma once

#if defined(_MSC_VER) && !defined(__clang__)
#define LAZY_IMPORTER_FORCEINLINE __forceinline
#include <intrin.h>
#elif defined(_MSC_VER)
#define LAZY_IMPORTER_FORCEINLINE __forceinline
#include <intrin.h>
#else
#define LAZY_IMPORTER_FORCEINLINE __attribute__((always_inline)) inline
#endif

#ifndef LAZY_IMPORTER_SEED
#define LAZY_IMPORTER_SEED "peregrine-lazyimp"
#endif

#ifdef LAZY_IMPORTER_CASE_INSENSITIVE
#define LAZY_IMPORTER_CASE_SENSITIVITY false
#else
#define LAZY_IMPORTER_CASE_SENSITIVITY true
#endif

#define LAZY_IMPORTER_STRINGIZE(x) #x
#define LAZY_IMPORTER_STRINGIZE_EXPAND(x) LAZY_IMPORTER_STRINGIZE(x)

#define LAZY_IMPORTER_KHASH(str)                                                                                       \
    (::li::detail::khash(str, ::li::detail::khash_impl(LAZY_IMPORTER_SEED LAZY_IMPORTER_STRINGIZE_EXPAND(__LINE__)     \
                                                            LAZY_IMPORTER_STRINGIZE_EXPAND(__COUNTER__),                \
                                                        2166136261u)))
#define LAZY_IMPORTER_KHASH_NOCASE(str)                                                                                \
    (::li::detail::khash<false>(str, ::li::detail::khash_impl(LAZY_IMPORTER_SEED LAZY_IMPORTER_STRINGIZE_EXPAND(       \
                                                                   __LINE__) LAZY_IMPORTER_STRINGIZE_EXPAND(__COUNTER__), \
                                                               2166136261u)))

#define LI_FN(name) ::li::detail::lazy_function<LAZY_IMPORTER_KHASH(#name), decltype(&name)>()
#define LI_FN_DEF(name) ::li::detail::lazy_function<LAZY_IMPORTER_KHASH(#name), name>()
#define LI_MODULE(name) ::li::detail::lazy_module<LAZY_IMPORTER_KHASH_NOCASE(name)>()

namespace li { namespace detail {

namespace win {

struct LIST_ENTRY_T {
    const char* Flink;
    const char* Blink;
};

struct UNICODE_STRING_T {
    unsigned short Length;
    unsigned short MaximumLength;
    const wchar_t* Buffer;
};

struct PEB_LDR_DATA_T {
    unsigned long Length;
    unsigned long Initialized;
    const char* SsHandle;
    LIST_ENTRY_T InLoadOrderModuleList;
};

struct PEB_T {
    unsigned char Reserved1[2];
    unsigned char BeingDebugged;
    unsigned char Reserved2[1];
    const char* Reserved3[2];
    PEB_LDR_DATA_T* Ldr;
};

struct LDR_DATA_TABLE_ENTRY_T {
    LIST_ENTRY_T InLoadOrderLinks;
    LIST_ENTRY_T InMemoryOrderLinks;
    LIST_ENTRY_T InInitializationOrderLinks;
    const char* DllBase;
    const char* EntryPoint;
    union {
        unsigned long SizeOfImage;
        const char* _dummy;
    };
    UNICODE_STRING_T FullDllName;
    UNICODE_STRING_T BaseDllName;

    LAZY_IMPORTER_FORCEINLINE const LDR_DATA_TABLE_ENTRY_T* load_order_next() const noexcept {
        return reinterpret_cast<const LDR_DATA_TABLE_ENTRY_T*>(InLoadOrderLinks.Flink);
    }
};

struct IMAGE_DOS_HEADER {
    unsigned short e_magic;
    unsigned short e_rest[29];
    long e_lfanew;
};

struct IMAGE_DATA_DIRECTORY {
    unsigned long VirtualAddress;
    unsigned long Size;
};

struct IMAGE_OPTIONAL_HEADER {
#if defined(_WIN64) || defined(__x86_64__)
    unsigned char Fields[112];      // PE32+ up to the data directories
#else
    unsigned char Fields[96];       // PE32
#endif
    IMAGE_DATA_DIRECTORY DataDirectory[16];
};

struct IMAGE_NT_HEADERS {
    unsigned long Signature;
    unsigned char FileHeader[20];
    IMAGE_OPTIONAL_HEADER OptionalHeader;
};

struct IMAGE_EXPORT_DIRECTORY {
    unsigned long Characteristics;
    unsigned long TimeDateStamp;
    unsigned short MajorVersion;
    unsigned short MinorVersion;
    unsigned long Name;
    unsigned long Base;
    unsigned long NumberOfFunctions;
    unsigned long NumberOfNames;
    unsigned long AddressOfFunctions;
    unsigned long AddressOfNames;
    unsigned long AddressOfNameOrdinals;
};

}  // namespace win

struct forwarded_hashes {
    unsigned module_hash;
    unsigned function_hash;
};

// High 32 bits: the per-site offset basis, low 32 bits: the name hashed with it.
using offset_hash_pair = unsigned long long;

LAZY_IMPORTER_FORCEINLINE constexpr unsigned get_hash(offset_hash_pair pair) noexcept { return (pair & 0xFFFFFFFF); }

LAZY_IMPORTER_FORCEINLINE constexpr unsigned get_offset(offset_hash_pair pair) noexcept {
    return static_cast<unsigned>(pair >> 32);
}

template<bool CaseSensitive = LAZY_IMPORTER_CASE_SENSITIVITY>
LAZY_IMPORTER_FORCEINLINE constexpr unsigned hash_single(unsigned value, char c) noexcept {
    return (value ^ static_cast<unsigned>((!CaseSensitive && c >= 'A' && c <= 'Z') ? (c | (1 << 5)) : c)) * 16777619u;
}

LAZY_IMPORTER_FORCEINLINE constexpr unsigned khash_impl(const char* str, unsigned value) noexcept {
    return (*str ? khash_impl(str + 1, hash_single<true>(value, *str)) : value);
}

template<bool CaseSensitive = LAZY_IMPORTER_CASE_SENSITIVITY>
LAZY_IMPORTER_FORCEINLINE constexpr unsigned khash_name(const char* str, unsigned value) noexcept {
    return (*str ? khash_name<CaseSensitive>(str + 1, hash_single<CaseSensitive>(value, *str)) : value);
}

template<bool CaseSensitive = LAZY_IMPORTER_CASE_SENSITIVITY>
LAZY_IMPORTER_FORCEINLINE constexpr offset_hash_pair khash(const char* str, unsigned offset) noexcept {
    return ((offset_hash_pair{ offset } << 32) | khash_name<CaseSensitive>(str, offset));
}

template<bool CaseSensitive = LAZY_IMPORTER_CASE_SENSITIVITY, class CharT = char>
LAZY_IMPORTER_FORCEINLINE unsigned hash(const CharT* str, unsigned offset) noexcept {
    unsigned value = offset;
    for (;;) {
        char c = static_cast<char>(*str++);
        if (!c) return value;
        value = hash_single<CaseSensitive>(value, c);
    }
}

// Module names: the low byte of each UTF-16 unit, case folded.
LAZY_IMPORTER_FORCEINLINE unsigned hash(const win::UNICODE_STRING_T& str, unsigned offset) noexcept {
    auto first = str.Buffer;
    const auto last = first + (str.Length / sizeof(wchar_t));
    auto value = offset;
    for (; first != last; ++first) value = hash_single<false>(value, static_cast<char>(*first));
    return value;
}

LAZY_IMPORTER_FORCEINLINE forwarded_hashes hash_forwarded(const char* str, unsigned offset) noexcept {
    forwarded_hashes res{ offset, offset };
    for (; *str != '.'; ++str) res.module_hash = hash_single<false>(res.module_hash, *str);
    ++str;
    for (; *str; ++str) res.function_hash = hash_single(res.function_hash, *str);
    return res;
}

LAZY_IMPORTER_FORCEINLINE const win::PEB_T* peb() noexcept {
#if defined(_M_X64) || defined(__x86_64__)
#if defined(_MSC_VER)
    return reinterpret_cast<const win::PEB_T*>(__readgsqword(0x60));
#else
    const win::PEB_T* p;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(p));
    return p;
#endif
#else
#if defined(_MSC_VER)
    return reinterpret_cast<const win::PEB_T*>(__readfsdword(0x30));
#else
    const win::PEB_T* p;
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(p));
    return p;
#endif
#endif
}

LAZY_IMPORTER_FORCEINLINE const win::PEB_LDR_DATA_T* ldr() {
    return reinterpret_cast<const win::PEB_LDR_DATA_T*>(peb()->Ldr);
}

LAZY_IMPORTER_FORCEINLINE const win::IMAGE_NT_HEADERS* nt_headers(const char* base) noexcept {
    return reinterpret_cast<const win::IMAGE_NT_HEADERS*>(base + reinterpret_cast<const win::IMAGE_DOS_HEADER*>(base)->e_lfanew);
}

LAZY_IMPORTER_FORCEINLINE const win::LDR_DATA_TABLE_ENTRY_T* ldr_data_entry() noexcept {
    return reinterpret_cast<const win::LDR_DATA_TABLE_ENTRY_T*>(ldr()->InLoadOrderModuleList.Flink);
}

struct exports_directory {
    unsigned long _ied_size;
    const char* _base;
    const win::IMAGE_EXPORT_DIRECTORY* _ied;

public:
    LAZY_IMPORTER_FORCEINLINE exports_directory(const char* base) noexcept : _base(base) {
        const auto ied_data_dir = nt_headers(base)->OptionalHeader.DataDirectory[0];
        _ied = reinterpret_cast<const win::IMAGE_EXPORT_DIRECTORY*>(base + ied_data_dir.VirtualAddress);
        _ied_size = ied_data_dir.Size;
    }

    LAZY_IMPORTER_FORCEINLINE explicit operator bool() const noexcept { return reinterpret_cast<const char*>(_ied) != _base; }

    LAZY_IMPORTER_FORCEINLINE unsigned long size() const noexcept { return _ied->NumberOfNames; }

    LAZY_IMPORTER_FORCEINLINE const char* base() const noexcept { return _base; }

    LAZY_IMPORTER_FORCEINLINE const win::IMAGE_EXPORT_DIRECTORY* ied() const noexcept { return _ied; }

    LAZY_IMPORTER_FORCEINLINE const char* name(unsigned long index) const noexcept {
        return _base + reinterpret_cast<const unsigned long*>(_base + _ied->AddressOfNames)[index];
    }

    LAZY_IMPORTER_FORCEINLINE const char* address(unsigned long index) const noexcept {
        const auto* const rva_table = reinterpret_cast<const unsigned long*>(_base + _ied->AddressOfFunctions);
        const auto* const ord_table = reinterpret_cast<const unsigned short*>(_base + _ied->AddressOfNameOrdinals);
        return _base + rva_table[ord_table[index]];
    }

    LAZY_IMPORTER_FORCEINLINE bool is_forwarded(const char* export_address) const noexcept {
        const auto ui_ied = reinterpret_cast<const char*>(_ied);
        return (export_address > ui_ied && export_address < ui_ied + _ied_size);
    }
};

// From `ldr` to the end of the list (the list head in PEB_LDR_DATA, which is no entry).
struct safe_module_enumerator {
    using value_type = const win::LDR_DATA_TABLE_ENTRY_T;
    value_type* value;
    value_type* head;

    LAZY_IMPORTER_FORCEINLINE safe_module_enumerator() noexcept : safe_module_enumerator(ldr_data_entry()) {}

    LAZY_IMPORTER_FORCEINLINE safe_module_enumerator(const win::LDR_DATA_TABLE_ENTRY_T* ldr) noexcept
        : value(ldr), head(reinterpret_cast<value_type*>(&detail::ldr()->InLoadOrderModuleList)) {}

    LAZY_IMPORTER_FORCEINLINE void reset() noexcept { value = head; }       // next() moves to the first entry

    LAZY_IMPORTER_FORCEINLINE bool next() noexcept {
        value = value->load_order_next();
        return value != head && value->DllBase;
    }
};

struct unsafe_module_enumerator {
    using value_type = const win::LDR_DATA_TABLE_ENTRY_T*;
    value_type value;

    LAZY_IMPORTER_FORCEINLINE unsafe_module_enumerator() noexcept : value(ldr_data_entry()) {}

    LAZY_IMPORTER_FORCEINLINE void reset() noexcept { value = ldr_data_entry(); }

    LAZY_IMPORTER_FORCEINLINE bool next() noexcept {
        value = value->load_order_next();
        return true;
    }
};

// The cached variants: one static per instantiation (every site has its own hash, so its own static).
template<class Derived, class DefaultType = void*>
class lazy_base {
protected:
    LAZY_IMPORTER_FORCEINLINE static void*& _cache() noexcept {
        static void* value = nullptr;
        return value;
    }

public:
    template<class T = DefaultType>
    LAZY_IMPORTER_FORCEINLINE static T safe() noexcept {
        return Derived::template get<T, safe_module_enumerator>();
    }

    template<class T = DefaultType, class Enum = unsafe_module_enumerator>
    LAZY_IMPORTER_FORCEINLINE static T cached() noexcept {
        auto& cached = _cache();
        if (!cached) cached = Derived::template get<void*, Enum>();
        return (T)(cached);
    }

    template<class T = DefaultType>
    LAZY_IMPORTER_FORCEINLINE static T safe_cached() noexcept {
        return cached<T, safe_module_enumerator>();
    }
};

template<offset_hash_pair OHP>
struct lazy_module : lazy_base<lazy_module<OHP>> {
    template<class T = void*, class Enum = unsafe_module_enumerator>
    LAZY_IMPORTER_FORCEINLINE static T get() noexcept {
        Enum e;
        do {
#ifdef LAZY_IMPORTER_HARDENED_MODULE_CHECKS
            if (!e.value->DllBase || !e.value->FullDllName.Length) continue;
#endif
            if (hash(e.value->BaseDllName, get_offset(OHP)) == get_hash(OHP)) return (T)(e.value->DllBase);
        } while (e.next());
        return {};
    }

    template<class T = void*, class Ldr>
    LAZY_IMPORTER_FORCEINLINE static T in(Ldr ldr) noexcept {
        safe_module_enumerator e(reinterpret_cast<const win::LDR_DATA_TABLE_ENTRY_T*>(ldr));
        do {
            if (hash(e.value->BaseDllName, get_offset(OHP)) == get_hash(OHP)) return (T)(e.value->DllBase);
        } while (e.next());
        return {};
    }

    template<class T = void*, class Ldr>
    LAZY_IMPORTER_FORCEINLINE static T in_cached(Ldr ldr) noexcept {
        auto& cached = lazy_base<lazy_module<OHP>>::_cache();
        if (!cached) cached = in(ldr);
        return (T)(cached);
    }
};

template<offset_hash_pair OHP, class T>
struct lazy_function : lazy_base<lazy_function<OHP, T>, T> {
    using base_type = lazy_base<lazy_function<OHP, T>, T>;

    template<class... Args>
    LAZY_IMPORTER_FORCEINLINE decltype(auto) operator()(Args&&... args) const {
#ifndef LAZY_IMPORTER_CACHE_OPERATOR_PARENS
        return get()(static_cast<Args&&>(args)...);
#else
        return this->cached()(static_cast<Args&&>(args)...);
#endif
    }

    template<class F = T, class Enum = unsafe_module_enumerator>
    LAZY_IMPORTER_FORCEINLINE static F get() noexcept {
#ifdef LAZY_IMPORTER_RESOLVE_FORWARDED_EXPORTS
        return forwarded<F, Enum>();
#else
        Enum e;
        do {
#ifdef LAZY_IMPORTER_HARDENED_MODULE_CHECKS
            if (!e.value->DllBase || !e.value->FullDllName.Length) continue;
#endif
            const exports_directory exports(e.value->DllBase);
            if (exports) {
                auto export_index = exports.size();
                while (export_index--)
                    if (hash(exports.name(export_index), get_offset(OHP)) == get_hash(OHP))
                        return (F)(exports.address(export_index));
            }
        } while (e.next());
        return {};
#endif
    }

    template<class F = T, class Enum = unsafe_module_enumerator>
    LAZY_IMPORTER_FORCEINLINE static F forwarded() noexcept {
        win::UNICODE_STRING_T name;
        forwarded_hashes hashes{ 0, get_hash(OHP) };
        Enum e;
        do {
            name = e.value->BaseDllName;
            name.Length -= 8;       // without ".dll"
            if (!hashes.module_hash || hash(name, get_offset(OHP)) == hashes.module_hash) {
                const exports_directory exports(e.value->DllBase);
                if (exports) {
                    auto export_index = exports.size();
                    while (export_index--)
                        if (hash(exports.name(export_index), get_offset(OHP)) == hashes.function_hash) {
                            const auto addr = exports.address(export_index);
                            if (exports.is_forwarded(addr)) {
                                hashes = hash_forwarded(reinterpret_cast<const char*>(addr), get_offset(OHP));
                                e.reset();
                                break;
                            }
                            return (F)(addr);
                        }
                }
            }
        } while (e.next());
        return {};
    }

    template<class F = T>
    LAZY_IMPORTER_FORCEINLINE static F forwarded_safe() noexcept {
        return forwarded<F, safe_module_enumerator>();
    }

    template<class F = T, class Enum = unsafe_module_enumerator>
    LAZY_IMPORTER_FORCEINLINE static F forwarded_cached() noexcept {
        auto& value = base_type::_cache();
        if (!value) value = forwarded<void*, Enum>();
        return (F)(value);
    }

    template<class F = T>
    LAZY_IMPORTER_FORCEINLINE static F forwarded_safe_cached() noexcept {
        return forwarded_cached<F, safe_module_enumerator>();
    }

    template<class F = T, bool IsSafe = false, class Module>
    LAZY_IMPORTER_FORCEINLINE static F in(Module m) noexcept {
        if (IsSafe && !m) return {};
        const exports_directory exports((const char*)(m));
        if (IsSafe && !exports) return {};
        for (unsigned long i{};; ++i) {
            if (IsSafe && i == exports.size()) break;
            if (hash(exports.name(i), get_offset(OHP)) == get_hash(OHP)) return (F)(exports.address(i));
        }
        return {};
    }

    template<class F = T, class Module>
    LAZY_IMPORTER_FORCEINLINE static F in_safe(Module m) noexcept {
        return in<F, true>(m);
    }

    template<class F = T, bool IsSafe = false, class Module>
    LAZY_IMPORTER_FORCEINLINE static F in_cached(Module m) noexcept {
        auto& value = base_type::_cache();
        if (!value) value = in<void*, IsSafe>(m);
        return (F)(value);
    }

    template<class F = T, class Module>
    LAZY_IMPORTER_FORCEINLINE static F in_safe_cached(Module m) noexcept {
        return in_cached<F, true>(m);
    }

    template<class F = T>
    LAZY_IMPORTER_FORCEINLINE static F nt() noexcept {
        return in<F>(ldr_data_entry()->load_order_next()->DllBase);
    }

    template<class F = T>
    LAZY_IMPORTER_FORCEINLINE static F nt_safe() noexcept {
        return in_safe<F>(ldr_data_entry()->load_order_next()->DllBase);
    }

    template<class F = T>
    LAZY_IMPORTER_FORCEINLINE static F nt_cached() noexcept {
        return in_cached<F>(ldr_data_entry()->load_order_next()->DllBase);
    }

    template<class F = T>
    LAZY_IMPORTER_FORCEINLINE static F nt_safe_cached() noexcept {
        return in_safe_cached<F>(ldr_data_entry()->load_order_next()->DllBase);
    }
};

}}  // namespace li::detail
