// Semantic fixture for the wasm decompiler (docs/MANAGED.md §5 "Semantic fixtures"): freestanding C compiled by clang
// to wasm32 / wasm64 at every optimization level (tools/managed_fixtures/gen_sem_wasm.ps1), and natively by the same
// clang with sem_wasm_truth.c to write the truth file (C semantics are the same on both: no undefined behaviour for the
// truth inputs). Every exported function is a test case: scalars in, a scalar out; memory work happens on static
// buffers the function initializes itself (each case runs on a fresh copy of the module's memory).
#include <stdint.h>

#ifdef __wasm__
#define EXPORT(name) __attribute__((export_name(name), noinline))
#else
#define EXPORT(name) __attribute__((noinline))
#endif
#define NOINLINE __attribute__((noinline))

typedef int32_t i32;
typedef uint32_t u32;
typedef int64_t i64;
typedef uint64_t u64;
typedef uint8_t u8;
typedef uint16_t u16;
typedef int8_t i8;
typedef int16_t i16;

// freestanding: our own mem* (clang may call them for struct copies / loops); the native truth build has the CRT's
#ifdef __wasm__
void* memset(void* d, int c, unsigned long n) {
    volatile u8* p = (volatile u8*)d;
    while (n--) *p++ = (u8)c;
    return d;
}
void* memcpy(void* d, const void* s, unsigned long n) {
    volatile u8* p = (volatile u8*)d;
    const volatile u8* q = (const volatile u8*)s;
    while (n--) *p++ = *q++;
    return d;
}
#endif

// ---- integer arithmetic ----

EXPORT("add_wrap") i32 add_wrap(i32 a, i32 b) { return (i32)((u32)a + (u32)b); }
// (signed overflow is undefined in C: wrapping arithmetic goes through u32 / u64)
EXPORT("mix_ops") i32 mix_ops(i32 a, i32 b) { return (i32)(((u32)a * 7u - (u32)b) ^ (u32)(a & b) | ((u32)(a >> 3) - ((u32)b << 2))); }
EXPORT("div_signed") i32 div_signed(i32 a, i32 b) { return b == 0 ? 0x7777 : (a == INT32_MIN && b == -1) ? -1 : (i32)((u32)(a / b) * 1000u + (u32)(a % b)); }
EXPORT("div_unsigned") u32 div_unsigned(u32 a, u32 b) { return b ? a / b + a % b * 3u : 0xFFFFFFFFu; }
EXPORT("div64") i64 div64(i64 a, i64 b) { return b == 0 || (a == INT64_MIN && b == -1) ? 42 : a / b - a % b; }
EXPORT("udiv64") u64 udiv64(u64 a, u64 b) { return b ? a / b ^ a % b : 0; }
EXPORT("shifts") i32 shifts(i32 x, i32 n) { return (i32)(((u32)x << (n & 31)) + (u32)(x >> (n & 31)) + ((u32)x >> (n & 31))); }
EXPORT("shifts64") i64 shifts64(i64 x, i32 n) { return (i64)(((u64)x << (n & 63)) ^ (u64)(x >> (n & 63)) ^ ((u64)x >> (n & 63))); }
EXPORT("rotl32") u32 rotl32(u32 x, i32 n) { n &= 31; return n ? x << n | x >> (32 - n) : x; }
EXPORT("rotr64") u64 rotr64(u64 x, i32 n) { n &= 63; return n ? x >> n | x << (64 - n) : x; }
EXPORT("bit_counts") i32 bit_counts(u32 x) { return __builtin_popcount(x) * 10000 + (x ? __builtin_clz(x) : 32) * 100 + (x ? __builtin_ctz(x) : 32); }
EXPORT("bit_counts64") i32 bit_counts64(u64 x) { return __builtin_popcountll(x) * 10000 + (x ? __builtin_clzll(x) : 64) * 100 + (x ? __builtin_ctzll(x) : 64); }
EXPORT("narrow") i32 narrow(i32 x) { return (i8)x * 1000000 + (i16)x + (u8)x * 3 + (u16)x; }
EXPORT("widen") i64 widen(i32 x) { return (i64)x * 3 + (i64)(u32)x; }
EXPORT("compare_mix") i32 compare_mix(i32 a, i32 b) {
    return (a < b) | (a <= b) << 1 | (a > b) << 2 | ((u32)a < (u32)b) << 3 | ((u32)a >= (u32)b) << 4 | (a == b) << 5 | (a != b) << 6;
}
EXPORT("compare64") i32 compare64(i64 a, i64 b) { return (a < b) + 2 * ((u64)a < (u64)b) + 4 * (a == b); }
EXPORT("abs_min_max") i32 abs_min_max(i32 a, i32 b) {
    const i32 ab = a < 0 ? -a : a;
    const i32 mn = a < b ? a : b;
    const i32 mx = a > b ? a : b;
    return (i32)((u32)ab * 3u + (u32)mn * 5u + (u32)mx * 7u);
}
EXPORT("sat_add_u8") i32 sat_add_u8(i32 a, i32 b) { const u32 s = (u8)a + (u8)b; return s > 255 ? 255 : (i32)s; }
EXPORT("is_pow2") i32 is_pow2(u32 x) { return x && !(x & (x - 1)); }
EXPORT("next_pow2") u32 next_pow2(u32 x) {
    if (x <= 1) return 1;
    --x;
    x |= x >> 1; x |= x >> 2; x |= x >> 4; x |= x >> 8; x |= x >> 16;
    return x + 1;
}
EXPORT("reverse_bits") u32 reverse_bits(u32 x) {
    u32 r = 0;
    for (i32 i = 0; i < 32; ++i) { r = r << 1 | (x & 1); x >>= 1; }
    return r;
}
EXPORT("mul_hi_u32") u32 mul_hi_u32(u32 a, u32 b) { return (u32)(((u64)a * b) >> 32); }
EXPORT("mulmod") u32 mulmod(u32 a, u32 b, u32 m) { return m ? (u32)((u64)a * b % m) : 0; }
EXPORT("powmod") u32 powmod(u32 b, u32 e, u32 m) {
    if (m <= 1) return 0;
    u64 r = 1, x = b % m;
    while (e) {
        if (e & 1) r = r * x % m;
        x = x * x % m;
        e >>= 1;
    }
    return (u32)r;
}
EXPORT("magic_div") i32 magic_div(i32 x) { return x / 7 + x / 10 + x % 13 + (i32)((u32)x / 3u) + x / -5; }
EXPORT("magic_div64") i64 magic_div64(i64 x) { return x / 1000 + x % 7 + (i64)((u64)x / 9u); }

// ---- control flow ----

EXPORT("collatz") i32 collatz(u32 n) {
    i32 steps = 0;
    while (n > 1 && steps < 1000) { n = n & 1 ? 3 * n + 1 : n / 2; ++steps; }
    return steps;
}
EXPORT("gcd") u32 gcd(u32 a, u32 b) { while (b) { const u32 t = a % b; a = b; b = t; } return a; }
EXPORT("isqrt") u32 isqrt(u32 x) {
    u32 r = 0, bit = 1u << 30;
    while (bit > x) bit >>= 2;
    while (bit) {
        if (x >= r + bit) { x -= r + bit; r = (r >> 1) + bit; }
        else r >>= 1;
        bit >>= 2;
    }
    return r;
}
NOINLINE static i64 fib_rec(i32 n) { return n < 2 ? n : fib_rec(n - 1) + fib_rec(n - 2); }
EXPORT("fib_both") i64 fib_both(i32 n) {
    i64 a = 0, b = 1;
    for (i32 i = 0; i < n; ++i) { const i64 t = a + b; a = b; b = t; }
    return n <= 20 ? a * 1000 + fib_rec(n) % 1000 : a;
}
NOINLINE static i32 ack(i32 m, i32 n) { return m == 0 ? n + 1 : n == 0 ? ack(m - 1, 1) : ack(m - 1, ack(m, n - 1)); }
EXPORT("ackermann") i32 ackermann(i32 m, i32 n) { return m < 0 || m > 3 || n < 0 || n > 4 ? -1 : ack(m, n); }
EXPORT("factorial") u64 factorial(i32 n) { u64 r = 1; for (i32 i = 2; i <= n; ++i) r *= (u64)i; return r; }
EXPORT("nested_loops") i32 nested_loops(i32 n) {
    i32 s = 0;
    for (i32 i = 0; i < n; ++i) {
        for (i32 j = 0; j < n; ++j) {
            if (j > i) break;
            if ((i + j) % 3 == 0) continue;
            s += i * j;
            if (s > 100000) goto out;
        }
    }
out:
    return s;
}
EXPORT("do_while") i32 do_while(i32 n) { i32 s = 0; do { s += n & 7; n >>= 3; } while (n > 0); return s; }
EXPORT("short_circuit") i32 short_circuit(i32 a, i32 b, i32 c) {
    i32 r = 0;
    if (a > 0 && b > 0) r += 1;
    if (a > 0 || c > 0) r += 2;
    if (!(a == b) && (b < c || c < 0)) r += 4;
    if ((a & 1) && !(b & 1) || c == 7) r += 8;
    return r;
}
EXPORT("ternary_chain") i32 ternary_chain(i32 x) { return x < 0 ? -1 : x == 0 ? 0 : x < 10 ? 1 : x < 100 ? 2 : x < 1000 ? 3 : 4; }

EXPORT("switch_dense") i32 switch_dense(i32 x) {
    switch (x) {
        case 0: return 10;
        case 1: return 11;
        case 2: return 12;
        case 3: return 13;
        case 4: return 14;
        case 6: return 16;
        case 7: return 17;
        case 8: return 18;
        default: return -1;
    }
}
EXPORT("switch_sparse") i32 switch_sparse(i32 x) {
    switch (x) {
        case -100000: return 1;
        case -1: return 2;
        case 7: return 3;
        case 1000: return 4;
        case 65536: return 5;
        case 0x7FFFFFFF: return 6;
        default: return 0;
    }
}
EXPORT("switch_fall") i32 switch_fall(i32 x) {
    i32 r = 0;
    switch (x & 7) {
        case 0: r += 1;
        case 1: r += 10;
            break;
        case 2:
        case 3: r += 100;
        case 4: r += 1000;
            break;
        default: r = -5;
    }
    return r;
}
EXPORT("switch_loop") i32 switch_loop(i32 n) {
    u32 s = 0;
    for (i32 i = 0; i < n; ++i) {
        switch (i % 5) {
            case 0: s += 3; break;
            case 1: s -= 1; break;
            case 2: s *= 2; break;
            case 3: continue;
            default: s ^= (u32)i;
        }
        s += 1;
    }
    return (i32)s;
}
EXPORT("classify_char") i32 classify_char(i32 c) {
    switch (c) {
        case 'a': case 'e': case 'i': case 'o': case 'u': return 1;
        case ' ': case '\t': case '\n': return 2;
        case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9': return 3;
        default: return c >= 'A' && c <= 'Z' ? 4 : 0;
    }
}

// ---- floating point ----

EXPORT("f32_ops") float f32_ops(float a, float b) { return a * b + a / (b == 0 ? 1.0f : b) - (a - b) * 0.5f; }
EXPORT("f64_ops") double f64_ops(double a, double b) { return (a + b) * (a - b) / (b == 0 ? 3.0 : b) + 1e-3 * a; }
EXPORT("f64_sqrt") double f64_sqrt(double x) { return __builtin_sqrt(x < 0 ? -x : x) + __builtin_floor(x) + __builtin_ceil(x / 3) + __builtin_trunc(x * 1.5); }
EXPORT("f32_round") float f32_round(float x) { return __builtin_floorf(x) * 4 + __builtin_ceilf(x) * 2 + __builtin_truncf(x) + __builtin_fabsf(x); }
EXPORT("f64_copysign") double f64_copysign(double a, double b) { return __builtin_copysign(a, b) - __builtin_fabs(b); }
EXPORT("int_to_float") double int_to_float(i32 a, u32 b, i64 c, u64 d) { return (double)a + (double)b * 2 + (double)c * 4 + (double)d * 8 + (float)a; }
EXPORT("float_to_int") i32 float_to_int(double d, float f) { return (i32)d * 3 + (i32)f + (i32)(u32)(d < 0 ? -d : d) % 1000; }
EXPORT("float_to_i64") i64 float_to_i64(double d) { return (i64)d + (i64)(u64)(d < 0 ? -d : d) / 7; }
EXPORT("f_compare") i32 f_compare(double a, double b) { return (a < b) | (a <= b) << 1 | (a == b) << 2 | (a != b) << 3 | (a != a) << 4 | (!(a >= b)) << 5; }
EXPORT("f32_compare") i32 f32_compare(float a, float b) { return (a < b) | (a > b) << 1 | (a == b) << 2 | (!(a < b) && !(a >= b)) << 3; }
EXPORT("poly") double poly(double x) { return ((((3.5 * x - 2.25) * x + 1.0) * x - 7.125) * x + 0.5); }
EXPORT("newton_sqrt") double newton_sqrt(double x) {
    if (x <= 0) return 0;
    double g = x;
    for (i32 i = 0; i < 40; ++i) g = 0.5 * (g + x / g);
    return g;
}
EXPORT("float_bits") u32 float_bits(float f) { u32 b; __builtin_memcpy(&b, &f, 4); return b ^ (b >> 16); }
EXPORT("double_bits") u64 double_bits(double d) { u64 b; __builtin_memcpy(&b, &d, 8); return b * 3 + (b >> 52); }
EXPORT("mixed_types") double mixed_types(i32 i, float f, i64 l, double d) { return i * f + l / (d == 0 ? 1 : d) - (float)i / 3; }

// ---- memory ----

static u8 g_buf[4096];
static u32 g_words[512];
static const u32 PRIMES[] = { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47 };
static const char* const NAMES[] = { "zero", "one", "two", "three", "four", "five" };

static u32 lcg(u32* s) { *s = *s * 1664525u + 1013904223u; return *s >> 8; }

EXPORT("sieve") i32 sieve(i32 n) {
    if (n < 2 || n > 4000) return 0;
    for (i32 i = 0; i <= n; ++i) g_buf[i] = 1;
    g_buf[0] = g_buf[1] = 0;
    for (i32 i = 2; i * i <= n; ++i)
        if (g_buf[i])
            for (i32 j = i * i; j <= n; j += i) g_buf[j] = 0;
    i32 c = 0;
    for (i32 i = 0; i <= n; ++i) c += g_buf[i];
    return c;
}
EXPORT("sort_checksum") u32 sort_checksum(u32 seed, i32 n) {
    if (n < 0 || n > 512) return 0;
    for (i32 i = 0; i < n; ++i) g_words[i] = lcg(&seed) % 1000;
    for (i32 i = 1; i < n; ++i) {                       // insertion sort
        const u32 v = g_words[i];
        i32 j = i - 1;
        while (j >= 0 && g_words[j] > v) { g_words[j + 1] = g_words[j]; --j; }
        g_words[j + 1] = v;
    }
    u32 h = 0;
    for (i32 i = 0; i < n; ++i) h = h * 31 + g_words[i];
    return h;
}
NOINLINE static void qsort_u32(u32* a, i32 lo, i32 hi) {
    while (lo < hi) {
        const u32 p = a[(lo + hi) / 2];
        i32 i = lo, j = hi;
        while (i <= j) {
            while (a[i] < p) ++i;
            while (a[j] > p) --j;
            if (i <= j) { const u32 t = a[i]; a[i] = a[j]; a[j] = t; ++i; --j; }
        }
        if (j - lo < hi - i) { qsort_u32(a, lo, j); lo = i; }
        else { qsort_u32(a, i, hi); hi = j; }
    }
}
EXPORT("quicksort") u32 quicksort(u32 seed, i32 n) {
    if (n <= 0 || n > 512) return 0;
    for (i32 i = 0; i < n; ++i) g_words[i] = lcg(&seed);
    qsort_u32(g_words, 0, n - 1);
    u32 bad = 0, h = 0;
    for (i32 i = 0; i < n; ++i) { if (i && g_words[i - 1] > g_words[i]) ++bad; h ^= g_words[i] + (u32)i; }
    return bad ? 0xBAD : h;
}
EXPORT("binary_search") i32 binary_search(u32 key) {
    i32 lo = 0, hi = (i32)(sizeof(PRIMES) / sizeof(PRIMES[0])) - 1;
    while (lo <= hi) {
        const i32 mid = (lo + hi) >> 1;
        if (PRIMES[mid] == key) return mid;
        if (PRIMES[mid] < key) lo = mid + 1;
        else hi = mid - 1;
    }
    return -lo - 1;
}
static u32 g_crc_table[256];
EXPORT("crc32_len") u32 crc32_len(u32 seed, i32 n) {
    if (n < 0 || n > 4096) return 0;
    for (u32 i = 0; i < 256; ++i) {
        u32 c = i;
        for (i32 k = 0; k < 8; ++k) c = c & 1 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        g_crc_table[i] = c;
    }
    for (i32 i = 0; i < n; ++i) g_buf[i] = (u8)lcg(&seed);
    u32 crc = 0xFFFFFFFFu;
    for (i32 i = 0; i < n; ++i) crc = g_crc_table[(crc ^ g_buf[i]) & 0xFF] ^ (crc >> 8);
    return ~crc;
}
EXPORT("adler32") u32 adler32(u32 seed, i32 n) {
    if (n < 0 || n > 4096) return 0;
    for (i32 i = 0; i < n; ++i) g_buf[i] = (u8)lcg(&seed);
    u32 a = 1, b = 0;
    for (i32 i = 0; i < n; ++i) { a = (a + g_buf[i]) % 65521; b = (b + a) % 65521; }
    return b << 16 | a;
}
EXPORT("fnv_name") u32 fnv_name(i32 i) {
    if (i < 0 || i > 5) return 0;
    u32 h = 0x811C9DC5u;
    for (const char* p = NAMES[i]; *p; ++p) h = (h ^ (u8)*p) * 0x01000193u;
    return h;
}
EXPORT("strlen_names") i32 strlen_names(void) {
    i32 n = 0;
    for (i32 i = 0; i < 6; ++i) for (const char* p = NAMES[i]; *p; ++p) ++n;
    return n;
}
NOINLINE static i32 my_strcmp(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return (u8)*a - (u8)*b;
}
EXPORT("compare_names") i32 compare_names(i32 i, i32 j) {
    if (i < 0 || i > 5 || j < 0 || j > 5) return 99;
    const i32 c = my_strcmp(NAMES[i], NAMES[j]);
    return c < 0 ? -1 : c > 0;
}
EXPORT("itoa_sum") i32 itoa_sum(i32 v) {
    char* p = (char*)g_buf + 32;
    *--p = 0;
    const i32 neg = v < 0;
    u32 u = neg ? 0u - (u32)v : (u32)v;
    do { *--p = (char)('0' + u % 10); u /= 10; } while (u);
    if (neg) *--p = '-';
    i32 s = 0, len = 0;
    for (; p[len]; ++len) s = s * 3 + p[len];
    return s ^ len << 24;
}
EXPORT("atoi_parse") i32 atoi_parse(i32 which) {
    static const char* const IN[] = { "0", "42", "-17", "2147483647", "  +99x", "-2147483648", "12a34", "" };
    if (which < 0 || which > 7) return 0;
    const char* p = IN[which];
    while (*p == ' ') ++p;
    i32 neg = 0;
    if (*p == '+' || *p == '-') neg = *p++ == '-';
    u32 v = 0;
    while (*p >= '0' && *p <= '9') v = v * 10 + (u32)(*p++ - '0');
    return neg ? (i32)(0u - v) : (i32)v;
}
struct Pt { i32 x, y; i16 w; u8 tag; };
static struct Pt g_pts[64];
NOINLINE static i64 dist2(struct Pt a, struct Pt b) { const i64 dx = a.x - b.x, dy = a.y - b.y; return dx * dx + dy * dy; }
EXPORT("closest_pair") i64 closest_pair(u32 seed, i32 n) {
    if (n < 2 || n > 64) return -1;
    for (i32 i = 0; i < n; ++i) { g_pts[i].x = (i32)(lcg(&seed) % 2001) - 1000; g_pts[i].y = (i32)(lcg(&seed) % 2001) - 1000; g_pts[i].w = (i16)i; g_pts[i].tag = (u8)(i * 7); }
    i64 best = INT64_MAX;
    i32 bi = 0;
    for (i32 i = 0; i < n; ++i)
        for (i32 j = i + 1; j < n; ++j) {
            const i64 d = dist2(g_pts[i], g_pts[j]);
            if (d < best) { best = d; bi = g_pts[i].w * 100 + g_pts[j].tag; }
        }
    return best * 100000 + bi;
}
struct Node { i32 val; struct Node* next; };
static struct Node g_nodes[100];
EXPORT("list_reverse") i32 list_reverse(i32 n) {
    if (n <= 0 || n > 100) return 0;
    struct Node* head = 0;
    for (i32 i = 0; i < n; ++i) { g_nodes[i].val = i * i - 3 * i; g_nodes[i].next = head; head = &g_nodes[i]; }
    struct Node* prev = 0;
    while (head) { struct Node* nx = head->next; head->next = prev; prev = head; head = nx; }
    i32 s = 0, k = 1;
    for (struct Node* p = prev; p; p = p->next) s += p->val * k++;
    return s;
}
static i32 g_mat[3][8][8];
EXPORT("matmul") i32 matmul(i32 n, i32 seed) {
    if (n <= 0 || n > 8) return 0;
    for (i32 i = 0; i < n; ++i)
        for (i32 j = 0; j < n; ++j) { g_mat[0][i][j] = (i * 3 + j + seed) % 11 - 5; g_mat[1][i][j] = (i + j * 5 - seed) % 7; }
    for (i32 i = 0; i < n; ++i)
        for (i32 j = 0; j < n; ++j) {
            i32 s = 0;
            for (i32 k = 0; k < n; ++k) s += g_mat[0][i][k] * g_mat[1][k][j];
            g_mat[2][i][j] = s;
        }
    i32 t = 0;
    for (i32 i = 0; i < n; ++i) t = t * 7 + g_mat[2][i][(i * 3) % n];
    return t;
}
typedef i32 (*binop)(i32, i32);
NOINLINE static i32 op_add(i32 a, i32 b) { return (i32)((u32)a + (u32)b); }
NOINLINE static i32 op_sub(i32 a, i32 b) { return (i32)((u32)a - (u32)b); }
NOINLINE static i32 op_mul(i32 a, i32 b) { return (i32)((u32)a * (u32)b); }
NOINLINE static i32 op_xor(i32 a, i32 b) { return a ^ b; }
static binop const OPS[4] = { op_add, op_sub, op_mul, op_xor };
EXPORT("dispatch") i32 dispatch(i32 op, i32 a, i32 b) { return OPS[op & 3](a, b); }
EXPORT("fold_ops") i32 fold_ops(i32 n) { i32 acc = 1; for (i32 i = 0; i < n; ++i) acc = OPS[i & 3](acc, i + 1); return acc; }
EXPORT("bigint_add") u32 bigint_add(u32 a, u32 b, i32 words) {
    if (words <= 0 || words > 64) return 0;
    u32* x = g_words;
    u32* y = g_words + 64;
    u32* z = g_words + 128;
    for (i32 i = 0; i < words; ++i) { x[i] = a * (u32)(i + 1) | 0x80000000u; y[i] = b ^ (u32)i * 0x9E3779B9u; }
    u64 carry = 0;
    for (i32 i = 0; i < words; ++i) { const u64 s = (u64)x[i] + y[i] + carry; z[i] = (u32)s; carry = s >> 32; }
    u32 h = (u32)carry;
    for (i32 i = 0; i < words; ++i) h = (h << 5 | h >> 27) ^ z[i];
    return h;
}
static i32 g_dp[17][17];
EXPORT("levenshtein") i32 levenshtein(i32 i, i32 j) {
    if (i < 0 || i > 5 || j < 0 || j > 5) return -1;
    const char* a = NAMES[i];
    const char* b = NAMES[j];
    i32 la = 0, lb = 0;
    while (a[la]) ++la;
    while (b[lb]) ++lb;
    for (i32 x = 0; x <= la; ++x) g_dp[x][0] = x;
    for (i32 y = 0; y <= lb; ++y) g_dp[0][y] = y;
    for (i32 x = 1; x <= la; ++x)
        for (i32 y = 1; y <= lb; ++y) {
            const i32 c = a[x - 1] == b[y - 1] ? 0 : 1;
            i32 m = g_dp[x - 1][y] + 1;
            if (g_dp[x][y - 1] + 1 < m) m = g_dp[x][y - 1] + 1;
            if (g_dp[x - 1][y - 1] + c < m) m = g_dp[x - 1][y - 1] + c;
            g_dp[x][y] = m;
        }
    return g_dp[la][lb];
}
EXPORT("xtea") u32 xtea(u32 v0, u32 v1, i32 rounds) {
    static const u32 key[4] = { 0x01234567u, 0x89ABCDEFu, 0xFEDCBA98u, 0x76543210u };
    if (rounds < 0 || rounds > 64) return 0;
    u32 sum = 0;
    const u32 delta = 0x9E3779B9u;
    for (i32 i = 0; i < rounds; ++i) {
        v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + key[sum & 3]);
        sum += delta;
        v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + key[(sum >> 11) & 3]);
    }
    return v0 ^ (v1 * 3);
}
EXPORT("rc4") u32 rc4(u32 keyseed, i32 n) {
    if (n < 0 || n > 1024) return 0;
    u8* S = g_buf;
    u8 key[8];
    for (i32 i = 0; i < 8; ++i) key[i] = (u8)(keyseed >> (i * 4));
    for (i32 i = 0; i < 256; ++i) S[i] = (u8)i;
    for (i32 i = 0, j = 0; i < 256; ++i) {
        j = (j + S[i] + key[i & 7]) & 255;
        const u8 t = S[i]; S[i] = S[j]; S[j] = t;
    }
    u32 h = 0;
    for (i32 k = 0, i = 0, j = 0; k < n; ++k) {
        i = (i + 1) & 255;
        j = (j + S[i]) & 255;
        const u8 t = S[i]; S[i] = S[j]; S[j] = t;
        h = h * 33 + S[(S[i] + S[j]) & 255];
    }
    return h;
}
static const u32 K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};
#define ROR(x, n) ((x) >> (n) | (x) << (32 - (n)))
EXPORT("sha256_word") u32 sha256_word(u32 seed, i32 len, i32 which) {
    // one block: `len` (< 56) bytes from the LCG + padding; returns word `which` of the digest
    if (len < 0 || len > 55 || which < 0 || which > 7) return 0;
    u8* m = g_buf;
    for (i32 i = 0; i < 64; ++i) m[i] = 0;
    for (i32 i = 0; i < len; ++i) m[i] = (u8)lcg(&seed);
    m[len] = 0x80;
    m[62] = (u8)((len * 8) >> 8);
    m[63] = (u8)(len * 8);
    u32 w[64];
    for (i32 i = 0; i < 16; ++i) w[i] = (u32)m[4 * i] << 24 | (u32)m[4 * i + 1] << 16 | (u32)m[4 * i + 2] << 8 | m[4 * i + 3];
    for (i32 i = 16; i < 64; ++i) {
        const u32 s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const u32 s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    u32 h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (i32 i = 0; i < 64; ++i) {
        const u32 t1 = k + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        const u32 t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
    return h[which];
}
EXPORT("base64_sum") u32 base64_sum(u32 seed, i32 n) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (n < 0 || n > 300) return 0;
    u8* in = g_buf;
    char* out = (char*)g_buf + 512;
    for (i32 i = 0; i < n; ++i) in[i] = (u8)lcg(&seed);
    i32 o = 0;
    for (i32 i = 0; i < n; i += 3) {
        const u32 v = (u32)in[i] << 16 | (i + 1 < n ? (u32)in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        out[o++] = T[v >> 18 & 63];
        out[o++] = T[v >> 12 & 63];
        out[o++] = i + 1 < n ? T[v >> 6 & 63] : '=';
        out[o++] = i + 2 < n ? T[v & 63] : '=';
    }
    u32 h = (u32)o;
    for (i32 i = 0; i < o; ++i) h = h * 131 + (u8)out[i];
    return h;
}
EXPORT("lz_count") i32 lz_count(u32 seed, i32 n) {
    // greedy LZ77 over a low-entropy buffer: number of tokens
    if (n <= 0 || n > 2048) return 0;
    for (i32 i = 0; i < n; ++i) g_buf[i] = (u8)("abcab"[lcg(&seed) % 5]);
    i32 tokens = 0, pos = 0;
    while (pos < n) {
        i32 best = 0;
        const i32 start = pos > 64 ? pos - 64 : 0;
        for (i32 s = start; s < pos; ++s) {
            i32 l = 0;
            while (pos + l < n && g_buf[s + l] == g_buf[pos + l] && l < 18) ++l;
            if (l > best) best = l;
        }
        pos += best >= 3 ? best : 1;
        ++tokens;
    }
    return tokens;
}
EXPORT("licence_check") i32 licence_check(u32 user, u32 key) {
    // a typical crackme: derive the expected key from the user id, compare
    u32 h = user ^ 0x5A5A1234u;
    for (i32 i = 0; i < 16; ++i) {
        h = (h << 7 | h >> 25) + 0x3C6EF372u;
        h ^= h >> (i & 7);
        if (h & 0x10) h *= 3;
    }
    if ((h & 0x7FFFFFFF) == (key & 0x7FFFFFFF)) return 1;
    return (key >> 31) ? -2 : (i32)(h % 1000) - 1000;
}
EXPORT("bit_transpose") u64 bit_transpose(u64 x) {
    u64 t;
    t = (x ^ (x >> 7)) & 0x00AA00AA00AA00AAull; x ^= t ^ (t << 7);
    t = (x ^ (x >> 14)) & 0x0000CCCC0000CCCCull; x ^= t ^ (t << 14);
    t = (x ^ (x >> 28)) & 0x00000000F0F0F0F0ull; x ^= t ^ (t << 28);
    return x;
}
static i32 g_memo[64];
NOINLINE static i32 ways(i32 n) {
    if (n < 0) return 0;
    if (n == 0) return 1;
    if (g_memo[n]) return g_memo[n];
    return g_memo[n] = (ways(n - 1) + ways(n - 2) + ways(n - 3)) % 1000007;
}
EXPORT("stairs") i32 stairs(i32 n) {
    if (n < 0 || n > 63) return -1;
    for (i32 i = 0; i < 64; ++i) g_memo[i] = 0;
    return ways(n);
}
union Conv { u32 u; float f; u8 b[4]; };
EXPORT("union_bytes") u32 union_bytes(float f) { union Conv c; c.f = f; return (u32)c.b[0] * 1000000u + c.b[3] + (c.u >> 23 & 0xFF) * 1000u; }
EXPORT("i64_mix") i64 i64_mix(i64 a, i64 b) { return (i64)((u64)a * (u64)b - (u64)(a ^ b) + (u64)(a >> 13) * (u64)(b | 1) + ((u64)a >> 61)); }
EXPORT("select_minmax") i64 select_minmax(i64 a, i64 b, i32 c) { return c ? (a < b ? a : b) : (a > b ? a : b); }
