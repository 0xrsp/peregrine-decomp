// Writes the truth file of sem_wasm.c (tests/vl_eval.h format): this file includes the fixture, is compiled natively
// by the same clang (tools/managed_fixtures/gen_sem_wasm.ps1) and runs every export over edge-value inputs.
#include "sem_wasm.c"
#include <stdio.h>
#include <string.h>

static const i32 I32S[] = { 0, 1, -1, 7, -7, 100, -100000, 0x12345678, (i32)0x89ABCDEF, INT32_MAX, INT32_MIN };
static const i32 SMALL[] = { 0, 1, 2, 3, 5, 8, 13, 31, 32, 33, 63, 64, -1, -33 };
static const i64 I64S[] = { 0, 1, -1, 1000, -123456789012ll, 0x123456789ABCDEFll, INT64_MAX, INT64_MIN, 0x80000000ll };
static const double F64S[] = { 0.0, -0.0, 1.0, -2.5, 3.75, 1e-300, 123456.789, -98765.4321, 1e15, 2147483647.0, -2147483648.0 };
static const float F32S[] = { 0.0f, -0.0f, 1.0f, -2.5f, 3.75f, 1e-30f, 123.456f, -9876.5f, 16777216.0f, 0.1f };

#define N(a) (int)(sizeof(a) / sizeof((a)[0]))

static void p_i(i32 v) { printf("i:%d", v); }
static void p_u(u32 v) { printf("u:%u", v); }
static void p_l(i64 v) { printf("l:%lld", (long long)v); }
static void p_L(u64 v) { printf("L:%llu", (unsigned long long)v); }
static void p_f(float v) { u32 b; memcpy(&b, &v, 4); if (v != v) b = 0x7FC00000u; printf("f:%08X", b); }
static void p_d(double v) { u64 b; memcpy(&b, &v, 8); if (v != v) b = 0x7FF8000000000000ull; printf("d:%016llX", (unsigned long long)b); }
static void begin(const char* fn) { printf("%s|", fn); }
static void sep(void) { printf(";"); }
static void res(void) { printf("|"); }
static void end(void) { printf("\n"); }

int main(void) {
    printf("# sem_wasm.c truth, written by sem_wasm_truth.c compiled natively (tools/managed_fixtures/gen_sem_wasm.ps1)\n");
    for (int i = 0; i < N(I32S); ++i)
        for (int j = 0; j < N(I32S); ++j) {
            const i32 a = I32S[i], b = I32S[j];
            begin("add_wrap"); p_i(a); sep(); p_i(b); res(); p_i(add_wrap(a, b)); end();
            begin("mix_ops"); p_i(a); sep(); p_i(b); res(); p_i(mix_ops(a, b)); end();
            begin("div_signed"); p_i(a); sep(); p_i(b); res(); p_i(div_signed(a, b)); end();
            begin("div_unsigned"); p_u((u32)a); sep(); p_u((u32)b); res(); p_u(div_unsigned((u32)a, (u32)b)); end();
            begin("compare_mix"); p_i(a); sep(); p_i(b); res(); p_i(compare_mix(a, b)); end();
            begin("abs_min_max"); p_i(a == INT32_MIN ? 5 : a); sep(); p_i(b); res(); p_i(abs_min_max(a == INT32_MIN ? 5 : a, b)); end();
            begin("sat_add_u8"); p_i(a); sep(); p_i(b); res(); p_i(sat_add_u8(a, b)); end();
            begin("mul_hi_u32"); p_u((u32)a); sep(); p_u((u32)b); res(); p_u(mul_hi_u32((u32)a, (u32)b)); end();
            begin("gcd"); p_u((u32)a); sep(); p_u((u32)b); res(); p_u(gcd((u32)a, (u32)b)); end();
        }
    for (int i = 0; i < N(I32S); ++i) {
        const i32 a = I32S[i];
        for (int j = 0; j < N(SMALL); ++j) {
            begin("shifts"); p_i(a); sep(); p_i(SMALL[j]); res(); p_i(shifts(a, SMALL[j])); end();
            begin("rotl32"); p_u((u32)a); sep(); p_i(SMALL[j]); res(); p_u(rotl32((u32)a, SMALL[j])); end();
        }
        begin("bit_counts"); p_u((u32)a); res(); p_i(bit_counts((u32)a)); end();
        begin("narrow"); p_i(a); res(); p_i(narrow(a)); end();
        begin("widen"); p_i(a); res(); p_l(widen(a)); end();
        begin("is_pow2"); p_u((u32)a); res(); p_i(is_pow2((u32)a)); end();
        begin("next_pow2"); p_u((u32)a); res(); p_u(next_pow2((u32)a)); end();
        begin("reverse_bits"); p_u((u32)a); res(); p_u(reverse_bits((u32)a)); end();
        begin("magic_div"); p_i(a); res(); p_i(magic_div(a)); end();
        begin("collatz"); p_u((u32)a); res(); p_i(collatz((u32)a)); end();
        begin("isqrt"); p_u((u32)a); res(); p_u(isqrt((u32)a)); end();
        begin("do_while"); p_i(a); res(); p_i(do_while(a)); end();
        begin("ternary_chain"); p_i(a); res(); p_i(ternary_chain(a)); end();
        begin("switch_sparse"); p_i(a); res(); p_i(switch_sparse(a)); end();
        begin("switch_fall"); p_i(a); res(); p_i(switch_fall(a)); end();
        begin("licence_check"); p_u((u32)a); sep(); p_u(0x1234u); res(); p_i(licence_check((u32)a, 0x1234u)); end();
        begin("union_bytes"); p_f((float)a); res(); p_u(union_bytes((float)a)); end();
    }
    for (int x = -3; x <= 12; ++x) {
        begin("switch_dense"); p_i(x); res(); p_i(switch_dense(x)); end();
        begin("switch_fall"); p_i(x); res(); p_i(switch_fall(x)); end();
        begin("switch_loop"); p_i(x * 3); res(); p_i(switch_loop(x * 3)); end();
        begin("nested_loops"); p_i(x * 5); res(); p_i(nested_loops(x * 5)); end();
        begin("factorial"); p_i(x * 2); res(); p_L(factorial(x * 2)); end();
        begin("fold_ops"); p_i(x); res(); p_i(fold_ops(x)); end();
        begin("stairs"); p_i(x * 5); res(); p_i(stairs(x * 5)); end();
        begin("atoi_parse"); p_i(x); res(); p_i(atoi_parse(x)); end();
        begin("fnv_name"); p_i(x); res(); p_u(fnv_name(x)); end();
        begin("binary_search"); p_u((u32)x * 4u); res(); p_i(binary_search((u32)x * 4u)); end();
        for (int op = 0; op < 4; ++op) { begin("dispatch"); p_i(op + x); sep(); p_i(x * 1000 - 7); sep(); p_i(-x - 3); res(); p_i(dispatch(op + x, x * 1000 - 7, -x - 3)); end(); }
        for (int y = 0; y < 3; ++y) { begin("short_circuit"); p_i(x - 3); sep(); p_i(y - 1); sep(); p_i(x * y - 7); res(); p_i(short_circuit(x - 3, y - 1, x * y - 7)); end(); }
    }
    for (int c = 0; c < 128; c += 3) { begin("classify_char"); p_i(c); res(); p_i(classify_char(c)); end(); }
    for (int i = 0; i < N(SMALL); ++i) { begin("collatz"); p_u((u32)SMALL[i] * 7u + 1u); res(); p_i(collatz((u32)SMALL[i] * 7u + 1u)); end(); }
    for (int n = 0; n <= 40; n += 5) { begin("fib_both"); p_i(n); res(); p_l(fib_both(n)); end(); }
    for (int m = 0; m <= 3; ++m) for (int n = 0; n <= 3; ++n) { begin("ackermann"); p_i(m); sep(); p_i(n); res(); p_i(ackermann(m, n)); end(); }
    begin("ackermann"); p_i(9); sep(); p_i(1); res(); p_i(ackermann(9, 1)); end();
    for (int i = 0; i < N(I32S); ++i)
        for (int j = 0; j < 6; ++j) {
            const u32 e = (u32)SMALL[j] * 3u;
            begin("powmod"); p_u((u32)I32S[i]); sep(); p_u(e); sep(); p_u(1000003u); res(); p_u(powmod((u32)I32S[i], e, 1000003u)); end();
            begin("mulmod"); p_u((u32)I32S[i]); sep(); p_u(e + 0xFFFF0000u); sep(); p_u(97u + e); res(); p_u(mulmod((u32)I32S[i], e + 0xFFFF0000u, 97u + e)); end();
        }
    for (int i = 0; i < N(I64S); ++i) {
        const i64 a = I64S[i];
        for (int j = 0; j < N(I64S); ++j) {
            const i64 b = I64S[j];
            begin("div64"); p_l(a); sep(); p_l(b); res(); p_l(div64(a, b)); end();
            begin("udiv64"); p_L((u64)a); sep(); p_L((u64)b); res(); p_L(udiv64((u64)a, (u64)b)); end();
            begin("compare64"); p_l(a); sep(); p_l(b); res(); p_i(compare64(a, b)); end();
            begin("i64_mix"); p_l(a); sep(); p_l(b); res(); p_l(i64_mix(a, b)); end();
            begin("select_minmax"); p_l(a); sep(); p_l(b); sep(); p_i(j & 1); res(); p_l(select_minmax(a, b, j & 1)); end();
        }
        for (int j = 0; j < N(SMALL); ++j) {
            begin("shifts64"); p_l(a); sep(); p_i(SMALL[j]); res(); p_l(shifts64(a, SMALL[j])); end();
            begin("rotr64"); p_L((u64)a); sep(); p_i(SMALL[j]); res(); p_L(rotr64((u64)a, SMALL[j])); end();
        }
        begin("bit_counts64"); p_L((u64)a); res(); p_i(bit_counts64((u64)a)); end();
        begin("magic_div64"); p_l(a); res(); p_l(magic_div64(a)); end();
        begin("bit_transpose"); p_L((u64)a); res(); p_L(bit_transpose((u64)a)); end();
    }
    for (int i = 0; i < N(F64S); ++i) {
        const double a = F64S[i];
        for (int j = 0; j < N(F64S); ++j) {
            const double b = F64S[j];
            begin("f64_ops"); p_d(a); sep(); p_d(b); res(); p_d(f64_ops(a, b)); end();
            begin("f_compare"); p_d(a); sep(); p_d(b); res(); p_i(f_compare(a, b)); end();
            begin("f64_copysign"); p_d(a); sep(); p_d(b); res(); p_d(f64_copysign(a, b)); end();
        }
        begin("f64_sqrt"); p_d(a); res(); p_d(f64_sqrt(a)); end();
        begin("poly"); p_d(a); res(); p_d(poly(a)); end();
        begin("newton_sqrt"); p_d(a); res(); p_d(newton_sqrt(a)); end();
        begin("double_bits"); p_d(a); res(); p_L(double_bits(a)); end();
        if (a > -2147483648.0 && a < 2147483647.0) {
            begin("float_to_int"); p_d(a); sep(); p_f((float)(a / 1000)); res(); p_i(float_to_int(a, (float)(a / 1000))); end();
        }
        if (a > -1e18 && a < 1e18) { begin("float_to_i64"); p_d(a); res(); p_l(float_to_i64(a)); end(); }
        begin("mixed_types"); p_i((i32)i * 37 - 100); sep(); p_f((float)a); sep(); p_l(I64S[i % N(I64S)]); sep(); p_d(a); res();
        p_d(mixed_types((i32)i * 37 - 100, (float)a, I64S[i % N(I64S)], a)); end();
    }
    {
        const double nan = __builtin_nan("");
        begin("f_compare"); p_d(nan); sep(); p_d(1.0); res(); p_i(f_compare(nan, 1.0)); end();
        begin("f_compare"); p_d(1.0); sep(); p_d(nan); res(); p_i(f_compare(1.0, nan)); end();
        begin("f32_compare"); p_f((float)nan); sep(); p_f(1.0f); res(); p_i(f32_compare((float)nan, 1.0f)); end();
    }
    for (int i = 0; i < N(F32S); ++i) {
        for (int j = 0; j < N(F32S); ++j) {
            begin("f32_ops"); p_f(F32S[i]); sep(); p_f(F32S[j]); res(); p_f(f32_ops(F32S[i], F32S[j])); end();
            begin("f32_compare"); p_f(F32S[i]); sep(); p_f(F32S[j]); res(); p_i(f32_compare(F32S[i], F32S[j])); end();
        }
        begin("f32_round"); p_f(F32S[i]); res(); p_f(f32_round(F32S[i])); end();
        begin("float_bits"); p_f(F32S[i]); res(); p_u(float_bits(F32S[i])); end();
        begin("union_bytes"); p_f(F32S[i]); res(); p_u(union_bytes(F32S[i])); end();
    }
    for (int i = 0; i < 6; ++i) {
        const i32 a = I32S[i * 2 % N(I32S)];
        begin("int_to_float"); p_i(a); sep(); p_u((u32)a * 3u); sep(); p_l(I64S[i] / 4); sep(); p_L((u64)I64S[i + 2]); res();
        p_d(int_to_float(a, (u32)a * 3u, I64S[i] / 4, (u64)I64S[i + 2])); end();
    }
    static const u32 SEEDS[] = { 0, 1, 12345, 0xDEADBEEFu };
    static const i32 LENS[] = { 0, 1, 2, 7, 33, 100, 511 };
    for (int s = 0; s < N(SEEDS); ++s)
        for (int l = 0; l < N(LENS); ++l) {
            const u32 sd = SEEDS[s];
            const i32 n = LENS[l];
            begin("sort_checksum"); p_u(sd); sep(); p_i(n); res(); p_u(sort_checksum(sd, n)); end();
            begin("quicksort"); p_u(sd); sep(); p_i(n); res(); p_u(quicksort(sd, n)); end();
            begin("crc32_len"); p_u(sd); sep(); p_i(n); res(); p_u(crc32_len(sd, n)); end();
            begin("adler32"); p_u(sd); sep(); p_i(n); res(); p_u(adler32(sd, n)); end();
            begin("rc4"); p_u(sd); sep(); p_i(n); res(); p_u(rc4(sd, n)); end();
            begin("base64_sum"); p_u(sd); sep(); p_i(n); res(); p_u(base64_sum(sd, n)); end();
            begin("lz_count"); p_u(sd); sep(); p_i(n * 3); res(); p_i(lz_count(sd, n * 3)); end();
            begin("closest_pair"); p_u(sd); sep(); p_i(n % 64); res(); p_l(closest_pair(sd, n % 64)); end();
            begin("bigint_add"); p_u(sd); sep(); p_u(sd * 7u + 1u); sep(); p_i(n % 65); res(); p_u(bigint_add(sd, sd * 7u + 1u, n % 65)); end();
            begin("xtea"); p_u(sd); sep(); p_u((u32)n); sep(); p_i(n % 65); res(); p_u(xtea(sd, (u32)n, n % 65)); end();
            begin("sha256_word"); p_u(sd); sep(); p_i(n % 56); sep(); p_i(l); res(); p_u(sha256_word(sd, n % 56, l)); end();
        }
    for (int n = 0; n <= 4000; n += 500) { begin("sieve"); p_i(n); res(); p_i(sieve(n)); end(); }
    for (int i = -1; i <= 6; ++i) {
        begin("list_reverse"); p_i(i * 17); res(); p_i(list_reverse(i * 17)); end();
        begin("matmul"); p_i(i + 2); sep(); p_i(i * 3 - 4); res(); p_i(matmul(i + 2, i * 3 - 4)); end();
        for (int j = -1; j <= 6; ++j) {
            begin("compare_names"); p_i(i); sep(); p_i(j); res(); p_i(compare_names(i, j)); end();
            begin("levenshtein"); p_i(i); sep(); p_i(j); res(); p_i(levenshtein(i, j)); end();
        }
    }
    begin("strlen_names"); res(); p_i(strlen_names()); end();
    for (int i = 0; i < N(I32S); ++i) { begin("itoa_sum"); p_i(I32S[i]); res(); p_i(itoa_sum(I32S[i])); end(); }
    return 0;
}
