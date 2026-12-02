// Wasm SIMD fixture (-msimd128): v128 loads / stores, lane ops, shuffles, splats, comparisons.
#include <wasm_simd128.h>

#define EXPORT(name) __attribute__((export_name(name)))

EXPORT("add4") void add4(float* dst, const float* a, const float* b, int n) {
    for (int i = 0; i + 4 <= n; i += 4) {
        v128_t va = wasm_v128_load(a + i);
        v128_t vb = wasm_v128_load(b + i);
        wasm_v128_store(dst + i, wasm_f32x4_add(wasm_f32x4_mul(va, vb), wasm_f32x4_splat(1.0f)));
    }
}

EXPORT("dot") int dot(const short* a, const short* b) {
    v128_t p = wasm_i32x4_dot_i16x8(wasm_v128_load(a), wasm_v128_load(b));
    return wasm_i32x4_extract_lane(p, 0) + wasm_i32x4_extract_lane(p, 1) + wasm_i32x4_extract_lane(p, 2) +
           wasm_i32x4_extract_lane(p, 3);
}

EXPORT("shuffle") void shuffle(unsigned char* dst, const unsigned char* a, const unsigned char* b) {
    v128_t va = wasm_v128_load(a), vb = wasm_v128_load(b);
    v128_t s = wasm_i8x16_shuffle(va, vb, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23);
    v128_t m = wasm_u8x16_max(s, wasm_i8x16_splat(32));
    v128_t eq = wasm_i8x16_eq(m, va);
    wasm_v128_store(dst, wasm_v128_bitselect(m, va, eq));
}

EXPORT("any_negative") int any_negative(const double* d) {
    v128_t v = wasm_v128_load(d);
    return wasm_v128_any_true(wasm_f64x2_lt(v, wasm_f64x2_const(0.0, 0.0))) + wasm_i64x2_all_true(v);
}
