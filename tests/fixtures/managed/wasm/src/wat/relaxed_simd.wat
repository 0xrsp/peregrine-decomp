;; Relaxed SIMD (0xFD 0x100 .. 0x113).
(module $relaxed
  (func $relaxed (param $a v128) (param $b v128) (param $c v128) (result v128)
    local.get $a local.get $b i8x16.relaxed_swizzle drop
    local.get $a i32x4.relaxed_trunc_f32x4_s drop
    local.get $a i32x4.relaxed_trunc_f64x2_u_zero drop
    local.get $a local.get $b local.get $c f32x4.relaxed_madd drop
    local.get $a local.get $b local.get $c f64x2.relaxed_nmadd drop
    local.get $a local.get $b local.get $c i8x16.relaxed_laneselect drop
    local.get $a local.get $b f32x4.relaxed_min drop
    local.get $a local.get $b f64x2.relaxed_max drop
    local.get $a local.get $b i16x8.relaxed_q15mulr_s drop
    local.get $a local.get $b i16x8.relaxed_dot_i8x16_i7x16_s drop
    local.get $a local.get $b local.get $c i32x4.relaxed_dot_i8x16_i7x16_add_s)
)
