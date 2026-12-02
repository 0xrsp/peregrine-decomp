;; SIMD (0xFD prefix): constants, loads / stores incl. lane and zero variants, splats, lane access, shuffles, integer /
;; float arithmetic, comparisons, conversions, bit ops. Relaxed SIMD in relaxed_simd.wat.
(module $simd
  (memory 1)
  (func $loads (param $p i32) (result v128)
    local.get $p v128.load drop
    local.get $p v128.load8x8_s drop
    local.get $p v128.load8x8_u drop
    local.get $p v128.load16x4_s drop
    local.get $p v128.load16x4_u drop
    local.get $p v128.load32x2_s drop
    local.get $p v128.load32x2_u drop
    local.get $p v128.load8_splat drop
    local.get $p v128.load16_splat drop
    local.get $p v128.load32_splat drop
    local.get $p v128.load64_splat drop
    local.get $p v128.load32_zero drop
    local.get $p v128.load64_zero drop
    local.get $p v128.const i32x4 1 2 3 4 v128.load8_lane 15 drop
    local.get $p v128.const i64x2 1 2 v128.load16_lane 7 drop
    local.get $p v128.const f32x4 1.5 -2 nan inf v128.load32_lane offset=4 3 drop
    local.get $p v128.const f64x2 0.25 -0.5 v128.load64_lane 1 drop
    local.get $p v128.const i8x16 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 v128.store8_lane 3
    local.get $p v128.const i16x8 0 1 2 3 4 5 6 7 v128.store16_lane 1
    local.get $p v128.const i32x4 0 0 0 0 v128.store32_lane 0
    local.get $p v128.const i32x4 0 0 0 0 v128.store64_lane 1
    local.get $p v128.const i32x4 -1 -1 -1 -1 v128.store offset=16
    local.get $p v128.load align=8)

  (func $lanes (param $v v128) (result i32)
    local.get $v i8x16.extract_lane_s 0 drop
    local.get $v i8x16.extract_lane_u 15 drop
    local.get $v i16x8.extract_lane_s 1 drop
    local.get $v i16x8.extract_lane_u 7 drop
    local.get $v i32x4.extract_lane 3 drop
    local.get $v i64x2.extract_lane 1 drop
    local.get $v f32x4.extract_lane 2 drop
    local.get $v f64x2.extract_lane 0 drop
    local.get $v i32.const 9 i8x16.replace_lane 4 drop
    local.get $v i32.const 9 i16x8.replace_lane 2 drop
    local.get $v i32.const 9 i32x4.replace_lane 1 drop
    local.get $v i64.const 9 i64x2.replace_lane 0 drop
    local.get $v f32.const 9 f32x4.replace_lane 3 drop
    local.get $v f64.const 9 f64x2.replace_lane 1 drop
    i32.const 1 i8x16.splat drop
    i32.const 1 i16x8.splat drop
    i32.const 1 i32x4.splat drop
    i64.const 1 i64x2.splat drop
    f32.const 1 f32x4.splat drop
    f64.const 1 f64x2.splat drop
    local.get $v local.get $v i8x16.shuffle 0 17 2 19 4 21 6 23 8 25 10 27 12 29 14 31 drop
    local.get $v local.get $v i8x16.swizzle drop
    local.get $v v128.any_true drop
    local.get $v i8x16.all_true drop
    local.get $v i16x8.all_true drop
    local.get $v i32x4.all_true drop
    local.get $v i64x2.all_true drop
    local.get $v i8x16.bitmask drop
    local.get $v i16x8.bitmask drop
    local.get $v i32x4.bitmask drop
    local.get $v i64x2.bitmask)

  (func $arith (param $a v128) (param $b v128) (result v128)
    local.get $a local.get $b i8x16.eq drop
    local.get $a local.get $b i8x16.ne drop
    local.get $a local.get $b i8x16.lt_s drop
    local.get $a local.get $b i8x16.ge_u drop
    local.get $a local.get $b i16x8.gt_s drop
    local.get $a local.get $b i16x8.le_u drop
    local.get $a local.get $b i32x4.lt_u drop
    local.get $a local.get $b i32x4.ge_s drop
    local.get $a local.get $b i64x2.eq drop
    local.get $a local.get $b i64x2.lt_s drop
    local.get $a local.get $b f32x4.eq drop
    local.get $a local.get $b f32x4.le drop
    local.get $a local.get $b f64x2.ne drop
    local.get $a local.get $b f64x2.gt drop
    local.get $a v128.not drop
    local.get $a local.get $b v128.and drop
    local.get $a local.get $b v128.andnot drop
    local.get $a local.get $b v128.or drop
    local.get $a local.get $b v128.xor drop
    local.get $a local.get $b local.get $a v128.bitselect drop
    local.get $a i8x16.abs drop
    local.get $a i8x16.neg drop
    local.get $a i8x16.popcnt drop
    local.get $a local.get $b i8x16.narrow_i16x8_s drop
    local.get $a local.get $b i8x16.narrow_i16x8_u drop
    local.get $a i32.const 3 i8x16.shl drop
    local.get $a i32.const 3 i8x16.shr_s drop
    local.get $a i32.const 3 i8x16.shr_u drop
    local.get $a local.get $b i8x16.add drop
    local.get $a local.get $b i8x16.add_sat_s drop
    local.get $a local.get $b i8x16.add_sat_u drop
    local.get $a local.get $b i8x16.sub drop
    local.get $a local.get $b i8x16.sub_sat_s drop
    local.get $a local.get $b i8x16.sub_sat_u drop
    local.get $a local.get $b i8x16.min_s drop
    local.get $a local.get $b i8x16.max_u drop
    local.get $a local.get $b i8x16.avgr_u drop
    local.get $a i16x8.extadd_pairwise_i8x16_s drop
    local.get $a i32x4.extadd_pairwise_i16x8_u drop
    local.get $a local.get $b i16x8.q15mulr_sat_s drop
    local.get $a i16x8.extend_low_i8x16_s drop
    local.get $a i16x8.extend_high_i8x16_u drop
    local.get $a local.get $b i16x8.mul drop
    local.get $a local.get $b i16x8.extmul_low_i8x16_s drop
    local.get $a local.get $b i32x4.extmul_high_i16x8_u drop
    local.get $a local.get $b i32x4.dot_i16x8_s drop
    local.get $a local.get $b i32x4.mul drop
    local.get $a local.get $b i64x2.mul drop
    local.get $a i64x2.abs drop
    local.get $a i64x2.neg drop
    local.get $a i64x2.extend_low_i32x4_s drop
    local.get $a i32.const 1 i64x2.shr_s drop
    local.get $a f32x4.ceil drop
    local.get $a f32x4.floor drop
    local.get $a f32x4.trunc drop
    local.get $a f32x4.nearest drop
    local.get $a f32x4.sqrt drop
    local.get $a local.get $b f32x4.add drop
    local.get $a local.get $b f32x4.div drop
    local.get $a local.get $b f32x4.min drop
    local.get $a local.get $b f32x4.pmax drop
    local.get $a local.get $b f64x2.mul drop
    local.get $a local.get $b f64x2.pmin drop
    local.get $a f64x2.abs drop
    local.get $a i32x4.trunc_sat_f32x4_s drop
    local.get $a i32x4.trunc_sat_f64x2_u_zero drop
    local.get $a f32x4.convert_i32x4_u drop
    local.get $a f64x2.convert_low_i32x4_s drop
    local.get $a f32x4.demote_f64x2_zero drop
    local.get $a f64x2.promote_low_f32x4)
)
