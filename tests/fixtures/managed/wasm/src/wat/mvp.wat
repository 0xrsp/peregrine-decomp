;; MVP + sign-extension + saturating conversions + mutable-global import / export: every numeric opcode, every
;; memory access width, all control instructions. Assembled with wat2wasm --enable-all --debug-names.
(module $mvp
  (type $binop (func (param i32 i32) (result i32)))
  (import "env" "log" (func $log (param i32 i32)))
  (import "env" "base" (global $base i32))
  (import "env" "mut_counter" (global $mut_counter (mut i32)))
  (import "env" "mem" (memory $imem 1 4))
  (table $t 4 8 funcref)
  (global $g_i32 (mut i32) (i32.const -1))
  (global $g_i64 (mut i64) (i64.const 0x7fffffffffffffff))
  (global $g_f32 f32 (f32.const 3.5))
  (global $g_f64 f64 (f64.const -0x1.8p+1))
  (global $g_from_import i32 (global.get $base))
  (export "add" (func $add))
  (export "g_i32" (global $g_i32))
  (export "table" (table $t))
  (export "mem" (memory $imem))
  (elem (i32.const 0) $add $sub)
  (elem (global.get $base) func $add)
  (data (i32.const 16) "hello\00wasm\ff\fe")
  (data (global.get $base) "at base")
  (start $init)

  (func $init (global.set $g_i32 (i32.const 7)))
  (func $add (type $binop) (i32.add (local.get 0) (local.get 1)))
  (func $sub (type $binop) (i32.sub (local.get 0) (local.get 1)))

  (func $i32_ops (param $a i32) (param $b i32) (result i32)
    (local $acc i32)
    local.get $a i32.eqz local.set $acc
    local.get $a local.get $b i32.eq drop
    local.get $a local.get $b i32.ne drop
    local.get $a local.get $b i32.lt_s drop
    local.get $a local.get $b i32.lt_u drop
    local.get $a local.get $b i32.gt_s drop
    local.get $a local.get $b i32.gt_u drop
    local.get $a local.get $b i32.le_s drop
    local.get $a local.get $b i32.le_u drop
    local.get $a local.get $b i32.ge_s drop
    local.get $a local.get $b i32.ge_u drop
    local.get $a i32.clz drop
    local.get $a i32.ctz drop
    local.get $a i32.popcnt drop
    local.get $a local.get $b i32.add drop
    local.get $a local.get $b i32.sub drop
    local.get $a local.get $b i32.mul drop
    local.get $a local.get $b i32.div_s drop
    local.get $a local.get $b i32.div_u drop
    local.get $a local.get $b i32.rem_s drop
    local.get $a local.get $b i32.rem_u drop
    local.get $a local.get $b i32.and drop
    local.get $a local.get $b i32.or drop
    local.get $a local.get $b i32.xor drop
    local.get $a local.get $b i32.shl drop
    local.get $a local.get $b i32.shr_s drop
    local.get $a local.get $b i32.shr_u drop
    local.get $a local.get $b i32.rotl drop
    local.get $a local.get $b i32.rotr drop
    local.get $a i32.extend8_s drop
    local.get $a i32.extend16_s drop
    i32.const 0x7fffffff i32.const -2147483648 i32.const 0 i32.const 63 i32.const 64 i32.const 8192
    drop drop drop drop drop drop
    local.get $acc)

  (func $i64_ops (param $a i64) (param $b i64) (result i64)
    local.get $a i64.eqz drop
    local.get $a local.get $b i64.eq drop
    local.get $a local.get $b i64.ne drop
    local.get $a local.get $b i64.lt_s drop
    local.get $a local.get $b i64.lt_u drop
    local.get $a local.get $b i64.gt_s drop
    local.get $a local.get $b i64.gt_u drop
    local.get $a local.get $b i64.le_s drop
    local.get $a local.get $b i64.le_u drop
    local.get $a local.get $b i64.ge_s drop
    local.get $a local.get $b i64.ge_u drop
    local.get $a i64.clz drop
    local.get $a i64.ctz drop
    local.get $a i64.popcnt drop
    local.get $a local.get $b i64.add drop
    local.get $a local.get $b i64.sub drop
    local.get $a local.get $b i64.mul drop
    local.get $a local.get $b i64.div_s drop
    local.get $a local.get $b i64.div_u drop
    local.get $a local.get $b i64.rem_s drop
    local.get $a local.get $b i64.rem_u drop
    local.get $a local.get $b i64.and drop
    local.get $a local.get $b i64.or drop
    local.get $a local.get $b i64.xor drop
    local.get $a local.get $b i64.shl drop
    local.get $a local.get $b i64.shr_s drop
    local.get $a local.get $b i64.shr_u drop
    local.get $a local.get $b i64.rotl drop
    local.get $a local.get $b i64.rotr drop
    local.get $a i64.extend8_s drop
    local.get $a i64.extend16_s drop
    local.get $a i64.extend32_s drop
    i64.const -9223372036854775808 i64.const 0x123456789abcdef0 drop drop
    local.get $a)

  (func $float_ops (param $x f32) (param $y f32) (param $p f64) (param $q f64) (result f64)
    local.get $x local.get $y f32.eq drop
    local.get $x local.get $y f32.ne drop
    local.get $x local.get $y f32.lt drop
    local.get $x local.get $y f32.gt drop
    local.get $x local.get $y f32.le drop
    local.get $x local.get $y f32.ge drop
    local.get $p local.get $q f64.eq drop
    local.get $p local.get $q f64.ne drop
    local.get $p local.get $q f64.lt drop
    local.get $p local.get $q f64.gt drop
    local.get $p local.get $q f64.le drop
    local.get $p local.get $q f64.ge drop
    local.get $x f32.abs drop
    local.get $x f32.neg drop
    local.get $x f32.ceil drop
    local.get $x f32.floor drop
    local.get $x f32.trunc drop
    local.get $x f32.nearest drop
    local.get $x f32.sqrt drop
    local.get $x local.get $y f32.add drop
    local.get $x local.get $y f32.sub drop
    local.get $x local.get $y f32.mul drop
    local.get $x local.get $y f32.div drop
    local.get $x local.get $y f32.min drop
    local.get $x local.get $y f32.max drop
    local.get $x local.get $y f32.copysign drop
    local.get $p f64.abs drop
    local.get $p f64.neg drop
    local.get $p f64.ceil drop
    local.get $p f64.floor drop
    local.get $p f64.trunc drop
    local.get $p f64.nearest drop
    local.get $p f64.sqrt drop
    local.get $p local.get $q f64.add drop
    local.get $p local.get $q f64.sub drop
    local.get $p local.get $q f64.mul drop
    local.get $p local.get $q f64.div drop
    local.get $p local.get $q f64.min drop
    local.get $p local.get $q f64.max drop
    local.get $p local.get $q f64.copysign drop
    f32.const nan f32.const -inf f32.const 0x1.fffffep+127 f64.const nan:0x4 f64.const inf f64.const -0.0
    drop drop drop drop drop drop
    local.get $p)

  (func $conversions (param $i i32) (param $l i64) (param $f f32) (param $d f64)
    local.get $l i32.wrap_i64 drop
    local.get $f i32.trunc_f32_s drop
    local.get $f i32.trunc_f32_u drop
    local.get $d i32.trunc_f64_s drop
    local.get $d i32.trunc_f64_u drop
    local.get $i i64.extend_i32_s drop
    local.get $i i64.extend_i32_u drop
    local.get $f i64.trunc_f32_s drop
    local.get $f i64.trunc_f32_u drop
    local.get $d i64.trunc_f64_s drop
    local.get $d i64.trunc_f64_u drop
    local.get $i f32.convert_i32_s drop
    local.get $i f32.convert_i32_u drop
    local.get $l f32.convert_i64_s drop
    local.get $l f32.convert_i64_u drop
    local.get $d f32.demote_f64 drop
    local.get $i f64.convert_i32_s drop
    local.get $i f64.convert_i32_u drop
    local.get $l f64.convert_i64_s drop
    local.get $l f64.convert_i64_u drop
    local.get $f f64.promote_f32 drop
    local.get $f i32.reinterpret_f32 drop
    local.get $d i64.reinterpret_f64 drop
    local.get $i f32.reinterpret_i32 drop
    local.get $l f64.reinterpret_i64 drop
    local.get $f i32.trunc_sat_f32_s drop
    local.get $f i32.trunc_sat_f32_u drop
    local.get $d i32.trunc_sat_f64_s drop
    local.get $d i32.trunc_sat_f64_u drop
    local.get $f i64.trunc_sat_f32_s drop
    local.get $f i64.trunc_sat_f32_u drop
    local.get $d i64.trunc_sat_f64_s drop
    local.get $d i64.trunc_sat_f64_u drop)

  (func $memory_ops (param $p i32) (result i32)
    local.get $p i32.load drop
    local.get $p i64.load offset=8 drop
    local.get $p f32.load align=2 drop
    local.get $p f64.load offset=16 align=4 drop
    local.get $p i32.load8_s drop
    local.get $p i32.load8_u drop
    local.get $p i32.load16_s drop
    local.get $p i32.load16_u offset=1 align=1 drop
    local.get $p i64.load8_s drop
    local.get $p i64.load8_u drop
    local.get $p i64.load16_s drop
    local.get $p i64.load16_u drop
    local.get $p i64.load32_s drop
    local.get $p i64.load32_u offset=0x10000 drop
    local.get $p i32.const 1 i32.store
    local.get $p i64.const 2 i64.store offset=8
    local.get $p f32.const 3 f32.store
    local.get $p f64.const 4 f64.store align=8
    local.get $p i32.const 5 i32.store8
    local.get $p i32.const 6 i32.store16
    local.get $p i64.const 7 i64.store8
    local.get $p i64.const 8 i64.store16
    local.get $p i64.const 9 i64.store32
    memory.size drop
    i32.const 1 memory.grow)

  (func $control (param $n i32) (result i32)
    (local $i i32) (local $r i32)
    block $exit
      loop $top
        local.get $i local.get $n i32.ge_s br_if $exit
        block $b3 block $b2 block $b1 block $b0
          local.get $i i32.const 4 i32.rem_u
          br_table $b0 $b1 $b2 $b3 $exit
        end $b0
          local.get $r i32.const 1 i32.add local.set $r br $b3
        end $b1
          local.get $r i32.const 2 i32.add local.set $r br $b3
        end $b2
          nop
        end $b3
        local.get $i i32.const 1 i32.add local.set $i
        br $top
      end
    end
    local.get $r i32.const 100 i32.gt_s
    if (result i32)
      local.get $r i32.const 2 local.get $n select
    else
      local.get $n i32.eqz if unreachable end
      i32.const 1 i32.const 2 i32.const 0
      i32.const 0 call_indirect $t (type $binop)
      drop
    end
    return)

  (func $call_log (param $p i32) (param $len i32)
    (call $log (local.get $p) (local.get $len))
    (global.set $mut_counter (i32.add (global.get $mut_counter) (i32.const 1)))
    (global.set $g_i64 (i64.const 0))
    (drop (local.tee $p (local.get $len))))
)
