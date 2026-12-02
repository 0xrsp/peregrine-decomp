;; Tail calls (return_call / return_call_indirect) and multi-value (several results, blocks with parameters and
;; results through a type index), extended constant expressions in globals.
(module $tail_mv
  (type $pair (func (param i32 i32) (result i32 i32)))
  (type $un (func (param i32) (result i32)))
  (table 2 funcref)
  (elem (i32.const 0) $even $odd)
  (global $ext i32 (i32.add (i32.const 1024) (i32.mul (i32.const 4) (i32.const 16))))
  (func $even (type $un)
    local.get 0 i32.eqz if (result i32) i32.const 1 else local.get 0 i32.const 1 i32.sub return_call $odd end)
  (func $odd (type $un)
    local.get 0 i32.eqz if (result i32) i32.const 0 else local.get 0 i32.const 1 i32.sub i32.const 0 return_call_indirect (type $un) end)
  (func $swap (type $pair) local.get 1 local.get 0)
  (func $divmod (param $a i32) (param $b i32) (result i32 i32 i64)
    local.get $a local.get $b i32.div_u
    local.get $a local.get $b i32.rem_u
    i64.const 7)
  (func $use (result i32)
    i32.const 3 i32.const 4
    block (type $pair)
      call $swap
    end
    i32.add
    i32.const 10 i32.const 3 call $divmod drop i32.add
    i32.add
    i32.const 1 i32.const 2
    loop (param i32 i32) (result i32)
      i32.add
    end
    i32.add)
)
