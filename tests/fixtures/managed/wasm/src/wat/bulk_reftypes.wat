;; Bulk memory (passive / declarative segments, datacount section, memory.init / copy / fill, data.drop, table.init /
;; copy, elem.drop) and reference types (funcref / externref, ref.null / is_null / func, table.get / set / size / grow /
;; fill, several tables, typed select).
(module $bulk_ref
  (type $v (func))
  (import "env" "host_table" (table $ext 1 externref))
  (memory $mem 1)
  (table $funcs 4 funcref)
  (table $refs 2 10 externref)
  (data $passive "passive data segment")
  (data $active (i32.const 64) "active")
  (elem $pelem func $f1 $f2)
  (elem $delem declare func $f3)
  (elem $exprs funcref (ref.func $f1) (ref.null func))
  (elem (table $funcs) (i32.const 0) func $f1)
  (func $f1)
  (func $f2)
  (func $f3)
  (func $bulk (param $dst i32) (param $n i32)
    local.get $dst i32.const 0 local.get $n memory.init $passive
    data.drop $passive
    local.get $dst i32.const 64 local.get $n memory.copy
    local.get $dst i32.const 0xAA local.get $n memory.fill
    i32.const 1 i32.const 0 i32.const 2 table.init $funcs $pelem
    elem.drop $pelem
    i32.const 2 i32.const 0 i32.const 1 table.copy $funcs $funcs)
  (func $refs (param $e externref) (result i32)
    (local $f funcref)
    ref.func $f3 local.set $f
    local.get $f ref.is_null drop
    ref.null extern ref.is_null drop
    i32.const 0 local.get $e table.set $refs
    i32.const 1 table.get $refs drop
    local.get $e i32.const 3 table.grow $refs drop
    i32.const 0 local.get $e i32.const 2 table.fill $refs
    i32.const 0 table.get $ext drop
    local.get $e ref.null extern i32.const 1 select (result externref) drop
    table.size $funcs)
)
