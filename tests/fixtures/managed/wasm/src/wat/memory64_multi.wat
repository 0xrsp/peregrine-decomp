;; memory64 (i64 addresses, 64-bit memory.size / grow / copy) and multi-memory (memory index immediates).
(module $mem64
  (memory $m64 i64 1 16)
  (memory $m32 1)
  (data (memory $m64) (i64.const 8) "mem64 data")
  (data (memory $m32) (i32.const 0) "second memory")
  (func $m64ops (param $p i64) (result i64)
    local.get $p i64.load $m64 offset=8
    local.get $p i32.load8_u $m64 drop
    i32.const 4 i32.load $m32 drop
    local.get $p local.get $p i64.store $m64
    i32.const 0 i32.const 7 i32.store8 $m32 offset=3
    memory.size $m64 drop
    i64.const 1 memory.grow $m64 drop
    memory.size $m32 drop
    local.get $p i64.const 0 i64.const 16 memory.copy $m64 $m64
    i32.const 0 i64.const 0 i32.const 4 memory.copy $m32 $m64
    local.get $p i32.const 0 i64.const 4 memory.fill $m64)
)
