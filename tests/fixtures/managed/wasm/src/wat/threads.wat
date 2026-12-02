;; Threads / atomics (0xFE prefix) on a shared memory: notify, wait32 / wait64, fence, atomic loads / stores of every
;; width, read-modify-write ops, cmpxchg.
(module $threads
  (memory $m 1 2 shared)
  (func $atomics (param $p i32) (result i64)
    local.get $p i32.const 1 memory.atomic.notify drop
    local.get $p i32.const 0 i64.const -1 memory.atomic.wait32 drop
    local.get $p i64.const 0 i64.const 1000 memory.atomic.wait64 offset=8 drop
    atomic.fence
    local.get $p i32.atomic.load drop
    local.get $p i64.atomic.load drop
    local.get $p i32.atomic.load8_u drop
    local.get $p i32.atomic.load16_u drop
    local.get $p i64.atomic.load8_u drop
    local.get $p i64.atomic.load16_u drop
    local.get $p i64.atomic.load32_u offset=4 drop
    local.get $p i32.const 1 i32.atomic.store
    local.get $p i64.const 1 i64.atomic.store
    local.get $p i32.const 1 i32.atomic.store8
    local.get $p i32.const 1 i32.atomic.store16
    local.get $p i64.const 1 i64.atomic.store8
    local.get $p i64.const 1 i64.atomic.store16
    local.get $p i64.const 1 i64.atomic.store32
    local.get $p i32.const 2 i32.atomic.rmw.add drop
    local.get $p i64.const 2 i64.atomic.rmw.sub drop
    local.get $p i32.const 2 i32.atomic.rmw8.and_u drop
    local.get $p i32.const 2 i32.atomic.rmw16.or_u drop
    local.get $p i64.const 2 i64.atomic.rmw8.xor_u drop
    local.get $p i64.const 2 i64.atomic.rmw16.xchg_u drop
    local.get $p i64.const 2 i64.atomic.rmw32.add_u drop
    local.get $p i32.const 2 i32.atomic.rmw.xchg drop
    local.get $p i32.const 0 i32.const 1 i32.atomic.rmw.cmpxchg drop
    local.get $p i32.const 0 i32.const 1 i32.atomic.rmw8.cmpxchg_u drop
    local.get $p i64.const 0 i64.const 1 i64.atomic.rmw32.cmpxchg_u drop
    local.get $p i64.const 0 i64.const 1 i64.atomic.rmw.cmpxchg)
)
