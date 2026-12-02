;; Legacy exception handling (try / catch / catch_all / delegate / rethrow / throw) and a tag section.
(module $eh_legacy
  (import "env" "may_throw" (func $may_throw))
  (tag $e0)
  (tag $e1 (param i32))
  (func $legacy (param $x i32) (result i32)
    try (result i32)
      call $may_throw
      local.get $x i32.eqz
      if
        local.get $x throw $e1
      end
      i32.const 0
    catch $e1
      i32.const 1 i32.add
    catch_all
      i32.const -1
    end
    try $outer
      try
        call $may_throw
      delegate $outer
    catch $e0
      rethrow $outer
    end)
)
