;; Exception handling with exnref (try_table with catch / catch_ref / catch_all / catch_all_ref, throw_ref).
(module $eh_exnref
  (import "env" "may_throw" (func $may_throw))
  (tag $e1 (param i32))
  (func $modern (result i32)
    (block $h1 (result i32)
      (block $h2 (result i32 exnref)
        (block $h3
          (block $h4 (result exnref)
            (try_table (catch $e1 $h1) (catch_ref $e1 $h2) (catch_all $h3) (catch_all_ref $h4)
              (call $may_throw)
              (throw $e1 (i32.const 5)))
            (return (i32.const 0)))
          throw_ref)
        (return (i32.const 2)))
      throw_ref
      unreachable))
)
