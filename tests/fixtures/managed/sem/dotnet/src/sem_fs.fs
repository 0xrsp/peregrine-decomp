// Semantic fixture, F# (SDK fsc): curried module functions compile to static methods of Peregrine.SemFs; tail calls
// (`tail.` prefix or loops), match compiled to switch / branch trees, masked shifts, checked operators, F# loops.
// Cases: cases_sem_fs.txt (tools/managed_fixtures/gen_sem_dotnet.ps1).
namespace Peregrine

module SemFs =
    let fsAdd (a: int) (b: int) = a + b

    let rec fsGcd (a: int) (b: int) = if b = 0 then a else fsGcd b (a % b)

    let rec fsSumTo (n: int64) (acc: int64) = if n <= 0L then acc else fsSumTo (n - 1L) (acc + n)

    let fsClassify (x: int) =
        match x with
        | 0 -> 10
        | 1 | 2 -> 20
        | 3 -> 30
        | 4 -> 40
        | 6 -> 60
        | n when n < 0 -> -1
        | n when n % 2 = 0 -> 2
        | _ -> 3

    let fsLoops (n: int) =
        let mutable s = 0
        for i in 0 .. n - 1 do
            for j in i .. -1 .. 0 do
                s <- s + i * j
        s

    let fsCollatz (n: int) =
        let mutable x = int64 n
        let mutable c = 0
        while x > 1L do
            x <- if x % 2L = 0L then x / 2L else 3L * x + 1L
            c <- c + 1
        c

    let fsArray (n: int) =
        let a = Array.zeroCreate<int> n
        for i in 0 .. n - 1 do
            a.[i] <- i * i - 3
        let mutable s = 0
        for v in a do
            s <- s * 3 + v
        s

    let fsCheckedMul (a: int) (b: int) = Checked.(*) a b

    let fsUnsigned (a: uint32) (b: uint32) = (a / b) + (a % b) + (a >>> 3)

    let fsShifts (a: int) (s: int) = (a <<< s) ^^^ (a >>> s) ^^^ int ((uint32 a) >>> s)

    let fsToInt (d: float) = int d
    let fsToInt64 (d: float) = int64 d
    let fsToByte (x: int) = int (byte x) + int (sbyte x) * 1000

    let fsCharCode (s: string) (i: int) = int s.[i]

    let fsTryDiv (a: int) (b: int) =
        try
            a / b
        with
        | :? System.DivideByZeroException -> -1

    let fsTryFinally (a: int) =
        let r = [| 0 |]
        try
            try
                if a > 3 then failwith "boom"
                r.[0] <- a
            finally
                r.[0] <- r.[0] + 100
        with
        | Failure msg -> r.[0] <- r.[0] + msg.Length
        r.[0]

    let fsMatchStr (s: string) =
        match s with
        | "one" -> 1
        | "two" -> 2
        | "three" -> 3
        | null -> -1
        | _ -> 0

    let fsTuple (a: int) (b: int) =
        let (x, y) = (b, a)
        x * 100 + y

    let fsFloat (a: float) (b: float) = if a < b then 1 elif a > b then 2 elif a = b then 3 else 4

    let fsFib (n: int) =
        let rec go i (a: int64) (b: int64) = if i = 0 then a else go (i - 1) b (a + b)
        go n 0L 1L

    let fsBytes (a: byte[]) =
        let mutable h = 17u
        for b in a do
            h <- h * 31u + uint32 b
        h
