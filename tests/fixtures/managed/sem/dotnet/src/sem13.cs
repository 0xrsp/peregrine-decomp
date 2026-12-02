// Semantic fixture, C# 13 (SDK Roslyn, net10.0): what modern Roslyn emits that C# 5 can't express. Switch expressions
// and patterns (relational, list, property, type), length-based string switch dispatch, tuples, local functions,
// ReadOnlySpan over RVA data and u8 literals, stackalloc spans, exception filters, interpolated string handlers,
// ranges, generic math (constrained static calls), collection expressions, nint, records, throw expressions.
// Cases: cases_sem13.txt (tools/managed_fixtures/gen_sem_dotnet.ps1).
#nullable enable
using System;
using System.Collections.Generic;
using System.Numerics;

namespace Peregrine.Sem13;

public readonly record struct P(int X, int Y);

public sealed class Acc(int start)
{
    int _v = start;
    public int Add(int d) => _v += d;
    public int Value => _v;
}

public static class Modern
{
    public static int SwitchExpr(int x) => x switch
    {
        < 0 => -1,
        0 => 0,
        >= 1 and <= 9 => 1,
        10 or 20 or 30 => 2,
        > 1000 => 4,
        _ => 3,
    };

    public static int SwitchLong(long x) => x switch
    {
        long.MinValue => 1,
        < -5000000000 => 2,
        >= 0 and < 3 => 3,
        5000000000 => 4,
        _ when (x & 1) == 0 => 5,
        _ => 6,
    };

    public static string TypePattern(int k)
    {
        object? o = k switch { 0 => "str", 1 => 42, 2 => 4.5, 3 => new int[] { 1, 2, 3 }, 4 => null, 5 => "ab", _ => 7L };
        return o switch
        {
            string s when s.Length > 2 => "S" + s,
            string s => "s" + s.Length,
            int i => "I" + i,
            double => "D",
            int[] { Length: 3 } a => "A" + a[1],
            null => "null",
            _ => "?",
        };
    }

    public static int ListPattern(int[]? a) => a switch
    {
        null => -1,
        [] => 0,
        [var x] => x,
        [1, .., var last] => 100 + last,
        [_, _, ..] => -a.Length,
    };

    public static int StrSwitch(string? s) => s switch
    {
        "a" => 1,
        "bb" => 2,
        "ccc" => 3,
        "dddd" => 4,
        "eeeee" => 5,
        "ffffff" => 6,
        "ggggggg" => 7,
        "hello" => 8,
        "world" => 9,
        "hellp" => 10,
        null => -1,
        _ => 0,
    };

    public static int Tuples(int a, int b)
    {
        var (q, r) = (a / b, a % b);
        (a, b) = (b, a);
        return q * 1000 + r * 10 + a - b;
    }

    public static int LocalFunc(int n)
    {
        static int Fact(int k) => k <= 1 ? 1 : k * Fact(k - 1);
        int acc = 0;
        void Add(int v) => acc += v;
        for (int i = 0; i < n; i++) Add(Fact(i));
        return acc;
    }

    static ReadOnlySpan<byte> Tbl => [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3];
    static ReadOnlySpan<int> Wide => [100000, -2, 3, int.MinValue, 5, 6, 7, int.MaxValue];

    public static int SpanRva(int i) => Tbl[i & 15] * 3 + Tbl.Length + Wide[i & 7];

    public static int U8Lit(int i)
    {
        ReadOnlySpan<byte> s = "peregrine"u8;
        return i < s.Length ? s[i] : -1;
    }

    public static int StackSpan(int n)
    {
        Span<int> s = stackalloc int[8];
        for (int i = 0; i < s.Length; i++) s[i] = i * n;
        int t = 0;
        foreach (int v in s) t = t * 3 + v;
        return t;
    }

    public static int SpanIndex(int[] a, int i)
    {
        Span<int> s = a;
        s[i] += 5;
        return s[i] + a[i];
    }

    public static int Filter(int a)
    {
        try
        {
            if (a < 0) throw new ArgumentException("neg");
            if (a > 1000) throw new ArgumentException("big");
            return 100 / a;
        }
        catch (ArgumentException e) when (e.Message == "neg") { return -1; }
        catch (DivideByZeroException) when (a == 0) { return -2; }
    }

    public static int FilterOrder(int a)
    {
        int log = 0;
        try
        {
            try { throw new InvalidOperationException(); }
            catch (Exception) when ((log = log * 10 + 1) > 0 && a > 5) { log = log * 10 + 2; }
            finally { log = log * 10 + 3; }
        }
        catch (InvalidOperationException) { log = log * 10 + 4; }
        return log;
    }

    public static string Interp(int a, string s) => $"{s}={a},{a * 2:X}|{(a > 0 ? "pos" : "neg"),5}";

    public static string Range(string s) => s.Length > 2 ? s[1..^1] : s[..];

    public static int NullCoalesce(string? s)
    {
        s ??= "def";
        return s.Length * 100 + (s.IndexOf('e') is var i and >= 0 ? i : 99);
    }

    public static int Pick(int a) => a > 0 ? a * 2 : throw new ArgumentOutOfRangeException(nameof(a));

    static T Sum<T>(T[] xs) where T : INumber<T>
    {
        T s = T.Zero;
        foreach (T x in xs) s += x;
        return s;
    }

    public static int GenSum(int[] a) => Sum(a);
    public static long GenSumL(long[] a) => Sum(a);

    public static long Native(int a, int b)
    {
        nint x = a, y = b;
        nuint u = (nuint)b;
        return (long)(x * y + (x >> 1)) + (long)(u >> 3);
    }

    public static int Records(int a, int b)
    {
        var p = new P(a, b);
        var q = p with { Y = a };
        return (p == q ? 1 : 0) + (p.Equals(new P(a, b)) ? 2 : 0) + q.X * 10 + q.Y * 100;
    }

    public static int PrimaryCtor(int s, int n)
    {
        var acc = new Acc(s);
        for (int i = 0; i < n; i++) acc.Add(i);
        return acc.Value;
    }

    public static int Collection(int n)
    {
        int[] a = [1, 2, n, .. new[] { 4, 5 }];
        List<int> l = [.. a, 7];
        int s = 0;
        foreach (int v in l) s = s * 10 + v;
        return s;
    }

    public static int InitArrayLong(int i)
    {
        long[] t = [1L << 40, 3, 5, -7, 11, 13, 17, 19];
        return (int)(t[i] >> 3);
    }

    public static int Lambdas(int x)
    {
        var f = static (int a) => a * 3;
        Func<int, int> g = a => a + x;
        return f(g(x));
    }

    public static int IsPatterns(int a, int b)
    {
        int r = 0;
        if (a is > 0 and < 10) r |= 1;
        if (b is not 0) r |= 2;
        if ((a, b) is (1, _) or (_, 1)) r |= 4;
        if (a is 3 or 5 or 7 && b is >= 100) r |= 8;
        return r;
    }

    public static uint CheckedU(uint a, uint b) => checked(a * b + 1);
    public static int UnsignedShift(int a, int s) => a >>> s;

    public static int Utf8Len(string s) => System.Text.Encoding.UTF8.GetByteCount(s);
}
