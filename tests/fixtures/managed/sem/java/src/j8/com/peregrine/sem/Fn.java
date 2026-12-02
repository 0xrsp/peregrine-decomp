package com.peregrine.sem;

import java.util.function.Function;
import java.util.function.IntBinaryOperator;
import java.util.function.IntUnaryOperator;
import java.util.function.Supplier;

/** Lambdas (capturing, non-capturing, method references), functional interfaces, varargs. */
public final class Fn {
    private Fn() {}

    interface Tri {
        int call(int a, int b, int c);
    }

    static int sumAll(int... xs) {
        int s = 0;
        for (int x : xs) s += x;
        return s * 10 + xs.length;
    }

    static String fmt(String head, Object... rest) {
        StringBuilder sb = new StringBuilder(head);
        for (Object o : rest) sb.append('[').append(o).append(']');
        return sb.toString();
    }

    static int twice(IntUnaryOperator f, int x) {
        return f.applyAsInt(f.applyAsInt(x));
    }

    public static int lambdas(int a, int b) {
        IntBinaryOperator add = (x, y) -> x + y;
        IntBinaryOperator mulA = (x, y) -> x * y * a;
        IntBinaryOperator sum = Integer::sum;
        IntBinaryOperator max = Math::max;
        return add.applyAsInt(a, b) * 1000 + mulA.applyAsInt(b, 2) + sum.applyAsInt(a, -b) * 7 + max.applyAsInt(a, b);
    }

    public static int capture(int a) {
        int[] box = {a};
        Runnable r = () -> box[0] = box[0] * 3 + 1;
        r.run();
        r.run();
        IntUnaryOperator inc = x -> x + box[0];
        return twice(inc, a);
    }

    public static int boxedFunc(int a) {
        Function<Integer, Integer> f = x -> x * 2;
        Function<Integer, Integer> g = x -> x - 3;
        Supplier<String> s = () -> "len" + a;
        return f.andThen(g).apply(a) * 100 + g.compose(f).apply(a + 1) + s.get().length();
    }

    public static int customFunctional(int a, int b) {
        Tri t = (x, y, z) -> x * 100 + y * 10 + z;
        Tri u = Fn::triImpl;
        return t.call(a, b, a + b) - u.call(b, a, 3);
    }

    static int triImpl(int x, int y, int z) {
        return x * y - z;
    }

    public static int varargs(int a, int b) {
        return sumAll() + sumAll(a) * 3 + sumAll(a, b, a + b) + sumAll(new int[]{b, b});
    }

    public static String varargsObj(int a) {
        return fmt("h", a, "s", (long) a * 3) + fmt("e");
    }

    public static int recursiveLambda(int n) {
        IntUnaryOperator[] fact = new IntUnaryOperator[1];
        fact[0] = x -> x <= 1 ? 1 : x * fact[0].applyAsInt(x - 1);
        return fact[0].applyAsInt(n);
    }

    public static int instanceMethodRef(String s) {
        Function<String, Integer> len = String::length;
        Function<Integer, String> str = String::valueOf;
        return len.apply(s) * 100 + str.apply(s.length() * 11).length();
    }
}
