package com.peregrine.sem;

/** Every compare form (int / long / float / double incl. NaN), ternaries, short-circuit logic, boolean results. */
public final class Cmp {
    private Cmp() {}

    public static int cmpI(int a, int b) {
        int r = 0;
        if (a < b) r |= 1;
        if (a <= b) r |= 2;
        if (a > b) r |= 4;
        if (a >= b) r |= 8;
        if (a == b) r |= 16;
        if (a != b) r |= 32;
        return r;
    }

    public static int cmpZero(int a) {
        int r = 0;
        if (a < 0) r |= 1;
        if (a <= 0) r |= 2;
        if (a > 0) r |= 4;
        if (a >= 0) r |= 8;
        if (a == 0) r |= 16;
        if (a != 0) r |= 32;
        return r;
    }

    public static int cmpL(long a, long b) {
        int r = 0;
        if (a < b) r |= 1;
        if (a <= b) r |= 2;
        if (a > b) r |= 4;
        if (a >= b) r |= 8;
        if (a == b) r |= 16;
        if (a != b) r |= 32;
        return r;
    }

    public static int cmpF(float a, float b) {
        int r = 0;
        if (a < b) r |= 1;
        if (a <= b) r |= 2;
        if (a > b) r |= 4;
        if (a >= b) r |= 8;
        if (a == b) r |= 16;
        if (a != b) r |= 32;
        if (!(a < b)) r |= 64;
        if (!(a >= b)) r |= 128;
        return r;
    }

    public static int cmpD(double a, double b) {
        int r = 0;
        if (a < b) r |= 1;
        if (a <= b) r |= 2;
        if (a > b) r |= 4;
        if (a >= b) r |= 8;
        if (a == b) r |= 16;
        if (a != b) r |= 32;
        if (!(a > b)) r |= 64;
        if (!(a <= b)) r |= 128;
        return r;
    }

    public static boolean ltD(double a, double b) {
        return a < b;
    }

    public static boolean geF(float a, float b) {
        return a >= b;
    }

    public static int compareBoxed(long a, long b, double c, double d) {
        return Long.compare(a, b) * 100 + Double.compare(c, d) * 10 + Float.compare((float) c, (float) d);
    }

    public static int ternary(int a, int b) {
        return a > b ? a - b : (a == b ? 0 : b * 2);
    }

    public static long ternaryL(long a, int b) {
        long x = b < 0 ? a : -a;
        return x > 100 ? x / 3 : (x < -100 ? x * 3 : x + b);
    }

    public static int shortCircuit(int a, int b) {
        return (a > 0 && b > 0) || (a < 0 && b < 0) ? 1 : (a == 0 || b == 0 ? 2 : 3);
    }

    public static int sideEffects(int a) {
        int c = 0;
        if ((a > 0 && ++c > 0) || ++c > 5) c += 10;
        if (a < 10 || (c *= 3) > 0) c += 100;
        boolean z = (a & 1) != 0 & (c++ > 0);
        boolean y = a > 5 | (c-- < 0);
        return c * 4 + (z ? 2 : 0) + (y ? 1 : 0);
    }

    public static boolean inRange(int a, int lo, int hi) {
        return a >= lo && a <= hi;
    }

    public static boolean xorBool(int a, int b) {
        boolean p = a > 0;
        boolean q = b > 0;
        return p ^ q || (!p && !q && a == b);
    }

    public static int nullCheck(String s) {
        return s == null ? -1 : s.length();
    }

    public static int nanFlow(double d) {
        if (d != d) return 1;
        if (d > 0) return 2;
        if (d < 0) return 3;
        return 1 / d > 0 ? 4 : 5;
    }

    public static int minMaxChain(int a, int b, int c) {
        int m = a < b ? (a < c ? a : c) : (b < c ? b : c);
        int x = a > b ? (a > c ? a : c) : (b > c ? b : c);
        return x - m;
    }

    public static int condAssign(int a) {
        int r;
        if (a > 100) r = 1;
        else if (a > 10) r = 2;
        else if (a > 0) r = 3;
        else if (a == 0) r = 4;
        else r = 5;
        return r;
    }
}
