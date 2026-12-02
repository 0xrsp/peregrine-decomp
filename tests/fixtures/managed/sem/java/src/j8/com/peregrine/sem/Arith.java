package com.peregrine.sem;

/** Integer / long / float / double arithmetic, bitwise ops, shifts (counts past the width, negative), overflow. */
public final class Arith {
    private Arith() {}

    public static int addSubMul(int a, int b) {
        return a * 31 + b - (a ^ b) * 7;
    }

    public static int divRem(int a, int b) {
        return a / b * 1000 + a % b;
    }

    public static long divRemL(long a, long b) {
        return a / b * 1000L + a % b;
    }

    public static int divConst(int a) {
        return a / 7 + a % 7 * 100 + a / -4 * 10000 + a % -4;
    }

    public static long divConstL(long a) {
        return a / 1000000007L + (a % 10L) * 3L + a / -2L;
    }

    public static int shifts(int a, int n) {
        return (a << n) ^ (a >> n) ^ (a >>> n);
    }

    public static long shiftsL(long a, int n) {
        return (a << n) ^ ((a >> n) + (a >>> n));
    }

    public static int shiftConst(int a) {
        return (a << 33) + (a >> 35) + (a >>> -1) + (a << 31);
    }

    public static long shiftConstL(long a) {
        return (a << 65) ^ (a >>> 70) ^ (a >> -3) ^ (a << 63);
    }

    public static int bitwise(int a, int b) {
        return ((a & b) | (~a ^ b)) + ((a | 0x0F0F) & ~b) - (a ^ -1);
    }

    public static long bitwiseL(long a, long b) {
        return ((a & b) | (~a ^ b)) + ((a | 0xFF00FF00FF00L) & ~b) - (a ^ 0x8000000000000000L);
    }

    public static int negNot(int a) {
        return -a + ~a * 3 - (-(-a));
    }

    public static long negNotL(long a) {
        return -a ^ ~a + (a >>> 1);
    }

    public static int overflow(int a, int b) {
        int s = a + b;
        int p = a * b;
        int d = a - b;
        return s ^ p ^ (d * 0x01000193);
    }

    public static long overflowL(long a, long b) {
        long p = a * b;
        return p + (a + Long.MAX_VALUE) - (b - Long.MIN_VALUE);
    }

    public static int compound(int a) {
        int x = a;
        x++;
        x += 5;
        x -= 3;
        x *= 2;
        x /= 3;
        x %= 1000;
        x <<= 2;
        x >>= 1;
        x >>>= 1;
        x &= 0xFF0F;
        x |= 3;
        x ^= 0x55;
        x--;
        return x;
    }

    public static int iincWide(int n) {
        int s = 0;
        for (int i = 0; i < n; i += 200) {
            s += i;
            s -= 1000;
        }
        int big = 0;
        for (int i = 0; i < 300; i += 150) big += 40000;
        return s + big;
    }

    public static int preDecPostInc(int a) {
        int x = a;
        int y = x++ + ++x;
        int z = x-- - --x;
        return y * 100 + z + x;
    }

    public static float floatOps(float a, float b) {
        return a * b + a / b - a % b;
    }

    public static double doubleOps(double a, double b) {
        return a * b - a / b + a % b - (-a);
    }

    public static double remD(double a, double b) {
        return a % b;
    }

    public static float remF(float a, float b) {
        return a % b;
    }

    public static int mathCalls(int a, int b) {
        return Math.abs(a) + Math.max(a, b) * 3 + Math.min(a, b);
    }

    public static long mathCallsL(long a, long b) {
        return Math.abs(a) - Math.max(a, b) + Math.min(a, b) * 2;
    }

    public static double mathD(double a, double b) {
        return Math.max(a, b) * 2.0 + Math.min(a, b) - Math.abs(a);
    }

    public static int floorDivMod(int a, int b) {
        return Math.floorDiv(a, b) * 1000 + Math.floorMod(a, b);
    }

    public static int mixedWidth(int a, long b) {
        long w = a * b;
        int narrow = a * (int) b;
        return (int) (w >>> 16) ^ narrow;
    }

    public static int intrinsics(int a) {
        return Integer.bitCount(a) + Integer.numberOfLeadingZeros(a) * 100 + Integer.numberOfTrailingZeros(a) * 10000
            + (Integer.rotateLeft(a, 7) ^ Integer.reverse(a) ^ Integer.reverseBytes(a));
    }

    public static long intrinsicsL(long a) {
        return Long.bitCount(a) + Long.numberOfLeadingZeros(a) * 100 + (Long.rotateRight(a, 13) ^ Long.reverseBytes(a));
    }

    public static int unsignedOps(int a, int b) {
        int r = Integer.compareUnsigned(a, b) * 7;
        if (b != 0) r += Integer.divideUnsigned(a, b) ^ Integer.remainderUnsigned(a, b);
        return r;
    }
}
