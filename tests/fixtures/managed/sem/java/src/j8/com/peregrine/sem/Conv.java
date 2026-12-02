package com.peregrine.sem;

/** Every primitive conversion: narrowing, NaN / infinity / out-of-range float to integer, rounding to float. */
public final class Conv {
    private Conv() {}

    public static int narrowInt(int a) {
        byte b = (byte) a;
        short s = (short) a;
        char c = (char) a;
        return b * 3 + s * 5 + c;
    }

    public static int narrowParts(int a) {
        return ((byte) a) * 1000000 + ((char) (a >> 8)) * 7 - ((short) (a >>> 4));
    }

    public static int l2i(long a) {
        return (int) a + (int) (a >> 32) * 3;
    }

    public static long i2l(int a) {
        long x = a;
        long y = a & 0xFFFFFFFFL;
        return x * 3 + y;
    }

    public static int f2i(float f) {
        return (int) f;
    }

    public static long f2l(float f) {
        return (long) f;
    }

    public static int d2i(double d) {
        return (int) d;
    }

    public static long d2l(double d) {
        return (long) d;
    }

    public static float d2f(double d) {
        return (float) d;
    }

    public static double f2d(float f) {
        return f;
    }

    public static float i2f(int a) {
        return a;
    }

    public static double i2d(int a) {
        return a * 0.5;
    }

    public static float l2f(long a) {
        return (float) a;
    }

    public static double l2d(long a) {
        return (double) a;
    }

    public static int floatToShort(float f) {
        short s = (short) f;
        byte b = (byte) f;
        char c = (char) f;
        return s * 1000 + b + c;
    }

    public static long doubleToChar(double d) {
        return (char) d + ((byte) d) * 100000L;
    }

    public static long mixedPromote(int a, long b, float c, double d) {
        return (long) (a + b * c / d);
    }

    public static int byteSum(byte[] b) {
        int signed = 0, unsigned = 0;
        for (int i = 0; i < b.length; i++) {
            signed += b[i];
            unsigned += b[i] & 0xFF;
        }
        return signed * 100000 + unsigned;
    }

    public static int charArith(int a) {
        char c = (char) ('A' + a);
        c += 2;
        c++;
        return c;
    }

    public static int shortArith(int a) {
        short s = (short) a;
        s += 30000;
        s *= 3;
        s >>= 1;
        return s;
    }

    public static int byteArith(int a) {
        byte b = (byte) a;
        b += 100;
        b <<= 1;
        b >>>= 1;
        return b;
    }

    public static int floatBits(float f) {
        return Float.floatToIntBits(f) ^ (Float.isNaN(f) ? 1 : 0);
    }

    public static long doubleBits(double d) {
        return Double.doubleToLongBits(d) + (Double.isInfinite(d) ? 7 : 0);
    }

    public static float bitsToFloat(int a) {
        return Float.intBitsToFloat(a);
    }

    public static double bitsToDouble(long a) {
        return Double.longBitsToDouble(a);
    }

    public static boolean intToBool(int a) {
        boolean z = a != 0;
        boolean y = (a & 1) == 1;
        return z ^ y;
    }
}
