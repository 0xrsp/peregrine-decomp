package com.peregrine.apk;

/** Dalvik payload pseudo-instructions: packed-switch, sparse-switch, fill-array-data; wide values; monitors. */
public final class Payloads {
    private static final Object LOCK = new Object();
    static long wide = 0x1122334455667788L;
    static double dbl = -2.5e-300;

    private Payloads() {}

    public static int packed(int x) {
        switch (x) {
            case 1: return 100;
            case 2: return 200;
            case 3: return 300;
            case 4: return 400;
            case 5: return 500;
            default: return 0;
        }
    }

    public static int sparse(int x) {
        switch (x) {
            case -5: return 1;
            case 10: return 2;
            case 70000: return 3;
            case 1 << 30: return 4;
            default: return 5;
        }
    }

    public static int[] table() {
        return new int[] { 3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9 };
    }

    public static long[] longs() {
        return new long[] { 1L, -1L, 0x7FFFFFFFFFFFFFFFL };
    }

    public static char[] chars() {
        return new char[] { 'd', 'e', 'x' };
    }

    public static String strings(int n) {
        String[] names = { "zero", "one", "two" };
        StringBuilder sb = new StringBuilder();
        synchronized (LOCK) {
            for (int i = 0; i < n && i < names.length; i++) sb.append(names[i]).append('/');
        }
        try {
            sb.append(Integer.parseInt("12x"));
        } catch (NumberFormatException e) {
            sb.append(e.getMessage());
        } finally {
            sb.append(wide).append(dbl);
        }
        return sb.toString();
    }

    public static Object many(int a, long b, double c, Object d, String e, int f, long g) {
        return String.valueOf(a) + b + c + d + e + f + g;     // invoke-*/range with 10 registers
    }

    public static Object callMany() {
        return many(1, 2L, 3.0, null, "e", 6, 7L);
    }
}
