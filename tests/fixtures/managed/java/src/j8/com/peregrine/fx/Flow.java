package com.peregrine.fx;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.List;

/** try / catch / finally, try-with-resources, synchronized, arrays, every primitive conversion, wide iinc. */
@Flow.Info(name = "flow", level = 3, tags = { "a", "b" }, kind = ElementType.TYPE, type = String.class,
           nested = @Flow.Tag("n"))
public class Flow {
    @Retention(RetentionPolicy.RUNTIME)
    @Target({ ElementType.TYPE, ElementType.METHOD, ElementType.FIELD })
    public @interface Info {
        String name();
        int level() default 1;
        String[] tags() default {};
        ElementType kind() default ElementType.FIELD;
        Class<?> type() default Object.class;
        Tag nested() default @Tag("default");
        long big() default 1L << 40;
        double ratio() default 0.25;
        char ch() default 'z';
        boolean flag() default true;
        byte b() default 1;
        short s() default 2;
        float f() default 1.5f;
    }

    @Retention(RetentionPolicy.CLASS)
    public @interface Tag {
        String value();
    }

    @Deprecated
    @Info(name = "field")
    public static volatile int sharedCounter;
    private transient Object lock = new Object();

    public static int tryFinally(int x) {
        int r = 0;
        try {
            if (x > 0) return x * 2;            // finally block duplicated on every exit path
            r = 100 / x;
        } catch (ArithmeticException | IllegalStateException e) {
            r = -1;
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("wrapped", e);
        } finally {
            sharedCounter++;
        }
        return r;
    }

    public static int resources(byte[] data) throws IOException {
        try (InputStream a = new ByteArrayInputStream(data); InputStream b = new ByteArrayInputStream(data)) {
            return a.read() + b.read();
        }
    }

    public static synchronized void sync(List<String> out) {
        synchronized (out) {
            out.add("synced");
        }
    }

    public void instanceSync() {
        synchronized (lock) {
            sharedCounter += 1000;
        }
    }

    public static long primitives(int i, long l, float f, double d, byte b, short s, char c) {
        long r = i + l;
        r -= (long) (f * d);
        r *= b;
        r /= (s == 0 ? 1 : s);
        r %= 1000003;
        r ^= c;
        r <<= 3;
        r >>= 1;
        r >>>= 1;
        int ii = (int) r;
        ii = ii & 0xFFFF | 0x10000;
        float ff = ii;
        double dd = ff;
        dd = -dd;
        byte bb = (byte) ii;
        short ss = (short) ii;
        char cc = (char) ii;
        long ll = (long) dd;
        ll = -ll;
        int cmp = Double.compare(dd, 1.0) + (f < 1.0f ? 1 : 0) + (d > 2.0 ? 1 : 0) + (l > 0 ? 1 : 0);
        ii += 1000;                         // wide iinc
        ii -= 70000;                        // iinc does not fit: iadd
        return ll + bb + ss + cc + cmp + ii;
    }

    public static int[][] arrays(int n) {
        int[][] grid = new int[n][n + 1];   // multianewarray
        Object[] objs = new Object[n];
        long[] longs = { 1L, 2L, 3L };
        boolean[] flags = new boolean[2];
        grid[0][1] = objs.length + longs.length + (flags[1] ? 1 : 0);
        Object o = grid;
        if (o instanceof int[][]) grid = (int[][]) o;
        outer:
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < n; j++) {
                if (i * j > 10) break outer;
                if (j > i) continue outer;
                grid[i][j] = i ^ j;
            }
        }
        return grid;
    }

    public static void thrower(int code) throws IOException, InterruptedException {
        if (code == 1) throw new IOException("io");
        if (code == 2) throw new InterruptedException();
    }
}
