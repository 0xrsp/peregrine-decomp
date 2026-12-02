package com.peregrine.sem;

/** Arrays of every element type, multi-dimensional and jagged arrays, initialisers, bounds / null / size faults. */
public final class ArrayOps {
    private ArrayOps() {}

    static final int[] PRIMES = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29};
    static final long[] BIG = {1L, -1L, Long.MAX_VALUE, Long.MIN_VALUE, 0x123456789ABCDEFL};
    static final String[] WORDS = {"zero", "one", "two", "three"};

    public static int initialisers(int i) {
        int[] t = {3, 1, 4, 1, 5, 9, 2, 6};
        short[] s = {-1, 300, -32768, 32767};
        char[] c = {'p', 'e', 'r', 'e'};
        byte[] b = {-128, 0, 127, 64};
        int k = i & 3;
        return t[i & 7] * 1000 + s[k] + c[k] * 3 + b[k] + PRIMES[i % PRIMES.length];
    }

    public static long staticLongs(int i) {
        return BIG[i % BIG.length] ^ BIG[(i + 1) % BIG.length];
    }

    public static String staticWords(int i) {
        return WORDS[i];
    }

    public static int byteArr(byte[] b) {
        int h = 7;
        for (byte x : b) h = h * 31 + x;
        return h;
    }

    public static byte[] xorBytes(byte[] a, int k) {
        byte[] r = new byte[a.length];
        for (int i = 0; i < a.length; i++) r[i] = (byte) (a[i] ^ k ^ i);
        return r;
    }

    public static int shortArr(int n) {
        short[] s = new short[n];
        for (int i = 0; i < n; i++) s[i] = (short) (i * 5000);
        int sum = 0;
        for (short v : s) sum += v;
        return sum;
    }

    public static String charArr(String s) {
        char[] c = s.toCharArray();
        for (int i = 0, j = c.length - 1; i < j; i++, j--) {
            char t = c[i];
            c[i] = c[j];
            c[j] = t;
        }
        c[0]++;
        return new String(c);
    }

    public static long[] prefixSums(long[] a) {
        long[] r = new long[a.length];
        long s = 0;
        for (int i = 0; i < a.length; i++) {
            s += a[i];
            r[i] = s;
        }
        return r;
    }

    public static int[] intArrOps(int[] a) {
        int[] r = a.clone();
        for (int i = 1; i < r.length; i++) r[i] += r[i - 1] * 2;
        r[0] = r.length;
        return r;
    }

    public static float floatArr(int n) {
        float[] f = new float[n];
        for (int i = 0; i < n; i++) f[i] = i / 3.0f;
        float s = 0;
        for (int i = n - 1; i >= 0; i--) s = s * 0.5f + f[i];
        return s;
    }

    public static double doubleArr(int n) {
        double[] d = new double[n + 1];
        d[0] = 1;
        for (int i = 1; i <= n; i++) d[i] = d[i - 1] * 1.5 - i;
        return d[n];
    }

    public static int booleanArr(int n) {
        boolean[] comp = new boolean[n + 1];
        int count = 0;
        for (int i = 2; i <= n; i++) {
            if (comp[i]) continue;
            count++;
            for (int j = i * 2; j <= n; j += i) comp[j] = true;
        }
        return count;
    }

    public static int multiDim(int n) {
        int[][] g = new int[n][n + 1];
        for (int i = 0; i < n; i++)
            for (int j = 0; j <= n; j++) g[i][j] = i * j - j;
        int s = 0;
        for (int[] row : g) s += row[row.length - 1] + row.length;
        return s + g.length * 1000;
    }

    public static int multiDim3(int a) {
        long[][][] cube = new long[2][3][4];
        for (int i = 0; i < 2; i++)
            for (int j = 0; j < 3; j++)
                for (int k = 0; k < 4; k++) cube[i][j][k] = (long) a * i + j * 10 + k;
        long s = 0;
        for (long[][] plane : cube)
            for (long[] row : plane) s += row[a & 3];
        return (int) s;
    }

    public static int jagged(int n) {
        int[][] tri = new int[n][];
        for (int i = 0; i < n; i++) {
            tri[i] = new int[i + 1];
            tri[i][0] = tri[i][i] = 1;
            for (int j = 1; j < i; j++) tri[i][j] = tri[i - 1][j - 1] + tri[i - 1][j];
        }
        return n == 0 ? 0 : tri[n - 1][n / 2];
    }

    public static int grid2d(int a) {
        int[][] grid = {{1, 2, 3}, {4, 5, 6}, {7, 8, a}};
        int v = grid[0][0];
        int[] row = grid[2];
        return v + row[2] * 10 + grid[1].length;
    }

    public static int arrIndex(int[] a, int i) {
        return a[i];
    }

    public static int arrLen(int[] a) {
        return a.length;
    }

    public static int negSize(int n) {
        int[] a = new int[n];
        return a.length;
    }

    public static int objArr(int n) {
        Object[] o = new Object[3];
        o[0] = "s";
        o[1] = Integer.valueOf(n);
        o[2] = new int[]{n, n};
        int r = 0;
        for (Object x : o) {
            if (x instanceof String) r += 1;
            else if (x instanceof Integer) r += (Integer) x;
            else if (x instanceof int[]) r += ((int[]) x).length * 100;
        }
        return r;
    }

    public static int storeCheck(int k) {
        Object[] a = new String[2];
        a[0] = "ok";
        if (k > 0) a[1] = Integer.valueOf(k);
        return a.length;
    }

    public static int arrayCopy(int[] a, int from, int to, int len) {
        int[] b = new int[a.length + 2];
        System.arraycopy(a, from, b, to, len);
        int h = 0;
        for (int x : b) h = h * 7 + x;
        return h;
    }

    public static int charCounts(String s) {
        int[] counts = new int[26];
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch >= 'a' && ch <= 'z') counts[ch - 'a']++;
        }
        int best = 0;
        for (int i = 1; i < 26; i++) if (counts[i] > counts[best]) best = i;
        return best * 100 + counts[best];
    }
}
