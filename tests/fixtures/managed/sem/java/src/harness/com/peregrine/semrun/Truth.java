package com.peregrine.semrun;

import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Writes the truth file of the semantic fixtures (tests/vl_eval.h): runs every case below through reflection on the
 * running JVM and prints `function|args|result` lines. Classes missing from the classpath (newer language levels) are
 * skipped, so one case list serves every javac variant. Fails when a public static function of a present class has no
 * case or a name is overloaded.
 *
 *   java -cp sem.jar com.peregrine.semrun.Truth out.txt
 */
public final class Truth {
    private static final String PKG = "com.peregrine.sem.";
    private static final String[] CLASSES = {"Arith", "Conv", "Cmp", "Switches", "Loops", "ArrayOps", "Obj", "Exc", "Strs",
        "Fn", "Algo", "Modern17", "Modern21"};

    private final StringBuilder out = new StringBuilder();
    private final Set<String> covered = new HashSet<>();
    private final Set<String> missingClasses = new HashSet<>();

    static final int MAX = Integer.MAX_VALUE, MIN = Integer.MIN_VALUE;
    static final long LMAX = Long.MAX_VALUE, LMIN = Long.MIN_VALUE;
    static final int[] INTS = {0, 1, -1, 2, 7, -7, 31, 32, 33, 63, 64, -32, 100, 12345, -98765, 0x7F, 0x80, 0xFF, 0x8000,
        0x12345678, MAX, MIN, MAX - 1, MIN + 1};
    static final int[] SMALL = {0, 1, 2, 3, 5, 6, 7, 10, 17, -1, -3};
    static final int[] COUNTS = {0, 1, 5, 31, 32, 33, 63, 64, 65, -1, -31, -33, 100, MIN, MAX};
    static final long[] LONGS = {0L, 1L, -1L, 7L, -7L, 1000000007L, 0x100000000L, -0x100000000L, 0x123456789ABCDEFL,
        LMAX, LMIN, LMAX - 1, LMIN + 1, (long) MAX, (long) MIN};
    static final float[] FLOATS = {0f, -0f, 1f, -1f, 0.5f, -0.5f, 1.5f, -2.5f, 3e9f, -3e9f, 1e20f, -1e20f, 16777217f,
        Float.NaN, Float.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY, Float.MIN_VALUE, Float.MAX_VALUE, 65535.9f, 70000f, -129.7f};
    static final double[] DOUBLES = {0d, -0d, 1d, -1d, 0.1, -0.5, 2.5, -2.5, 3e9, -3e9, 1e19, -1e19, 9.3e18, -9.3e18,
        Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY, Double.MIN_VALUE, Double.MAX_VALUE, 1e-300, 65535.5,
        -32768.9, 1.0000000000000002};
    static final String[] STRS = {"", "a", "hello", "Aa", "BB", "alpha", "beta", "racecar", "A man, a plan, a canal: Panama",
        "x", "abc def 123", "été 中文", "  padded  "};

    public static void main(String[] args) throws IOException {
        Locale.setDefault(Locale.ROOT);
        Truth t = new Truth();
        t.out.append("# com.peregrine.sem truth file: function|args|result (tests/vl_eval.h); written by com.peregrine.semrun.Truth\n");
        t.cases();
        t.checkCoverage();
        try (FileOutputStream f = new FileOutputStream(args[0])) {
            f.write(t.out.toString().getBytes(StandardCharsets.UTF_8));
        }
    }

    // ---- case list ----------------------------------------------------------------------------------------------

    private void cases() {
        // Arith
        for (int a : INTS) for (int b : new int[]{1, -1, 7, -7, 0, 3, MIN, MAX, 1000}) c("Arith.addSubMul", a, b);
        for (int a : INTS) for (int b : new int[]{1, -1, 7, -7, 0, 3, MIN, MAX}) c("Arith.divRem", a, b);
        for (long a : LONGS) for (long b : new long[]{1, -1, 7, -7, 0, LMIN, LMAX, 1000000007L}) c("Arith.divRemL", a, b);
        for (int a : INTS) c("Arith.divConst", a);
        for (long a : LONGS) c("Arith.divConstL", a);
        for (int a : new int[]{1, -1, 0x12345678, MIN, MAX, -98765}) for (int n : COUNTS) c("Arith.shifts", a, n);
        for (long a : new long[]{1, -1, 0x123456789ABCDEFL, LMIN, LMAX}) for (int n : COUNTS) c("Arith.shiftsL", a, n);
        for (int a : INTS) c("Arith.shiftConst", a);
        for (long a : LONGS) c("Arith.shiftConstL", a);
        for (int a : INTS) for (int b : new int[]{0, -1, 0x0F0F0F0F, MIN}) c("Arith.bitwise", a, b);
        for (long a : LONGS) for (long b : new long[]{0, -1, 0x0F0F0F0F0F0F0F0FL}) c("Arith.bitwiseL", a, b);
        for (int a : INTS) c("Arith.negNot", a);
        for (long a : LONGS) c("Arith.negNotL", a);
        for (int a : INTS) for (int b : new int[]{MAX, MIN, 65536, -3}) c("Arith.overflow", a, b);
        for (long a : LONGS) for (long b : new long[]{LMAX, 3, -0x100000000L}) c("Arith.overflowL", a, b);
        for (int a : INTS) c("Arith.compound", a);
        for (int n : new int[]{0, 1, 199, 200, 201, 1000, 5000, -5}) c("Arith.iincWide", n);
        for (int a : INTS) c("Arith.preDecPostInc", a);
        for (float a : FLOATS) for (float b : new float[]{0f, -0f, 1f, -3f, 0.25f, Float.NaN, Float.POSITIVE_INFINITY}) c("Arith.floatOps", a, b);
        for (double a : DOUBLES) for (double b : new double[]{0d, -0d, 1d, -3d, 0.25, Double.NaN, Double.NEGATIVE_INFINITY}) c("Arith.doubleOps", a, b);
        for (double a : DOUBLES) for (double b : new double[]{0d, 1d, -3d, 0.3, Double.POSITIVE_INFINITY, 2.5}) c("Arith.remD", a, b);
        for (float a : FLOATS) for (float b : new float[]{0f, 1f, -3f, 0.3f, Float.NEGATIVE_INFINITY}) c("Arith.remF", a, b);
        for (int a : INTS) for (int b : new int[]{0, MIN, -5}) c("Arith.mathCalls", a, b);
        for (long a : LONGS) for (long b : new long[]{0, LMIN, -5}) c("Arith.mathCallsL", a, b);
        for (double a : DOUBLES) for (double b : new double[]{0d, -0d, Double.NaN, 1d}) c("Arith.mathD", a, b);
        for (int a : INTS) for (int b : new int[]{1, -1, 7, -7, 0, MIN}) c("Arith.floorDivMod", a, b);
        for (int a : INTS) for (long b : new long[]{0, 3, -0x100000001L, LMAX}) c("Arith.mixedWidth", a, b);
        for (int a : INTS) c("Arith.intrinsics", a);
        for (long a : LONGS) c("Arith.intrinsicsL", a);
        for (int a : INTS) for (int b : new int[]{0, 1, -1, 7, MIN}) c("Arith.unsignedOps", a, b);

        // Conv
        for (int a : INTS) c("Conv.narrowInt", a);
        for (int a : INTS) c("Conv.narrowParts", a);
        for (long a : LONGS) c("Conv.l2i", a);
        for (int a : INTS) c("Conv.i2l", a);
        for (float f : FLOATS) c("Conv.f2i", f);
        for (float f : FLOATS) c("Conv.f2l", f);
        for (double d : DOUBLES) c("Conv.d2i", d);
        for (double d : DOUBLES) c("Conv.d2l", d);
        for (double d : DOUBLES) c("Conv.d2f", d);
        for (float f : FLOATS) c("Conv.f2d", f);
        for (int a : INTS) c("Conv.i2f", a);
        for (int a : INTS) c("Conv.i2d", a);
        for (long a : LONGS) c("Conv.l2f", a);
        for (long a : LONGS) c("Conv.l2d", a);
        for (float f : FLOATS) c("Conv.floatToShort", f);
        for (double d : DOUBLES) c("Conv.doubleToChar", d);
        c("Conv.mixedPromote", 3, 5L, 2.5f, 0.5);
        c("Conv.mixedPromote", MAX, LMAX, 1e10f, 1e-10);
        c("Conv.mixedPromote", -1, 0L, 0f, 0d);
        c("Conv.mixedPromote", 7, -3L, Float.NaN, 2d);
        c("Conv.mixedPromote", 7, 1L << 40, 3f, -0d);
        c("Conv.byteSum", b(""));
        c("Conv.byteSum", b("hello"));
        c("Conv.byteSum", new byte[]{-1, -128, 127, 0, 1, (byte) 0x80});
        for (int a : INTS) c("Conv.charArith", a);
        for (int a : INTS) c("Conv.shortArith", a);
        for (int a : INTS) c("Conv.byteArith", a);
        for (float f : FLOATS) c("Conv.floatBits", f);
        for (double d : DOUBLES) c("Conv.doubleBits", d);
        for (int a : new int[]{0, 0x3F800000, 0x7F800000, 0xFF800000, 0x7FC00000, 0x7F800001, 1, MIN}) c("Conv.bitsToFloat", a);
        for (long a : new long[]{0, 0x3FF0000000000000L, 0x7FF0000000000000L, 0x7FF0000000000001L, LMIN, 1}) c("Conv.bitsToDouble", a);
        for (int a : INTS) c("Conv.intToBool", a);

        // Cmp
        for (int a : SMALL) for (int b : new int[]{0, 3, -1, MIN, MAX}) c("Cmp.cmpI", a, b);
        for (int a : INTS) c("Cmp.cmpZero", a);
        for (long a : LONGS) for (long b : new long[]{0, -1, LMIN, LMAX, 0x100000000L}) c("Cmp.cmpL", a, b);
        for (float a : FLOATS) for (float b : new float[]{0f, -0f, 1f, Float.NaN}) c("Cmp.cmpF", a, b);
        for (double a : DOUBLES) for (double b : new double[]{0d, -0d, 1d, Double.NaN}) c("Cmp.cmpD", a, b);
        for (double a : new double[]{0, -0d, 1, Double.NaN}) for (double b : new double[]{0, -0d, 1, Double.NaN}) c("Cmp.ltD", a, b);
        for (float a : new float[]{0, -0f, 1, Float.NaN}) for (float b : new float[]{0, -0f, 1, Float.NaN}) c("Cmp.geF", a, b);
        for (long a : new long[]{0, -1, LMAX}) for (double d : new double[]{0, -0d, Double.NaN, 1}) c("Cmp.compareBoxed", a, 0L, d, -0d);
        for (int a : SMALL) for (int b : new int[]{0, 3, -1, MIN}) c("Cmp.ternary", a, b);
        for (long a : LONGS) for (int b : new int[]{0, -1, 50}) c("Cmp.ternaryL", a, b);
        for (int a : new int[]{0, 1, -1, 5, MIN}) for (int b : new int[]{0, 2, -2, MAX}) c("Cmp.shortCircuit", a, b);
        for (int a : new int[]{0, 1, 2, 3, 6, 9, 10, 11, 12, -1, -10, MIN, MAX}) c("Cmp.sideEffects", a);
        for (int a : new int[]{0, 5, 10, 11, -1, MIN}) c("Cmp.inRange", a, 0, 10);
        for (int a : new int[]{0, 5, -5}) for (int b : new int[]{0, 5, -5}) c("Cmp.xorBool", a, b);
        c("Cmp.nullCheck", (Object) null);
        c("Cmp.nullCheck", "");
        c("Cmp.nullCheck", "hello");
        for (double d : DOUBLES) c("Cmp.nanFlow", d);
        for (int[] t : new int[][]{{1, 2, 3}, {3, 2, 1}, {2, 3, 1}, {5, 5, 5}, {MIN, 0, MAX}, {-1, MAX, -7}}) c("Cmp.minMaxChain", t[0], t[1], t[2]);
        for (int a : new int[]{1000, 101, 100, 50, 11, 10, 5, 1, 0, -1, MIN}) c("Cmp.condAssign", a);

        // Switches
        for (int a = -2; a <= 9; a++) c("Switches.denseHoles", a);
        c("Switches.denseHoles", MIN);
        c("Switches.denseHoles", MAX);
        for (int a = -2; a <= 8; a++) c("Switches.denseShared", a);
        for (int a : new int[]{-100000, 7, 1000, 1 << 20, MIN, MAX, 0, 8, -7, 999}) c("Switches.sparse", a);
        for (int a = -7; a <= 4; a++) c("Switches.negativeDense", a);
        for (int a = -1; a <= 8; a++) c("Switches.defaultFirst", a);
        for (String s : new String[]{"Aa", "BB", "alpha", "beta", "", "gamma", "C#", "Ab"}) c("Switches.stringSwitch", s);
        c("Switches.stringSwitch", (Object) null);
        for (int i = 0; i < 5; i++) c("Switches.enumSwitch", i);
        for (int i = 0; i < 5; i++) c("Switches.enumName", i);
        for (String s : STRS) c("Switches.charSwitch", s);
        for (int a : new int[]{0, 1, 2, 3, -1}) for (int b : new int[]{0, 1, 10, 20, 1000, -5}) c("Switches.nestedSwitch", a, b);
        for (int n : new int[]{0, 1, 3, 10, 25, 60, 200}) c("Switches.switchInLoop", n);
        for (int a : new int[]{-128, 128, 0, 256, -1, 255, 127, -129, 5}) c("Switches.byteSwitch", a);
        for (long v : new long[]{5, 0x1FFFFFFFFL, -1, 0xFFFFFFFF00000000L + 3, 0x200000000L, 0x12345678L}) c("Switches.longKey", v);
        for (int a : new int[]{0, 1, 2, 3, 4, 10, 11}) c("Switches.switchToString", a);

        // Loops
        for (int n : new int[]{0, 1, 10, 100, 65536, -5}) c("Loops.sumTo", n);
        for (int n : new int[]{0, 1, 10, 100000}) c("Loops.sumSquaresL", n);
        for (int n : new int[]{0, 1, 2, 3, 100, MAX, -8}) c("Loops.doWhile", n);
        for (long n : new long[]{1, 6, 27, 97, 837799, 0, -4}) c("Loops.collatz", n);
        for (int a : new int[]{0, 1, 3, 7, 42, 100, 1000, -1, -100, MIN}) c("Loops.whileTrue", a);
        for (int n : new int[]{0, 1, 3, 8, 15, 30}) c("Loops.labelled", n);
        c("Loops.nestedReturn", new int[]{1, 4, 6, 9}, 10);
        c("Loops.nestedReturn", new int[]{1, 4, 6, 9}, 100);
        c("Loops.nestedReturn", new int[]{}, 0);
        c("Loops.nestedReturn", (Object) null, 0);
        for (int[] p : new int[][]{{12, 18}, {17, 5}, {0, 7}, {7, 0}, {-12, 18}, {MIN, 6}, {1071, 462}}) c("Loops.gcd", p[0], p[1]);
        for (int n : new int[]{-7, 0, 1, 2, 3, 4, 9, 97, 7919, 1000000007, MAX, 65537 * 3}) c("Loops.isPrime", n);
        for (int n : new int[]{0, 1, 123, -456, 1000000009, MAX, MIN}) c("Loops.reverseDigits", n);
        for (int n : new int[]{0, 1, 10, 1000}) c("Loops.floatLoop", n);
        for (int n : new int[]{0, 1, 10, 1000}) c("Loops.piSeries", n);
        for (long n : new long[]{0, 1, 10, 100, -3}) c("Loops.countDown", n);
        for (int n : new int[]{0, 1, 2, 10, 20, -1}) c("Loops.fib", n);
        for (int n : new int[]{0, 1, 2, 50, 92, 93, 100}) c("Loops.fibIter", n);
        for (int[] p : new int[][]{{0, 0}, {1, 2}, {2, 3}, {3, 3}}) c("Loops.ackermann", p[0], p[1]);
        for (int n : new int[]{0, 1, 2, 7, 100}) c("Loops.isEven", n);
        for (int n : new int[]{0, 1, 5, 20, 31, 32}) c("Loops.hanoi", n);
        for (int a : new int[]{-1, 0, 3, 9, 10, 50, 99, 100000}) c("Loops.multiExitFor", a);
        for (int n : new int[]{0, 1, 2, 3, 10}) c("Loops.loopWithSwap", n);

        // ArrayOps
        for (int i : new int[]{0, 1, 2, 3, 7, 8, 13, 99}) c("ArrayOps.initialisers", i);
        for (int i : new int[]{0, 1, 2, 3, 4, 5}) c("ArrayOps.staticLongs", i);
        for (int i : new int[]{0, 3, 4, -1}) c("ArrayOps.staticWords", i);
        c("ArrayOps.byteArr", b(""));
        c("ArrayOps.byteArr", b("abc"));
        c("ArrayOps.byteArr", new byte[]{-1, -2, -128, 127});
        c("ArrayOps.byteArr", (Object) null);
        c("ArrayOps.xorBytes", b("hello"), 0x55);
        c("ArrayOps.xorBytes", new byte[]{-1, 0, 1}, -1);
        c("ArrayOps.xorBytes", b(""), 3);
        for (int n : new int[]{0, 1, 5, 7, 100}) c("ArrayOps.shortArr", n);
        c("ArrayOps.shortArr", -1);
        for (String s : new String[]{"a", "ab", "hello", "été", "￿"}) c("ArrayOps.charArr", s);
        c("ArrayOps.charArr", "");
        c("ArrayOps.prefixSums", new long[]{});
        c("ArrayOps.prefixSums", new long[]{1, 2, 3, LMAX, 1});
        c("ArrayOps.prefixSums", new long[]{-5, LMIN, -1});
        c("ArrayOps.intArrOps", new int[]{});
        c("ArrayOps.intArrOps", new int[]{5});
        c("ArrayOps.intArrOps", new int[]{1, 2, 3, 4, MAX, MIN});
        for (int n : new int[]{0, 1, 7, 100}) c("ArrayOps.floatArr", n);
        for (int n : new int[]{0, 1, 7, 100}) c("ArrayOps.doubleArr", n);
        for (int n : new int[]{0, 1, 2, 10, 100, 1000}) c("ArrayOps.booleanArr", n);
        for (int n : new int[]{0, 1, 2, 5, 12}) c("ArrayOps.multiDim", n);
        c("ArrayOps.multiDim", -1);
        for (int a : new int[]{0, 1, 2, 3, 7, MIN, MAX}) c("ArrayOps.multiDim3", a);
        for (int n : new int[]{0, 1, 2, 5, 10, 20}) c("ArrayOps.jagged", n);
        for (int a : new int[]{0, 9, -9, MAX}) c("ArrayOps.grid2d", a);
        c("ArrayOps.arrIndex", new int[]{10, 20, 30}, 0);
        c("ArrayOps.arrIndex", new int[]{10, 20, 30}, 2);
        c("ArrayOps.arrIndex", new int[]{10, 20, 30}, 3);
        c("ArrayOps.arrIndex", new int[]{10, 20, 30}, -1);
        c("ArrayOps.arrIndex", (Object) null, 0);
        c("ArrayOps.arrLen", new int[]{1, 2});
        c("ArrayOps.arrLen", new int[]{});
        c("ArrayOps.arrLen", (Object) null);
        for (int n : new int[]{0, 5, -1, MIN}) c("ArrayOps.negSize", n);
        for (int n : new int[]{0, 5, -7}) c("ArrayOps.objArr", n);
        for (int k : new int[]{0, 1}) c("ArrayOps.storeCheck", k);
        c("ArrayOps.arrayCopy", new int[]{1, 2, 3, 4}, 0, 0, 4);
        c("ArrayOps.arrayCopy", new int[]{1, 2, 3, 4}, 1, 3, 3);
        c("ArrayOps.arrayCopy", new int[]{1, 2, 3, 4}, 2, 5, 2);
        c("ArrayOps.arrayCopy", new int[]{1, 2, 3, 4}, -1, 0, 1);
        for (String s : STRS) c("ArrayOps.charCounts", s);

        // Obj
        for (int a : new int[]{0, 1, -3, 100}) for (int b : new int[]{0, 2, -9}) c("Obj.points", a, b);
        for (int a : new int[]{0, -5, MAX}) c("Obj.pointString", a, 7);
        for (int n : new int[]{0, 1, 3, 10, -2}) c("Obj.virtualCalls", n);
        for (int n : new int[]{0, 1, 2, 3, 4, 5}) c("Obj.shapeNames", n);
        for (int a : new int[]{0, 1, 3, -2}) for (int b : new int[]{0, 2, 5}) c("Obj.interfaceCalls", a, b);
        for (int n : new int[]{0, 1, 5, 1000}) c("Obj.statics", n);
        c("Obj.seed");
        for (int a : new int[]{0, 1, -5, MAX}) c("Obj.instanceField", a);
        for (int n : new int[]{0, 1, 2, 10}) c("Obj.linkedList", n);
        for (int a : new int[]{1, 0, -1}) c("Obj.nullField", a);
        for (int a : new int[]{1, 0, -1}) c("Obj.castFail", a);
        for (int a = 0; a < 8; a++) c("Obj.instanceOfChain", a);
        for (int a : new int[]{0, 1, -4}) c("Obj.innerClasses", a);
        for (int a : new int[]{0, 1, 5, -3}) c("Obj.localClass", a);
        for (int a : new int[]{0, 1, 5}) for (int b : new int[]{0, 7}) c("Obj.anonymousCapture", a, b);
        for (int a : new int[]{0, 1, -1}) c("Obj.equalsHash", a, 3);

        // Exc
        for (int a : new int[]{0, 1, -1, 7, 100, MIN}) c("Exc.tryCatch", a);
        for (int a = -1; a <= 6; a++) c("Exc.multiCatch", a);
        for (int a : new int[]{-5, 0, 5, 10, 11, MIN}) c("Exc.finallyReturn", a);
        for (int a : new int[]{0, 1, 2}) c("Exc.finallyOrder", a);
        for (int a : new int[]{0, 7}) c("Exc.finallyMutatesReturn", a);
        for (int a : new int[]{0, 1, 3}) for (int b : new int[]{0, 1, 3}) c("Exc.nestedTry", a, b);
        for (int a : new int[]{0, 1, -1}) c("Exc.rethrow", a);
        for (int a : new int[]{0, 1, 3}) c("Exc.rethrowSame", a);
        for (int n : new int[]{0, 1, 3, 5, 7, 8, 20}) c("Exc.finallyInLoop", n);
        for (int a : new int[]{0, 5, 6, 100}) c("Exc.throwCustom", a);
        for (int a : new int[]{0, 5, 6, 100}) c("Exc.catchCustom", a);
        for (int a : new int[]{0, 1}) c("Exc.catchMessage", a);
        for (int a : new int[]{0, 1}) c("Exc.throwNull", a);
        for (int a : new int[]{0, 5, -1, 7}) c("Exc.resources", a);
        for (int a : new int[]{0, -1}) c("Exc.resourcesSuppressed", a);
        for (int a : new int[]{0, 5, -1}) c("Exc.sync", a);
        for (int a : new int[]{0, 5, MAX}) c("Exc.syncMethod", a);
        for (int a : new int[]{0, 3, 4, -1}) c("Exc.catchThrowable", a);
        for (int a : new int[]{0, 1, 2}) c("Exc.tryFinallyThrow", a);
        c("Exc.catchInLoop", new int[]{1, 2, 0, 5});
        c("Exc.catchInLoop", new int[]{0, 0, 0, 0, 7});
        c("Exc.catchInLoop", new int[]{});
        for (String s : new String[]{"12", "-7", "x", "", "2147483648", " 5"}) c("Exc.parseOr", s, -1);
        c("Exc.parseOr", (Object) null, 3);

        // Strs
        for (int a : new int[]{0, 5, -3, MAX}) c("Strs.concat", a, "s", (long) a * 3);
        c("Strs.concat", 1, null, LMIN);
        for (int a : new int[]{0, -12}) c("Strs.concatConst", a);
        for (int n : new int[]{0, 1, 4}) c("Strs.builder", n);
        for (String s : STRS) c("Strs.reverse", s);
        for (String s : STRS) c("Strs.stringMethods", s);
        for (int i : new int[]{0, 2, 5, 6}) c("Strs.substrings", "hello", i);
        c("Strs.substrings", "  padded  ", 3);
        for (String s : STRS) c("Strs.stringHash", s);
        for (String[] p : new String[][]{{"a", "b"}, {"b", "a"}, {"abc", "ABC"}, {"x", "x"}, {"", "a"}, {"é", "e"}}) c("Strs.compare", p[0], p[1]);
        for (String s : STRS) c("Strs.countVowels", s);
        for (String s : STRS) c("Strs.isPalindrome", s);
        for (int k : new int[]{0, 3, -1, 27, -53}) c("Strs.caesar", "Hello, World! xyz", k);
        for (String s : new String[]{"", "a", "aaabccddd", "abc", "ééx"}) c("Strs.runLength", s);
        c("Strs.hex", b(""));
        c("Strs.hex", new byte[]{0, -1, 16, 127, -128, 10});
        for (String s : new String[]{"1,2,3", " 10 , -4,", "", "7", "1,,2", "x,1"}) c("Strs.sumCsv", s);
        for (int a : new int[]{0, 255, -1, MIN, 1000}) c("Strs.numbers", a, (long) a * -1000000L);
        c("Strs.numbers", 7, LMIN);
        for (int a : new int[]{0, 1, -1, 127, 128, 1000, MIN}) c("Strs.boxing", a);
        for (int a : new int[]{1, 0}) c("Strs.unboxNull", a);
        for (double d : new double[]{0, 1.5, Double.NaN, -0d}) c("Strs.boxedDouble", d);
        for (String s : new String[]{"aZ09 -x", "", "éÉ"}) c("Strs.charOps", s);
        for (int n : new int[]{0, 1, 5}) c("Strs.join", n);
        c("Strs.charAtFault", "abc", 1);
        c("Strs.charAtFault", "abc", 3);
        c("Strs.charAtFault", (Object) null, 0);
        for (String s : STRS) c("Strs.utf8", s);

        // Fn
        for (int a : new int[]{0, 1, -3, 100}) for (int b : new int[]{0, 2, -7}) c("Fn.lambdas", a, b);
        for (int a : new int[]{0, 1, -2, 10}) c("Fn.capture", a);
        for (int a : new int[]{0, 1, -2, 100}) c("Fn.boxedFunc", a);
        for (int a : new int[]{0, 1, 9}) for (int b : new int[]{0, 4}) c("Fn.customFunctional", a, b);
        for (int a : new int[]{0, 1, -3}) for (int b : new int[]{0, 5}) c("Fn.varargs", a, b);
        for (int a : new int[]{0, 7}) c("Fn.varargsObj", a);
        for (int n : new int[]{0, 1, 5, 12, 13}) c("Fn.recursiveLambda", n);
        for (String s : new String[]{"", "abc", "hello world"}) c("Fn.instanceMethodRef", s);

        // Algo
        for (String s : new String[]{"", "a", "abc", "123456789", "The quick brown fox jumps over the lazy dog"}) {
            c("Algo.crc32", b(s));
            c("Algo.crc32Bitwise", b(s));
            c("Algo.adler32", b(s));
            c("Algo.fnv1a", s);
            c("Algo.fnv1a64", b(s));
            c("Algo.md5", b(s));
            c("Algo.sha256", b(s));
            c("Algo.base64", b(s));
        }
        c("Algo.md5", rep(b("0123456789"), 13));
        c("Algo.sha256", rep(b("abcdefgh"), 9));
        c("Algo.crc32", new byte[]{-1, -2, -3, 0, 1});
        for (long k : new long[]{0, 1, -1, 0x123456789ABCDEFL, LMIN}) c("Algo.murmurMix", k);
        for (int s : new int[]{0, 1, 0x92D68CA2}) for (int n : new int[]{0, 1, 100}) c("Algo.xorshift", s, n);
        int[] key = {0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210};
        for (long v : new long[]{0, 1, -1, 0x4142434445464748L}) {
            c("Algo.xtea", v, key);
            c("Algo.xteaDecrypt", v, key);
        }
        c("Algo.xtea", 5L, new int[]{0, 0, 0, 0});
        c("Algo.xtea", 5L, new int[]{1, 2});
        c("Algo.rc4", b("Key"), b("Plaintext"));
        c("Algo.rc4", b("Wiki"), b("pedia"));
        c("Algo.rc4", b("Secret"), b("Attack at dawn"));
        c("Algo.rc4", new byte[]{}, b("x"));
        for (String s : new String[]{"", "Zg==", "Zm8=", "Zm9v", "aGVsbG8gd29ybGQ=", "SGVsbG8sIFdvcmxkIQ==", "@@@@"}) c("Algo.unbase64", s);
        c("Algo.quicksort", new int[]{});
        c("Algo.quicksort", new int[]{5, 3, 9, 1, 5, 6, MIN, MAX, 0, -2, 7, 7, 1});
        c("Algo.quicksort", new int[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12});
        c("Algo.quicksort", new int[]{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, -1});
        c("Algo.insertionSortL", new long[]{3, LMIN, -1, LMAX, 0, 3});
        c("Algo.insertionSortL", new long[]{});
        int[] sorted = {-5, 0, 3, 7, 7, 10, 100};
        for (int k : new int[]{-6, -5, 3, 7, 8, 100, 101}) c("Algo.binarySearch", sorted, k);
        for (int n : new int[]{0, 1, 2, 10, 100, 10000}) c("Algo.sieve", n);
        for (int n : new int[]{0, 1, 2, 5, 16}) c("Algo.matMul", n);
        for (int n : new int[]{0, 1, 3, 8}) c("Algo.matMulD", n);
        for (String[] p : new String[][]{{"0", "0"}, {"999", "1"}, {"123456789012345678901234567890", "987654321098765432109876543210"}, {"5", "99995"}}) c("Algo.bigAdd", p[0], p[1]);
        for (int m : new int[]{0, 1, 9, 12345, MAX}) c("Algo.bigMulSmall", "98765432109876543210", m);
        for (long[] p : new long[][]{{2, 10, 1000}, {3, 200, 1000000007}, {-2, 3, 5}, {7, 0, 1}, {123456789, 987654321, 998244353}, {2, 62, LMAX}}) c("Algo.modPow", p[0], p[1], p[2]);
        c("Algo.modPow", 2L, 3L, 0L);
        for (long n : new long[]{0, 1, 2, 15, 16, 17, 1000000, (long) MAX * MAX, -1}) c("Algo.isqrt", n);
        for (String s : new String[]{"", "abc", "abcabcabcabcabc", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "the cat sat on the mat with the hat"}) {
            c("Algo.lzCompress", b(s));
            c("Algo.lzDecompress", Algo_lz(b(s)));
        }
        c("Algo.lzCompress", new byte[]{-1, -1, -1, -1, 5, -1});
        for (String[] p : new String[][]{{"", ""}, {"kitten", "sitting"}, {"flaw", "lawn"}, {"abc", ""}, {"same", "same"}, {"école", "ecole"}}) c("Algo.levenshtein", p[0], p[1]);
        for (int s : new int[]{0, 1, 42, -7, 123456}) c("Algo.makeLicence", s);
        for (String k : new String[]{"0000-0000-0000-0000", "ABCD-EFGH-IJKL-MNOP", "", "abcd-efgh-ijkl-mnop", "ABCD_EFGH-IJKL-MNOP"}) c("Algo.checkLicence", k);
        for (int s : new int[]{0, 1, 42, -7, 123456}) {
            String lic = licence(s);
            if (lic != null) {
                c("Algo.checkLicence", lic);
                c("Algo.checkLicence", lic.substring(0, 18) + (lic.charAt(18) == 'Z' ? 'Y' : 'Z'));
            }
        }
        c("Algo.checkLicence", (Object) null);

        // Modern17 (javac 17+)
        for (int a : new int[]{0, 1, 2, 3, 5, 7, 9, -3, 100, 101, MIN}) c("Modern17.switchExpr", a);
        for (String s : new String[]{"Aa", "BB", "x", "", "hello"}) c("Modern17.switchExprString", s);
        for (int a : new int[]{0, 1, -1, 2, 14, 3, -5, 5}) c("Modern17.switchYieldOld", a);
        for (int i = 0; i < 4; i++) c("Modern17.enumSwitchExpr", i);
        for (int a : new int[]{0, 1, -1001, MAX}) c("Modern17.records", a, 5L);
        for (int a : new int[]{0, -3}) c("Modern17.recordToString", a);
        for (int a : new int[]{0, 2, -3}) for (int b : new int[]{0, 4}) c("Modern17.sealedEval", a, b);
        for (int a : new int[]{0, 1, 2, 10, 100, -1}) c("Modern17.patternInstanceof", a);
        for (int a : new int[]{0, 5, 20, 1000}) c("Modern17.textBlock", a);
        for (int n : new int[]{0, 1, 10}) c("Modern17.varLocals", n);
        for (String s : new String[]{"  x ", "", "ab"}) for (int n : new int[]{0, 2}) c("Modern17.repeatStrip", s, n);

        // Modern21 (javac 21+)
        for (int k = 0; k < 3; k++) for (int a : new int[]{0, 5, 11, -2}) c("Modern21.recordPatterns", k, a);
        for (int k = 0; k < 9; k++) c("Modern21.typeSwitch", k);
        c("Modern21.typeSwitch", 100);
        for (int i = 0; i < 4; i++) c("Modern21.enumPattern", i);
        for (String s : new String[]{"a", "b", "abcd", "xy", ""}) c("Modern21.stringPattern", s);
        c("Modern21.stringPattern", (Object) null);
    }

    // ---- helpers ------------------------------------------------------------------------------------------------

    static byte[] b(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    static byte[] rep(byte[] x, int n) {
        byte[] r = new byte[x.length * n];
        for (int i = 0; i < n; i++) System.arraycopy(x, 0, r, i * x.length, x.length);
        return r;
    }

    private byte[] Algo_lz(byte[] in) {
        Object r = call("Algo.lzCompress", new Object[]{in});
        return r instanceof byte[] ? (byte[]) r : new byte[0];
    }

    private String licence(int seed) {
        Object r = call("Algo.makeLicence", new Object[]{seed});
        return r instanceof String ? (String) r : null;
    }

    private Method find(String fn) {
        int dot = fn.indexOf('.');
        String cls = fn.substring(0, dot), name = fn.substring(dot + 1);
        Class<?> k;
        try {
            k = Class.forName(PKG + cls);
        } catch (ClassNotFoundException e) {
            missingClasses.add(cls);
            return null;
        }
        Method found = null;
        for (Method m : k.getDeclaredMethods()) {
            if (!m.getName().equals(name) || m.isSynthetic()) continue;
            if (found != null) throw new IllegalStateException("overloaded: " + fn);
            found = m;
        }
        if (found == null) throw new IllegalStateException("no such function: " + fn);
        if (!Modifier.isStatic(found.getModifiers()) || !Modifier.isPublic(found.getModifiers()))
            throw new IllegalStateException("not public static: " + fn);
        return found;
    }

    private Object call(String fn, Object[] args) {
        Method m = find(fn);
        if (m == null) return null;
        try {
            return m.invoke(null, convert(m, args));
        } catch (Exception e) {
            return null;
        }
    }

    private static Object[] convert(Method m, Object[] args) {
        Class<?>[] pt = m.getParameterTypes();
        if (pt.length != args.length) throw new IllegalStateException("arity: " + m);
        Object[] r = new Object[args.length];
        for (int i = 0; i < args.length; i++) {
            Object a = args[i];
            Class<?> t = pt[i];
            if (a instanceof Number) {
                Number n = (Number) a;
                if (t == int.class) a = n.intValue();
                else if (t == long.class) a = n.longValue();
                else if (t == float.class) a = n.floatValue();
                else if (t == double.class) a = n.doubleValue();
                else throw new IllegalStateException("number for " + t + " in " + m);
            } else if (a instanceof byte[]) {
                a = ((byte[]) a).clone();
            } else if (a instanceof int[]) {
                a = ((int[]) a).clone();
            } else if (a instanceof long[]) {
                a = ((long[]) a).clone();
            }
            r[i] = a;
        }
        return r;
    }

    private void c(String fn, Object... args) {
        Method m = find(fn);
        if (m == null) return;
        covered.add(m.getDeclaringClass().getName() + "." + m.getName());
        Object[] conv = convert(m, args);
        Class<?>[] pt = m.getParameterTypes();
        StringBuilder line = new StringBuilder();
        line.append(m.getDeclaringClass().getName()).append('.').append(m.getName()).append('|');
        for (int i = 0; i < conv.length; i++) {
            if (i > 0) line.append(';');
            line.append(value(pt[i], conv[i]));
        }
        line.append('|');
        Object[] callArgs = convert(m, conv);
        String result;
        try {
            Object r = m.invoke(null, callArgs);
            result = m.getReturnType() == void.class ? "void" : value(m.getReturnType(), r);
        } catch (InvocationTargetException e) {
            result = "!" + e.getCause().getClass().getSimpleName();
        } catch (IllegalAccessException e) {
            throw new IllegalStateException(e);
        }
        line.append(result).append('\n');
        out.append(line);
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format(Locale.ROOT, "%02X", x & 0xFF));
        return sb.toString();
    }

    private static String value(Class<?> t, Object v) {
        if (t == int.class || t == short.class || t == byte.class) return "i:" + ((Number) v).intValue();
        if (t == char.class) return "i:" + (int) (Character) v;
        if (t == boolean.class) return "i:" + (((Boolean) v) ? 1 : 0);
        if (t == long.class) return "l:" + v;
        if (t == float.class) {
            float f = (Float) v;
            return "f:" + String.format(Locale.ROOT, "%08X", Float.isNaN(f) ? 0x7FC00000 : Float.floatToRawIntBits(f));
        }
        if (t == double.class) {
            double d = (Double) v;
            return "d:" + String.format(Locale.ROOT, "%016X", Double.isNaN(d) ? 0x7FF8000000000000L : Double.doubleToRawLongBits(d));
        }
        if (v == null) return "n:";
        if (t == String.class) return "s:" + hex(((String) v).getBytes(StandardCharsets.UTF_8));
        if (t == byte[].class) return "b:" + hex((byte[]) v);
        if (t == int[].class) {
            StringBuilder sb = new StringBuilder("I:");
            int[] a = (int[]) v;
            for (int i = 0; i < a.length; i++) sb.append(i > 0 ? "," : "").append(a[i]);
            return sb.toString();
        }
        if (t == long[].class) {
            StringBuilder sb = new StringBuilder("J:");
            long[] a = (long[]) v;
            for (int i = 0; i < a.length; i++) sb.append(i > 0 ? "," : "").append(a[i]);
            return sb.toString();
        }
        throw new IllegalStateException("unsupported type " + t);
    }

    private void checkCoverage() {
        List<String> missing = new ArrayList<>();
        for (String cls : CLASSES) {
            Class<?> k;
            try {
                k = Class.forName(PKG + cls);
            } catch (ClassNotFoundException e) {
                continue;
            }
            for (Method m : k.getDeclaredMethods()) {
                int mod = m.getModifiers();
                if (Modifier.isPublic(mod) && Modifier.isStatic(mod) && !m.isSynthetic() && !m.getName().equals("main")
                    && !covered.contains(k.getName() + "." + m.getName()))
                    missing.add(k.getName() + "." + m.getName());
            }
        }
        if (!missing.isEmpty()) throw new IllegalStateException("functions without cases: " + missing);
    }
}
