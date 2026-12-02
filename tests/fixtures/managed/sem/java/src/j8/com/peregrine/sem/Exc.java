package com.peregrine.sem;

/** try / catch / multi-catch / finally (return in finally, nested, rethrow, break / continue), resources, monitors. */
public final class Exc {
    private Exc() {}

    private static final Object LOCK = new Object();
    static int shared;

    public static int tryCatch(int a) {
        try {
            return 100 / a;
        } catch (ArithmeticException e) {
            return -1;
        }
    }

    public static int multiCatch(int a) {
        try {
            switch (a) {
                case 0: throw new IllegalArgumentException("a");
                case 1: throw new IllegalStateException("b");
                case 2: throw new UnsupportedOperationException("c");
                case 3: return (new int[1][a - 3])[0][0];
                case 4: throw new SemException("d", 4);
                default: return a;
            }
        } catch (IllegalArgumentException | IllegalStateException e) {
            return 10 + e.getMessage().length();
        } catch (ArrayIndexOutOfBoundsException e) {
            return 30;
        } catch (SemException e) {
            return 40 + e.code;
        } catch (RuntimeException e) {
            return 20;
        }
    }

    @SuppressWarnings("finally")
    public static int finallyReturn(int a) {
        try {
            if (a < 0) throw new RuntimeException("neg");
            return a;
        } finally {
            if (a > 10 || a < 0) return -a;
        }
    }

    public static int finallyOrder(int a) {
        int log = 0;
        try {
            log = log * 10 + 1;
            if (a == 0) throw new IllegalStateException();
            log = log * 10 + 2;
            if (a == 1) return log;
        } catch (IllegalStateException e) {
            log = log * 10 + 3;
        } finally {
            log = log * 10 + 4;
        }
        return log;
    }

    public static int finallyMutatesReturn(int a) {
        int x = a;
        try {
            return x;
        } finally {
            x += 1000;
            shared = x;
        }
    }

    public static int nestedTry(int a, int b) {
        int r = 0;
        try {
            try {
                r += 100 / a;
            } catch (ArithmeticException e) {
                r += 1;
                r += 100 / b;
            } finally {
                r += 1000;
            }
            r += 10000;
        } catch (ArithmeticException e) {
            r += 200000;
        } finally {
            r += 3000000;
        }
        return r;
    }

    public static int rethrow(int a) {
        try {
            if (a > 0) throw new IllegalArgumentException("x");
            return a;
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("wrapped", e);
        }
    }

    public static int rethrowSame(int a) {
        int r = 0;
        try {
            r = 10 / a;
        } catch (ArithmeticException e) {
            shared = -1;
            throw e;
        }
        return r;
    }

    public static int finallyInLoop(int n) {
        int s = 0;
        for (int i = 0; i < n; i++) {
            try {
                if (i % 3 == 0) continue;
                if (i == 7) break;
                s += i;
            } finally {
                s += 100;
            }
        }
        return s;
    }

    public static int throwCustom(int a) {
        if (a > 5) throw new SemException("big", a);
        return a * 2;
    }

    public static int catchCustom(int a) {
        try {
            return throwCustom(a);
        } catch (SemException e) {
            return e.code * 100 + e.getMessage().length();
        }
    }

    public static String catchMessage(int a) {
        try {
            Object o = a > 0 ? null : "x";
            return o.toString();
        } catch (NullPointerException e) {
            return "npe";
        }
    }

    public static int throwNull(int a) {
        RuntimeException e = a > 0 ? new IllegalStateException() : null;
        throw e;
    }

    public static int resources(int a) {
        Res.log = 0;
        int r;
        try (Res x = new Res(1, false); Res y = new Res(2, a == 7)) {
            r = x.use(a) + y.use(a);
        } catch (IllegalArgumentException e) {
            r = -1;
        } catch (IllegalStateException e) {
            r = -1000 - e.getSuppressed().length;
        }
        return r * 1000000 + Res.log;
    }

    public static int resourcesSuppressed(int a) {
        Res.log = 0;
        try (Res x = new Res(3, true)) {
            return x.use(a);
        } catch (IllegalStateException e) {
            return 1;
        } catch (IllegalArgumentException e) {
            return 100 + e.getSuppressed().length * 10 + Res.log % 10;
        }
    }

    public static int sync(int a) {
        synchronized (LOCK) {
            shared = a;
            if (a < 0) throw new IllegalArgumentException();
            shared += 5;
        }
        return shared;
    }

    public static synchronized int syncMethod(int a) {
        return a * 3;
    }

    public static int catchThrowable(int a) {
        try {
            int[] x = new int[a];
            return x.length + 10 / (a - 3);
        } catch (Throwable t) {
            return t instanceof ArithmeticException ? -1 : -2;
        }
    }

    public static int tryFinallyThrow(int a) {
        int r = 1;
        try {
            if (a == 0) throw new ArithmeticException();
            r = 2;
        } finally {
            r += 10;
            if (a == 1) throw new IllegalStateException();
        }
        return r;
    }

    public static int catchInLoop(int[] a) {
        int ok = 0, bad = 0;
        for (int i = 0; i < a.length; i++) {
            try {
                ok += 100 / a[i];
            } catch (ArithmeticException e) {
                bad++;
                if (bad > 2) break;
            }
        }
        return ok * 10 + bad;
    }

    public static int parseOr(String s, int dflt) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return dflt;
        }
    }
}
