package com.peregrine.sem;

/** Java 14 - 17 constructs: switch expressions (arrow, yield), records, sealed types, pattern instanceof, text blocks. */
public final class Modern17 {
    private Modern17() {}

    record Pair(int a, long b) {
        Pair {
            if (a < -1000) throw new IllegalArgumentException("a");
        }

        long sum() {
            return a + b;
        }
    }

    sealed interface Expr permits Num, Add, Mul {}

    record Num(int v) implements Expr {}

    record Add(Expr l, Expr r) implements Expr {}

    record Mul(Expr l, Expr r) implements Expr {}

    static int eval(Expr e) {
        if (e instanceof Num n) return n.v();
        if (e instanceof Add a) return eval(a.l()) + eval(a.r());
        if (e instanceof Mul m && m.l() instanceof Num z && z.v() == 0) return 0;
        Mul m = (Mul) e;
        return eval(m.l()) * eval(m.r());
    }

    public static int switchExpr(int a) {
        int r = switch (a) {
            case 0, 1 -> 10;
            case 2 -> {
                int t = a * 7;
                yield t + 1;
            }
            case 5, 7, 9 -> -a;
            case -3 -> throw new IllegalStateException("neg3");
            default -> a > 100 ? 100 : a * 2;
        };
        return r + 1;
    }

    public static String switchExprString(String s) {
        return switch (s) {
            case "Aa", "BB" -> "collide";
            case "x" -> "ex";
            case "" -> "empty";
            default -> {
                String t = s + s.length();
                yield t;
            }
        };
    }

    public static int switchYieldOld(int a) {
        int r = switch (a % 4) {
            case 0:
                yield 5;
            case 1:
            case -1:
                yield a * 3;
            case 2:
                if (a > 10) yield 99;
            default:
                yield -1;
        };
        return r;
    }

    public static int enumSwitchExpr(int i) {
        Shade s = Shade.values()[i & 3];
        return switch (s) {
            case RED -> 1;
            case GREEN, BLUE -> 2 + s.ordinal();
            case BLACK -> s.weight() - 1;
        };
    }

    public static long records(int a, long b) {
        Pair p = new Pair(a, b);
        Pair q = new Pair(a, b);
        long r = p.sum();
        if (p.equals(q)) r += 1000;
        if (p.hashCode() == q.hashCode()) r += 20000;
        return r + p.a() * 3 + p.b();
    }

    public static String recordToString(int a) {
        return new Pair(a, -a).toString();
    }

    public static int sealedEval(int a, int b) {
        Expr e = new Add(new Mul(new Num(a), new Num(b)), new Add(new Num(a), new Mul(new Num(0), new Num(b))));
        return eval(e);
    }

    public static int patternInstanceof(int a) {
        Object o = (a & 1) == 0 ? (Object) ("s" + a) : (Object) Integer.valueOf(a);
        if (o instanceof String s && s.length() > 2) return s.length();
        if (o instanceof Integer i) return i * 2;
        return -1;
    }

    public static String textBlock(int a) {
        String t = """
            Hello,
              "peregrine" \
            joined
            tab\there
            """;
        return t.substring(0, Math.min(t.length(), a));
    }

    public static int varLocals(int n) {
        var list = new int[n];
        var sum = 0L;
        for (var i = 0; i < n; i++) {
            list[i] = i * 3;
            sum += list[i];
        }
        var s = "v" + sum;
        return s.length() * 1000 + (int) sum;
    }

    public static String repeatStrip(String s, int n) {
        return ("[" + s.strip() + "]").repeat(n) + s.isBlank();
    }
}
