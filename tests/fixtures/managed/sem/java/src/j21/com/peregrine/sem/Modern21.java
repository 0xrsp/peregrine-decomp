package com.peregrine.sem;

/** Java 21 constructs: pattern switches (type / record patterns, guards, null case), enum constants as case labels. */
public final class Modern21 {
    private Modern21() {}

    sealed interface Shape2 permits Circle, Box, Line {}

    record Circle(int r) implements Shape2 {}

    record Box(int w, int h) implements Shape2 {}

    record Line(Box from, int len) implements Shape2 {}

    static Shape2 make(int k, int a) {
        return switch (k % 3) {
            case 0 -> new Circle(a);
            case 1 -> new Box(a, a + 1);
            default -> new Line(new Box(a, -a), a * 2);
        };
    }

    public static int recordPatterns(int k, int a) {
        Shape2 s = make(k, a);
        return switch (s) {
            case Circle c when c.r() > 10 -> 1000 + c.r();
            case Circle c -> 3 * c.r();
            case Box(int w, int h) when w == h -> -1;
            case Box(int w, int h) -> w * h;
            case Line(Box(var w, var h), int len) -> w + h + len * 100;
        };
    }

    public static int typeSwitch(int k) {
        Object o = switch (k & 7) {
            case 0 -> "str" + k;
            case 1 -> Integer.valueOf(k);
            case 2 -> Long.valueOf(k * 1000L);
            case 3 -> new int[k];
            case 4 -> null;
            case 5 -> Shade.GREEN;
            default -> new Circle(k);
        };
        return switch (o) {
            case null -> -1;
            case String s when s.length() > 4 -> s.length() * 10;
            case String s -> s.length();
            case Integer i -> i + 100;
            case Long l -> (int) (l / 7);
            case int[] arr -> arr.length + 500;
            case Shade sh -> sh.ordinal() + 700;
            default -> 999;
        };
    }

    public static int enumPattern(int i) {
        Shade s = Shade.values()[i & 3];
        return switch (s) {
            case RED -> 5;
            case Shade x when x.weight() > 14 -> 50 + x.ordinal();
            case Shade x -> x.weight();
        };
    }

    public static String stringPattern(String s) {
        return switch (s) {
            case null -> "null";
            case "a", "b" -> "ab";
            case String t when t.length() > 3 -> "long:" + t.length();
            case String t -> "other:" + t;
        };
    }
}
