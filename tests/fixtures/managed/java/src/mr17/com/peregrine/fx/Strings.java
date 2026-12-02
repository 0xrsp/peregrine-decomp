package com.peregrine.fx;

/** Multi-release overlay (META-INF/versions/17/): same public API as the Java 8 class, Java 17 bodies. */
public final class Strings {
    public static final String NUL_INSIDE = "nul\0inside";
    public static final String UNICODE = "ünïcöde €";
    public static final String EMOJI = "😀 smile";
    public static final String EMPTY = "";
    public static final long LONG_CONST = -9_000_000_000L;
    public static final double DOUBLE_CONST = 1e300;
    public static final char CHAR_CONST = '☃';

    private Strings() {}

    public static String concat(String s, int i, double d, char c, boolean b, Object o) {
        return "%s%d|%s%c%b%s (release 17)".formatted(s, i, d, c, b, o);
    }

    public static String switchOnString(String key) {
        return switch (key) {
            case "one" -> "1";
            case "two" -> "2";
            case "Aa", "BB" -> "collision";
            default -> "?";
        };
    }

    public static int lengths(String... parts) {
        return java.util.Arrays.stream(parts).mapToInt(String::length).sum();
    }
}
