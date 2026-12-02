package com.peregrine.fx;

/** String concatenation (StringBuilder in 8, invokedynamic makeConcatWithConstants in 9+), switch on strings, constants. */
public final class Strings {
    // Modified UTF-8 in the constant pool: NUL as C0 80, supplementary characters as surrogate pairs (6 bytes).
    public static final String NUL_INSIDE = "nul\0inside";
    public static final String UNICODE = "ünïcöde €";
    public static final String EMOJI = "😀 smile";
    public static final String EMPTY = "";
    public static final long LONG_CONST = -9_000_000_000L;
    public static final double DOUBLE_CONST = 1e300;
    public static final char CHAR_CONST = '☃';

    private Strings() {}

    public static String concat(String s, int i, double d, char c, boolean b, Object o) {
        return s + i + "|" + d + c + b + o + LONG_CONST + DOUBLE_CONST + "\u0001tag";
    }

    public static String switchOnString(String key) {
        switch (key) {
            case "one":
                return "1";
            case "two":
                return "2";
            case "Aa":                  // "Aa" and "BB" share a hashCode: the second lookupswitch level
            case "BB":
                return "collision";
            default:
                return "?";
        }
    }

    public static int lengths(String... parts) {
        int n = 0;
        for (String p : parts) n += p.length();
        return n;
    }
}
