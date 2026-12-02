package com.peregrine.sem;

/** Enum with a constructor argument and a constant-specific body (switch / enum fixtures). */
public enum Shade {
    RED("r", 1), GREEN("g", 2), BLUE("b", 3) {
        @Override
        String code() { return "B!"; }
    }, BLACK("k", 0);

    private final String tag;
    private final int w;

    Shade(String tag, int w) {
        this.tag = tag;
        this.w = w;
    }

    String code() { return tag; }

    int weight() { return w * 7; }
}
