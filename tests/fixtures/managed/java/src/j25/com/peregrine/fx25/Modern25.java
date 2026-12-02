package com.peregrine.fx25;

import module java.base;

/** Java 25: module import declarations, flexible constructor bodies (statements before super()), unnamed
 *  variables and patterns, scoped values. */
public class Modern25 {
    static class Base {
        final int size;

        Base(int size) { this.size = size; }
    }

    static class Checked extends Base {
        final String label;

        Checked(int size, String label) {
            if (size < 0) throw new IllegalArgumentException("size");   // before super(): JEP 513
            var normalized = label.strip();
            this.label = normalized;                                    // field init before super()
            super(size);
        }
    }

    record Point(int x, int y) {}

    static final ScopedValue<String> USER = ScopedValue.newInstance();

    public static int unnamed(List<Object> items) {
        int count = 0;
        for (var _ : items) count++;
        try {
            Integer.parseInt("x");
        } catch (NumberFormatException _) {
            count--;
        }
        Object o = new Point(1, 2);
        if (o instanceof Point(int x, _)) count += x;
        return count;
    }

    public static String scoped() {
        return ScopedValue.where(USER, "alice").call(() -> USER.get() + new Checked(1, " x ").label);
    }
}
