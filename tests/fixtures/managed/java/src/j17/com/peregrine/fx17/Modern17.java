package com.peregrine.fx17;

import java.util.List;

/** Java 17: records (Record attribute, ObjectMethods bootstrap), sealed types (PermittedSubclasses), text blocks,
 *  switch expressions with yield, instanceof patterns, var. */
public class Modern17 {
    public sealed interface Shape permits Circle, Square, Poly {}

    public record Circle(double radius) implements Shape {
        public Circle {
            if (radius < 0) throw new IllegalArgumentException("negative radius");
        }

        public static Circle unit() { return new Circle(1); }
    }

    public record Square(double side) implements Shape {}

    public static non-sealed class Poly implements Shape {
        final List<double[]> points;

        Poly(List<double[]> points) { this.points = points; }
    }

    public static final class Triangle extends Poly {
        Triangle() { super(List.of()); }
    }

    public record Pair<A, B>(A first, B second) {}

    static final String TEXT = """
            Text block with "quotes" and \
            a joined line.
              indented line
            """;

    public static double area(Shape s) {
        if (s instanceof Circle c) return Math.PI * c.radius() * c.radius();
        if (s instanceof Square sq && sq.side() > 0) return sq.side() * sq.side();
        return 0;
    }

    public static int score(String day) {
        return switch (day) {
            case "SAT", "SUN" -> 0;
            case "MON" -> {
                int base = day.length();
                yield base * 2;
            }
            default -> day.hashCode() & 7;
        };
    }

    public static String kind(Object o) {
        var name = o.getClass().getSimpleName();
        var list = List.of(name, TEXT);
        return list.get(0) + new Pair<>(1, "x");
    }
}
