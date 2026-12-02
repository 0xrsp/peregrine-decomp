package com.peregrine.sem;

/** Small class hierarchy for the object fixtures: abstract base, overrides, super calls, an interface with a default. */
abstract class Shape {
    static int created;
    protected final int id;

    Shape() {
        id = ++created;
    }

    abstract int area();

    int perimeter() {
        return 0;
    }

    String name() {
        return "shape";
    }

    int describe() {
        return area() * 1000 + perimeter() * 10 + name().length();
    }
}

class Rect extends Shape {
    final int w, h;

    Rect(int w, int h) {
        this.w = w;
        this.h = h;
    }

    @Override
    int area() {
        return w * h;
    }

    @Override
    int perimeter() {
        return 2 * (w + h);
    }

    @Override
    String name() {
        return "rect";
    }
}

class Square extends Rect {
    Square(int s) {
        super(s, s);
    }

    @Override
    int perimeter() {
        return super.perimeter() + 1;
    }

    @Override
    String name() {
        return "square:" + super.name();
    }
}

class Tri extends Shape {
    final int b, h;

    Tri(int b, int h) {
        this.b = b;
        this.h = h;
    }

    @Override
    int area() {
        return b * h / 2;
    }
}

interface Op {
    int apply(int a, int b);

    default int twice(int a, int b) {
        return apply(apply(a, b), b);
    }
}

class AddOp implements Op {
    public int apply(int a, int b) {
        return a + b;
    }
}

class MulOp implements Op {
    public int apply(int a, int b) {
        return a * b;
    }

    @Override
    public int twice(int a, int b) {
        return -Op.super.twice(a, b);
    }
}

final class Point {
    int x, y;

    Point(int x, int y) {
        this.x = x;
        this.y = y;
    }

    int dot(Point o) {
        return x * o.x + y * o.y;
    }

    Point add(Point o) {
        return new Point(x + o.x, y + o.y);
    }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof Point)) return false;
        Point p = (Point) o;
        return p.x == x && p.y == y;
    }

    @Override
    public int hashCode() {
        return x * 31 + y;
    }

    @Override
    public String toString() {
        return "(" + x + "," + y + ")";
    }
}

final class Node {
    final int val;
    Node next;

    Node(int val, Node next) {
        this.val = val;
        this.next = next;
    }
}

class SemException extends RuntimeException {
    final int code;

    SemException(String msg, int code) {
        super(msg);
        this.code = code;
    }
}

final class Res implements AutoCloseable {
    static int log;
    final int tag;
    final boolean failClose;

    Res(int tag, boolean failClose) {
        this.tag = tag;
        this.failClose = failClose;
        log = log * 10 + tag;
    }

    int use(int a) {
        if (a < 0) throw new IllegalArgumentException("neg");
        return a + tag;
    }

    @Override
    public void close() {
        log = log * 10 + tag + 5;
        if (failClose) throw new IllegalStateException("close " + tag);
    }
}
