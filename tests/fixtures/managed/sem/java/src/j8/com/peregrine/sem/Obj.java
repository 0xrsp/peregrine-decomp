package com.peregrine.sem;

/** Fields, statics, objects, inheritance, virtual / interface / default / super calls, inner and anonymous classes. */
public final class Obj {
    private Obj() {}

    static int counter;
    static long total;
    static final int SEED;

    static {
        int s = 0;
        for (int i = 0; i < 10; i++) s = s * 3 + i;
        SEED = s;
    }

    private int inst = 5;

    public static int points(int a, int b) {
        Point p = new Point(a, b);
        Point q = new Point(b, -a);
        p.x += 3;
        q.y *= 2;
        Point r = p.add(q);
        return r.dot(p) + (p.equals(new Point(a + 3, b)) ? 1000 : 0) + r.hashCode();
    }

    public static String pointString(int a, int b) {
        return new Point(a, b).add(new Point(1, 1)).toString();
    }

    public static int virtualCalls(int n) {
        Shape[] s = {new Rect(n, 2), new Square(n), new Tri(n, 4), new Rect(1, n)};
        int sum = 0;
        for (Shape x : s) sum = sum * 7 + x.describe();
        return sum;
    }

    public static String shapeNames(int n) {
        Shape s = (n & 1) == 0 ? new Square(n) : new Tri(n, n);
        Shape t = n > 3 ? new Rect(n, n) : s;
        return s.name() + "/" + t.name();
    }

    public static int interfaceCalls(int a, int b) {
        Op[] ops = {new AddOp(), new MulOp(), new Op() {
            public int apply(int x, int y) {
                return x - y;
            }
        }};
        int r = 0;
        for (Op o : ops) r = r * 100 + o.apply(a, b) + o.twice(a, b);
        return r;
    }

    public static int statics(int n) {
        counter = 0;
        total = 0;
        for (int i = 0; i < n; i++) {
            counter++;
            total += counter * (long) SEED;
        }
        return counter + (int) (total % 100003);
    }

    public static int seed() {
        return SEED;
    }

    public static int instanceField(int a) {
        Obj o = new Obj();
        o.inst += a;
        Obj p = new Obj();
        p.inst = o.inst * 2;
        return o.inst + p.inst;
    }

    public static int linkedList(int n) {
        Node head = null;
        for (int i = 0; i < n; i++) head = new Node(i * i, head);
        Node prev = null;
        while (head != null) {
            Node nx = head.next;
            head.next = prev;
            prev = head;
            head = nx;
        }
        int h = 0;
        for (Node x = prev; x != null; x = x.next) h = h * 31 + x.val;
        return h;
    }

    public static int nullField(int a) {
        Node n = a > 0 ? new Node(a, null) : null;
        return n.val;
    }

    public static int castFail(int a) {
        Object o = a > 0 ? (Object) "str" : (Object) Integer.valueOf(a);
        String s = (String) o;
        return s.length();
    }

    public static int instanceOfChain(int a) {
        Object o;
        switch (a & 3) {
            case 0: o = new Square(a); break;
            case 1: o = new Rect(a, 1); break;
            case 2: o = new Tri(a, 2); break;
            default: o = "x"; break;
        }
        int r = 0;
        if (o instanceof Shape) r += 1;
        if (o instanceof Rect) r += 10;
        if (o instanceof Square) r += 100;
        if (o instanceof CharSequence) r += 1000;
        if (o instanceof Comparable) r += 10000;
        return r;
    }

    class Inner {
        int v;

        Inner(int v) {
            this.v = v;
        }

        int get() {
            return v + inst;
        }
    }

    static class Nested {
        static int made;
        final int k;

        Nested(int k) {
            this.k = k;
            made++;
        }
    }

    public static int innerClasses(int a) {
        Obj o = new Obj();
        o.inst = a;
        Obj.Inner in = o.new Inner(10);
        Nested.made = 0;
        Nested n1 = new Nested(a);
        Nested n2 = new Nested(a * 2);
        return in.get() + n1.k + n2.k + Nested.made * 1000;
    }

    public static int localClass(int a) {
        final int base = a * 2;
        class Acc {
            int s = base;

            void add(int x) {
                s += x * base;
            }
        }
        Acc acc = new Acc();
        for (int i = 0; i < 4; i++) acc.add(i);
        return acc.s;
    }

    public static int anonymousCapture(int a, int b) {
        final int[] box = {0};
        Runnable r = new Runnable() {
            int calls;

            public void run() {
                calls++;
                box[0] += a * calls + b;
            }
        };
        r.run();
        r.run();
        r.run();
        return box[0];
    }

    public static boolean equalsHash(int a, int b) {
        Point p = new Point(a, b);
        Object q = new Point(a, b);
        return p.equals(q) && p.hashCode() == q.hashCode() && !p.equals("x") && !p.equals(null);
    }
}
