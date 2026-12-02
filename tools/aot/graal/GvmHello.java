// GraalVM native-image fixture (tools/gen_aot_fixtures.ps1): a small class hierarchy, an interface, string
// literals (Latin-1 and non-Latin-1) and an exception.
public class GvmHello {
    interface Shape {
        double area();
        String name();
    }

    static final class Circle implements Shape {
        private final double r;
        Circle(double r) { this.r = r; }
        public double area() { return 3.14159 * r * r; }
        public String name() { return "circle"; }
    }

    static final class Rect implements Shape {
        private final double w, h;
        Rect(double w, double h) { this.w = w; this.h = h; }
        public double area() { return w * h; }
        public String name() { return "rectangle"; }
    }

    static int checksum(String s) {
        int h = 17;
        for (int i = 0; i < s.length(); i++) h = h * 31 + s.charAt(i);
        return h;
    }

    public static void main(String[] args) {
        Shape[] shapes = { new Circle(2.0), new Rect(3.0, 4.0) };
        for (Shape s : shapes) System.out.println(s.name() + " with area " + s.area());
        System.out.println("Hello from GraalVM native-image");
        System.out.println("utf16 literal: über 世界");
        System.out.println("checksum " + checksum("peregrine-graal-literal"));
        try {
            if (args.length > 3) throw new IllegalStateException("peregrine fixture failure " + args.length);
        } catch (IllegalStateException e) {
            System.out.println(e.getMessage());
            System.exit(1);
        }
    }
}
