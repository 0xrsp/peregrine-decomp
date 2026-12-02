package com.peregrine.fx;

import java.util.ArrayList;
import java.util.List;

/** Entry point of the Java 8+ fixture set (compiled by javac 8 / 17 / 21 / 25). */
public class Main {
    public static final int ANSWER = 42;
    public static final long BIG = 0x123456789ABCDEFL;
    public static final double PI_ISH = 3.14159;
    public static final float HALF = 0.5f;
    public static final String GREETING = "hello";
    static int counter;

    public static void main(String[] args) throws Exception {
        List<String> out = new ArrayList<>();
        out.add(Strings.concat("a", 1, 2.5, 'c', true, null));
        out.add(Strings.switchOnString(args.length > 0 ? args[0] : "two"));
        out.add(Switches.onEnum(Switches.Color.GREEN));
        out.add(String.valueOf(Switches.dense(3) + Switches.sparse(1000)));
        out.add(Lambdas.run(args));
        out.add(new Inner().outerCall());
        out.add(Generics.max(new Integer[] { 3, 1, 2 }).toString());
        out.add(String.valueOf(Flow.tryFinally(1)));
        Flow.sync(out);
        System.out.println(String.join(",", out));
    }
}
