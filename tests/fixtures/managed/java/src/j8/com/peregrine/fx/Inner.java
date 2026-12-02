package com.peregrine.fx;

/** Inner (non-static), static nested, anonymous and local classes; private access across nest members. */
public class Inner {
    private int secret = 7;

    private static String hidden() { return "hidden"; }

    class Member {
        int read() { return secret + 1; }           // synthetic accessor in 8, nestmates (NestHost) in 11+
    }

    static class Nested {
        static class Deeper {
            String name() { return hidden(); }
        }
    }

    public String outerCall() {
        Member m = new Member();
        Runnable anon = new Runnable() {
            @Override
            public void run() { secret++; }
        };
        anon.run();
        class Local {
            int twice() { return secret * 2; }
        }
        return m.read() + ":" + new Local().twice() + ":" + new Nested.Deeper().name();
    }

    public interface Visitor<R> {
        R visit(Object o);

        static <R> Visitor<R> constant(R r) { return o -> r; }
    }
}
