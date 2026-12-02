package com.peregrine.fx21;

import java.util.ArrayList;
import java.util.List;
import java.util.SequencedCollection;

/** Java 21: pattern matching for switch (typeSwitch / enumSwitch bootstraps), record patterns, guards, case null,
 *  sequenced collections, virtual threads API. */
public class Modern21 {
    sealed interface Expr permits Num, Add, Mul, Neg {}

    record Num(int value) implements Expr {}

    record Add(Expr left, Expr right) implements Expr {}

    record Mul(Expr left, Expr right) implements Expr {}

    record Neg(Expr inner) implements Expr {}

    enum Op { PLUS, MINUS }

    public static int eval(Expr e) {
        return switch (e) {
            case Num n -> n.value();
            case Add(Num(var a), Num(var b)) -> a + b;
            case Add(var l, var r) -> eval(l) + eval(r);
            case Mul(Expr l, Expr r) when eval(l) == 0 -> 0;
            case Mul(Expr l, Expr r) -> eval(l) * eval(r);
            case Neg(var inner) -> -eval(inner);
        };
    }

    public static String describe(Object o) {
        return switch (o) {
            case null -> "null";
            case Integer i when i > 10 -> "big int " + i;
            case Integer i -> "int " + i;
            case String s -> "string of " + s.length();
            case Op op when op == Op.PLUS -> "plus";
            case Op op -> "op " + op.ordinal();
            case int[] arr -> "ints " + arr.length;
            default -> o.toString();
        };
    }

    public static String ops(Op op) {
        return switch (op) {
            case PLUS -> "+";
            case MINUS -> "-";
        };
    }

    public static Object firstLast(List<String> items) throws InterruptedException {
        SequencedCollection<String> seq = new ArrayList<>(items);
        Thread t = Thread.ofVirtual().name("v").start(() -> seq.addFirst("start"));
        t.join();
        return seq.getFirst() + seq.getLast() + seq.reversed();
    }
}
