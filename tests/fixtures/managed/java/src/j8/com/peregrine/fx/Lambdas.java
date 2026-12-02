package com.peregrine.fx;

import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.IntBinaryOperator;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/** Lambdas and method references (invokedynamic + LambdaMetafactory, BootstrapMethods attribute). */
public class Lambdas {
    private int base = 10;

    public static String run(String[] args) {
        Runnable r = () -> System.out.println("run");
        r.run();
        int captured = args.length;
        Function<Integer, Integer> addCaptured = x -> x + captured;
        IntBinaryOperator mul = (a, b) -> a * b;
        Supplier<StringBuilder> ctor = StringBuilder::new;
        Function<String, Integer> parse = Integer::parseInt;
        BiFunction<String, String, Boolean> eq = String::equals;
        Lambdas self = new Lambdas();
        Supplier<Integer> bound = self::instanceValue;
        Comparator<String> byLen = Comparator.comparing(String::length);
        List<String> words = Arrays.asList("ccc", "a", "bb");
        words.sort(byLen.thenComparing(Comparator.reverseOrder()));
        String joined = words.stream().filter(w -> !w.isEmpty()).map(String::toUpperCase)
                .collect(Collectors.joining("-"));
        return joined + addCaptured.apply(1) + mul.applyAsInt(2, 3) + ctor.get().append("x") + parse.apply("5")
                + eq.apply("a", "a") + bound.get();
    }

    private int instanceValue() {
        Supplier<Integer> s = () -> base * 2;   // captures this
        return s.get();
    }

    @FunctionalInterface
    interface TriFunction<A, B, C, R> {
        R apply(A a, B b, C c);

        default TriFunction<A, B, C, String> describe() {
            return (a, b, c) -> String.valueOf(apply(a, b, c));
        }
    }
}
