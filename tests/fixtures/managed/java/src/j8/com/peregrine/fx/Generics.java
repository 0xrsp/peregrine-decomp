package com.peregrine.fx;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

/** Generic Signature attributes, bounded type parameters, wildcards, bridge methods, varargs. */
public class Generics<K extends Comparable<? super K> & Serializable, V> implements Comparable<Generics<K, V>> {
    private final Map<K, List<? extends V>> map;
    private K key;

    public Generics(Map<K, List<? extends V>> map) { this.map = map; }

    public static <T extends Comparable<T>> T max(T[] items) {
        T best = items[0];
        for (T t : items) if (t.compareTo(best) > 0) best = t;
        return best;
    }

    public static double sum(Collection<? extends Number> nums) {
        double s = 0;
        for (Number n : nums) s += n.doubleValue();
        return s;
    }

    public static void fill(List<? super Integer> out, int n) {
        for (int i = 0; i < n; i++) out.add(i);
    }

    @SafeVarargs
    public static <T> List<T> listOf(T... items) {
        List<T> l = new ArrayList<>();
        for (T t : items) l.add(t);
        return l;
    }

    @Override
    public int compareTo(Generics<K, V> o) {         // bridge method compareTo(Object)
        return key.compareTo(o.key);
    }

    public Map<K, List<? extends V>> map() { return map; }
}
