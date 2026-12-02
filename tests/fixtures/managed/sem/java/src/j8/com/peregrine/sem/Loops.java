package com.peregrine.sem;

/** for / while / do-while, labelled and nested loops, while(true) with several exits, recursion. */
public final class Loops {
    private Loops() {}

    public static int sumTo(int n) {
        int s = 0;
        for (int i = 1; i <= n; i++) s += i;
        return s;
    }

    public static long sumSquaresL(int n) {
        long s = 0;
        int i = 0;
        while (i < n) {
            s += (long) i * i;
            i++;
        }
        return s;
    }

    public static int doWhile(int n) {
        int c = 0;
        int x = n;
        do {
            x = x / 2 + (x & 1);
            c++;
        } while (x > 1 && c < 100);
        return c * 1000 + x;
    }

    public static int collatz(long n) {
        int steps = 0;
        while (n != 1 && n > 0) {
            n = (n & 1) == 0 ? n / 2 : 3 * n + 1;
            steps++;
        }
        return steps;
    }

    public static int whileTrue(int a) {
        int i = 0;
        int acc = 0;
        while (true) {
            i++;
            if (i > 50) break;
            acc += i * a;
            if (acc > 10000) {
                acc = -acc;
                break;
            }
            if ((acc & 0xFF) == 0x2A) return 42;
            if (acc < -500) break;
        }
        return acc + i;
    }

    public static int labelled(int n) {
        int count = 0;
        outer:
        for (int i = 0; i < n; i++) {
            inner:
            for (int j = 0; j < n; j++) {
                if (j > i) continue outer;
                if ((i * j) % 7 == 6) break inner;
                if (i + j > 20) break outer;
                for (int k = 0; k < 3; k++) {
                    if (k == j) continue inner;
                    count += k;
                }
                count++;
            }
            count += 100;
        }
        return count;
    }

    public static int nestedReturn(int[] a, int target) {
        for (int i = 0; i < a.length; i++) {
            for (int j = i + 1; j < a.length; j++) {
                if (a[i] + a[j] == target) return i * 100 + j;
            }
        }
        return -1;
    }

    public static int gcd(int a, int b) {
        while (b != 0) {
            int t = a % b;
            a = b;
            b = t;
        }
        return a;
    }

    public static boolean isPrime(int n) {
        if (n < 2) return false;
        if (n % 2 == 0) return n == 2;
        for (int d = 3; (long) d * d <= n; d += 2) {
            if (n % d == 0) return false;
        }
        return true;
    }

    public static int reverseDigits(int n) {
        int r = 0;
        boolean neg = n < 0;
        if (neg) n = -n;
        while (n > 0) {
            r = r * 10 + n % 10;
            n /= 10;
        }
        return neg ? -r : r;
    }

    public static float floatLoop(int n) {
        float s = 0f;
        for (int i = 0; i < n; i++) s += 0.1f * i;
        return s;
    }

    public static double piSeries(int n) {
        double s = 0;
        double sign = 1;
        for (int i = 0; i < n; i++) {
            s += sign / (2 * i + 1);
            sign = -sign;
        }
        return 4 * s;
    }

    public static long countDown(long n) {
        long acc = 0;
        for (long i = n; i > 0; i -= 3) acc = acc * 31 + i;
        return acc;
    }

    public static int fib(int n) {
        return n < 2 ? n : fib(n - 1) + fib(n - 2);
    }

    public static long fibIter(int n) {
        long a = 0, b = 1;
        for (int i = 0; i < n; i++) {
            long t = a + b;
            a = b;
            b = t;
        }
        return a;
    }

    public static int ackermann(int m, int n) {
        if (m == 0) return n + 1;
        if (n == 0) return ackermann(m - 1, 1);
        return ackermann(m - 1, ackermann(m, n - 1));
    }

    public static boolean isEven(int n) {
        return n == 0 || isOdd(n - 1);
    }

    static boolean isOdd(int n) {
        return n != 0 && isEven(n - 1);
    }

    public static int hanoi(int n) {
        return n == 0 ? 0 : 2 * hanoi(n - 1) + 1;
    }

    public static int multiExitFor(int a) {
        int i;
        for (i = 0; i < 100; i++) {
            if (i * i > a) break;
            if (i * 3 == a) return -i;
        }
        return i;
    }

    public static int loopWithSwap(int n) {
        int a = 1, b = 2, c = 3;
        for (int i = 0; i < n; i++) {
            int t = a;
            a = b;
            b = c;
            c = t + i;
        }
        return a * 10000 + b * 100 + c;
    }
}
