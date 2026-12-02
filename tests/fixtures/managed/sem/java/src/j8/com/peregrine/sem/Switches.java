package com.peregrine.sem;

/** Dense / sparse / holes / negative / String / enum / char switches, fallthrough, default in odd places. */
public final class Switches {
    private Switches() {}

    public static int denseHoles(int a) {
        int r = 0;
        switch (a) {
            case 0:
                r += 1;
            case 1:
                r += 10;
                break;
            case 2:
                r = 20;
                break;
            default:
                r = -1;
            case 3:
                r += 3;
                break;
            case 4:
            case 5:
                return 45;
            case 7:
                r = 70;
        }
        return r * 2;
    }

    public static int denseShared(int x) {
        switch (x) {
            case 0: return 10;
            case 1: return 11;
            case 2: return 12;
            case 3: return 13;
            case 4: return 14;
            case 6: return 16;
            default: return -1;
        }
    }

    public static int sparse(int a) {
        switch (a) {
            case -100000: return 1;
            case 7: return 2;
            case 1000: return 3;
            case 1 << 20: return 4;
            case Integer.MIN_VALUE: return 5;
            case Integer.MAX_VALUE: return 6;
            default: return 0;
        }
    }

    public static int negativeDense(int a) {
        int r = 1;
        switch (a) {
            case -5: r = 50;
            case -4: r += 4; break;
            case -2: r = 2; break;
            case -1:
            case 0: r = 100; break;
            case 2: return -2;
        }
        return r;
    }

    public static int defaultFirst(int a) {
        int r = 0;
        switch (a & 7) {
            default:
                r += 1000;
            case 1:
                r += 1;
            case 3:
                r += 3;
                break;
            case 5:
                r = 5;
        }
        return r;
    }

    public static int stringSwitch(String s) {
        int r = 0;
        switch (s) {
            case "Aa":
                r = 1;
                break;
            case "BB":
                r = 2;
                break;
            case "alpha":
                r = 3;
            case "beta":
                r += 4;
                break;
            case "":
                return -5;
            default:
                r = s.length() * 100;
        }
        return r;
    }

    public static int enumSwitch(int i) {
        Shade c = Shade.values()[i];
        int r;
        switch (c) {
            case RED:
                r = 1;
                break;
            case GREEN:
                r = 2;
            case BLUE:
                r = 3 + c.weight();
                break;
            default:
                r = c.ordinal() * 10;
        }
        return r * 100 + c.ordinal();
    }

    public static String enumName(int i) {
        Shade c = Shade.values()[i % Shade.values().length];
        return c.name() + c.code();
    }

    public static int charSwitch(String s) {
        int vowels = 0, digits = 0, other = 0, spaces = 0;
        for (int i = 0; i < s.length(); i++) {
            switch (s.charAt(i)) {
                case 'a': case 'e': case 'i': case 'o': case 'u':
                case 'A': case 'E': case 'I': case 'O': case 'U':
                    vowels++;
                    break;
                case '0': case '1': case '2': case '3': case '4':
                case '5': case '6': case '7': case '8': case '9':
                    digits++;
                    break;
                case ' ':
                    spaces++;
                    continue;
                default:
                    other++;
            }
        }
        return vowels * 1000000 + digits * 10000 + other * 100 + spaces;
    }

    public static int nestedSwitch(int a, int b) {
        switch (a) {
            case 0:
                switch (b) {
                    case 0: return 1;
                    case 1: return 2;
                    default: break;
                }
                return 3;
            case 1:
                switch (b) {
                    case 10: case 20: return 4;
                    case 1000: return 5;
                }
            case 2:
                return 6;
            default:
                return b > 0 ? 7 : 8;
        }
    }

    public static int switchInLoop(int n) {
        int acc = 0;
        outer:
        for (int i = 0; i < n; i++) {
            switch (i % 5) {
                case 0:
                    acc += 1;
                    break;
                case 1:
                    continue;
                case 2:
                    acc *= 2;
                    if (acc > 1000) break outer;
                    break;
                case 3:
                    acc -= 3;
                default:
                    acc ^= i;
            }
            acc += 7;
        }
        return acc;
    }

    public static int byteSwitch(int a) {
        switch ((byte) a) {
            case -128: return 1;
            case -1: return 2;
            case 0: return 3;
            case 127: return 4;
            default: return 5;
        }
    }

    public static int longKey(long v) {
        switch ((int) (v >>> 32)) {
            case 0: return (int) v;
            case 1: return 100;
            case -1: return -100;
            default: return 0;
        }
    }

    public static String switchToString(int a) {
        String s;
        switch (a) {
            case 1: s = "one"; break;
            case 2: s = "two"; break;
            case 3: s = "three"; break;
            case 10: s = "ten"; break;
            default: s = null;
        }
        return s;
    }
}
