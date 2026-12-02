package com.peregrine.fx;

/** tableswitch (dense), lookupswitch (sparse), switch on enums (synthetic $SwitchMap class). */
public class Switches {
    public enum Color {
        RED("r"), GREEN("g"), BLUE("b") {
            @Override
            String code() { return "B!"; }
        };

        private final String tag;

        Color(String tag) { this.tag = tag; }

        String code() { return tag; }
    }

    public static String onEnum(Color c) {
        switch (c) {
            case RED:
                return "red";
            case GREEN:
                return "green " + c.code();
            default:
                return c.name();
        }
    }

    public static int dense(int x) {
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

    public static int sparse(int x) {
        switch (x) {
            case -100000: return 1;
            case 7: return 2;
            case 1000: return 3;
            case 65536: return 4;
            case Integer.MAX_VALUE: return 5;
            default: return 0;
        }
    }

    public static int onChar(char c) {
        switch (c) {
            case 'a': case 'e': case 'i': case 'o': case 'u':
                return 1;
            default:
                return 0;
        }
    }
}
