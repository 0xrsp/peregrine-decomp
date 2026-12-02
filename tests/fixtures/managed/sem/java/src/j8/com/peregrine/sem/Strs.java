package com.peregrine.sem;

/** String concatenation (StringBuilder in javac 8, invokedynamic recipes later), String / StringBuilder methods, boxing. */
public final class Strs {
    private Strs() {}

    public static String concat(int a, String s, long l) {
        char c = (char) ('a' + (a & 15));
        return "green " + a + s + "/" + l + c + '!' + (a > 0) + null;
    }

    public static String concatConst(int a) {
        final String k = "const";
        return k + "-" + 42 + "-" + a + "é中";
    }

    public static String builder(int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) {
            if (sb.length() > 0) sb.append(',');
            sb.append(i * i);
        }
        sb.append("|").append(-5L).append(true).append('x');
        return sb.toString();
    }

    public static String reverse(String s) {
        return new StringBuilder(s).reverse().toString();
    }

    public static int stringMethods(String s) {
        int r = s.length();
        r = r * 31 + s.indexOf('a');
        r = r * 31 + s.indexOf("lo");
        r = r * 31 + (s.isEmpty() ? 1 : 0);
        r = r * 31 + (s.startsWith("he") ? 1 : 0);
        r = r * 31 + (s.endsWith("o") ? 1 : 0);
        r = r * 31 + s.lastIndexOf('l');
        return r;
    }

    public static String substrings(String s, int i) {
        return s.substring(i) + "|" + s.substring(0, i) + "|" + s.replace('l', 'L').trim();
    }

    public static int stringHash(String s) {
        return s.hashCode() ^ s.concat("!").hashCode();
    }

    public static int compare(String a, String b) {
        int c = a.compareTo(b);
        return (c < 0 ? -1 : c > 0 ? 1 : 0) * 10 + (a.equals(b) ? 1 : 0) + (a.equalsIgnoreCase(b) ? 5 : 0);
    }

    public static int countVowels(String s) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ("aeiouAEIOU".indexOf(c) >= 0) n++;
        }
        return n;
    }

    public static boolean isPalindrome(String s) {
        int i = 0, j = s.length() - 1;
        while (i < j) {
            char a = s.charAt(i), b = s.charAt(j);
            if (!Character.isLetterOrDigit(a)) {
                i++;
                continue;
            }
            if (!Character.isLetterOrDigit(b)) {
                j--;
                continue;
            }
            if (Character.toLowerCase(a) != Character.toLowerCase(b)) return false;
            i++;
            j--;
        }
        return true;
    }

    public static String caesar(String s, int k) {
        char[] out = new char[s.length()];
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'a' && c <= 'z') c = (char) ('a' + ((c - 'a' + k) % 26 + 26) % 26);
            else if (c >= 'A' && c <= 'Z') c = (char) ('A' + ((c - 'A' + k) % 26 + 26) % 26);
            out[i] = c;
        }
        return new String(out);
    }

    public static String runLength(String s) {
        StringBuilder sb = new StringBuilder();
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            int j = i;
            while (j < s.length() && s.charAt(j) == c) j++;
            sb.append(j - i).append(c);
            i = j;
        }
        return sb.toString();
    }

    public static String hex(byte[] b) {
        final String digits = "0123456789abcdef";
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(digits.charAt((x >> 4) & 15));
            sb.append(digits.charAt(x & 15));
        }
        return sb.toString();
    }

    public static int sumCsv(String s) {
        int sum = 0;
        int start = 0;
        while (start <= s.length()) {
            int comma = s.indexOf(',', start);
            if (comma < 0) comma = s.length();
            String part = s.substring(start, comma).trim();
            if (!part.isEmpty()) sum += Integer.parseInt(part);
            start = comma + 1;
        }
        return sum;
    }

    public static String numbers(int a, long b) {
        return Integer.toString(a) + ";" + Integer.toHexString(a) + ";" + Long.toString(b) + ";" + Integer.toString(a, 7)
            + ";" + Long.toHexString(b) + ";" + Integer.toBinaryString(a & 0xFF) + ";" + String.valueOf(a * 2);
    }

    public static int boxing(int a) {
        Integer x = a;
        Integer y = Integer.valueOf(a + 1);
        Long l = (long) a;
        Object o = x;
        int r = x + y;
        if (o instanceof Integer) r += 1000;
        if (l.equals(Long.valueOf(a))) r += 20000;
        if (!x.equals(l)) r += 300000;
        r += x.compareTo(y);
        return r;
    }

    public static int unboxNull(int a) {
        Integer x = a > 0 ? Integer.valueOf(a) : null;
        return x;
    }

    public static double boxedDouble(double d) {
        Double x = d;
        Object o = x;
        return o instanceof Double ? x * 2 + (x.isNaN() ? 1 : 0) : 0;
    }

    public static String charOps(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isDigit(c)) sb.append((char) (c + 1));
            else if (Character.isUpperCase(c)) sb.append(Character.toLowerCase(c));
            else if (Character.isLowerCase(c)) sb.append(Character.toUpperCase(c));
            else sb.append('_');
        }
        return sb.toString();
    }

    public static String join(int n) {
        String r = "";
        for (int i = 0; i < n; i++) r += i + (i % 2 == 0 ? "e" : "o");
        return r;
    }

    public static int charAtFault(String s, int i) {
        return s.charAt(i);
    }

    public static byte[] utf8(String s) {
        byte[] out = new byte[s.length() * 3];
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x80) out[n++] = (byte) c;
            else if (c < 0x800) {
                out[n++] = (byte) (0xC0 | c >> 6);
                out[n++] = (byte) (0x80 | (c & 0x3F));
            } else {
                out[n++] = (byte) (0xE0 | c >> 12);
                out[n++] = (byte) (0x80 | ((c >> 6) & 0x3F));
                out[n++] = (byte) (0x80 | (c & 0x3F));
            }
        }
        byte[] r = new byte[n];
        System.arraycopy(out, 0, r, 0, n);
        return r;
    }
}
