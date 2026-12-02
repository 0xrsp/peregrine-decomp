package com.peregrine.sem;

/** Longer real-world style algorithms: hashes, ciphers, codecs, sorting, number theory, a licence-key check. */
public final class Algo {
    private Algo() {}

    private static final int[] CRC_TABLE = new int[256];

    static {
        for (int n = 0; n < 256; n++) {
            int c = n;
            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
            CRC_TABLE[n] = c;
        }
    }

    public static int crc32(byte[] data) {
        int c = 0xFFFFFFFF;
        for (byte b : data) c = CRC_TABLE[(c ^ b) & 0xFF] ^ (c >>> 8);
        return ~c;
    }

    public static int crc32Bitwise(byte[] data) {
        int crc = -1;
        for (int i = 0; i < data.length; i++) {
            crc ^= data[i] & 0xFF;
            for (int k = 0; k < 8; k++) crc = (crc >>> 1) ^ (0xEDB88320 & -(crc & 1));
        }
        return ~crc;
    }

    public static int adler32(byte[] data) {
        int a = 1, b = 0;
        for (byte x : data) {
            a = (a + (x & 0xFF)) % 65521;
            b = (b + a) % 65521;
        }
        return (b << 16) | a;
    }

    public static int fnv1a(String s) {
        int h = 0x811C9DC5;
        for (int i = 0; i < s.length(); i++) {
            h ^= s.charAt(i);
            h *= 0x01000193;
        }
        return h;
    }

    public static long fnv1a64(byte[] data) {
        long h = 0xCBF29CE484222325L;
        for (byte b : data) {
            h ^= b & 0xFF;
            h *= 0x100000001B3L;
        }
        return h;
    }

    public static long murmurMix(long k) {
        k ^= k >>> 33;
        k *= 0xFF51AFD7ED558CCDL;
        k ^= k >>> 33;
        k *= 0xC4CEB9FE1A85EC53L;
        k ^= k >>> 33;
        return k;
    }

    public static int xorshift(int seed, int n) {
        int x = seed == 0 ? 1 : seed;
        for (int i = 0; i < n; i++) {
            x ^= x << 13;
            x ^= x >>> 17;
            x ^= x << 5;
        }
        return x;
    }

    private static final int[] MD5_K = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    };
    private static final int[] MD5_S = {7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21};

    public static byte[] md5(byte[] msg) {
        int len = msg.length;
        int blocks = (len + 8) / 64 + 1;
        byte[] buf = new byte[blocks * 64];
        System.arraycopy(msg, 0, buf, 0, len);
        buf[len] = (byte) 0x80;
        long bits = (long) len * 8;
        for (int i = 0; i < 8; i++) buf[buf.length - 8 + i] = (byte) (bits >>> (8 * i));
        int a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
        int[] m = new int[16];
        for (int blk = 0; blk < blocks; blk++) {
            for (int i = 0; i < 16; i++) {
                int o = blk * 64 + i * 4;
                m[i] = (buf[o] & 0xFF) | (buf[o + 1] & 0xFF) << 8 | (buf[o + 2] & 0xFF) << 16 | (buf[o + 3] & 0xFF) << 24;
            }
            int a = a0, b = b0, c = c0, d = d0;
            for (int i = 0; i < 64; i++) {
                int f, g;
                int round = i >>> 4;
                if (round == 0) {
                    f = (b & c) | (~b & d);
                    g = i;
                } else if (round == 1) {
                    f = (d & b) | (~d & c);
                    g = (5 * i + 1) & 15;
                } else if (round == 2) {
                    f = b ^ c ^ d;
                    g = (3 * i + 5) & 15;
                } else {
                    f = c ^ (b | ~d);
                    g = (7 * i) & 15;
                }
                int t = d;
                d = c;
                c = b;
                b = b + Integer.rotateLeft(a + f + MD5_K[i] + m[g], MD5_S[(round << 2) | (i & 3)]);
                a = t;
            }
            a0 += a;
            b0 += b;
            c0 += c;
            d0 += d;
        }
        byte[] out = new byte[16];
        int[] h = {a0, b0, c0, d0};
        for (int i = 0; i < 16; i++) out[i] = (byte) (h[i >> 2] >>> (8 * (i & 3)));
        return out;
    }

    private static final int[] SHA_K = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };

    public static byte[] sha256(byte[] msg) {
        int[] h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        int len = msg.length;
        int blocks = (len + 8) / 64 + 1;
        byte[] buf = new byte[blocks * 64];
        System.arraycopy(msg, 0, buf, 0, len);
        buf[len] = (byte) 0x80;
        long bits = (long) len << 3;
        for (int i = 0; i < 8; i++) buf[buf.length - 1 - i] = (byte) (bits >>> (8 * i));
        int[] w = new int[64];
        for (int blk = 0; blk < blocks; blk++) {
            for (int i = 0; i < 16; i++) {
                int o = blk * 64 + i * 4;
                w[i] = buf[o] << 24 | (buf[o + 1] & 0xFF) << 16 | (buf[o + 2] & 0xFF) << 8 | (buf[o + 3] & 0xFF);
            }
            for (int i = 16; i < 64; i++) {
                int s0 = Integer.rotateRight(w[i - 15], 7) ^ Integer.rotateRight(w[i - 15], 18) ^ (w[i - 15] >>> 3);
                int s1 = Integer.rotateRight(w[i - 2], 17) ^ Integer.rotateRight(w[i - 2], 19) ^ (w[i - 2] >>> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            int a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int i = 0; i < 64; i++) {
                int S1 = Integer.rotateRight(e, 6) ^ Integer.rotateRight(e, 11) ^ Integer.rotateRight(e, 25);
                int ch = (e & f) ^ (~e & g);
                int t1 = hh + S1 + ch + SHA_K[i] + w[i];
                int S0 = Integer.rotateRight(a, 2) ^ Integer.rotateRight(a, 13) ^ Integer.rotateRight(a, 22);
                int maj = (a & b) ^ (a & c) ^ (b & c);
                int t2 = S0 + maj;
                hh = g;
                g = f;
                f = e;
                e = d + t1;
                d = c;
                c = b;
                b = a;
                a = t1 + t2;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) out[i] = (byte) (h[i >> 2] >>> (24 - 8 * (i & 3)));
        return out;
    }

    public static long xtea(long block, int[] key) {
        int v0 = (int) (block >>> 32), v1 = (int) block;
        int sum = 0;
        final int delta = 0x9E3779B9;
        for (int i = 0; i < 32; i++) {
            v0 += (((v1 << 4) ^ (v1 >>> 5)) + v1) ^ (sum + key[sum & 3]);
            sum += delta;
            v1 += (((v0 << 4) ^ (v0 >>> 5)) + v0) ^ (sum + key[(sum >>> 11) & 3]);
        }
        return ((long) v0 << 32) | (v1 & 0xFFFFFFFFL);
    }

    public static long xteaDecrypt(long block, int[] key) {
        int v0 = (int) (block >>> 32), v1 = (int) block;
        final int delta = 0x9E3779B9;
        int sum = delta * 32;
        for (int i = 0; i < 32; i++) {
            v1 -= (((v0 << 4) ^ (v0 >>> 5)) + v0) ^ (sum + key[(sum >>> 11) & 3]);
            sum -= delta;
            v0 -= (((v1 << 4) ^ (v1 >>> 5)) + v1) ^ (sum + key[sum & 3]);
        }
        return ((long) v0 << 32) | (v1 & 0xFFFFFFFFL);
    }

    public static byte[] rc4(byte[] key, byte[] data) {
        int[] s = new int[256];
        for (int i = 0; i < 256; i++) s[i] = i;
        for (int i = 0, j = 0; i < 256; i++) {
            j = (j + s[i] + key[i % key.length]) & 0xFF;
            int t = s[i];
            s[i] = s[j];
            s[j] = t;
        }
        byte[] out = new byte[data.length];
        int i = 0, j = 0;
        for (int k = 0; k < data.length; k++) {
            i = (i + 1) & 0xFF;
            j = (j + s[i]) & 0xFF;
            int t = s[i];
            s[i] = s[j];
            s[j] = t;
            out[k] = (byte) (data[k] ^ s[(s[i] + s[j]) & 0xFF]);
        }
        return out;
    }

    private static final String B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    public static String base64(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i += 3) {
            int n = (data[i] & 0xFF) << 16;
            if (i + 1 < data.length) n |= (data[i + 1] & 0xFF) << 8;
            if (i + 2 < data.length) n |= data[i + 2] & 0xFF;
            sb.append(B64.charAt(n >>> 18)).append(B64.charAt((n >>> 12) & 63));
            sb.append(i + 1 < data.length ? B64.charAt((n >>> 6) & 63) : '=');
            sb.append(i + 2 < data.length ? B64.charAt(n & 63) : '=');
        }
        return sb.toString();
    }

    public static byte[] unbase64(String s) {
        int pad = s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0;
        byte[] out = new byte[s.length() / 4 * 3 - pad];
        int o = 0;
        for (int i = 0; i + 3 < s.length(); i += 4) {
            int n = 0;
            for (int k = 0; k < 4; k++) {
                char c = s.charAt(i + k);
                int v = c == '=' ? 0 : B64.indexOf(c);
                if (v < 0) throw new IllegalArgumentException("bad char");
                n = n << 6 | v;
            }
            for (int k = 2; k >= 0; k--) {
                if (o < out.length) out[o++] = (byte) (n >>> (8 * k));
            }
        }
        return out;
    }

    public static int[] quicksort(int[] a) {
        int[] r = a.clone();
        qs(r, 0, r.length - 1);
        return r;
    }

    private static void qs(int[] a, int lo, int hi) {
        while (lo < hi) {
            int p = a[(lo + hi) >>> 1];
            int i = lo, j = hi;
            while (i <= j) {
                while (a[i] < p) i++;
                while (a[j] > p) j--;
                if (i <= j) {
                    int t = a[i];
                    a[i] = a[j];
                    a[j] = t;
                    i++;
                    j--;
                }
            }
            if (j - lo < hi - i) {
                qs(a, lo, j);
                lo = i;
            } else {
                qs(a, i, hi);
                hi = j;
            }
        }
    }

    public static long[] insertionSortL(long[] a) {
        long[] r = new long[a.length];
        for (int i = 0; i < a.length; i++) {
            long v = a[i];
            int j = i - 1;
            while (j >= 0 && r[j] > v) {
                r[j + 1] = r[j];
                j--;
            }
            r[j + 1] = v;
        }
        return r;
    }

    public static int binarySearch(int[] sorted, int key) {
        int lo = 0, hi = sorted.length - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int v = sorted[mid];
            if (v < key) lo = mid + 1;
            else if (v > key) hi = mid - 1;
            else return mid;
        }
        return -(lo + 1);
    }

    public static int sieve(int n) {
        if (n < 2) return 0;
        byte[] composite = new byte[n + 1];
        int count = 0;
        long sum = 0;
        for (int i = 2; i <= n; i++) {
            if (composite[i] != 0) continue;
            count++;
            sum += i;
            for (long j = (long) i * i; j <= n; j += i) composite[(int) j] = 1;
        }
        return count * 7 + (int) (sum % 1000);
    }

    public static int matMul(int n) {
        int[][] a = new int[n][n], b = new int[n][n], c = new int[n][n];
        for (int i = 0; i < n; i++)
            for (int j = 0; j < n; j++) {
                a[i][j] = i + j;
                b[i][j] = i - j;
            }
        for (int i = 0; i < n; i++)
            for (int j = 0; j < n; j++) {
                int s = 0;
                for (int k = 0; k < n; k++) s += a[i][k] * b[k][j];
                c[i][j] = s;
            }
        int h = 0;
        for (int[] row : c) for (int v : row) h = h * 31 + v;
        return h;
    }

    public static double matMulD(int n) {
        double[][] a = new double[n][n];
        for (int i = 0; i < n; i++) for (int j = 0; j < n; j++) a[i][j] = 1.0 / (i + j + 1);
        double[][] c = new double[n][n];
        for (int i = 0; i < n; i++)
            for (int j = 0; j < n; j++) {
                double s = 0;
                for (int k = 0; k < n; k++) s += a[i][k] * a[k][j];
                c[i][j] = s;
            }
        double tr = 0;
        for (int i = 0; i < n; i++) tr += c[i][i];
        return tr;
    }

    public static String bigAdd(String a, String b) {
        StringBuilder sb = new StringBuilder();
        int i = a.length() - 1, j = b.length() - 1, carry = 0;
        while (i >= 0 || j >= 0 || carry != 0) {
            int s = carry;
            if (i >= 0) s += a.charAt(i--) - '0';
            if (j >= 0) s += b.charAt(j--) - '0';
            sb.append((char) ('0' + s % 10));
            carry = s / 10;
        }
        return sb.reverse().toString();
    }

    public static String bigMulSmall(String a, int m) {
        int[] digits = new int[a.length() + 12];
        int n = 0;
        long carry = 0;
        for (int i = a.length() - 1; i >= 0; i--) {
            long v = (long) (a.charAt(i) - '0') * m + carry;
            digits[n++] = (int) (v % 10);
            carry = v / 10;
        }
        while (carry > 0) {
            digits[n++] = (int) (carry % 10);
            carry /= 10;
        }
        while (n > 1 && digits[n - 1] == 0) n--;
        char[] out = new char[n];
        for (int i = 0; i < n; i++) out[i] = (char) ('0' + digits[n - 1 - i]);
        return new String(out);
    }

    public static long modPow(long base, long exp, long mod) {
        long r = 1 % mod;
        base %= mod;
        if (base < 0) base += mod;
        while (exp > 0) {
            if ((exp & 1) == 1) r = r * base % mod;
            base = base * base % mod;
            exp >>= 1;
        }
        return r;
    }

    public static int isqrt(long n) {
        if (n < 0) throw new IllegalArgumentException();
        long x = n, y = (x + 1) / 2;
        while (y < x) {
            x = y;
            y = (x + n / x) / 2;
        }
        return (int) x;
    }

    public static byte[] lzCompress(byte[] in) {
        byte[] out = new byte[in.length * 2 + 2];
        int o = 0, i = 0;
        while (i < in.length) {
            int bestLen = 0, bestOff = 0;
            int start = Math.max(0, i - 255);
            for (int j = start; j < i; j++) {
                int l = 0;
                while (l < 255 && i + l < in.length && in[j + l] == in[i + l]) l++;
                if (l > bestLen) {
                    bestLen = l;
                    bestOff = i - j;
                }
            }
            if (bestLen >= 3) {
                out[o++] = (byte) 0xFF;
                out[o++] = (byte) bestOff;
                out[o++] = (byte) bestLen;
                i += bestLen;
            } else {
                byte b = in[i++];
                if (b == (byte) 0xFF) {
                    out[o++] = (byte) 0xFF;
                    out[o++] = 0;
                } else {
                    out[o++] = b;
                }
            }
        }
        byte[] r = new byte[o];
        System.arraycopy(out, 0, r, 0, o);
        return r;
    }

    public static byte[] lzDecompress(byte[] in) {
        byte[] out = new byte[64];
        int o = 0;
        for (int i = 0; i < in.length; ) {
            byte b = in[i++];
            int need = 1;
            int off = 0, len = 0;
            if (b == (byte) 0xFF) {
                off = in[i++] & 0xFF;
                if (off != 0) {
                    len = in[i++] & 0xFF;
                    need = len;
                }
            }
            if (o + need > out.length) {
                byte[] bigger = new byte[(o + need) * 2];
                System.arraycopy(out, 0, bigger, 0, o);
                out = bigger;
            }
            if (b != (byte) 0xFF) out[o++] = b;
            else if (off == 0) out[o++] = (byte) 0xFF;
            else for (int k = 0; k < len; k++, o++) out[o] = out[o - off];
        }
        byte[] r = new byte[o];
        System.arraycopy(out, 0, r, 0, o);
        return r;
    }

    public static int levenshtein(String a, String b) {
        int[] prev = new int[b.length() + 1];
        int[] cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                cur[j] = Math.min(Math.min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            int[] t = prev;
            prev = cur;
            cur = t;
        }
        return prev[b.length()];
    }

    /** Key format "AAAA-BBBB-CCCC-DDDD" (A-Z, 0-9); the last char is a weighted checksum of the others mod 36. */
    public static boolean checkLicence(String key) {
        if (key == null || key.length() != 19) return false;
        int sum = 0, weight = 1, n = 0;
        int last = -1;
        for (int i = 0; i < 19; i++) {
            char c = key.charAt(i);
            if (i % 5 == 4) {
                if (c != '-') return false;
                continue;
            }
            int v;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'A' && c <= 'Z') v = c - 'A' + 10;
            else return false;
            if (i == 18) {
                last = v;
                break;
            }
            sum += v * weight;
            weight = weight * 3 % 37;
            n++;
        }
        return n == 15 && sum % 36 == last;
    }

    public static String makeLicence(int seed) {
        StringBuilder sb = new StringBuilder();
        int x = seed;
        int sum = 0, weight = 1;
        for (int i = 0; i < 15; i++) {
            x = x * 1103515245 + 12345;
            int v = (x >>> 16) % 36;
            if (i > 0 && i % 4 == 0) sb.append('-');
            sb.append((char) (v < 10 ? '0' + v : 'A' + v - 10));
            sum += v * weight;
            weight = weight * 3 % 37;
        }
        int c = sum % 36;
        sb.append((char) (c < 10 ? '0' + c : 'A' + c - 10));
        return sb.toString();
    }
}
