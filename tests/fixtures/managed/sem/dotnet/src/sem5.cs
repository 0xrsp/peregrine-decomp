// Semantic fixture, C# 5 (builds with the in-box .NET Framework csc and with Roslyn): integer / unsigned / checked
// arithmetic, every conversion, compares with NaN, switches, loops, arrays, strings, structs, pointers, objects, EH and
// algorithms. Every public static method named in cases_sem5.txt is deterministic and keeps no state between calls;
// tools/managed_fixtures/gen_sem_dotnet.ps1 runs the cases on the real runtime (semrun.cs) and writes the truth file
// next to each build (docs/MANAGED.md section 5, tests/vl_eval.h).
using System;
using System.Collections.Generic;
using System.Text;

namespace Peregrine.Sem
{
    public static class Arith
    {
        public static int AddWrap(int a, int b) { return a + b; }
        public static int SubWrap(int a, int b) { return a - b; }
        public static int MulWrap(int a, int b) { return a * b; }
        public static long MulWide(int a, int b) { return (long)a * b; }
        public static int DivS(int a, int b) { return a / b; }
        public static int RemS(int a, int b) { return a % b; }
        public static uint DivU(uint a, uint b) { return a / b; }
        public static uint RemU(uint a, uint b) { return a % b; }
        public static long DivL(long a, long b) { return a / b; }
        public static long RemL(long a, long b) { return a % b; }
        public static ulong DivUL(ulong a, ulong b) { return a / b; }
        public static ulong RemUL(ulong a, ulong b) { return a % b; }
        public static int Shl(int a, int s) { return a << s; }
        public static int Shr(int a, int s) { return a >> s; }
        public static uint ShrU(uint a, int s) { return a >> s; }
        public static long ShlL(long a, int s) { return a << s; }
        public static long ShrL(long a, int s) { return a >> s; }
        public static ulong ShrUL(ulong a, int s) { return a >> s; }
        public static int ShiftConst(int a) { return (a << 3) ^ (int)((uint)a >> 29) ^ (a >> 7) ^ (a << 31); }
        public static int NegNot(int a) { return -a ^ (~a << 1); }

        public static int CheckedAdd(int a, int b) { return checked(a + b); }
        public static int CheckedSub(int a, int b) { return checked(a - b); }
        public static int CheckedMul(int a, int b) { return checked(a * b); }
        public static uint CheckedAddU(uint a, uint b) { return checked(a + b); }
        public static uint CheckedSubU(uint a, uint b) { return checked(a - b); }
        public static uint CheckedMulU(uint a, uint b) { return checked(a * b); }
        public static long CheckedMulL(long a, long b) { return checked(a * b); }
        public static ulong CheckedAddUL(ulong a, ulong b) { return checked(a + b); }
        public static int CheckedNeg(int a) { return checked(-a); }

        public static int Compares(int a, int b)
        {
            int r = 0;
            if (a < b) r |= 1;
            if (a <= b) r |= 2;
            if (a > b) r |= 4;
            if (a >= b) r |= 8;
            if (a == b) r |= 16;
            if (a != b) r |= 32;
            return r;
        }

        public static int ComparesU(uint a, uint b)
        {
            int r = 0;
            if (a < b) r |= 1;
            if (a <= b) r |= 2;
            if (a > b) r |= 4;
            if (a >= b) r |= 8;
            if (a == b) r |= 16;
            if (a != b) r |= 32;
            return r;
        }

        public static int ComparesL(long a, long b)
        {
            int r = 0;
            if (a < b) r |= 1;
            if (a <= b) r |= 2;
            if (a > b) r |= 4;
            if (a >= b) r |= 8;
            return r;
        }

        public static int ComparesUL(ulong a, ulong b)
        {
            int r = 0;
            if (a < b) r |= 1;
            if (a <= b) r |= 2;
            if (a > b) r |= 4;
            if (a >= b) r |= 8;
            return r;
        }

        // Expression forms (clt / cgt / ceq, .un for unsigned) instead of branches.
        public static int CompareValues(int a, int b)
        {
            bool lt = a < b, gt = a > b, le = a <= b, ge = a >= b, eq = a == b;
            return (lt ? 1 : 0) | (gt ? 2 : 0) | (le ? 4 : 0) | (ge ? 8 : 0) | (eq ? 16 : 0);
        }

        public static int CompareValuesU(uint a, uint b)
        {
            bool lt = a < b, gt = a > b, le = a <= b, ge = a >= b;
            return (lt ? 1 : 0) | (gt ? 2 : 0) | (le ? 4 : 0) | (ge ? 8 : 0);
        }

        // NaN: every ordered compare is false, the negated forms (bge.un / blt.un / clt.un ...) true.
        public static int ComparesD(double a, double b)
        {
            int r = 0;
            if (a < b) r |= 1;
            if (a <= b) r |= 2;
            if (a > b) r |= 4;
            if (a >= b) r |= 8;
            if (a == b) r |= 16;
            if (a != b) r |= 32;
            if (!(a < b)) r |= 64;
            if (!(a <= b)) r |= 128;
            if (!(a > b)) r |= 256;
            if (!(a >= b)) r |= 512;
            return r;
        }

        public static int CompareValuesD(double a, double b)
        {
            bool lt = a < b, gt = a > b, le = a <= b, ge = a >= b, eq = a == b, nlt = !(a < b), ngt = !(a > b);
            return (lt ? 1 : 0) | (gt ? 2 : 0) | (le ? 4 : 0) | (ge ? 8 : 0) | (eq ? 16 : 0) | (nlt ? 32 : 0) | (ngt ? 64 : 0);
        }

        public static int ComparesF(float a, float b)
        {
            int r = 0;
            if (a < b) r |= 1;
            if (a <= b) r |= 2;
            if (a > b) r |= 4;
            if (a >= b) r |= 8;
            if (a == b) r |= 16;
            if (!(a < b)) r |= 64;
            if (!(a >= b)) r |= 512;
            return r;
        }

        public static double FloatOps(double a, double b) { return a * b + a / b - a % b; }
        public static float FloatOpsF(float a, float b) { return a * b + a / b - a % b; }
        public static double FloatDiv(double a, double b) { return a / b; }
        public static double FloatNeg(double a) { return -a * 0.5 + 1.0; }

        public static uint Rotl(uint x, int n) { return (x << n) | (x >> (32 - n)); }

        public static int PopCount(uint x)
        {
            int c = 0;
            while (x != 0) { x &= x - 1; c++; }
            return c;
        }

        public static int Abs(int a) { return a < 0 ? -a : a; }
        public static int Clamp(int x, int lo, int hi) { return x < lo ? lo : x > hi ? hi : x; }
        public static long Mix64(long a, long b) { return (a * 0x5DEECE66DL + b) ^ (a >> 17) ^ (b << 5); }

        public static ulong XorShift(ulong x)
        {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            return x;
        }

        public static int MathCalls(int a, int b)
        {
            return Math.Max(a, b) * 3 + Math.Min(a, b) + Math.Abs(a % 1000) + (int)Math.Sqrt((double)(b & 0xFFFF));
        }
    }

    public static class Conv
    {
        public static int ToSByte(int x) { return (sbyte)x; }
        public static int ToByte(int x) { return (byte)x; }
        public static int ToShort(int x) { return (short)x; }
        public static int ToUShort(int x) { return (ushort)x; }
        public static int ToChar(int x) { return (char)x; }
        public static int LongToInt(long x) { return (int)x; }
        public static uint ULongToUInt(ulong x) { return (uint)x; }
        public static long IntToLong(int x) { return x; }
        public static long UIntToLong(uint x) { return x; }
        public static ulong IntToULong(int x) { return (ulong)x; }
        public static int LongToByteInt(long x) { return (byte)x + (sbyte)x * 1000; }

        public static int DoubleToInt(double d) { return (int)d; }
        public static long DoubleToLong(double d) { return (long)d; }
        public static uint DoubleToUInt(double d) { return (uint)d; }
        public static ulong DoubleToULong(double d) { return (ulong)d; }
        public static int DoubleToShort(double d) { return (short)d; }
        public static int DoubleToByte(double d) { return (byte)d; }
        public static int FloatToInt(float f) { return (int)f; }
        public static float DoubleToFloat(double d) { return (float)d; }
        public static double FloatToDouble(float f) { return f; }
        public static double IntToDouble(int x) { return x; }
        public static double UIntToDouble(uint x) { return x; }
        public static double LongToDouble(long x) { return x; }
        public static double ULongToDouble(ulong x) { return x; }
        public static float LongToFloat(long x) { return x; }
        public static float ULongToFloat(ulong x) { return x; }
        public static float IntToFloat(int x) { return x; }

        public static int CheckedDoubleToInt(double d) { return checked((int)d); }
        public static uint CheckedDoubleToUInt(double d) { return checked((uint)d); }
        public static long CheckedDoubleToLong(double d) { return checked((long)d); }
        public static ulong CheckedDoubleToULong(double d) { return checked((ulong)d); }
        public static int CheckedLongToInt(long x) { return checked((int)x); }
        public static int CheckedLongToByte(long x) { return checked((byte)x); }
        public static int CheckedIntToSByte(int x) { return checked((sbyte)x); }
        public static int CheckedIntToShort(int x) { return checked((short)x); }
        public static uint CheckedIntToUInt(int x) { return checked((uint)x); }
        public static int CheckedUIntToInt(uint x) { return checked((int)x); }
        public static long CheckedULongToLong(ulong x) { return checked((long)x); }
        public static ulong CheckedLongToULong(long x) { return checked((ulong)x); }
        public static int CheckedIntToChar(int x) { return checked((char)x); }
        public static int CheckedULongToUShort(ulong x) { return checked((ushort)x); }
        public static int CheckedUIntToByte(uint x) { return checked((byte)x); }

        public static int Truncations(int x)
        {
            byte b = (byte)x;
            sbyte sb = (sbyte)x;
            short s = (short)x;
            ushort us = (ushort)x;
            char c = (char)(x >> 3);
            return b + sb * 3 + s * 5 + us * 7 + c * 11;
        }

        public static long SignMix(int a, uint b) { return a + b; }

        public static int ByteArith(int a, int b)
        {
            byte x = (byte)a, y = (byte)b;
            byte z = (byte)(x + y);
            sbyte w = (sbyte)(x - y);
            short m = (short)(x * y * 3);
            return z * 100000 + w * 1000 + m;
        }

        public static int CharArith(int a)
        {
            char c = (char)a;
            c++;
            c += (char)3;
            return c + (c > 'z' ? 1000000 : 0);
        }
    }

    public static class Flow
    {
        public static int Ternary(int a, int b)
        {
            return a > b ? (a > 2 * b ? 1 : 2) : (a == b ? 3 : b > 100 ? 4 : 5);
        }

        public static int ShortCircuit(int a, int b)
        {
            int r = 0;
            if (a > 0 && b > 0 || a < -5 && !(b == 3)) r |= 1;
            if (a == 0 || b / a > 2) r |= 2;
            if (a != 0 && b % a == 0) r |= 4;
            bool t = a > b ^ b > 10;
            if (t) r |= 8;
            bool u = (a & 1) == 0 | b < 0;
            if (u && !t) r |= 16;
            return r;
        }

        public static int Dense(int x)
        {
            switch (x)
            {
                case 0: return 10;
                case 1: return 11;
                case 2: return 12;
                case 3: return 13;
                case 4: return 14;
                case 5: return 15;
                case 6: return 16;
                case 7: return 17;
                default: return -99;
            }
        }

        // Holes (3, 6) go to the default; 2 and 5 share a body.
        public static int Holes(int x)
        {
            switch (x)
            {
                case 0: return 100;
                case 1: return 101;
                case 2:
                case 5: return 102;
                case 4: return 104;
                case 7: return 107;
                default: return 7;
            }
        }

        public static int Sparse(int x)
        {
            switch (x)
            {
                case -1000000: return 1;
                case -5: return 2;
                case 1: return 3;
                case 10: return 4;
                case 100: return 5;
                case 1000: return 6;
                case 65536: return 7;
                case int.MaxValue: return 8;
                case int.MinValue: return 9;
                default: return 0;
            }
        }

        public static int Negative(int x)
        {
            switch (x)
            {
                case -3: return 30;
                case -2: return 20;
                case -1: return 10;
                case 0: return 0;
                case 1: return -10;
                case 2: return -20;
                default: return 99;
            }
        }

        public static int Fallthrough(int x)
        {
            int r = 1;
            switch (x)
            {
                case 1: r += 10; break;
                case 2: r += 20; goto case 1;
                case 3: r *= 3; goto default;
                default: r -= 5; break;
                case 9: r = 0; break;
                case 4: return -4;
            }
            return r;
        }

        public static int SwitchInLoop(int n)
        {
            int acc = 0;
            for (int i = 0; i < n; i++)
            {
                switch (i % 5)
                {
                    case 0: acc += 1; break;
                    case 1: acc *= 2; break;
                    case 2: continue;
                    case 3: acc -= 3; break;
                    default: if (acc > 100) return acc; break;
                }
                acc ^= i;
            }
            return acc;
        }

        public static int LongSwitch(long x)
        {
            switch (x)
            {
                case 0: return 1;
                case 1: return 2;
                case 2: return 3;
                case 3: return 4;
                case 5000000000L: return 5;
                case -1L: return 6;
                default: return 0;
            }
        }

        public static int StrSwitch(string s)
        {
            switch (s)
            {
                case "alpha": return 1;
                case "beta": return 2;
                case "gamma": return 3;
                case "delta": return 4;
                case "epsilon": return 5;
                case "zeta": return 6;
                case "eta": return 7;
                case "": return 8;
                case null: return 9;
                default: return -1;
            }
        }

        public static int SmallStrSwitch(string s)
        {
            switch (s)
            {
                case "on": return 1;
                case "off": return 0;
                default: return s == null ? -2 : s.Length;
            }
        }

        public static int CharSwitch(char c)
        {
            switch (c)
            {
                case 'a': case 'e': case 'i': case 'o': case 'u': return 1;
                case ' ': return 2;
                case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9': return 3;
                default: return c >= 'A' && c <= 'Z' ? 4 : 0;
            }
        }

        public static int NestedGoto(int n)
        {
            int found = -1;
            for (int i = 0; i < n; i++)
            {
                for (int j = 0; j < n; j++)
                {
                    if (i * j == n + 3) { found = i * 100 + j; goto done; }
                    if (j > i) break;
                }
            }
        done:
            return found;
        }

        public static int Labels(int x)
        {
            int r = 0;
        top:
            r += x;
            x -= 3;
            if (x > 0) goto top;
            if (r > 20) goto big;
            return r;
        big:
            return -r;
        }

        public static int Collatz(int n)
        {
            int steps = 0;
            long x = n;
            if (x <= 0) return -1;
            do
            {
                x = (x & 1) == 0 ? x / 2 : 3 * x + 1;
                steps++;
            } while (x != 1 && steps < 1000);
            return steps;
        }

        public static int WhileContinue(int n)
        {
            int s = 0, i = 0;
            while (i < n)
            {
                i++;
                if (i % 3 == 0) continue;
                if (i > 50) break;
                s += i;
            }
            return s;
        }

        public static int ForeachArr(int[] a)
        {
            int s = 0;
            foreach (int v in a) s = s * 31 + v;
            return s;
        }

        public static int ForeachStr(string s)
        {
            int n = 0;
            foreach (char c in s)
                if (c >= '0' && c <= '9') n++;
            return n;
        }

        public static long Fib(int n)
        {
            long a = 0, b = 1;
            for (int i = 0; i < n; i++) { long t = a + b; a = b; b = t; }
            return a;
        }

        public static int Gcd(int a, int b) { return b == 0 ? a : Gcd(b, a % b); }

        public static int Ackermann(int m, int n)
        {
            if (m == 0) return n + 1;
            if (n == 0) return Ackermann(m - 1, 1);
            return Ackermann(m - 1, Ackermann(m, n - 1));
        }

        public static long FactChecked(int n)
        {
            long r = 1;
            for (int i = 2; i <= n; i++) r = checked(r * i);
            return r;
        }

        public static bool IsLeap(int y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }

        public static int Digits(ulong x)
        {
            int n = 0;
            do { n++; x /= 10; } while (x != 0);
            return n;
        }

        public static int BackwardsLoop(int n)
        {
            int s = 0;
            for (int i = n; i-- > 0;)
            {
                if ((i & 3) == 3) continue;
                s = s * 2 + i;
                if (s > 1000000) break;
            }
            return s;
        }
    }

    public static class Arrays
    {
        public static long ArrayKinds(int n)
        {
            byte[] b = new byte[n];
            sbyte[] sb = new sbyte[n];
            short[] s = new short[n];
            ushort[] us = new ushort[n];
            char[] c = new char[n];
            int[] i = new int[n];
            uint[] u = new uint[n];
            long[] l = new long[n];
            ulong[] ul = new ulong[n];
            float[] f = new float[n];
            double[] d = new double[n];
            bool[] bo = new bool[n];
            for (int k = 0; k < n; k++)
            {
                int v = k * 37 - 50;
                b[k] = (byte)v;
                sb[k] = (sbyte)v;
                s[k] = (short)(v * 300);
                us[k] = (ushort)(v * 300);
                c[k] = (char)(v + 70);
                i[k] = v * 100000;
                u[k] = (uint)v;
                l[k] = (long)v << 35;
                ul[k] = (ulong)v;
                f[k] = v * 0.5f;
                d[k] = v * 0.25;
                bo[k] = (v & 1) != 0;
            }
            long r = 0;
            for (int k = 0; k < n; k++)
                r = r * 3 + b[k] + sb[k] + s[k] + us[k] + c[k] + i[k] + (long)u[k] + l[k] + (long)ul[k] + (long)f[k] + (long)d[k] + (bo[k] ? 1 : 0);
            return r;
        }

        public static int Index(int[] a, int i) { return a[i]; }
        public static int Length(int[] a) { return a.Length; }
        public static int NewLength(int n) { return new int[n].Length; }

        public static int Pascal(int n)
        {
            int[][] t = new int[n][];
            for (int i = 0; i < n; i++)
            {
                t[i] = new int[i + 1];
                t[i][0] = 1;
                t[i][i] = 1;
                for (int j = 1; j < i; j++) t[i][j] = t[i - 1][j - 1] + t[i - 1][j];
            }
            int s = 0;
            foreach (int[] row in t) s = s * 7 + row[row.Length / 2];
            return s;
        }

        public static int Rect(int n)
        {
            int[,] m = new int[n, n + 1];
            for (int i = 0; i < n; i++)
                for (int j = 0; j <= n; j++) m[i, j] = i * j - j;
            int s = 0;
            for (int i = 0; i < n; i++)
                for (int j = 0; j <= n; j++) s += m[i, j] * (i + 1);
            return s + m.GetLength(1) * 1000 + m.Length;
        }

        public static long Rect3(int n)
        {
            long[,,] m = new long[n, 2, 3];
            for (int i = 0; i < n; i++)
                for (int j = 0; j < 2; j++)
                    for (int k = 0; k < 3; k++) m[i, j, k] = (long)i << (j * 8 + k);
            long s = 0;
            foreach (long v in m) s = s * 5 + v;
            return s;
        }

        static readonly int[] Primes = { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97 };
        static readonly byte[] Sbox = { 0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
                                        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0 };
        static readonly long[] Big = { 1L << 40, -3, 5000000000L, long.MinValue, long.MaxValue, 0x123456789ABCDEFL, -77, 99 };

        public static int TableLookup(int i) { return Primes[i]; }
        public static int SboxMix(int x) { return Sbox[x & 31] ^ Sbox[(x >> 5) & 31]; }
        public static long BigLookup(int i) { return Big[i & 7] >> (i >> 3); }

        public static int LocalInit(int i)
        {
            short[] t = { 10, -20, 30, -40, 50, -60, 70, -80, 90, -100, 110, -120 };
            return t[i % t.Length] * i;
        }

        public static int[] ReverseCopy(int[] a)
        {
            int[] r = new int[a.Length];
            for (int i = 0; i < a.Length; i++) r[a.Length - 1 - i] = a[i];
            return r;
        }

        public static int[] BubbleSort(int[] a)
        {
            int[] r = (int[])a.Clone();
            for (int i = 0; i < r.Length; i++)
                for (int j = 0; j + 1 < r.Length - i; j++)
                    if (r[j] > r[j + 1]) { int t = r[j]; r[j] = r[j + 1]; r[j + 1] = t; }
            return r;
        }

        public static long SumLongs(long[] a)
        {
            long s = 0;
            for (int i = 0; i < a.Length; i++) s += a[i];
            return s;
        }

        public static long[] PrefixSums(long[] a)
        {
            long[] r = new long[a.Length + 1];
            for (int i = 0; i < a.Length; i++) r[i + 1] = r[i] + a[i];
            return r;
        }

        public static byte[] XorBytes(byte[] a, int k)
        {
            byte[] r = new byte[a.Length];
            for (int i = 0; i < a.Length; i++) r[i] = (byte)(a[i] ^ k ^ i);
            return r;
        }

        public static int[] CopyResize(int[] a, int n)
        {
            int[] r = new int[n];
            Array.Copy(a, r, Math.Min(a.Length, n));
            return r;
        }

        public static double DoubleArr(int n)
        {
            double[] d = new double[n];
            for (int i = 0; i < n; i++) d[i] = i * 1.5 - (i > 0 ? d[i - 1] : 0);
            double s = 0;
            foreach (double v in d) s += v;
            return s;
        }

        public static int BytesSigned(byte[] a)
        {
            int s = 0;
            for (int i = 0; i < a.Length; i++) s = s * 3 + (sbyte)a[i] + a[i];
            return s;
        }
    }

    public static class Strs
    {
        public static string ConcatNum(string a, int b) { return a + b + "!"; }
        public static string Concat4(string a, string b, string c, string d) { return a + "-" + b + c + d; }
        public static int Len(string s) { return s.Length; }
        public static int CharAt(string s, int i) { return s[i]; }

        public static string Rev(string s)
        {
            char[] c = new char[s.Length];
            for (int i = 0; i < s.Length; i++) c[s.Length - 1 - i] = s[i];
            return new string(c);
        }

        public static int Vowels(string s)
        {
            int n = 0;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u') n++;
            }
            return n;
        }

        public static int Cmp(string a, string b)
        {
            int r = string.CompareOrdinal(a, b);
            return r < 0 ? -1 : r > 0 ? 1 : 0;
        }

        public static int Eq(string a, string b)
        {
            return (a == b ? 1 : 0) + (a != b ? 4 : 0) + (string.Equals(a, b) ? 2 : 0) + (string.IsNullOrEmpty(a) ? 8 : 0);
        }

        public static string Sub(string s, int i, int n) { return s.Substring(i, n); }
        public static int Find(string s, string t) { return s.IndexOf(t, StringComparison.Ordinal); }
        public static int FindChar(string s, char c) { return s.IndexOf(c) * 100 + s.LastIndexOf(c); }

        public static string Upper(string s)
        {
            StringBuilder sb = new StringBuilder(s.Length);
            foreach (char c in s) sb.Append(c >= 'a' && c <= 'z' ? (char)(c - 32) : c);
            return sb.ToString();
        }

        public static string Itoa(int x)
        {
            if (x == 0) return "0";
            long v = x;
            bool neg = v < 0;
            if (neg) v = -v;
            char[] buf = new char[12];
            int p = buf.Length;
            while (v > 0) { buf[--p] = (char)('0' + v % 10); v /= 10; }
            if (neg) buf[--p] = '-';
            return new string(buf, p, buf.Length - p);
        }

        public static string ToStr(int x) { return x.ToString(); }
        public static string ToStrL(long x) { return x.ToString() + "/" + ((uint)x).ToString(); }

        public static string Join(int[] a)
        {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < a.Length; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append(a[i]);
            }
            return sb.ToString();
        }

        public static string Repeat(string s, int n)
        {
            string r = "";
            for (int i = 0; i < n; i++) r += s;
            return r;
        }

        public static string Replace(string s) { return s.Replace("ab", "X").Replace('c', 'C'); }

        public static int ParseInt(string s)
        {
            int i = 0, sign = 1, r = 0;
            if (s.Length > 0 && s[0] == '-') { sign = -1; i = 1; }
            for (; i < s.Length; i++)
            {
                int d = s[i] - '0';
                if (d < 0 || d > 9) throw new FormatException();
                r = checked(r * 10 + d);
            }
            return r * sign;
        }

        public static string Caesar(string s, int k)
        {
            char[] c = s.ToCharArray();
            for (int i = 0; i < c.Length; i++)
            {
                if (c[i] >= 'a' && c[i] <= 'z') c[i] = (char)('a' + (c[i] - 'a' + k % 26 + 26) % 26);
                else if (c[i] >= 'A' && c[i] <= 'Z') c[i] = (char)('A' + (c[i] - 'A' + k % 26 + 26) % 26);
            }
            return new string(c);
        }

        public static string Hex(byte[] b)
        {
            const string digits = "0123456789abcdef";
            char[] c = new char[b.Length * 2];
            for (int i = 0; i < b.Length; i++)
            {
                c[2 * i] = digits[b[i] >> 4];
                c[2 * i + 1] = digits[b[i] & 15];
            }
            return new string(c);
        }

        public static byte[] Utf8(string s)
        {
            List<byte> r = new List<byte>();
            foreach (char ch in s)
            {
                int c = ch;
                if (c < 0x80) r.Add((byte)c);
                else if (c < 0x800) { r.Add((byte)(0xC0 | c >> 6)); r.Add((byte)(0x80 | c & 0x3F)); }
                else { r.Add((byte)(0xE0 | c >> 12)); r.Add((byte)(0x80 | (c >> 6) & 0x3F)); r.Add((byte)(0x80 | c & 0x3F)); }
            }
            return r.ToArray();
        }

        public static string Trim(string s) { return "[" + s.Trim() + "]" + s.ToUpperInvariant() + s.ToLowerInvariant(); }
    }

    public struct Pt
    {
        public int X, Y;
        public Pt(int x, int y) { X = x; Y = y; }
        public int Dot(Pt o) { return X * o.X + Y * o.Y; }
        public void Scale(int k) { X *= k; Y *= k; }
    }

    public struct Big3
    {
        public long A;
        public int B;
        public byte C;
    }

    public static class Structs
    {
        static void Bump(Pt p) { p.X += 100; }
        static void BumpRef(ref Pt p) { p.X += 100; p.Y = -p.Y; }
        static bool TryDiv(int a, int b, out int q)
        {
            if (b == 0) { q = 0; return false; }
            q = a / b;
            return true;
        }
        static void Swap(ref int a, ref int b) { int t = a; a = b; b = t; }
        static Big3 MakeBig(int k) { Big3 r; r.A = (long)k << 33; r.B = -k; r.C = (byte)k; return r; }

        public static int ByValue(int x, int y)
        {
            Pt a = new Pt(x, y);
            Pt b = a;
            b.X += 10;
            Bump(a);
            return a.X * 1000 + b.X * 10 + a.Dot(b);
        }

        public static int ByRef(int x, int y)
        {
            Pt a = new Pt(x, y);
            BumpRef(ref a);
            a.Scale(3);
            return a.X * 1000 + a.Y;
        }

        public static int OutParam(int a, int b)
        {
            int q;
            return TryDiv(a, b, out q) ? q : -12345;
        }

        public static int SwapRef(int a, int b)
        {
            Swap(ref a, ref b);
            return a * 100 + b;
        }

        public static int StructArray(int n)
        {
            Pt[] ps = new Pt[n];
            for (int i = 0; i < n; i++) { ps[i].X = i; ps[i].Y = i * i; }
            int s = 0;
            foreach (Pt p in ps) s += p.X * p.Y;
            ps[0].Scale(5);
            return s + ps[0].X;
        }

        public static long DefaultStruct(int k)
        {
            Pt p = default(Pt);
            p.Y = k;
            Pt[] arr = new Pt[2];
            arr[1] = p;
            return arr[0].X + arr[1].Y;
        }

        public static long BigStruct(int k)
        {
            Big3 b = MakeBig(k);
            Big3 c = b;
            c.B += 5;
            return b.A + b.B * 7 + c.B + c.C;
        }

        public static int RefElem(int[] a)
        {
            Swap(ref a[0], ref a[a.Length - 1]);
            return a[0] * 1000 + a[a.Length - 1];
        }
    }

    public static unsafe class Ptrs
    {
        public static int Stackalloc(int n)
        {
            int* p = stackalloc int[16];
            for (int i = 0; i < 16; i++) p[i] = i * n;
            int s = 0;
            for (int* q = p; q < p + 16; q++) s += *q;
            return s;
        }

        public static int Bytes(int x)
        {
            byte* p = (byte*)&x;
            return p[0] * 1000000 + p[1] * 1000 + p[3];
        }

        public static int FixedSum(byte[] a)
        {
            int s = 0;
            fixed (byte* p = a)
            {
                for (int i = 0; i < a.Length; i++) s += p[i] * (i + 1);
            }
            return s;
        }

        public static long PtrDiff(int n)
        {
            long* p = stackalloc long[8];
            long* q = p + (n & 7);
            return (q - p) * 10 + sizeof(long);
        }

        public static int FloatBits(float f) { return *(int*)&f; }
        public static long DoubleBits(double d) { return *(long*)&d; }

        public static int StructPtr(int x)
        {
            Pt p = new Pt(x, x + 1);
            Pt* pp = &p;
            pp->Y *= 2;
            (*pp).X -= 1;
            return pp->X + pp->Y;
        }

        public static int ShortView(int x)
        {
            short* s = stackalloc short[4];
            *(int*)s = x;
            *(int*)(s + 2) = ~x;
            return s[0] + s[1] * 3 + s[2] * 5 + (ushort)s[3];
        }
    }

    public abstract class Shape
    {
        public abstract int Area();
        public virtual int Sides() { return 0; }
        public int Describe() { return Area() * 10 + Sides(); }
    }

    public class Sq : Shape
    {
        int s;
        public Sq(int s) { this.s = s; }
        public override int Area() { return s * s; }
        public override int Sides() { return 4; }
    }

    public class Rc : Sq
    {
        int w;
        public Rc(int s, int w) : base(s) { this.w = w; }
        public override int Area() { return base.Area() + w; }
    }

    public class Tri : Shape
    {
        int b, h;
        public Tri(int b, int h) { this.b = b; this.h = h; }
        public override int Area() { return b * h / 2; }
        public override int Sides() { return 3; }
    }

    public interface IOp { int Apply(int x); }
    public class AddOp : IOp { int k; public AddOp(int k) { this.k = k; } public int Apply(int x) { return x + k; } }
    public class MulOp : IOp { int k; public MulOp(int k) { this.k = k; } public int Apply(int x) { return x * k; } }

    public class Counter
    {
        int n;
        public int Value { get { return n; } set { n = value < 0 ? 0 : value; } }
        public int Auto { get; set; }
        public int this[int i] { get { return n * i; } }
    }

    public class Box<T>
    {
        public T Item;
        public Box(T t) { Item = t; }
        public T Get() { return Item; }
    }

    public class MyEx : Exception
    {
        public int Code;
        public MyEx(int code) : base("my") { Code = code; }
    }

    public delegate int BinOp(int a, int b);

    static class Tables
    {
        public static readonly int[] Squares;
        static Tables()
        {
            Squares = new int[10];
            for (int i = 0; i < 10; i++) Squares[i] = i * i + 1;
        }
    }

    public static class Objs
    {
        public static int Virt(int k, int s)
        {
            Shape sh;
            if (k == 0) sh = new Sq(s);
            else if (k == 1) sh = new Rc(s, k);
            else sh = new Tri(s, k);
            return sh.Describe();
        }

        public static int Iface(int x, int k)
        {
            IOp[] ops = { new AddOp(k), new MulOp(k), new AddOp(-1) };
            foreach (IOp o in ops) x = o.Apply(x);
            return x;
        }

        public static int Props(int v)
        {
            Counter c = new Counter();
            c.Value = v;
            c.Auto = c.Value * 2;
            c.Value -= 3;
            return c.Value * 100 + c.Auto + c[3];
        }

        static T Max<T>(T a, T b) where T : IComparable<T> { return a.CompareTo(b) >= 0 ? a : b; }

        public static int Generic(int a, int b)
        {
            Box<int> x = new Box<int>(a);
            Box<string> y = new Box<string>("q" + b);
            return Max(x.Get(), b) + y.Get().Length * 1000 + (int)Max<long>(a, 7);
        }

        public static int ListOps(int n)
        {
            List<int> l = new List<int>();
            for (int i = 0; i < n; i++) l.Add(i * i % 7);
            l.Sort();
            l.Remove(4);
            int s = 0;
            for (int i = 0; i < l.Count; i++) s = s * 3 + l[i];
            return s + l.IndexOf(2) * 1000;
        }

        public static int DictOps(int n)
        {
            Dictionary<int, int> d = new Dictionary<int, int>();
            for (int i = 0; i < n; i++)
            {
                int k = i % 5, v;
                d[k] = d.TryGetValue(k, out v) ? v + i : i;
            }
            int s = 0;
            for (int k = 0; k < 5; k++) if (d.ContainsKey(k)) s = s * 10 + d[k];
            return s;
        }

        public static int Lambda(int x)
        {
            Func<int, int> f = a => a * 2;
            Func<int, int> g = a => a + x;
            return f(g(x));
        }

        public static int Closures(int n)
        {
            List<Func<int>> fs = new List<Func<int>>();
            for (int i = 0; i < n; i++) { int j = i; fs.Add(() => j * j); }
            int s = 0;
            foreach (Func<int> f in fs) s += f();
            return s;
        }

        static int Sub(int a, int b) { return a - b; }

        public static int Delegates(int a, int b)
        {
            BinOp op = Sub;
            int r = op(a, b);
            op = delegate(int x, int y) { return x * y; };
            r = r * 1000 + op(a, b);
            int calls = 0;
            BinOp counting = (x, y) => { calls++; return x + y; };
            BinOp multi = counting;
            multi += counting;
            r += multi(1, 2) * 100 + calls;
            return r;
        }

        static IEnumerable<int> Evens(int n)
        {
            for (int i = 0; i < n; i++)
                if (i % 2 == 0) yield return i;
        }

        public static int Iter(int n)
        {
            int s = 0;
            foreach (int v in Evens(n)) s = s * 3 + v;
            return s;
        }

        public static int Boxing(int x)
        {
            object o = x;
            object p = (long)x;
            int r = (int)o;
            if (o is int) r += 1;
            if (p is int) r += 1000;
            return r + (o.Equals(x) ? 10 : 0);
        }

        public static int BadUnbox(int x)
        {
            object o = x;
            return (int)(long)o;
        }

        public static int Nullable(int a, int b)
        {
            int? x = a > 0 ? (int?)a : null;
            int? y = b;
            int? z = x + y;
            return (z ?? -1) + (x.HasValue ? 1000 : 0) + x.GetValueOrDefault();
        }

        public static int StaticCtor(int i) { return Tables.Squares[i]; }

        public static int Casts(int k)
        {
            object o = k == 0 ? (object)"s" : k == 1 ? (object)new Sq(2) : (object)k;
            Shape s = o as Shape;
            return s != null ? s.Area() : o is string ? -1 : -2;
        }

        public static int InvalidCast(int k)
        {
            object o = k > 0 ? (object)new Tri(k, 2) : "x";
            return ((Shape)o).Area();
        }

        public static int NullCall(int k)
        {
            Shape s = k > 0 ? new Sq(k) : null;
            return s.Area();
        }
    }

    public static class Eh
    {
        class Res : IDisposable
        {
            public int[] Log;
            public void Dispose() { Log[0] += 7; }
        }

        static void Thrower(int a)
        {
            if (a > 0) throw new ArgumentException("bad" + a);
        }

        public static int CatchDiv(int a, int b)
        {
            try { return a / b; }
            catch (DivideByZeroException) { return -1; }
        }

        public static int Finally(int a)
        {
            int r = 0;
            try
            {
                r = 1;
                if (a > 0) return r * 10 + a;
                r = 2;
            }
            finally { r += 100; }
            return r;
        }

        public static int FinallyOrder(int a)
        {
            int log = 0;
            try
            {
                try
                {
                    log = log * 10 + 1;
                    if (a == 0) throw new InvalidOperationException();
                    log = log * 10 + 2;
                }
                finally { log = log * 10 + 3; }
            }
            catch (InvalidOperationException) { log = log * 10 + 4; }
            finally { log = log * 10 + 5; }
            return log;
        }

        public static int NestedRethrow(int a)
        {
            int r = 0;
            try
            {
                try { r += checked(a * a * a); }
                catch (OverflowException) { r = -1; throw; }
                finally { r += 1000; }
            }
            catch (OverflowException) { r -= 5; }
            return r;
        }

        public static int Rethrow(int a)
        {
            try
            {
                Thrower(a);
                return 0;
            }
            catch (ArgumentException e)
            {
                if (a > 5) throw;
                return e.Message.Length;
            }
        }

        public static int Uncaught(int a)
        {
            if (a < 0) throw new ArgumentOutOfRangeException("a");
            return a;
        }

        public static int MultiCatch(int k)
        {
            try
            {
                switch (k)
                {
                    case 0: throw new InvalidOperationException();
                    case 1: throw new ArgumentNullException();
                    case 2: throw new ArgumentException();
                    case 3: { string o = null; return o.Length; }
                    default: return k;
                }
            }
            catch (ArgumentNullException) { return 10; }
            catch (ArgumentException) { return 20; }
            catch (NullReferenceException) { return 30; }
            catch (Exception) { return 40; }
        }

        public static int Lock(int a)
        {
            object o = new object();
            int r;
            lock (o) { r = a * 2; }
            return r;
        }

        public static int Using(int a)
        {
            int[] log = new int[1];
            using (Res r = new Res { Log = log })
            {
                log[0] = a;
                if (a > 10) return log[0];
            }
            return log[0];
        }

        public static int UsingThrow(int a)
        {
            int[] log = new int[1];
            try
            {
                using (Res r = new Res { Log = log })
                {
                    log[0] = 1;
                    if (a > 0) throw new MyEx(a);
                }
            }
            catch (MyEx e) { log[0] += e.Code * 100; }
            return log[0];
        }

        public static int CustomEx(int a)
        {
            try
            {
                if (a % 2 == 0) throw new MyEx(a);
                return a;
            }
            catch (MyEx e) { return e.Code * 3; }
        }

        public static int TryInLoop(int n)
        {
            int s = 0;
            for (int i = 0; i < n; i++)
            {
                try
                {
                    s += 100 / (i - 3);
                }
                catch (DivideByZeroException)
                {
                    s += 1000;
                    continue;
                }
                finally { s += 1; }
                s *= 2;
            }
            return s;
        }

        public static int CatchAll(int a)
        {
            int[] arr = new int[3];
            try { return arr[a]; }
            catch { return -7; }
        }
    }

    public static class Algo
    {
        public static uint Crc32(byte[] d)
        {
            uint c = 0xFFFFFFFF;
            foreach (byte b in d)
            {
                c ^= b;
                for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? (c >> 1) ^ 0xEDB88320u : c >> 1;
            }
            return ~c;
        }

        public static uint Adler32(byte[] d)
        {
            uint a = 1, b = 0;
            for (int i = 0; i < d.Length; i++) { a = (a + d[i]) % 65521; b = (b + a) % 65521; }
            return (b << 16) | a;
        }

        public static uint Fnv1a(string s)
        {
            uint h = 2166136261;
            foreach (char c in s) { h ^= c; h *= 16777619; }
            return h;
        }

        static readonly uint[] MdK = {
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
            0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
            0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
            0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
            0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
            0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
            0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391 };
        static readonly int[] MdS = { 7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21 };

        public static byte[] Md5(byte[] msg)
        {
            uint a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
            int len = msg.Length;
            int padded = ((len + 8) / 64 + 1) * 64;
            byte[] m = new byte[padded];
            for (int i = 0; i < len; i++) m[i] = msg[i];
            m[len] = 0x80;
            ulong bits = (ulong)len * 8;
            for (int i = 0; i < 8; i++) m[padded - 8 + i] = (byte)(bits >> (8 * i));
            uint[] w = new uint[16];
            for (int off = 0; off < padded; off += 64)
            {
                for (int i = 0; i < 16; i++)
                    w[i] = (uint)(m[off + i * 4] | m[off + i * 4 + 1] << 8 | m[off + i * 4 + 2] << 16 | m[off + i * 4 + 3] << 24);
                uint A = a0, B = b0, C = c0, D = d0;
                for (int i = 0; i < 64; i++)
                {
                    uint F;
                    int g;
                    if (i < 16) { F = (B & C) | (~B & D); g = i; }
                    else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
                    else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
                    else { F = C ^ (B | ~D); g = (7 * i) % 16; }
                    F = F + A + MdK[i] + w[g];
                    int s = MdS[(i >> 4) * 4 + (i & 3)];
                    A = D; D = C; C = B;
                    B = B + ((F << s) | (F >> (32 - s)));
                }
                a0 += A; b0 += B; c0 += C; d0 += D;
            }
            byte[] r = new byte[16];
            uint[] h = { a0, b0, c0, d0 };
            for (int i = 0; i < 16; i++) r[i] = (byte)(h[i >> 2] >> (8 * (i & 3)));
            return r;
        }

        static readonly uint[] ShaK = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };

        static uint Ror(uint x, int n) { return (x >> n) | (x << (32 - n)); }

        public static byte[] Sha256(byte[] msg)
        {
            uint[] h = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
            int len = msg.Length;
            int padded = ((len + 8) / 64 + 1) * 64;
            byte[] m = new byte[padded];
            Array.Copy(msg, m, len);
            m[len] = 0x80;
            ulong bits = (ulong)len * 8;
            for (int i = 0; i < 8; i++) m[padded - 1 - i] = (byte)(bits >> (8 * i));
            uint[] w = new uint[64];
            for (int off = 0; off < padded; off += 64)
            {
                for (int i = 0; i < 16; i++)
                    w[i] = (uint)m[off + 4 * i] << 24 | (uint)m[off + 4 * i + 1] << 16 | (uint)m[off + 4 * i + 2] << 8 | m[off + 4 * i + 3];
                for (int i = 16; i < 64; i++)
                {
                    uint s0 = Ror(w[i - 15], 7) ^ Ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
                    uint s1 = Ror(w[i - 2], 17) ^ Ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
                    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
                }
                uint a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
                for (int i = 0; i < 64; i++)
                {
                    uint S1 = Ror(e, 6) ^ Ror(e, 11) ^ Ror(e, 25);
                    uint ch = (e & f) ^ (~e & g);
                    uint t1 = hh + S1 + ch + ShaK[i] + w[i];
                    uint S0 = Ror(a, 2) ^ Ror(a, 13) ^ Ror(a, 22);
                    uint maj = (a & b) ^ (a & c) ^ (b & c);
                    uint t2 = S0 + maj;
                    hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
                }
                h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
            }
            byte[] r = new byte[32];
            for (int i = 0; i < 32; i++) r[i] = (byte)(h[i >> 2] >> (24 - 8 * (i & 3)));
            return r;
        }

        public static ulong Xtea(uint v0, uint v1, int rounds)
        {
            uint[] key = { 0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210 };
            uint sum = 0, delta = 0x9E3779B9;
            for (int i = 0; i < rounds; i++)
            {
                v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + key[sum & 3]);
                sum += delta;
                v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + key[(sum >> 11) & 3]);
            }
            return ((ulong)v0 << 32) | v1;
        }

        public static byte[] Rc4(byte[] key, byte[] data)
        {
            byte[] s = new byte[256];
            for (int i = 0; i < 256; i++) s[i] = (byte)i;
            for (int i = 0, j = 0; i < 256; i++)
            {
                j = (j + s[i] + key[i % key.Length]) & 255;
                byte t = s[i]; s[i] = s[j]; s[j] = t;
            }
            byte[] r = new byte[data.Length];
            for (int k = 0, i = 0, j = 0; k < data.Length; k++)
            {
                i = (i + 1) & 255;
                j = (j + s[i]) & 255;
                byte t = s[i]; s[i] = s[j]; s[j] = t;
                r[k] = (byte)(data[k] ^ s[(s[i] + s[j]) & 255]);
            }
            return r;
        }

        public static string Base64(byte[] d)
        {
            const string tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            StringBuilder sb = new StringBuilder();
            int i = 0;
            for (; i + 2 < d.Length; i += 3)
            {
                int v = d[i] << 16 | d[i + 1] << 8 | d[i + 2];
                sb.Append(tbl[v >> 18]).Append(tbl[(v >> 12) & 63]).Append(tbl[(v >> 6) & 63]).Append(tbl[v & 63]);
            }
            int rest = d.Length - i;
            if (rest == 1)
            {
                int v = d[i] << 16;
                sb.Append(tbl[v >> 18]).Append(tbl[(v >> 12) & 63]).Append("==");
            }
            else if (rest == 2)
            {
                int v = d[i] << 16 | d[i + 1] << 8;
                sb.Append(tbl[v >> 18]).Append(tbl[(v >> 12) & 63]).Append(tbl[(v >> 6) & 63]).Append('=');
            }
            return sb.ToString();
        }

        static void QSort(int[] a, int lo, int hi)
        {
            while (lo < hi)
            {
                int p = a[(lo + hi) >> 1], i = lo, j = hi;
                while (i <= j)
                {
                    while (a[i] < p) i++;
                    while (a[j] > p) j--;
                    if (i <= j) { int t = a[i]; a[i] = a[j]; a[j] = t; i++; j--; }
                }
                if (j - lo < hi - i) { QSort(a, lo, j); lo = i; }
                else { QSort(a, i, hi); hi = j; }
            }
        }

        public static int[] QuickSort(int[] a)
        {
            int[] r = new int[a.Length];
            for (int i = 0; i < a.Length; i++) r[i] = a[i];
            QSort(r, 0, r.Length - 1);
            return r;
        }

        public static int Sieve(int n)
        {
            if (n < 2) return 0;
            bool[] comp = new bool[n + 1];
            int count = 0;
            for (int i = 2; i <= n; i++)
            {
                if (comp[i]) continue;
                count++;
                for (long j = (long)i * i; j <= n; j += i) comp[j] = true;
            }
            return count;
        }

        public static long MatMul(int n)
        {
            long[,] a = new long[n, n], b = new long[n, n], c = new long[n, n];
            for (int i = 0; i < n; i++)
                for (int j = 0; j < n; j++) { a[i, j] = i + j; b[i, j] = i - 2 * j; }
            for (int i = 0; i < n; i++)
                for (int j = 0; j < n; j++)
                {
                    long s = 0;
                    for (int k = 0; k < n; k++) s += a[i, k] * b[k, j];
                    c[i, j] = s;
                }
            long h = 0;
            for (int i = 0; i < n; i++)
                for (int j = 0; j < n; j++) h = h * 31 + c[i, j];
            return h;
        }

        public static string BigAdd(string a, string b)
        {
            int i = a.Length - 1, j = b.Length - 1, carry = 0;
            StringBuilder sb = new StringBuilder();
            while (i >= 0 || j >= 0 || carry != 0)
            {
                int s = carry;
                if (i >= 0) s += a[i--] - '0';
                if (j >= 0) s += b[j--] - '0';
                sb.Insert(0, (char)('0' + s % 10));
                carry = s / 10;
            }
            return sb.Length == 0 ? "0" : sb.ToString();
        }

        // Greedy LZ77: literal = 0x00 b, match = len (3..255) + distance (1..255).
        public static byte[] Lz(byte[] d)
        {
            List<byte> o = new List<byte>();
            int i = 0;
            while (i < d.Length)
            {
                int bestLen = 0, bestDist = 0;
                for (int dist = 1; dist <= 255 && dist <= i; dist++)
                {
                    int l = 0;
                    while (l < 255 && i + l < d.Length && d[i + l - dist] == d[i + l]) l++;
                    if (l > bestLen) { bestLen = l; bestDist = dist; }
                }
                if (bestLen >= 3) { o.Add((byte)bestLen); o.Add((byte)bestDist); i += bestLen; }
                else { o.Add(0); o.Add(d[i]); i++; }
            }
            return o.ToArray();
        }

        public static byte[] Unlz(byte[] d)
        {
            List<byte> o = new List<byte>();
            for (int i = 0; i + 1 < d.Length; i += 2)
            {
                if (d[i] == 0) { o.Add(d[i + 1]); continue; }
                int start = o.Count - d[i + 1];
                for (int k = 0; k < d[i]; k++) o.Add(o[start + k]);
            }
            return o.ToArray();
        }

        public static int Levenshtein(string a, string b)
        {
            int[] prev = new int[b.Length + 1], cur = new int[b.Length + 1];
            for (int j = 0; j <= b.Length; j++) prev[j] = j;
            for (int i = 1; i <= a.Length; i++)
            {
                cur[0] = i;
                for (int j = 1; j <= b.Length; j++)
                {
                    int cost = a[i - 1] == b[j - 1] ? 0 : 1;
                    cur[j] = Math.Min(Math.Min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
                }
                int[] t = prev; prev = cur; cur = t;
            }
            return prev[b.Length];
        }

        // Licence key "AAAA-BBBB-CCCC-DDDD": 16 chars of [A-Z0-9]; the last group is a checksum of the first three.
        public static bool LicenseOk(string key)
        {
            if (key == null || key.Length != 19) return false;
            uint h = 0x1505;
            for (int i = 0; i < 14; i++)
            {
                char c = key[i];
                if (i % 5 == 4) { if (c != '-') return false; continue; }
                if (!(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9')) return false;
                h = (h << 5) + h + c;
                h ^= h >> 11;
            }
            if (key[14] != '-') return false;
            const string alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
            for (int i = 0; i < 4; i++)
            {
                if (key[15 + i] != alpha[(int)(h % 36)]) return false;
                h /= 36;
            }
            return true;
        }

        public static string LicenseMake(string body)
        {
            uint h = 0x1505;
            for (int i = 0; i < 14; i++)
            {
                char c = body[i];
                if (i % 5 == 4) continue;
                h = (h << 5) + h + c;
                h ^= h >> 11;
            }
            const string alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
            char[] t = new char[4];
            for (int i = 0; i < 4; i++) { t[i] = alpha[(int)(h % 36)]; h /= 36; }
            return body.Substring(0, 14) + "-" + new string(t);
        }

        public static int BinSearch(int[] a, int x)
        {
            int lo = 0, hi = a.Length - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                if (a[mid] == x) return mid;
                if (a[mid] < x) lo = mid + 1; else hi = mid - 1;
            }
            return ~lo;
        }

        public static long PowMod(long b, long e, long m)
        {
            long r = 1 % m;
            b %= m;
            if (b < 0) b += m;
            while (e > 0)
            {
                if ((e & 1) != 0) r = r * b % m;
                b = b * b % m;
                e >>= 1;
            }
            return r;
        }

        public static int Hanoi(int n)
        {
            return n == 0 ? 0 : 2 * Hanoi(n - 1) + 1;
        }

        public static int NQueens(int n)
        {
            int[] cols = new int[n];
            return Place(cols, 0, n);
        }

        static int Place(int[] cols, int row, int n)
        {
            if (row == n) return 1;
            int count = 0;
            for (int c = 0; c < n; c++)
            {
                bool ok = true;
                for (int r = 0; r < row; r++)
                    if (cols[r] == c || Math.Abs(cols[r] - c) == row - r) { ok = false; break; }
                if (!ok) continue;
                cols[row] = c;
                count += Place(cols, row + 1, n);
            }
            return count;
        }
    }
}
