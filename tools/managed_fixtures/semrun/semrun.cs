// Truth writer for the .NET semantic fixtures (tests/vl_eval.h): loads a module, runs every case of a cases file on
// this runtime through reflection and writes "<function>|<args>|<result>" lines in the canonical value syntax.
// C# 5 so the in-box .NET Framework csc builds it (Framework run) as well as Roslyn (.NET run).
//
//   semrun <module> <cases.txt> <truth.txt> [title]
//
// Cases file: '#' comments, "@name=v1 v2 ..." value sets, "<Ns.Type::Method>|<arg>;<arg>..." where an argument is a
// value or "@name" (one case per combination). Values: the truth syntax of tests/vl_eval.h, plus conveniences that
// are written back canonically: i:0x.. / u:0x.. / l:0x.. / L:0x.. hex, D:<double> F:<float> (invariant, NaN,
// Infinity, -Infinity), S:<text> (no ';' / '|' / spaces). Integer values are converted to the parameter type.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;

static class SemRun
{
    static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    static string Hex(byte[] b)
    {
        StringBuilder sb = new StringBuilder(b.Length * 2);
        foreach (byte x in b) sb.Append(x.ToString("X2", Inv));
        return sb.ToString();
    }

    static byte[] Unhex(string s)
    {
        if (s.Length % 2 != 0) throw new FormatException("odd hex: " + s);
        byte[] r = new byte[s.Length / 2];
        for (int i = 0; i < r.Length; i++) r[i] = byte.Parse(s.Substring(2 * i, 2), NumberStyles.HexNumber, Inv);
        return r;
    }

    static long ParseLong(string s)
    {
        bool neg = s.StartsWith("-");
        string t = neg ? s.Substring(1) : s;
        if (t.StartsWith("0x") || t.StartsWith("0X"))
        {
            ulong v = ulong.Parse(t.Substring(2), NumberStyles.HexNumber, Inv);
            return neg ? -(long)v : (long)v;
        }
        return long.Parse(s, Inv);
    }

    static ulong ParseULong(string s)
    {
        if (s.StartsWith("0x") || s.StartsWith("0X")) return ulong.Parse(s.Substring(2), NumberStyles.HexNumber, Inv);
        if (s.StartsWith("-")) return (ulong)long.Parse(s, Inv);
        return ulong.Parse(s, Inv);
    }

    static double ParseDouble(string s)
    {
        if (s == "NaN") return double.NaN;
        if (s == "Infinity" || s == "+Infinity") return double.PositiveInfinity;
        if (s == "-Infinity") return double.NegativeInfinity;
        return double.Parse(s, NumberStyles.Float, Inv);
    }

    // Parses one value for parameter type t; returns the object and its canonical text.
    static object ParseValue(string v, Type t, out string canon)
    {
        int colon = v.IndexOf(':');
        if (colon != 1) throw new FormatException("bad value: " + v);
        char tag = v[0];
        string body = v.Substring(2);
        switch (tag)
        {
            case 'i': case 'u': case 'l': case 'L':
            {
                long n = tag == 'L' || tag == 'u' ? (long)ParseULong(body) : ParseLong(body);
                object o = IntTo(n, t);
                canon = Canon(o, t);
                return o;
            }
            case 'D': case 'd':
            {
                double d = tag == 'D' ? ParseDouble(body) : BitConverter.Int64BitsToDouble((long)ulong.Parse(body, NumberStyles.HexNumber, Inv));
                if (t == typeof(float)) { float f = (float)d; canon = Canon(f, t); return f; }
                canon = Canon(d, typeof(double));
                return d;
            }
            case 'F': case 'f':
            {
                float f = tag == 'F' ? (float)ParseDouble(body) : BitConverter.ToSingle(BitConverter.GetBytes(uint.Parse(body, NumberStyles.HexNumber, Inv)), 0);
                canon = Canon(f, typeof(float));
                return f;
            }
            case 'S': { canon = Canon(body, typeof(string)); return body; }
            case 's': { string s = Encoding.UTF8.GetString(Unhex(body)); canon = Canon(s, typeof(string)); return s; }
            case 'b': { byte[] b = Unhex(body); canon = Canon(b, typeof(byte[])); return b; }
            case 'I':
            {
                List<int> l = new List<int>();
                if (body.Length > 0) foreach (string p in body.Split(',')) l.Add((int)ParseLong(p));
                int[] a = l.ToArray();
                canon = Canon(a, typeof(int[]));
                return a;
            }
            case 'J':
            {
                List<long> l = new List<long>();
                if (body.Length > 0) foreach (string p in body.Split(',')) l.Add(ParseLong(p));
                long[] a = l.ToArray();
                canon = Canon(a, typeof(long[]));
                return a;
            }
            case 'n': canon = "n:"; return null;
        }
        throw new FormatException("bad value tag: " + v);
    }

    static object IntTo(long n, Type t)
    {
        if (t == typeof(int)) return (int)n;
        if (t == typeof(uint)) return (uint)n;
        if (t == typeof(long)) return n;
        if (t == typeof(ulong)) return (ulong)n;
        if (t == typeof(short)) return (short)n;
        if (t == typeof(ushort)) return (ushort)n;
        if (t == typeof(byte)) return (byte)n;
        if (t == typeof(sbyte)) return (sbyte)n;
        if (t == typeof(char)) return (char)n;
        if (t == typeof(bool)) return n != 0;
        if (t == typeof(double)) return (double)n;
        if (t == typeof(float)) return (float)n;
        throw new FormatException("integer value for parameter type " + t);
    }

    // Canonical text of a value of static type t (tests/vl_eval.h).
    static string Canon(object o, Type t)
    {
        if (t == typeof(void)) return "void";
        if (o == null) return "n:";
        if (t == typeof(int)) return "i:" + ((int)o).ToString(Inv);
        if (t == typeof(short)) return "i:" + ((short)o).ToString(Inv);
        if (t == typeof(sbyte)) return "i:" + ((sbyte)o).ToString(Inv);
        if (t == typeof(byte)) return "i:" + ((byte)o).ToString(Inv);
        if (t == typeof(ushort)) return "i:" + ((ushort)o).ToString(Inv);
        if (t == typeof(char)) return "i:" + ((int)(char)o).ToString(Inv);
        if (t == typeof(bool)) return (bool)o ? "i:1" : "i:0";
        if (t == typeof(uint)) return "u:" + ((uint)o).ToString(Inv);
        if (t == typeof(long)) return "l:" + ((long)o).ToString(Inv);
        if (t == typeof(ulong)) return "L:" + ((ulong)o).ToString(Inv);
        if (t == typeof(float))
        {
            float f = (float)o;
            return float.IsNaN(f) ? "f:7FC00000" : "f:" + BitConverter.ToUInt32(BitConverter.GetBytes(f), 0).ToString("X8", Inv);
        }
        if (t == typeof(double))
        {
            double d = (double)o;
            return double.IsNaN(d) ? "d:7FF8000000000000" : "d:" + BitConverter.DoubleToInt64Bits(d).ToString("X16", Inv);
        }
        if (t == typeof(string)) return "s:" + Hex(Encoding.UTF8.GetBytes((string)o));
        if (t == typeof(byte[])) return "b:" + Hex((byte[])o);
        if (t == typeof(int[]))
        {
            StringBuilder sb = new StringBuilder("I:");
            int[] a = (int[])o;
            for (int i = 0; i < a.Length; i++) { if (i > 0) sb.Append(','); sb.Append(a[i].ToString(Inv)); }
            return sb.ToString();
        }
        if (t == typeof(long[]))
        {
            StringBuilder sb = new StringBuilder("J:");
            long[] a = (long[])o;
            for (int i = 0; i < a.Length; i++) { if (i > 0) sb.Append(','); sb.Append(a[i].ToString(Inv)); }
            return sb.ToString();
        }
        throw new FormatException("unsupported type " + t);
    }

    static MethodInfo FindMethod(Assembly asm, string name)
    {
        int sep = name.LastIndexOf("::", StringComparison.Ordinal);
        if (sep < 0) throw new FormatException("function name without '::': " + name);
        string tn = name.Substring(0, sep), mn = name.Substring(sep + 2);
        Type t = asm.GetType(tn, false);
        if (t == null) throw new Exception("type not found: " + tn);
        MethodInfo found = null;
        foreach (MethodInfo m in t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.DeclaredOnly))
        {
            if (m.Name != mn) continue;
            if (found != null) throw new Exception("overloaded: " + name);
            found = m;
        }
        if (found == null) throw new Exception("method not found: " + name);
        return found;
    }

    static void Expand(string func, string[] args, int k, string[] cur, Dictionary<string, string[]> sets, List<KeyValuePair<string, string[]>> outp)
    {
        if (k == args.Length) { outp.Add(new KeyValuePair<string, string[]>(func, (string[])cur.Clone())); return; }
        string a = args[k];
        string[] vals = a.StartsWith("@") ? sets[a.Substring(1)] : new string[] { a };
        foreach (string v in vals) { cur[k] = v; Expand(func, args, k + 1, cur, sets, outp); }
    }

    static int Main(string[] argv)
    {
        if (argv.Length < 3) { Console.Error.WriteLine("usage: semrun <module> <cases.txt> <truth.txt> [title]"); return 2; }
        Thread.CurrentThread.CurrentCulture = Inv;
        Thread.CurrentThread.CurrentUICulture = Inv;
        Assembly asm = Assembly.LoadFrom(Path.GetFullPath(argv[0]));
        Dictionary<string, string[]> sets = new Dictionary<string, string[]>();
        List<KeyValuePair<string, string[]>> cases = new List<KeyValuePair<string, string[]>>();
        foreach (string raw in File.ReadAllLines(argv[1]))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            if (line[0] == '@')
            {
                int eq = line.IndexOf('=');
                sets[line.Substring(1, eq - 1)] = line.Substring(eq + 1).Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                continue;
            }
            int bar = line.IndexOf('|');
            string func = line.Substring(0, bar), rest = line.Substring(bar + 1);
            string[] args = rest.Length == 0 ? new string[0] : rest.Split(';');
            Expand(func, args, 0, new string[args.Length], sets, cases);
        }
        StringBuilder sb = new StringBuilder();
        sb.Append("# truth: ").Append(argv.Length > 3 ? argv[3] : Path.GetFileName(argv[0])).Append(", runtime ")
          .Append(Environment.Version.ToString()).Append(IntPtr.Size == 8 ? " x64" : " x86").Append('\n');
        int failed = 0;
        foreach (KeyValuePair<string, string[]> c in cases)
        {
            MethodInfo m = FindMethod(asm, c.Key);
            ParameterInfo[] ps = m.GetParameters();
            if (ps.Length != c.Value.Length) throw new Exception(c.Key + ": " + ps.Length + " parameters, case has " + c.Value.Length);
            object[] args = new object[ps.Length];
            string[] canon = new string[ps.Length];
            for (int i = 0; i < ps.Length; i++) args[i] = ParseValue(c.Value[i], ps[i].ParameterType, out canon[i]);
            string result;
            try
            {
                object r = m.Invoke(null, args);
                result = Canon(r, m.ReturnType);
            }
            catch (TargetInvocationException e)
            {
                result = "!" + e.InnerException.GetType().Name;
            }
            catch (Exception e)
            {
                Console.Error.WriteLine(c.Key + ": " + e);
                failed++;
                continue;
            }
            sb.Append(c.Key).Append('|').Append(string.Join(";", canon)).Append('|').Append(result).Append('\n');
        }
        File.WriteAllText(argv[2], sb.ToString(), new UTF8Encoding(false));
        Console.WriteLine(argv[2] + ": " + cases.Count + " cases" + (failed > 0 ? ", " + failed + " runner errors" : ""));
        return failed > 0 ? 1 : 0;
    }
}
