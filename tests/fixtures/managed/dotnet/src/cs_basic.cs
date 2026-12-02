// .NET CIL fixture compiled by the build with the in-box .NET Framework csc.exe (C# 5): tests/fixtures/dotnet.cmake.
// Generics (constraints, variance, generic methods -> MethodSpec / TypeSpec), nested types, P/Invoke (ImplMap +
// ModuleRef), embedded resources (a .resources file + a raw blob), exceptions, properties / events / indexers,
// custom attributes of every argument kind, iterators and async state machines, unsafe code, RVA-initialized arrays.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Resources;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

[assembly: AssemblyTitle("Peregrine CIL fixture")]
[assembly: AssemblyVersion("1.2.3.4")]
[assembly: AssemblyFileVersion("1.2.3.5")]
[assembly: AssemblyInformationalVersion("1.2.3-fixture")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]
[assembly: InternalsVisibleTo("Peregrine.Tests")]
[assembly: ComVisible(false)]
[assembly: Guid("6f1c3a52-6d3e-4a0b-9b8e-2b1d9a7e4c11")]

namespace Peregrine.Fixture
{
    public enum Level : byte { Low = 1, Mid = 5, High = 200 }

    [Flags]
    public enum Options : long { None = 0, A = 1, B = 2, Big = 1L << 40 }

    [AttributeUsage(AttributeTargets.All, AllowMultiple = true)]
    public sealed class InfoAttribute : Attribute
    {
        public InfoAttribute(string name, int number, Level level, Type type, object boxed, params string[] tags)
        {
            Name = name;
        }
        public InfoAttribute() { }
        public string Name { get; set; }
        public double Ratio;
        public Options Opts { get; set; }
        public Type[] Types { get; set; }
        public char Ch;
    }

    public interface IShape
    {
        double Area { get; }
        string Describe();
    }

    public interface IProducer<out T> { T Produce(); }

    public interface IConsumer<in T> { void Consume(T item); }

    [Info("shape", 42, Level.High, typeof(List<int>), 3.5, "a", "b", Ratio = 0.25, Opts = Options.A | Options.Big,
          Types = new[] { typeof(string), typeof(Dictionary<,>) }, Ch = 'x')]
    [Serializable]
    public abstract class Shape : IShape, IComparable<Shape>
    {
        public const int MaxSides = 64;
        public const string Kind = "shape";
        public static readonly int[] Primes = { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53 };
        protected static int s_created;
        private readonly string _name;

        static Shape() { s_created = 0; }

        protected Shape(string name)
        {
            _name = name;
            Interlocked.Increment(ref s_created);
        }

        ~Shape() { Debug.WriteLine("finalized"); }

        public abstract double Area { get; }
        public string Name { get { return _name; } }
        public virtual string Describe() { return _name + ": " + Area.ToString("F2"); }
        int IComparable<Shape>.CompareTo(Shape other) { return Area.CompareTo(other.Area); }

        public event EventHandler Changed;
        private EventHandler _resized;
        public event EventHandler Resized
        {
            add { _resized += value; }
            remove { _resized -= value; }
        }

        protected void OnChanged()
        {
            var h = Changed;
            if (h != null) h(this, EventArgs.Empty);
            if (_resized != null) _resized(this, EventArgs.Empty);
        }

        public static Shape operator +(Shape a, Shape b) { return new Circle(Math.Sqrt((a.Area + b.Area) / Math.PI)); }
        public static explicit operator double(Shape s) { return s.Area; }
    }

    public sealed class Circle : Shape
    {
        private double _r;
        public Circle(double r) : base("circle") { _r = r; }
        public override double Area { get { return Math.PI * _r * _r; } }
        public double Radius
        {
            get { return _r; }
            set { _r = value; OnChanged(); }
        }
    }

    public class Box<T> : IProducer<T> where T : class, new()
    {
        private readonly List<T> _items = new List<T>();
        public T this[int index] { get { return _items[index]; } set { _items[index] = value; } }
        public T Produce() { var t = new T(); _items.Add(t); return t; }
        public TOut Map<TOut>(Func<T, TOut> f) where TOut : struct { return f(_items[0]); }

        public class Node<TKey> where TKey : IComparable<TKey>
        {
            public TKey Key;
            public Node<TKey> Next;
        }

        public enum State { Empty, Full }
    }

    public struct Vec2
    {
        public float X, Y;
        public Vec2(float x, float y) { X = x; Y = y; }
        public static Vec2 operator *(Vec2 v, float s) { return new Vec2(v.X * s, v.Y * s); }
        public override string ToString() { return string.Format("({0}, {1})", X, Y); }
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    public struct Union
    {
        [FieldOffset(0)] public long AsLong;
        [FieldOffset(0)] public double AsDouble;
        [FieldOffset(8)] public int Low;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)]
    public unsafe struct Native
    {
        public int Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string Name;
        public fixed byte Buffer[16];
    }

    public static class NativeMethods
    {
        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern int MessageBoxW(IntPtr hwnd, string text, string caption, uint type);

        [DllImport("kernel32.dll", EntryPoint = "GetTickCount")]
        public static extern uint Ticks();

        [DllImport("msvcrt.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi, ExactSpelling = true)]
        public static extern int printf(string format, int value);

        [DllImport("kernel32.dll", PreserveSig = false)]
        public static extern void GetSystemTimeAsFileTime(out long fileTime);

        [DllImport("advapi32.dll", EntryPoint = "#123")]
        public static extern int ByOrdinal([MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 1)] byte[] data, int len);
    }

    public static class Program
    {
        private static readonly object s_lock = new object();
        private static int s_counter;

        public static int Main(string[] args)
        {
            var c = new Circle(2.0);
            c.Changed += (s, e) => s_counter++;
            c.Radius = 3.0;
            Console.WriteLine(c.Describe());
            Console.WriteLine(Switch(args.Length > 0 ? args[0] : "two"));
            foreach (var p in Fibs(10)) s_counter += p;
            Console.WriteLine(Generic<string>("x") + Exceptions(0) + Unsafe(4));
            Console.WriteLine(ReadResources());
            Console.WriteLine(RunAsync().Result);
            return s_counter > 1000 ? 1 : 0;
        }

        public static string Switch(string key)
        {
            switch (key)
            {
                case "one": return "1";
                case "two": return "2";
                case "three": return "3";
                case "four": return "4";
                case "five": return "5";
                case "six": return "6";
                case "seven": return "7";
                default: return "?";
            }
        }

        public static int Dense(int x)
        {
            switch (x)
            {
                case 0: return 10;
                case 1: return 11;
                case 2: return 12;
                case 3: return 13;
                case 5: return 15;
                default: return -1;
            }
        }

        public static IEnumerable<int> Fibs(int n)
        {
            int a = 0, b = 1;
            for (int i = 0; i < n; i++)
            {
                yield return a;
                int t = a + b; a = b; b = t;
            }
        }

        public static async Task<int> RunAsync()
        {
            await Task.Delay(1);
            int v = await Task.Run(() => 41);
            return v + 1;
        }

        public static string Generic<T>(T value)
        {
            var dict = new Dictionary<string, List<T>>();
            dict["k"] = new List<T> { value };
            Func<T, string> f = x => x.ToString() + s_counter;
            var box = new Box<StringWriter>();
            box.Produce();
            return f(value) + dict.Count + box.Map<int>(w => w.GetHashCode());
        }

        public static int Exceptions(int x)
        {
            int r = 0;
            try
            {
                try
                {
                    r = 10 / x;
                }
                catch (DivideByZeroException e)
                {
                    r = e.Message.Length;
                    throw new InvalidOperationException("wrapped", e);
                }
                finally
                {
                    r++;
                }
            }
            catch (InvalidOperationException)
            {
                r = -1;
            }
            catch
            {
                r = -2;
            }
            lock (s_lock)
            {
                using (var ms = new MemoryStream())
                {
                    ms.WriteByte((byte)r);
                }
            }
            checked { r = r * 2 + 1; }
            return r;
        }

        public static unsafe int Unsafe(int n)
        {
            int* p = stackalloc int[n];
            for (int i = 0; i < n; i++) p[i] = i * i;
            var nat = new Native();
            nat.Buffer[3] = 7;
            fixed (int* q = Shape.Primes)
            {
                return p[n - 1] + q[2] + nat.Buffer[3] + sizeof(Vec2);
            }
        }

        public static string ReadResources()
        {
            var asm = typeof(Program).Assembly;
            var rm = new ResourceManager("Peregrine.Fixture.Strings", asm);
            using (var s = asm.GetManifestResourceStream("Peregrine.Fixture.payload.bin"))
            {
                return rm.GetString("greeting") + (s != null ? s.Length : -1) + 1.5m + (object)Level.Mid;
            }
        }
    }
}
