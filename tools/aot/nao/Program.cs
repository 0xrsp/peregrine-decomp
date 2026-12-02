// NativeAOT fixture (tools/gen_aot_fixtures.ps1): a class hierarchy with virtual / interface methods, string
// literals, a generic and an exception, small enough to keep the published image short.
using System;
using System.Runtime.CompilerServices;

namespace PeregrineFixture
{
    public interface IShape
    {
        double Area();
        string Name { get; }
    }

    public abstract class Shape : IShape
    {
        public abstract double Area();
        public virtual string Name => "shape";
        public override string ToString() => Name + " with area " + Area().ToString();
    }

    public sealed class Circle : Shape
    {
        private readonly double r;
        public Circle(double r) { this.r = r; }
        public override double Area() => 3.14159 * r * r;
        public override string Name => "circle";
    }

    public sealed class Rect : Shape
    {
        private readonly double w, h;
        public Rect(double w, double h) { this.w = w; this.h = h; }
        public override double Area() => w * h;
        public override string Name => "rectangle";
    }

    public sealed class Box<T>
    {
        public T Value;
        public Box(T v) { Value = v; }
        [MethodImpl(MethodImplOptions.NoInlining)]
        public T Get() => Value;
    }

    public static class Program
    {
        [MethodImpl(MethodImplOptions.NoInlining)]
        static int Checksum(string s)
        {
            int h = 17;
            foreach (char c in s) h = h * 31 + c;
            return h;
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        static void Fail(int code)
        {
            throw new InvalidOperationException("peregrine fixture failure " + code.ToString());
        }

        public static int Main(string[] args)
        {
            IShape[] shapes = { new Circle(2.0), new Rect(3.0, 4.0) };
            foreach (IShape s in shapes) Console.WriteLine(s.ToString());
            var box = new Box<string>("Hello from NativeAOT");
            Console.WriteLine(box.Get());
            Console.WriteLine("checksum " + Checksum("peregrine-nativeaot-literal").ToString());
            try
            {
                if (args.Length > 3) Fail(args.Length);
            }
            catch (InvalidOperationException e)
            {
                Console.WriteLine(e.Message);
                return 1;
            }
            return 0;
        }
    }
}
