// Tiny .NET 10 app for the single-file bundle, ReadyToRun and NativeAOT fixtures (tools/managed_fixtures/gen_dotnet_sdk.ps1).
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace Peregrine.Hello;

public interface IGreeter { string Greet(string name); }

public sealed record Person(string Name, int Age);

public sealed class Greeter : IGreeter
{
    private readonly string _prefix;
    public Greeter(string prefix) { _prefix = prefix; }
    public string Greet(string name) => $"{_prefix}, {name}!";
}

public static partial class Native
{
    [LibraryImport("kernel32.dll")]
    public static partial uint GetTickCount();
}

public static class Program
{
    public const string Banner = "peregrine hello fixture";

    public static int Main(string[] args)
    {
        IGreeter g = new Greeter("Hello");
        var people = new List<Person> { new("Ada", 36), new("Linus", 28) };
        people.Sort((a, b) => a.Age.CompareTo(b.Age));
        foreach (var p in people) Console.WriteLine(g.Greet(p.Name) + " " + p);
        Console.WriteLine(Banner + " " + Sum(args.Length + 3) + " " + (Native.GetTickCount() > 0));
        try
        {
            return Divide(10, args.Length);
        }
        catch (DivideByZeroException e)
        {
            Console.WriteLine("caught " + e.GetType().Name);
            return 0;
        }
    }

    public static long Sum(int n)
    {
        long s = 0;
        for (int i = 0; i < n; i++) s += i * (long)i;
        return s;
    }

    public static int Divide(int a, int b) => a / b;
}
