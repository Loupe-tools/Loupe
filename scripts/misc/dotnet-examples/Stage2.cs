// The second stage the loader and the packed lure carry: an inert class
// library whose only content is a few strings. Nothing here runs anything.
using System;
using System.Reflection;

[assembly: AssemblyTitle("Helper")]
[assembly: AssemblyVersion("0.0.1.0")]

namespace Helper
{
    public static class Gate
    {
        public const string Panel = "http://gate.stage2.example.invalid/panel/gate.php";

        public static string Beacon(string id)
        {
            return Panel + "?id=" + id + "&v=inert";
        }

        public static void Main(string[] args)
        {
            Console.WriteLine(Beacon("demo"));
        }
    }
}
