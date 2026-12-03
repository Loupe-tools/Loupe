// Inert WinForms lure packed with Costura's shape: the form's .resources
// carry its text, an image and a byte[] holding the inert Stage2 library;
// the dependency rides along as a Costura resource (raw deflate). The
// AssemblyLoader below is written to look like Costura's; it is never
// referenced by Main in a way that loads anything harmful (Stage2 only
// prints a string).
using System;
using System.ComponentModel;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyTitle("Secure PDF Reader")]
[assembly: AssemblyCompany("Adobe Systems Incorporated")]
[assembly: AssemblyProduct("Secure PDF Reader")]
[assembly: AssemblyVersion("11.0.23.0")]

namespace PdfReader
{
    internal class MainForm : Form
    {
        private Label notice;

        public MainForm()
        {
            var res = new ComponentResourceManager(typeof(MainForm));
            notice = new Label();
            notice.Dock = DockStyle.Fill;
            res.ApplyResources(notice, "notice");
            res.ApplyResources(this, "$this");
            Controls.Add(notice);
        }
    }

    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            Costura.AssemblyLoader.Attach();
            Application.EnableVisualStyles();
            Application.Run(new MainForm());
        }
    }
}

namespace Costura
{
    internal static class AssemblyLoader
    {
        public static void Attach()
        {
            AppDomain.CurrentDomain.AssemblyResolve += (s, e) =>
            {
                string name = "costura." + new AssemblyName(e.Name).Name.ToLowerInvariant() + ".dll.compressed";
                using (var raw = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
                {
                    if (raw == null) return null;
                    using (var z = new DeflateStream(raw, CompressionMode.Decompress))
                    using (var m = new MemoryStream())
                    {
                        z.CopyTo(m);
                        return Assembly.Load(m.ToArray());
                    }
                }
            };
        }
    }
}
