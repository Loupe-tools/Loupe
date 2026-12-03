// Writes the lure's PdfReader.MainForm.resources with System.Resources.ResourceWriter:
// string entries, a byte[] image, a byte[] holding the inert Stage2 library,
// a stream entry, and one entry in BinaryFormatter's record shape for a
// System.Drawing.Bitmap (as WinForms designers store images), built by hand.
//   MakeResources <out.resources> <stage2.dll> <image.png>
using System;
using System.IO;
using System.Resources;
using System.Text;

static class MakeResources
{
    static void Main(string[] a)
    {
        byte[] stage = File.ReadAllBytes(a[1]);
        byte[] png = File.ReadAllBytes(a[2]);
        using (var w = new ResourceWriter(a[0]))
        {
            w.AddResource("$this.Text", "Secure PDF Reader - Protected Document");
            w.AddResource("notice.Text", "This document is protected. Enable content to view it.");
            w.AddResource("view.Url", "https://docs-secure.example.invalid/view?id=88213");
            w.AddResource("logo", png);
            w.AddResource("helper", stage);
            w.AddResource("readme", new MemoryStream(Encoding.ASCII.GetBytes("Open with Secure PDF Reader 11.")));
            w.AddResourceData("banner", "System.Drawing.Bitmap, System.Drawing, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a", Bitmap(png));
            w.Generate();
        }
    }

    // [MS-NRBF]: header, library, class with one byte[] member "Data", the
    // array, end.
    static byte[] Bitmap(byte[] data)
    {
        var m = new MemoryStream();
        var b = new BinaryWriter(m, Encoding.UTF8);
        b.Write((byte)0); b.Write(1); b.Write(-1); b.Write(1); b.Write(0);
        b.Write((byte)12); b.Write(2); b.Write("System.Drawing, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a");
        b.Write((byte)5); b.Write(1); b.Write("System.Drawing.Bitmap"); b.Write(1); b.Write("Data");
        b.Write((byte)7); b.Write((byte)2); b.Write(2);
        b.Write((byte)15); b.Write(3); b.Write(data.Length); b.Write((byte)2); b.Write(data);
        b.Write((byte)11);
        return m.ToArray();
    }
}
