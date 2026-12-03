// RefReader — dumps the metadata facts Loupe's .NET reader extracts, read by
// System.Reflection.Metadata, as one JSON line per assembly. The reference
// for compare.js next to it (tests/README.md).
//   dotnet RefReader.dll <file>...   (or @list.txt)
using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text;

static class J {
  public static string S(string s) {
    if (s == null) return "null";
    var b = new StringBuilder("\"");
    foreach (char c in s) {
      if (c == '"') b.Append("\\\"");
      else if (c == '\\') b.Append("\\\\");
      else if (c < 0x20 || c > 0x7e) b.Append("\\u").Append(((int)c).ToString("x4"));
      else b.Append(c);
    }
    return b.Append('"').ToString();
  }
  public static string Arr(IEnumerable<string> xs) => "[" + string.Join(",", xs) + "]";
  public static string Obj(params (string k, string v)[] kv) => "{" + string.Join(",", kv.Where(p => p.v != null).Select(p => S(p.k) + ":" + p.v)) + "}";
  public static string N(long n) => n.ToString();
  public static string Hex(byte[] b) => b == null ? "null" : S(BitConverter.ToString(b).Replace("-", "").ToLowerInvariant());
}

class CaProvider : ICustomAttributeTypeProvider<string> {
  public string GetPrimitiveType(PrimitiveTypeCode t) => t.ToString();
  public string GetSystemType() => "System.Type";
  public string GetSZArrayType(string e) => e + "[]";
  public string GetTypeFromDefinition(MetadataReader r, TypeDefinitionHandle h, byte k) => P.TypeNameOf(r, h);
  public string GetTypeFromReference(MetadataReader r, TypeReferenceHandle h, byte k) => P.TypeNameOf(r, h);
  public string GetTypeFromSerializedName(string n) => n;
  public PrimitiveTypeCode GetUnderlyingEnumType(string t) => throw new BadImageFormatException("enum");
  public bool IsSystemType(string t) => t == "System.Type";
}

static class P {
  static Dictionary<int, OpCode> Ops = new Dictionary<int, OpCode>();
  static void InitOps() {
    foreach (var f in typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)) {
      var op = (OpCode)f.GetValue(null);
      Ops[(ushort)op.Value] = op;
    }
  }

  public static string TypeNameOf(MetadataReader r, EntityHandle h) => TypeName(r, h);
  static string TypeName(MetadataReader r, EntityHandle h, int depth = 0) {
    if (h.IsNil || depth > 64) return null;
    switch (h.Kind) {
      case HandleKind.TypeDefinition: {
        var t = r.GetTypeDefinition((TypeDefinitionHandle)h);
        var dt = t.GetDeclaringType();
        string name = r.GetString(t.Name);
        if (!dt.IsNil) return TypeName(r, dt, depth + 1) + "+" + name;
        string ns = r.GetString(t.Namespace);
        return ns.Length > 0 ? ns + "." + name : name;
      }
      case HandleKind.TypeReference: {
        var t = r.GetTypeReference((TypeReferenceHandle)h);
        string name = r.GetString(t.Name);
        if (!t.ResolutionScope.IsNil && t.ResolutionScope.Kind == HandleKind.TypeReference)
          return TypeName(r, (EntityHandle)t.ResolutionScope, depth + 1) + "+" + name;
        string ns = r.GetString(t.Namespace);
        return ns.Length > 0 ? ns + "." + name : name;
      }
      case HandleKind.TypeSpecification: {
        var ts = r.GetTypeSpecification((TypeSpecificationHandle)h);
        var br = r.GetBlobReader(ts.Signature);
        if (br.Length > 0 && br.ReadByte() == 0x15) {
          br.ReadByte();
          var inner = br.ReadTypeHandle();
          return TypeName(r, inner, depth + 1);
        }
        return "[TypeSpec]";
      }
      case HandleKind.ModuleReference: return "[module " + r.GetString(r.GetModuleReference((ModuleReferenceHandle)h).Name) + "]";
      case HandleKind.MethodDefinition: {
        var m = r.GetMethodDefinition((MethodDefinitionHandle)h);
        return TypeName(r, m.GetDeclaringType(), depth + 1);
      }
    }
    return null;
  }

  static string Ver(Version v) => v == null ? null : J.S(v.ToString());

  static string Dump(string path) {
    var bytes = File.ReadAllBytes(path);
    using var pe = new PEReader(ImmutableArray.Create(bytes));
    if (!pe.HasMetadata) return J.Obj(("file", J.S(path)), ("managed", "false"));
    var r = pe.GetMetadataReader();
    var o = new List<(string, string)>();
    o.Add(("file", J.S(path)));
    o.Add(("managed", "true"));
    o.Add(("mdVersion", J.S(r.MetadataVersion)));
    var rows = new List<string>();
    for (int i = 0; i <= 0x2c; i++) rows.Add(J.N(r.GetTableRowCount((TableIndex)i)));
    o.Add(("rows", J.Arr(rows)));
    o.Add(("heaps", J.Obj(("strings", J.N(r.GetHeapSize(HeapIndex.String))), ("us", J.N(r.GetHeapSize(HeapIndex.UserString))),
      ("blob", J.N(r.GetHeapSize(HeapIndex.Blob))), ("guid", J.N(r.GetHeapSize(HeapIndex.Guid))))));
    var mod = r.GetModuleDefinition();
    o.Add(("module", J.Obj(("name", J.S(r.GetString(mod.Name))), ("mvid", J.S(r.GetGuid(mod.Mvid).ToString())))));
    if (r.IsAssembly) {
      var a = r.GetAssemblyDefinition();
      o.Add(("assembly", J.Obj(("name", J.S(r.GetString(a.Name))), ("version", Ver(a.Version)), ("culture", J.S(r.GetString(a.Culture))),
        ("publicKey", J.Hex(r.GetBlobBytes(a.PublicKey))), ("flags", J.N((int)a.Flags)), ("hashAlg", J.N((int)a.HashAlgorithm)))));
    }
    o.Add(("assemblyRefs", J.Arr(r.AssemblyReferences.Select(h => {
      var a = r.GetAssemblyReference(h);
      return J.Obj(("name", J.S(r.GetString(a.Name))), ("version", Ver(a.Version)), ("culture", J.S(r.GetString(a.Culture))),
        ("key", J.Hex(r.GetBlobBytes(a.PublicKeyOrToken))), ("flags", J.N((int)a.Flags)));
    }))));
    // TypeDefs in row order.
    var tds = new List<string>();
    var methodType = new Dictionary<int, int>();
    foreach (var h in r.TypeDefinitions) {
      var t = r.GetTypeDefinition(h);
      int row = MetadataTokens.GetRowNumber(h);
      var dt = t.GetDeclaringType();
      var ms = t.GetMethods().Select(m => MetadataTokens.GetRowNumber(m)).ToList();
      foreach (var m in ms) methodType[m] = row;
      tds.Add(J.Obj(("ns", J.S(r.GetString(t.Namespace))), ("name", J.S(r.GetString(t.Name))), ("flags", J.N((int)t.Attributes)),
        ("full", J.S(TypeName(r, h))),
        ("extends", J.S(TypeName(r, t.BaseType))), ("enclosing", dt.IsNil ? "0" : J.N(MetadataTokens.GetRowNumber(dt))),
        ("methods", J.Arr(ms.Select(m => J.N(m)))), ("fields", J.Arr(t.GetFields().Select(f => J.N(MetadataTokens.GetRowNumber(f)))))));
    }
    o.Add(("typeDefs", J.Arr(tds)));
    var mds = new List<string>();
    var il = new List<string>();
    foreach (var h in r.MethodDefinitions) {
      var m = r.GetMethodDefinition(h);
      int row = MetadataTokens.GetRowNumber(h);
      mds.Add(J.Obj(("name", J.S(r.GetString(m.Name))), ("flags", J.N((int)m.Attributes)), ("impl", J.N((int)m.ImplAttributes)), ("rva", J.N(m.RelativeVirtualAddress))));
      if (m.RelativeVirtualAddress == 0) continue;
      try {
        var body = pe.GetMethodBody(m.RelativeVirtualAddress);
        var code = body.GetILBytes();
        var calls = new List<uint>(); var strs = new List<uint>();
        int p = 0; bool bad = false;
        while (p < code.Length) {
          int v = code[p++];
          if (v == 0xFE) { if (p >= code.Length) { bad = true; break; } v = 0xFE00 | code[p++]; }
          if (!Ops.TryGetValue(v, out var op)) { bad = true; break; }
          int sz = 0;
          switch (op.OperandType) {
            case OperandType.InlineNone: sz = 0; break;
            case OperandType.ShortInlineBrTarget: case OperandType.ShortInlineI: case OperandType.ShortInlineVar: sz = 1; break;
            case OperandType.InlineVar: sz = 2; break;
            case OperandType.InlineI8: case OperandType.InlineR: sz = 8; break;
            case OperandType.InlineSwitch:
              if (p + 4 > code.Length) { bad = true; break; }
              sz = 4 + 4 * (int)BitConverter.ToUInt32(code, p); break;
            default: sz = 4; break;
          }
          if (bad || sz < 0 || p + sz > code.Length) { bad = true; break; }
          if (sz == 4 && (op.OperandType == OperandType.InlineMethod)) {
            uint tok = BitConverter.ToUInt32(code, p);
            if (op.Value == OpCodes.Call.Value || op.Value == OpCodes.Callvirt.Value || op.Value == OpCodes.Newobj.Value
              || op.Value == OpCodes.Ldftn.Value || op.Value == OpCodes.Ldvirtftn.Value || op.Value == OpCodes.Jmp.Value) {
              if (!calls.Contains(tok)) calls.Add(tok);
            }
          }
          if (op.Value == OpCodes.Ldstr.Value) { uint tok = BitConverter.ToUInt32(code, p); uint off = tok & 0xFFFFFF; if (!strs.Contains(off)) strs.Add(off); }
          p += sz;
        }
        il.Add(J.Obj(("m", J.N(row)), ("size", J.N(code.Length)), ("bad", bad ? "true" : null),
          ("calls", J.Arr(calls.Select(t => J.S(t.ToString("x8"))))), ("strings", J.Arr(strs.Select(t => J.N(t))))));
      } catch (Exception e) {
        il.Add(J.Obj(("m", J.N(row)), ("error", J.S(e.GetType().Name))));
      }
    }
    o.Add(("methods", J.Arr(mds)));
    o.Add(("il", J.Arr(il)));
    o.Add(("fields", J.Arr(r.FieldDefinitions.Select(h => { var f = r.GetFieldDefinition(h); return J.Obj(("name", J.S(r.GetString(f.Name))), ("flags", J.N((int)f.Attributes)), ("rva", J.N(f.GetRelativeVirtualAddress()))); }))));
    o.Add(("typeRefs", J.Arr(r.TypeReferences.Select(h => J.S(TypeName(r, h))))));
    var mrs = new List<string>();
    foreach (var h in r.MemberReferences) {
      var m = r.GetMemberReference(h);
      mrs.Add(J.Obj(("parent", J.S(TypeName(r, m.Parent))), ("name", J.S(r.GetString(m.Name)))));
    }
    o.Add(("memberRefs", J.Arr(mrs)));
    var modRefs = new List<string>();
    for (int i = 1; i <= r.GetTableRowCount(TableIndex.ModuleRef); i++) modRefs.Add(J.S(r.GetString(r.GetModuleReference(MetadataTokens.ModuleReferenceHandle(i)).Name)));
    o.Add(("moduleRefs", J.Arr(modRefs)));
    var pinv = new List<string>();
    foreach (var h in r.MethodDefinitions) {
      var m = r.GetMethodDefinition(h);
      var imp = m.GetImport();
      if (imp.Module.IsNil && imp.Name.IsNil) continue;
      pinv.Add(J.Obj(("method", J.S(TypeName(r, m.GetDeclaringType()) + "::" + r.GetString(m.Name))), ("module", J.S(imp.Module.IsNil ? null : r.GetString(r.GetModuleReference(imp.Module).Name))),
        ("name", J.S(r.GetString(imp.Name))), ("flags", J.N((int)imp.Attributes))));
    }
    o.Add(("pinvoke", J.Arr(pinv)));
    // Entry point.
    var cor = pe.PEHeaders.CorHeader;
    if (cor != null) {
      o.Add(("entryToken", J.S(cor.EntryPointTokenOrRelativeVirtualAddress.ToString("x8"))));
      if ((cor.Flags & CorFlags.NativeEntryPoint) == 0 && (cor.EntryPointTokenOrRelativeVirtualAddress >> 24) == 6) {
        try {
          var mh = MetadataTokens.MethodDefinitionHandle(cor.EntryPointTokenOrRelativeVirtualAddress & 0xFFFFFF);
          var m = r.GetMethodDefinition(mh);
          o.Add(("entryPoint", J.S(TypeName(r, m.GetDeclaringType()) + "::" + r.GetString(m.Name))));
        } catch (Exception) { }
      }
    }
    // Manifest resources.
    var res = new List<string>();
    var dotres = new List<string>();
    foreach (var h in r.ManifestResources) {
      var mr = r.GetManifestResource(h);
      string name = r.GetString(mr.Name);
      var parts = new List<(string, string)> { ("name", J.S(name)), ("offset", J.N(mr.Offset)), ("flags", J.N((int)mr.Attributes)) };
      if (mr.Implementation.IsNil && cor != null) {
        try {
          int sec = cor.ResourcesDirectory.RelativeVirtualAddress;
          var blk = pe.GetSectionData(sec);
          var rd = blk.GetReader();
          rd.Offset = (int)mr.Offset;
          int len = rd.ReadInt32();
          var data = rd.ReadBytes(len);
          parts.Add(("size", J.N(len)));
          parts.Add(("sha256", J.Hex(System.Security.Cryptography.SHA256.HashData(data))));
          if (len >= 4 && BitConverter.ToUInt32(data, 0) == 0xBEEFCACE) {
            var ents = new List<string>();
            try {
              using var rr = new System.Resources.ResourceReader(new MemoryStream(data));
              var en = rr.GetEnumerator();
              var keys = new List<string>();
              while (en.MoveNext()) keys.Add((string)en.Key);
              foreach (var k in keys) {
                rr.GetResourceData(k, out string type, out byte[] rdata);
                string val = null; int plen = rdata.Length;
                if (type == "ResourceTypeCode.String") {
                  var br = new BinaryReader(new MemoryStream(rdata), Encoding.UTF8);
                  val = br.ReadString();
                } else if (type == "ResourceTypeCode.ByteArray" || type == "ResourceTypeCode.Stream") {
                  plen = (int)BitConverter.ToUInt32(rdata, 0);
                }
                ents.Add(J.Obj(("name", J.S(k)), ("type", J.S(type)), ("value", val == null ? null : J.S(val)), ("len", J.N(plen))));
              }
              dotres.Add(J.Obj(("resource", J.S(name)), ("entries", J.Arr(ents))));
            } catch (Exception e) {
              dotres.Add(J.Obj(("resource", J.S(name)), ("error", J.S(e.GetType().Name + ": " + e.Message))));
            }
          }
        } catch (Exception e) { parts.Add(("error", J.S(e.GetType().Name))); }
      } else if (!mr.Implementation.IsNil) {
        parts.Add(("impl", J.S(mr.Implementation.Kind.ToString())));
      }
      res.Add(J.Obj(parts.ToArray()));
    }
    o.Add(("resources", J.Arr(res)));
    o.Add(("dotResources", J.Arr(dotres)));
    // Custom attributes.
    var cas = new List<string>();
    var prov = new CaProvider();
    foreach (var h in r.CustomAttributes) {
      var ca = r.GetCustomAttribute(h);
      string type = null;
      if (ca.Constructor.Kind == HandleKind.MemberReference) type = TypeName(r, r.GetMemberReference((MemberReferenceHandle)ca.Constructor).Parent);
      else if (ca.Constructor.Kind == HandleKind.MethodDefinition) type = TypeName(r, r.GetMethodDefinition((MethodDefinitionHandle)ca.Constructor).GetDeclaringType());
      string args = null;
      try {
        var v = ca.DecodeValue(prov);
        args = J.Arr(v.FixedArguments.Select(a => Val(a.Value)).Concat(v.NamedArguments.Select(a => J.Obj(("n", J.S(a.Name)), ("v", Val(a.Value))))));
      } catch (Exception) { args = null; }
      cas.Add(J.Obj(("parent", J.S(MetadataTokens.GetToken(ca.Parent).ToString("x8"))), ("type", J.S(type)), ("args", args)));
    }
    o.Add(("attributes", J.Arr(cas)));
    // User strings.
    var us = new List<string>();
    var uh = MetadataTokens.UserStringHandle(1);
    int guard = 0;
    while (!uh.IsNil && guard++ < 10000000) {
      int off = MetadataTokens.GetHeapOffset(uh);
      if (off >= r.GetHeapSize(HeapIndex.UserString)) break;
      us.Add(J.Obj(("o", J.N(off)), ("s", J.S(r.GetUserString(uh)))));
      uh = r.GetNextHandle(uh);
    }
    o.Add(("userStrings", J.Arr(us)));
    return J.Obj(o.ToArray());
  }

  static string Val(object v) {
    if (v == null) return "null";
    if (v is string s) return J.S(s);
    if (v is bool b) return b ? "true" : "false";
    if (v is ImmutableArray<CustomAttributeTypedArgument<string>> arr) return J.Arr(arr.Select(a => Val(a.Value)));
    if (v is IConvertible c) return J.S(Convert.ToString(c, System.Globalization.CultureInfo.InvariantCulture));
    return J.S(v.ToString());
  }

  static int Main(string[] args) {
    InitOps();
    var files = new List<string>();
    foreach (var a in args) { if (a.StartsWith("@")) files.AddRange(File.ReadAllLines(a.Substring(1)).Where(l => l.Trim().Length > 0)); else files.Add(a); }
    var stdout = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = false };
    foreach (var f in files) {
      string line;
      try { line = Dump(f); }
      catch (Exception e) { line = J.Obj(("file", J.S(f)), ("error", J.S(e.GetType().Name + ": " + e.Message))); }
      stdout.WriteLine(line);
      stdout.Flush();
    }
    return 0;
  }
}
