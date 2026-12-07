'use strict';
// ════════════════════════════════════════════════════════════════════════════
// dotnet-assembly.js — what a .NET assembly is, does and carries, from its
// metadata (dotnet-metadata.js) and its containers (dotnet-resources.js).
//
// `DotnetAssembly.analyse(bytes, clr, rvaToOffset, opts)` takes the file, the CLR
// header the PE reader parsed (`pe.dotnet`) and an RVA → file offset
// mapping, and returns a plain-data model (no reader, no bytes) that the PE
// analyser keeps as `pe.dotnet.assembly`:
//
//   ok, problems, limits, oddities   whether the metadata was read; what
//                could not be read (damage), what was not read (a limit)
//   metadata     version, streams, table stream kind, row counts, heaps
//   identity     module, MVID, assembly name / version / culture / public
//                key token / flags, target framework, the assembly-level
//                attributes (title, company, GUID, InternalsVisibleTo…)
//   shape        what kind of program: WinForms / WPF / console / service /
//                class library …, with the evidence
//   entryPoint   "Ns.Type::Method" from the CLR header's token
//   references   assemblies it references, with versions
//   counts       types, methods, fields, member references, strings…
//   namespaces   [{ name, types }]
//   types        [{ name, kind, base, methods, fields, flags }] (capped)
//   apis         framework members it references, by type:
//                [{ type, members: [names], callers }] (capped)
//   notable      the referenced members an analyst looks for first
//                (downloading, loading code, starting processes, crypto,
//                registry, WMI…) with the methods that call them. A list of
//                facts: nothing here rates the file.
//   pinvoke      [{ dll, name, method, callers }]: the managed program's
//                native imports (ImplMap + ModuleRef)
//   strings      the #US heap (every string literal in the code):
//                [{ offset, value, users: [methods that load it] }]
//   resources    manifest resources: [{ name, size, public, where, magic,
//                format, entries }] (`.resources` containers read)
//   arrays       static array initialisers (FieldRVA data) large enough to
//                be a payload: [{ field, size, offset, magic, users }]
//   obfuscation  [{ name, evidence }]: protectors named by their markers,
//                and the signs that name no protector
//   reach        what the entry point (and module initialiser) reach
//                through calls inside the assembly: APIs, P/Invokes, strings
//   il           { methods, scanned, bad, cut }
//
// `DotnetAssembly.text(model)` is the text the analysers scan: the string
// literals, one per line, then the `.resources` string values.
// `DotnetAssembly.innerFiles(model, bytes)` lists the files it carries for
// the contents scan (InnerFiles entries): embedded resources, `.resources`
// byte[] / stream entries and the byte arrays inside serialized objects,
// Costura's embedded assemblies inflated, large array initialisers.
// `DotnetAssembly.host(bytes)` reads a native apphost: the managed DLL it
// starts, and the single-file bundle appended to it.
//
// Limits: PARSER_LIMITS.DOTNET_* (constants.js, SECURITY.md). Pure: no DOM.
// ════════════════════════════════════════════════════════════════════════════

const DotnetAssembly = (() => {
  const lim = (k, d) => ((typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS[k]) || d);
  const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;

  // Assembly-level attributes worth showing, by type name → label.
  const ASM_ATTRS = Object.freeze({
    'System.Reflection.AssemblyTitleAttribute': 'Title',
    'System.Reflection.AssemblyDescriptionAttribute': 'Description',
    'System.Reflection.AssemblyCompanyAttribute': 'Company',
    'System.Reflection.AssemblyProductAttribute': 'Product',
    'System.Reflection.AssemblyCopyrightAttribute': 'Copyright',
    'System.Reflection.AssemblyTrademarkAttribute': 'Trademark',
    'System.Reflection.AssemblyConfigurationAttribute': 'Configuration',
    'System.Reflection.AssemblyFileVersionAttribute': 'File version',
    'System.Reflection.AssemblyInformationalVersionAttribute': 'Informational version',
    'System.Runtime.InteropServices.GuidAttribute': 'GUID',
    'System.Runtime.InteropServices.ComVisibleAttribute': 'COM visible',
    'System.Runtime.Versioning.TargetFrameworkAttribute': 'Target framework',
    'System.Runtime.CompilerServices.InternalsVisibleToAttribute': 'InternalsVisibleTo',
    'System.Reflection.AssemblyMetadataAttribute': 'Metadata',
    'System.Security.AllowPartiallyTrustedCallersAttribute': 'AllowPartiallyTrustedCallers',
    'System.Runtime.CompilerServices.SuppressIldasmAttribute': 'SuppressIldasm',
  });

  // Members an analyst looks for first, by what they do. Matched on
  // "Type::Member" (a trailing `*` matches every member of the type).
  // Facts for the reader: none of this rates the file.
  const NOTABLE = [
    ['download', ['System.Net.WebClient::Download*', 'System.Net.WebClient::Upload*', 'System.Net.WebClient::OpenRead', 'System.Net.Http.HttpClient::*',
      'System.Net.WebRequest::Create', 'System.Net.HttpWebRequest::GetResponse', 'System.Net.WebRequest::GetResponse', 'System.Net.FtpWebRequest::*']],
    ['sockets', ['System.Net.Sockets.TcpClient::*', 'System.Net.Sockets.Socket::Connect', 'System.Net.Sockets.UdpClient::*', 'System.Net.Sockets.TcpListener::*']],
    ['load code', ['System.Reflection.Assembly::Load', 'System.Reflection.Assembly::LoadFile', 'System.Reflection.Assembly::LoadFrom', 'System.Reflection.Assembly::UnsafeLoadFrom',
      'System.AppDomain::Load', 'System.Reflection.MethodBase::Invoke', 'System.Reflection.MethodInfo::Invoke', 'System.Reflection.Assembly::get_EntryPoint',
      'System.Activator::CreateInstance', 'System.Reflection.Emit.*::*', 'System.Runtime.InteropServices.Marshal::GetDelegateForFunctionPointer',
      'Microsoft.CSharp.CSharpCodeProvider::*', 'System.CodeDom.Compiler.CodeDomProvider::CompileAssemblyFrom*']],
    ['run processes', ['System.Diagnostics.Process::Start', 'System.Diagnostics.ProcessStartInfo::set_FileName', 'System.Diagnostics.ProcessStartInfo::set_Arguments',
      'System.Diagnostics.ProcessStartInfo::set_CreateNoWindow', 'System.Management.Automation.PowerShell::*']],
    ['memory', ['System.Runtime.InteropServices.Marshal::Copy', 'System.Runtime.InteropServices.Marshal::AllocHGlobal', 'System.Runtime.InteropServices.Marshal::WriteByte',
      'System.Runtime.InteropServices.Marshal::GetFunctionPointerForDelegate']],
    ['decode / decrypt', ['System.Convert::FromBase64String', 'System.Security.Cryptography.*::CreateDecryptor', 'System.Security.Cryptography.*::TransformFinalBlock',
      'System.Security.Cryptography.ProtectedData::Unprotect', 'System.IO.Compression.GZipStream::.ctor', 'System.IO.Compression.DeflateStream::.ctor']],
    ['registry', ['Microsoft.Win32.Registry*::SetValue', 'Microsoft.Win32.RegistryKey::CreateSubKey', 'Microsoft.Win32.RegistryKey::DeleteValue', 'Microsoft.Win32.RegistryKey::OpenSubKey']],
    ['WMI', ['System.Management.ManagementObjectSearcher::*', 'System.Management.ManagementClass::*', 'System.Management.ManagementObject::InvokeMethod']],
    ['files', ['System.IO.File::WriteAllBytes', 'System.IO.File::Copy', 'System.IO.File::Delete', 'System.IO.File::SetAttributes', 'System.IO.Path::GetTempPath',
      'System.Environment::GetFolderPath']],
    ['host and user', ['System.Environment::get_UserName', 'System.Environment::get_MachineName', 'System.Security.Principal.WindowsIdentity::GetCurrent',
      'System.Security.Principal.WindowsPrincipal::IsInRole', 'System.Net.Dns::GetHostName']],
    ['screen and input', ['System.Windows.Forms.Clipboard::*', 'System.Drawing.Graphics::CopyFromScreen', 'System.Windows.Forms.Screen::get_PrimaryScreen']],
    ['services and tasks', ['System.ServiceProcess.ServiceController::*', 'System.Configuration.Install.*::*']],
    ['debugger checks', ['System.Diagnostics.Debugger::get_IsAttached', 'System.Diagnostics.Debugger::IsLogging']],
  ];
  // A pattern matches the whole "Type::Member"; `*` stands for any run of
  // characters without a `::`.
  function glob(pat, s) {
    const parts = pat.split('*');
    if (!s.startsWith(parts[0])) return false;
    let at = parts[0].length;
    for (let i = 1; i < parts.length; i++) {
      const last = i === parts.length - 1;
      const next = last ? s.length - parts[i].length : s.indexOf(parts[i], at);
      if (next < at || (last && !s.endsWith(parts[i]))) return false;
      if (s.slice(at, next).includes('::')) return false;
      at = next + parts[i].length;
    }
    return at === s.length;
  }
  const notableGroup = (full) => {
    for (const [group, pats] of NOTABLE) if (pats.some(p => glob(p, full))) return group;
    return null;
  };

  // Marker type / attribute names → the protector they name.
  const MARKERS = [
    [/(?:^|\.)ConfusedByAttribute$/, 'ConfuserEx'],
    [/(?:^|\.)DotfuscatorAttribute$/, 'Dotfuscator'],
    [/^SmartAssembly\./, 'SmartAssembly'],
    [/(?:^|\.)Babel(?:Obfuscator)?Attribute$/, 'Babel Obfuscator'],
    [/^CryptoObfuscator\./, 'Crypto Obfuscator'],
    [/(?:^|\.)ProtectedWithCryptoObfuscatorAttribute$/, 'Crypto Obfuscator'],
    [/^<?AgileDotNetRT(?:64)?>?$/, 'Agile.NET (CliSecure)'],
    [/^<?CliSecureRT(?:64)?>?$/, 'Agile.NET (CliSecure)'],
    [/^Costura\.AssemblyLoader$/, 'Costura.Fody'],
    [/(?:^|\.)YanoAttribute$/, 'Yano'],
    [/(?:^|\.)ObfuscatedByGoliath$/, 'Goliath.NET'],
    [/(?:^|\.)NineRays\./, 'Spices.Net'],
  ];

  // Characters no compiler writes in a name: C0 / C1 controls, format and
  // zero-width characters, private use, unpaired surrogates.
  const UNREADABLE_RX = /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\uE000-\uF8FF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]/;

  const esc = (s) => String(s).replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\uE000-\uF8FF\uD800-\uDFFF]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));

  function entropy(b, off, n) {
    if (!n) return 0;
    const c = new Uint32Array(256);
    for (let i = off; i < off + n; i++) c[b[i]]++;
    let h = 0;
    for (let i = 0; i < 256; i++) if (c[i]) { const p = c[i] / n; h -= p * Math.log2(p); }
    return Math.round(h * 100) / 100;
  }

  function sniff(bytes) {
    if (typeof BinaryOverlay !== 'undefined' && BinaryOverlay.sniffMagic) {
      const m = BinaryOverlay.sniffMagic(bytes.subarray(0, 32));
      if (m) return m.label;
    }
    if (bytes.length >= 2 && bytes[0] === 0x4D && bytes[1] === 0x5A) return 'PE (MZ)';
    return null;
  }

  // `opts.sectionEnd(rva)`: the file offset where the section holding
  // `rva` ends; the metadata and the resources are read no further (the
  // loader maps no more of the file there).
  function analyse(bytes, clr, rvaToOffset, opts) {
    const sectionEnd = (opts && typeof opts.sectionEnd === 'function') ? opts.sectionEnd : () => bytes.length;
    const t0 = Date.now();
    const deadline = t0 + lim('DOTNET_TIME_MS', 12000);
    // problems: parts of the metadata that could not be read (damage);
    // limits: parts not read because a PARSER_LIMITS budget ran out.
    const dn = { ok: false, problems: [], limits: [], oddities: [] };
    if (!clr || typeof DotnetMetadata === 'undefined') return dn;
    const mdOff = clr.metadataRva ? rvaToOffset(clr.metadataRva) : -1;
    let mdSize = clr.metadataSize >>> 0;
    if (mdOff >= 0) {
      const room = Math.max(0, Math.min(bytes.length, sectionEnd(clr.metadataRva)) - mdOff);
      if (mdSize > room) { dn.problems.push('the metadata runs past the end of its section'); mdSize = room; }
    }
    const md = mdOff >= 0 ? DotnetMetadata.read(bytes, { offset: mdOff, size: mdSize, rvaToOffset, deadline }) : null;
    if (!md) {
      dn.problems.push(mdOff >= 0 ? 'there is no metadata root (BSJB) where the CLR header says the metadata is' : 'the CLR header points its metadata outside the file');
      return dn;
    }
    const T = DotnetMetadata.T;
    const R = md.rows;
    const g = md.get;
    dn.ok = true;
    dn.metadata = {
      version: md.version, streams: md.streams || [], tablesStream: md.tablesStream, heapSizes: md.heapSizes,
      rows: Object.fromEntries(DotnetMetadata.NAMES.map((n, i) => [n, R[i]]).filter(([, v]) => v > 0)),
    };

    // ── Identity ─────────────────────────────────────────────────────────
    const ver = (t, r, c) => [0, 1, 2, 3].map(i => g(t, r, c + i)).join('.');
    const id = { module: md.str(g(T.Module, 1, 1)), mvid: md.guid(g(T.Module, 1, 2)) };
    if (R[T.Assembly]) {
      const pk = md.blob(g(T.Assembly, 1, 6));
      id.name = md.str(g(T.Assembly, 1, 7));
      id.version = ver(T.Assembly, 1, 1);
      id.culture = md.str(g(T.Assembly, 1, 8)) || null;
      id.publicKeyToken = pk.length ? md.publicKeyToken(pk) : null;
      id.flags = g(T.Assembly, 1, 5);
    }
    id.attributes = [];
    dn.identity = id;

    // ── Custom attributes: the assembly's, and protector markers anywhere ─
    const markerHits = new Map();
    const markerAdd = (name, ev) => { if (!markerHits.has(name)) markerHits.set(name, []); const a = markerHits.get(name); if (a.length < 3 && !a.includes(ev)) a.push(ev); };
    let obfAttr = 0;
    const caRows = Math.min(R[T.CustomAttribute], lim('DOTNET_MAX_ROWS_READ', 2000000));
    for (let r = 1; r <= caRows; r++) {
      const parent = g(T.CustomAttribute, r, 0);
      const pt = parent >>> 24;
      const ca = md.customAttribute(r, false);
      const type = ca.type || '';
      const asmLevel = pt === T.Assembly || pt === T.Module;
      let label = asmLevel ? ASM_ATTRS[type] : null;
      for (const [rx, name] of MARKERS) if (rx.test(type)) { const full = md.customAttribute(r); markerAdd(name, 'attribute ' + type + argText(full.args)); }
      if (type === 'System.Reflection.ObfuscationAttribute' || type === 'System.Reflection.ObfuscateAssemblyAttribute') obfAttr++;
      if (!label && asmLevel && /Attribute$/.test(type) && !/^System\.(?:Runtime\.CompilerServices\.(?:CompilationRelaxations|RuntimeCompatibility|RefSafetyRules|Extension|Nullable\w*)|Diagnostics\.Debuggable)Attribute$/.test(type) && id.attributes.length < 40) label = type;
      if (!label) continue;
      const full = md.customAttribute(r);
      const args = full.args || [];
      let value = args.filter(a => !(a && typeof a === 'object' && !Array.isArray(a))).map(v => (Array.isArray(v) ? v.join(', ') : v === null ? 'null' : String(v))).join(', ');
      const named = args.filter(a => a && typeof a === 'object' && !Array.isArray(a) && 'n' in a);
      if (label === 'Target framework') {
        id.targetFramework = value;
        const disp = named.find(a => a.n === 'FrameworkDisplayName');
        if (disp && disp.v) id.targetFramework += ' (' + disp.v + ')';
        continue;
      }
      if (named.length) value += (value ? '; ' : '') + named.map(a => a.n + ' = ' + a.v).join(', ');
      id.attributes.push([label, full.args ? value : '(value not decoded)']);
    }
    if (obfAttr) markerAdd('Obfuscator settings', obfAttr + ' ObfuscationAttribute' + (obfAttr === 1 ? '' : 's') + ' (System.Reflection): settings written for an obfuscator to read');

    // ── References ──────────────────────────────────────────────────────
    dn.references = [];
    for (let r = 1; r <= R[T.AssemblyRef] && r <= 2000; r++) {
      const key = md.blob(g(T.AssemblyRef, r, 5));
      const isFull = g(T.AssemblyRef, r, 4) & 1;
      dn.references.push({ name: md.str(g(T.AssemblyRef, r, 6)), version: ver(T.AssemblyRef, r, 0),
        token: key.length ? (isFull ? md.publicKeyToken(key) : md.hex(key)) : null });
    }
    const refNames = new Set(dn.references.map(x => x.name));
    for (let r = 1; r <= R[T.ModuleRef] && r <= 2000; r++) {
      const n = md.str(g(T.ModuleRef, r, 0));
      for (const [rx, name] of MARKERS) if (rx.test(n.replace(/\.dll$/i, ''))) markerAdd(name, 'native module ' + n);
    }

    // ── Types ───────────────────────────────────────────────────────────
    const maxTypes = lim('DOTNET_MAX_LISTED', 2000);
    const ns = new Map();
    dn.types = [];
    const baseOf = new Map();
    let unreadable = 0;
    const unreadableEx = [];
    const noteName = (n, what) => {
      if (!n || !UNREADABLE_RX.test(n)) return;
      unreadable++;
      if (unreadableEx.length < 5) unreadableEx.push(what + ' "' + esc(n.slice(0, 16)) + (n.length > 16 ? '…' : '') + '"');
    };
    const typeNames = [];
    for (let r = 1; r <= R[T.TypeDef]; r++) {
      const flags = g(T.TypeDef, r, 0);
      const name = md.str(g(T.TypeDef, r, 1));
      const nsName = md.str(g(T.TypeDef, r, 2));
      const full = md.typeName(md.token(T.TypeDef, r)) || name;
      const base = md.typeName(g(T.TypeDef, r, 3));
      baseOf.set(r, base);
      for (const [rx, mname] of MARKERS) if (rx.test(full) || rx.test(name)) markerAdd(mname, 'type ' + full);
      noteName(name, 'type');
      if (r === 1 && name === '<Module>') continue;
      if (!md.enclosing(r)) ns.set(nsName, (ns.get(nsName) || 0) + 1);
      if (!/^</.test(name)) typeNames.push(name);
      if (dn.types.length < maxTypes) {
        let kind = (flags & 0x20) ? 'interface' : 'class';
        if (base === 'System.Enum') kind = 'enum';
        else if (base === 'System.ValueType') kind = 'struct';
        else if (base === 'System.MulticastDelegate') kind = 'delegate';
        dn.types.push({ name: full, kind, base: base && base !== 'System.Object' ? base : null,
          methods: md.typeMethods(r).length, fields: md.typeFields(r).length, visibility: (flags & 7) === 1 || (flags & 7) === 2 ? 'public' : 'internal' });
      }
    }
    dn.namespaces = Array.from(ns.entries()).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([name, types]) => ({ name: name || '(global)', types }));

    // ── Methods, fields: names ──────────────────────────────────────────
    for (let r = 1; r <= R[T.MethodDef]; r++) noteName(md.str(g(T.MethodDef, r, 3)), 'method');
    for (let r = 1; r <= R[T.Field]; r++) noteName(md.str(g(T.Field, r, 1)), 'field');

    // ── Shape ───────────────────────────────────────────────────────────
    const extendsAny = (names) => {
      for (const [, b2] of baseOf) if (b2 && names.includes(b2)) return b2;
      return null;
    };
    const shape = [];
    const form = extendsAny(['System.Windows.Forms.Form']);
    const wpf = extendsAny(['System.Windows.Application', 'System.Windows.Window']);
    const svc = extendsAny(['System.ServiceProcess.ServiceBase']);
    const inst = extendsAny(['System.Configuration.Install.Installer']);
    const page = extendsAny(['System.Web.UI.Page', 'System.Web.HttpApplication']);
    if (form) shape.push('WinForms (a type extends ' + form + ')');
    if (wpf) shape.push('WPF (a type extends ' + wpf + ')');
    if (svc) shape.push('Windows service (a type extends ' + svc + ')');
    if (inst) shape.push('installer class InstallUtil runs (extends ' + inst + ')');
    if (page) shape.push('ASP.NET (extends ' + page + ')');
    if (refNames.has('Microsoft.AspNetCore.Hosting') || refNames.has('Microsoft.AspNetCore')) shape.push('ASP.NET Core');
    dn.shape = shape;

    // ── Entry point ─────────────────────────────────────────────────────
    const ep = clr.entryPointToken >>> 0;
    let epRow = 0;
    if (clr.hasNativeEntryPoint) dn.entryPoint = { native: true, rva: ep };
    else if ((ep >>> 24) === T.MethodDef && (ep & 0xFFFFFF) >= 1 && (ep & 0xFFFFFF) <= R[T.MethodDef]) {
      epRow = ep & 0xFFFFFF;
      dn.entryPoint = { name: md.methodName(ep) };
    } else if ((ep >>> 24) === T.File && (ep & 0xFFFFFF) <= R[T.File]) {
      dn.entryPoint = { file: md.str(g(T.File, ep & 0xFFFFFF, 1)) };
    } else if (ep) {
      dn.entryPoint = { invalid: true, token: ep };
      dn.problems.push('the entry point token 0x' + ep.toString(16) + ' names no method');
    }

    // ── P/Invoke ────────────────────────────────────────────────────────
    const pinvokeOf = new Map();
    dn.pinvoke = [];
    for (let r = 1; r <= R[T.ImplMap]; r++) {
      const mf = g(T.ImplMap, r, 1);
      if ((mf >>> 24) !== T.MethodDef) continue;
      const mr = mf & 0xFFFFFF;
      if (pinvokeOf.has(mr)) continue;
      const modRow = g(T.ImplMap, r, 3);
      const dll = modRow ? md.str(g(T.ModuleRef, modRow, 0)) : '';
      const mname = md.str(g(T.MethodDef, mr, 3));
      const entry = { dll, name: md.str(g(T.ImplMap, r, 2)) || mname, method: md.methodName(md.token(T.MethodDef, mr)), callers: [] };
      pinvokeOf.set(mr, entry);
      if (dn.pinvoke.length < lim('DOTNET_MAX_LISTED', 2000)) dn.pinvoke.push(entry);
    }

    // ── Member references (what it calls in other assemblies) ───────────
    const mrRows = R[T.MemberRef];
    const byType = new Map();
    const mrName = new Array(mrRows + 1);
    for (let r = 1; r <= mrRows; r++) {
      const parent = md.memberParent(r) || '?';
      const name = md.str(g(T.MemberRef, r, 1));
      mrName[r] = parent + '::' + name;
      if (md.memberParentIsLocal(r)) continue;
      let e = byType.get(parent);
      if (!e) { e = { type: parent, members: new Set(), callers: 0 }; byType.set(parent, e); }
      if (e.members.size < 200) e.members.add(name);
    }

    // ── IL: who calls what, who loads which string ──────────────────────
    const il = md.scanIL({ maxBytes: lim('DOTNET_MAX_IL_BYTES', 64 * 1024 * 1024) });
    dn.il = { methods: R[T.MethodDef], scanned: il.scanned, bad: il.bad, broken: il.broken, cut: il.cut, bytes: il.bytes };
    if (il.cut) dn.limits.push('the method bodies were read only in part (' + il.scanned + ' of ' + R[T.MethodDef] + ' methods): a size or time limit was reached');
    const mName = (r) => md.methodName(md.token(T.MethodDef, r)) || ('method ' + r);
    // Method rows → names, each name once (overloads share one).
    const names = (rs) => Array.from(new Set(rs.map(mName)));
    const mrCallers = new Map();
    const strUsers = new Map();
    const fieldUsers = new Map();
    const pushCap = (map, key, val, cap) => { let a = map.get(key); if (!a) { a = []; map.set(key, a); } if (a.length < cap && !a.includes(val)) a.push(val); else if (a.length >= cap) a.more = (a.more || 0) + 1; };
    const resolveMethod = (tok) => {
      const t = tok >>> 24;
      if (t === T.MethodSpec) {
        const r = tok & 0xFFFFFF;
        if (r >= 1 && r <= R[T.MethodSpec]) return g(T.MethodSpec, r, 0);
        return 0;
      }
      return tok;
    };
    for (let r = 1; r <= R[T.MethodDef]; r++) {
      for (let i = il.callAt[r]; i < il.callAt[r + 1]; i++) {
        const tok = resolveMethod(il.calls[i]);
        const t = tok >>> 24, row = tok & 0xFFFFFF;
        if (t === T.MemberRef && row >= 1 && row <= mrRows) pushCap(mrCallers, row, r, 4);
        else if (t === T.MethodDef && pinvokeOf.has(row)) { const e = pinvokeOf.get(row); if (e.callers.length < 4 && !e.callers.includes(r)) e.callers.push(r); }
      }
      for (let i = il.strAt[r]; i < il.strAt[r + 1]; i++) pushCap(strUsers, il.strings[i], r, 3);
      for (let i = il.fldAt[r]; i < il.fldAt[r + 1]; i++) pushCap(fieldUsers, il.fields[i], r, 3);
    }
    for (const e of dn.pinvoke) e.callers = names(e.callers);
    for (const [row, callers] of mrCallers) {
      const e = byType.get(md.memberParent(row) || '?');
      if (e) e.callers += callers.length + (callers.more || 0);
    }
    dn.apis = Array.from(byType.values())
      .sort((a, b) => (a.type < b.type ? -1 : a.type > b.type ? 1 : 0))
      .slice(0, lim('DOTNET_MAX_LISTED', 2000))
      .map(e => ({ type: e.type, members: Array.from(e.members), callers: e.callers }));
    dn.notable = [];
    const notableAt = new Map();
    for (let r = 1; r <= mrRows && dn.notable.length < 300; r++) {
      const full = mrName[r];
      const group = notableGroup(full);
      if (!group) continue;
      let e = notableAt.get(full);
      if (!e) { e = { group, api: full, callers: [] }; notableAt.set(full, e); dn.notable.push(e); }
      for (const c of names(mrCallers.get(r) || [])) if (e.callers.length < 4 && !e.callers.includes(c)) e.callers.push(c);
    }

    // ── Strings (#US) ───────────────────────────────────────────────────
    const us = md.userStrings(lim('DOTNET_MAX_STRINGS', 100000), lim('DOTNET_TEXT_BYTES', 4 * 1024 * 1024));
    if (us.truncated) dn.limits.push('only the first ' + us.length.toLocaleString('en-US') + ' string literals were read' + (us.late ? ' (time limit)' : ' (size limit)'));
    dn.strings = [];
    let usCount = 0;
    for (const e of us) {
      if (!e.value) continue;
      usCount++;
      const users = strUsers.get(e.offset);
      dn.strings.push({ offset: e.offset, value: e.value, users: users ? names(users) : [] });
    }

    // ── Resources ───────────────────────────────────────────────────────
    const resBase = clr.resourcesRva ? rvaToOffset(clr.resourcesRva) : -1;
    const resEnd = resBase >= 0 ? Math.min(bytes.length, sectionEnd(clr.resourcesRva), resBase + (clr.resourcesSize >>> 0)) : -1;
    dn.resources = [];
    let resourceStrings = 0;
    for (let r = 1; r <= R[T.ManifestResource] && r <= lim('DOTNET_MAX_LISTED', 2000); r++) {
      const name = md.str(g(T.ManifestResource, r, 2));
      const off = g(T.ManifestResource, r, 0);
      const flags = g(T.ManifestResource, r, 1);
      const impl = g(T.ManifestResource, r, 3);
      const res = { name, public: (flags & 7) === 1, size: 0 };
      if (impl) {
        const t = impl >>> 24, row = impl & 0xFFFFFF;
        res.where = t === T.File ? 'in file ' + md.str(g(T.File, row, 1)) : t === T.AssemblyRef ? 'in assembly ' + md.str(g(T.AssemblyRef, row, 6)) : 'elsewhere';
        dn.resources.push(res);
        continue;
      }
      const at = resBase + off;
      if (resBase < 0 || at + 4 > resEnd) { res.error = 'outside the resources the CLR header points at'; dn.problems.push('resource ' + JSON.stringify(name).slice(0, 80) + ' is outside the resource data'); dn.resources.push(res); continue; }
      const len = u32(bytes, at);
      res.offset = at + 4;
      res.size = Math.min(len, Math.max(0, resEnd - at - 4));
      if (res.size < len) { res.cut = true; dn.problems.push('resource ' + JSON.stringify(name).slice(0, 80) + ' runs past the resource data'); }
      const data = bytes.subarray(res.offset, res.offset + res.size);
      const cos = DotnetResources.costura(name);
      if (cos) { res.format = 'costura'; res.costura = cos; markerAdd('Costura.Fody', 'resource ' + name); }
      if (DotnetResources.isResources(data)) {
        res.format = '.resources';
        const rr = DotnetResources.readResources(data, { maxEntries: lim('DOTNET_MAX_RESOURCE_ENTRIES', 10000) });
        res.entries = rr.entries.map(e => {
          const x = { name: e.name, type: e.type, kind: e.kind, size: e.len };
          if (e.kind === 'string' || e.kind === 'value') { x.value = e.value; if (e.kind === 'string') resourceStrings++; }
          if (e.kind === 'bytes' || e.kind === 'stream') { x.offset = res.offset + e.start; x.magic = sniff(bytes.subarray(x.offset, x.offset + Math.min(32, e.len))); }
          if (e.kind === 'object') {
            const c = (e.format === undefined || e.format === 1) ? DotnetResources.carveSerialized(data, e.start, e.start + e.len) : null;
            if (c) { x.carved = { offset: res.offset + c.start, size: c.len }; x.magic = sniff(bytes.subarray(x.carved.offset, x.carved.offset + Math.min(32, c.len))); }
          }
          return x;
        });
        for (const p of rr.problems) dn.problems.push('resource ' + JSON.stringify(name).slice(0, 80) + ': ' + p);
      } else if (!cos || !cos.compressed) {
        res.magic = sniff(data);
      }
      dn.resources.push(res);
    }

    // ── Static array initialisers (FieldRVA) ────────────────────────────
    dn.arrays = [];
    // Arrays of `minFact` bytes and more are listed; those of `minArr` and
    // more, or that start with a file's magic, are files it carries.
    const minArr = lim('DOTNET_ARRAY_MIN_BYTES', 4096);
    const minFact = 256;
    const layoutSize = new Map();
    for (let r = 1; r <= R[T.ClassLayout]; r++) layoutSize.set(g(T.ClassLayout, r, 2), g(T.ClassLayout, r, 1));
    const PRIM = { 0x02: 1, 0x03: 2, 0x04: 1, 0x05: 1, 0x06: 2, 0x07: 2, 0x08: 4, 0x09: 4, 0x0A: 8, 0x0B: 8, 0x0C: 4, 0x0D: 8 };
    const seenField = new Set();
    for (let r = 1; r <= R[T.FieldRVA]; r++) {
      const fr = g(T.FieldRVA, r, 1);
      if (seenField.has(fr) || fr < 1 || fr > R[T.Field]) continue;
      seenField.add(fr);
      const sig = md.blob(g(T.Field, fr, 2));
      let size = 0;
      if (sig.length >= 2 && sig[0] === 0x06) {
        if (sig[1] === 0x11) {
          const c = DotnetMetadata.compressed(sig, 2, sig.length);
          const tok = c ? md.typeDefOrRefEncoded(c.v) : 0;
          if ((tok >>> 24) === T.TypeDef) size = layoutSize.get(tok & 0xFFFFFF) || 0;
        } else size = PRIM[sig[1]] || 0;
      }
      const off = rvaToOffset(g(T.FieldRVA, r, 0));
      if (!(off >= 0) || size <= 0) continue;
      const avail = Math.max(0, Math.min(size, bytes.length - off));
      if (avail < minFact) continue;
      const head = bytes.subarray(off, off + Math.min(32, avail));
      const magic = avail >= 64 ? sniff(head) : null;
      const own = md.fieldOwner(fr);
      const users = names(fieldUsers.get(fr) || []);
      dn.arrays.push({ field: (own ? md.typeName(md.token(T.TypeDef, own)) : '?') + '::' + md.str(g(T.Field, fr, 1)), size: avail, offset: off, magic,
        head: md.hex(bytes.subarray(off, off + Math.min(16, avail))), entropy: entropy(bytes, off, Math.min(avail, 65536)), users,
        member: avail >= minArr || !!magic });
      if (dn.arrays.length >= 500) break;
    }

    // ── Entry point reach ───────────────────────────────────────────────
    const roots = [];
    if (epRow) roots.push(epRow);
    for (const r of md.typeMethods(1)) if (md.str(g(T.MethodDef, r, 3)) === '.cctor') roots.push(r);
    if (roots.length) {
      const seen = new Set(roots);
      const queue = roots.slice();
      const apis = new Set(), pinv = new Set(), strs = new Set();
      const cap = lim('DOTNET_MAX_REACH', 20000);
      while (queue.length && seen.size < cap) {
        const r = queue.shift();
        if (pinvokeOf.has(r)) pinv.add(pinvokeOf.get(r).dll + '!' + pinvokeOf.get(r).name);
        for (let i = il.callAt[r]; i < il.callAt[r + 1]; i++) {
          const tok = resolveMethod(il.calls[i]);
          const t = tok >>> 24, row = tok & 0xFFFFFF;
          if (t === T.MemberRef && row >= 1 && row <= mrRows) { if (!md.memberParentIsLocal(row)) apis.add(mrName[row]); }
          else if (t === T.MethodDef && row >= 1 && row <= R[T.MethodDef] && !seen.has(row)) { seen.add(row); queue.push(row); }
        }
        for (let i = il.strAt[r]; i < il.strAt[r + 1]; i++) if (strs.size < 200) strs.add(il.strings[i]);
      }
      dn.reach = { from: roots.map(mName), methods: seen.size, apis: Array.from(apis).sort().slice(0, 500), pinvoke: Array.from(pinv).sort(),
        strings: Array.from(strs).map(o => md.userString(o)).filter(Boolean).slice(0, 200) };
    }

    // ── Obfuscation and protection ──────────────────────────────────────
    const obf = [];
    for (const [name, ev] of markerHits) {
      const label = name === 'Costura.Fody' ? 'Costura.Fody (packs its dependencies into resources; not an obfuscator)'
        : name === 'Obfuscator settings' ? 'Obfuscation settings' : name;
      obf.push({ name: label, evidence: ev.join('; ') });
    }
    if (id.attributes.some(a => a[0] === 'SuppressIldasm')) obf.push({ name: 'SuppressIldasm', evidence: 'assembly attribute asking ILDasm not to disassemble it' });
    if (unreadable) obf.push({ name: 'Unreadable names', evidence: unreadable + ' type, method or field name' + (unreadable === 1 ? '' : 's') + ' with control, zero-width, format or private-use characters, e.g. ' + unreadableEx.join(', ') });
    const gib = gibberish(typeNames);
    if (gib) obf.push({ name: 'Generated names', evidence: gib });
    if (il.bad > 0 && il.bad >= Math.max(3, il.scanned * 0.05)) obf.push({ name: 'Unreadable method bodies', evidence: il.bad + ' of ' + il.scanned + ' method bodies are not valid IL (encrypted bodies, as anti-tamper protection leaves them)' });
    for (const o2 of md.oddities) obf.push({ name: 'Metadata oddity', evidence: o2 });
    if (clr.cb && clr.cb !== 72) obf.push({ name: 'Metadata oddity', evidence: 'CLR header size is ' + clr.cb + ' (compilers write 72)' });
    dn.obfuscation = obf;
    dn.oddities = md.oddities.slice();
    for (const p of md.problems) dn.problems.push(p);

    dn.counts = {
      types: R[T.TypeDef], methods: R[T.MethodDef], fields: R[T.Field], memberRefs: mrRows, typeRefs: R[T.TypeRef],
      strings: usCount, resources: R[T.ManifestResource], resourceStrings, pinvoke: pinvokeOf.size, references: R[T.AssemblyRef],
    };
    dn.ms = Date.now() - t0;
    return dn;
  }

  function argText(args) {
    if (!args || !args.length) return '';
    const s = args.map(a => (a && typeof a === 'object' && !Array.isArray(a) ? a.n + '=' + a.v : Array.isArray(a) ? '[…]' : JSON.stringify(a))).join(', ');
    return '(' + s.slice(0, 120) + ')';
  }

  // A protector's renamer gives every type a name of one length made of
  // random letters and digits; people write words. Says why when at least
  // half of ten or more type names share one length of 6+ and change
  // between upper case, lower case and digits far more often than words do.
  function gibberish(all) {
    const names = all.map(n => n.replace(/`\d+$/, ''));
    if (names.length < 10) return null;
    const byLen = new Map();
    for (const n of names) byLen.set(n.length, (byLen.get(n.length) || 0) + 1);
    let bestLen = 0, best = 0;
    for (const [l, c] of byLen) if (c > best) { best = c; bestLen = l; }
    if (bestLen < 6 || best < names.length * 0.5) return null;
    const cls = (c) => (/[a-z]/.test(c) ? 1 : /[A-Z]/.test(c) ? 2 : /[0-9]/.test(c) ? 3 : 4);
    let flips = 0, pairs = 0;
    const sample = names.filter(n => n.length === bestLen).slice(0, 200);
    for (const n of sample) for (let i = 1; i < n.length; i++) { pairs++; if (cls(n[i]) !== cls(n[i - 1])) flips++; }
    const rate = pairs ? flips / pairs : 0;
    if (rate < 0.45) return null;
    return best + ' of ' + names.length + ' type names are ' + bestLen + ' characters of mixed case and digits, e.g. ' + sample.slice(0, 3).map(n => '"' + esc(n) + '"').join(', ');
  }

  // The string literals, then the `.resources` string values: the text the
  // indicator sweep, the decoders and YARA read.
  function text(dn) {
    if (!dn || !dn.ok) return '';
    const max = lim('DOTNET_TEXT_BYTES', 4 * 1024 * 1024);
    const parts = [];
    let n = 0;
    for (const s of dn.strings || []) { if (n > max) break; parts.push(s.value); n += s.value.length + 1; }
    for (const r of dn.resources || []) {
      for (const e of r.entries || []) {
        if (n > max) break;
        if (e.kind === 'string' && e.value) { parts.push(e.value); n += e.value.length + 1; }
      }
    }
    return parts.join('\n');
  }

  // The files it carries, for the contents scan.
  function innerFiles(dn, bytes) {
    if (!dn || !dn.ok || typeof InnerFiles === 'undefined') return [];
    const max = lim('DOTNET_MAX_MEMBERS', 1000);
    const maxOut = InnerFiles.maxBytes();
    const list = [];
    // A member stored as it is carries its offset (`at`): the program's
    // listing orders what it carries by what those bytes are
    // (src/exe-contents.js).
    const slice = (off, size) => () => bytes.slice(off, off + size);
    const at = (e, off) => { e.at = off; return e; };
    const clean = (s) => String(s || '').replace(/[\\/\u0000-\u001F]+/g, '_').slice(0, 200) || '_';
    for (const r of dn.resources || []) {
      if (list.length >= max) break;
      if (r.where || r.error || !(r.size > 0)) continue;
      if (r.format === '.resources') {
        for (const e of r.entries || []) {
          if (list.length >= max) break;
          const p = 'resources/' + clean(r.name) + '/' + clean(e.name);
          if ((e.kind === 'bytes' || e.kind === 'stream') && e.size > 0) list.push(at(InnerFiles.entry(p, e.size, slice(e.offset, e.size)), e.offset));
          else if (e.carved && e.carved.size > 0) list.push(at(InnerFiles.entry(p, e.carved.size, slice(e.carved.offset, e.carved.size)), e.carved.offset));
        }
        continue;
      }
      if (r.costura && r.costura.compressed) {
        const p = 'resources/' + clean(r.name) + '/' + clean(r.costura.name);
        const off = r.offset, size = r.size;
        const c = InnerFiles.entry(p, 0, () => inflateRaw(bytes, off, size, maxOut));
        // Costura compresses the assemblies a program loads.
        c.kind = 'program';
        list.push(c);
        continue;
      }
      list.push(at(InnerFiles.entry('resources/' + clean(r.name), r.size, slice(r.offset, r.size)), r.offset));
    }
    for (const a of dn.arrays || []) {
      if (list.length >= max) break;
      if (!a.member) continue;
      list.push(at(InnerFiles.entry('arrays/' + clean(a.field), a.size, slice(a.offset, a.size)), a.offset));
    }
    const paths = InnerFiles.uniquePaths(list.map(e => e.path));
    list.forEach((e, i) => { e.path = paths[i]; });
    return list;
  }

  // Raw deflate (Costura, compressed bundles), stopped past `maxOut`.
  function inflateRaw(bytes, off, size, maxOut) {
    if (typeof Decompressor === 'undefined' || !Decompressor._hasPako) return null;
    let r;
    try { r = Decompressor._inflateRawStream(bytes, off, off + size, maxOut); } catch (_) { return null; } // loupe-allow:silent-catch — a member that will not inflate reads as unreadable (null)
    if (r.over || !r.outLen) return null;
    const out = new Uint8Array(r.outLen);
    let p = 0;
    for (const c of r.chunks) { out.set(c, p); p += c.length; }
    return out;
  }

  // A native apphost: the managed DLL it starts and the bundle appended to
  // it (a single-file app). Null when the file has no bundle marker.
  function host(bytes) {
    if (typeof DotnetResources === 'undefined') return null;
    const f = DotnetResources.findBundle(bytes);
    if (!f) return null;
    const out = { markerAt: f.markerAt, target: DotnetResources.apphostTarget(bytes), bundle: null, problems: [] };
    if (f.headerOffset > 0) {
      out.bundle = DotnetResources.readBundle(bytes, f.headerOffset, { maxEntries: lim('DOTNET_MAX_MEMBERS', 1000) });
      for (const p of out.bundle.problems) out.problems.push('single-file bundle: ' + p);
    } else if (f.headerOffset < 0) out.problems.push('the single-file bundle header offset is out of range');
    return out;
  }

  function hostInnerFiles(h, bytes) {
    if (!h || !h.bundle || typeof InnerFiles === 'undefined') return [];
    const maxOut = InnerFiles.maxBytes();
    const list = [];
    for (const f of h.bundle.files) {
      const stored = f.compressedSize || f.size;
      if (f.offset + stored > bytes.length || f.offset < 0) { list.push(InnerFiles.unreadable('bundle/' + f.path, f.size)); continue; }
      const off = f.offset;
      let e;
      if (f.compressedSize) e = InnerFiles.entry('bundle/' + f.path, f.size, () => inflateRaw(bytes, off, stored, maxOut));
      else { e = InnerFiles.entry('bundle/' + f.path, f.size, () => bytes.slice(off, off + stored)); e.at = off; }
      // Its type in the bundle's manifest, for the order the contents scan
      // reaches files in (src/exe-contents.js).
      if (f.type === 'assembly' || f.type === 'native binary') e.kind = 'program';
      else if (f.type === 'deps.json' || f.type === 'runtimeconfig.json') e.kind = 'json';
      list.push(e);
    }
    const paths = InnerFiles.uniquePaths(list.map(e => e.path));
    list.forEach((e, i) => { e.path = paths[i]; });
    return list;
  }

  return Object.freeze({ analyse, text, innerFiles, host, hostInnerFiles, NOTABLE, esc });
})();

if (typeof window !== 'undefined') window.DotnetAssembly = DotnetAssembly;
