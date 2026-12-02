// mdump: ground truth for the .NET fixtures, written with System.Reflection.Metadata (the reference reader).
//
//   mdump meta <assembly> <out.txt>        metadata tables, heaps, signatures, IL bodies (bytes + EH clauses)
//   mdump resw <out.resources>             writes the fixture .resources file (one entry per primitive type code)
//   mdump resdump <in.resources> <out.txt> entries of a .resources file as System.Resources.ResourceReader sees them
//
// Everything printed is deterministic for a given compiler output: MVID / ENC ids, PE timestamps, checksums and
// debug-directory payloads (PDB GUIDs and paths) are left out. Tokens are printed as 0xTTRRRRRR.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Resources;
using System.Text;

static class Program
{
    static int Main(string[] args)
    {
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        if (args.Length >= 3 && args[0] == "meta") { File.WriteAllText(args[2], MetaDump.Run(args[1]), new UTF8Encoding(false)); return 0; }
        if (args.Length >= 2 && args[0] == "resw") { Res.Write(args[1]); return 0; }
        if (args.Length >= 3 && args[0] == "resdump") { File.WriteAllText(args[2], Res.Dump(args[1]), new UTF8Encoding(false)); return 0; }
        if (args.Length >= 4 && args[0] == "bundlecheck") { File.WriteAllText(args[3], Bundle.Check(args[1], args[2]), new UTF8Encoding(false)); return 0; }
        Console.Error.WriteLine("usage: mdump meta <asm> <out> | resw <out.resources> | resdump <in.resources> <out>");
        return 2;
    }
}

static class Res
{
    public static void Write(string path)
    {
        using var w = new ResourceWriter(path);
        w.AddResource("greeting", "Hello from Peregrine.Fixture.Strings");
        w.AddResource("unicode", "ünïcöde € \U0001F600");
        w.AddResource("empty", "");
        w.AddResource("null_value", (string)null);
        w.AddResource("bool", (object)true);
        w.AddResource("char", (object)'Z');
        w.AddResource("byte", (object)(byte)200);
        w.AddResource("sbyte", (object)(sbyte)-5);
        w.AddResource("int16", (object)(short)-1234);
        w.AddResource("uint16", (object)(ushort)60000);
        w.AddResource("int32", (object)123456789);
        w.AddResource("uint32", (object)4000000000u);
        w.AddResource("int64", (object)-9000000000000L);
        w.AddResource("uint64", (object)18000000000000000000UL);
        w.AddResource("single", (object)1.5f);
        w.AddResource("double", (object)-2.25e100);
        w.AddResource("decimal", (object)12345.6789m);
        w.AddResource("datetime", (object)new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc));
        w.AddResource("timespan", (object)new TimeSpan(1, 2, 3, 4, 5));
        w.AddResource("bytes", new byte[] { 0, 1, 2, 0xFE, 0xFF });
        w.AddResource("stream", new MemoryStream(Encoding.ASCII.GetBytes("stream resource payload")));
        w.Generate();
    }

    public static string Dump(string path)
    {
        var sb = new StringBuilder();
        sb.Append("# entries of ").Append(Path.GetFileName(path)).Append(" (ResourceReader order; name type value)\n");
        using var r = new ResourceReader(path);
        var e = r.GetEnumerator();
        var rows = new List<string>();
        while (e.MoveNext())
        {
            string name = (string)e.Key;
            r.GetResourceData(name, out string type, out byte[] data);
            object v = e.Value;
            rows.Add(name + "\t" + type + "\t" + Fmt.Value(v) + "\traw=" + Convert.ToHexString(data));
        }
        foreach (var row in rows) sb.Append(row).Append('\n');
        return sb.ToString();
    }
}

// Members of a single-file bundle, from the files of the same app published without PublishSingleFile: name, size,
// sha256 prefix, and the offset of the file's bytes inside the bundle when they are stored uncompressed.
static class Bundle
{
    public static string Check(string bundlePath, string dir)
    {
        byte[] bundle = File.ReadAllBytes(bundlePath);
        var sb = new StringBuilder();
        sb.Append("# members of ").Append(Path.GetFileName(bundlePath)).Append(": relative path, size, sha256[:16], offset in the bundle (or 'compressed / not stored')\n");
        var files = Directory.GetFiles(dir, "*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(dir, f).Replace('\\', '/')).OrderBy(f => f, StringComparer.Ordinal);
        foreach (var rel in files)
        {
            byte[] data = File.ReadAllBytes(Path.Combine(dir, rel));
            int at = data.Length == 0 ? -1 : bundle.AsSpan().IndexOf(data);
            string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data)).Substring(0, 16).ToLowerInvariant();
            sb.Append(rel).Append('\t').Append(data.Length).Append('\t').Append(hash).Append('\t')
              .Append(at >= 0 ? "0x" + at.ToString("X") : "compressed / not stored").Append('\n');
        }
        return sb.ToString();
    }
}

static class Fmt
{
    public static string Hex(int token) => "0x" + token.ToString("X8");
    public static string Bytes(byte[] b) => b == null ? "null" : Convert.ToHexString(b);

    public static string Str(string s)
    {
        if (s == null) return "null";
        var sb = new StringBuilder("\"");
        foreach (char c in s)
        {
            if (c == '"' || c == '\\') sb.Append('\\').Append(c);
            else if (c < 0x20 || c >= 0x7F) sb.Append("\\u").Append(((int)c).ToString("x4"));
            else sb.Append(c);
        }
        return sb.Append('"').ToString();
    }

    public static string Value(object v)
    {
        switch (v)
        {
            case null: return "null";
            case string s: return Str(s);
            case char c: return "'" + Str(c.ToString()).Trim('"') + "'";
            case bool b: return b ? "true" : "false";
            case float f: return f.ToString("R", CultureInfo.InvariantCulture) + "f";
            case double d: return d.ToString("R", CultureInfo.InvariantCulture);
            case byte[] bytes: return "bytes:" + Convert.ToHexString(bytes);
            case Stream st: { var ms = new MemoryStream(); st.CopyTo(ms); return "stream:" + Convert.ToHexString(ms.ToArray()); }
            case DateTime dt: return "datetime:" + dt.ToString("o", CultureInfo.InvariantCulture);
            case IFormattable fm: return fm.ToString(null, CultureInfo.InvariantCulture);
            default: return v.ToString();
        }
    }
}

// Signature / custom-attribute type provider: renders types the way ildasm writes them (approximately).
sealed class TypeNames : ISignatureTypeProvider<string, object>, ICustomAttributeTypeProvider<string>
{
    readonly MetadataReader _r;
    public TypeNames(MetadataReader r) { _r = r; }

    public string GetPrimitiveType(PrimitiveTypeCode t) => t switch
    {
        PrimitiveTypeCode.Boolean => "bool", PrimitiveTypeCode.Char => "char", PrimitiveTypeCode.SByte => "int8",
        PrimitiveTypeCode.Byte => "uint8", PrimitiveTypeCode.Int16 => "int16", PrimitiveTypeCode.UInt16 => "uint16",
        PrimitiveTypeCode.Int32 => "int32", PrimitiveTypeCode.UInt32 => "uint32", PrimitiveTypeCode.Int64 => "int64",
        PrimitiveTypeCode.UInt64 => "uint64", PrimitiveTypeCode.Single => "float32", PrimitiveTypeCode.Double => "float64",
        PrimitiveTypeCode.IntPtr => "native int", PrimitiveTypeCode.UIntPtr => "native uint", PrimitiveTypeCode.Object => "object",
        PrimitiveTypeCode.String => "string", PrimitiveTypeCode.TypedReference => "typedref", PrimitiveTypeCode.Void => "void",
        _ => "?" + t,
    };

    public string TypeDefName(TypeDefinitionHandle h)
    {
        var td = _r.GetTypeDefinition(h);
        string name = _r.GetString(td.Name);
        var outer = td.GetDeclaringType();
        if (!outer.IsNil) return TypeDefName(outer) + "/" + name;
        string ns = _r.GetString(td.Namespace);
        return ns.Length > 0 ? ns + "." + name : name;
    }

    public string TypeRefName(TypeReferenceHandle h)
    {
        var tr = _r.GetTypeReference(h);
        string name = _r.GetString(tr.Name);
        string ns = _r.GetString(tr.Namespace);
        string full = ns.Length > 0 ? ns + "." + name : name;
        var scope = tr.ResolutionScope;
        if (scope.IsNil) return full;
        switch (scope.Kind)
        {
            case HandleKind.TypeReference: return TypeRefName((TypeReferenceHandle)scope) + "/" + name;
            case HandleKind.AssemblyReference: return "[" + _r.GetString(_r.GetAssemblyReference((AssemblyReferenceHandle)scope).Name) + "]" + full;
            case HandleKind.ModuleReference: return "[.module " + _r.GetString(_r.GetModuleReference((ModuleReferenceHandle)scope).Name) + "]" + full;
            default: return full;
        }
    }

    public string GetTypeFromDefinition(MetadataReader r, TypeDefinitionHandle h, byte kind) => Kind(kind) + TypeDefName(h);
    public string GetTypeFromReference(MetadataReader r, TypeReferenceHandle h, byte kind) => Kind(kind) + TypeRefName(h);
    static string Kind(byte kind) => kind == (byte)SignatureTypeKind.ValueType ? "valuetype " : kind == (byte)SignatureTypeKind.Class ? "class " : "";
    public string GetTypeFromSpecification(MetadataReader r, object ctx, TypeSpecificationHandle h, byte kind) =>
        r.GetTypeSpecification(h).DecodeSignature(this, ctx);
    public string GetSZArrayType(string e) => e + "[]";
    public string GetArrayType(string e, ArrayShape s)
    {
        var dims = new List<string>();
        for (int i = 0; i < s.Rank; i++)
        {
            int lo = i < s.LowerBounds.Length ? s.LowerBounds[i] : 0;
            dims.Add(i < s.Sizes.Length ? lo + "..." + (lo + s.Sizes[i] - 1) : (i < s.LowerBounds.Length ? lo + "..." : ""));
        }
        return e + "[" + string.Join(",", dims) + "]";
    }
    public string GetByReferenceType(string e) => e + "&";
    public string GetPointerType(string e) => e + "*";
    public string GetPinnedType(string e) => e + " pinned";
    public string GetGenericInstantiation(string g, ImmutableArray<string> a) => g + "<" + string.Join(",", a) + ">";
    public string GetGenericMethodParameter(object ctx, int i) => "!!" + i;
    public string GetGenericTypeParameter(object ctx, int i) => "!" + i;
    public string GetModifiedType(string mod, string t, bool req) => t + (req ? " modreq(" : " modopt(") + mod + ")";
    public string GetFunctionPointerType(MethodSignature<string> s) => "method " + Sig(s, "*");
    public string GetSystemType() => "[System.Runtime]System.Type";
    public bool IsSystemType(string t) => t.EndsWith("System.Type", StringComparison.Ordinal);
    public string GetTypeFromSerializedName(string name) => name;

    public PrimitiveTypeCode GetUnderlyingEnumType(string t)
    {
        string name = t.Replace("valuetype ", "").Replace("class ", "");
        foreach (var h in _r.TypeDefinitions)
        {
            if (TypeDefName(h) != name) continue;
            foreach (var fh in _r.GetTypeDefinition(h).GetFields())
            {
                var f = _r.GetFieldDefinition(fh);
                if ((f.Attributes & FieldAttributes.Static) != 0) continue;
                string ft = f.DecodeSignature(this, null);
                return ft switch
                {
                    "uint8" => PrimitiveTypeCode.Byte, "int8" => PrimitiveTypeCode.SByte, "int16" => PrimitiveTypeCode.Int16,
                    "uint16" => PrimitiveTypeCode.UInt16, "uint32" => PrimitiveTypeCode.UInt32, "int64" => PrimitiveTypeCode.Int64,
                    "uint64" => PrimitiveTypeCode.UInt64, _ => PrimitiveTypeCode.Int32,
                };
            }
        }
        return PrimitiveTypeCode.Int32;      // external enums used by the fixtures are all int32-based
    }

    public static string Sig(MethodSignature<string> s, string name)
    {
        var sb = new StringBuilder();
        if (s.Header.IsInstance) sb.Append("instance ");
        if (s.Header.HasExplicitThis) sb.Append("explicit ");
        if (s.Header.CallingConvention != SignatureCallingConvention.Default) sb.Append(s.Header.CallingConvention.ToString().ToLowerInvariant()).Append(' ');
        sb.Append(s.ReturnType).Append(' ').Append(name);
        if (s.GenericParameterCount > 0) sb.Append("<`").Append(s.GenericParameterCount).Append('>');
        var ps = s.ParameterTypes.ToList();
        if (s.RequiredParameterCount < ps.Count) ps.Insert(s.RequiredParameterCount, "...");
        sb.Append('(').Append(string.Join(", ", ps)).Append(')');
        return sb.ToString();
    }
}

static class MetaDump
{
    static StringBuilder sb;
    static MetadataReader r;
    static PEReader pe;
    static TypeNames tn;

    static void L(string s) { sb.Append(s).Append('\n'); }
    static int Tok(EntityHandle h) => MetadataTokens.GetToken(h);
    static string T(EntityHandle h) => h.IsNil ? "nil" : Fmt.Hex(Tok(h));

    static string Entity(EntityHandle h)
    {
        if (h.IsNil) return "nil";
        switch (h.Kind)
        {
            case HandleKind.TypeDefinition: return T(h) + " " + tn.TypeDefName((TypeDefinitionHandle)h);
            case HandleKind.TypeReference: return T(h) + " " + tn.TypeRefName((TypeReferenceHandle)h);
            case HandleKind.TypeSpecification: return T(h) + " " + r.GetTypeSpecification((TypeSpecificationHandle)h).DecodeSignature(tn, null);
            case HandleKind.MethodDefinition:
            {
                var m = r.GetMethodDefinition((MethodDefinitionHandle)h);
                return T(h) + " " + tn.TypeDefName(m.GetDeclaringType()) + "::" + r.GetString(m.Name);
            }
            case HandleKind.MemberReference:
            {
                var m = r.GetMemberReference((MemberReferenceHandle)h);
                return T(h) + " " + Entity(m.Parent).Split(' ', 2).Last() + "::" + r.GetString(m.Name);
            }
            case HandleKind.FieldDefinition:
            {
                var f = r.GetFieldDefinition((FieldDefinitionHandle)h);
                return T(h) + " " + tn.TypeDefName(f.GetDeclaringType()) + "::" + r.GetString(f.Name);
            }
            case HandleKind.ModuleReference: return T(h) + " .module " + r.GetString(r.GetModuleReference((ModuleReferenceHandle)h).Name);
            case HandleKind.AssemblyReference: return T(h) + " [" + r.GetString(r.GetAssemblyReference((AssemblyReferenceHandle)h).Name) + "]";
            case HandleKind.AssemblyFile: return T(h) + " .file " + r.GetString(r.GetAssemblyFile((AssemblyFileHandle)h).Name);
            default: return T(h);
        }
    }

    public static string Run(string path)
    {
        sb = new StringBuilder();
        using var fs = File.OpenRead(path);
        pe = new PEReader(fs);
        r = pe.GetMetadataReader();
        tn = new TypeNames(r);
        L("# mdump meta " + Path.GetFileName(path) + " (System.Reflection.Metadata " + typeof(MetadataReader).Assembly.GetName().Version + ")");
        Header();
        Tables();
        Heaps();
        AssemblyInfo();
        Types();
        Refs();
        Attributes();
        Resources();
        // Legacy csc names its <PrivateImplementationDetails> class after the MVID: not deterministic.
        return System.Text.RegularExpressions.Regex.Replace(sb.ToString(), @"<PrivateImplementationDetails>\{[0-9A-Fa-f-]{36}\}",
                                                            "<PrivateImplementationDetails>{GUID}");
    }

    static void Header()
    {
        var h = pe.PEHeaders;
        L("");
        L("## pe");
        L("machine: 0x" + ((int)h.CoffHeader.Machine).ToString("X4") + " characteristics: 0x" + ((int)h.CoffHeader.Characteristics).ToString("X4") +
          " magic: " + h.PEHeader.Magic + " subsystem: " + h.PEHeader.Subsystem + " dllcharacteristics: 0x" + ((int)h.PEHeader.DllCharacteristics).ToString("X4"));
        foreach (var s in h.SectionHeaders)
            L("section " + s.Name + " rva=0x" + s.VirtualAddress.ToString("X") + " vsize=0x" + s.VirtualSize.ToString("X") + " raw=0x" + s.PointerToRawData.ToString("X") + " rawsize=0x" + s.SizeOfRawData.ToString("X"));
        var c = h.CorHeader;
        L("cor: runtime " + c.MajorRuntimeVersion + "." + c.MinorRuntimeVersion + " flags=0x" + ((int)c.Flags).ToString("X") + " entrypoint=" + Fmt.Hex(c.EntryPointTokenOrRelativeVirtualAddress));
        L("cor: metadata rva=0x" + c.MetadataDirectory.RelativeVirtualAddress.ToString("X") + " size=0x" + c.MetadataDirectory.Size.ToString("X") +
          " resources rva=0x" + c.ResourcesDirectory.RelativeVirtualAddress.ToString("X") + " size=0x" + c.ResourcesDirectory.Size.ToString("X") +
          " strongname size=0x" + c.StrongNameSignatureDirectory.Size.ToString("X") + " r2r(managednativeheader) size=0x" + c.ManagedNativeHeaderDirectory.Size.ToString("X"));
        foreach (var d in pe.ReadDebugDirectory())
            L("debug: type=" + d.Type + " version=" + d.MajorVersion + "." + d.MinorVersion + (d.IsPortableCodeView ? " portable" : ""));
        L("metadata: version=" + Fmt.Str(r.MetadataVersion) + " kind=" + r.MetadataKind + " size=0x" + r.MetadataLength.ToString("X"));
    }

    static void Tables()
    {
        L("");
        L("## tables (index name rows rowsize offset-in-metadata)");
        foreach (TableIndex t in Enum.GetValues(typeof(TableIndex)))
        {
            int n = r.GetTableRowCount(t);
            if (n == 0) continue;
            L(((int)t).ToString("X2") + " " + t + " " + n + " " + r.GetTableRowSize(t) + " 0x" + r.GetTableMetadataOffset(t).ToString("X"));
        }
        L("## heaps (name size offset-in-metadata)");
        foreach (HeapIndex hi in Enum.GetValues(typeof(HeapIndex)))
            L(hi + " " + r.GetHeapSize(hi) + " 0x" + r.GetHeapMetadataOffset(hi).ToString("X"));
    }

    static void Heaps()
    {
        L("");
        L("## #Strings (offset value)");
        var sh = MetadataTokens.StringHandle(0);
        while (true)
        {
            sh = r.GetNextHandle(sh);
            if (sh.IsNil) break;
            L("0x" + MetadataTokens.GetHeapOffset(sh).ToString("X") + " " + Fmt.Str(r.GetString(sh)));
        }
        L("## #US (offset value)");
        var uh = MetadataTokens.UserStringHandle(0);
        while (true)
        {
            uh = r.GetNextHandle(uh);
            if (uh.IsNil) break;
            L("0x" + MetadataTokens.GetHeapOffset(uh).ToString("X") + " " + Fmt.Str(r.GetUserString(uh)));
        }
    }

    static void AssemblyInfo()
    {
        L("");
        L("## module " + Fmt.Str(r.GetString(r.GetModuleDefinition().Name)) + " generation " + r.GetModuleDefinition().Generation);
        if (r.IsAssembly)
        {
            var a = r.GetAssemblyDefinition();
            L("## assembly " + r.GetString(a.Name) + " " + a.Version + " culture=" + Fmt.Str(r.GetString(a.Culture)) + " flags=0x" + ((int)a.Flags).ToString("X") +
              " hash=" + a.HashAlgorithm + " publickey=" + Fmt.Bytes(r.GetBlobBytes(a.PublicKey)));
        }
        foreach (var h in r.AssemblyReferences)
        {
            var a = r.GetAssemblyReference(h);
            L("assemblyref " + T(h) + " " + r.GetString(a.Name) + " " + a.Version + " culture=" + Fmt.Str(r.GetString(a.Culture)) + " flags=0x" +
              ((int)a.Flags).ToString("X") + " key=" + Fmt.Bytes(r.GetBlobBytes(a.PublicKeyOrToken)));
        }
        for (int i = 1; i <= r.GetTableRowCount(TableIndex.ModuleRef); i++)
            L("moduleref " + Entity(MetadataTokens.ModuleReferenceHandle(i)));
        foreach (var h in r.AssemblyFiles) L("file " + Entity(h));
        foreach (var h in r.ExportedTypes)
        {
            var e = r.GetExportedType(h);
            L("exportedtype " + T(h) + " " + r.GetString(e.Namespace) + "." + r.GetString(e.Name) + " impl=" + Entity(e.Implementation));
        }
    }

    static string Constant(ConstantHandle h)
    {
        if (h.IsNil) return "";
        var c = r.GetConstant(h);
        return " = " + c.TypeCode + "(" + Fmt.Bytes(r.GetBlobBytes(c.Value)) + ")";
    }

    static string GenericParams(GenericParameterHandleCollection gps)
    {
        if (gps.Count == 0) return "";
        var parts = new List<string>();
        foreach (var gh in gps)
        {
            var g = r.GetGenericParameter(gh);
            var cons = g.GetConstraints().Select(ch => Entity(r.GetGenericParameterConstraint(ch).Type));
            parts.Add(r.GetString(g.Name) + "#" + g.Index + " flags=0x" + ((int)g.Attributes).ToString("X") + (cons.Any() ? " : " + string.Join(", ", cons) : ""));
        }
        return " generic<" + string.Join("; ", parts) + ">";
    }

    static void Types()
    {
        L("");
        L("## typedefs");
        foreach (var h in r.TypeDefinitions)
        {
            var td = r.GetTypeDefinition(h);
            L("");
            L("type " + Entity(h) + " flags=0x" + ((int)td.Attributes).ToString("X8") + " extends=" + Entity(td.BaseType) +
              (td.GetDeclaringType().IsNil ? "" : " nested-in=" + T(td.GetDeclaringType())) + GenericParams(td.GetGenericParameters()));
            var lay = td.GetLayout();
            if (!lay.IsDefault) L("  layout pack=" + lay.PackingSize + " size=" + lay.Size);
            foreach (var ih in td.GetInterfaceImplementations()) L("  implements " + Entity(r.GetInterfaceImplementation(ih).Interface));
            foreach (var mh in td.GetMethodImplementations())
            {
                var mi = r.GetMethodImplementation(mh);
                L("  methodimpl body=" + Entity(mi.MethodBody) + " decl=" + Entity(mi.MethodDeclaration));
            }
            foreach (var fh in td.GetFields())
            {
                var f = r.GetFieldDefinition(fh);
                string extra = "";
                int rva = f.GetRelativeVirtualAddress();
                if (rva != 0) extra += " rva=0x" + rva.ToString("X") + " data=" + Fmt.Bytes(pe.GetSectionData(rva).GetContent(0, Math.Min(16, pe.GetSectionData(rva).Length)).ToArray());
                if (f.GetOffset() >= 0) extra += " offset=" + f.GetOffset();
                if (!f.GetMarshallingDescriptor().IsNil) extra += " marshal=" + Fmt.Bytes(r.GetBlobBytes(f.GetMarshallingDescriptor()));
                L("  field " + T(fh) + " flags=0x" + ((int)f.Attributes).ToString("X4") + " " + f.DecodeSignature(tn, null) + " " + r.GetString(f.Name) + extra + Constant(f.GetDefaultValue()));
            }
            foreach (var mh in td.GetMethods()) Method(mh);
            foreach (var ph in td.GetProperties())
            {
                var p = r.GetPropertyDefinition(ph);
                var acc = p.GetAccessors();
                L("  property " + T(ph) + " flags=0x" + ((int)p.Attributes).ToString("X") + " " + r.GetString(p.Name) + " sig=" + TypeNames.Sig(p.DecodeSignature(tn, null), "") +
                  " get=" + T(acc.Getter) + " set=" + T(acc.Setter) + Constant(p.GetDefaultValue()));
            }
            foreach (var eh in td.GetEvents())
            {
                var e = r.GetEventDefinition(eh);
                var acc = e.GetAccessors();
                L("  event " + T(eh) + " flags=0x" + ((int)e.Attributes).ToString("X") + " " + r.GetString(e.Name) + " type=" + Entity(e.Type) +
                  " add=" + T(acc.Adder) + " remove=" + T(acc.Remover) + " raise=" + T(acc.Raiser));
            }
        }
    }

    static void Method(MethodDefinitionHandle mh)
    {
        var m = r.GetMethodDefinition(mh);
        L("  method " + T(mh) + " flags=0x" + ((int)m.Attributes).ToString("X4") + " impl=0x" + ((int)m.ImplAttributes).ToString("X4") + " " +
          TypeNames.Sig(m.DecodeSignature(tn, null), r.GetString(m.Name)) + GenericParams(m.GetGenericParameters()));
        var imp = m.GetImport();
        if (!imp.Module.IsNil)
            L("    pinvoke module=" + r.GetString(r.GetModuleReference(imp.Module).Name) + " entry=" + Fmt.Str(r.GetString(imp.Name)) + " flags=0x" + ((int)imp.Attributes).ToString("X4"));
        foreach (var ph in m.GetParameters())
        {
            var p = r.GetParameter(ph);
            L("    param " + T(ph) + " seq=" + p.SequenceNumber + " flags=0x" + ((int)p.Attributes).ToString("X") + " " + Fmt.Str(r.GetString(p.Name)) +
              (p.GetMarshallingDescriptor().IsNil ? "" : " marshal=" + Fmt.Bytes(r.GetBlobBytes(p.GetMarshallingDescriptor()))) + Constant(p.GetDefaultValue()));
        }
        if (m.RelativeVirtualAddress == 0) return;
        var head = pe.GetSectionData(m.RelativeVirtualAddress).GetReader();
        byte first = head.ReadByte();
        var body = pe.GetMethodBody(m.RelativeVirtualAddress);
        string locals = "";
        if (!body.LocalSignature.IsNil)
            locals = " locals=" + T(body.LocalSignature) + " (" + string.Join(", ", r.GetStandaloneSignature(body.LocalSignature).DecodeLocalSignature(tn, null)) + ")";
        L("    body rva=0x" + m.RelativeVirtualAddress.ToString("X") + " header=" + ((first & 3) == 2 ? "tiny" : "fat") + " maxstack=" + body.MaxStack +
          " initlocals=" + body.LocalVariablesInitialized + " codesize=" + body.GetILBytes().Length + " totalsize=" + body.Size + locals);
        L("    il " + Convert.ToHexString(body.GetILBytes()));
        foreach (var eh in body.ExceptionRegions)
        {
            string what = eh.Kind == ExceptionRegionKind.Catch ? " catch=" + Entity(eh.CatchType) : eh.Kind == ExceptionRegionKind.Filter ? " filter=0x" + eh.FilterOffset.ToString("X") : "";
            L("    eh " + eh.Kind.ToString().ToLowerInvariant() + " try=0x" + eh.TryOffset.ToString("X") + "+0x" + eh.TryLength.ToString("X") +
              " handler=0x" + eh.HandlerOffset.ToString("X") + "+0x" + eh.HandlerLength.ToString("X") + what);
        }
    }

    static void Refs()
    {
        L("");
        L("## typerefs");
        foreach (var h in r.TypeReferences) L(Entity(h));
        L("## typespecs");
        for (int i = 1; i <= r.GetTableRowCount(TableIndex.TypeSpec); i++) L(Entity(MetadataTokens.TypeSpecificationHandle(i)));
        L("## memberrefs");
        foreach (var h in r.MemberReferences)
        {
            var m = r.GetMemberReference(h);
            string sig = m.GetKind() == MemberReferenceKind.Method ? TypeNames.Sig(m.DecodeMethodSignature(tn, null), r.GetString(m.Name)) :
                         m.DecodeFieldSignature(tn, null) + " " + r.GetString(m.Name);
            L(T(h) + " parent=" + Entity(m.Parent) + " " + m.GetKind().ToString().ToLowerInvariant() + " " + sig);
        }
        L("## methodspecs");
        for (int i = 1; i <= r.GetTableRowCount(TableIndex.MethodSpec); i++)
        {
            var h = MetadataTokens.MethodSpecificationHandle(i);
            var ms = r.GetMethodSpecification(h);
            L(T(h) + " method=" + Entity(ms.Method) + " args=<" + string.Join(",", ms.DecodeSignature(tn, null)) + ">");
        }
        L("## standalonesigs");
        for (int i = 1; i <= r.GetTableRowCount(TableIndex.StandAloneSig); i++)
        {
            var h = MetadataTokens.StandaloneSignatureHandle(i);
            var s = r.GetStandaloneSignature(h);
            string d = s.GetKind() == StandaloneSignatureKind.LocalVariables ? "locals (" + string.Join(", ", s.DecodeLocalSignature(tn, null)) + ")" :
                       "method " + TypeNames.Sig(s.DecodeMethodSignature(tn, null), "");
            L(T(h) + " " + d);
        }
    }

    static string Arg(CustomAttributeTypedArgument<string> a)
    {
        if (a.Value is ImmutableArray<CustomAttributeTypedArgument<string>> arr) return a.Type + "{" + string.Join(", ", arr.Select(Arg)) + "}";
        return a.Type + "(" + Fmt.Value(a.Value) + ")";
    }

    static void Attributes()
    {
        L("");
        L("## customattributes (parent ctor fixed-args named-args)");
        foreach (var h in r.CustomAttributes)
        {
            var ca = r.GetCustomAttribute(h);
            string val;
            try
            {
                var v = ca.DecodeValue(tn);
                val = "(" + string.Join(", ", v.FixedArguments.Select(Arg)) + ")";
                if (v.NamedArguments.Length > 0)
                    val += " {" + string.Join(", ", v.NamedArguments.Select(n => n.Kind.ToString().ToLowerInvariant() + " " + n.Name + "=" + Arg(new CustomAttributeTypedArgument<string>(n.Type, n.Value)))) + "}";
            }
            catch (Exception e) { val = "undecodable: " + e.GetType().Name; }
            L(T(h) + " parent=" + Entity(ca.Parent) + " ctor=" + Entity(ca.Constructor) + " " + val + " blob=" + Fmt.Bytes(r.GetBlobBytes(ca.Value)));
        }
        L("## declsecurity");
        foreach (var h in r.DeclarativeSecurityAttributes)
        {
            var d = r.GetDeclarativeSecurityAttribute(h);
            L("parent=" + Entity(d.Parent) + " action=" + d.Action + " blob=" + Fmt.Bytes(r.GetBlobBytes(d.PermissionSet)));
        }
    }

    static void Resources()
    {
        L("");
        L("## manifestresources (name flags offset implementation [size sha256-prefix of embedded data])");
        var dir = pe.PEHeaders.CorHeader.ResourcesDirectory;
        foreach (var h in r.ManifestResources)
        {
            var mr = r.GetManifestResource(h);
            string extra = "";
            if (mr.Implementation.IsNil && dir.Size > 0)
            {
                var blob = pe.GetSectionData(dir.RelativeVirtualAddress + (int)mr.Offset).GetReader();
                int len = blob.ReadInt32();
                var bytes = blob.ReadBytes(len);
                extra = " size=" + len + " sha256=" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).Substring(0, 16).ToLowerInvariant();
            }
            L(T(h) + " " + Fmt.Str(r.GetString(mr.Name)) + " flags=0x" + ((int)mr.Attributes).ToString("X") + " offset=0x" + mr.Offset.ToString("X") + " impl=" + Entity(mr.Implementation) + extra);
        }
    }
}
