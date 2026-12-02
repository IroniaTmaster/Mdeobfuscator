using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using Mono.Cecil;
using Mono.Cecil.Cil;

class Program
{
    const uint IL2CPP_SANITY = 0xFAB11BAF;

    struct Il2CppTypeInfo
    {
        public ulong Data;
        public ushort Attrs;
        public byte TypeEnum;
        public byte Mods;
        public bool IsByRef => (Mods & 0x20) != 0 || TypeEnum == 0x10;
        public bool IsValueType => (Mods & 0x80) != 0 || TypeEnum == 0x11;
    }

    struct TypeMetaInfo
    {
        public int Index;
        public int ImageIndex;
        public string Namespace;
        public string Name;
        public int ByvalTypeIndex;
        public int DeclaringTypeIndex;
        public int ParentTypeIndex;
        public int ElementTypeIndex;
        public int GenericContainerIndex;
        public uint Flags;
        public int FieldStart;
        public int MethodStart;
        public int EventStart;
        public int PropertyStart;
        public int NestedStart;
        public int InterfacesStart;
        public ushort MethodCount;
        public ushort PropertyCount;
        public ushort FieldCount;
        public ushort EventCount;
        public ushort NestedCount;
        public ushort InterfacesCount;
        public uint Bitfield;
        public uint Token;
        public int ParentTypeDefIndex;
        public bool IsValueType => (Bitfield & 1) != 0;
        public bool IsEnum => (Bitfield & 2) != 0;
    }

    class BinaryTypeResolver
    {
        private readonly byte[]? _bin;
        private readonly bool _isElf64;
        private readonly List<(ulong FileOff, ulong VAddr, ulong FileSz)> _elfLoads = new();
        private readonly Dictionary<ulong, ulong> _elfRelaByVa = new();
        private readonly Dictionary<ulong, int> _vaToTypeIdx = new();
        public readonly Il2CppTypeInfo[] Types;
        private ulong _peImageBase;
        private readonly List<(uint VAddr, uint Span, uint RawAddr)> _peSecs = new();

        public bool HasBinaryTypes => Types.Length > 0;

        public BinaryTypeResolver(string? binPath, int numTypeDefs)
        {
            if (string.IsNullOrEmpty(binPath) || !File.Exists(binPath))
            {
                Types = Array.Empty<Il2CppTypeInfo>();
                return;
            }

            Console.WriteLine($"[*] Loading native binary for type resolution: {binPath}");
            _bin = File.ReadAllBytes(binPath);
            if (_bin.Length >= 64 && _bin[0] == 0x7F && _bin[1] == (byte)'E' && _bin[2] == (byte)'L' && _bin[3] == (byte)'F')
            {
                _isElf64 = true;
                ParseElf64();
            }
            else if (_bin.Length >= 0x400 && _bin[0] == (byte)'M' && _bin[1] == (byte)'Z')
            {
                ParsePe64();
            }

            Types = ExtractMetadataRegistrationTypes(numTypeDefs);
            Console.WriteLine($"[+] Total Il2CppType entries resolved from binary: {Types.Length:N0}");
        }

        private void ParseElf64()
        {
            if (_bin == null) return;
            ulong phoff = BitConverter.ToUInt64(_bin, 32);
            ushort phnum = BitConverter.ToUInt16(_bin, 56);
            ulong dynOff = 0, dynSz = 0;

            for (int p = 0; p < phnum; p++)
            {
                int entry = (int)phoff + p * 56;
                if (entry + 56 > _bin.Length) break;
                uint p_type = BitConverter.ToUInt32(_bin, entry);
                ulong p_offset = BitConverter.ToUInt64(_bin, entry + 8);
                ulong p_vaddr = BitConverter.ToUInt64(_bin, entry + 16);
                ulong p_filesz = BitConverter.ToUInt64(_bin, entry + 32);
                if (p_type == 1) _elfLoads.Add((p_offset, p_vaddr, p_filesz));
                else if (p_type == 2) { dynOff = p_offset; dynSz = p_filesz; }
            }

            ulong relaVa = 0, relaSz = 0;
            for (ulong d = 0; d + 16 <= dynSz && dynOff + d + 16 <= (ulong)_bin.Length; d += 16)
            {
                ulong tag = BitConverter.ToUInt64(_bin, (int)(dynOff + d));
                ulong val = BitConverter.ToUInt64(_bin, (int)(dynOff + d + 8));
                if (tag == 7) relaVa = val;
                else if (tag == 8) relaSz = val;
            }

            if (relaVa != 0 && relaSz >= 24 && TryVaToFileOff(relaVa, out int relaOff))
            {
                for (int r = 0; r + 24 <= (int)relaSz && relaOff + r + 24 <= _bin.Length; r += 24)
                {
                    ulong r_offset = BitConverter.ToUInt64(_bin, relaOff + r);
                    ulong r_info = BitConverter.ToUInt64(_bin, relaOff + r + 8);
                    ulong r_addend = BitConverter.ToUInt64(_bin, relaOff + r + 16);
                    uint r_type = (uint)(r_info & 0xFFFFFFFFUL);
                    if (r_type == 1027 || r_type == 8)
                    {
                        _elfRelaByVa[r_offset] = r_addend;
                    }
                }
            }
        }

        private void ParsePe64()
        {
            if (_bin == null) return;
            int peOff = BitConverter.ToInt32(_bin, 0x3C);
            if (peOff + 24 + 240 > _bin.Length) return;
            ushort numSec = BitConverter.ToUInt16(_bin, peOff + 6);
            ushort optHdrSz = BitConverter.ToUInt16(_bin, peOff + 20);
            _peImageBase = BitConverter.ToUInt64(_bin, peOff + 24 + 24);
            int secBase = peOff + 24 + optHdrSz;
            for (int s = 0; s < numSec; s++)
            {
                int sh = secBase + s * 40;
                if (sh + 40 > _bin.Length) break;
                uint vSize = BitConverter.ToUInt32(_bin, sh + 8);
                uint vAddr = BitConverter.ToUInt32(_bin, sh + 12);
                uint rSize = BitConverter.ToUInt32(_bin, sh + 16);
                uint rAddr = BitConverter.ToUInt32(_bin, sh + 20);
                _peSecs.Add((vAddr, Math.Max(vSize, rSize), rAddr));
            }
        }

        public bool TryVaToFileOff(ulong va, out int fileOff)
        {
            fileOff = 0;
            if (_bin == null || va == 0) return false;
            if (_isElf64)
            {
                foreach (var (p_off, p_vaddr, p_filesz) in _elfLoads)
                {
                    if (va >= p_vaddr && va < p_vaddr + p_filesz)
                    {
                        ulong off = p_off + (va - p_vaddr);
                        if (off < (ulong)_bin.Length)
                        {
                            fileOff = (int)off;
                            return true;
                        }
                    }
                }
                return false;
            }
            else
            {
                if (va < _peImageBase) return false;
                ulong rva = va - _peImageBase;
                foreach (var (vAddr, span, rAddr) in _peSecs)
                {
                    if (rva >= vAddr && rva < (ulong)vAddr + span)
                    {
                        ulong off = (ulong)rAddr + (rva - vAddr);
                        if (off < (ulong)_bin.Length)
                        {
                            fileOff = (int)off;
                            return true;
                        }
                    }
                }
                return false;
            }
        }

        public bool TryFileOffToVa(int fileOff, out ulong va)
        {
            va = 0;
            if (_bin == null) return false;
            if (_isElf64)
            {
                ulong uOff = (ulong)fileOff;
                foreach (var (p_off, p_vaddr, p_filesz) in _elfLoads)
                {
                    if (uOff >= p_off && uOff < p_off + p_filesz)
                    {
                        va = p_vaddr + (uOff - p_off);
                        return true;
                    }
                }
                return false;
            }
            else
            {
                ulong uOff = (ulong)fileOff;
                foreach (var (vAddr, span, rAddr) in _peSecs)
                {
                    if (uOff >= rAddr && uOff < (ulong)rAddr + span)
                    {
                        va = _peImageBase + vAddr + (uOff - rAddr);
                        return true;
                    }
                }
                return false;
            }
        }

        public ulong ReadPtrAtVa(ulong va)
        {
            if (_bin == null) return 0;
            if (_isElf64 && _elfRelaByVa.TryGetValue(va, out ulong relTarget) && relTarget != 0)
                return relTarget;
            if (TryVaToFileOff(va, out int off) && off + 8 <= _bin.Length)
                return BitConverter.ToUInt64(_bin, off);
            return 0;
        }

        public ulong ReadU64AtVa(ulong va)
        {
            if (_bin != null && TryVaToFileOff(va, out int off) && off + 8 <= _bin.Length)
                return BitConverter.ToUInt64(_bin, off);
            return 0;
        }

        public Il2CppTypeInfo ReadIl2CppTypeAtVa(ulong typeVa)
        {
            if (_bin == null || !TryVaToFileOff(typeVa, out int typeOff) || typeOff + 16 > _bin.Length)
                return default;
            ulong d = BitConverter.ToUInt64(_bin, typeOff);
            if (d == 0 && _isElf64 && _elfRelaByVa.TryGetValue(typeVa, out ulong relD))
                d = relD;
            ushort attrs = BitConverter.ToUInt16(_bin, typeOff + 8);
            byte tEnum = _bin[typeOff + 10];
            byte mods = _bin[typeOff + 11];
            return new Il2CppTypeInfo { Data = d, Attrs = attrs, TypeEnum = tEnum, Mods = mods };
        }

        private Il2CppTypeInfo[] ExtractMetadataRegistrationTypes(int numTypeDefs)
        {
            if (_bin == null || numTypeDefs <= 0) return Array.Empty<Il2CppTypeInfo>();
            int limit = _bin.Length - 0x80;
            for (int i = 0x1000; i < limit; i += 8)
            {
                long c1 = BitConverter.ToInt64(_bin, i + 0x50);
                long c2 = BitConverter.ToInt64(_bin, i + 0x60);
                if (c1 == numTypeDefs && c2 == numTypeDefs)
                {
                    long typesCount = BitConverter.ToInt64(_bin, i + 0x30);
                    if (typesCount <= 100 || typesCount > 500000) continue;
                    if (!TryFileOffToVa(i, out ulong mrVa)) continue;
                    ulong typesVa = ReadPtrAtVa(mrVa + 0x38);
                    if (!TryVaToFileOff(typesVa, out int typesOff) || typesOff + typesCount * 8 > _bin.Length)
                        continue;

                    var arr = new Il2CppTypeInfo[typesCount];
                    for (int t = 0; t < typesCount; t++)
                    {
                        ulong tPtrVa = ReadPtrAtVa(typesVa + (ulong)(t * 8));
                        if (tPtrVa != 0)
                        {
                            _vaToTypeIdx[tPtrVa] = t;
                            arr[t] = ReadIl2CppTypeAtVa(tPtrVa);
                        }
                    }
                    return arr;
                }
            }
            return Array.Empty<Il2CppTypeInfo>();
        }
    }

    static string? AutoDetectBinaryPath(string metaPath, int numTypes)
    {
        var candidates = new List<string>();
        string? metaDir = Path.GetDirectoryName(Path.GetFullPath(metaPath));
        if (!string.IsNullOrEmpty(metaDir))
        {
            candidates.Add(Path.Combine(metaDir, "libil2cpp.so"));
            candidates.Add(Path.Combine(metaDir, "GameAssembly.dll"));
        }

        foreach (var c in candidates)
        {
            if (File.Exists(c)) return c;
        }
        return null;
    }

    static void Main(string[] args)
    {
        string metaPath = (args.Length > 0) ? args[0] : "global-metadata-reconstructed.dat";
        string outDir   = (args.Length > 1) ? args[1] : "DummyDll";
        string? binPath = (args.Length > 2) ? args[2] : null;

        if (!File.Exists(metaPath))
        {
            Console.WriteLine($"[-] File not found: {metaPath}");
            return;
        }

        Directory.CreateDirectory(outDir);
        Console.WriteLine($"[*] Reading metadata from: {metaPath}");
        byte[] data = File.ReadAllBytes(metaPath);

        uint sanity = BitConverter.ToUInt32(data, 0);
        int version = BitConverter.ToInt32(data, 4);
        if (sanity != IL2CPP_SANITY || (version != 29 && version != 31))
        {
            Console.WriteLine($"[-] Invalid Sanity/Version: 0x{sanity:X} / v{version}");
            return;
        }

        int methodStride = (version >= 31) ? 36 : 32;
        int[] tableOff = new int[31];
        int[] tableSz  = new int[31];
        for (int i = 0; i < 31; i++)
        {
            tableOff[i] = BitConverter.ToInt32(data, 8 + i * 8);
            tableSz[i]  = BitConverter.ToInt32(data, 8 + i * 8 + 4);
        }

        byte[] strTable  = GetTable(data, tableOff, tableSz, 2);
        byte[] evtTable  = GetTable(data, tableOff, tableSz, 3);
        byte[] propTable = GetTable(data, tableOff, tableSz, 4);
        byte[] mTable    = GetTable(data, tableOff, tableSz, 5);
        byte[] pTable    = GetTable(data, tableOff, tableSz, 10);
        byte[] fTable    = GetTable(data, tableOff, tableSz, 11);
        byte[] gpTable   = GetTable(data, tableOff, tableSz, 12);
        byte[] gcTable   = GetTable(data, tableOff, tableSz, 14);
        byte[] nestTable = GetTable(data, tableOff, tableSz, 15);
        byte[] ifTable   = GetTable(data, tableOff, tableSz, 16);
        byte[] tdTable   = GetTable(data, tableOff, tableSz, 19);
        byte[] imgTable  = GetTable(data, tableOff, tableSz, 20);

        int numImages  = imgTable.Length / 40;
        int numTypes   = tdTable.Length / 88;
        int numMethods = mTable.Length / methodStride;
        int numParams  = pTable.Length / 12;
        int numFields  = fTable.Length / 12;
        int numProps   = propTable.Length / 20;
        int numEvents  = evtTable.Length / 24;
        int numGenCont = gcTable.Length / 16;
        int numGenPar  = gpTable.Length / 16;

        if (string.IsNullOrEmpty(binPath) || !File.Exists(binPath))
            binPath = AutoDetectBinaryPath(metaPath, numTypes);

        var binResolver = new BinaryTypeResolver(binPath, numTypes);

        Console.WriteLine($"[+] Metadata loaded (v{version}):");
        Console.WriteLine($"    -> Images / DLLs : {numImages}");
        Console.WriteLine($"    -> Total types   : {numTypes:N0}");
        Console.WriteLine($"    -> Total methods : {numMethods:N0}");
        Console.WriteLine($"    -> Total fields  : {numFields:N0}");
        Console.WriteLine($"    -> Parameters    : {numParams:N0}");
        Console.WriteLine($"    -> Properties    : {numProps:N0}");
        Console.WriteLine($"    -> Events        : {numEvents:N0}");

        string GetString(int idx)
        {
            if (idx < 0 || idx >= strTable.Length) return "";
            int end = idx;
            while (end < strTable.Length && strTable[end] != 0) end++;
            return Encoding.UTF8.GetString(strTable, idx, end - idx);
        }

        string[] imageNames = new string[numImages];
        var typeMetas = new TypeMetaInfo[numTypes];
        var byvalToTypeDef = new Dictionary<int, int>(numTypes);
        int[] nestedParentTd = new int[numTypes];
        Array.Fill(nestedParentTd, -1);

        int maxNestEntries = nestTable.Length / 4;
        for (int t = 0; t < numTypes; t++)
        {
            int tRec = t * 88;
            int nStart = BitConverter.ToInt32(tdTable, tRec + 48);
            ushort nCount = BitConverter.ToUInt16(tdTable, tRec + 72);
            if (nStart >= 0 && nCount > 0)
            {
                for (int k = 0; k < nCount && (nStart + k) < maxNestEntries; k++)
                {
                    int childTdIdx = BitConverter.ToInt32(nestTable, (nStart + k) * 4);
                    if (childTdIdx >= 0 && childTdIdx < numTypes)
                        nestedParentTd[childTdIdx] = t;
                }
            }
        }

        for (int imgIdx = 0; imgIdx < numImages; imgIdx++)
        {
            int rec = imgIdx * 40;
            int nameIdx = BitConverter.ToInt32(imgTable, rec);
            int tStart  = BitConverter.ToInt32(imgTable, rec + 8);
            int tCount  = BitConverter.ToInt32(imgTable, rec + 12);

            string dllName = GetString(nameIdx);
            if (string.IsNullOrEmpty(dllName)) dllName = $"Assembly_{imgIdx}.dll";
            string baseName = dllName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                ? dllName.Substring(0, dllName.Length - 4)
                : dllName;
            imageNames[imgIdx] = baseName;

            for (int t = tStart; t < tStart + tCount && t < numTypes; t++)
            {
                int tRec = t * 88;
                int byvalIdx = BitConverter.ToInt32(tdTable, tRec + 8);
                if (byvalIdx >= 0) byvalToTypeDef[byvalIdx] = t;

                typeMetas[t] = new TypeMetaInfo
                {
                    Index                 = t,
                    ImageIndex            = imgIdx,
                    Name                  = GetString(BitConverter.ToInt32(tdTable, tRec)).Replace('/', '.'),
                    Namespace             = GetString(BitConverter.ToInt32(tdTable, tRec + 4)),
                    ByvalTypeIndex        = byvalIdx,
                    DeclaringTypeIndex    = BitConverter.ToInt32(tdTable, tRec + 12),
                    ParentTypeIndex       = BitConverter.ToInt32(tdTable, tRec + 16),
                    ElementTypeIndex      = BitConverter.ToInt32(tdTable, tRec + 20),
                    GenericContainerIndex = BitConverter.ToInt32(tdTable, tRec + 24),
                    Flags                 = BitConverter.ToUInt32(tdTable, tRec + 28),
                    FieldStart            = BitConverter.ToInt32(tdTable, tRec + 32),
                    MethodStart           = BitConverter.ToInt32(tdTable, tRec + 36),
                    EventStart            = BitConverter.ToInt32(tdTable, tRec + 40),
                    PropertyStart         = BitConverter.ToInt32(tdTable, tRec + 44),
                    NestedStart           = BitConverter.ToInt32(tdTable, tRec + 48),
                    InterfacesStart       = BitConverter.ToInt32(tdTable, tRec + 52),
                    MethodCount           = BitConverter.ToUInt16(tdTable, tRec + 64),
                    PropertyCount         = BitConverter.ToUInt16(tdTable, tRec + 66),
                    FieldCount            = BitConverter.ToUInt16(tdTable, tRec + 68),
                    EventCount            = BitConverter.ToUInt16(tdTable, tRec + 70),
                    NestedCount           = BitConverter.ToUInt16(tdTable, tRec + 72),
                    InterfacesCount       = BitConverter.ToUInt16(tdTable, tRec + 76),
                    Bitfield              = BitConverter.ToUInt32(tdTable, tRec + 80),
                    Token                 = BitConverter.ToUInt32(tdTable, tRec + 84),
                    ParentTypeDefIndex    = nestedParentTd[t]
                };
            }
        }

        for (int t = 0; t < numTypes; t++)
        {
            if (typeMetas[t].ParentTypeDefIndex < 0 && typeMetas[t].DeclaringTypeIndex >= 0)
            {
                if (byvalToTypeDef.TryGetValue(typeMetas[t].DeclaringTypeIndex, out int declTd))
                    typeMetas[t].ParentTypeDefIndex = declTd;
            }
        }

        void AddGenericParametersFromContainer(int gcIndex, IGenericParameterProvider provider)
        {
            if (gcIndex < 0 || gcIndex >= numGenCont) return;
            int gcRec = gcIndex * 16;
            int argc = BitConverter.ToInt32(gcTable, gcRec + 4);
            int gpStart = BitConverter.ToInt32(gcTable, gcRec + 12);
            if (gpStart < 0 || argc <= 0) return;

            for (int i = 0; i < argc && (gpStart + i) < numGenPar; i++)
            {
                int gpRec = (gpStart + i) * 16;
                int gpNameIdx = BitConverter.ToInt32(gpTable, gpRec + 4);
                ushort gpFlags = BitConverter.ToUInt16(gpTable, gpRec + 14);
                string gpName = GetString(gpNameIdx);
                if (string.IsNullOrEmpty(gpName)) gpName = $"T{i}";
                var gp = new GenericParameter(gpName, provider)
                {
                    Attributes = (GenericParameterAttributes)gpFlags
                };
                provider.GenericParameters.Add(gp);
            }
        }

        int dllsCreated = 0;
        for (int imgIdx = 0; imgIdx < numImages; imgIdx++)
        {
            int rec = imgIdx * 40;
            int nameIdx = BitConverter.ToInt32(imgTable, rec);
            int tStart  = BitConverter.ToInt32(imgTable, rec + 8);
            int tCount  = BitConverter.ToInt32(imgTable, rec + 12);

            string dllName = GetString(nameIdx);
            if (string.IsNullOrEmpty(dllName)) dllName = $"Assembly_{imgIdx}.dll";
            if (!dllName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                dllName += ".dll";
            string baseName = imageNames[imgIdx];
            bool isCorlib = baseName.Equals("mscorlib", StringComparison.OrdinalIgnoreCase);

            var asmDef = AssemblyDefinition.CreateAssembly(
                new AssemblyNameDefinition(baseName, new Version(4, 0, 0, 0)),
                baseName,
                ModuleKind.Dll
            );
            var mod = asmDef.MainModule;
            var scopeCache = new Dictionary<int, IMetadataScope>();

            IMetadataScope GetScopeForImage(int targetImgIdx)
            {
                if (targetImgIdx == imgIdx) return mod;
                if (scopeCache.TryGetValue(targetImgIdx, out var existing)) return existing;
                string targetName = imageNames[targetImgIdx];
                if (targetName.Equals("mscorlib", StringComparison.OrdinalIgnoreCase))
                {
                    scopeCache[targetImgIdx] = mod.TypeSystem.CoreLibrary;
                    return mod.TypeSystem.CoreLibrary;
                }
                var asmNameRef = new AssemblyNameReference(targetName, new Version(4, 0, 0, 0));
                mod.AssemblyReferences.Add(asmNameRef);
                scopeCache[targetImgIdx] = asmNameRef;
                return asmNameRef;
            }

            var corlibRef  = isCorlib ? (IMetadataScope)mod : mod.TypeSystem.CoreLibrary;
            var objTypeRef = new TypeReference("System", "Object", mod, corlibRef, false);
            var valTypeRef = new TypeReference("System", "ValueType", mod, corlibRef, false);
            var enumTypeRef = new TypeReference("System", "Enum", mod, corlibRef, false);
            var voidTypeRef = new TypeReference("System", "Void", mod, corlibRef, true);
            var boolTypeRef   = new TypeReference("System", "Boolean", mod, corlibRef, true);
            var charTypeRef   = new TypeReference("System", "Char", mod, corlibRef, true);
            var sbyteTypeRef  = new TypeReference("System", "SByte", mod, corlibRef, true);
            var byteTypeRef   = new TypeReference("System", "Byte", mod, corlibRef, true);
            var int16TypeRef  = new TypeReference("System", "Int16", mod, corlibRef, true);
            var uint16TypeRef = new TypeReference("System", "UInt16", mod, corlibRef, true);
            var int32TypeRef  = new TypeReference("System", "Int32", mod, corlibRef, true);
            var uint32TypeRef = new TypeReference("System", "UInt32", mod, corlibRef, true);
            var int64TypeRef  = new TypeReference("System", "Int64", mod, corlibRef, true);
            var uint64TypeRef = new TypeReference("System", "UInt64", mod, corlibRef, true);
            var singleTypeRef = new TypeReference("System", "Single", mod, corlibRef, true);
            var doubleTypeRef = new TypeReference("System", "Double", mod, corlibRef, true);
            var stringTypeRef = new TypeReference("System", "String", mod, corlibRef, false);
            var intPtrTypeRef = new TypeReference("System", "IntPtr", mod, corlibRef, true);
            var uintPtrTypeRef= new TypeReference("System", "UIntPtr", mod, corlibRef, true);
            var typedRefTypeRef = new TypeReference("System", "TypedReference", mod, corlibRef, true);

            var compilerGenAttrRef = new TypeReference("System.Runtime.CompilerServices", "CompilerGeneratedAttribute", mod, corlibRef, false);
            var compilerGenCtor = new MethodReference(".ctor", voidTypeRef, compilerGenAttrRef)
            {
                HasThis = true
            };

            var localTypeDefs = new Dictionary<int, TypeDefinition>(tCount);
            var extTypeRefCache = new Dictionary<int, TypeReference>();

            for (int t = tStart; t < tStart + tCount && t < numTypes; t++)
            {
                ref var tm = ref typeMetas[t];
                if (string.IsNullOrEmpty(tm.Name) || tm.Name == "<Module>")
                    continue;

                TypeAttributes typeAttrs = (TypeAttributes)tm.Flags;
                bool isNested = tm.ParentTypeDefIndex >= tStart && tm.ParentTypeDefIndex < tStart + tCount;
                TypeAttributes vis = typeAttrs & TypeAttributes.VisibilityMask;

                if (isNested)
                {
                    if (vis == TypeAttributes.Public)
                        typeAttrs = (typeAttrs & ~TypeAttributes.VisibilityMask) | TypeAttributes.NestedPublic;
                    else if (vis == TypeAttributes.NotPublic)
                        typeAttrs = (typeAttrs & ~TypeAttributes.VisibilityMask) | TypeAttributes.NestedPrivate;
                }
                else
                {
                    if (vis >= TypeAttributes.NestedPublic)
                    {
                        bool pub = (vis == TypeAttributes.NestedPublic || vis == TypeAttributes.NestedFamily || vis == TypeAttributes.NestedFamORAssem);
                        typeAttrs = (typeAttrs & ~TypeAttributes.VisibilityMask) | (pub ? TypeAttributes.Public : TypeAttributes.NotPublic);
                    }
                }

                string ns = isNested ? "" : tm.Namespace;
                TypeDefinition td;
                try
                {
                    td = new TypeDefinition(ns, tm.Name, typeAttrs, null);
                }
                catch
                {
                    td = new TypeDefinition(ns, $"Type_{t}", typeAttrs, null);
                }
                AddGenericParametersFromContainer(tm.GenericContainerIndex, td);
                if (td.Name.StartsWith("<", StringComparison.Ordinal))
                {
                    td.CustomAttributes.Add(new CustomAttribute(compilerGenCtor));
                }
                localTypeDefs[t] = td;
            }

            int topLevelAdded = 0;
            int nestedAdded = 0;
            foreach (var kv in localTypeDefs)
            {
                int t = kv.Key;
                var td = kv.Value;
                int pIdx = typeMetas[t].ParentTypeDefIndex;
                if (pIdx >= 0 && localTypeDefs.TryGetValue(pIdx, out var parentTd) && parentTd != td)
                {
                    td.Namespace = "";
                    parentTd.NestedTypes.Add(td);
                    nestedAdded++;
                }
                else
                {
                    mod.Types.Add(td);
                    topLevelAdded++;
                }
            }

            TypeReference GetTypeRefByTdIndex(int tdIdx)
            {
                if (tdIdx < 0 || tdIdx >= numTypes) return objTypeRef;
                if (localTypeDefs.TryGetValue(tdIdx, out var localTd)) return localTd;
                if (extTypeRefCache.TryGetValue(tdIdx, out var cachedRef)) return cachedRef;

                ref var tm = ref typeMetas[tdIdx];
                string tName = string.IsNullOrEmpty(tm.Name) ? $"Type_{tdIdx}" : tm.Name;
                var scope = GetScopeForImage(tm.ImageIndex);

                TypeReference tr;
                if (tm.ParentTypeDefIndex >= 0 && tm.ParentTypeDefIndex != tdIdx)
                {
                    var parentRef = GetTypeRefByTdIndex(tm.ParentTypeDefIndex);
                    tr = new TypeReference("", tName, mod, scope, tm.IsValueType)
                    {
                        DeclaringType = parentRef
                    };
                }
                else
                {
                    tr = new TypeReference(tm.Namespace, tName, mod, scope, tm.IsValueType);
                }

                if (tm.GenericContainerIndex >= 0 && tm.GenericContainerIndex < numGenCont)
                {
                    int argc = BitConverter.ToInt32(gcTable, tm.GenericContainerIndex * 16 + 4);
                    for (int g = 0; g < argc; g++)
                        tr.GenericParameters.Add(new GenericParameter($"T{g}", tr));
                }

                extTypeRefCache[tdIdx] = tr;
                return tr;
            }

            TypeReference ResolveIl2CppTypeInfo(Il2CppTypeInfo info, TypeDefinition? contextType, MethodDefinition? contextMethod, int depth = 0)
            {
                if (depth > 8) return objTypeRef;
                TypeReference baseRef;
                switch (info.TypeEnum)
                {
                    case 0x01: baseRef = voidTypeRef; break;
                    case 0x02: baseRef = boolTypeRef; break;
                    case 0x03: baseRef = charTypeRef; break;
                    case 0x04: baseRef = sbyteTypeRef; break;
                    case 0x05: baseRef = byteTypeRef; break;
                    case 0x06: baseRef = int16TypeRef; break;
                    case 0x07: baseRef = uint16TypeRef; break;
                    case 0x08: baseRef = int32TypeRef; break;
                    case 0x09: baseRef = uint32TypeRef; break;
                    case 0x0A: baseRef = int64TypeRef; break;
                    case 0x0B: baseRef = uint64TypeRef; break;
                    case 0x0C: baseRef = singleTypeRef; break;
                    case 0x0D: baseRef = doubleTypeRef; break;
                    case 0x0E: baseRef = stringTypeRef; break;
                    case 0x16: baseRef = typedRefTypeRef; break;
                    case 0x18: baseRef = intPtrTypeRef; break;
                    case 0x19: baseRef = uintPtrTypeRef; break;
                    case 0x1C: baseRef = objTypeRef; break;
                    case 0x11:
                    case 0x12:
                    case 0x55:
                        baseRef = GetTypeRefByTdIndex((int)info.Data);
                        break;
                    case 0x1D:
                    {
                        var elemInfo = binResolver.ReadIl2CppTypeAtVa(info.Data);
                        var elemRef = (elemInfo.TypeEnum != 0)
                            ? ResolveIl2CppTypeInfo(elemInfo, contextType, contextMethod, depth + 1)
                            : objTypeRef;
                        if (elemRef.FullName == "System.Void") elemRef = byteTypeRef;
                        baseRef = new ArrayType(elemRef);
                        break;
                    }
                    case 0x0F:
                    {
                        var elemInfo = binResolver.ReadIl2CppTypeAtVa(info.Data);
                        var elemRef = (elemInfo.TypeEnum != 0)
                            ? ResolveIl2CppTypeInfo(elemInfo, contextType, contextMethod, depth + 1)
                            : voidTypeRef;
                        baseRef = new PointerType(elemRef);
                        break;
                    }
                    case 0x14:
                    {
                        ulong etypeVa = binResolver.ReadPtrAtVa(info.Data);
                        var elemInfo = binResolver.ReadIl2CppTypeAtVa(etypeVa);
                        var elemRef = (elemInfo.TypeEnum != 0)
                            ? ResolveIl2CppTypeInfo(elemInfo, contextType, contextMethod, depth + 1)
                            : objTypeRef;
                        baseRef = new ArrayType(elemRef, 2);
                        break;
                    }
                    case 0x15:
                    {
                        ulong baseTypeVa = binResolver.ReadPtrAtVa(info.Data);
                        ulong classInstVa = binResolver.ReadPtrAtVa(info.Data + 8);
                        var baseTypeInfo = binResolver.ReadIl2CppTypeAtVa(baseTypeVa);
                        var genericDefRef = (baseTypeInfo.TypeEnum != 0)
                            ? ResolveIl2CppTypeInfo(baseTypeInfo, contextType, contextMethod, depth + 1)
                            : objTypeRef;

                        ulong argc = binResolver.ReadU64AtVa(classInstVa);
                        ulong argvVa = binResolver.ReadPtrAtVa(classInstVa + 8);
                        if (argc > 0 && argc <= 32 && argvVa != 0 && genericDefRef != objTypeRef)
                        {
                            var git = new GenericInstanceType(genericDefRef);
                            for (ulong a = 0; a < argc; a++)
                            {
                                ulong argTypeVa = binResolver.ReadPtrAtVa(argvVa + a * 8);
                                var argInfo = binResolver.ReadIl2CppTypeAtVa(argTypeVa);
                                var argRef = (argInfo.TypeEnum != 0)
                                    ? ResolveIl2CppTypeInfo(argInfo, contextType, contextMethod, depth + 1)
                                    : objTypeRef;
                                git.GenericArguments.Add(argRef);
                            }
                            baseRef = git;
                        }
                        else
                        {
                            baseRef = genericDefRef;
                        }
                        break;
                    }
                    case 0x13:
                    case 0x1E:
                    {
                        int gpIdx = (int)info.Data;
                        ushort gpNum = 0;
                        string gpName = (info.TypeEnum == 0x1E) ? "TM" : "T";
                        if (gpIdx >= 0 && gpIdx < numGenPar)
                        {
                            int gpRec = gpIdx * 16;
                            gpName = GetString(BitConverter.ToInt32(gpTable, gpRec + 4));
                            gpNum = BitConverter.ToUInt16(gpTable, gpRec + 12);
                        }
                        if (info.TypeEnum == 0x1E && contextMethod != null && gpNum < contextMethod.GenericParameters.Count)
                        {
                            baseRef = contextMethod.GenericParameters[gpNum];
                        }
                        else if (info.TypeEnum == 0x13 && contextType != null && gpNum < contextType.GenericParameters.Count)
                        {
                            baseRef = contextType.GenericParameters[gpNum];
                        }
                        else
                        {
                            baseRef = objTypeRef;
                        }
                        break;
                    }
                    default:
                        baseRef = objTypeRef;
                        break;
                }

                if (info.IsByRef && !baseRef.IsByReference)
                    return new ByReferenceType(baseRef);
                return baseRef;
            }

            TypeReference ResolveTypeIndex(int typeIdx, TypeDefinition? contextType, MethodDefinition? contextMethod, out ushort typeAttrs)
            {
                typeAttrs = 0;
                if (typeIdx < 0) return objTypeRef;
                if (binResolver.HasBinaryTypes && typeIdx < binResolver.Types.Length)
                {
                    var info = binResolver.Types[typeIdx];
                    typeAttrs = info.Attrs;
                    if (info.TypeEnum != 0)
                        return ResolveIl2CppTypeInfo(info, contextType, contextMethod, 0);
                }
                if (byvalToTypeDef.TryGetValue(typeIdx, out int tdIdx))
                {
                    return GetTypeRefByTdIndex(tdIdx);
                }
                return objTypeRef;
            }

            foreach (var kv in localTypeDefs)
            {
                int t = kv.Key;
                var td = kv.Value;
                ref var tm = ref typeMetas[t];

                bool isInterface = td.Attributes.HasFlag(TypeAttributes.Interface);

                if (isCorlib && tm.Namespace == "System" && tm.Name == "Object")
                {
                    td.BaseType = null;
                }
                else if (isInterface)
                {
                    td.BaseType = null;
                    td.Attributes |= TypeAttributes.Interface | TypeAttributes.Abstract;
                    td.Attributes &= ~TypeAttributes.Sealed;
                }
                else if (tm.IsEnum)
                {
                    td.BaseType = enumTypeRef;
                    td.Attributes |= TypeAttributes.Sealed;
                }
                else if (tm.IsValueType)
                {
                    td.BaseType = valTypeRef;
                    td.Attributes |= TypeAttributes.SequentialLayout | TypeAttributes.Sealed;
                }
                else if (tm.ParentTypeIndex >= 0)
                {
                    var parentRef = ResolveTypeIndex(tm.ParentTypeIndex, td, null, out _);
                    if (parentRef != null && parentRef != td && !parentRef.IsByReference && !parentRef.IsPointer)
                        td.BaseType = parentRef;
                    else
                        td.BaseType = objTypeRef;
                }
                else
                {
                    td.BaseType = objTypeRef;
                }

                if (tm.InterfacesStart >= 0 && tm.InterfacesCount > 0)
                {
                    int maxIfEntries = ifTable.Length / 4;
                    for (int i = 0; i < tm.InterfacesCount && (tm.InterfacesStart + i) < maxIfEntries; i++)
                    {
                        int ifTypeIdx = BitConverter.ToInt32(ifTable, (tm.InterfacesStart + i) * 4);
                        if (ifTypeIdx >= 0)
                        {
                            var ifRef = ResolveTypeIndex(ifTypeIdx, td, null, out _);
                            if (ifRef != null && ifRef != objTypeRef && ! ifRef.IsByReference)
                            {
                                td.Interfaces.Add(new InterfaceImplementation(ifRef));
                            }
                        }
                    }
                }

                if (tm.FieldStart >= 0 && tm.FieldCount > 0)
                {
                    for (int f = 0; f < tm.FieldCount; f++)
                    {
                        int fIdx = tm.FieldStart + f;
                        if (fIdx >= numFields) break;
                        int fRec = fIdx * 12;
                        int fNameIdx = BitConverter.ToInt32(fTable, fRec);
                        int fTypeIdx = BitConverter.ToInt32(fTable, fRec + 4);
                        string fName = GetString(fNameIdx);
                        if (string.IsNullOrEmpty(fName)) fName = $"field_{f}";

                        var fTypeRef = ResolveTypeIndex(fTypeIdx, td, null, out ushort rawFieldAttrs);
                        if (fTypeRef.IsByReference || fTypeRef.FullName == "System.Void")
                            fTypeRef = objTypeRef;

                        FieldAttributes fAttrs = (rawFieldAttrs != 0) ? (FieldAttributes)rawFieldAttrs : FieldAttributes.Public;

                        fAttrs &= ~(FieldAttributes.HasFieldRVA | FieldAttributes.HasFieldMarshal | FieldAttributes.HasDefault);
                        if (fAttrs.HasFlag(FieldAttributes.Literal))
                            fAttrs = (fAttrs & ~FieldAttributes.Literal) | FieldAttributes.Static | FieldAttributes.InitOnly;

                        try
                        {
                            var fd = new FieldDefinition(fName, fAttrs, fTypeRef);
                            if (fd.Name.StartsWith("<", StringComparison.Ordinal))
                            {
                                fd.CustomAttributes.Add(new CustomAttribute(compilerGenCtor));
                            }
                            td.Fields.Add(fd);
                        }
                        catch { }
                    }
                }

                if (tm.IsEnum)
                {
                    bool hasInstanceField = false;
                    foreach (var fld in td.Fields)
                    {
                        if (!fld.IsStatic) { hasInstanceField = true; break; }
                    }
                    if (!hasInstanceField)
                    {
                        td.Fields.Insert(0, new FieldDefinition(
                            "value__",
                            FieldAttributes.Public | FieldAttributes.SpecialName | FieldAttributes.RTSpecialName,
                            int32TypeRef
                        ));
                    }
                }

                var methodDefsByRelIdx = new MethodDefinition?[tm.MethodCount];
                if (tm.MethodStart >= 0 && tm.MethodCount > 0)
                {
                    int pStartOff = (version >= 31) ? 16 : 12;
                    int gcOff     = (version >= 31) ? 20 : 16;
                    int flagsOff  = (version >= 31) ? 28 : 24;
                    int iflagsOff = (version >= 31) ? 30 : 26;
                    int pCountOff = (version >= 31) ? 34 : 30;

                    for (int m = 0; m < tm.MethodCount; m++)
                    {
                        int mIdx = tm.MethodStart + m;
                        if (mIdx >= numMethods) break;

                        int mRec = mIdx * methodStride;
                        int mNameIdx   = BitConverter.ToInt32(mTable, mRec);
                        int retTypeIdx = BitConverter.ToInt32(mTable, mRec + 8);
                        int pStart     = BitConverter.ToInt32(mTable, mRec + pStartOff);
                        int mGcIdx     = BitConverter.ToInt32(mTable, mRec + gcOff);
                        ushort rawMFlags = BitConverter.ToUInt16(mTable, mRec + flagsOff);
                        ushort rawIFlags = BitConverter.ToUInt16(mTable, mRec + iflagsOff);
                        int pCount     = BitConverter.ToUInt16(mTable, mRec + pCountOff);

                        string mName = GetString(mNameIdx);
                        if (string.IsNullOrEmpty(mName)) mName = $"Method_{mIdx}";

                        MethodAttributes mAttrs = (MethodAttributes)rawMFlags;
                        MethodImplAttributes mImplAttrs = (MethodImplAttributes)rawIFlags;
                        mAttrs &= ~MethodAttributes.PInvokeImpl;

                        if (isInterface)
                        {
                            mAttrs = MethodAttributes.Public | MethodAttributes.Virtual | MethodAttributes.Abstract | MethodAttributes.HideBySig | MethodAttributes.NewSlot;
                        }
                        else if (mName == ".ctor" || mName == ".cctor")
                        {
                            mAttrs &= ~MethodAttributes.Abstract;
                            mAttrs &= ~MethodAttributes.Virtual;
                            mAttrs |= MethodAttributes.SpecialName | MethodAttributes.RTSpecialName;
                        }

                        MethodDefinition md;
                        try
                        {
                            md = new MethodDefinition(mName, mAttrs, voidTypeRef);
                        }
                        catch
                        {
                            md = new MethodDefinition($"M_{mIdx}", mAttrs, voidTypeRef);
                        }

                        md.ImplAttributes = mImplAttrs & ~MethodImplAttributes.InternalCall;
                        AddGenericParametersFromContainer(mGcIdx, md);

                        if (mName == ".ctor" || mName == ".cctor")
                        {
                            md.ReturnType = voidTypeRef;
                        }
                        else
                        {
                            md.ReturnType = ResolveTypeIndex(retTypeIdx, td, md, out _);
                        }

                        if (pStart >= 0 && pCount > 0)
                        {
                            for (int p = 0; p < pCount; p++)
                            {
                                int pIdx = pStart + p;
                                if (pIdx < numParams)
                                {
                                    int pRec = pIdx * 12;
                                    int pNameIdx = BitConverter.ToInt32(pTable, pRec);
                                    int pTypeIdx = BitConverter.ToInt32(pTable, pRec + 8);
                                    string pName = GetString(pNameIdx);
                                    if (string.IsNullOrEmpty(pName)) pName = $"p_{p}";

                                    var pTypeRef = ResolveTypeIndex(pTypeIdx, td, md, out ushort rawParamAttrs);
                                    if (pTypeRef.FullName == "System.Void")
                                        pTypeRef = objTypeRef;
                                    ParameterAttributes pAttrs = (ParameterAttributes)rawParamAttrs & ~(ParameterAttributes.HasDefault | ParameterAttributes.HasFieldMarshal);
                                    md.Parameters.Add(new ParameterDefinition(pName, pAttrs, pTypeRef));
                                }
                            }
                        }

                        bool mustNotHaveBody = isInterface
                            || md.Attributes.HasFlag(MethodAttributes.Abstract)
                            || md.ImplAttributes.HasFlag(MethodImplAttributes.Runtime);

                        if (mustNotHaveBody)
                        {
                            md.Body = null;
                        }
                        else
                        {
                            md.Body = new MethodBody(md);
                            var il = md.Body.GetILProcessor();
                            il.Emit(OpCodes.Ret);
                        }

                        td.Methods.Add(md);
                        if (md.Name.StartsWith("<", StringComparison.Ordinal))
                        {
                            md.CustomAttributes.Add(new CustomAttribute(compilerGenCtor));
                        }
                        methodDefsByRelIdx[m] = md;
                    }
                }

                if (tm.PropertyStart >= 0 && tm.PropertyCount > 0)
                {
                    for (int p = 0; p < tm.PropertyCount; p++)
                    {
                        int prIdx = tm.PropertyStart + p;
                        if (prIdx >= numProps) break;
                        int prRec = prIdx * 20;
                        int prNameIdx = BitConverter.ToInt32(propTable, prRec);
                        int getRel    = BitConverter.ToInt32(propTable, prRec + 4);
                        int setRel    = BitConverter.ToInt32(propTable, prRec + 8);
                        uint prAttrs  = BitConverter.ToUInt32(propTable, prRec + 12);

                        string prName = GetString(prNameIdx);
                        if (string.IsNullOrEmpty(prName)) prName = $"Prop_{prIdx}";

                        MethodDefinition? getMd = (getRel >= 0 && getRel < tm.MethodCount) ? methodDefsByRelIdx[getRel] : null;
                        MethodDefinition? setMd = (setRel >= 0 && setRel < tm.MethodCount) ? methodDefsByRelIdx[setRel] : null;

                        TypeReference propType = objTypeRef;
                        if (getMd != null && getMd.ReturnType.FullName != "System.Void")
                            propType = getMd.ReturnType;
                        else if (setMd != null && setMd.Parameters.Count > 0)
                            propType = setMd.Parameters[setMd.Parameters.Count - 1].ParameterType;

                        try
                        {
                            var pd = new PropertyDefinition(prName, (PropertyAttributes)prAttrs & ~PropertyAttributes.HasDefault, propType)
                            {
                                GetMethod = getMd,
                                SetMethod = setMd
                            };
                            td.Properties.Add(pd);
                        }
                        catch { }
                    }
                }

                if (tm.EventStart >= 0 && tm.EventCount > 0)
                {
                    for (int e = 0; e < tm.EventCount; e++)
                    {
                        int evIdx = tm.EventStart + e;
                        if (evIdx >= numEvents) break;
                        int evRec = evIdx * 24;
                        int evNameIdx = BitConverter.ToInt32(evtTable, evRec);
                        int evTypeIdx = BitConverter.ToInt32(evtTable, evRec + 4);
                        int addRel    = BitConverter.ToInt32(evtTable, evRec + 8);
                        int remRel    = BitConverter.ToInt32(evtTable, evRec + 12);
                        int raiseRel  = BitConverter.ToInt32(evtTable, evRec + 16);

                        string evName = GetString(evNameIdx);
                        if (string.IsNullOrEmpty(evName)) evName = $"Event_{evIdx}";

                        var evTypeRef = ResolveTypeIndex(evTypeIdx, td, null, out _);
                        MethodDefinition? addMd   = (addRel >= 0 && addRel < tm.MethodCount) ? methodDefsByRelIdx[addRel] : null;
                        MethodDefinition? remMd   = (remRel >= 0 && remRel < tm.MethodCount) ? methodDefsByRelIdx[remRel] : null;
                        MethodDefinition? raiseMd = (raiseRel >= 0 && raiseRel < tm.MethodCount) ? methodDefsByRelIdx[raiseRel] : null;

                        try
                        {
                            var ed = new EventDefinition(evName, EventAttributes.None, evTypeRef)
                            {
                                AddMethod    = addMd,
                                RemoveMethod = remMd,
                                InvokeMethod = raiseMd
                            };
                            td.Events.Add(ed);
                        }
                        catch { }
                    }
                }
            }

            string outDllPath = Path.Combine(outDir, dllName);
            try
            {
                asmDef.Write(outDllPath);
                Console.WriteLine($"[+] Generated DLL: {dllName,-42} ({topLevelAdded,4} root + {nestedAdded,4} nested = {topLevelAdded + nestedAdded,4} types)");
                dllsCreated++;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[-] Failed to save {dllName}: {ex.Message}");
            }
        }

        Console.WriteLine($"\n[SUCCESS] Generated {dllsCreated}/{numImages} DLLs in: {outDir}");
    }

    static byte[] GetTable(byte[] fileData, int[] off, int[] sz, int idx)
    {
        int o = off[idx];
        int s = sz[idx];
        if (o <= 0 || s <= 0 || o + s > fileData.Length) return Array.Empty<byte>();
        byte[] res = new byte[s];
        Buffer.BlockCopy(fileData, o, res, 0, s);
        return res;
    }
}
