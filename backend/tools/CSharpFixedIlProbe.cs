// Fixed trusted metadata reader. No Assembly.Load, customer invocation,
// JIT or IL verification. The caller supplies only freshly compiled
// repository-owned fixed fixture artifacts in its private directory.
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json;
static class IlProbe {
 record Instruction(int offset,string opcode,int length);
 record Branch(int from,int to);
 record Call(int offset,string name);
 record Region(string kind,int tryOffset,int tryLength,int handlerOffset,int handlerLength,string? catchType);
 record Point(int offset,int line,int endLine,int column,int endColumn);
 static readonly Dictionary<ushort,OpCode> Codes=typeof(OpCodes).GetFields(BindingFlags.Public|BindingFlags.Static).Where(f=>f.FieldType==typeof(OpCode)).Select(f=>(OpCode)f.GetValue(null)!).ToDictionary(op=>unchecked((ushort)op.Value));
 static string Hash(byte[] bytes)=>Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
 static string TypeName(MetadataReader m,EntityHandle h)=>h.Kind switch {
  HandleKind.TypeReference=>m.GetString(m.GetTypeReference((TypeReferenceHandle)h).Namespace)+"."+m.GetString(m.GetTypeReference((TypeReferenceHandle)h).Name),
  HandleKind.TypeDefinition=>m.GetString(m.GetTypeDefinition((TypeDefinitionHandle)h).Name),
  _=>throw new InvalidDataException("type handle")
 };
 static object Project(MetadataReader meta,MetadataReader pdb,PEReader pe,MethodDefinitionHandle handle){
  var m=meta.GetMethodDefinition(handle);var name=meta.GetString(m.Name);
  var body=pe.GetMethodBody(m.RelativeVirtualAddress);var bytes=body.GetILBytes()??throw new InvalidDataException("IL absent");
  if(bytes.Length<1||bytes.Length>4096)throw new InvalidDataException("IL budget");
  var instructions=new List<Instruction>();var branches=new List<Branch>();var calls=new List<Call>();int offset=0;
  int I32(int at)=>BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(at,4));
  while(offset<bytes.Length){
   int start=offset;ushort code=bytes[offset++];if(code==0xfe){if(offset>=bytes.Length)throw new InvalidDataException();code=(ushort)(0xfe00|bytes[offset++]);}
   if(!Codes.TryGetValue(code,out var op)||op.Name==null)throw new InvalidDataException("opcode");
   int size=op.OperandType switch {
    OperandType.InlineNone=>0,OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar=>1,OperandType.InlineVar=>2,
    OperandType.InlineBrTarget or OperandType.InlineField or OperandType.InlineI or OperandType.InlineMethod or OperandType.InlineSig or OperandType.InlineString or OperandType.InlineTok or OperandType.InlineType or OperandType.ShortInlineR=>4,
    OperandType.InlineI8 or OperandType.InlineR=>8,OperandType.InlineSwitch=>-1,_=>throw new InvalidDataException("operand")
   };
   if(size<0){
    int n=I32(offset);if(n<0||n>256)throw new InvalidDataException("switch budget");
    size=4+4*n;if(offset+size>bytes.Length)throw new InvalidDataException("switch extent");
    for(int i=0;i<n;i++)branches.Add(new Branch(start,checked(offset+size+I32(offset+4+4*i))));
   }else{
    if(offset+size>bytes.Length)throw new InvalidDataException("operand extent");
    if(op.OperandType==OperandType.ShortInlineBrTarget)branches.Add(new Branch(start,offset+1+unchecked((sbyte)bytes[offset])));
    if(op.OperandType==OperandType.InlineBrTarget)branches.Add(new Branch(start,checked(offset+4+I32(offset))));
    if(op.OperandType==OperandType.InlineMethod){
     var target=MetadataTokens.EntityHandle(I32(offset));
     if(target.Kind!=HandleKind.MethodDefinition)throw new InvalidDataException("fixed direct call required");
     calls.Add(new Call(start,meta.GetString(meta.GetMethodDefinition((MethodDefinitionHandle)target).Name)));
    }
   }
   offset+=size;instructions.Add(new Instruction(start,op.Name,offset-start));
   if(instructions.Count>1024||branches.Count>1024)throw new InvalidDataException("instruction budget");
  }
  var starts=instructions.Select(i=>i.offset).ToHashSet();
  if(branches.Any(b=>!starts.Contains(b.to)))throw new InvalidDataException("branch boundary");
  var regions=body.ExceptionRegions.Select(e=>{
   if(e.Kind!=ExceptionRegionKind.Catch||!starts.Contains(e.TryOffset)||!starts.Contains(e.HandlerOffset)||!(starts.Contains(e.TryOffset+e.TryLength)||e.TryOffset+e.TryLength==bytes.Length)||!(starts.Contains(e.HandlerOffset+e.HandlerLength)||e.HandlerOffset+e.HandlerLength==bytes.Length)||e.TryLength<=0||e.HandlerLength<=0)throw new InvalidDataException("exception boundary");
   return new Region("CATCH",e.TryOffset,e.TryLength,e.HandlerOffset,e.HandlerLength,TypeName(meta,e.CatchType));
  }).ToArray();
  var debug=pdb.GetMethodDebugInformation(handle);var points=new List<Point>();string? document=null;
  foreach(var s in debug.GetSequencePoints()){
   if(!starts.Contains(s.Offset))throw new InvalidDataException("sequence boundary");
   if(s.IsHidden)continue;
   var doc=s.Document.IsNil?debug.Document:s.Document;var current=pdb.GetString(pdb.GetDocument(doc).Name);
   if(document!=null&&document!=current)throw new InvalidDataException("multiple documents");document=current;
   points.Add(new Point(s.Offset,s.StartLine,s.EndLine,s.StartColumn,s.EndColumn));
  }
  if(document!="/testlab/fixed/Fixture.cs"||points.Count<1||points.Count>256)throw new InvalidDataException("document mapping");
  return new {name,rva=m.RelativeVirtualAddress,ilBytes=bytes.Length,ilSha256=Hash(bytes),maxStack=body.MaxStack,instructions,branches,calls,regions,document,points};
 }
 static void Main(string[] args){
  try{
   if(args.Length!=2)throw new InvalidDataException("input");
   using var asm=File.OpenRead(args[0]);using var symbols=File.OpenRead(args[1]);
   if(asm.Length<1||asm.Length>4*1024*1024||symbols.Length<1||symbols.Length>4*1024*1024)throw new InvalidDataException("artifact budget");
   using var pe=new PEReader(asm);using var provider=MetadataReaderProvider.FromPortablePdbStream(symbols);
   if(!pe.HasMetadata||pe.PEHeaders.CorHeader==null)throw new InvalidDataException("metadata absent");
   var meta=pe.GetMetadataReader();var pdb=provider.GetMetadataReader();
   var codeView=pe.ReadDebugDirectory().Single(e=>e.Type==DebugDirectoryEntryType.CodeView);var cv=pe.ReadCodeViewDebugDirectoryData(codeView);
   var id=pdb.DebugMetadataHeader?.Id.ToArray()??throw new InvalidDataException("PDB identifier");
   if(id.Length!=20||new Guid(id.AsSpan(0,16))!=cv.Guid||BinaryPrimitives.ReadUInt32LittleEndian(id.AsSpan(16,4))!=codeView.Stamp||cv.Age!=1)throw new InvalidDataException("PE and PDB identity mismatch");
   var fixture=meta.TypeDefinitions.Single(h=>meta.GetString(meta.GetTypeDefinition(h).Name)=="Fixture");
   var methods=meta.GetTypeDefinition(fixture).GetMethods().ToArray();
   if(!methods.Select(h=>meta.GetString(meta.GetMethodDefinition(h).Name)).SequenceEqual(new[]{"Branch","Call","Divide"}))throw new InvalidDataException("fixed method set");
   var report=methods.Select(h=>Project(meta,pdb,pe,h)).ToArray();
   Console.WriteLine(JsonSerializer.Serialize(new {status="OBSERVED",pdbId=Convert.ToHexString(id).ToLowerInvariant(),methods=report}));
  }catch {Console.WriteLine("{\"status\":\"BLOCKED\",\"reason\":\"NATIVE_METADATA_UNCONFIRMED\"}");Environment.ExitCode=1;}
 }
}
