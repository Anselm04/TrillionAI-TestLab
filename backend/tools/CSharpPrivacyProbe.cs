// Repository-owned Roslyn privacy observation; submitted code is never emitted.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;

static class PrivacyProbe {
 record Span(int startByte,int endByte);
 record Value(bool Sensitive,List<Span> Trail);
 record Flow(string sink,int argumentIndex,string origin,string classification,bool authorization,Span callRange,Span argumentRange,Span sinkDeclarationRange,List<Span> trail);
 static Exception Refusal()=>new InvalidOperationException("OUTSIDE_CLOSED_CSHARP_FLOW");
 static readonly Regex Name=new("^[A-Za-z_][A-Za-z0-9_]{0,63}$",RegexOptions.CultureInvariant);
 static void Reply(string status,string? reason,IReadOnlyList<Flow>? flows=null)=>Console.WriteLine(JsonSerializer.Serialize(new {status,reason,flows=flows??Array.Empty<Flow>()}));
 static Span Range(SyntaxNode n)=>new(n.SpanStart,n.Span.End);
 static Value Add(Value v,SyntaxNode n){var r=v.Trail.Append(Range(n)).TakeLast(32).ToList();return new(v.Sensitive,r);}
 static Value Join(Value a,Value b,SyntaxNode n)=>Add(new(a.Sensitive||b.Sensitive,a.Trail.Concat(b.Trail).ToList()),n);
 static bool StringType(ITypeSymbol? t)=>t?.SpecialType==SpecialType.System_String;
 static void Main(string[] args){
  try{
   if(args.Length!=5||!Name.IsMatch(args[2]))throw Refusal();
   var text=File.ReadAllText(args[0]);if(text.Length<1||text.Length>32768||text.Any(c=>c!='\n'&&c!='\t'&&(c<32||c>126))||text.Contains('#')||text.Contains('\\'))throw Refusal();
   var tree=CSharpSyntaxTree.ParseText(text,new CSharpParseOptions(LanguageVersion.CSharp12,kind:SourceCodeKind.Regular));
   var root=tree.GetCompilationUnitRoot();var nodes=root.DescendantNodesAndSelf().Take(4097).ToArray();
   if(nodes.Length>4096||root.DescendantTrivia(descendIntoTrivia:true).Any(t=>t.IsDirective)||nodes.Any(n=>n is AttributeSyntax||n.Ancestors().Take(65).Count()>64)||root.Usings.Count!=0||root.Externs.Count!=0||root.Members.Count!=1||root.Members[0] is not ClassDeclarationSyntax cls||cls.BaseList!=null||cls.TypeParameterList!=null||cls.Members.Count<1||cls.Members.Count>32||cls.Members.Any(m=>m is not MethodDeclarationSyntax))throw Refusal();
   var paths=File.ReadAllLines(args[1]);if(paths.Length<1||paths.Length>192||paths.Distinct(StringComparer.Ordinal).Count()!=paths.Length||paths.Any(p=>!Path.IsPathFullyQualified(p)||!p.EndsWith(".dll",StringComparison.Ordinal)))throw Refusal();
   var compilation=CSharpCompilation.Create("TestLabSubmittedPrivacy",new[]{tree},paths.Select(path=>MetadataReference.CreateFromFile(path)),new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary,allowUnsafe:false,concurrentBuild:false,nullableContextOptions:NullableContextOptions.Enable));
   if(compilation.GetDiagnostics().Any(d=>d.Severity==DiagnosticSeverity.Error)){Reply("TYPE_ERRORS","CLOSED_FLOW_TYPECHECK_REJECTED");return;}
   var model=compilation.GetSemanticModel(tree);
   var funcs=new Dictionary<IMethodSymbol,MethodDeclarationSyntax>(SymbolEqualityComparer.Default);
   var names=new Dictionary<string,IMethodSymbol>(StringComparer.Ordinal);
   foreach(var f in cls.Members.Cast<MethodDeclarationSyntax>()){
    if(model.GetDeclaredSymbol(f) is not IMethodSymbol sym||!sym.IsStatic||sym.IsGenericMethod||sym.IsAsync||sym.IsExtensionMethod||f.Body==null||f.ExpressionBody!=null||f.Modifiers.Any(m=>!new[]{SyntaxKind.StaticKeyword,SyntaxKind.PublicKeyword,SyntaxKind.PrivateKeyword,SyntaxKind.InternalKeyword,SyntaxKind.ProtectedKeyword}.Contains(m.Kind()))||!Name.IsMatch(sym.Name)||sym.Parameters.Length>16||sym.Parameters.Any(p=>p.RefKind!=RefKind.None||p.IsOptional||p.IsParams||!StringType(p.Type))||(!sym.ReturnsVoid&&!StringType(sym.ReturnType))||!names.TryAdd(sym.Name,sym))throw Refusal();
    funcs.Add(sym,f);
   }
   if(!names.TryGetValue(args[2],out var entry))throw Refusal();
   var sensitive=new HashSet<int>();foreach(var i in args[3].Split(',')){if(!int.TryParse(i,out int n)||n<0||n>=entry.Parameters.Length||!sensitive.Add(n))throw Refusal();}
   if(sensitive.Count<1||sensitive.Count>16)throw Refusal();
   var sinks=new Dictionary<IMethodSymbol,bool>(SymbolEqualityComparer.Default);
   foreach(var s in args[4].Split(',')){var pair=s.Split(':');if(pair.Length!=2||!names.TryGetValue(pair[0],out var target)||SymbolEqualityComparer.Default.Equals(target,entry)||target.Parameters.IsEmpty||!bool.TryParse(pair[1],out bool authorized)||!sinks.TryAdd(target,authorized))throw Refusal();}
   if(sinks.Count<1||sinks.Count>16)throw Refusal();
   var active=new HashSet<IMethodSymbol>(SymbolEqualityComparer.Default);var flows=new List<Flow>();int steps=0;
   Value Run(IMethodSymbol method,List<Value> inputs){
    if(active.Count>=8||!active.Add(method)||inputs.Count!=method.Parameters.Length)throw Refusal();
    try{
     var declaration=funcs[method];var values=new Dictionary<ISymbol,Value>(SymbolEqualityComparer.Default);
     for(int i=0;i<inputs.Count;i++)values.Add(method.Parameters[i],Add(inputs[i],declaration.ParameterList.Parameters[i]));
     Value Expr(ExpressionSyntax e){
      if(++steps>8192)throw Refusal();
      if(e is ParenthesizedExpressionSyntax p)return Expr(p.Expression);
      if(e is LiteralExpressionSyntax l&&l.IsKind(SyntaxKind.StringLiteralExpression))return new(false,new(){Range(e)});
      if(e is IdentifierNameSyntax){var sym=model.GetSymbolInfo(e).Symbol;if(sym==null||!values.TryGetValue(sym,out var v))throw Refusal();return Add(v,e);}
      if(e is BinaryExpressionSyntax b&&b.IsKind(SyntaxKind.AddExpression)&&StringType(model.GetTypeInfo(b).Type)&&StringType(model.GetTypeInfo(b.Left).Type)&&StringType(model.GetTypeInfo(b.Right).Type))return Join(Expr(b.Left),Expr(b.Right),e);
      if(e is InvocationExpressionSyntax call&&call.Expression is IdentifierNameSyntax&&model.GetOperation(call) is IInvocationOperation inv&&funcs.ContainsKey(inv.TargetMethod)&&call.ArgumentList.Arguments.Count==inv.TargetMethod.Parameters.Length){
       var target=inv.TargetMethod;var arguments=call.ArgumentList.Arguments;if(arguments.Any(a=>a.NameColon!=null||!a.RefKindKeyword.IsKind(SyntaxKind.None)))throw Refusal();
       var passed=arguments.Select(a=>Expr(a.Expression)).ToList();
       if(sinks.TryGetValue(target,out bool allowed)){
        if(!target.ReturnsVoid||flows.Count+passed.Count>128)throw Refusal();
        for(int i=0;i<passed.Count;i++){var v=passed[i];flows.Add(new(target.Name,i,v.Sensitive?"SENSITIVE":"PUBLIC",v.Sensitive?(allowed?"AUTHORIZED":"LEAK"):"PUBLIC",allowed,Range(call),Range(arguments[i].Expression),Range(funcs[target]),v.Trail));}
        return new(false,new());
       }
       return Add(Run(target,passed),call);
      }
      throw Refusal();
     }
     foreach(var statement in declaration.Body!.Statements){
      if(statement is LocalDeclarationStatementSyntax local&&local.Declaration.Variables.Count==1&&!local.UsingKeyword.IsKind(SyntaxKind.UsingKeyword)){
       var d=local.Declaration.Variables[0];if(d.Initializer==null||model.GetDeclaredSymbol(d) is not ILocalSymbol sym||!StringType(sym.Type)||values.ContainsKey(sym))throw Refusal();values.Add(sym,Add(Expr(d.Initializer.Value),d));
      }else if(statement is ExpressionStatementSyntax st&&st.Expression is InvocationExpressionSyntax)Expr(st.Expression);
      else if(statement is ReturnStatementSyntax ret)return ret.Expression==null?new(false,new()):Expr(ret.Expression);
      else throw Refusal();
     }
     return new(false,new());
    }finally{active.Remove(method);}
   }
   Run(entry,entry.Parameters.Select(p=>new Value(sensitive.Contains(p.Ordinal),new())).ToList());
   if(flows.Count==0){Reply("BLOCKED","NO_DECLARED_SINK_OBSERVED");return;}
   Reply(flows.Any(f=>f.classification=="LEAK")?"LEAK_OBSERVED":"SCOPED_FLOW_RECORDED",null,flows);
  }catch{Reply("BLOCKED","OUTSIDE_CLOSED_CSHARP_FLOW");}
 }
}
