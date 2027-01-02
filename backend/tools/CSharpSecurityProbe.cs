// Repository-owned Roslyn semantic review helper. Submitted code enters
// only ParseText/GetSemanticModel; never Emit, load or execute.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;

static class SecurityProbe {
 record Finding(string rule,string api,int startByte,int endByte);
 static void Reply(string status,string? reason, IEnumerable<Finding>? findings=null)
  => Console.WriteLine(JsonSerializer.Serialize(new {status,reason,findings=(findings??Array.Empty<Finding>()).ToArray()}));
 static string Api(IMethodSymbol m) => m.ContainingType.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat).Replace("global::","")+"."+m.MetadataName;
 static bool Trusted(IMethodSymbol m,IAssemblySymbol source) => !SymbolEqualityComparer.Default.Equals(m.ContainingAssembly,source)&&m.Locations.All(l=>l.IsInMetadata);
 static bool Dynamic(SemanticModel model,ExpressionSyntax e) => !model.GetConstantValue(e).HasValue;
 static void Main(string[] args) {
  try {
   if(args.Length!=2) {Reply("BLOCKED","INVALID_REQUEST");return;}
   var text=File.ReadAllText(args[0]); if(text.Length<1||text.Length>32768||text.Any(c=>c!='\n'&&c!='\t'&&(c<32||c>126))) {Reply("BLOCKED","SOURCE_BUDGET");return;}
   var tree=CSharpSyntaxTree.ParseText(text,new CSharpParseOptions(LanguageVersion.CSharp12,kind:SourceCodeKind.Regular));
   var root=tree.GetRoot(); var nodes=root.DescendantNodesAndSelf().Take(4097).ToArray();
   if(nodes.Length>4096||root.DescendantTrivia(descendIntoTrivia:true).Any(t=>t.IsDirective)||nodes.Any(n=>n is AttributeSyntax or UnsafeStatementSyntax or StackAllocArrayCreationExpressionSyntax or ImplicitStackAllocArrayCreationExpressionSyntax or ExternAliasDirectiveSyntax or PointerTypeSyntax or FunctionPointerTypeSyntax||n.Ancestors().Take(65).Count()>64)) {Reply("BLOCKED","OUTSIDE_CLOSED_SOURCE");return;}
   var paths=File.ReadAllLines(args[1]);
   if(paths.Length<1||paths.Length>192||paths.Distinct(StringComparer.Ordinal).Count()!=paths.Length||paths.Any(p=>!Path.IsPathFullyQualified(p)||!p.EndsWith(".dll",StringComparison.Ordinal))) {Reply("BLOCKED","REFERENCE_BUDGET");return;}
   var compilation=CSharpCompilation.Create("TestLabSubmittedSecurity",new[]{tree},paths.Select(path=>MetadataReference.CreateFromFile(path)),new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary,allowUnsafe:false,concurrentBuild:false,nullableContextOptions:NullableContextOptions.Enable));
   var diagnostics=compilation.GetDiagnostics();
   if(diagnostics.Any(d=>d.Severity==DiagnosticSeverity.Error)) {Reply("TYPE_ERRORS","COMPILER_REJECTED");return;}
   var model=compilation.GetSemanticModel(tree);var findings=new List<Finding>();
   var reviewed=new HashSet<string>(StringComparer.Ordinal) {
    "System.Diagnostics.Process.Start","System.Diagnostics.ProcessStartInfo..ctor","System.IO.File.ReadAllText","System.IO.File.ReadAllBytes","System.IO.File.WriteAllText","System.IO.File.Delete",
    "System.IO.Directory.Delete","System.Security.Cryptography.MD5.Create","System.Security.Cryptography.SHA1.Create","System.Security.Cryptography.HashAlgorithm.Create","System.Net.Http.HttpClient.GetAsync","System.Net.Http.HttpClient.PostAsync",
    "System.Runtime.Serialization.Formatters.Binary.BinaryFormatter.Deserialize","System.Reflection.Assembly.Load","System.Reflection.Assembly.LoadFrom"
   };
   void Add(string rule,string api,SyntaxNode n){findings.Add(new Finding(rule,api,n.SpanStart,n.Span.End));}
   foreach(var n in nodes) {
    if(n is InvocationExpressionSyntax or ObjectCreationExpressionSyntax or ImplicitObjectCreationExpressionSyntax){
     if(model.GetOperation(n) is IDynamicInvocationOperation or IDynamicObjectCreationOperation){Reply("BLOCKED","DYNAMIC_DISPATCH_UNRESOLVED");return;}
     var sym=model.GetSymbolInfo(n).Symbol as IMethodSymbol;
     if(sym==null||!Trusted(sym,compilation.Assembly))continue;
     var api=Api(sym); if(!reviewed.Contains(api))continue;
     var call=model.GetOperation(n);var argsList=call switch {IInvocationOperation inv=>inv.Arguments,IObjectCreationOperation create=>create.Arguments,_=>default};
     if(argsList.IsDefault){Reply("BLOCKED","API_ARGUMENTS_UNRESOLVED");return;}
     var first=argsList.FirstOrDefault(a=>a.Parameter?.Ordinal==0&&!a.IsImplicit);
     var expr=first?.Value.Syntax as ExpressionSyntax;
     bool dyn=expr==null||Dynamic(model,expr);
     if(api.StartsWith("System.Diagnostics.Process",StringComparison.Ordinal)){
      if(dyn)Add("DYNAMIC_PROCESS_TARGET_REVIEW",api,expr??n);
      else if(model.GetConstantValue(expr!).Value is string target&&new[]{"sh","bash","cmd","cmd.exe","powershell","pwsh"}.Contains(target,StringComparer.OrdinalIgnoreCase))Add("SHELL_PROCESS_REVIEW",api,n);
      else if(first?.Parameter?.Type.ToDisplayString()=="System.Diagnostics.ProcessStartInfo")Add("PROCESS_CONFIGURATION_REVIEW",api,n);
     } else if(api.StartsWith("System.IO.",StringComparison.Ordinal)) {
      if(dyn)Add("DYNAMIC_FILE_PATH_REVIEW",api,expr??n);
     } else if(api=="System.Security.Cryptography.MD5.Create"||api=="System.Security.Cryptography.SHA1.Create")Add("WEAK_DIGEST_API_REVIEW",api,n);
     else if(api=="System.Security.Cryptography.HashAlgorithm.Create"){
      if(dyn)Add("DYNAMIC_DIGEST_ALGORITHM_REVIEW",api,expr??n);
      else if(model.GetConstantValue(expr!).Value is string name&&new[]{"MD5","SHA1","SHA-1"}.Contains(name,StringComparer.OrdinalIgnoreCase))Add("WEAK_DIGEST_API_REVIEW",api,expr!);
     } else if(api.StartsWith("System.Net.Http.HttpClient.",StringComparison.Ordinal))Add("OUTBOUND_HTTP_API_REVIEW",api,n);
     else if(api.EndsWith(".Deserialize",StringComparison.Ordinal))Add("DESERIALIZATION_API_REVIEW",api,n);
     else if(api.StartsWith("System.Reflection.Assembly.",StringComparison.Ordinal))Add("DYNAMIC_ASSEMBLY_LOAD_REVIEW",api,n);
    } else if(n is MemberAccessExpressionSyntax or IdentifierNameSyntax) {
     if(model.GetOperation(n) is IMethodReferenceOperation reference&&Trusted(reference.Method,compilation.Assembly)&&reviewed.Contains(Api(reference.Method)))Add("INDIRECT_ENROLLED_API_REVIEW",Api(reference.Method),n);
    }
    if(findings.Count>128){Reply("BLOCKED","FINDING_BUDGET");return;}
   }
   Reply("OBSERVED",null,findings.Distinct().OrderBy(f=>f.startByte).ThenBy(f=>f.endByte).ThenBy(f=>f.rule,StringComparer.Ordinal));
  }catch {Reply("BLOCKED","NATIVE_REVIEW_UNCONFIRMED");}
 }
}
