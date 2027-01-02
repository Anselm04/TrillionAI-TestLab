using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

static class Program {
 const long Safe=9007199254740991L;
 static readonly Regex Id=new(@"^[A-Za-z_][A-Za-z0-9_]{0,63}$");
 sealed class Refused:Exception{public Refused(string reason):base(reason){}}
 static void Require(bool v,string reason="UNSUPPORTED_SOURCE"){if(!v)throw new Refused(reason);}
 sealed class Normalizer {
  readonly string source,path;readonly SemanticModel model;
  readonly Dictionary<ISymbol,string> symbolsById=new(SymbolEqualityComparer.Default);
  readonly Dictionary<string,string> symbols=new(),parameters=new();
  readonly List<string> lines=new();readonly List<object> ranges=new();int work=0;
  public Normalizer(string s,string p,SemanticModel m){source=s;path=p;model=m;}
  bool Long(ExpressionSyntax n)=>model.GetTypeInfo(n).Type?.SpecialType==SpecialType.System_Int64;
  bool LongType(TypeSyntax n)=>n is PredefinedTypeSyntax p&&p.Keyword.IsKind(SyntaxKind.LongKeyword);
  void Emit(string text,SyntaxNode? node=null){
   Require(lines.Count<512,"NORMALIZATION_BUDGET");
   if(node!=null){int a=node.SpanStart,b=node.Span.End;Require(a>=0&&b>a&&b<=source.Length,"SOURCE_RANGE_UNCONFIRMED");
    ranges.Add(new{generatedLine=lines.Count,sourceStatementRange=new{path,startByte=Encoding.UTF8.GetByteCount(source.AsSpan(0,a)),endByte=Encoding.UTF8.GetByteCount(source.AsSpan(0,b))}});}
   lines.Add(text);
  }
  string Bind(ISymbol? s){
   string name=s?.Name??"";Require(s!=null&&Id.IsMatch(name)&&!symbols.ContainsKey(name)&&symbols.Count<128,"UNSUPPORTED_SYMBOL");
   var type=s switch{IParameterSymbol p=>p.Type,ILocalSymbol l=>l.Type,_=>null};
   Require(type?.SpecialType==SpecialType.System_Int64&&!symbolsById.ContainsKey(s!),"UNSUPPORTED_INT64_TYPE");
   string g="v"+symbols.Count;symbols.Add(name,g);symbolsById.Add(s!,g);return g;
  }
  static ExpressionSyntax Unwrap(ExpressionSyntax e){while(e is ParenthesizedExpressionSyntax p)e=p.Expression;return e;}
  string? Variable(ExpressionSyntax e){
   e=Unwrap(e);if(e is not IdentifierNameSyntax||!Long(e))return null;
   var s=model.GetSymbolInfo(e).Symbol;return s!=null&&symbolsById.TryGetValue(s,out var g)?g:null;
  }
  long? Literal(ExpressionSyntax e,int depth=0){
   Require(depth<=64,"EXPRESSION_BUDGET");e=Unwrap(e);
   if(e is PrefixUnaryExpressionSyntax u&&u.IsKind(SyntaxKind.UnaryMinusExpression)){var n=Literal(u.Operand,depth+1);return n.HasValue?-n.Value:null;}
   if(e is not LiteralExpressionSyntax l||!l.IsKind(SyntaxKind.NumericLiteralExpression)||!Regex.IsMatch(l.Token.Text,@"^(0|[1-9][0-9]{0,15})[lL]?$"))return null;
   long v=l.Token.Value switch{int i=>i,long b=>b,_=>-1};return v>=0&&v<=Safe?v:null;
  }
  string Expr(ExpressionSyntax e,int depth=0){
   Require(++work<=2048&&depth<=64,"EXPRESSION_BUDGET");e=Unwrap(e);
   var n=Literal(e);if(n.HasValue)return n.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
   var v=Variable(e);if(v!=null)return v;
   if(e is PrefixUnaryExpressionSyntax u&&u.IsKind(SyntaxKind.UnaryMinusExpression)&&Long(e))return "(-"+Expr(u.Operand,depth+1)+")";
   if(e is BinaryExpressionSyntax b&&Long(e)){string? op=b.Kind() switch{SyntaxKind.AddExpression=>"+",SyntaxKind.SubtractExpression=>"-",SyntaxKind.MultiplyExpression=>"*",_=>null};if(op!=null)return "("+Expr(b.Left,depth+1)+op+Expr(b.Right,depth+1)+")";}
   throw new Refused("UNSUPPORTED_INTERVAL_EXPRESSION");
  }
  string Condition(ExpressionSyntax e){
   e=Unwrap(e);if(e is not BinaryExpressionSyntax b)throw new Refused("UNSUPPORTED_INTERVAL_CONDITION");
   var g=Variable(b.Left);var n=Literal(b.Right);
   string? op=b.Kind() switch{SyntaxKind.LessThanExpression=>"<",SyntaxKind.LessThanOrEqualExpression=>"<=",SyntaxKind.GreaterThanExpression=>">",SyntaxKind.GreaterThanOrEqualExpression=>">=",SyntaxKind.EqualsExpression=>"===",SyntaxKind.NotEqualsExpression=>"!==",_=>null};
   Require(g!=null&&n.HasValue&&op!=null,"UNSUPPORTED_INTERVAL_CONDITION");return g+op+n!.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
  }
  void Statements(SyntaxList<StatementSyntax> statements,int depth,bool top){
   Require(depth<=8,"STATEMENT_NESTING_BUDGET");
   for(int i=0;i<statements.Count;i++){
    Require(++work<=2048,"AST_BUDGET");var n=statements[i];
    if(n is LocalDeclarationStatementSyntax d&&top&&d.Modifiers.Count==0&&d.UsingKeyword.RawKind==0&&d.AwaitKeyword.RawKind==0&&LongType(d.Declaration.Type)&&d.Declaration.Variables.Count==1){
     var v=d.Declaration.Variables[0];Require(v.Initializer!=null,"UNSUPPORTED_INTERVAL_DECLARATION");string value=Expr(v.Initializer!.Value),g=Bind(model.GetDeclaredSymbol(v));Emit("let "+g+"="+value+";",n);
    }else if(n is ExpressionStatementSyntax s&&s.Expression is AssignmentExpressionSyntax a&&a.IsKind(SyntaxKind.SimpleAssignmentExpression)){
     string? g=Variable(a.Left);Require(g!=null,"UNBOUND_INTERVAL_SYMBOL");Emit(g+"="+Expr(a.Right)+";",n);
    }else if(n is IfStatementSyntax b&&b.Statement is BlockSyntax yes){
     Emit("if("+Condition(b.Condition)+") {",n);Statements(yes.Statements,depth+1,false);
     if(b.Else!=null){Require(b.Else.Statement is BlockSyntax,"UNSUPPORTED_INTERVAL_ELSE");Emit("} else {");Statements(((BlockSyntax)b.Else.Statement).Statements,depth+1,false);}Emit("}");
    }else if(n is WhileStatementSyntax w&&w.Statement is BlockSyntax loop){Emit("while("+Condition(w.Condition)+") {",n);Statements(loop.Statements,depth+1,false);Emit("}");}
    else if(n is ReturnStatementSyntax r&&top&&i==statements.Count-1&&r.Expression!=null)Emit("return "+Expr(r.Expression)+";",r);
    else throw new Refused("UNSUPPORTED_INTERVAL_STATEMENT");
   }
  }
  public object Run(MethodDeclarationSyntax m){
   Require(LongType(m.ReturnType)&&m.Body!=null&&m.TypeParameterList==null&&m.ConstraintClauses.Count==0&&m.AttributeLists.Count==0&&m.Modifiers.Count==1&&m.Modifiers[0].IsKind(SyntaxKind.StaticKeyword)&&m.ParameterList.Parameters.Count>=1&&m.ParameterList.Parameters.Count<=16,"UNSUPPORTED_ENTRY_PROFILE");
   var list=new List<string>();
   foreach(var p in m.ParameterList.Parameters){
    Require(p.Type!=null&&LongType(p.Type)&&p.Modifiers.Count==0&&p.AttributeLists.Count==0&&p.Default==null,"UNSUPPORTED_ENTRY_PROFILE");
    string g=Bind(model.GetDeclaredSymbol(p));parameters.Add(p.Identifier.ValueText,g);list.Add(g);
   }
   Emit("function probe("+string.Join(",",list)+") {");Require(m.Body!.Statements.LastOrDefault() is ReturnStatementSyntax,"FINAL_RETURN_REQUIRED");
   Statements(m.Body.Statements,0,true);Emit("}");
   string normalized=string.Join("\n",lines);Require(Encoding.UTF8.GetByteCount(normalized)<=32768,"NORMALIZATION_BUDGET");
   return new{status="NORMALIZED",normalized,parameterMap=parameters,symbolMap=symbols,ranges};
  }
 }
 public static void Main(string[] args){
  try{
   Require(args.Length==3,"INVALID_SOURCE_REQUEST");string source=File.ReadAllText(args[0],Encoding.UTF8);
   Require(source.Length>0&&Encoding.UTF8.GetByteCount(source)<=32768,"INVALID_SOURCE_REQUEST");
   var tree=CSharpSyntaxTree.ParseText(source,new CSharpParseOptions(LanguageVersion.CSharp12),path:args[2]);
   var root=tree.GetCompilationUnitRoot();Require(!root.DescendantTrivia(descendIntoTrivia:true).Any(t=>t.IsDirective)&&root.DescendantNodesAndSelf().Count()<=2048,"AST_BUDGET");
   Require(root.Usings.Count==0&&root.Externs.Count==0&&root.AttributeLists.Count==0&&root.Members.Count==1&&root.Members[0] is ClassDeclarationSyntax,"OUTSIDE_CLOSED_SOURCE");
   var cls=(ClassDeclarationSyntax)root.Members[0];
   Require(cls.BaseList==null&&cls.TypeParameterList==null&&cls.ConstraintClauses.Count==0&&cls.AttributeLists.Count==0&&cls.ParameterList==null&&cls.Members.Count==1&&cls.Members[0] is MethodDeclarationSyntax&&cls.Modifiers.Count==1&&cls.Modifiers[0].IsKind(SyntaxKind.StaticKeyword),"OUTSIDE_CLOSED_SOURCE");
   var compilation=CSharpCompilation.Create("TestLabClosedInterval",new[]{tree},new[]{MetadataReference.CreateFromFile(args[1])},new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary,allowUnsafe:false,checkOverflow:true));
   Require(!compilation.GetDiagnostics().Any(x=>x.Severity==DiagnosticSeverity.Error),"CSHARP_TYPE_CHECK_REJECTED");
   var report=new Normalizer(source,args[2],compilation.GetSemanticModel(tree)).Run((MethodDeclarationSyntax)cls.Members[0]);
   Console.WriteLine(JsonSerializer.Serialize(report));
  }catch(Refused e){Console.WriteLine(JsonSerializer.Serialize(new{status="BLOCKED",reason=e.Message}));}
  catch(Exception){Console.WriteLine(JsonSerializer.Serialize(new{status="BLOCKED",reason="CSHARP_NORMALIZATION_UNCONFIRMED"}));}
 }
}
