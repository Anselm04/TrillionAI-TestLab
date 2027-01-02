// Fixed TestLab helper. Parses and binds a bounded set of submitted in-memory
// source strings; never emits, loads or executes their assemblies.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

static class ClosedSemantics
{
    record SourceFile(string path, string source);
    record Location(string path, int startByte, int endByte);
    record Decl(string id, string kind, string name, string type, Location range, string[]? parameters);
    record Ref(string declarationId, string type, Location range);
    record Arg(string type, string convertedType, string parameterType, Location range);
    record Call(string callerId, string targetId, string returnType, Location range, Arg[] arguments);
    record Error(string code, Location range);
    sealed class Unsupported : Exception {}
    static void Require(bool ok) { if (!ok) throw new Unsupported(); }
    static Location Range(SyntaxNode n) => new(n.SyntaxTree.FilePath,n.SpanStart,n.Span.End);
    static Location Range(SyntaxToken t) => new(t.SyntaxTree!.FilePath,t.SpanStart,t.Span.End);
    static string Id(Location r) => r.path + ":" + r.startByte + ":" + r.endByte;
    static string Scalar(ITypeSymbol? symbol, bool allowVoid=false) => symbol?.SpecialType switch {
        SpecialType.System_Int32 => "int", SpecialType.System_Int64 => "long",
        SpecialType.System_Boolean => "bool", SpecialType.System_Void when allowVoid => "void",
        _ => throw new Unsupported()
    };
    static bool TypeSyntax(TypeSyntax n, bool allowVar=false, bool allowVoid=false)
        => n is PredefinedTypeSyntax p && (p.Keyword.IsKind(SyntaxKind.IntKeyword) ||
        p.Keyword.IsKind(SyntaxKind.LongKeyword) || p.Keyword.IsKind(SyntaxKind.BoolKeyword) ||
        allowVoid && p.Keyword.IsKind(SyntaxKind.VoidKeyword))
        || allowVar && n is IdentifierNameSyntax i && i.Identifier.ValueText=="var";
    static bool Mods(SyntaxTokenList m, params SyntaxKind[] allowed)
        => m.All(t=>allowed.Contains(t.Kind())) && m.Select(t=>t.Kind()).Distinct().Count()==m.Count;
    static bool IsOperator(BinaryExpressionSyntax b) => b.Kind() is SyntaxKind.AddExpression
        or SyntaxKind.SubtractExpression or SyntaxKind.MultiplyExpression or SyntaxKind.DivideExpression
        or SyntaxKind.ModuloExpression or SyntaxKind.EqualsExpression or SyntaxKind.NotEqualsExpression
        or SyntaxKind.LessThanExpression or SyntaxKind.LessThanOrEqualExpression
        or SyntaxKind.GreaterThanExpression or SyntaxKind.GreaterThanOrEqualExpression
        or SyntaxKind.LogicalAndExpression or SyntaxKind.LogicalOrExpression;
    static bool AsyncTypeSyntax(TypeSyntax n)=>
        n is IdentifierNameSyntax id && id.Identifier.ValueText=="Task" ||
        n is GenericNameSyntax g && g.Identifier.ValueText=="Task" && g.TypeArgumentList.Arguments.Count==1 &&
        TypeSyntax(g.TypeArgumentList.Arguments[0]);
    static bool AsyncUsing(UsingDirectiveSyntax u)=>u.Alias==null&&u.StaticKeyword.RawKind==0&&
        u.GlobalKeyword.RawKind==0&&u.Name?.ToString()=="System.Threading.Tasks";
    static void Validate(SyntaxNode root,bool asyncProfile=false)
    {
        Require(root.DescendantNodesAndSelf().Count()<=2048);
        Require(!root.DescendantTrivia(descendIntoTrivia:true).Any(t=>t.IsDirective));
        foreach(var n in root.DescendantNodesAndSelf())
        {
            switch(n)
            {
                case CompilationUnitSyntax x:
                    Require((x.Usings.Count==0||asyncProfile&&x.Usings.All(AsyncUsing))&&x.Externs.Count==0&&x.AttributeLists.Count==0&&
                        x.Members.All(m=>m is BaseNamespaceDeclarationSyntax or ClassDeclarationSyntax));break;
                case BaseNamespaceDeclarationSyntax x:
                    Require(x.Usings.Count==0&&x.Externs.Count==0&&x.Members.All(m=>m is ClassDeclarationSyntax));break;
                case ClassDeclarationSyntax x:
                    Require(x.AttributeLists.Count==0&&x.TypeParameterList==null&&x.ParameterList==null&&x.BaseList==null&&x.ConstraintClauses.Count==0&&
                        x.Modifiers.Any(t=>t.IsKind(SyntaxKind.StaticKeyword))&&Mods(x.Modifiers,SyntaxKind.PublicKeyword,SyntaxKind.InternalKeyword,SyntaxKind.StaticKeyword)&&
                        x.Members.All(m=>m is MethodDeclarationSyntax));break;
                case MethodDeclarationSyntax x:
                    Require(x.AttributeLists.Count==0&&x.ExplicitInterfaceSpecifier==null&&x.TypeParameterList==null&&x.ConstraintClauses.Count==0&&
                        x.Modifiers.Any(t=>t.IsKind(SyntaxKind.StaticKeyword))&&(asyncProfile?Mods(x.Modifiers,SyntaxKind.PublicKeyword,SyntaxKind.InternalKeyword,SyntaxKind.PrivateKeyword,SyntaxKind.StaticKeyword,SyntaxKind.AsyncKeyword):Mods(x.Modifiers,SyntaxKind.PublicKeyword,SyntaxKind.InternalKeyword,SyntaxKind.PrivateKeyword,SyntaxKind.StaticKeyword))&&
                        (TypeSyntax(x.ReturnType,allowVoid:true)||asyncProfile&&AsyncTypeSyntax(x.ReturnType))&&((x.Body!=null) != (x.ExpressionBody!=null)));break;
                case ParameterSyntax x:
                    Require(x.Type!=null&&TypeSyntax(x.Type)&&x.Modifiers.Count==0&&x.AttributeLists.Count==0&&x.Default==null);break;
                case LocalDeclarationStatementSyntax x:
                    Require(x.Modifiers.Count==0&&x.AttributeLists.Count==0&&x.UsingKeyword.RawKind==0&&x.AwaitKeyword.RawKind==0);break;
                case VariableDeclarationSyntax x:
                    Require(x.Parent is LocalDeclarationStatementSyntax&&(TypeSyntax(x.Type,allowVar:true)||asyncProfile&&AsyncTypeSyntax(x.Type))&&x.Variables.All(v=>v.Initializer!=null));break;
                case InvocationExpressionSyntax x:
                    Require(x.Expression is IdentifierNameSyntax or MemberAccessExpressionSyntax);break;
                case ArgumentSyntax x:
                    Require(x.NameColon==null&&x.RefKindKeyword.RawKind==0);break;
                case BinaryExpressionSyntax x: Require(IsOperator(x));break;
                case PrefixUnaryExpressionSyntax x:
                    Require(x.Kind() is SyntaxKind.UnaryMinusExpression or SyntaxKind.LogicalNotExpression);break;
                case LiteralExpressionSyntax x:
                    Require(x.Kind() is SyntaxKind.NumericLiteralExpression or SyntaxKind.TrueLiteralExpression or SyntaxKind.FalseLiteralExpression);break;
                case ExpressionStatementSyntax x: Require(x.Expression is InvocationExpressionSyntax||asyncProfile&&x.Expression is AwaitExpressionSyntax);break;
                case UsingDirectiveSyntax x: Require(asyncProfile&&AsyncUsing(x));break;
                case GenericNameSyntax x: Require(asyncProfile&&AsyncTypeSyntax(x));break;
                case TypeArgumentListSyntax: Require(asyncProfile);break;
                case AwaitExpressionSyntax: Require(asyncProfile);break;
                case ParameterListSyntax or PredefinedTypeSyntax or BlockSyntax or VariableDeclaratorSyntax
                    or EqualsValueClauseSyntax or ReturnStatementSyntax or IfStatementSyntax or ElseClauseSyntax
                    or IdentifierNameSyntax or QualifiedNameSyntax or ArgumentListSyntax or MemberAccessExpressionSyntax
                    or ParenthesizedExpressionSyntax or ArrowExpressionClauseSyntax: break;
                default: throw new Unsupported();
            }
        }
    }
    static object Observe(SourceFile[] files, string reference)
    {
        Require(files.Length>=1&&files.Length<=8);
        var trees=files.Select(f=>CSharpSyntaxTree.ParseText(f.source,
            new CSharpParseOptions(LanguageVersion.CSharp12,DocumentationMode.None,SourceCodeKind.Regular),f.path)).ToArray();
        foreach(var t in trees) Validate(t.GetRoot());
        var compilation=CSharpCompilation.Create("TestLabClosedSemantics",trees,
            new[]{MetadataReference.CreateFromFile(reference)},new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary,
                allowUnsafe:false,concurrentBuild:false,checkOverflow:true,deterministic:true));
        var errors=compilation.GetDiagnostics().Where(d=>d.Severity==DiagnosticSeverity.Error).ToArray();
        if(errors.Length>0)
        {
            Require(errors.Length<=64&&errors.All(d=>d.Location.IsInSource&&d.Location.SourceTree!=null));
            return new {status="COMPILER_REJECTED",diagnostics=errors.Select(d=>new Error(d.Id,new Location(d.Location.SourceTree!.FilePath,
                d.Location.SourceSpan.Start,d.Location.SourceSpan.End))).OrderBy(d=>d.range.path,StringComparer.Ordinal).ThenBy(d=>d.range.startByte).ToArray()};
        }
        var declarations=new Dictionary<ISymbol,Decl>(SymbolEqualityComparer.Default);
        void Add(ISymbol? symbol,string kind,string name,string type,Location range,string[]? parameters=null)
        {
            Require(symbol!=null&&declarations.Count<512);
            declarations.Add(symbol!,new Decl(Id(range),kind,name,type,range,parameters));
        }
        foreach(var tree in trees)
        {
            var model=compilation.GetSemanticModel(tree);
            foreach(var node in tree.GetRoot().DescendantNodes())
            {
                switch(node)
                {
                    case ClassDeclarationSyntax n:
                        Add(model.GetDeclaredSymbol(n),"CLASS",n.Identifier.ValueText,"submitted-class",Range(n.Identifier));break;
                    case MethodDeclarationSyntax n:
                        var m=model.GetDeclaredSymbol(n);Require(m!=null&&m.IsStatic);
                        Add(m,"METHOD",n.Identifier.ValueText,Scalar(m!.ReturnType,allowVoid:true),Range(n.Identifier),m.Parameters.Select(p=>Scalar(p.Type)).ToArray());break;
                    case ParameterSyntax n:
                        var p=model.GetDeclaredSymbol(n);Require(p!=null);
                        Add(p,"PARAMETER",n.Identifier.ValueText,Scalar(p!.Type),Range(n.Identifier));break;
                    case VariableDeclaratorSyntax n:
                        var l=model.GetDeclaredSymbol(n) as ILocalSymbol;Require(l!=null);
                        Add(l,"LOCAL",n.Identifier.ValueText,Scalar(l!.Type),Range(n.Identifier));break;
                }
            }
        }
        Require(declarations.Count>0);
        Decl Lookup(ISymbol? symbol) { if(symbol==null||!declarations.TryGetValue(symbol,out var decl))throw new Unsupported();return decl; }
        var refs=new List<Ref>();var calls=new List<Call>();
        foreach(var tree in trees)
        {
            var model=compilation.GetSemanticModel(tree);
            foreach(var n in tree.GetRoot().DescendantNodes())
            {
                if(n is InvocationExpressionSyntax invocation)
                {
                    var target=model.GetSymbolInfo(invocation).Symbol as IMethodSymbol;
                    Require(target!=null&&target.IsStatic&&target.MethodKind==MethodKind.Ordinary);
                    var targetDecl=Lookup(target);
                    var enclosing=invocation.Ancestors().OfType<MethodDeclarationSyntax>().FirstOrDefault();
                    Require(enclosing!=null&&target!.Parameters.Length==invocation.ArgumentList.Arguments.Count);
                    var caller=Lookup(model.GetDeclaredSymbol(enclosing!));
                    var arguments=invocation.ArgumentList.Arguments.Select((arg,i)=>{
                        var type=model.GetTypeInfo(arg.Expression);
                        return new Arg(Scalar(type.Type),Scalar(type.ConvertedType),Scalar(target!.Parameters[i].Type),Range(arg.Expression));
                    }).ToArray();
                    calls.Add(new Call(caller.id,targetDecl.id,Scalar(target!.ReturnType,allowVoid:true),Range(invocation),arguments));
                }
                else if(n is MemberAccessExpressionSyntax member)
                {
                    var symbol=model.GetSymbolInfo(member).Symbol;
                    // A qualified method or class must originate in the
                    // submitted set. Do not silently accept framework fields,
                    // properties, or other untracked external references.
                    if(symbol is IMethodSymbol or INamedTypeSymbol) Lookup(symbol);
                    else if(symbol is not INamespaceSymbol) throw new Unsupported();
                }
                else if(n is IdentifierNameSyntax name)
                {
                    var symbol=model.GetSymbolInfo(name).Symbol;
                    // Type annotations and namespace qualifiers are not variable references.
                    // Every actual parameter/local reference must map to an enrolled declaration.
                    if(symbol is IParameterSymbol or ILocalSymbol)
                    {
                        var declaration=Lookup(symbol);
                        refs.Add(new Ref(declaration.id,Scalar(model.GetTypeInfo(name).Type),Range(name)));
                    }
                }
            }
        }
        Require(refs.Count<=1024&&calls.Count<=256);
        var byId=declarations.Values.ToDictionary(d=>d.id);
        var dependencies=calls.Select(c=>new{from=c.range.path,to=byId[c.targetId].range.path})
            .Where(e=>e.from!=e.to).Distinct().OrderBy(e=>e.from,StringComparer.Ordinal).ThenBy(e=>e.to,StringComparer.Ordinal).ToArray();
        return new {status="SEMANTICS_OBSERVED",declarations=declarations.Values.OrderBy(d=>d.range.path,StringComparer.Ordinal).ThenBy(d=>d.range.startByte).ToArray(),
            references=refs.OrderBy(r=>r.range.path,StringComparer.Ordinal).ThenBy(r=>r.range.startByte).ToArray(),
            calls=calls.OrderBy(c=>c.range.path,StringComparer.Ordinal).ThenBy(c=>c.range.startByte).ToArray(),dependencies};
    }
    record AsyncCall(string callee,string taskType,string disposition,Location range,Location targetRange,Location? consumerRange);
    record AsyncFinding(string code,Location range);
    static SyntaxNode Unwrap(SyntaxNode n)
    {
        while(n.Parent is ParenthesizedExpressionSyntax p&&p.Expression==n)n=p;
        return n;
    }
    static string Consumption(SyntaxNode original)
    {
        var n=Unwrap(original);
        return n.Parent switch {
            AwaitExpressionSyntax a when a.Expression==n => "AWAITED",
            ReturnStatementSyntax r when r.Expression==n => "FORWARDED",
            ExpressionStatementSyntax => "FLOATING",
            EqualsValueClauseSyntax {Parent:VariableDeclaratorSyntax} => "STORED_UNRESOLVED",
            _=>"UNRESOLVED_CONSUMPTION"
        };
    }
    static object ObserveAsync(SourceFile[] files,string reference)
    {
        Require(files.Length>=1&&files.Length<=8);
        var trees=files.Select(f=>CSharpSyntaxTree.ParseText(f.source,
            new CSharpParseOptions(LanguageVersion.CSharp12,DocumentationMode.None,SourceCodeKind.Regular),f.path)).ToArray();
        foreach(var t in trees)Validate(t.GetRoot(),true);
        var compilation=CSharpCompilation.Create("TestLabClosedAsync",trees,
            new[]{MetadataReference.CreateFromFile(reference)},new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary,
                allowUnsafe:false,concurrentBuild:false,checkOverflow:true,deterministic:true));
        var diagnostics=compilation.GetDiagnostics();
        var errors=diagnostics.Where(d=>d.Severity==DiagnosticSeverity.Error).ToArray();
        if(errors.Length>0)
        {
            Require(errors.Length<=64&&errors.All(d=>d.Location.IsInSource&&d.Location.SourceTree!=null));
            return new {status="COMPILER_REJECTED",diagnostics=errors.Select(d=>new Error(d.Id,new Location(d.Location.SourceTree!.FilePath,
                d.Location.SourceSpan.Start,d.Location.SourceSpan.End))).OrderBy(d=>d.range.path,StringComparer.Ordinal).ThenBy(d=>d.range.startByte).ToArray()};
        }
        var task=compilation.GetTypeByMetadataName("System.Threading.Tasks.Task");
        var generic=compilation.GetTypeByMetadataName("System.Threading.Tasks.Task`1");
        Require(task!=null&&generic!=null&&task.DeclaringSyntaxReferences.Length==0&&generic.DeclaringSyntaxReferences.Length==0);
        bool IsTask(ITypeSymbol? type)=>type is INamedTypeSymbol named&&
            (SymbolEqualityComparer.Default.Equals(named,task)||SymbolEqualityComparer.Default.Equals(named.OriginalDefinition,generic));
        var calls=new List<AsyncCall>();var findings=new List<AsyncFinding>();var incomplete=false;
        foreach(var tree in trees)
        {
            var model=compilation.GetSemanticModel(tree);
            var nodes=tree.GetRoot().DescendantNodes().ToArray();
            var knownAwait=new HashSet<SyntaxNode>();
            foreach(var member in nodes.OfType<MemberAccessExpressionSyntax>())
            {
                var symbol=model.GetSymbolInfo(member).Symbol;
                Require(symbol is INamespaceSymbol||symbol!=null&&symbol.DeclaringSyntaxReferences.Any(r=>trees.Contains(r.SyntaxTree)));
            }
            foreach(var invocation in nodes.OfType<InvocationExpressionSyntax>())
            {
                var target=model.GetSymbolInfo(invocation).Symbol as IMethodSymbol;
                Require(target!=null&&target.IsStatic&&target.MethodKind==MethodKind.Ordinary&&target.DeclaringSyntaxReferences.Length==1);
                var declaration=target!.DeclaringSyntaxReferences[0].GetSyntax() as MethodDeclarationSyntax;
                Require(declaration!=null&&trees.Contains(declaration.SyntaxTree));
                if(!IsTask(target.ReturnType))continue;
                Require(calls.Count<128);
                var disposition=Consumption(invocation);Location? consumerRange=null;
                if(disposition=="AWAITED")knownAwait.Add(Unwrap(invocation).Parent!);
                if(disposition=="STORED_UNRESOLVED"&&Unwrap(invocation).Parent is EqualsValueClauseSyntax {Parent:VariableDeclaratorSyntax variable})
                {
                    var sym=model.GetDeclaredSymbol(variable);
                    Require(sym is ILocalSymbol);
                    var refs=nodes.OfType<IdentifierNameSyntax>().Where(n=>SymbolEqualityComparer.Default.Equals(model.GetSymbolInfo(n).Symbol,sym)).ToArray();
                    if(refs.Length==1&&Consumption(refs[0])=="AWAITED"&&variable.Parent?.Parent is LocalDeclarationStatementSyntax declarationStmt&&
                        declarationStmt.Parent is BlockSyntax block&&Unwrap(refs[0]).Parent is AwaitExpressionSyntax awaitExpr&&
                        awaitExpr.Parent is ExpressionStatementSyntax consumer&&consumer.Parent==block&&
                        block.Statements.IndexOf(consumer)==block.Statements.IndexOf(declarationStmt)+1)
                    {
                        disposition="STORED_AND_AWAITED";consumerRange=Range(refs[0]);knownAwait.Add(awaitExpr);
                    }
                }
                var range=Range(invocation);
                if(disposition=="FLOATING")findings.Add(new AsyncFinding("FLOATING_TASK",range));
                if(disposition.Contains("UNRESOLVED"))incomplete=true;
                calls.Add(new AsyncCall(target.Name,target.ReturnType.ToDisplayString(),disposition,range,Range(declaration!.Identifier),consumerRange));
            }
            if(nodes.OfType<AwaitExpressionSyntax>().Any(a=>!knownAwait.Contains(a)))incomplete=true;
        }
        var codes=diagnostics.Where(d=>d.Severity==DiagnosticSeverity.Warning).Select(d=>d.Id).Distinct().OrderBy(d=>d,StringComparer.Ordinal).ToArray();
        Require(codes.Length<=64);
        return new {status=incomplete||calls.Count==0?"ASYNC_PARTIAL":"ASYNC_OBSERVED",
            calls=calls.OrderBy(c=>c.range.path,StringComparer.Ordinal).ThenBy(c=>c.range.startByte).ToArray(),
            findings=findings.OrderBy(c=>c.range.path,StringComparer.Ordinal).ThenBy(c=>c.range.startByte).ToArray(),diagnosticCodes=codes};
    }
    static void Main(string[] args)
    {
        try
        {
            Require(args.Length==2||args.Length==3&&args[2]=="--async");
            var files=JsonSerializer.Deserialize<SourceFile[]>(File.ReadAllText(args[0]))!;
            Console.WriteLine(JsonSerializer.Serialize(args.Length==3?ObserveAsync(files,args[1]):Observe(files,args[1])));
        }
        catch(Unsupported){Console.WriteLine("{\"status\":\"UNSUPPORTED_SOURCE\"}");}
        catch(Exception){Console.WriteLine("{\"status\":\"OBSERVATION_UNCONFIRMED\"}");}
    }
}
