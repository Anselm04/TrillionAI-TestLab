// Trusted TestLab FCS client. The submitted files are only parsed/checked.
open System
open System.IO
open System.Text.Json
open FSharp.Compiler.CodeAnalysis
open FSharp.Compiler.Symbols
open FSharp.Compiler.Diagnostics
open FSharp.Compiler.Text
exception Unsupported
let require ok = if not ok then raise Unsupported
let main () =
    let config=JsonSerializer.Deserialize<string array>(File.ReadAllText("request.json"))
    require (config.Length >= 3 && config.Length <= 10)
    let refs=Directory.GetFiles(config[0],"*.dll") |> Array.sort |> Array.map(fun p->"-r:"+p)
    let core="-r:"+config[1]
    let files=config |> Array.skip 2
    let inventory=files |> Array.map(fun p->Path.GetFullPath(p),p) |> Map.ofArray
    let allowedModules=files |> Array.map Path.GetFileNameWithoutExtension |> Set.ofArray |> Set.add "Fixture"
    let args=Array.concat [[|"--target:library";"--noframework";"--simpleresolution";core|];refs;files |> Array.map Path.GetFullPath]
    let checker=FSharpChecker.Create(keepAssemblyContents=true)
    let options=checker.GetProjectOptionsFromCommandLineArgs(Path.GetFullPath("Probe.fsproj"),args)
    let result=checker.ParseAndCheckProject(options)|>Async.RunSynchronously
    let loc (r:range) =
        let p=Path.GetFullPath(r.FileName)
        match Map.tryFind p inventory with
        | Some name when r.StartLine>=1 && r.EndLine>=r.StartLine && r.StartColumn>=0 && r.EndColumn>=0 ->
            Some(sprintf "%s\t%d\t%d\t%d\t%d" name r.StartLine r.StartColumn r.EndLine r.EndColumn)
        | _ -> None
    let errors=result.Diagnostics |> Array.filter(fun d->d.Severity=FSharpDiagnosticSeverity.Error)
    if errors.Length>0 then
        require(errors.Length<=64)
        let rows=errors |> Array.map(fun d->
            let place=loc d.Range
            require place.IsSome
            "ERROR\t"+place.Value+"\t"+d.ErrorNumberText)
        printfn "REJECTED"
        rows |> Array.iter(printfn "%s")
    else
        let uses=result.GetAllUsesOfAllSymbols()
        require (uses.Length<=2048)
        let scalarTypes=Set.ofList ["int";"int64";"bool";"unit"]
        let normalized (m:FSharpMemberOrFunctionOrValue) =
            let t=m.FullType.Format(FSharpDisplayContext.Empty).Replace("Microsoft.FSharp.Core.","")
            let parts=t.Split(" -> ",StringSplitOptions.None)
            require(parts.Length<=8 && parts |> Array.forall scalarTypes.Contains)
            t
        let operators=Set.ofList ["(+)";"(-)";"(*)";"(/)";"(%)";"(=)";"(<>)";"(<)";"(>)";"(<=)";"(>=)";"not"]
        let declarations=System.Collections.Generic.Dictionary<string,string*string*string>()
        let rows=System.Collections.Generic.List<string>()
        for u in uses do
            match u.Symbol with
            | :? FSharpMemberOrFunctionOrValue as m when u.IsFromDefinition ->
                require(not m.IsCompilerGenerated && not m.IsMember)
                let place=loc m.DeclarationLocation
                let usePlace=loc u.Range
                require(place.IsSome && usePlace=place && m.DisplayName.Length<=128 && System.Text.RegularExpressions.Regex.IsMatch(m.DisplayName,"^[A-Za-z_][A-Za-z0-9_]*$"))
                let kind=if m.IsModuleValueOrMember && m.IsFunction then "FUNCTION" else "VALUE"
                let typ=normalized m
                require(not(declarations.ContainsKey(place.Value)) && declarations.Count<512)
                declarations.Add(place.Value,(kind,m.DisplayName,typ))
                rows.Add("DECL\t"+place.Value+"\t"+kind+"\t"+m.DisplayName+"\t"+typ)
            | _ -> ()
        require(declarations.Count>0)
        for u in uses do
            match u.Symbol with
            | :? FSharpMemberOrFunctionOrValue as m when not u.IsFromDefinition ->
                let place=loc m.DeclarationLocation
                if place.IsSome && declarations.ContainsKey(place.Value) then
                    let usePlace=loc u.Range
                    require usePlace.IsSome
                    let kind,name,typ=declarations[place.Value]
                    require(normalized m=typ)
                    rows.Add("REF\t"+usePlace.Value+"\t"+place.Value+"\t"+(if kind="FUNCTION" then "FUNCTION_REFERENCE" else "VALUE_REFERENCE")+"\t"+name+"\t"+typ)
                else require(m.Assembly.SimpleName="FSharp.Core" && operators.Contains(m.DisplayName))
            | :? FSharpEntity as entity ->
                if entity.Assembly.SimpleName="FSharp.Core" then require(scalarTypes.Contains(entity.DisplayName))
                else require(allowedModules.Contains(entity.DisplayName) && (entity.IsFSharpModule || entity.IsNamespace))
            | :? FSharpMemberOrFunctionOrValue -> ()
            | _ -> raise Unsupported
        require(rows.Count<=1024)
        printfn "SEMANTICS"
        rows |> Seq.iter(printfn "%s")
try main() with
| Unsupported -> printfn "UNSUPPORTED"
| _ -> printfn "UNCONFIRMED"
