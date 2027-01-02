// Trusted helper for one exact repository-owned Go generation fixture.
// It parses and type-checks generated source, never executes that source.
package main

import (
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "go/ast"
 "go/parser"
 "go/token"
 "go/types"
 "os"
)
const source="package fixture\nfunc transform(x int64) int64 { return (x + 2) * 3 }\n"
func digest(b []byte) string { h:=sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func require(ok bool){if !ok{panic("fixed generated origin not confirmed")}}
type span struct{Start int `json:"startByte"`;End int `json:"endByte"`}
func bounds(set *token.FileSet,n ast.Node)span{return span{set.Position(n.Pos()).Offset,set.Position(n.End()).Offset}}
func main(){
 require(len(os.Args)==3)
 original,e:=os.ReadFile(os.Args[1]);require(e==nil&&string(original)==source)
 set:=token.NewFileSet();file,e:=parser.ParseFile(set,"fixture.go",original,0);require(e==nil&&len(file.Decls)==1)
 f,ok:=file.Decls[0].(*ast.FuncDecl);require(ok&&f.Name.Name=="transform"&&len(f.Body.List)==1)
 ret,ok:=f.Body.List[0].(*ast.ReturnStmt);require(ok&&len(ret.Results)==1)
 product,ok:=ret.Results[0].(*ast.BinaryExpr);require(ok&&product.Op==token.MUL)
 parent,ok:=product.X.(*ast.ParenExpr);require(ok)
 add,ok:=parent.X.(*ast.BinaryExpr);require(ok&&add.Op==token.ADD)
 target,ok:=add.Y.(*ast.BasicLit);require(ok&&target.Kind==token.INT&&target.Value=="2")
 origin:=bounds(set,target);require(origin.End-origin.Start==1&&string(original[origin.Start:origin.End])=="2")
 replacement:=[]byte("generatedOffset()")
 emitted:=append([]byte{},original[:origin.Start]...);emitted=append(emitted,replacement...);emitted=append(emitted,original[origin.End:]...);helperStart:=len(emitted);emitted=append(emitted,[]byte("func generatedOffset() int64 { return 2 }\n")...)
 generatedSet:=token.NewFileSet();generated,e:=parser.ParseFile(generatedSet,"generated.go",emitted,0);require(e==nil&&len(generated.Decls)==2)
 helper,ok:=generated.Decls[1].(*ast.FuncDecl);require(ok&&helper.Name.Name=="generatedOffset"&&bounds(generatedSet,helper).Start==helperStart)
 info:=types.Info{Defs:map[*ast.Ident]types.Object{},Uses:map[*ast.Ident]types.Object{},Types:map[ast.Expr]types.TypeAndValue{}}
 config:=types.Config{};_,e=config.Check("fixture",generatedSet,[]*ast.File{generated},&info);require(e==nil)
 var call *ast.CallExpr
 ast.Inspect(generated.Decls[0],func(n ast.Node)bool{if c,ok:=n.(*ast.CallExpr);ok{require(call==nil);call=c};return true})
 require(call!=nil&&len(call.Args)==0)
 name,ok:=call.Fun.(*ast.Ident);require(ok&&name.Name=="generatedOffset"&&info.Uses[name]==info.Defs[helper.Name])
 require(info.Types[call].Type.String()=="int64")
 generatedCall:=bounds(generatedSet,call);require(generatedCall.Start==origin.Start&&bytes.Equal(emitted[generatedCall.Start:generatedCall.End],replacement))
 generatedHelper:=bounds(generatedSet,helper)
 mutation:=span{origin.Start+1,origin.End+1}
 require(mutation.End<=len(original)&&!bytes.Equal(original[mutation.Start:mutation.End],original[origin.Start:origin.End]))
 require(os.WriteFile(os.Args[2],emitted,0600)==nil)
 output:=map[string]any{"originalSpan":origin,"generatedCallSpan":generatedCall,"generatedHelperSpan":generatedHelper,"mutationSpan":mutation,"generatedSha256":digest(emitted),"nativeType":"int64","helperBinding":"generatedOffset"}
 require(json.NewEncoder(os.Stdout).Encode(output)==nil)
}
