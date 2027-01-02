package main

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/token"
	"go/types"
	"io"
	"regexp"
	"runtime"
)

type privacySink struct {
	Function   string `json:"function"`
	Authorized *bool  `json:"authorized"`
}
type privacyPolicy struct {
	Entry     string        `json:"entryFunction"`
	Sensitive []int         `json:"sensitiveParameters"`
	Sinks     []privacySink `json:"sinks"`
}
type privacyRequest struct {
	Source request       `json:"source"`
	Policy privacyPolicy `json:"policy"`
}
type privacySpan struct {
	StartByte int `json:"startByte"`
	EndByte   int `json:"endByte"`
}
type privacyFlow struct {
	Sink             string        `json:"sink"`
	ArgumentIndex    int           `json:"argumentIndex"`
	Origin           string        `json:"origin"`
	Classification   string        `json:"classification"`
	Authorized       bool          `json:"authorization"`
	CallRange        privacySpan   `json:"callRange"`
	ArgumentRange    privacySpan   `json:"argumentRange"`
	DeclarationRange privacySpan   `json:"sinkDeclarationRange"`
	Trail            []privacySpan `json:"trail"`
}
type privacyReport struct {
	SchemaVersion int           `json:"schemaVersion"`
	Status        string        `json:"status"`
	Reason        string        `json:"reason,omitempty"`
	Toolchain     string        `json:"toolchain"`
	Path          string        `json:"sourcePath"`
	Revision      string        `json:"revisionSha256"`
	Digest        string        `json:"sourceSha256"`
	Flows         []privacyFlow `json:"flows"`
	Executed      bool          `json:"executed"`
}
type privacyValue struct {
	sensitive bool
	trail     []privacySpan
}

var privacyName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func runPrivacy(reader io.Reader) privacyReport {
	var in privacyRequest
	d := json.NewDecoder(io.LimitReader(reader, 65537))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil || d.Decode(new(interface{})) != io.EOF {
		return privacyReport{SchemaVersion: 1, Status: "BLOCKED", Reason: "INVALID_FLOW_REQUEST", Toolchain: runtime.Version(), Flows: []privacyFlow{}}
	}
	return analyzePrivacy(in)
}
func analyzePrivacy(in privacyRequest) (r privacyReport) {
	q, p := in.Source, in.Policy
	r = privacyReport{SchemaVersion: 1, Status: "BLOCKED", Reason: "INVALID_FLOW_REQUEST", Toolchain: runtime.Version(), Path: q.Path, Revision: q.Revision, Digest: q.Digest, Flows: []privacyFlow{}}
	defer func() {
		if recover() != nil {
			r.Status = "BLOCKED"
			r.Reason = "OUTSIDE_CLOSED_FLOW"
			r.Flows = []privacyFlow{}
		}
	}()
	if len(q.Source) == 0 || len(q.Source) > 32768 || bytes.Contains(q.Source, []byte("//go:")) || bytes.Contains(q.Source, []byte("//line")) || bytes.Contains(q.Source, []byte("/*line")) ||
		!privacyName.MatchString(p.Entry) || len(p.Sensitive) < 1 || len(p.Sensitive) > 16 || len(p.Sinks) < 1 || len(p.Sinks) > 16 {
		return
	}
	parsed, file, fset := parseSource(q)
	if file == nil {
		r.Reason = parsed.Reason
		return
	}
	if len(file.Imports) != 0 || len(file.Decls) > 32 {
		r.Reason = "OUTSIDE_CLOSED_FLOW"
		return
	}
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}, Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{GoVersion: "go1.27", Sizes: types.SizesFor("gc", "amd64")}
	if _, err := conf.Check("testlab.submitted/privacy", fset, []*ast.File{file}, info); err != nil {
		r.Status = "TYPE_ERRORS"
		r.Reason = "CLOSED_FLOW_TYPECHECK_REJECTED"
		return
	}
	functions := map[types.Object]*ast.FuncDecl{}
	names := map[string]types.Object{}
	params := map[types.Object][]types.Object{}
	paramNodes := map[types.Object]*ast.Ident{}
	for _, decl := range file.Decls {
		f, ok := decl.(*ast.FuncDecl)
		if !ok || f.Recv != nil || f.Type.TypeParams != nil || f.Body == nil || !privacyName.MatchString(f.Name.Name) {
			panic("function")
		}
		obj, ok := info.Defs[f.Name].(*types.Func)
		if !ok {
			panic("function identity")
		}
		sig := obj.Type().(*types.Signature)
		if sig.Variadic() || sig.Params().Len() > 16 || sig.Results().Len() > 1 || sig.Results().Len() == 1 && !types.Identical(sig.Results().At(0).Type(), types.Typ[types.String]) {
			panic("signature")
		}
		v := []types.Object{}
		for _, field := range f.Type.Params.List {
			if len(field.Names) == 0 {
				panic("unnamed")
			}
			for _, name := range field.Names {
				a := info.Defs[name]
				if a == nil || name.Name == "_" || !types.Identical(a.Type(), types.Typ[types.String]) {
					panic("parameter")
				}
				v = append(v, a)
				paramNodes[a] = name
			}
		}
		if len(v) != sig.Params().Len() {
			panic("parameter count")
		}
		functions[obj] = f
		names[f.Name.Name] = obj
		params[obj] = v
	}
	entry := names[p.Entry]
	if entry == nil {
		panic("entry")
	}
	sensitive := map[int]bool{}
	for _, i := range p.Sensitive {
		if i < 0 || i >= len(params[entry]) || sensitive[i] {
			panic("policy")
		}
		sensitive[i] = true
	}
	sinks := map[types.Object]bool{}
	for _, sink := range p.Sinks {
		obj := names[sink.Function]
		if obj == nil || obj == entry || sink.Authorized == nil || len(params[obj]) == 0 {
			panic("sink")
		}
		if _, ok := sinks[obj]; ok {
			panic("duplicate sink")
		}
		sinks[obj] = *sink.Authorized
	}
	span := func(n ast.Node) privacySpan {
		a, b := fset.PositionFor(n.Pos(), false).Offset, fset.PositionFor(n.End(), false).Offset
		if a < 0 || b <= a || b > len(q.Source) {
			panic("range")
		}
		return privacySpan{a, b}
	}
	appendSpan := func(v privacyValue, n ast.Node) privacyValue {
		trail := append(append([]privacySpan{}, v.trail...), span(n))
		if len(trail) > 32 {
			trail = trail[len(trail)-32:]
		}
		return privacyValue{v.sensitive, trail}
	}
	flows := []privacyFlow{}
	steps := 0
	active := map[types.Object]bool{}
	var run func(types.Object, []privacyValue) privacyValue
	run = func(obj types.Object, args []privacyValue) privacyValue {
		if active[obj] || len(active) >= 8 || len(args) != len(params[obj]) {
			panic("recursive")
		}
		active[obj] = true
		defer delete(active, obj)
		f := functions[obj]
		vals := map[types.Object]privacyValue{}
		for i, param := range params[obj] {
			vals[param] = appendSpan(args[i], paramNodes[param])
		}
		var expr func(ast.Expr) privacyValue
		expr = func(e ast.Expr) privacyValue {
			steps++
			if steps > 8192 {
				panic("budget")
			}
			switch n := e.(type) {
			case *ast.ParenExpr:
				return expr(n.X)
			case *ast.BasicLit:
				if n.Kind != token.STRING {
					panic("literal")
				}
				return privacyValue{false, []privacySpan{span(n)}}
			case *ast.Ident:
				v, ok := vals[info.Uses[n]]
				if !ok {
					panic("unbound")
				}
				return appendSpan(v, n)
			case *ast.BinaryExpr:
				if n.Op != token.ADD || !types.Identical(info.Types[n].Type, types.Typ[types.String]) {
					panic("operator")
				}
				a, b := expr(n.X), expr(n.Y)
				return appendSpan(privacyValue{a.sensitive || b.sensitive, append(append([]privacySpan{}, a.trail...), b.trail...)}, n)
			case *ast.CallExpr:
				name, ok := n.Fun.(*ast.Ident)
				if !ok || n.Ellipsis.IsValid() {
					panic("indirect")
				}
				target := info.Uses[name]
				f, ok := functions[target]
				if !ok {
					panic("external")
				}
				passed := []privacyValue{}
				for _, arg := range n.Args {
					passed = append(passed, expr(arg))
				}
				if authorized, ok := sinks[target]; ok {
					if len(passed) != len(params[target]) || len(flows)+len(passed) > 128 {
						panic("sink budget")
					}
					for i, v := range passed {
						origin, classification := "PUBLIC", "PUBLIC"
						if v.sensitive {
							origin = "SENSITIVE"
							classification = "LEAK"
							if authorized {
								classification = "AUTHORIZED"
							}
						}
						flows = append(flows, privacyFlow{f.Name.Name, i, origin, classification, authorized, span(n), span(n.Args[i]), span(f.Name), v.trail})
					}
					// A declared sink can observe values; never infer its return provenance.
					if target.Type().(*types.Signature).Results().Len() != 0 {
						panic("sink return unsupported")
					}
					return privacyValue{}
				}
				return appendSpan(run(target, passed), n)
			default:
				panic("expression")
			}
		}
		for _, stmt := range f.Body.List {
			switch n := stmt.(type) {
			case *ast.AssignStmt:
				if n.Tok != token.DEFINE || len(n.Lhs) != 1 || len(n.Rhs) != 1 {
					panic("mutation")
				}
				name, ok := n.Lhs[0].(*ast.Ident)
				if !ok || name.Name == "_" {
					panic("binding")
				}
				local := info.Defs[name]
				if local == nil || !types.Identical(local.Type(), types.Typ[types.String]) {
					panic("binding identity")
				}
				vals[local] = appendSpan(expr(n.Rhs[0]), name)
			case *ast.ExprStmt:
				if _, ok := n.X.(*ast.CallExpr); !ok {
					panic("expression statement")
				}
				expr(n.X)
			case *ast.ReturnStmt:
				if len(n.Results) == 0 {
					return privacyValue{}
				}
				if len(n.Results) != 1 {
					panic("return")
				}
				return expr(n.Results[0])
			default:
				panic("control flow")
			}
		}
		return privacyValue{}
	}
	args := []privacyValue{}
	for i := range params[entry] {
		args = append(args, privacyValue{sensitive[i], []privacySpan{}})
	}
	run(entry, args)
	if len(flows) == 0 {
		r.Reason = "NO_DECLARED_SINK_OBSERVED"
		return
	}
	r.Status = "SCOPED_FLOW_RECORDED"
	r.Reason = ""
	r.Flows = flows
	for _, f := range flows {
		if f.Classification == "LEAK" {
			r.Status = "LEAK_OBSERVED"
			break
		}
	}
	return
}
