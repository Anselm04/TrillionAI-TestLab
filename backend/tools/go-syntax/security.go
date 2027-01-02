package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"io"
	"runtime"
	"sort"
	"strconv"
)

type securityFinding struct {
	Rule      string `json:"rule"`
	API       string `json:"api"`
	StartByte int    `json:"startByte"`
	EndByte   int    `json:"endByte"`
}
type securityReport struct {
	SchemaVersion int               `json:"schemaVersion"`
	Status        string            `json:"status"`
	Reason        string            `json:"reason,omitempty"`
	Toolchain     string            `json:"toolchain"`
	Path          string            `json:"sourcePath"`
	Revision      string            `json:"revisionSha256"`
	Digest        string            `json:"sourceSha256"`
	Findings      []securityFinding `json:"findings"`
	Executed      bool              `json:"executed"`
}
type securityImporter map[string]*types.Package

func (s securityImporter) Import(path string) (*types.Package, error) {
	if p := s[path]; p != nil {
		return p, nil
	}
	return nil, fmt.Errorf("outside enrolled API signatures")
}
func securityAPIs() securityImporter {
	out := securityImporter{}
	str := types.Typ[types.String]
	errType := types.Universe.Lookup("error").Type()
	anyType := types.NewInterfaceType(nil, nil).Complete()
	bytesType := types.NewSlice(types.Typ[types.Byte])
	tuple := func(ts ...types.Type) *types.Tuple {
		p := make([]*types.Var, len(ts))
		for i, t := range ts {
			p[i] = types.NewVar(token.NoPos, nil, fmt.Sprintf("p%d", i), t)
		}
		return types.NewTuple(p...)
	}
	pkg := func(path, name string) *types.Package { p := types.NewPackage(path, name); out[path] = p; return p }
	obj := func(p *types.Package, name string) *types.Named {
		n := types.NewNamed(types.NewTypeName(token.NoPos, p, name, nil), types.NewStruct(nil, nil), nil)
		p.Scope().Insert(n.Obj())
		return n
	}
	fn := func(p *types.Package, name string, params, results *types.Tuple, variadic bool) {
		p.Scope().Insert(types.NewFunc(token.NoPos, p, name, types.NewSignatureType(nil, nil, nil, params, results, variadic)))
	}
	method := func(p *types.Package, recv *types.Named, name string, params, results *types.Tuple, variadic bool) {
		r := types.NewVar(token.NoPos, p, "receiver", types.NewPointer(recv))
		recv.AddMethod(types.NewFunc(token.NoPos, p, name, types.NewSignatureType(r, nil, nil, params, results, variadic)))
	}
	// Deliberately small reviewed API signatures, not host package loading.
	exec := pkg("os/exec", "exec")
	cmd := obj(exec, "Cmd")
	fn(exec, "Command", tuple(str, types.NewSlice(str)), tuple(types.NewPointer(cmd)), true)
	method(exec, cmd, "Run", tuple(), tuple(errType), false)
	os := pkg("os", "os")
	fn(os, "ReadFile", tuple(str), tuple(bytesType, errType), false)
	http := pkg("net/http", "http")
	response := obj(http, "Response")
	fn(http, "Get", tuple(str), tuple(types.NewPointer(response), errType), false)
	sql := pkg("database/sql", "sql")
	db := obj(sql, "DB")
	rows := obj(sql, "Rows")
	method(sql, db, "Query", tuple(str, types.NewSlice(anyType)), tuple(types.NewPointer(rows), errType), true)
	md5 := pkg("crypto/md5", "md5")
	fn(md5, "Sum", tuple(bytesType), tuple(types.NewArray(types.Typ[types.Byte], 16)), false)
	sha1 := pkg("crypto/sha1", "sha1")
	fn(sha1, "Sum", tuple(bytesType), tuple(types.NewArray(types.Typ[types.Byte], 20)), false)
	for _, p := range out {
		p.MarkComplete()
	}
	return out
}
func securityAPI(f *types.Func) string {
	if f == nil || f.Pkg() == nil {
		return ""
	}
	api := f.Pkg().Path() + "." + f.Name()
	switch api {
	case "os/exec.Command", "os.ReadFile", "net/http.Get", "crypto/md5.Sum", "crypto/sha1.Sum":
		return api
	case "database/sql.Query":
		sig, ok := f.Type().(*types.Signature)
		if !ok || sig.Recv() == nil {
			return ""
		}
		p, ok := sig.Recv().Type().(*types.Pointer)
		if !ok {
			return ""
		}
		n, ok := p.Elem().(*types.Named)
		if ok && n.Obj().Name() == "DB" && n.Obj().Pkg().Path() == "database/sql" {
			return "database/sql.DB.Query"
		}
	}
	return ""
}
func analyzeSecurity(in request) securityReport {
	r := securityReport{SchemaVersion: 1, Status: "BLOCKED", Reason: "INVALID_SECURITY_REQUEST", Toolchain: runtime.Version(), Path: in.Path, Revision: in.Revision, Digest: in.Digest, Findings: []securityFinding{}}
	if len(in.Source) > 32768 || len(in.Source) == 0 || bytes.Contains(in.Source, []byte("//go:")) || bytes.Contains(in.Source, []byte("//line")) || bytes.Contains(in.Source, []byte("/*line")) {
		return r
	}
	parsed, file, fset := parseSource(in)
	if file == nil {
		r.Status = parsed.Status
		r.Reason = parsed.Reason
		return r
	}
	apis := securityAPIs()
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil || apis[p] == nil || imp.Name != nil && (imp.Name.Name == "." || imp.Name.Name == "_") {
			r.Reason = "OUTSIDE_ENROLLED_API_SIGNATURES"
			return r
		}
	}
	// No external dependency resolution, build scripts, cgo or generated code.
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Importer: apis, GoVersion: "go1.27", Sizes: types.SizesFor("gc", "amd64")}
	if _, err := conf.Check("testlab.submitted/security", fset, []*ast.File{file}, info); err != nil {
		r.Status = "TYPE_ERRORS"
		r.Reason = "CLOSED_API_TYPECHECK_REJECTED"
		return r
	}
	direct := map[*ast.Ident]bool{}
	constString := func(e ast.Expr) (string, bool) {
		v := info.Types[e].Value
		if v == nil || v.Kind() != constant.String {
			return "", false
		}
		return constant.StringVal(v), true
	}
	add := func(rule, api string, n ast.Node) {
		if len(r.Findings) >= 128 {
			return
		}
		a, b := fset.PositionFor(n.Pos(), false).Offset, fset.PositionFor(n.End(), false).Offset
		if a < 0 || b <= a || b > len(in.Source) {
			r.Status = "BLOCKED"
			r.Reason = "SECURITY_RANGE_UNCONFIRMED"
			return
		}
		r.Findings = append(r.Findings, securityFinding{rule, api, a, b})
	}
	r.Status = "OBSERVED"
	r.Reason = ""
	ast.Inspect(file, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		s, ok := c.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		f, _ := info.Uses[s.Sel].(*types.Func)
		api := securityAPI(f)
		if api == "" {
			return true
		}
		direct[s.Sel] = true
		switch api {
		case "crypto/md5.Sum", "crypto/sha1.Sum":
			add("WEAK_DIGEST_API_REVIEW", api, c)
		case "os.ReadFile", "net/http.Get", "database/sql.DB.Query":
			if len(c.Args) > 0 {
				if _, ok := constString(c.Args[0]); !ok {
					rule := map[string]string{"os.ReadFile": "DYNAMIC_FILE_PATH_REVIEW", "net/http.Get": "DYNAMIC_OUTBOUND_URL_REVIEW", "database/sql.DB.Query": "DYNAMIC_SQL_TEXT_REVIEW"}[api]
					add(rule, api, c.Args[0])
				}
			}
		case "os/exec.Command":
			if len(c.Args) > 0 {
				command, literal := constString(c.Args[0])
				if !literal {
					add("DYNAMIC_EXECUTABLE_REVIEW", api, c.Args[0])
				}
				if literal && (command == "sh" || command == "bash" || command == "/bin/sh" || command == "/bin/bash") && len(c.Args) > 1 {
					flag, known := constString(c.Args[1])
					if !known || c.Ellipsis.IsValid() {
						add("UNRESOLVED_SHELL_ARGUMENT_REVIEW", api, c.Args[1])
					} else if flag == "-c" && len(c.Args) > 2 {
						if _, ok := constString(c.Args[2]); !ok {
							add("DYNAMIC_SHELL_COMMAND_REVIEW", api, c.Args[2])
						}
					}
				}
			}
		}
		return true
	})
	// A function value may be invoked indirectly; never turn missing direct
	// target attribution into an absence-of-risk claim.
	ast.Inspect(file, func(n ast.Node) bool {
		s, ok := n.(*ast.SelectorExpr)
		if !ok || direct[s.Sel] {
			return true
		}
		f, _ := info.Uses[s.Sel].(*types.Func)
		if api := securityAPI(f); api != "" {
			add("INDIRECT_ENROLLED_API_REVIEW", api, s)
		}
		return true
	})
	sort.Slice(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.StartByte != b.StartByte {
			return a.StartByte < b.StartByte
		}
		if a.EndByte != b.EndByte {
			return a.EndByte < b.EndByte
		}
		return a.Rule < b.Rule
	})
	if r.Status == "BLOCKED" {
		r.Findings = []securityFinding{}
	}
	if len(r.Findings) >= 128 {
		r.Status = "BLOCKED"
		r.Reason = "SECURITY_FINDING_BUDGET"
		r.Findings = []securityFinding{}
	}
	return r
}
func runSecurity(in io.Reader) securityReport {
	var req request
	dec := json.NewDecoder(io.LimitReader(in, 128*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return securityReport{SchemaVersion: 1, Status: "BLOCKED", Reason: "INVALID_SOURCE_REQUEST", Toolchain: runtime.Version(), Findings: []securityFinding{}}
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return securityReport{SchemaVersion: 1, Status: "BLOCKED", Reason: "INVALID_SOURCE_REQUEST", Toolchain: runtime.Version(), Findings: []securityFinding{}}
	}
	return analyzeSecurity(req)
}
