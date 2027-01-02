package main

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"io"
	"regexp"
	"strconv"
	"strings"
)

var intervalId = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
var intervalPath = regexp.MustCompile(`^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.go$`)
var intervalLiteral = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})$`)

const intervalSafe = 9007199254740991

type integerIntervalSpan struct {
	Path  string `json:"path"`
	Start int    `json:"startByte"`
	End   int    `json:"endByte"`
}
type integerIntervalRange struct {
	Line int                 `json:"generatedLine"`
	Span integerIntervalSpan `json:"sourceStatementRange"`
}
type integerIntervalResult struct {
	Status     string                 `json:"status"`
	Reason     string                 `json:"reason,omitempty"`
	Toolchain  string                 `json:"toolchain"`
	Source     string                 `json:"sourceSha256"`
	Revision   string                 `json:"revisionSha256"`
	Normalized string                 `json:"normalized,omitempty"`
	Parameters map[string]string      `json:"parameterMap,omitempty"`
	Symbols    map[string]string      `json:"symbolMap,omitempty"`
	Ranges     []integerIntervalRange `json:"ranges,omitempty"`
	Executed   bool                   `json:"executed"`
}

func runIntegerInterval(reader io.Reader) integerIntervalResult {
	input, prior := readSourceRequest(reader)
	fail := func(reason string) integerIntervalResult {
		return integerIntervalResult{Status: "BLOCKED", Reason: reason, Toolchain: toolchain, Source: input.Digest, Revision: input.Revision}
	}
	if prior.Status != "" {
		return fail(prior.Reason)
	}
	if len(input.Source) == 0 || len(input.Source) > 32768 || !intervalPath.MatchString(input.Path) || strings.Contains(string(input.Source), "\r") {
		return fail("INVALID_INTERVAL_SOURCE")
	}
	parsed, file, fset := parseSource(input)
	if parsed.Status != "PARSED" {
		return fail(parsed.Reason)
	}
	if len(file.Decls) != 1 || len(file.Imports) != 0 {
		return fail("OUTSIDE_CLOSED_SOURCE")
	}
	visited := 0
	ast.Inspect(file, func(n ast.Node) bool {
		if n != nil {
			visited++
		}
		return visited <= 2048
	})
	if visited > 2048 {
		return fail("AST_BUDGET")
	}
	fn, ok := file.Decls[0].(*ast.FuncDecl)
	if !ok || fn.Recv != nil || fn.Body == nil || fn.Type.TypeParams != nil || !intervalId.MatchString(fn.Name.Name) {
		return fail("UNSUPPORTED_ENTRY_PROFILE")
	}
	type64 := func(e ast.Expr) bool { i, ok := e.(*ast.Ident); return ok && i.Name == "int64" }
	if fn.Type.Results == nil || len(fn.Type.Results.List) != 1 || len(fn.Type.Results.List[0].Names) != 0 || !type64(fn.Type.Results.List[0].Type) {
		return fail("UNSUPPORTED_ENTRY_PROFILE")
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	cfg := types.Config{GoVersion: "go1.27", Sizes: types.SizesFor("gc", "amd64")}
	if _, err := cfg.Check("testlab.local/interval", fset, []*ast.File{file}, info); err != nil {
		return fail("GO_TYPE_CHECK_REJECTED")
	}
	symbols, parameters := map[string]string{}, map[string]string{}
	objects := map[types.Object]string{}
	bind := func(i *ast.Ident) (string, error) {
		if i == nil || i.Name == "_" || !intervalId.MatchString(i.Name) || symbols[i.Name] != "" || len(symbols) >= 128 {
			return "", fmt.Errorf("UNSUPPORTED_SYMBOL")
		}
		obj := info.Defs[i]
		if obj == nil || !types.Identical(obj.Type(), types.Typ[types.Int64]) {
			return "", fmt.Errorf("UNSUPPORTED_INT64_TYPE")
		}
		generated := "v" + strconv.Itoa(len(symbols))
		symbols[i.Name] = generated
		objects[obj] = generated
		return generated, nil
	}
	args := []string{}
	if fn.Type.Params == nil {
		return fail("UNSUPPORTED_ENTRY_PROFILE")
	}
	for _, p := range fn.Type.Params.List {
		if !type64(p.Type) || len(p.Names) == 0 {
			return fail("UNSUPPORTED_ENTRY_PROFILE")
		}
		for _, name := range p.Names {
			g, err := bind(name)
			if err != nil {
				return fail(err.Error())
			}
			args = append(args, g)
			parameters[name.Name] = g
		}
	}
	if len(args) < 1 || len(args) > 16 {
		return fail("UNSUPPORTED_ENTRY_PROFILE")
	}
	out := []string{"function probe(" + strings.Join(args, ",") + ") {"}
	ranges := []integerIntervalRange{}
	emit := func(s string, node ast.Node) error {
		if len(out) >= 512 {
			return fmt.Errorf("NORMALIZATION_BUDGET")
		}
		if node != nil {
			a, b := fset.PositionFor(node.Pos(), false).Offset, fset.PositionFor(node.End(), false).Offset
			if a < 0 || a >= b || b > len(input.Source) {
				return fmt.Errorf("SOURCE_RANGE_UNCONFIRMED")
			}
			ranges = append(ranges, integerIntervalRange{len(out), integerIntervalSpan{input.Path, a, b}})
		}
		out = append(out, s)
		return nil
	}
	nameOf := func(e ast.Expr) (string, bool) {
		i, ok := e.(*ast.Ident)
		if !ok {
			return "", false
		}
		g, ok := objects[info.Uses[i]]
		return g, ok
	}
	var literal func(ast.Expr) (int64, bool)
	literal = func(e ast.Expr) (int64, bool) {
		if p, ok := e.(*ast.ParenExpr); ok {
			return literal(p.X)
		}
		if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.SUB {
			v, ok := literal(u.X)
			return -v, ok
		}
		l, ok := e.(*ast.BasicLit)
		if !ok || l.Kind != token.INT || !intervalLiteral.MatchString(l.Value) {
			return 0, false
		}
		c := info.Types[e].Value
		if c == nil {
			return 0, false
		}
		v, ok := constant.Int64Val(c)
		return v, ok && v >= 0 && v <= intervalSafe
	}
	var expr func(ast.Expr, int) (string, error)
	expr = func(e ast.Expr, depth int) (string, error) {
		if depth > 64 {
			return "", fmt.Errorf("EXPRESSION_BUDGET")
		}
		if v, ok := literal(e); ok {
			return strconv.FormatInt(v, 10), nil
		}
		if g, ok := nameOf(e); ok {
			return g, nil
		}
		switch x := e.(type) {
		case *ast.ParenExpr:
			return expr(x.X, depth+1)
		case *ast.UnaryExpr:
			if x.Op == token.SUB {
				v, err := expr(x.X, depth+1)
				return "(-" + v + ")", err
			}
		case *ast.BinaryExpr:
			if x.Op == token.ADD || x.Op == token.SUB || x.Op == token.MUL {
				a, err := expr(x.X, depth+1)
				if err != nil {
					return "", err
				}
				b, err := expr(x.Y, depth+1)
				if err != nil {
					return "", err
				}
				return "(" + a + x.Op.String() + b + ")", nil
			}
		}
		return "", fmt.Errorf("UNSUPPORTED_INTERVAL_EXPRESSION")
	}
	condition := func(e ast.Expr) (string, error) {
		for {
			if p, ok := e.(*ast.ParenExpr); ok {
				e = p.X
			} else {
				break
			}
		}
		b, ok := e.(*ast.BinaryExpr)
		if !ok {
			return "", fmt.Errorf("UNSUPPORTED_INTERVAL_CONDITION")
		}
		g, ok := nameOf(b.X)
		v, valid := literal(b.Y)
		if !ok || !valid {
			return "", fmt.Errorf("UNSUPPORTED_INTERVAL_CONDITION")
		}
		ops := map[token.Token]string{token.LSS: "<", token.LEQ: "<=", token.GTR: ">", token.GEQ: ">=", token.EQL: "===", token.NEQ: "!=="}
		if op, ok := ops[b.Op]; ok {
			return g + op + strconv.FormatInt(v, 10), nil
		}
		return "", fmt.Errorf("UNSUPPORTED_INTERVAL_CONDITION")
	}
	var statements func([]ast.Stmt, int, bool) error
	statements = func(body []ast.Stmt, depth int, top bool) error {
		if depth > 8 {
			return fmt.Errorf("STATEMENT_NESTING_BUDGET")
		}
		for pos, n := range body {
			switch x := n.(type) {
			case *ast.AssignStmt:
				if len(x.Lhs) != 1 || len(x.Rhs) != 1 {
					return fmt.Errorf("UNSUPPORTED_INTERVAL_ASSIGNMENT")
				}
				rhs, err := expr(x.Rhs[0], 0)
				if err != nil {
					return err
				}
				if x.Tok == token.DEFINE && top {
					lhs, ok := x.Lhs[0].(*ast.Ident)
					if !ok {
						return fmt.Errorf("UNSUPPORTED_SYMBOL")
					}
					g, err := bind(lhs)
					if err != nil {
						return err
					}
					if err = emit("let "+g+"="+rhs+";", x); err != nil {
						return err
					}
				} else if x.Tok == token.ASSIGN {
					g, ok := nameOf(x.Lhs[0])
					if !ok {
						return fmt.Errorf("UNBOUND_INTERVAL_SYMBOL")
					}
					if err = emit(g+"="+rhs+";", x); err != nil {
						return err
					}
				} else {
					return fmt.Errorf("UNSUPPORTED_INTERVAL_ASSIGNMENT")
				}
			case *ast.DeclStmt:
				d, ok := x.Decl.(*ast.GenDecl)
				if !ok || !top || d.Tok != token.VAR || len(d.Specs) != 1 {
					return fmt.Errorf("UNSUPPORTED_INTERVAL_DECLARATION")
				}
				val, ok := d.Specs[0].(*ast.ValueSpec)
				if !ok || len(val.Names) != 1 || len(val.Values) != 1 || !type64(val.Type) {
					return fmt.Errorf("UNSUPPORTED_INTERVAL_DECLARATION")
				}
				rhs, err := expr(val.Values[0], 0)
				if err != nil {
					return err
				}
				g, err := bind(val.Names[0])
				if err != nil {
					return err
				}
				if err = emit("let "+g+"="+rhs+";", x); err != nil {
					return err
				}
			case *ast.IfStmt:
				if x.Init != nil {
					return fmt.Errorf("UNSUPPORTED_INTERVAL_CONDITION")
				}
				c, err := condition(x.Cond)
				if err != nil {
					return err
				}
				if err = emit("if("+c+") {", x); err != nil {
					return err
				}
				if err = statements(x.Body.List, depth+1, false); err != nil {
					return err
				}
				if x.Else != nil {
					other, ok := x.Else.(*ast.BlockStmt)
					if !ok {
						return fmt.Errorf("UNSUPPORTED_INTERVAL_ELSE")
					}
					if err = emit("} else {", nil); err != nil {
						return err
					}
					if err = statements(other.List, depth+1, false); err != nil {
						return err
					}
				}
				if err = emit("}", nil); err != nil {
					return err
				}
			case *ast.ForStmt:
				if x.Init != nil || x.Post != nil || x.Cond == nil {
					return fmt.Errorf("UNSUPPORTED_INTERVAL_LOOP")
				}
				c, err := condition(x.Cond)
				if err != nil {
					return err
				}
				if err = emit("while("+c+") {", x); err != nil {
					return err
				}
				if err = statements(x.Body.List, depth+1, false); err != nil {
					return err
				}
				if err = emit("}", nil); err != nil {
					return err
				}
			case *ast.ReturnStmt:
				if !top || pos != len(body)-1 || len(x.Results) != 1 {
					return fmt.Errorf("FINAL_RETURN_REQUIRED")
				}
				s, err := expr(x.Results[0], 0)
				if err != nil {
					return err
				}
				if err = emit("return "+s+";", x); err != nil {
					return err
				}
			default:
				return fmt.Errorf("UNSUPPORTED_INTERVAL_STATEMENT")
			}
		}
		return nil
	}
	if len(fn.Body.List) == 0 {
		return fail("FINAL_RETURN_REQUIRED")
	}
	if _, ok := fn.Body.List[len(fn.Body.List)-1].(*ast.ReturnStmt); !ok {
		return fail("FINAL_RETURN_REQUIRED")
	}
	if err := statements(fn.Body.List, 0, true); err != nil {
		return fail(err.Error())
	}
	if err := emit("}", nil); err != nil {
		return fail(err.Error())
	}
	text := strings.Join(out, "\n")
	if len(text) > 32768 {
		return fail("NORMALIZATION_BUDGET")
	}
	return integerIntervalResult{Status: "NORMALIZED", Toolchain: toolchain, Source: input.Digest, Revision: input.Revision, Normalized: text, Parameters: parameters, Symbols: symbols, Ranges: ranges}
}
