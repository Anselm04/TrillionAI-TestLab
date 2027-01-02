package main

import (
	"go/ast"
	"go/token"
	"go/types"
	"io"
)

const maxConcurrencySource = 32768
const maxConcurrencyNodes = 4096
const maxConcurrencyOperations = 256

type concurrencyOperation struct {
	Kind            string `json:"kind"`
	StartByte       int    `json:"startByte"`
	EndByte         int    `json:"endByte"`
	Direction       string `json:"direction,omitempty"`
	ElementType     string `json:"elementType,omitempty"`
	Target          string `json:"target,omitempty"`
	TargetStartByte int    `json:"targetStartByte,omitempty"`
	TargetEndByte   int    `json:"targetEndByte,omitempty"`
	SelectCases     int    `json:"selectCases,omitempty"`
	HasDefault      bool   `json:"hasDefault,omitempty"`
}
type concurrencyEvidence struct {
	Scope             string                 `json:"scope"`
	Target            string                 `json:"target"`
	Operations        []concurrencyOperation `json:"operations"`
	RuntimeScheduling string                 `json:"runtimeScheduling"`
	RaceFreedom       string                 `json:"raceFreedom"`
}

func runConcurrency(reader io.Reader) report {
	input, result := readSourceRequest(reader)
	if result.Status != "" {
		return result
	}
	return analyzeConcurrency(input)
}

// Actual go/types observations on one immutable file; no external imports,
// compilation/launch, package build selection, host reads or race proof.
func analyzeConcurrency(input request) report {
	result := blank()
	if len(input.Source) > maxConcurrencySource {
		result.Status, result.Reason = "BLOCKED", "SOURCE_BUDGET"
		return result
	}
	result, file, positions := parseSource(input)
	if file == nil {
		return result
	}
	if len(file.Imports) != 0 {
		result.Status, result.Reason = "BLOCKED", "EXTERNAL_IMPORTS"
		return result
	}
	count := 0
	ast.Inspect(file, func(n ast.Node) bool {
		if n != nil {
			count++
		}
		return count <= maxConcurrencyNodes
	})
	if count > maxConcurrencyNodes {
		result.Status, result.Reason = "TRUNCATED", "AST_BUDGET"
		return result
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
	config := types.Config{GoVersion: "go1.27", Sizes: types.SizesFor("gc", "amd64")}
	pkg, err := config.Check("testlab.closed/submitted", positions, []*ast.File{file}, info)
	if err != nil || pkg == nil || !pkg.Complete() {
		result.Status, result.Reason = "TYPE_ERRORS", "GO_TYPES_REJECTED"
		return result
	}
	evidence := &concurrencyEvidence{Scope: "CLOSED_SINGLE_FILE_GO_TYPES", Target: "gc/amd64", Operations: []concurrencyOperation{}, RuntimeScheduling: "NOT_EVALUATED", RaceFreedom: "NOT_PROVED"}
	incomplete := false
	valid := true
	add := func(kind string, n ast.Node, expression ast.Expr) *concurrencyOperation {
		if len(evidence.Operations) >= maxConcurrencyOperations {
			valid = false
			return nil
		}
		start, end := positions.PositionFor(n.Pos(), false), positions.PositionFor(n.End(), false)
		if start.Offset < 0 || end.Offset <= start.Offset || end.Offset > len(input.Source) || start.Filename != input.Path || end.Filename != input.Path {
			valid = false
			return nil
		}
		op := concurrencyOperation{Kind: kind, StartByte: start.Offset, EndByte: end.Offset}
		if expression != nil {
			typ := info.TypeOf(expression)
			if typ == nil {
				valid = false
				return nil
			}
			channel, ok := types.Unalias(typ).Underlying().(*types.Chan)
			if !ok {
				incomplete = true
				op.Kind = kind + "_UNRESOLVED"
			} else {
				switch channel.Dir() {
				case types.SendOnly:
					op.Direction = "SEND_ONLY"
				case types.RecvOnly:
					op.Direction = "RECEIVE_ONLY"
				case types.SendRecv:
					op.Direction = "BIDIRECTIONAL"
				default:
					valid = false
					return nil
				}
				op.ElementType = types.TypeString(channel.Elem(), func(p *types.Package) string { return p.Name() })
				if len(op.ElementType) > 256 {
					valid = false
					return nil
				}
			}
		}
		evidence.Operations = append(evidence.Operations, op)
		return &evidence.Operations[len(evidence.Operations)-1]
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if !valid {
			return false
		}
		switch x := n.(type) {
		case *ast.SendStmt:
			add("SEND", x, x.Chan)
		case *ast.UnaryExpr:
			if x.Op == token.ARROW {
				add("RECEIVE", x, x.X)
			}
		case *ast.SelectStmt:
			op := add("SELECT", x, nil)
			if op != nil {
				op.SelectCases = len(x.Body.List)
				for _, clause := range x.Body.List {
					if c, ok := clause.(*ast.CommClause); ok && c.Comm == nil {
						op.HasDefault = true
					}
				}
			}
		case *ast.GoStmt:
			op := add("GO_CALL", x, nil)
			if op == nil {
				return false
			}
			ident, ok := x.Call.Fun.(*ast.Ident)
			if ok {
				if fn, ok := info.Uses[ident].(*types.Func); ok && fn.Pkg() == pkg {
					start := positions.PositionFor(fn.Pos(), false)
					if start.Filename == input.Path && start.Offset >= 0 && start.Offset+len(fn.Name()) <= len(input.Source) && string(input.Source[start.Offset:start.Offset+len(fn.Name())]) == fn.Name() {
						op.Target, op.TargetStartByte, op.TargetEndByte = fn.Name(), start.Offset, start.Offset+len(fn.Name())
						return true
					}
				}
			}
			op.Kind = "GO_CALL_UNRESOLVED"
			incomplete = true
		case *ast.CallExpr:
			identifier, ok := x.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			builtin, ok := info.Uses[identifier].(*types.Builtin)
			if !ok {
				return true
			}
			switch builtin.Name() {
			case "close":
				if len(x.Args) == 1 {
					add("CLOSE", x, x.Args[0])
				}
			case "make":
				typ := info.TypeOf(x)
				if typ != nil {
					if _, ok := types.Unalias(typ).Underlying().(*types.Chan); ok {
						add("MAKE_CHANNEL", x, x)
					}
				}
			}
		}
		return true
	})
	if !valid {
		result.Status, result.Reason = "TRUNCATED", "OBSERVATION_BUDGET_OR_RANGE"
		return result
	}
	result.Concurrency = evidence
	result.Status = "OBSERVED"
	if incomplete || len(evidence.Operations) == 0 {
		result.Status = "PARTIAL"
	}
	return result
}
