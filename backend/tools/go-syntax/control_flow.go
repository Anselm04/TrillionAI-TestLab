package main

import (
	"go/ast"
	"go/token"
)

const maxFlowNodes = 400

type flowNode struct {
	ID        int    `json:"id"`
	Kind      string `json:"kind"`
	StartByte int    `json:"startByte"`
	EndByte   int    `json:"endByte"`
}

type flowEdge struct {
	From int    `json:"from"`
	To   int    `json:"to"`
	Kind string `json:"kind"`
}

type flowRegion struct {
	Name      string `json:"name"`
	StartByte int    `json:"startByte"`
	Entry     int    `json:"entry"`
	Exit      int    `json:"exit"`
}

type syntacticFlow struct {
	Status  string       `json:"status"`
	Nodes   []flowNode   `json:"nodes"`
	Edges   []flowEdge   `json:"edges"`
	Regions []flowRegion `json:"regions"`
}

func emptyFlow(status string) *syntacticFlow {
	return &syntacticFlow{Status: status, Nodes: []flowNode{}, Edges: []flowEdge{}, Regions: []flowRegion{}}
}

func buildSyntacticFlow(file *ast.File, positions *token.FileSet) *syntacticFlow {
	flow := emptyFlow("RECORDED")
	builder := flowBuilder{flow: flow, positions: positions}
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if fn.Body == nil {
			return emptyFlow("UNMODELED")
		}
		// Function literals need their own regions. Rather than silently omit
		// their bodies, refuse a file containing them.
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			if _, literal := node.(*ast.FuncLit); literal {
				flow.Status = "UNMODELED"
			}
			return flow.Status == "RECORDED"
		})
		if flow.Status != "RECORDED" {
			return emptyFlow(flow.Status)
		}
		exit := builder.add("EXIT", fn.Body)
		entry := builder.sequence(fn.Body.List, exit, flowTargets{exit: exit})
		if flow.Status != "RECORDED" {
			return emptyFlow(flow.Status)
		}
		flow.Regions = append(flow.Regions, flowRegion{Name: fn.Name.Name,
			StartByte: positions.PositionFor(fn.Pos(), false).Offset, Entry: entry, Exit: exit})
	}
	return flow
}

type flowTargets struct {
	exit, breakTo, continueTo int
}

type flowBuilder struct {
	flow      *syntacticFlow
	positions *token.FileSet
}

func (b *flowBuilder) add(kind string, node ast.Node) int {
	if b.flow.Status != "RECORDED" {
		return 0
	}
	if len(b.flow.Nodes) >= maxFlowNodes {
		b.flow.Status = "TRUNCATED"
		return 0
	}
	id := len(b.flow.Nodes) + 1
	b.flow.Nodes = append(b.flow.Nodes, flowNode{ID: id, Kind: kind,
		StartByte: b.positions.PositionFor(node.Pos(), false).Offset,
		EndByte:   b.positions.PositionFor(node.End(), false).Offset})
	return id
}

func (b *flowBuilder) edge(from, to int, kind string) {
	if b.flow.Status == "RECORDED" {
		b.flow.Edges = append(b.flow.Edges, flowEdge{From: from, To: to, Kind: kind})
	}
}

func (b *flowBuilder) sequence(list []ast.Stmt, next int, targets flowTargets) int {
	for i := len(list) - 1; i >= 0 && b.flow.Status == "RECORDED"; i-- {
		next = b.statement(list[i], next, targets)
	}
	return next
}

func (b *flowBuilder) statement(node ast.Stmt, next int, targets flowTargets) int {
	switch stmt := node.(type) {
	case nil, *ast.EmptyStmt:
		return next
	case *ast.BlockStmt:
		return b.sequence(stmt.List, next, targets)
	case *ast.AssignStmt, *ast.DeclStmt, *ast.ExprStmt, *ast.IncDecStmt:
		id := b.add("STATEMENT", stmt)
		b.edge(id, next, "NEXT")
		return id
	case *ast.ReturnStmt:
		id := b.add("RETURN", stmt)
		b.edge(id, targets.exit, "RETURN")
		return id
	case *ast.IfStmt:
		id := b.add("BRANCH", stmt.Cond)
		then := b.sequence(stmt.Body.List, next, targets)
		otherwise := b.statement(stmt.Else, next, targets)
		b.edge(id, then, "TRUE")
		b.edge(id, otherwise, "FALSE")
		return b.statement(stmt.Init, id, targets)
	case *ast.ForStmt:
		marker := ast.Node(stmt)
		if stmt.Cond != nil {
			marker = stmt.Cond
		}
		id := b.add("LOOP", marker)
		post := b.statement(stmt.Post, id, targets)
		body := b.sequence(stmt.Body.List, post, flowTargets{exit: targets.exit, breakTo: next, continueTo: post})
		b.edge(id, body, "TRUE")
		if stmt.Cond != nil {
			b.edge(id, next, "FALSE")
		}
		return b.statement(stmt.Init, id, targets)
	case *ast.BranchStmt:
		if stmt.Label == nil && stmt.Tok == token.BREAK && targets.breakTo != 0 {
			id := b.add("BREAK", stmt)
			b.edge(id, targets.breakTo, "BREAK")
			return id
		}
		if stmt.Label == nil && stmt.Tok == token.CONTINUE && targets.continueTo != 0 {
			id := b.add("CONTINUE", stmt)
			b.edge(id, targets.continueTo, "CONTINUE")
			return id
		}
	}
	if b.flow.Status == "RECORDED" {
		b.flow.Status = "UNMODELED"
	}
	return 0
}
