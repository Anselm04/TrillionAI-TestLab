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
	// Defers lists DEFER statement nodes in this region in LIFO source order.
	// It is a lexical inventory, not a trace of which calls run.
	Defers []int `json:"defers,omitempty"`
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
	builder := flowBuilder{flow: flow, positions: positions, definedLabels: map[string]struct{}{}}
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if fn.Body == nil || fn.Name == nil {
			return emptyFlow("UNMODELED")
		}
		builder.buildBody(fn.Name.Name, fn, fn.Body)
		if flow.Status != "RECORDED" {
			return emptyFlow(flow.Status)
		}
	}
	return flow
}

type labelTarget struct {
	breakTo, continueTo int
}

type flowTargets struct {
	exit, breakTo, continueTo, fallTo int
	labels                            map[string]labelTarget
}

type flowBuilder struct {
	flow          *syntacticFlow
	positions     *token.FileSet
	definedLabels map[string]struct{}
	deferStack    [][]int
}

func (b *flowBuilder) add(kind string, node ast.Node) int {
	if b.flow.Status != "RECORDED" || node == nil {
		if node == nil && b.flow.Status == "RECORDED" {
			b.flow.Status = "UNMODELED"
		}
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
	if b.flow.Status == "RECORDED" && from != 0 && to != 0 {
		b.flow.Edges = append(b.flow.Edges, flowEdge{From: from, To: to, Kind: kind})
	}
}

func (b *flowBuilder) nested(targets flowTargets) flowTargets {
	return flowTargets{exit: targets.exit, breakTo: targets.breakTo, continueTo: targets.continueTo, labels: targets.labels}
}

func (b *flowBuilder) bindLabels(base flowTargets, names []string, target labelTarget) flowTargets {
	if len(names) == 0 || b.flow.Status != "RECORDED" {
		return base
	}
	labels := make(map[string]labelTarget, len(base.labels)+len(names))
	for name, existing := range base.labels {
		labels[name] = existing
	}
	for _, name := range names {
		if name == "" {
			b.flow.Status = "UNMODELED"
			return base
		}
		if _, exists := b.definedLabels[name]; exists {
			b.flow.Status = "UNMODELED"
			return base
		}
		b.definedLabels[name] = struct{}{}
		labels[name] = target
	}
	base.labels = labels
	return base
}

// buildBody records one named function or one function literal. Nested literals
// become separate regions. Their bodies are not successors of the enclosing
// statement; a LITERAL edge only records where the literal expression appears.
func (b *flowBuilder) buildBody(name string, node ast.Node, body *ast.BlockStmt) int {
	if b.flow.Status != "RECORDED" {
		return 0
	}
	if body == nil || node == nil {
		b.flow.Status = "UNMODELED"
		return 0
	}
	savedLabels := b.definedLabels
	b.definedLabels = map[string]struct{}{}
	b.deferStack = append(b.deferStack, nil)
	defer func() {
		b.definedLabels = savedLabels
		b.deferStack = b.deferStack[:len(b.deferStack)-1]
	}()
	exit := b.add("EXIT", body)
	entry := b.sequence(body.List, exit, flowTargets{exit: exit})
	if b.flow.Status != "RECORDED" {
		return 0
	}
	// Statements are visited last to first, so append order is already LIFO source order.
	recorded := append([]int(nil), b.deferStack[len(b.deferStack)-1]...)
	region := flowRegion{Name: name, StartByte: b.positions.PositionFor(node.Pos(), false).Offset, Entry: entry, Exit: exit}
	if len(recorded) > 0 {
		region.Defers = recorded
	}
	b.flow.Regions = append(b.flow.Regions, region)
	return entry
}

// literals records function-literal regions contained in expression nodes.
// It does not walk into a literal body; that body is its own region.
func (b *flowBuilder) literals(from int, nodes ...ast.Node) {
	if from == 0 || b.flow.Status != "RECORDED" {
		return
	}
	for _, node := range nodes {
		if node == nil || b.flow.Status != "RECORDED" {
			continue
		}
		ast.Inspect(node, func(current ast.Node) bool {
			if b.flow.Status != "RECORDED" {
				return false
			}
			literal, ok := current.(*ast.FuncLit)
			if !ok {
				return true
			}
			entry := b.buildBody("func", literal, literal.Body)
			b.edge(from, entry, "LITERAL")
			return false
		})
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
	case *ast.LabeledStmt:
		return b.labeled(stmt, next, targets)
	case *ast.AssignStmt, *ast.DeclStmt, *ast.ExprStmt, *ast.IncDecStmt, *ast.SendStmt:
		id := b.add("STATEMENT", stmt)
		b.edge(id, next, "NEXT")
		b.literals(id, stmt)
		return id
	case *ast.DeferStmt:
		// NEXT is the lexical successor. The region defer list is LIFO source
		// order and is not a decision about which deferred calls execute.
		id := b.add("DEFER", stmt)
		b.edge(id, next, "NEXT")
		if b.flow.Status == "RECORDED" {
			if len(b.deferStack) == 0 {
				b.flow.Status = "UNMODELED"
				return 0
			}
			top := len(b.deferStack) - 1
			b.deferStack[top] = append(b.deferStack[top], id)
			b.literals(id, stmt.Call)
		}
		return id
	case *ast.GoStmt:
		// The new goroutine is outside this function's lexical graph.
		id := b.add("GO", stmt)
		b.edge(id, next, "NEXT")
		b.literals(id, stmt.Call)
		return id
	case *ast.ReturnStmt:
		id := b.add("RETURN", stmt)
		b.edge(id, targets.exit, "RETURN")
		results := make([]ast.Node, len(stmt.Results))
		for index, result := range stmt.Results {
			results[index] = result
		}
		b.literals(id, results...)
		return id
	case *ast.IfStmt:
		return b.ifStmt(stmt, next, targets)
	case *ast.ForStmt:
		return b.forStmt(stmt, next, targets, nil)
	case *ast.RangeStmt:
		return b.rangeStmt(stmt, next, targets, nil)
	case *ast.SwitchStmt:
		return b.switchStmt(stmt, next, targets, nil)
	case *ast.TypeSwitchStmt:
		return b.typeSwitchStmt(stmt, next, targets, nil)
	case *ast.SelectStmt:
		return b.selectStmt(stmt, next, targets, nil)
	case *ast.BranchStmt:
		return b.branch(stmt, targets)
	}
	if b.flow.Status == "RECORDED" {
		b.flow.Status = "UNMODELED"
	}
	return 0
}

func (b *flowBuilder) labeled(stmt *ast.LabeledStmt, next int, targets flowTargets) int {
	var names []string
	inner := ast.Stmt(stmt)
	for {
		labeled, ok := inner.(*ast.LabeledStmt)
		if !ok {
			break
		}
		if labeled.Label == nil {
			b.flow.Status = "UNMODELED"
			return 0
		}
		names = append(names, labeled.Label.Name)
		inner = labeled.Stmt
	}
	switch node := inner.(type) {
	case *ast.ForStmt:
		return b.forStmt(node, next, targets, names)
	case *ast.RangeStmt:
		return b.rangeStmt(node, next, targets, names)
	case *ast.SwitchStmt:
		return b.switchStmt(node, next, targets, names)
	case *ast.TypeSwitchStmt:
		return b.typeSwitchStmt(node, next, targets, names)
	case *ast.SelectStmt:
		return b.selectStmt(node, next, targets, names)
	default:
		b.flow.Status = "UNMODELED"
		return 0
	}
}

func (b *flowBuilder) ifStmt(stmt *ast.IfStmt, next int, targets flowTargets) int {
	id := b.add("BRANCH", stmt.Cond)
	b.literals(id, stmt.Cond)
	nested := b.nested(targets)
	then := b.sequence(stmt.Body.List, next, nested)
	otherwise := b.statement(stmt.Else, next, nested)
	b.edge(id, then, "TRUE")
	b.edge(id, otherwise, "FALSE")
	return b.statement(stmt.Init, id, nested)
}

func (b *flowBuilder) forStmt(stmt *ast.ForStmt, next int, targets flowTargets, names []string) int {
	marker := ast.Node(stmt)
	if stmt.Cond != nil {
		marker = stmt.Cond
	}
	id := b.add("LOOP", marker)
	if stmt.Cond != nil {
		b.literals(id, stmt.Cond)
	}
	post := b.statement(stmt.Post, id, b.nested(targets))
	bodyTargets := flowTargets{exit: targets.exit, breakTo: next, continueTo: post, labels: targets.labels}
	bodyTargets = b.bindLabels(bodyTargets, names, labelTarget{breakTo: next, continueTo: post})
	body := b.sequence(stmt.Body.List, post, bodyTargets)
	b.edge(id, body, "TRUE")
	if stmt.Cond != nil {
		b.edge(id, next, "FALSE")
	}
	return b.statement(stmt.Init, id, b.nested(targets))
}

func (b *flowBuilder) rangeStmt(stmt *ast.RangeStmt, next int, targets flowTargets, names []string) int {
	if stmt.X == nil || stmt.Body == nil {
		b.flow.Status = "UNMODELED"
		return 0
	}
	id := b.add("LOOP", stmt.X)
	b.literals(id, stmt.X, stmt.Key, stmt.Value)
	bodyTargets := b.bindLabels(flowTargets{exit: targets.exit, breakTo: next, continueTo: id, labels: targets.labels},
		names, labelTarget{breakTo: next, continueTo: id})
	body := b.sequence(stmt.Body.List, id, bodyTargets)
	b.edge(id, body, "TRUE")
	b.edge(id, next, "FALSE")
	return id
}

func (b *flowBuilder) switchStmt(stmt *ast.SwitchStmt, next int, targets flowTargets, names []string) int {
	marker := ast.Node(stmt)
	if stmt.Tag != nil {
		marker = stmt.Tag
	}
	id := b.conditionalCases(marker, stmt.Body, next, targets, names, true)
	if stmt.Tag != nil {
		b.literals(id, stmt.Tag)
	}
	return b.statement(stmt.Init, id, b.nested(targets))
}

func (b *flowBuilder) typeSwitchStmt(stmt *ast.TypeSwitchStmt, next int, targets flowTargets, names []string) int {
	id := b.conditionalCases(stmt.Assign, stmt.Body, next, targets, names, false)
	b.literals(id, stmt.Assign)
	return b.statement(stmt.Init, id, b.nested(targets))
}

func (b *flowBuilder) branch(stmt *ast.BranchStmt, targets flowTargets) int {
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
	if stmt.Label == nil && stmt.Tok == token.FALLTHROUGH && targets.fallTo != 0 {
		id := b.add("FALLTHROUGH", stmt)
		b.edge(id, targets.fallTo, "FALLTHROUGH")
		return id
	}
	if stmt.Label != nil {
		target, ok := targets.labels[stmt.Label.Name]
		if ok && stmt.Tok == token.BREAK && target.breakTo != 0 {
			id := b.add("BREAK", stmt)
			b.edge(id, target.breakTo, "BREAK")
			return id
		}
		if ok && stmt.Tok == token.CONTINUE && target.continueTo != 0 {
			id := b.add("CONTINUE", stmt)
			b.edge(id, target.continueTo, "CONTINUE")
			return id
		}
	}
	if b.flow.Status == "RECORDED" {
		b.flow.Status = "UNMODELED"
	}
	return 0
}

func (b *flowBuilder) conditionalCases(marker ast.Node, body *ast.BlockStmt, after int, targets flowTargets, names []string, allowFallthrough bool) int {
	if body == nil {
		b.flow.Status = "UNMODELED"
		return 0
	}
	id := b.add("BRANCH", marker)
	labeled := b.bindLabels(targets, names, labelTarget{breakTo: after})
	entries := make([]struct {
		to   int
		kind string
	}, len(body.List))
	fallTo := after
	hasDefault := false
	for i := len(body.List) - 1; i >= 0 && b.flow.Status == "RECORDED"; i-- {
		clause, ok := body.List[i].(*ast.CaseClause)
		if !ok {
			b.flow.Status = "UNMODELED"
			return 0
		}
		kind := "CASE"
		if clause.List == nil {
			kind = "DEFAULT"
			hasDefault = true
		} else {
			expressions := make([]ast.Node, len(clause.List))
			for index, expression := range clause.List {
				expressions[index] = expression
			}
			b.literals(id, expressions...)
		}
		inner := flowTargets{exit: labeled.exit, breakTo: after, continueTo: labeled.continueTo, labels: labeled.labels}
		if allowFallthrough {
			inner.fallTo = fallTo
		}
		entries[i].to = b.sequence(clause.Body, after, inner)
		entries[i].kind = kind
		fallTo = entries[i].to
	}
	if b.flow.Status != "RECORDED" {
		return 0
	}
	for _, item := range entries {
		b.edge(id, item.to, item.kind)
	}
	if !hasDefault {
		b.edge(id, after, "FALSE")
	}
	return id
}

func (b *flowBuilder) selectStmt(stmt *ast.SelectStmt, next int, targets flowTargets, names []string) int {
	if stmt.Body == nil {
		b.flow.Status = "UNMODELED"
		return 0
	}
	id := b.add("SELECT", stmt)
	labeled := b.bindLabels(targets, names, labelTarget{breakTo: next})
	entries := make([]struct {
		to   int
		kind string
	}, len(stmt.Body.List))
	for i := len(stmt.Body.List) - 1; i >= 0 && b.flow.Status == "RECORDED"; i-- {
		clause, ok := stmt.Body.List[i].(*ast.CommClause)
		if !ok {
			b.flow.Status = "UNMODELED"
			return 0
		}
		kind := "CASE"
		if clause.Comm == nil {
			kind = "DEFAULT"
		}
		inner := flowTargets{exit: labeled.exit, breakTo: next, continueTo: labeled.continueTo, labels: labeled.labels}
		body := b.sequence(clause.Body, next, inner)
		entry := body
		if clause.Comm != nil && b.flow.Status == "RECORDED" {
			entry = b.statement(clause.Comm, body, b.nested(inner))
		}
		entries[i].to = entry
		entries[i].kind = kind
	}
	if b.flow.Status != "RECORDED" {
		return 0
	}
	for _, item := range entries {
		b.edge(id, item.to, item.kind)
	}
	return id
}
