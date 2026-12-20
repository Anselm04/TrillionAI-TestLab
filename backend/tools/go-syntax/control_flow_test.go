package main

import "testing"

func flowKinds(t *testing.T, source string) (map[string]int, *syntacticFlow) {
	t.Helper()
	typed := typedFile("flow.go", source)
	input := request{SchemaVersion: 1, Path: typed.Path, Revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Digest: typed.Digest, Source: typed.Source}
	report := analyzeWithFlow(input, true)
	if report.Status != "PARSED" || report.Flow == nil || report.Flow.Status != "RECORDED" {
		t.Fatalf("expected recorded flow: %+v", report)
	}
	kinds := map[string]int{}
	for _, edge := range report.Flow.Edges {
		kinds[edge.Kind]++
		if edge.From < 1 || edge.To < 1 || edge.From > len(report.Flow.Nodes) || edge.To > len(report.Flow.Nodes) {
			t.Fatalf("invalid edge %+v", edge)
		}
	}
	return kinds, report.Flow
}

func TestSyntacticFlowRecordsBranchLoopAndReturnEdges(t *testing.T) {
	kinds, _ := flowKinds(t, "package sample\nfunc f(flag bool) int { for i:=0; i<2; i++ { if flag { return i }; continue }; return 2 }")
	if kinds["TRUE"] != 2 || kinds["FALSE"] != 2 || kinds["RETURN"] != 2 || kinds["CONTINUE"] != 1 {
		t.Fatalf("unexpected branch, loop and return edges: %+v", kinds)
	}
	typed := typedFile("flow.go", "package sample\nfunc f(flag bool) int { for i:=0; i<2; i++ { if flag { return i }; continue }; return 2 }")
	input := request{SchemaVersion: 1, Path: typed.Path, Revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Digest: typed.Digest, Source: typed.Source}
	if analyze(input).Flow != nil {
		t.Fatal("the syntax-only report must not include flow evidence")
	}
}

func TestSyntacticFlowRecordsSwitchSelectAndRange(t *testing.T) {
	kinds, flow := flowKinds(t, `package sample
func f(n int, ch chan int, values []int) int {
  switch n {
  case 1:
    return 1
  case 2:
    fallthrough
  default:
    break
  }
  select {
  case ch <- n:
    return 2
  default:
  }
  for _, value := range values {
    if value < 0 { break }
  }
  return 0
}`)
	if kinds["CASE"] != 3 || kinds["DEFAULT"] != 2 || kinds["FALLTHROUGH"] != 1 || kinds["BREAK"] != 2 || kinds["TRUE"] != 2 || kinds["FALSE"] != 2 {
		t.Fatalf("unexpected switch, select or range edges: %+v", kinds)
	}
	selects := 0
	for _, node := range flow.Nodes {
		if node.Kind == "SELECT" {
			selects++
		}
	}
	if selects != 1 || len(flow.Regions) != 1 {
		t.Fatalf("expected one select and one function region: %+v", flow)
	}
}

func TestSyntacticFlowRecordsTypeSwitchWithoutImplicitMatch(t *testing.T) {
	kinds, _ := flowKinds(t, "package sample\nfunc f(v any) int { switch v.(type) { case int: return 1; default: return 2 } }")
	if kinds["CASE"] != 1 || kinds["DEFAULT"] != 1 || kinds["RETURN"] != 2 || kinds["FALSE"] != 0 || kinds["FALLTHROUGH"] != 0 {
		t.Fatalf("unexpected type-switch edges: %+v", kinds)
	}
}

func TestEmptySelectHasNoSyntacticExit(t *testing.T) {
	_, flow := flowKinds(t, "package sample\nfunc f() { select {} }")
	if len(flow.Edges) != 0 || len(flow.Regions) != 1 || flow.Regions[0].Entry == flow.Regions[0].Exit {
		t.Fatalf("empty select gained a syntactic exit: %+v", flow)
	}
}

func TestSyntacticFlowRecordsLabeledBreakAndContinue(t *testing.T) {
	kinds, _ := flowKinds(t, `package sample
func f(values []int) int {
Outer:
  for _, value := range values {
    for {
      if value < 0 { break Outer }
      continue Outer
    }
  }
  Done:
    switch len(values) {
    case 0:
      break Done
    }
  return 0
}`)
	if kinds["BREAK"] != 2 || kinds["CONTINUE"] != 1 || kinds["TRUE"] != 3 || kinds["FALSE"] != 3 {
		t.Fatalf("unexpected labeled jumps: %+v", kinds)
	}
}

func TestLabelNamesCanRepeatInSeparateFunctions(t *testing.T) {
	kinds, flow := flowKinds(t, "package sample\nfunc a() { A: for { break A } }\nfunc b() { A: for { break A } }")
	if kinds["BREAK"] != 2 || len(flow.Regions) != 2 {
		t.Fatalf("label names did not restart per function: %+v regions=%d", kinds, len(flow.Regions))
	}
}

func TestSyntacticFlowClearsDuplicateAndNonLoopLabels(t *testing.T) {
	for _, source := range []string{
		"package sample\nfunc f(v any) { switch v.(type) { case int: fallthrough; default: } }",
		"package sample\nfunc f() { goto End; End: return }",
		"package sample\nfunc f() { _ = func() { goto End; End: return } }",
		"package sample\nfunc f() { A: for { break A }; A: for { break A } }",
		"package sample\nfunc f() { _ = func() { A: for { break A }; A: for { break A } } }",
		"package sample\nfunc f(n int) int { S: switch n { default: continue S }; return 0 }",
		"package sample\nfunc f() { L: f() }",
	} {
		typed := typedFile("flow.go", source)
		report := analyzeWithFlow(request{SchemaVersion: 1, Path: typed.Path, Revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Digest: typed.Digest, Source: typed.Source}, true)
		if report.Flow == nil || report.Flow.Status != "UNMODELED" || len(report.Flow.Nodes) != 0 || len(report.Flow.Edges) != 0 || len(report.Flow.Regions) != 0 {
			t.Fatalf("unsupported statement retained flow evidence for %q: %+v", source, report.Flow)
		}
	}
}

func TestSyntacticFlowRecordsDeferAndGo(t *testing.T) {
	kinds, flow := flowKinds(t, "package sample\nfunc f() { defer f(); go f() }")
	if kinds["NEXT"] != 2 || kinds["LITERAL"] != 0 || len(flow.Nodes) < 3 || len(flow.Regions) != 1 {
		t.Fatalf("expected defer and go as NEXT edges: %+v nodes=%d", kinds, len(flow.Nodes))
	}
	deferNodes, goNodes := 0, 0
	var deferID int
	for _, node := range flow.Nodes {
		if node.Kind == "DEFER" {
			deferNodes++
			deferID = node.ID
		}
		if node.Kind == "GO" {
			goNodes++
		}
	}
	if deferNodes != 1 || goNodes != 1 || len(flow.Regions[0].Defers) != 1 || flow.Regions[0].Defers[0] != deferID {
		t.Fatalf("missing lexical defer inventory: %+v", flow)
	}
}

func TestSyntacticFlowRecordsFunctionLiteralsAndLifoDefers(t *testing.T) {
	kinds, flow := flowKinds(t, `package sample
func f(flag bool) int {
  defer first()
  if flag { defer second() }
  go func() int {
    defer inner()
    return 1
  }()
  return 0
}`)
	if kinds["LITERAL"] != 1 || kinds["RETURN"] != 2 || kinds["DEFER"] != 0 {
		t.Fatalf("unexpected literal or return edges: %+v", kinds)
	}
	if len(flow.Regions) != 2 || flow.Regions[0].Name != "func" || flow.Regions[1].Name != "f" {
		t.Fatalf("expected the literal region before the enclosing function: %+v", flow.Regions)
	}
	literalDefers := deferBytes(t, flow, flow.Regions[0].Defers)
	outerDefers := deferBytes(t, flow, flow.Regions[1].Defers)
	if len(literalDefers) != 1 || len(outerDefers) != 2 || outerDefers[0] < outerDefers[1] {
		t.Fatalf("defer inventory was not lexical LIFO per region: literal=%v outer=%v", literalDefers, outerDefers)
	}
	var literalEntry int
	for _, edge := range flow.Edges {
		if edge.Kind == "LITERAL" {
			literalEntry = edge.To
		}
	}
	if literalEntry != flow.Regions[0].Entry {
		t.Fatalf("LITERAL edge did not enter the function literal: %+v", flow.Edges)
	}
	for _, edge := range flow.Edges {
		if edge.Kind == "NEXT" && (edge.To == flow.Regions[0].Entry || edge.To == flow.Regions[0].Exit) {
			t.Fatalf("literal body was inlined into the enclosing NEXT edges: %+v", edge)
		}
	}
}

func TestFunctionLiteralLabelsDoNotEscape(t *testing.T) {
	kinds, flow := flowKinds(t, `package sample
func f() {
A:
  for { break A }
  _ = func() {
  A:
    for { break A }
  }
}`)
	if kinds["BREAK"] != 2 || kinds["LITERAL"] != 1 || len(flow.Regions) != 2 {
		t.Fatalf("label names leaked across the function literal: %+v regions=%d", kinds, len(flow.Regions))
	}
}

func deferBytes(t *testing.T, flow *syntacticFlow, ids []int) []int {
	t.Helper()
	bytes := make([]int, len(ids))
	for index, id := range ids {
		node := flow.Nodes[id-1]
		if node.ID != id || node.Kind != "DEFER" {
			t.Fatalf("defer id %d is not a DEFER node: %+v", id, node)
		}
		bytes[index] = node.StartByte
	}
	return bytes
}
