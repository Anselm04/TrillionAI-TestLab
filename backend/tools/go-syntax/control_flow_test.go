package main

import "testing"

func TestSyntacticFlowRecordsBranchLoopAndReturnEdges(t *testing.T) {
	typed := typedFile("flow.go", "package sample\nfunc f(flag bool) int { for i:=0; i<2; i++ { if flag { return i }; continue }; return 2 }")
	input := request{SchemaVersion: 1, Path: typed.Path, Revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Digest: typed.Digest, Source: typed.Source}
	report := analyzeWithFlow(input, true)
	if report.Status != "PARSED" || report.Flow.Status != "RECORDED" || len(report.Flow.Regions) != 1 {
		t.Fatalf("expected recorded function region: %+v", report)
	}
	kinds := map[string]int{}
	for _, edge := range report.Flow.Edges {
		kinds[edge.Kind]++
		if edge.From < 1 || edge.To < 1 || edge.From > len(report.Flow.Nodes) || edge.To > len(report.Flow.Nodes) {
			t.Fatalf("invalid edge %+v", edge)
		}
	}
	if kinds["TRUE"] != 2 || kinds["FALSE"] != 2 || kinds["RETURN"] != 2 || kinds["CONTINUE"] != 1 {
		t.Fatalf("unexpected branch, loop and return edges: %+v", kinds)
	}
	inputFlow := analyze(input)
	if inputFlow.Flow != nil {
		t.Fatal("the syntax-only report must not include flow evidence")
	}
}

func TestSyntacticFlowClearsEvidenceOnUnsupportedStatements(t *testing.T) {
	typed := typedFile("flow.go", "package sample\nfunc first() { return }; func second() { select {} }")
	report := analyzeWithFlow(request{SchemaVersion: 1, Path: typed.Path, Revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Digest: typed.Digest, Source: typed.Source}, true)
	if report.Flow == nil || report.Flow.Status != "UNMODELED" || len(report.Flow.Nodes) != 0 || len(report.Flow.Edges) != 0 || len(report.Flow.Regions) != 0 {
		t.Fatalf("unsupported statement retained flow evidence: %+v", report.Flow)
	}
}
