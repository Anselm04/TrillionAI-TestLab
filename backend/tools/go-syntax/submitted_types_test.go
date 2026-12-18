package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func typedFile(path, text string) submittedTypeFile {
	source := []byte(text)
	hash := sha256.Sum256(source)
	return submittedTypeFile{Path: path, Source: source, Digest: hex.EncodeToString(hash[:])}
}

func typeFixture(importPath, expression string) submittedTypeRequest {
	return submittedTypeRequest{
		SchemaVersion: 1,
		Module:        "example.com/demo",
		Revision:      strings.Repeat("a", 64),
		Files: []submittedTypeFile{
			typedFile("internal/values/values.go", "package values\nfunc Read() int { return 7 }"),
			typedFile("main.go", "package main\nimport \""+importPath+"\"\nvar output int = "+expression),
		},
	}
}

func TestSubmittedTypesCheckCrossPackageSignature(t *testing.T) {
	safe := checkSubmittedTypes(typeFixture("example.com/demo/internal/values", "values.Read()"))
	if safe.Status != "CHECKED" || safe.Executed || len(safe.Packages) != 2 || len(safe.Files) != 2 {
		t.Fatalf("cross-package signature was not checked: %+v", safe)
	}
	wrong := checkSubmittedTypes(typeFixture("example.com/demo/internal/values", "values.Read(\"wrong\")"))
	if wrong.Status != "TYPE_ERRORS" || wrong.Packages[0].Path != "example.com/demo" ||
		wrong.Packages[0].Status != "TYPE_ERRORS" || wrong.Packages[1].Status != "CHECKED" {
		t.Fatalf("invalid cross-package call was not identified: %+v", wrong)
	}
	if len(wrong.Diagnostics) == 0 || wrong.Files[wrong.Diagnostics[0].FileIndex].Path != "main.go" ||
		wrong.Diagnostics[0].Line != 3 {
		t.Fatalf("type error did not identify the submitted call site: %+v", wrong)
	}
}

func TestSubmittedTypesReportsBoundedPhysicalLocations(t *testing.T) {
	var source strings.Builder
	source.WriteString("package main\n//line alternate.go:950\n")
	for i := 0; i < maxTypeDiagnostics+5; i++ {
		fmt.Fprintf(&source, "var value%d int = \"private-fixture-value\"\n", i)
	}
	input := typeFixture("unused", "0")
	input.Files = []submittedTypeFile{typedFile("real.go", source.String())}
	result := checkSubmittedTypes(input)
	if result.Status != "TYPE_ERRORS" || len(result.Diagnostics) != maxTypeDiagnostics || result.OmittedDiagnostics != 5 {
		t.Fatalf("diagnostic budget changed the type verdict or count: %+v", result)
	}
	for i, location := range result.Diagnostics {
		if location.FileIndex != 0 || location.Line != i+3 || location.ByteColumn < 1 ||
			location.ByteOffset >= len(source.String()) || location.ByteOffset < 0 {
			t.Fatalf("type diagnostic lost its physical position: %+v", location)
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil || strings.Contains(string(encoded), "private-fixture-value") || strings.Contains(string(encoded), "alternate.go") {
		t.Fatalf("diagnostic evidence retained raw source or virtual locations: %s", encoded)
	}
}

func TestSubmittedTypesRefuseExternalImportsCyclesAndSubstitution(t *testing.T) {
	external := checkSubmittedTypes(typeFixture("fmt", "fmt.Println()"))
	if external.Status != "UNRESOLVED_IMPORTS" || external.Packages[0].Status != "UNRESOLVED_IMPORTS" {
		t.Fatalf("external module was followed: %+v", external)
	}

	cyclic := typeFixture("example.com/demo/internal/values", "values.Read()")
	cyclic.Files[0] = typedFile("internal/values/values.go", "package values\nimport _ \"example.com/demo\"\nfunc Read() int { return 7 }")
	if result := checkSubmittedTypes(cyclic); result.Status != "UNRESOLVED_IMPORTS" {
		t.Fatalf("cyclic import was treated as checked: %+v", result)
	}

	tampered := typeFixture("example.com/demo/internal/values", "values.Read()")
	tampered.Files[0].Digest = strings.Repeat("b", 64)
	if result := checkSubmittedTypes(tampered); result.Status != "BLOCKED" || len(result.Packages) != 0 {
		t.Fatalf("tampered source was accepted: %+v", result)
	}
}

func TestSubmittedBindingsUsePhysicalCrossPackageLocations(t *testing.T) {
	input := typeFixture("example.com/demo/internal/values", "values.Read()")
	mainSource := "package main\nimport \"example.com/demo/internal/values\"\n//line alternate.go:900\nvar output int = values.Read()"
	input.Files[1] = typedFile("main.go", mainSource)
	result := checkSubmittedTypesWithOptions(input, true)
	if result.Status != "CHECKED" || result.Bindings == nil || result.Bindings.Status != "RECORDED" {
		t.Fatalf("bindings were not recorded: %+v", result)
	}
	wantUse := strings.LastIndex(mainSource, "Read")
	wantDecl := strings.Index(string(input.Files[0].Source), "Read")
	found := false
	for _, binding := range result.Bindings.Uses {
		if binding.Use.FileIndex == 1 && binding.Use.ByteOffset == wantUse {
			found = binding.Declaration != nil && binding.Declaration.FileIndex == 0 && binding.Declaration.ByteOffset == wantDecl
		}
	}
	if !found {
		t.Fatalf("missing physical cross-package binding: %+v", result.Bindings.Uses)
	}
	bad := checkSubmittedTypesWithOptions(typeFixture("example.com/demo/internal/values", "values.Read(1)"), true)
	if bad.Status != "TYPE_ERRORS" || bad.Bindings.Status != "NOT_APPLICABLE" || len(bad.Bindings.Uses) != 0 {
		t.Fatalf("type failure must clear bindings: %+v", bad)
	}
	if old := checkSubmittedTypes(input); old.Bindings != nil {
		t.Fatalf("type profile unexpectedly returned new fields: %+v", old.Bindings)
	}
}
