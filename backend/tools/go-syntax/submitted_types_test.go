package main

import (
	"crypto/sha256"
	"encoding/hex"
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
