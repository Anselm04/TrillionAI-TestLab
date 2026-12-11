package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func testRequest(source string) request {
	sum := sha256.Sum256([]byte(source))
	return request{SchemaVersion: 1, Path: "src/example.go", Revision: strings.Repeat("a", 64),
		Digest: hex.EncodeToString(sum[:]), Source: []byte(source)}
}

func TestPinnedParserPhysicalRanges(t *testing.T) {
	source := "package fixture\nimport \"fmt\"\n//line forged.go:999\nfunc π() { panic(\"must not run\") }\n"
	input, _ := json.Marshal(testRequest(source))
	result := run(bytes.NewReader(input))
	if result.Status != "PARSED" || result.Executed || result.Package != "fixture" ||
		len(result.Declarations) != 2 || len(result.Imports) != 1 || result.Imports[0] != "fmt" {
		t.Fatalf("unexpected report: %+v", result)
	}
	function := result.Declarations[1]
	if function.Kind != "FUNCTION" || function.Name != "π" || function.StartLine != 4 ||
		source[function.StartByte:function.EndByte] != "func π() { panic(\"must not run\") }" {
		t.Fatalf("unexpected range: %+v", function)
	}
}

func TestInvalidRequestsAndSyntaxDoNotYieldRanges(t *testing.T) {
	input := testRequest("package fixture\nfunc bad(")
	if result := analyze(input); result.Status != "FAILED" || len(result.Declarations) != 0 {
		t.Fatalf("unexpected parse failure: %+v", result)
	}
	input.Path = "../fixture.go"
	if result := analyze(input); result.Status != "BLOCKED" {
		t.Fatalf("invalid path accepted: %+v", result)
	}
	input = testRequest("package fixture")
	input.Digest = strings.Repeat("0", 64)
	if result := analyze(input); result.Status != "BLOCKED" {
		t.Fatalf("invalid source binding accepted: %+v", result)
	}
}
