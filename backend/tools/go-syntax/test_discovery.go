package main

import (
	"go/ast"
	"go/token"
	"io"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxTestCandidates = 256

type testRange struct {
	StartByte int `json:"startByte"`
	EndByte   int `json:"endByte"`
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine"`
}

type testCandidate struct {
	Kind string `json:"kind"`
	testRange
}

type testDiscovery struct {
	Status          string          `json:"status"`
	Reason          string          `json:"reason,omitempty"`
	BuildSelection  string          `json:"buildSelection"`
	PackageIdentity string          `json:"packageIdentity"`
	RuntimeCoverage string          `json:"runtimeCoverage"`
	TestingImport   *testRange      `json:"testingImport,omitempty"`
	Harness         *testRange      `json:"testMainHarness,omitempty"`
	Candidates      []testCandidate `json:"candidates"`
}

func discoveryResult(status, reason string) *testDiscovery {
	return &testDiscovery{Status: status, Reason: reason, BuildSelection: "NOT_EVALUATED",
		PackageIdentity: "NOT_VERIFIED", RuntimeCoverage: "NOT_MEASURED", Candidates: []testCandidate{}}
}

func runTestDiscovery(reader io.Reader) report {
	input, result := readSourceRequest(reader)
	if result.Status != "" {
		return result
	}
	result, file, positions := parseSource(input)
	if file != nil {
		result.TestDiscovery = discoverTests(input, file, positions)
	}
	return result
}

// Only the first rune after the prefix determines the Go test name boundary.
// Test, Test_1 and TestΔ are candidates, while Testing and Testδ are not.
func testPrefix(name, prefix string) bool {
	suffix, ok := strings.CutPrefix(name, prefix)
	if !ok || suffix == "" {
		return ok
	}
	first, _ := utf8.DecodeRuneInString(suffix)
	return !unicode.IsLower(first)
}

// Require a direct pointer to the file's imported testing qualifier. Bare
// names, aliases of the type itself and imported lookalikes are unassessed.
func testingParameter(fn *ast.FuncDecl, qualifier string) string {
	if qualifier == "" || fn.Body == nil || fn.Type.TypeParams != nil ||
		fn.Type.Results.NumFields() != 0 || fn.Type.Params.NumFields() != 1 {
		return ""
	}
	pointer, ok := fn.Type.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return ""
	}
	selector, ok := pointer.X.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	base, ok := selector.X.(*ast.Ident)
	if !ok || base.Name != qualifier {
		return ""
	}
	return selector.Sel.Name
}

func discoverTests(input request, file *ast.File, positions *token.FileSet) *testDiscovery {
	name := path.Base(input.Path)
	if !strings.HasSuffix(name, "_test.go") || name[0] == '.' || name[0] == '_' {
		return discoveryResult("NOT_ASSESSED", "OUTSIDE_TEST_FILE_PROFILE")
	}
	physical := func(node ast.Node) testRange {
		start, end := positions.PositionFor(node.Pos(), false), positions.PositionFor(node.End(), false)
		return testRange{start.Offset, end.Offset, start.Line, end.Line}
	}
	result := discoveryResult("SCANNED", "")
	qualifier := ""
	seen := make(map[string]bool)
	declare := func(name string) bool {
		if name == "_" {
			return true
		}
		if seen[name] {
			return false
		}
		seen[name] = true
		return true
	}
	for _, spec := range file.Imports {
		module, err := strconv.Unquote(spec.Path.Value)
		literal := physical(spec.Path)
		// Go strips CR characters in raw literals. Do not emit a shortened span.
		if err != nil || !utf8.ValidString(module) || module == "" || module == "C" ||
			string(input.Source[literal.StartByte:literal.EndByte]) != spec.Path.Value {
			return discoveryResult("INCOMPLETE", "UNMODELED_IMPORT")
		}
		local := path.Base(module)
		if spec.Name != nil {
			local = spec.Name.Name
		}
		if local == "." || !declare(local) {
			return discoveryResult("INCOMPLETE", "AMBIGUOUS_IMPORT")
		}
		if module == "testing" {
			if qualifier != "" || local == "_" {
				return discoveryResult("INCOMPLETE", "AMBIGUOUS_TESTING_IMPORT")
			}
			qualifier = local
			location := physical(spec)
			result.TestingImport = &location
		}
	}
	for _, decl := range file.Decls {
		if group, ok := decl.(*ast.GenDecl); ok {
			for _, spec := range group.Specs {
				switch typed := spec.(type) {
				case *ast.TypeSpec:
					if !declare(typed.Name.Name) {
						return discoveryResult("INCOMPLETE", "CONFLICTING_DECLARATION")
					}
				case *ast.ValueSpec:
					for _, id := range typed.Names {
						if !declare(id.Name) {
							return discoveryResult("INCOMPLETE", "CONFLICTING_DECLARATION")
						}
					}
				}
			}
			continue
		}
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil {
			continue
		}
		name := fn.Name.Name
		if name != "init" && !declare(name) {
			return discoveryResult("INCOMPLETE", "CONFLICTING_DECLARATION")
		}
		var kind, expected string
		switch {
		case testPrefix(name, "Test"):
			kind, expected = "TEST", "T"
		case testPrefix(name, "Benchmark"):
			kind, expected = "BENCHMARK", "B"
		case testPrefix(name, "Fuzz"):
			kind, expected = "FUZZ", "F"
		case testPrefix(name, "Example"):
			return discoveryResult("INCOMPLETE", "EXAMPLES_NOT_ASSESSED")
		default:
			continue
		}
		param := testingParameter(fn, qualifier)
		location := physical(fn)
		if name == "TestMain" && param == "M" {
			result.Harness = &location
			continue
		}
		if param != expected {
			return discoveryResult("INCOMPLETE", "UNVERIFIED_TEST_SIGNATURE")
		}
		if len(result.Candidates) >= maxTestCandidates {
			return discoveryResult("TRUNCATED", "CANDIDATE_BUDGET_EXCEEDED")
		}
		result.Candidates = append(result.Candidates, testCandidate{Kind: kind, testRange: location})
	}
	return result
}
