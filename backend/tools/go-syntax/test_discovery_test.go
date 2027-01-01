package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func discoverFixture(t *testing.T, path, source string) *testDiscovery {
	t.Helper()
	input := testRequest(source)
	input.Path = path
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	report := runTestDiscovery(bytes.NewReader(raw))
	if report.Status != "PARSED" || report.TestDiscovery == nil || report.Executed ||
		report.Path != path || report.Revision != input.Revision || report.Digest != input.Digest ||
		report.Bytes != len(source) || len(report.Imports) != 0 || len(report.Declarations) != 0 {
		t.Fatalf("unexpected discovery report: %+v", report)
	}
	result := report.TestDiscovery
	if result.RuntimeCoverage != "NOT_MEASURED" || result.BuildSelection != "NOT_EVALUATED" ||
		result.PackageIdentity != "NOT_VERIFIED" {
		t.Fatalf("unsupported conclusion: %+v", result)
	}
	if result.Status != "SCANNED" && (result.TestingImport != nil || result.Harness != nil ||
		len(result.Candidates) != 0 || result.Reason == "") {
		t.Fatalf("incomplete observations must withhold evidence: %+v", result)
	}
	return result
}

func TestDiscoveryRealSuite(t *testing.T) {
	source, err := os.ReadFile("testdata/discovery/suite_test.go")
	if err != nil {
		t.Fatal(err)
	}
	result := discoverFixture(t, "suite_test.go", string(source))
	if result.Status != "SCANNED" || result.TestingImport == nil || result.Harness == nil ||
		len(result.Candidates) != 3 {
		t.Fatalf("expected three candidate declarations and one harness: %+v", result)
	}
	slice := func(r testRange) string { return string(source[r.StartByte:r.EndByte]) }
	if slice(*result.TestingImport) != `check "testing"` ||
		slice(*result.Harness) != "func TestMain(m *check.M) { os.Exit(m.Run()) }" {
		t.Fatal("incorrect testing import or TestMain span")
	}
	for i, kind := range []string{"TEST", "BENCHMARK", "FUZZ"} {
		item := result.Candidates[i]
		if item.Kind != kind || !strings.HasPrefix(slice(item.testRange),
			[]string{"func TestΔ(", "func BenchmarkLength(", "func FuzzLength("}[i]) {
			t.Fatalf("incorrect declaration: %+v", item)
		}
	}
}

func TestDiscoveryPhysicalUTF8RangesAndNameBoundaries(t *testing.T) {
	header := "package sample\r\n// π📦\r\nimport \"testing\"\r\n//line forged.go:990\r\n"
	first := "func TestΔ(t *testing.T) {\r\n panic(\"do not execute\")\r\n}"
	source := header + first + "\r\n" + `
func Testδ(*testing.T) {}
func Testing(*testing.T) {}
func (s Suite) TestReceiver(*testing.T) {}
func helper() { TestLocal := func(*testing.T) {}; _ = TestLocal }
func Test(*testing.T) {}
func TestMain(*testing.T) {}
func Test_1(*testing.T) {}
`
	d := discoverFixture(t, "π/suite_test.go", source)
	if d.Status != "SCANNED" || len(d.Candidates) != 4 || d.Harness != nil {
		t.Fatalf("unexpected test name boundary: %+v", d)
	}
	if d.Candidates[0].testRange != (testRange{len(header), len(header) + len(first), 5, 7}) ||
		d.TestingImport == nil || d.TestingImport.StartLine != 3 {
		t.Fatalf("forged or UTF-16 location: %+v", d)
	}
	for i, name := range []string{"TestΔ", "Test", "TestMain", "Test_1"} {
		item := d.Candidates[i]
		if item.Kind != "TEST" || !strings.HasPrefix(source[item.StartByte:item.EndByte], "func "+name+"(") {
			t.Fatalf("unexpected test: %+v", item)
		}
	}
}

func TestDiscoveryWithholdsUnsupportedOrConflictingDeclarations(t *testing.T) {
	header := "package sample\nimport \"testing\"\nfunc TestOK(*testing.T) {}\n"
	for _, invalid := range []string{
		"func TestOK(*testing.T) {}", "var testing int", "type testing int", "const TestOK = 1",
		"func TestBad[T any](*testing.T) {}", "func TestBad(*testing.T) int {return 1}",
		"func TestBad(t, u *testing.T) {}", "func TestBad(*testing.T, int) {}",
		"func TestBad(...*testing.T) {}", "func TestBad(*testing.T)", "func TestBad(testing.T) {}",
		"func TestBad() {}", "func TestBad(*other.T) {}", "func BenchmarkBad(*testing.T) {}",
		"func FuzzBad(*testing.B) {}", "func TestMain(*testing.B) {}", "func Example() {}",
		"func TestMain(*testing.M) {}\nfunc TestMain(*testing.M) {}",
	} {
		if d := discoverFixture(t, "suite_test.go", header+invalid); d.Status != "INCOMPLETE" {
			t.Fatalf("accepted %s: %+v", invalid, d)
		}
	}
}

func TestDiscoveryRequiresUnambiguousTestingImport(t *testing.T) {
	for _, imports := range []string{
		"", `import "example.com/testing"`, `import testing "example.com/helper"`,
		`import _ "testing"`, `import . "testing"`, `import t "testing"`,
		`import ("testing"; "example.com/testing")`, `import ("testing"; alias "testing")`,
		`import ("testing"; . "example.com/helpers")`, `import ("testing"; "C")`,
	} {
		source := "package sample\n" + imports + "\nfunc TestCase(*testing.T) {}"
		if d := discoverFixture(t, "suite_test.go", source); d.Status != "INCOMPLETE" {
			t.Fatalf("accepted %s: %+v", imports, d)
		}
	}
	empty := "package sample\n// func TestIgnored(*testing.T) {}\nconst label = \"func TestOther()\""
	if d := discoverFixture(t, "suite_test.go", empty); d.Status != "SCANNED" || len(d.Candidates) != 0 {
		t.Fatalf("comment or string classified as test: %+v", d)
	}
	for _, path := range []string{"app.go", ".suite_test.go", "sub/_suite_test.go"} {
		if d := discoverFixture(t, path, empty); d.Status != "NOT_ASSESSED" {
			t.Fatalf("outside test filename profile: %+v", d)
		}
	}
}

func TestDiscoveryBudgetBoundary(t *testing.T) {
	var source strings.Builder
	source.WriteString("package sample\nimport \"testing\"\n")
	for i := 0; i < maxTestCandidates; i++ {
		fmt.Fprintf(&source, "func Test%d(*testing.T) {}\n", i)
	}
	atLimit := discoverFixture(t, "suite_test.go", source.String())
	if atLimit.Status != "SCANNED" || len(atLimit.Candidates) != 256 {
		t.Fatalf("incorrect candidate limit: %+v", atLimit)
	}
	source.WriteString("func FuzzMore(*testing.F) {}")
	if d := discoverFixture(t, "suite_test.go", source.String()); d.Status != "TRUNCATED" {
		t.Fatalf("overflow retained: %+v", d)
	}
}

func TestDiscoveryKeepsRequestAndParserFailuresDistinct(t *testing.T) {
	for _, scenario := range []struct{ source, status string }{
		{"package sample\nfunc TestBroken(", "FAILED"},
		{"package sample\n\xff", "BLOCKED"},
		{"package sample\n" + strings.Repeat(" ", maxSource), "BLOCKED"},
		{"package sample\n" + strings.Repeat("var x = 1\n", 26000), "TRUNCATED"},
	} {
		input := testRequest(scenario.source)
		input.Path = "broken_test.go"
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		result := runTestDiscovery(bytes.NewReader(raw))
		if result.Status != scenario.status || result.TestDiscovery != nil || result.Executed {
			t.Fatalf("unexpected parser failure: %+v", result)
		}
	}
}
