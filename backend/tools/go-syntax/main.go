// The TestLab Go parser reads a bounded, immutable source request from stdin.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	toolchain = "go1.27.5"
	maxSource = 1024 * 1024
	maxInput  = 2 * maxSource
	maxOutput = 384 * 1024
	maxNodes  = 100000
)

var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

type request struct {
	SchemaVersion int    `json:"schemaVersion"`
	Path          string `json:"path"`
	Revision      string `json:"revisionSha256"`
	Digest        string `json:"sourceSha256"`
	Source        []byte `json:"sourceBase64"`
}

type declaration struct {
	Kind      string `json:"kind"`
	Name      string `json:"name,omitempty"`
	StartByte int    `json:"startByte"`
	EndByte   int    `json:"endByte"`
	StartLine int    `json:"startLine"`
	EndLine   int    `json:"endLine"`
}

type report struct {
	SchemaVersion  int                    `json:"schemaVersion"`
	Status         string                 `json:"status"`
	Reason         string                 `json:"reason,omitempty"`
	Language       string                 `json:"language"`
	Toolchain      string                 `json:"toolchain"`
	Path           string                 `json:"sourcePath,omitempty"`
	Revision       string                 `json:"revisionSha256,omitempty"`
	Digest         string                 `json:"sourceSha256,omitempty"`
	Bytes          int                    `json:"sourceBytes"`
	Package        string                 `json:"packageName,omitempty"`
	Declarations   []declaration          `json:"declarations"`
	Imports        []string               `json:"imports"`
	Executed       bool                   `json:"executed"`
	Flow           *syntacticFlow         `json:"flow,omitempty"`
	Initialization *packageInitialization `json:"initialization,omitempty"`
	TestDiscovery  *testDiscovery         `json:"testDiscovery,omitempty"`
	Concurrency    *concurrencyEvidence   `json:"concurrency,omitempty"`
}

func blank() report {
	return report{SchemaVersion: 1, Language: "go", Toolchain: runtime.Version(),
		Declarations: []declaration{}, Imports: []string{}}
}

func validPath(path string) bool {
	if path == "" || len(path) > 4096 || !utf8.ValidString(path) || strings.Contains(path, "\\") {
		return false
	}
	for _, char := range path {
		if char < 32 || char == 127 {
			return false
		}
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return strings.HasSuffix(path, ".go")
}

func analyze(input request) report {
	return analyzeWithFlow(input, false)
}

func analyzeWithFlow(input request, flow bool) report {
	return analyzeModes(input, flow, false)
}

func parseSource(input request) (report, *ast.File, *token.FileSet) {
	result := blank()
	sum := sha256.Sum256(input.Source)
	if input.SchemaVersion != 1 || !validPath(input.Path) || !digestPattern.MatchString(input.Revision) ||
		input.Digest != hex.EncodeToString(sum[:]) || input.Source == nil ||
		len(input.Source) > maxSource || !utf8.Valid(input.Source) {
		result.Status, result.Reason = "BLOCKED", "INVALID_SOURCE_REQUEST"
		return result, nil, nil
	}
	result.Path, result.Revision, result.Digest, result.Bytes = input.Path, input.Revision, input.Digest, len(input.Source)
	positions := token.NewFileSet()
	file, err := parser.ParseFile(positions, input.Path, input.Source, parser.AllErrors|parser.SkipObjectResolution)
	if err != nil {
		result.Status, result.Reason = "FAILED", "GO_SYNTAX_ERROR"
		return result, nil, nil
	}
	visited := 0
	ast.Inspect(file, func(node ast.Node) bool {
		if node != nil && visited <= maxNodes {
			visited++
		}
		return visited <= maxNodes
	})
	if visited > maxNodes {
		result.Status, result.Reason = "TRUNCATED", "AST_NODE_BUDGET_EXCEEDED"
		return result, nil, nil
	}
	result.Status = "PARSED"
	return result, file, positions
}

func analyzeModes(input request, flow, initOrder bool) report {
	result, file, positions := parseSource(input)
	if file == nil {
		return result
	}
	result.Package = file.Name.Name

	for _, item := range file.Decls {
		start := positions.PositionFor(item.Pos(), false)
		end := positions.PositionFor(item.End(), false)
		decl := declaration{StartByte: start.Offset, EndByte: end.Offset, StartLine: start.Line, EndLine: end.Line}
		switch item := item.(type) {
		case *ast.FuncDecl:
			decl.Kind, decl.Name = "FUNCTION", item.Name.Name
			if item.Recv != nil {
				decl.Kind = "METHOD"
			}
		case *ast.GenDecl:
			decl.Kind = item.Tok.String()
		}
		result.Declarations = append(result.Declarations, decl)
	}
	for _, item := range file.Imports {
		path, err := strconv.Unquote(item.Path.Value)
		if err == nil {
			result.Imports = append(result.Imports, path)
		}
	}
	if flow {
		result.Flow = buildSyntacticFlow(file, positions)
	}
	if initOrder {
		result.Initialization = buildPackageInitialization(file, positions)
	}
	return result
}

func run(reader io.Reader) report {
	return runWithFlow(reader, false)
}

func readSourceRequest(reader io.Reader) (request, report) {
	result := blank()
	if runtime.Version() != toolchain {
		result.Status, result.Reason = "BLOCKED", "TOOLCHAIN_VERSION_MISMATCH"
		return request{}, result
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxInput+1))
	if err != nil || len(data) > maxInput {
		result.Status, result.Reason = "BLOCKED", "REQUEST_BUDGET_EXCEEDED"
		return request{}, result
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var input request
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
		result.Status, result.Reason = "BLOCKED", "INVALID_SOURCE_REQUEST"
		return request{}, result
	}
	return input, result
}

func runWithFlow(reader io.Reader, flow bool) report {
	input, result := readSourceRequest(reader)
	if result.Status != "" {
		return result
	}
	return analyzeModes(input, flow, false)
}

func runPackageInit(reader io.Reader) report {
	input, result := readSourceRequest(reader)
	if result.Status != "" {
		return result
	}
	return analyzeModes(input, false, true)
}

func emit(result report) []byte {
	data, _ := json.Marshal(result)
	if len(data) < maxOutput {
		return data
	}
	result.Status, result.Reason = "TRUNCATED", "OUTPUT_BUDGET_EXCEEDED"
	result.Flow, result.Initialization, result.TestDiscovery, result.Concurrency = nil, nil, nil, nil
	result.Declarations, result.Imports, result.Package = []declaration{}, []string{}, ""
	data, _ = json.Marshal(result)
	return data
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--privacy-file" {
		file, err := os.Open(os.Args[2])
		if err != nil {
			os.Exit(2)
		}
		defer file.Close()
		_ = json.NewEncoder(os.Stdout).Encode(runPrivacy(file))
		return
	}

	if len(os.Args) == 3 && os.Args[1] == "--security-file" {
		file, err := os.Open(os.Args[2])
		if err != nil {
			os.Exit(2)
		}
		defer file.Close()
		_ = json.NewEncoder(os.Stdout).Encode(runSecurity(file))
		return
	}

	if len(os.Args) == 3 && os.Args[1] == "--integer-interval-file" {
		file, err := os.Open(os.Args[2])
		if err != nil {
			os.Exit(2)
		}
		defer file.Close()
		_ = json.NewEncoder(os.Stdout).Encode(runIntegerInterval(file))
		return
	}

	if len(os.Args) == 2 && os.Args[1] == "--concurrency" {
		_, _ = os.Stdout.Write(append(emit(runConcurrency(os.Stdin)), '\n'))
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--test-discovery" {
		_, _ = os.Stdout.Write(append(emit(runTestDiscovery(os.Stdin)), '\n'))
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--submitted-bindings" {
		_ = json.NewEncoder(os.Stdout).Encode(runSubmittedTypesWithOptions(os.Stdin, true))
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--submitted-types" {
		_ = json.NewEncoder(os.Stdout).Encode(runSubmittedTypes(os.Stdin))
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--package-init" {
		_, _ = os.Stdout.Write(append(emit(runPackageInit(os.Stdin)), '\n'))
		return
	}
	result := runWithFlow(os.Stdin, len(os.Args) == 2 && os.Args[1] == "--control-flow")
	_, _ = os.Stdout.Write(append(emit(result), '\n'))
}
