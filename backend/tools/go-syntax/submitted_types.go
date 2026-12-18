package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxTypeFiles = 32
const maxTypeFileBytes = 64 * 1024
const maxTypeSetBytes = 512 * 1024
const maxTypeNodes = 20000
const maxTypeDiagnostics = 20

var packagePathPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]*(/[A-Za-z0-9][A-Za-z0-9._~-]*){0,16}$`)

type submittedTypeFile struct {
	Path   string `json:"path"`
	Digest string `json:"sourceSha256"`
	Source []byte `json:"sourceBase64"`
}

type submittedTypeRequest struct {
	SchemaVersion int                 `json:"schemaVersion"`
	Module        string              `json:"modulePath"`
	Revision      string              `json:"revisionSha256"`
	Files         []submittedTypeFile `json:"files"`
}

type typedFileEvidence struct {
	Path   string `json:"path"`
	Digest string `json:"sourceSha256"`
}

type packageTypeEvidence struct {
	Path   string `json:"packagePath"`
	Status string `json:"status"`
}

type submittedTypeDiagnostic struct {
	FileIndex  int `json:"fileIndex"`
	ByteOffset int `json:"byteOffset"`
	Line       int `json:"line"`
	ByteColumn int `json:"byteColumn"`
}

type submittedBindingLocation struct {
	FileIndex  int `json:"fileIndex"`
	ByteOffset int `json:"byteOffset"`
}

type submittedBinding struct {
	Use         submittedBindingLocation  `json:"use"`
	Declaration *submittedBindingLocation `json:"declaration"`
}

type submittedBindings struct {
	Status string             `json:"status"`
	Uses   []submittedBinding `json:"uses"`
}

type submittedTypeReport struct {
	SchemaVersion      int                       `json:"schemaVersion"`
	Status             string                    `json:"status"`
	Reason             string                    `json:"reason,omitempty"`
	Scope              string                    `json:"scope"`
	Toolchain          string                    `json:"toolchain"`
	Target             string                    `json:"target"`
	BuildSelection     string                    `json:"buildSelection"`
	Module             string                    `json:"modulePath,omitempty"`
	Revision           string                    `json:"revisionSha256,omitempty"`
	Files              []typedFileEvidence       `json:"files"`
	Packages           []packageTypeEvidence     `json:"packages"`
	Diagnostics        []submittedTypeDiagnostic `json:"diagnostics"`
	OmittedDiagnostics int                       `json:"omittedDiagnostics"`
	Executed           bool                      `json:"executed"`
	Bindings           *submittedBindings        `json:"bindings,omitempty"`
}

func blankSubmittedTypes(reason string) submittedTypeReport {
	return submittedTypeReport{SchemaVersion: 1, Status: "BLOCKED", Reason: reason,
		Scope: "EXPLICIT_SUBMITTED_GO_FILES", Toolchain: runtime.Version(), Target: "gc/amd64",
		BuildSelection: "NOT_EVALUATED", Files: []typedFileEvidence{}, Packages: []packageTypeEvidence{},
		Diagnostics: []submittedTypeDiagnostic{}}
}

type submittedPackage struct {
	files    []*ast.File
	checked  *types.Package
	status   string
	checking bool
}

// The importer only returns packages already checked from the submitted set.
// It never reads a module cache, imports host packages, or invokes go build.
type submittedPackageImporter map[string]*submittedPackage

func (packages submittedPackageImporter) Import(path string) (*types.Package, error) {
	if pkg := packages[path]; pkg != nil && pkg.status == "CHECKED" {
		return pkg.checked, nil
	}
	return nil, fmt.Errorf("import is outside checked submitted packages")
}

func internalImportAllowed(from, to string) bool {
	if i := strings.LastIndex(to+"/", "/internal/"); i >= 0 {
		base := to[:i]
		return from == base || strings.HasPrefix(from, base+"/")
	}
	return true
}

func checkSubmittedTypes(input submittedTypeRequest) submittedTypeReport {
	return checkSubmittedTypesWithOptions(input, false)
}

func checkSubmittedTypesWithOptions(input submittedTypeRequest, collectBindings bool) submittedTypeReport {
	result := blankSubmittedTypes("INVALID_SOURCE_REQUEST")
	if collectBindings {
		result.Bindings = &submittedBindings{Status: "NOT_APPLICABLE", Uses: []submittedBinding{}}
	}
	if input.SchemaVersion != 1 || len(input.Module) > 256 || !packagePathPattern.MatchString(input.Module) ||
		!digestPattern.MatchString(input.Revision) || len(input.Files) == 0 || len(input.Files) > maxTypeFiles {
		return result
	}
	seen := map[string]bool{}
	total := 0
	for _, file := range input.Files {
		total += len(file.Source)
		sum := sha256.Sum256(file.Source)
		if !validPath(file.Path) || strings.HasSuffix(file.Path, "_test.go") || seen[file.Path] ||
			len(file.Source) > maxTypeFileBytes || total > maxTypeSetBytes || file.Source == nil ||
			!utf8.Valid(file.Source) || hex.EncodeToString(sum[:]) != file.Digest {
			return result
		}
		seen[file.Path] = true
	}

	result.Module, result.Revision = input.Module, input.Revision
	files := slices.Clone(input.Files)
	slices.SortFunc(files, func(a, b submittedTypeFile) int { return strings.Compare(a.Path, b.Path) })
	fileIndex := make(map[string]int, len(files))
	for i, file := range files {
		fileIndex[file.Path] = i
		result.Files = append(result.Files, typedFileEvidence{Path: file.Path, Digest: file.Digest})
	}
	positions := token.NewFileSet()
	packages := submittedPackageImporter{}
	nodes := 0
	for _, file := range files {
		packagePath := input.Module
		if dir := path.Dir(file.Path); dir != "." {
			packagePath += "/" + dir
		}
		if !packagePathPattern.MatchString(packagePath) {
			result.Status, result.Reason = "UNSUPPORTED_LAYOUT", "INVALID_PACKAGE_DIRECTORY"
			return result
		}
		parsed, err := parser.ParseFile(positions, file.Path, file.Source, parser.SkipObjectResolution)
		if err != nil {
			result.Status, result.Reason = "SYNTAX_ERROR", "SUBMITTED_SOURCE_NOT_PARSED"
			return result
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			if node != nil && nodes <= maxTypeNodes {
				nodes++
			}
			return nodes <= maxTypeNodes
		})
		if nodes > maxTypeNodes {
			result.Status, result.Reason = "TRUNCATED", "AST_NODE_BUDGET_EXCEEDED"
			return result
		}
		if packages[packagePath] == nil {
			packages[packagePath] = &submittedPackage{}
		}
		pkg := packages[packagePath]
		if len(pkg.files) > 0 && pkg.files[0].Name.Name != parsed.Name.Name {
			result.Status, result.Reason = "UNSUPPORTED_LAYOUT", "PACKAGE_NAME_CONFLICT"
			return result
		}
		pkg.files = append(pkg.files, parsed)
	}

	const maxBindingUses = 2000
	var uses []submittedBinding
	truncated := false
	location := func(position token.Pos) *submittedBindingLocation {
		physical := positions.PositionFor(position, false)
		index, present := fileIndex[physical.Filename]
		if !present || !physical.IsValid() {
			return nil
		}
		return &submittedBindingLocation{FileIndex: index, ByteOffset: physical.Offset}
	}
	var check func(string) string
	check = func(packagePath string) string {
		pkg := packages[packagePath]
		if pkg == nil || pkg.checking {
			return "UNRESOLVED_IMPORTS"
		}
		if pkg.status != "" {
			return pkg.status
		}
		pkg.checking = true
		defer func() { pkg.checking = false }()
		for _, file := range pkg.files {
			for _, dependency := range file.Imports {
				target, err := strconv.Unquote(dependency.Path.Value)
				targetPackage := packages[target]
				if err != nil || !internalImportAllowed(packagePath, target) || targetPackage == nil ||
					targetPackage.files[0].Name.Name == "main" || check(target) != "CHECKED" {
					pkg.status = "UNRESOLVED_IMPORTS"
					return pkg.status
				}
			}
		}
		config := types.Config{Importer: packages, Sizes: types.SizesFor("gc", "amd64"), Error: func(err error) {
			native, ok := err.(types.Error)
			if ok && len(result.Diagnostics) < maxTypeDiagnostics {
				physical := positions.PositionFor(native.Pos, false)
				index, present := fileIndex[physical.Filename]
				if present && physical.IsValid() {
					result.Diagnostics = append(result.Diagnostics, submittedTypeDiagnostic{
						FileIndex: index, ByteOffset: physical.Offset, Line: physical.Line, ByteColumn: physical.Column,
					})
					return
				}
			}
			result.OmittedDiagnostics++
		}}
		var info *types.Info
		if collectBindings && !truncated {
			info = &types.Info{Uses: make(map[*ast.Ident]types.Object)}
		}
		checked, err := config.Check(packagePath, positions, pkg.files, info)
		if err != nil {
			pkg.status = "TYPE_ERRORS"
		} else {
			pkg.status, pkg.checked = "CHECKED", checked
			if info != nil {
				if len(uses)+len(info.Uses) > maxBindingUses {
					truncated = true
					uses = nil
				} else {
					for identifier, object := range info.Uses {
						use := location(identifier.Pos())
						if use != nil {
							uses = append(uses, submittedBinding{Use: *use, Declaration: location(object.Pos())})
						}
					}
				}
			}
		}
		return pkg.status
	}
	names := make([]string, 0, len(packages))
	for name := range packages {
		names = append(names, name)
	}
	slices.Sort(names)
	result.Status, result.Reason = "CHECKED", ""
	for _, name := range names {
		status := check(name)
		result.Packages = append(result.Packages, packageTypeEvidence{Path: name, Status: status})
		if status == "UNRESOLVED_IMPORTS" || (status == "TYPE_ERRORS" && result.Status == "CHECKED") {
			result.Status = status
		}
	}
	if collectBindings && result.Status == "CHECKED" {
		result.Bindings.Status = "RECORDED"
		if truncated {
			result.Bindings.Status = "TRUNCATED"
		} else if len(uses) > 0 {
			slices.SortFunc(uses, func(a, b submittedBinding) int {
				if a.Use.FileIndex != b.Use.FileIndex {
					return a.Use.FileIndex - b.Use.FileIndex
				}
				return a.Use.ByteOffset - b.Use.ByteOffset
			})
			result.Bindings.Uses = uses
		}
	}
	return result
}

func runSubmittedTypes(reader io.Reader) submittedTypeReport {
	return runSubmittedTypesWithOptions(reader, false)
}

func runSubmittedTypesWithOptions(reader io.Reader, collectBindings bool) submittedTypeReport {
	if runtime.Version() != toolchain {
		return blankSubmittedTypes("TOOLCHAIN_VERSION_MISMATCH")
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxInput+1))
	if err != nil || len(data) > maxInput {
		return blankSubmittedTypes("REQUEST_BUDGET_EXCEEDED")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var input submittedTypeRequest
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
		return blankSubmittedTypes("INVALID_SOURCE_REQUEST")
	}
	return checkSubmittedTypesWithOptions(input, collectBindings)
}
