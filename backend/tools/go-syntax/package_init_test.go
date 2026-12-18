package main

import (
	"strings"
	"testing"
)

func TestPackageInitializationRecordsSourceOrderWithoutEvaluating(t *testing.T) {
	typed := typedFile("init.go", `package sample
import _ "fmt"
const (
  first = 1
  second
)
var ready = first
var unset int
func (value named) init() {}
func init() { _ = ready }
func init() {}
type named int
`)
	input := request{SchemaVersion: 1, Path: typed.Path, Revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Digest: typed.Digest, Source: typed.Source}
	report := analyzeModes(input, false, true)
	if report.Status != "PARSED" || report.Initialization == nil || report.Initialization.Status != "RECORDED" ||
		report.Initialization.Values != "NOT_EVALUATED" || report.Initialization.Dependencies != "NOT_FOLLOWED" {
		t.Fatalf("expected unevaluated initialization: %+v", report.Initialization)
	}
	steps := report.Initialization.Steps
	if len(steps) != 5 || steps[0].Kind != "CONST" || steps[0].Names[0].Name != "first" ||
		steps[1].Kind != "CONST" || steps[1].Names[0].Name != "second" ||
		steps[2].Kind != "VAR" || steps[2].Names[0].Name != "ready" ||
		steps[3].Kind != "INIT_FUNCTION" || steps[4].Kind != "INIT_FUNCTION" {
		t.Fatalf("unexpected initialization order: %+v", steps)
	}
	if analyze(input).Initialization != nil || analyzeWithFlow(input, true).Initialization != nil {
		t.Fatal("syntax and control-flow reports must not include initialization evidence")
	}
}

func TestPackageInitializationClearsAStepBudgetOverflow(t *testing.T) {
	var source strings.Builder
	source.WriteString("package sample\n")
	for index := 0; index < maxInitSteps+1; index++ {
		source.WriteString("var v")
		source.WriteString(itoa(index))
		source.WriteString(" = 1\n")
	}
	typed := typedFile("init.go", source.String())
	report := analyzeModes(request{SchemaVersion: 1, Path: typed.Path, Revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Digest: typed.Digest, Source: typed.Source}, false, true)
	if report.Initialization == nil || report.Initialization.Status != "TRUNCATED" || len(report.Initialization.Steps) != 0 ||
		report.Initialization.Values != "NOT_EVALUATED" {
		t.Fatalf("step budget retained partial initialization: %+v", report.Initialization)
	}
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [16]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[index:])
}
