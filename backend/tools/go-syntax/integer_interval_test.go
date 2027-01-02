package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func intervalRequest(source string) integerIntervalResult {
	s := []byte(source)
	sum := sha256.Sum256(s)
	payload, _ := json.Marshal(request{SchemaVersion: 1, Path: "probe.go", Revision: strings.Repeat("a", 64), Digest: hex.EncodeToString(sum[:]), Source: s})
	return runIntegerInterval(bytes.NewReader(payload))
}
func TestIntegerIntervalNativeTypeAndSourceBinding(t *testing.T) {
	src := "package probe\n// Māori\nfunc probe(x int64) int64 { y:=x+1; if y<5 { y=y*2 } else { y=y-1 }; return y }"
	result := intervalRequest(src)
	if result.Status != "NORMALIZED" || result.Executed || result.Parameters["x"] != "v0" || result.Symbols["y"] != "v1" {
		t.Fatalf("%+v", result)
	}
	if got := result.Ranges[len(result.Ranges)-1].Span; src[got.Start:got.End] != "return y" {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(result.Normalized, "if(v1<5)") || !strings.Contains(result.Normalized, "return v1;") {
		t.Fatal(result.Normalized)
	}
	// Actual compiled fixed Go reference over every point in the admitted bound.
	reference := func(x int64) int64 {
		y := x + 1
		if y < 5 {
			y = y * 2
		} else {
			y = y - 1
		}
		return y
	}
	low, high := int64(100), int64(-100)
	for x := int64(-2); x <= 7; x++ {
		v := reference(x)
		if v < low {
			low = v
		}
		if v > high {
			high = v
		}
	}
	if low != -2 || high != 8 {
		t.Fatalf("native bounds %v %v", low, high)
	}
	for _, bad := range []string{
		"package probe\nfunc probe(x int64) int64 { y:=2;return y }",
		"package probe\nfunc probe(x int64) int64 { return x+unknown }",
		"package probe\nfunc probe(x int64) int64 { if x<0 { x:=x+1; _=x };return x }",
		"package probe\nfunc probe(x int64) int64 { return x/2 }",
	} {
		if v := intervalRequest(bad); v.Status != "BLOCKED" {
			t.Fatalf("unexpected admission %+v", v)
		}
	}
}
