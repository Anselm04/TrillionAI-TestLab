package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestTypedChannelConcurrency(t *testing.T) {
	source := `package fixture
func worker(out chan<- int) { out <- 7; close(out) }
func run() int {
 // café
 c := make(chan int, 1)
 go worker(c)
 select { case v := <-c: return v; default: return 0 }
}`
	input := testRequest(source)
	observed := analyzeConcurrency(input)
	if observed.Status != "OBSERVED" || observed.Executed || observed.Concurrency == nil {
		t.Fatalf("%+v", observed)
	}
	var kinds []string
	for _, o := range observed.Concurrency.Operations {
		kinds = append(kinds, o.Kind)
		if o.StartByte < 0 || o.EndByte > len(source) || o.EndByte <= o.StartByte {
			t.Fatalf("invalid range %+v", o)
		}
		switch o.Kind {
		case "SEND":
			if o.Direction != "SEND_ONLY" || o.ElementType != "int" || source[o.StartByte:o.EndByte] != "out <- 7" {
				t.Fatal(o)
			}
		case "RECEIVE":
			if o.Direction != "BIDIRECTIONAL" || o.ElementType != "int" || source[o.StartByte:o.EndByte] != "<-c" {
				t.Fatal(o)
			}
		case "SELECT":
			if o.SelectCases != 2 || !o.HasDefault {
				t.Fatal(o)
			}
		case "GO_CALL":
			if o.Target != "worker" || o.TargetStartByte <= 0 {
				t.Fatal(o)
			}
		}
	}
	want := []string{"SEND", "CLOSE", "MAKE_CHANNEL", "GO_CALL", "SELECT", "RECEIVE"}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("%v != %v", kinds, want)
	}
	raw, _ := json.Marshal(input)
	if got := runConcurrency(bytes.NewReader(raw)); !reflect.DeepEqual(got, observed) {
		t.Fatal("worker protocol mismatch")
	}
}
func TestChannelNegativeControlsAndScope(t *testing.T) {
	for _, source := range []string{
		"package fixture\nfunc wrong(c <-chan int) {c <- 7}",
		"package fixture\nfunc wrong(c chan<- int) {<-c}",
		"package fixture\nfunc wrong(c <-chan int) {close(c)}",
		"package fixture\nfunc wrong(c chan int) {c <- true}",
	} {
		got := analyzeConcurrency(testRequest(source))
		if got.Status != "TYPE_ERRORS" || got.Concurrency != nil {
			t.Fatalf("%s: %+v", source, got)
		}
	}
	shadow := analyzeConcurrency(testRequest("package fixture\nfunc close(n int){}\nfunc work(){close(1)}"))
	if shadow.Status != "PARTIAL" || len(shadow.Concurrency.Operations) != 0 {
		t.Fatalf("%+v", shadow)
	}
	imported := analyzeConcurrency(testRequest("package fixture\nimport \"sync\"\nfunc work(){var m sync.Mutex;m.Lock()}"))
	if imported.Status != "BLOCKED" || imported.Concurrency != nil {
		t.Fatal(imported)
	}
	bad := testRequest("package fixture\nfunc work(){}")
	bad.Digest = "wrong"
	if analyzeConcurrency(bad).Status != "BLOCKED" {
		t.Fatal("changed identity accepted")
	}
}
func TestConcurrentFunctionVariableNotAttributedAsDirectDeclaration(t *testing.T) {
	got := analyzeConcurrency(testRequest("package fixture\nfunc f(){}\nfunc main(){x:=f;go x()}"))
	if got.Status != "PARTIAL" || len(got.Concurrency.Operations) != 1 || got.Concurrency.Operations[0].Kind != "GO_CALL_UNRESOLVED" {
		t.Fatalf("%+v", got)
	}
}

func TestTypedChannelClosedRuntimeFixture(t *testing.T) {
	// Independent execution of this test-authored fixed native fixture only.
	// Never execute submitted bytes from the worker.
	c := make(chan int, 1)
	var send chan<- int = c
	var receive <-chan int = c
	send <- 7
	close(send)
	select {
	case got, ok := <-receive:
		if got != 7 || !ok {
			t.Fatalf("unexpected buffered value %d %v", got, ok)
		}
	default:
		t.Fatal("buffered channel unexpectedly not ready")
	}
	if _, ok := <-receive; ok {
		t.Fatal("closed empty channel still open")
	}
	observed := analyzeConcurrency(testRequest("package fixture\nfunc f(c <-chan int) int {return <-c}"))
	if observed.Status != "OBSERVED" || observed.Concurrency.Operations[0].Direction != "RECEIVE_ONLY" {
		t.Fatal(observed)
	}
}
