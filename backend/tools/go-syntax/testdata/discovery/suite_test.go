package suite_test

import (
	"os"
	check "testing"
)

func TestMain(m *check.M) { os.Exit(m.Run()) }

func TestΔ(t *check.T) {
	if len("π") != 2 {
		t.Fatal("unexpected UTF-8 length")
	}
}

func BenchmarkLength(b *check.B) {
	for b.Loop() {
		_ = len("π")
	}
}

func FuzzLength(f *check.F) {
	f.Add("π")
	f.Fuzz(func(t *check.T, s string) {
		if len(s) < len([]rune(s)) {
			t.Fatal("invalid byte count")
		}
	})
}
