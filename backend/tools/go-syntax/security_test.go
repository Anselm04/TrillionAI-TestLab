package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func secRequest(source string) request {
	sum := sha256.Sum256([]byte(source))
	return request{SchemaVersion: 1, Path: "fixture.go", Revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Digest: hex.EncodeToString(sum[:]), Source: []byte(source)}
}
func TestEnrolledSecurityAPIBindings(t *testing.T) {
	source := `package fixture
import (e "os/exec"; "database/sql"; "net/http"; "crypto/md5"; "os")
func f(x string, db *sql.DB){e.Command("sh","-c",x); db.Query("select * from t where id=?",x); db.Query(x); http.Get(x); os.ReadFile(x); md5.Sum([]byte(x))}`
	r := analyzeSecurity(secRequest(source))
	if r.Status != "OBSERVED" || r.Executed || len(r.Findings) != 5 {
		t.Fatalf("%+v", r)
	}
	expected := []string{"DYNAMIC_SHELL_COMMAND_REVIEW", "DYNAMIC_SQL_TEXT_REVIEW", "DYNAMIC_OUTBOUND_URL_REVIEW", "DYNAMIC_FILE_PATH_REVIEW", "WEAK_DIGEST_API_REVIEW"}
	for i, f := range r.Findings {
		if f.Rule != expected[i] || f.StartByte < 0 || f.EndByte > len(source) || f.EndByte <= f.StartByte {
			t.Fatalf("%+v", f)
		}
	}
}
func TestSecurityShadowingAndUnsupported(t *testing.T) {
	good := `package fixture
import e "os/exec"
type local struct{}
func (local) Command(x string){}
func f(x string){const name="echo"; e.Command(name,x); {e:=local{};e.Command(x)}}`
	if r := analyzeSecurity(secRequest(good)); r.Status != "OBSERVED" || len(r.Findings) != 0 {
		t.Fatalf("%+v", r)
	}
	indirect := `package fixture
import "os/exec"
func f(x string){c:=exec.Command;c(x)}`
	if r := analyzeSecurity(secRequest(indirect)); r.Status != "OBSERVED" || len(r.Findings) != 1 || r.Findings[0].Rule != "INDIRECT_ENROLLED_API_REVIEW" {
		t.Fatalf("%+v", r)
	}
	for _, source := range []string{`package fixture
import "path/filepath"
func f(){filepath.Abs(".")}`, `package fixture
import . "os/exec"
func f(){Command("echo")}`} {
		if r := analyzeSecurity(secRequest(source)); r.Status != "BLOCKED" || len(r.Findings) != 0 {
			t.Fatalf("%+v", r)
		}
	}
	bad := `package fixture
import "os/exec"
func f(){exec.Command(1)}`
	if r := analyzeSecurity(secRequest(bad)); r.Status != "TYPE_ERRORS" || len(r.Findings) != 0 {
		t.Fatalf("%+v", r)
	}
}
