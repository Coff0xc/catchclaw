package workbench

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// A Go test binary has no standalone workbench main. Mirror only the fixed
// reader invocation, leaving normal production and test arguments untouched.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "--recovery" && os.Args[2] == recoveryWorker {
		if err := Run(os.Args[1:], os.Stdout, io.Discard); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type recoveryFixture struct {
	root, source, policy, secret string
	tokens                       map[string]string
	original                     snapshot
}

func recoveryWorkspace(t *testing.T) recoveryFixture {
	t.Helper()
	root := t.TempDir()
	policy, tokens := makePolicy(t)
	f := recoveryFixture{root: root, source: filepath.Join(root, "source"), policy: policy, tokens: tokens, secret: filepath.Join(root, "current.token")}
	if err := os.WriteFile(f.secret, []byte(tokens["admin"]+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := newSession(f.source, policy)
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	post := func(role, path, body string) {
		t.Helper()
		if res := protectedRequest(h, tokens[role], "POST", path, body); res.Code != 200 {
			t.Fatalf("fixture %s %d %.200s", path, res.Code, res.Body.String())
		}
	}
	post("operator", "/api/sample", "")
	post("operator", "/api/analysis/catalog/sample", "")
	id := subjectID(t, s, "support-mcp")
	post("reviewer", "/api/cases/"+id+"/verify/follow", "")
	if res := postedCheck(h, tokens["operator"], "/api/checks", `{"action":"change","request_id":"change-41"}`); res.Code != 200 {
		t.Fatalf("fixture dispatch %d %.200s", res.Code, res.Body.String())
	}
	f.original = s.read()
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f recoveryFixture) args(action, source, target, digest string) []string {
	args := []string{action, "--source", source, "--target", target, "--access", f.policy, "--token-file", f.secret, "--tenant", "example-enterprise", "--region", "eu-demo", "--environment", "prod-sim"}
	if digest != "" {
		args = append(args, "--expect", digest)
	}
	return args
}

func loadRecoveryBytes(t *testing.T, dir, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustRecover(t *testing.T, args []string) recoveryReport {
	t.Helper()
	var out bytes.Buffer
	if err := Run(append([]string{"--recovery"}, args...), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var r recoveryReport
	if json.Unmarshal(out.Bytes(), &r) != nil || r.Mode != "synthetic" || r.Action != args[0] || !r.Verified || r.SchedulerStarted || !evidence.IsHash(r.Digest) || r.Bytes == 0 {
		t.Fatal("invalid recovery report")
	}
	if bytes.Contains(out.Bytes(), []byte("workspace.db")) || bytes.Contains(out.Bytes(), []byte("local-admin")) || bytes.Contains(out.Bytes(), []byte("support-mcp")) {
		t.Fatal("raw data disclosed")
	}
	return r
}

func TestRecoveryClosedWorkspaceRestoresExactly(t *testing.T) {
	f := recoveryWorkspace(t)
	source := loadRecoveryBytes(t, f.source, localJournalFile)
	backup, clone, target := filepath.Join(f.root, "backup"), filepath.Join(f.root, "repeat"), filepath.Join(f.root, "restored")
	result := mustRecover(t, f.args("backup", f.source, backup, ""))
	repeated := mustRecover(t, f.args("backup", f.source, clone, ""))
	raw := loadRecoveryBytes(t, backup, recoveryFile)
	if result != repeated || result.Digest != evidence.HashBytes(raw) || !bytes.Equal(raw, loadRecoveryBytes(t, clone, recoveryFile)) || !bytes.Equal(source, loadRecoveryBytes(t, f.source, localJournalFile)) {
		t.Fatal("backup changed source or depended on physical layout")
	}
	if result.Sequence != f.original.sequence || result.Head != f.original.head || result.Cases != len(f.original.Cases) || result.Originals != len(f.original.Artifacts) || result.Analyses != 1 || result.DispatchEvents == 0 {
		t.Fatalf("unexpected backup counts %+v", result)
	}
	for _, token := range f.tokens {
		if bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(evidence.HashBytes([]byte(token)))) || bytes.Contains(raw, []byte(accessSchema)) {
			t.Fatal("credential or policy in snapshot")
		}
	}
	restored := mustRecover(t, f.args("restore", backup, target, result.Digest))
	result.Action = "restore"
	if result != restored || !bytes.Equal(raw, loadRecoveryBytes(t, backup, recoveryFile)) {
		t.Fatal("records diverged during restore or backup changed")
	}
	for _, dir := range []string{backup, target} {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 || entries[0].IsDir() {
			t.Fatal("unexpected publication files")
		}
	}
	s, err := newSession(target, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	state := s.read()
	if state.head != f.original.head || state.sequence != f.original.sequence || len(state.Cases) != len(f.original.Cases) || len(state.runs) == 0 || s.checkState.Enabled || s.checkState.Round != 1 {
		t.Fatal("restart lost records or repeated work")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	after := mustRecover(t, f.args("backup", target, filepath.Join(f.root, "after-restart"), ""))
	if after.Digest != result.Digest || !bytes.Equal(source, loadRecoveryBytes(t, f.source, localJournalFile)) {
		t.Fatal("restart changed live contents")
	}
	t.Logf("scope %s, entries %d, cases %d, originals %d, analyses %d, dispatch events %d, snapshot %d bytes", result.Scope.TenantID, result.Sequence, result.Cases, result.Originals, result.Analyses, result.DispatchEvents, result.Bytes)
}

func TestRecoveryOmitsDeletedPages(t *testing.T) {
	f := recoveryWorkspace(t)
	db, err := bolt.Open(filepath.Join(f.source, localJournalFile), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte("obsolete-export-" + strings.Repeat("Z", 128))
	if err := db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(analysisBucket).Put([]byte("deleted"), bytes.Repeat(marker, 1024))
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error { return tx.Bucket(analysisBucket).Delete([]byte("deleted")) }); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(loadRecoveryBytes(t, f.source, localJournalFile), marker) {
		t.Fatal("fixture lacks historical bytes")
	}
	backup := filepath.Join(f.root, "backup")
	result := mustRecover(t, f.args("backup", f.source, backup, ""))
	target := filepath.Join(f.root, "restored")
	mustRecover(t, f.args("restore", backup, target, result.Digest))
	if bytes.Contains(loadRecoveryBytes(t, backup, recoveryFile), marker) || bytes.Contains(loadRecoveryBytes(t, target, localJournalFile), marker) {
		t.Fatal("copied a deleted value")
	}
}

// The explicit smoke test compiles the real standalone binary in a test-owned
// directory. Nothing from a user path is executable and no server is started.
func TestRecoveryStandalone(t *testing.T) {
	if os.Getenv("CATCHCLAW_RECOVERY_SMOKE") != "1" {
		t.Skip("opt-in standalone binary drill")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	f := recoveryWorkspace(t)
	exe := filepath.Join(f.root, "workbench.exe")
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", exe, "../../../cmd/catchclaw-workbench")
	build.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off")
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}
	evaluate := func(args []string) recoveryReport {
		t.Helper()
		body, err := exec.CommandContext(ctx, exe, append([]string{"--recovery"}, args...)...).Output()
		if err != nil {
			t.Fatal(err)
		}
		var report recoveryReport
		if json.Unmarshal(body, &report) != nil || !report.Verified || report.SchedulerStarted || report.Head != f.original.head {
			t.Fatal("invalid standalone recovery result")
		}
		return report
	}
	backup, target := filepath.Join(f.root, "backup"), filepath.Join(f.root, "new")
	before := loadRecoveryBytes(t, f.source, localJournalFile)
	first := evaluate(f.args("backup", f.source, backup, ""))
	after := evaluate(f.args("restore", backup, target, first.Digest))
	replay := evaluate(f.args("backup", target, filepath.Join(f.root, "reopened"), ""))
	first.Action = "restore"
	if first != after || replay.Digest != first.Digest || !bytes.Equal(before, loadRecoveryBytes(t, f.source, localJournalFile)) {
		t.Fatal("standalone replay diverged")
	}
	t.Logf("verified standalone backup / restore / reopen with %d bytes, %d entries, %d events", after.Bytes, after.Sequence, after.DispatchEvents)
}
