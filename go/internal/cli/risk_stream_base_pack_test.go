package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

func TestRiskStreamPackedBaseCLI(t *testing.T) {
	dir := t.TempDir()
	path, policyPath := filepath.Join(dir, "refund.db"), filepath.Join(dir, "policy.json")
	raw, policy := readRefundPolicy(t)
	if err := os.WriteFile(policyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	invoke := func(flags ...string) ([]byte, error) {
		args := []string{"stream", "--policy", policyPath, "--db", path, "--region", "eu-demo",
			"--environment", "prod-sim", "--connector", "refund-shared"}
		var out bytes.Buffer
		err := runRisk(append(args, flags...), &out, io.Discard)
		return out.Bytes(), err
	}
	if _, err := invoke("--repack-task-base"); err == nil {
		t.Fatal("base maintenance created missing database")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("base maintenance left a database initialized")
	}
	store := seedRefundIndex(t, path)
	if _, err := store.BuildCompactTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := stream.Open(path, policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	revoke := refundExport(t, policy, "business-approvals", "late-revoke", historyTime("10:13:00"), []any{
		map[string]any{"event_id": "late-revoke", "task_id": "T-17", "authorization_id": "approval-T-17",
			"decision": "revoked", "fields": nil, "observed_at": historyTime("10:00:30")},
	})
	commit := appendRefund(t, store, "business-approvals", revoke)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := invoke("--repack-task-tail"); err != nil {
		t.Fatal(err)
	}
	query := []string{"--task", "T-17", "--at", "2026-12-20T10:10:00Z", "--known-at", "2026-12-20T10:13:00Z", "--checked-digest"}
	want, err := invoke(query...)
	if err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{{"--build-task-index"}, {"--repack-task-directory"}, {"--repack-task-tail"},
		{"--task", "T-17"}, {"--input", "-"}, {"--workers", "1"}, {"--checked-digest"}, {"--reuse-tail"}} {
		if raw, err := invoke(append([]string{"--repack-task-base"}, flags...)...); err == nil || len(raw) != 0 {
			t.Fatal("maintenance accepted another action", flags)
		}
	}
	var report stream.TaskBaseReport
	if raw, err := invoke("--repack-task-base"); err != nil || json.Unmarshal(raw, &report) != nil ||
		report.Schema != "catchclaw.refund-task-base-pack/v1" || report.Generation != commit.Generation ||
		report.Base != commit.Generation-1 || report.Tasks == 0 || report.Segments == 0 || report.Bytes == 0 ||
		!report.PreservedTail || report.PayloadDigest == "" || report.DirectoryDigest == "" {
		t.Fatalf("unexpected maintenance report: %s %v", raw, err)
	}
	t.Logf("prepared %d tasks, %d segments, %d payload bytes, %d directory bytes", report.Tasks, report.Segments, report.Bytes, report.DirectoryBytes)
	if got, err := invoke(query...); err != nil || !bytes.Equal(got, want) {
		t.Fatal("normal checked page changed after base maintenance", err)
	}
	reader, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var timing stream.QueryTiming
	if _, err := reader.QueryWithOptions(t.Context(), "T-17", historyTime("10:10:00"), historyTime("10:13:00"),
		stream.QueryOptions{CompareFull: true, Timing: &timing}); err != nil || timing.Path != "tail" ||
		timing.TaskBasePackState != "read" || timing.TailPackState != "read" || timing.TailState != "" || timing.TaskCompactState == "" {
		t.Fatal("ordinary reader did not use both verified physical layouts", timing, err)
	}
	if _, err := reader.RepackTaskBase(t.Context()); err == nil {
		t.Fatal("read-only store accepted maintenance")
	}
}

// Explicit opt-in maintenance for a distinct, closed synthetic scale copy.
// The original reference and any timed query file must not be passed here.
func TestRepackRefundBasePack(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_BASE_PACK_COPY")
	if path == "" {
		t.Skip("select a dedicated base-reference-428.db copy")
	}
	if filepath.Base(path) != "base-reference-428.db" {
		t.Fatal("repacking requires the separate base-reference-428.db copy")
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		t.Fatal("base maintenance requires a separate regular file", err)
	}
	policyPath := filepath.Join("..", "..", "..", "examples", "enterprise", "behavior", "demo", "import-policy.json")
	args := []string{"stream", "--policy", policyPath, "--db", path, "--region", "eu-demo",
		"--environment", "prod-sim", "--connector", "refund-shared", "--repack-task-base"}
	var output bytes.Buffer
	start := time.Now()
	if err := runRisk(args, &output, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report stream.TaskBaseReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || report.Generation != mixedBase+mixedWrites ||
		report.Base != mixedBase || report.Tasks != 20_000 || report.Segments != 35 ||
		report.Bytes != 71_513_865 || report.DirectoryBytes != 1_440 || !report.PreservedTail {
		t.Fatalf("unexpected scale base pack or missing pre-existing packed tail: %s %v", output.String(), err)
	}
	t.Logf("maintenance_ms=%.3f report=%s", ms(time.Since(start)), output.String())
}

// Independent touched-task witness, outside the timed pairs. It verifies
// the ordinary new base and previously packed tail, then compares the event
// index and independent full replay against both ordinary page encoders.
func TestVerifyRefundBasePack(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_BASE_PACK_VERIFY_COPY")
	if path == "" {
		t.Skip("select the closed base-reference-428.db for read-only full replay")
	}
	if filepath.Base(path) != "base-reference-428.db" {
		t.Fatal("verification requires the separate base-reference-428.db copy")
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		t.Fatal("verification requires a separate regular file", err)
	}
	_, policy := readRefundPolicy(t)
	store, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at, task := historyTime("10:10:00"), scaleTask(3800)
	var timing stream.QueryTiming
	got, err := store.QueryWithOptions(t.Context(), task, at, at, stream.QueryOptions{Timing: &timing})
	if err != nil || got.Generation != mixedBase+mixedWrites || got.SelectedFacts != 101 ||
		timing.Path != "tail" || timing.TaskBasePackState != "read" || timing.TailPackState != "read" ||
		timing.TailState != "" || timing.TaskCompactState == "" {
		t.Fatal("touched witness did not select both independent physical layouts", got.Generation, timing, err)
	}
	t.Logf("task=%s compact=%s base=%s tail=%s payload_ms=%.4f scan_ms=%.4f boundary_ms=%.4f",
		task, timing.TaskCompactState, timing.TaskBasePackState, timing.TailPackState,
		ms(timing.TaskPayload), ms(timing.TailScan), ms(timing.TailBoundary))
	checkRefundPhaseReplay(t, store, 3800, mixedBase+mixedWrites, 1_000_109)
}
