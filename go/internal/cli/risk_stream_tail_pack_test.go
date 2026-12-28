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

func TestRiskStreamPackedTailCLI(t *testing.T) {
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
	if _, err := invoke("--repack-task-tail"); err == nil {
		t.Fatal("tail maintenance created a missing database")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("tail maintenance left a database initialized")
	}
	store := seedRefundIndex(t, path)
	if _, err := store.BuildCompactTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := invoke("--repack-task-tail"); err == nil {
		t.Fatal("maintenance accepted an empty tail")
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
	query := []string{"--task", "T-17", "--at", "2026-12-20T10:10:00Z", "--known-at", "2026-12-20T10:13:00Z", "--checked-digest"}
	want, err := invoke(query...)
	if err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{{"--build-task-index"}, {"--repack-task-directory"}, {"--task", "T-17"}, {"--input", "-"}, {"--workers", "1"}, {"--checked-digest"}, {"--reuse-tail"}} {
		if raw, err := invoke(append([]string{"--repack-task-tail"}, flags...)...); err == nil || len(raw) != 0 {
			t.Fatal("maintenance accepted another action", flags)
		}
	}
	var report stream.TaskTailReport
	if raw, err := invoke("--repack-task-tail"); err != nil || json.Unmarshal(raw, &report) != nil ||
		report.Schema != "catchclaw.refund-task-tail-pack/v1" || report.Generation != commit.Generation || report.Base != commit.Generation-1 ||
		report.Runs != 1 || report.Facts != 1 || report.Bytes == 0 {
		t.Fatalf("unexpected maintenance report: %s %v", raw, err)
	}
	if got, err := invoke(query...); err != nil || !bytes.Equal(got, want) {
		t.Fatal("normal checked historical page changed after tail maintenance", err)
	}
	// An ordinary command restart must use the prepared, verified pack while
	// keeping the read method and full replay digest unchanged.
	reader, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var timing stream.QueryTiming
	if _, err := reader.QueryWithOptions(t.Context(), "T-17", historyTime("10:10:00"), historyTime("10:13:00"), stream.QueryOptions{CompareFull: true, Timing: &timing}); err != nil || timing.Path != "tail" || timing.TailPackState != "read" || timing.TailState != "" || timing.TaskCompactState == "" {
		t.Fatal("ordinary reader did not select the verified independent layout", timing, err)
	}
}

// The scale experiment may explicitly prepare only its independent candidate
// copy. No original reference or timed disposable input is a maintenance
// target. The caller retains the original/migrated whole-file witnesses.
func TestRepackRefundTailPack(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_TAIL_PACK_COPY")
	if path == "" {
		t.Skip("select a dedicated tail-reference-428.db copy")
	}
	if filepath.Base(path) != "tail-reference-428.db" {
		t.Fatal("repacking requires the separate tail-reference-428.db copy")
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		t.Fatal("tail maintenance requires a separate regular file", err)
	}
	policyPath := filepath.Join("..", "..", "..", "examples", "enterprise", "behavior", "demo", "import-policy.json")
	args := []string{"stream", "--policy", policyPath, "--db", path, "--region", "eu-demo",
		"--environment", "prod-sim", "--connector", "refund-shared", "--repack-task-tail"}
	var output bytes.Buffer
	start := time.Now()
	if err := runRisk(args, &output, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report stream.TaskTailReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || report.Generation != mixedBase+mixedWrites || report.Base != mixedBase ||
		report.Runs != mixedWrites || report.Facts != mixedWrites*mixedPerWrite || report.Bytes <= 0 {
		t.Fatalf("unexpected scale tail pack: %s %v", output.String(), err)
	}
	t.Logf("maintenance_ms=%.3f report=%s", ms(time.Since(start)), output.String())
}

// This optional independent witness is deliberately a touched task from the
// third frozen arm. It runs outside timed queries, after the copy experiment.
func TestVerifyRefundTailPack(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_TAIL_PACK_VERIFY_COPY")
	if path == "" {
		t.Skip("select the closed tail-reference-428.db for read-only full replay")
	}
	if filepath.Base(path) != "tail-reference-428.db" {
		t.Fatal("verification requires the separate tail-reference-428.db copy")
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
	if err != nil || got.Generation != mixedBase+mixedWrites || got.SelectedFacts != 101 || timing.Path != "tail" || timing.TailPackState != "read" || timing.TailState != "" || timing.TaskCompactState == "" {
		t.Fatal("touched witness did not use the independent physical tail", got.Generation, timing, err)
	}
	t.Logf("task=%s compact=%s packed=%s scan_ms=%.4f boundary_ms=%.4f", task, timing.TaskCompactState, timing.TailPackState, ms(timing.TailScan), ms(timing.TailBoundary))
	checkRefundPhaseReplay(t, store, 3800, mixedBase+mixedWrites, 1_000_109)
}
