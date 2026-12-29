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
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestRiskStreamDenseSourcePreferenceCLI(t *testing.T) {
	ids := []string{scaleTask(0), "T-17", scaleTask(0)}
	f := newRefundBatchFiles(t, ids)
	store := seedRefundDelta(t, f.db)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	want := f.reference(t, ids, "--checked-digest")
	if got := f.reference(t, ids, "--checked-digest", "--read-dense-sources"); !bytes.Equal(got, want) {
		t.Fatal("single-task preference changed the ordinary checked page bytes")
	}
	f.check(t, want, "--checked-digest", "--read-dense-sources", "--workers", "2")
	for _, args := range [][]string{
		{"--build-task-index"}, {"--repack-source-headers"}, {"--task", "T-17", "--checkpoint"},
		{"--task", "T-17", "--input", "-"}, {"--tasks", f.tasks, "--reuse-tail", "--prepare-dynamic"},
	} {
		f.reject(t, append(args, "--read-dense-sources")...)
	}
}

func TestRiskStreamSourceHeaderLayoutCLI(t *testing.T) {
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
	if _, err := invoke("--repack-source-headers"); err == nil {
		t.Fatal("source maintenance created missing database")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("source maintenance left a database initialized")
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
	for _, flag := range []string{"--repack-task-tail", "--repack-task-base"} {
		if _, err := invoke(flag); err != nil {
			t.Fatal(err)
		}
	}
	query := []string{"--task", "T-17", "--at", "2026-12-20T10:10:00Z", "--known-at", "2026-12-20T10:13:00Z", "--checked-digest"}
	want, err := invoke(query...)
	if err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{{"--build-task-index"}, {"--repack-task-directory"}, {"--repack-task-tail"},
		{"--repack-task-base"}, {"--task", "T-17"}, {"--input", "-"}, {"--workers", "1"}, {"--checked-digest"}, {"--reuse-tail"}} {
		if raw, err := invoke(append([]string{"--repack-source-headers"}, flags...)...); err == nil || len(raw) != 0 {
			t.Fatal("source maintenance accepted another action", flags)
		}
	}
	var report stream.SourceHeaderLayoutReport
	if raw, err := invoke("--repack-source-headers"); err != nil || json.Unmarshal(raw, &report) != nil ||
		report.Schema != "catchclaw.refund-source-header-layout/v1" || report.Generation != commit.Generation ||
		report.Base != commit.Generation-1 || report.Runs == 0 || report.Runs != report.Clocks || report.Bytes == 0 ||
		!evidence.IsHash(report.Digest) || !report.PreservedCompact || !report.PreservedTail || !report.PreservedBase {
		t.Fatalf("unexpected source maintenance report: %s %v", raw, err)
	}
	t.Logf("source maintenance %d headers, %d clocks, %d original bytes, digest=%s", report.Runs, report.Clocks, report.Bytes, report.Digest)
	if got, err := invoke(query...); err != nil || !bytes.Equal(got, want) {
		t.Fatal("normal checked page changed after source maintenance", err)
	}
	reader, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var timing stream.QueryTiming
	if _, err := reader.QueryWithOptions(t.Context(), "T-17", historyTime("10:10:00"), historyTime("10:13:00"),
		stream.QueryOptions{CompareFull: true, Timing: &timing}); err != nil || timing.Path != "tail" ||
		timing.TaskBasePackState != "read" || timing.TailPackState != "read" || timing.TailState != "" ||
		timing.TaskCompactState == "" || timing.SourceHeaderOrder != "" || timing.SourceClockPrefix != 0 ||
		timing.SourceHeaderLookup != 0 || timing.SourceHeaderDecode != 0 {
		t.Fatal("small reopened reader did not retain old source strategy and all verified task layouts", timing, err)
	}
}

func TestRepackRefundSourceHeaders(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_SOURCE_HEADERS_COPY")
	if path == "" {
		t.Skip("select a dedicated source-reference-428.db copy")
	}
	if filepath.Base(path) != "source-reference-428.db" {
		t.Fatal("repacking requires the separate source-reference-428.db copy")
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		t.Fatal("source maintenance requires a separate regular file", err)
	}
	policyPath := filepath.Join("..", "..", "..", "examples", "enterprise", "behavior", "demo", "import-policy.json")
	args := []string{"stream", "--policy", policyPath, "--db", path, "--region", "eu-demo",
		"--environment", "prod-sim", "--connector", "refund-shared", "--repack-source-headers"}
	var output bytes.Buffer
	start := time.Now()
	if err := runRisk(args, &output, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report stream.SourceHeaderLayoutReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil ||
		report.Generation != mixedBase+mixedWrites || report.Base != mixedBase ||
		report.Runs != 428 || report.Clocks != 428 || report.Bytes <= 0 || !evidence.IsHash(report.Digest) ||
		!report.PreservedCompact || !report.PreservedTail || !report.PreservedBase {
		t.Fatalf("unexpected scale source header layout or missing previously prepared layouts: %s %v", output.String(), err)
	}
	t.Logf("maintenance_ms=%.3f report=%s", ms(time.Since(start)), output.String())
}

func TestVerifyRefundSourceHeaders(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_SOURCE_HEADERS_VERIFY_COPY")
	if path == "" {
		t.Skip("select the closed source-reference-428.db for read-only full replay")
	}
	if filepath.Base(path) != "source-reference-428.db" {
		t.Fatal("verification requires the separate source-reference-428.db copy")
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
		timing.Path != "tail" || timing.TaskCompactState == "" || timing.TaskBasePackState != "read" ||
		timing.TailPackState != "read" || timing.TailState != "" || timing.SourceHeaderOrder != "prepared_dense" ||
		timing.SourceHeaderSeeks != 1 || timing.SourceHeaderNext != 427 {
		t.Fatal("touched witness did not select independently verified physical layouts", got.Generation, timing, err)
	}
	t.Logf("task=%s source_order=%s logical_seeks=%d logical_next=%d source_read_ms=%.4f source_clock_prefix_ms=%.4f source_header_lookup_ms=%.4f source_header_decode_ms=%.4f compact=%s base=%s tail=%s",
		task, timing.SourceHeaderOrder, timing.SourceHeaderSeeks, timing.SourceHeaderNext, ms(timing.SourceRead),
		ms(timing.SourceClockPrefix), ms(timing.SourceHeaderLookup), ms(timing.SourceHeaderDecode),
		timing.TaskCompactState, timing.TaskBasePackState, timing.TailPackState)
	checkRefundPhaseReplay(t, store, 3800, mixedBase+mixedWrites, 1_000_109)
}
