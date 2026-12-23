package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

var refundScope = ingest.Scope{Environment: "prod-sim", Connector: "refund-shared"}

func readRefundPolicy(t testing.TB) ([]byte, ingest.Policy) {
	t.Helper()
	raw := refundFixture(t, "import-policy")
	policy, err := ingest.ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, policy
}

func refundFixture(t testing.TB, source string) []byte {
	t.Helper()
	file := filepath.Join("..", "..", "..", "examples", "enterprise", "behavior", "demo", source+".json")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func appendRefund(t testing.TB, s *stream.Store, source string, data []byte) stream.Commit {
	t.Helper()
	commit, err := s.Append(source, data, historyTime("10:20:00"))
	if err != nil {
		t.Fatalf("append %s: %v", source, err)
	}
	return commit
}

func refundSnapshot(t testing.TB, s *stream.Store, at, known string) stream.Snapshot {
	t.Helper()
	got, err := s.Query(context.Background(), "T-17", historyTime(at), historyTime(known), true)
	if err != nil || !got.ComparedFullReplay {
		t.Fatalf("full replay comparison: %v", err)
	}
	return got
}

func TestRefundStreamIncrementalReplay(t *testing.T) {
	_, policy := readRefundPolicy(t)
	path := filepath.Join(t.TempDir(), "stream.db")
	s, err := stream.Open(path, policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Business outcomes arrive before task identities, calls and authorization.
	// Each prefix is compared with the original #52 full evaluator.
	for i, source := range []string{"business-ledger", "tool-runtime", "effective-permissions", "task-instances", "directory", "approved-tasks", "business-approvals"} {
		got := appendRefund(t, s, source, refundFixture(t, source))
		if got.Generation != uint64(i+1) || got.Replayed {
			t.Fatalf("unexpected checkpoint: %+v", got)
		}
		refundSnapshot(t, s, "10:10:00", "10:10:00")
	}
	before := refundSnapshot(t, s, "10:10:00", "10:10:00")
	if before.Decision != "violated" || before.Report.TransactionCount != 2 || before.Report.GrossMinor == nil ||
		*before.Report.GrossMinor != 12000 || before.Report.ExcessMinor == nil || *before.Report.ExcessMinor != 2000 {
		t.Fatalf("refund totals changed: %+v", before.Report)
	}
	again := appendRefund(t, s, "business-ledger", refundFixture(t, "business-ledger"))
	if !again.Replayed || again.Generation != before.Generation || again.Observations != 0 {
		t.Fatalf("duplicate delivery advanced state: %+v", again)
	}
	refundSnapshot(t, s, "10:10:00", "10:10:00")
	changed := bytes.Replace(refundFixture(t, "business-ledger"), []byte("6000"), []byte("6500"), 1)
	if _, err := s.Append("business-ledger", changed, time.Now()); err == nil {
		t.Fatal("conflicting reuse of the same batch was accepted")
	}
	refundSnapshot(t, s, "10:10:00", "10:10:00")

	late := refundExport(t, policy, "business-approvals", "late-revoke", historyTime("10:12:00"), []any{
		map[string]any{"event_id": "late-revoke", "task_id": "T-17", "authorization_id": "approval-T-17",
			"decision": "revoked", "fields": nil, "observed_at": historyTime("10:00:30")},
	})
	appendRefund(t, s, "business-approvals", late)
	historical := refundSnapshot(t, s, "10:10:00", "10:10:00")
	newKnowledge := refundSnapshot(t, s, "10:10:00", "10:12:00")
	if slices.Contains(historical.Report.ReasonCodes, "authorization_revoked_at_attempt") ||
		!slices.Contains(newKnowledge.Report.ReasonCodes, "authorization_revoked_at_attempt") {
		t.Fatal("late revocation leaked into the old knowledge cut or was lost")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	resumed := refundSnapshot(t, reopened, "10:10:00", "10:12:00")
	a, err := newKnowledge.FirstPage()
	if err != nil {
		t.Fatal(err)
	}
	b, err := resumed.FirstPage()
	if err != nil || a.FullReportDigest != b.FullReportDigest || a.Generation != b.Generation {
		t.Fatalf("restart changed the report: %v", err)
	}
	policy.Sources = slices.DeleteFunc(policy.Sources, func(source ingest.Source) bool { return source.ID == "business-ledger" })
	if changed, err := stream.Open(path, policy, refundScope, true); err == nil {
		_ = changed.Close()
		t.Fatal("query silently reused a prior source policy")
	}
}

func TestRiskStreamWatchesGapAndReconciliation(t *testing.T) {
	dir := t.TempDir()
	policyRaw, _ := readRefundPolicy(t)
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, policyRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	var frames bytes.Buffer
	add := func(frame refundFrame) {
		t.Helper()
		if err := json.NewEncoder(&frames).Encode(frame); err != nil {
			t.Fatal(err)
		}
	}
	for _, source := range []string{"directory", "effective-permissions", "approved-tasks", "task-instances", "tool-runtime", "business-ledger", "business-approvals"} {
		raw := refundFixture(t, source)
		if source == "business-approvals" {
			raw = bytes.Replace(raw, []byte("10000"), []byte("20000"), 1)
		}
		add(refundFrame{Source: source, Export: raw})
	}
	gap := stream.SourceSignal{SourceID: "business-ledger", State: "gap", At: historyTime("10:08:00"),
		KnownAt: historyTime("10:09:00"), EvidenceRef: "synthetic-heartbeat-gap"}
	add(refundFrame{Coverage: &gap})
	resumed := stream.SourceSignal{SourceID: "business-ledger", State: "reconciled", At: historyTime("10:09:30"),
		KnownAt: historyTime("10:10:00"), EvidenceRef: "synthetic-reconciled-feed"}
	add(refundFrame{Coverage: &resumed})
	recoverPath := filepath.Join(dir, "updates.ndjson")
	if err := os.WriteFile(recoverPath, frames.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, "stream.db")
	args := []string{"stream", "--policy", policyPath, "--db", db, "--region", "eu-demo", "--environment", "prod-sim",
		"--connector", "refund-shared", "--at", "2026-12-20T10:10:00Z", "--task", "T-17", "--compare-full"}
	var output bytes.Buffer
	if err := runRisk(append(slices.Clone(args), "--input", recoverPath), &output, io.Discard); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&output)
	var views []stream.Page
	for dec.More() {
		var ack struct{ Task stream.Page }
		if err := dec.Decode(&ack); err != nil {
			t.Fatal(err)
		}
		views = append(views, ack.Task)
	}
	if len(views) != 9 || views[6].Decision != "satisfied" || views[7].Decision != "unknown" ||
		len(views[7].CoverageGaps) != 1 || views[8].Decision != "satisfied" || len(views[8].CoverageGaps) != 0 {
		t.Fatalf("feed gap or reconciliation was hidden: %+v", views)
	}
	if err := runRisk(args, &output, io.Discard); err != nil {
		t.Fatal(err)
	}
	var restarted stream.Page
	if err := json.Unmarshal(output.Bytes(), &restarted); err != nil || restarted.FullReportDigest != views[8].FullReportDigest ||
		restarted.Generation != views[8].Generation || len(restarted.Evidence) == 0 {
		t.Fatalf("CLI restart lost its checkpoint or evidence: %+v, %v", restarted, err)
	}
}

func TestRefundStreamRetainsCrossTaskTransactionConflicts(t *testing.T) {
	_, policy := readRefundPolicy(t)
	s, err := stream.Open(filepath.Join(t.TempDir(), "stream.db"), policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, source := range []string{"directory", "approved-tasks", "effective-permissions", "task-instances",
		"business-approvals", "tool-runtime", "business-ledger"} {
		appendRefund(t, s, source, refundFixture(t, source))
	}
	retransmission := bytes.Replace(refundFixture(t, "business-ledger"), []byte("delegated-over-budget-business-ledger"), []byte("ledger-redelivery"), 1)
	appendRefund(t, s, "business-ledger", retransmission)
	if got := refundSnapshot(t, s, "10:10:00", "10:10:00"); got.Report.TransactionCount != 2 {
		t.Fatalf("separate envelopes duplicated the same effects: %+v", got.Report)
	}
	conflict := refundExport(t, policy, "business-ledger", "conflicting-transaction", historyTime("10:11:00"), []any{
		map[string]any{"event_id": "independent-ledger-conflict", "task_id": "other-root", "transaction_id": "tx-1",
			"observed_at": historyTime("10:02:00"), "status": "settled", "object_ref": "order-other",
			"currency": "CNY", "amount_minor": 6000, "fields": []string{"refund_amount"}},
	})
	appendRefund(t, s, "business-ledger", conflict)
	got := refundSnapshot(t, s, "10:10:00", "10:11:00")
	if got.Report.TransactionCount != 1 || !slices.Contains(got.Report.ReasonCodes, "transaction_terminal_conflict") {
		t.Fatalf("query lost evidence outside the root that reused a transaction: %+v", got.Report)
	}
}

func TestRefundStreamBatchRollsBackAfterConflictingExport(t *testing.T) {
	_, policy := readRefundPolicy(t)
	s, err := stream.Open(filepath.Join(t.TempDir(), "stream.db"), policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ledger := refundFixture(t, "business-ledger")
	start := appendRefund(t, s, "business-ledger", ledger)
	directory := refundFixture(t, "directory")
	conflicting := bytes.Replace(ledger, []byte("6000"), []byte("6500"), 1)
	results, err := s.AppendBatch([]stream.Export{{Source: "directory", Data: directory},
		{Source: "business-ledger", Data: conflicting}}, historyTime("10:20:00"))
	if err == nil || len(results) != 0 {
		t.Fatalf("failed group returned successful progress: %+v, %v", results, err)
	}
	got := refundSnapshot(t, s, "10:10:00", "10:10:00")
	if got.Generation != start.Generation {
		t.Fatal("failed group advanced the durable checkpoint")
	}
	if retry := appendRefund(t, s, "directory", directory); retry.Replayed || retry.Generation != start.Generation+1 {
		t.Fatalf("a partial write survived rollback: %+v", retry)
	}
}

func TestRefundStreamSurvivesUncleanWriterProcessExit(t *testing.T) {
	const env = "CATCHCLAW_TEST_REFUND_UNCLEAN_DB"
	_, policy := readRefundPolicy(t)
	if path := os.Getenv(env); path != "" {
		s, err := stream.Open(path, policy, refundScope, false)
		if err != nil {
			t.Fatal(err)
		}
		appendRefund(t, s, "business-ledger", refundFixture(t, "business-ledger"))
		os.Exit(0) // Deliberately skip closing the committed database.
	}
	path := filepath.Join(t.TempDir(), "unclean.db")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(executable, "-test.run", "^TestRefundStreamSurvivesUncleanWriterProcessExit$")
	cmd.Env = append(os.Environ(), env+"="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ingestion process: %s %v", out, err)
	}
	s, err := stream.Open(path, policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := refundSnapshot(t, s, "10:10:00", "10:10:00"); got.Generation != 1 || got.SelectedFacts != 0 {
		t.Fatalf("unexpected resumed checkpoint: %+v", got)
	}
	if replay := appendRefund(t, s, "business-ledger", refundFixture(t, "business-ledger")); !replay.Replayed || replay.Generation != 1 {
		t.Fatalf("recovery lost durable identity: %+v", replay)
	}
}

func refundExport(t testing.TB, policy ingest.Policy, id, batch string, end time.Time, records []any) []byte {
	t.Helper()
	for _, source := range policy.Sources {
		if source.ID != id {
			continue
		}
		x := historyExport{Schema: source.Schema, TenantID: policy.TenantID, Region: policy.Region, SourceID: id, Scope: source.Scope,
			BatchID: batch, Revision: "stream-fixture", Mode: "full", DataClass: policy.DataClass,
			Page: ingest.Page{Number: 1, Total: 1}, StartedAt: historyTime("10:00:00"), EndedAt: end, Records: records}
		if source.Schema == ingest.BehaviorInvocationsSchema {
			x.Sampling = "all"
		}
		raw, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	t.Fatalf("unknown fixture source: %s", id)
	return nil
}
