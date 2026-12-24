package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	historyCutoff = "2026-12-20T10:14:00Z"
	historyFull   = "2026-12-20T10:21:00Z"
	historyLate   = "2026-12-20T10:25:00Z"
)

type historyExport struct {
	Schema    string       `json:"schema"`
	TenantID  string       `json:"tenant_id"`
	Region    string       `json:"region"`
	SourceID  string       `json:"source_id"`
	Scope     ingest.Scope `json:"scope"`
	BatchID   string       `json:"batch_id"`
	Revision  string       `json:"source_revision"`
	Mode      string       `json:"mode"`
	DataClass string       `json:"data_class"`
	Page      ingest.Page  `json:"page"`
	StartedAt time.Time    `json:"started_at"`
	EndedAt   time.Time    `json:"ended_at"`
	Sampling  string       `json:"sampling,omitempty"`
	Records   []any        `json:"records"`
}

type historyFixture struct {
	root   *os.Root
	policy ingest.Policy
	path   string
}

func newHistoryFixture(tb testing.TB) historyFixture {
	tb.Helper()
	return newHistoryFixtureIn(tb, tb.TempDir())
}

func newHistoryFixtureIn(tb testing.TB, base string) historyFixture {
	tb.Helper()
	demo := filepath.Join("..", "..", "..", "examples", "enterprise", "crm")
	policyPath := filepath.Join(base, "policy.json")
	policyBytes, err := os.ReadFile(filepath.Join(demo, "import-policy.json"))
	if err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(policyPath, policyBytes, 0o600); err != nil {
		tb.Fatal(err)
	}
	policy, err := ingest.ParsePolicy(policyBytes)
	if err != nil {
		tb.Fatal(err)
	}
	outDir := filepath.Join(base, policy.OutputDir)
	if err := os.Mkdir(outDir, 0o700); err != nil {
		tb.Fatal(err)
	}
	root, err := os.OpenRoot(outDir)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = root.Close() })
	f := historyFixture{root: root, policy: policy, path: policyPath}
	for _, item := range []struct{ source, filename string }{
		{"directory", "directory.json"},
		{"approved-tasks", "tasks.json"},
		{"effective-permissions", "permissions.json"},
	} {
		data, err := os.ReadFile(filepath.Join(demo, item.filename))
		if err != nil {
			tb.Fatal(err)
		}
		f.publish(tb, item.source, data)
	}
	return f
}

func (f historyFixture) publish(tb testing.TB, source string, data []byte) {
	tb.Helper()
	route, err := f.policy.Authorize(source, f.policy.Region)
	if err != nil {
		tb.Fatal(err)
	}
	batch, err := ingest.Normalize(route, data, historyTime("10:28:00"))
	if err != nil {
		tb.Fatal(err)
	}
	if _, replayed, err := ingest.Publish(f.root, batch); err != nil || replayed {
		tb.Fatalf("publish benchmark %s: replay=%v, err=%v", source, replayed, err)
	}
}

func historyTime(clock string) time.Time {
	at, err := time.Parse(time.RFC3339, "2026-12-20T"+clock+"Z")
	if err != nil {
		panic(err)
	}
	return at
}

func (f historyFixture) add(tb testing.TB, from, to int, stage string, at time.Time, ledgerOnly bool) {
	tb.Helper()
	sources := []struct{ id, schema string }{
		{"tool-calls", ingest.ToolCallsSchema},
		{"approvals", ingest.ApprovalsSchema},
		{"business-outcomes", ingest.BusinessSchema},
	}
	for _, source := range sources {
		if ledgerOnly && source.schema != ingest.BusinessSchema {
			continue
		}
		x := historyExport{Schema: source.schema, TenantID: f.policy.TenantID, Region: f.policy.Region,
			SourceID: source.id, Scope: ingest.Scope{Environment: "prod-sim", Connector: "crm-shared"},
			BatchID: stage, Revision: stage, Mode: "full", DataClass: f.policy.DataClass,
			Page: ingest.Page{Number: 1, Total: 1}, StartedAt: at, EndedAt: at.Add(20 * time.Second),
			Records: make([]any, 0, to-from)}
		if source.schema == ingest.ToolCallsSchema {
			x.Sampling = "all"
		}
		for i := from; i < to; i++ {
			id := fmt.Sprintf("history-%05d", i)
			action := ingest.Activity{DeploymentID: "aftersales-01", ActorRef: "agent:aftersales-service",
				TaskID: "allowed-aftersales-01", Resource: "crm:account", ObjectRef: "account:" + id, Operation: "update"}
			switch source.schema {
			case ingest.ToolCallsSchema:
				x.Records = append(x.Records, struct {
					ingest.ToolCall
					At time.Time `json:"observed_at"`
				}{ingest.ToolCall{Activity: action, TraceID: fmt.Sprintf("%032x", i+1),
					SpanID: fmt.Sprintf("%016x", i+1), SpanOperation: "execute_tool", CorrelationID: id}, at.Add(time.Second)})
			case ingest.ApprovalsSchema:
				expiry := at.Add(time.Hour)
				x.Records = append(x.Records, struct {
					ingest.ApprovalEvent
					EventID string    `json:"event_id"`
					At      time.Time `json:"observed_at"`
				}{ingest.ApprovalEvent{Activity: action, CorrelationID: id, ApproverRef: "reviewer:crm-1",
					Decision: "approved", ExpiresAt: &expiry}, "approval-" + id, at})
			case ingest.BusinessSchema:
				x.Records = append(x.Records, struct {
					ingest.BusinessOutcome
					EventID string    `json:"event_id"`
					At      time.Time `json:"observed_at"`
				}{ingest.BusinessOutcome{Activity: action, CorrelationID: id, Outcome: "committed"},
					"effect-" + stage + "-" + id, at.Add(2 * time.Second)})
			}
		}
		data, err := json.Marshal(x)
		if err != nil {
			tb.Fatal(err)
		}
		f.publish(tb, source.id, data)
	}
}

func (f historyFixture) flags(cutoff string) riskQueryFlags {
	return riskQueryFlags{policy: f.path, region: f.policy.Region, environment: "prod-sim", connector: "crm-shared", at: cutoff}
}

func (f historyFixture) args(cutoff string) []string {
	q := f.flags(cutoff)
	return []string{"correlate", "--policy", q.policy, "--region", q.region, "--environment", q.environment, "--connector", q.connector, "--at", q.at}
}

func (f historyFixture) output(tb testing.TB, cutoff string) ([]byte, verification.ActivityReport) {
	tb.Helper()
	var out bytes.Buffer
	if err := runRisk(f.args(cutoff), &out, io.Discard); err != nil {
		tb.Fatal(err)
	}
	var report verification.ActivityReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		tb.Fatal(err)
	}
	return out.Bytes(), report
}

func BenchmarkRiskHistory(b *testing.B) {
	f := newHistoryFixture(b)
	f.add(b, 0, 1, "initial", historyTime("10:12:00"), false)
	early, report := f.output(b, historyCutoff)
	if len(report.Activity) != 1 || report.Activity[0].Business.State != "committed" {
		b.Fatalf("expected exactly one independently observed business outcome: %+v", report.Activity)
	}
	b.Logf("historical output: %s (%d bytes)", evidence.HashBytes(early), len(early))
	f.benchmark(b, "1/fixed", historyCutoff)
	f.add(b, 1, 1000, "second", historyTime("10:16:00"), false)
	f.checkFixed(b, early)
	f.benchmark(b, "1000/fixed", historyCutoff)
	f.add(b, 1000, 10000, "third", historyTime("10:19:00"), false)
	f.checkFixed(b, early)
	f.benchmark(b, "10000/fixed", historyCutoff)
	full, whole := f.output(b, historyFull)
	if len(whole.Activity) != 10000 {
		b.Fatalf("expected 10,000 operations, got %d", len(whole.Activity))
	}
	b.Logf("full output: %s (%d bytes)", evidence.HashBytes(full), len(full))
	f.benchmark(b, "10000/full", historyFull)

	f.add(b, 0, 1, "late", historyTime("10:23:00"), true)
	late, updated := f.output(b, historyLate)
	if len(updated.Activity) != 10000 || updated.Activity[0].Business.State != "multiple_commits" {
		b.Fatalf("late ledger evidence was not incorporated into the affected operation")
	}
	b.Logf("late output: %s (%d bytes)", evidence.HashBytes(late), len(late))
	f.benchmark(b, "10000/late", historyLate)
}

// BenchmarkRiskHistoryPacketFanout holds the visible records and total number
// of actions fixed while splitting only the packets collected after the cutoff.
func BenchmarkRiskHistoryPacketFanout(b *testing.B) {
	const total = 10000
	var expected []byte
	for _, groupsPerBatch := range []int{5000, 100, 25, 10} {
		packets := 6 + 3*((total-2)/groupsPerBatch+1)
		b.Run(fmt.Sprintf("packets-%04d", packets), func(b *testing.B) {
			f := newHistoryFixture(b)
			f.add(b, 0, 1, "initial", historyTime("10:12:00"), false)
			for from := 1; from < total; from += groupsPerBatch {
				f.add(b, from, min(from+groupsPerBatch, total), fmt.Sprintf("future-%05d", from), historyTime("10:16:00"), false)
			}
			actual, report := f.output(b, historyCutoff)
			if len(report.Activity) != 1 || report.Activity[0].Business.State != "committed" {
				b.Fatal("expected one independently confirmed historical outcome")
			}
			if expected == nil {
				expected = actual
			}
			args := append(f.args(historyCutoff), "--index=false")
			var full bytes.Buffer
			if err := runRisk(args, &full, io.Discard); err != nil {
				b.Fatal(err)
			}
			if !bytes.Equal(expected, actual) || !bytes.Equal(expected, full.Bytes()) {
				b.Fatal("packet layout or index selection changed the fixed report")
			}
			scope := ingest.Scope{Environment: "prod-sim", Connector: "crm-shared"}
			_, selection, err := ingest.LoadPacketsAt(f.root, f.policy, f.policy.Region, scope, historyTime("10:14:00"), true)
			if err != nil || selection.Mode != "indexed" || selection.Packets != packets || selection.Candidates != 6 {
				b.Fatalf("expected %d packets with six candidates: %+v, %v", packets, selection, err)
			}
			corpus, err := measureHistoryCorpus(f.root.Name())
			if err != nil {
				b.Fatal(err)
			}
			b.Logf("observations=%d packet_bytes=%d index_bytes=%d candidates=%d output_bytes=%d output=%s",
				corpus.Observations, corpus.PacketBytes, corpus.IndexBytes, selection.Candidates, len(actual), evidence.HashBytes(actual))
			for trial := 1; trial <= 5; trial++ {
				f.benchmark(b, fmt.Sprintf("trial-%d", trial), historyCutoff)
			}
		})
	}
}

func (f historyFixture) checkFixed(tb testing.TB, expected []byte) {
	tb.Helper()
	out, _ := f.output(tb, historyCutoff)
	if !bytes.Equal(out, expected) {
		tb.Fatalf("adding a later batch changed the fixed historical output: got %s, want %s",
			evidence.HashBytes(out), evidence.HashBytes(expected))
	}
}

func (f historyFixture) benchmark(b *testing.B, name, cutoff string) {
	b.Run(name+"/command", func(b *testing.B) {
		b.ReportAllocs()
		args := f.args(cutoff)
		for b.Loop() {
			if err := runRisk(args, io.Discard, io.Discard); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run(name+"/phases", func(b *testing.B) {
		b.ReportAllocs()
		flags := f.flags(cutoff)
		var load, compute, encode time.Duration
		for b.Loop() {
			start := time.Now()
			query, policy, root, err := flags.open(true)
			if err != nil {
				b.Fatal(err)
			}
			batches, _, err := ingest.LoadPacketsAt(root, policy, query.Region, query.Scope, query.At, true)
			_ = root.Close()
			if err != nil {
				b.Fatal(err)
			}
			loaded := time.Now()
			catalog, err := inventory.At(query, policy.Sources, batches)
			if err != nil {
				b.Fatal(err)
			}
			config, err := exposure.Assess(context.Background(), catalog, policy.Sources, batches, nil)
			if err != nil {
				b.Fatal(err)
			}
			report, err := verification.Correlate(catalog, config, policy.Sources, batches)
			if err != nil {
				b.Fatal(err)
			}
			computed := time.Now()
			if err := json.NewEncoder(io.Discard).Encode(report); err != nil {
				b.Fatal(err)
			}
			load += loaded.Sub(start)
			compute += computed.Sub(loaded)
			encode += time.Since(computed)
		}
		b.ReportMetric(float64(load.Nanoseconds())/float64(b.N), "load-ns/op")
		b.ReportMetric(float64(compute.Nanoseconds())/float64(b.N), "correlate-ns/op")
		b.ReportMetric(float64(encode.Nanoseconds())/float64(b.N), "encode-ns/op")
	})
}
