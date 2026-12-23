package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestMeasureRefundStreamFanout(t *testing.T) {
	dir := os.Getenv("CATCHCLAW_REFUND_FANOUT_DIR")
	if dir == "" {
		t.Skip("set CATCHCLAW_REFUND_FANOUT_DIR to a new local directory")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, policy := readRefundPolicy(t)
	future := make([]any, 3000)
	for i := range future {
		id := fmt.Sprintf("future-%05d", i)
		future[i] = map[string]any{"event_id": id, "task_id": id, "transaction_id": id, "status": "settled",
			"observed_at": historyTime("10:14:00"), "object_ref": "order-a", "currency": "CNY", "amount_minor": 100, "fields": []string{"refund_amount"}}
	}
	var reference []byte
	for _, chunk := range []int{600, 1} {
		name := fmt.Sprintf("packets-%d", 7+len(future)/chunk)
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			reference = measureRefundLayout(t, path, policy, future, chunk, reference)
		})
	}
}

func measureRefundLayout(t *testing.T, path string, policy ingest.Policy, future []any, chunk int, reference []byte) []byte {
	t.Helper()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	s, err := stream.Open(filepath.Join(path, "refund.db"), policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	add := func(source string, raw []byte) {
		t.Helper()
		at := historyTime("10:20:00")
		route, err := policy.Authorize(source, policy.Region)
		if err != nil {
			t.Fatal(err)
		}
		batch, err := ingest.Normalize(route, raw, at)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ingest.Publish(root, batch); err != nil {
			t.Fatal(err)
		}
		appendRefund(t, s, source, raw)
	}
	for _, source := range []string{"directory", "approved-tasks", "effective-permissions", "task-instances", "business-approvals", "tool-runtime", "business-ledger"} {
		add(source, refundFixture(t, source))
	}
	for from := 0; from < len(future); from += chunk {
		raw := refundExport(t, policy, "business-ledger", fmt.Sprintf("future-%05d", from), historyTime("10:15:00"), future[from:from+chunk])
		add("business-ledger", raw)
	}
	at := historyTime("10:10:00")
	query := inventory.Query{TenantID: policy.TenantID, Region: policy.Region, Scope: refundScope, At: at}
	ctx := context.Background()
	legacy := func() []byte {
		batches, selection, err := ingest.LoadPacketsAt(root, policy, policy.Region, refundScope, at, true)
		if err != nil || selection.Mode != "indexed" || selection.Candidates != 7 || selection.Packets != 7+len(future)/chunk {
			t.Fatalf("legacy packet selection: %+v, %v", selection, err)
		}
		report, err := verification.AnalyzeBehavior(ctx, query, at, "T-17", policy, batches)
		if err != nil {
			t.Fatal(err)
		}
		return encodeRefundReport(t, report)
	}
	indexed := func() []byte {
		result, err := s.Query(ctx, "T-17", at, at, false)
		if err != nil {
			t.Fatal(err)
		}
		return encodeRefundReport(t, result.Report)
	}
	if reference == nil {
		reference = legacy()
	}
	if !bytes.Equal(reference, legacy()) || !bytes.Equal(reference, indexed()) {
		t.Fatal("packet layout or stream index changed the complete #52 report")
	}
	var old, current []time.Duration
	for i := range 5 {
		measure := func(read func() []byte) time.Duration {
			start := time.Now()
			if output := read(); !bytes.Equal(output, reference) {
				t.Fatal("timed report differs from the fixed report")
			}
			return time.Since(start)
		}
		if i%2 == 0 {
			old, current = append(old, measure(legacy)), append(current, measure(indexed))
		} else {
			current, old = append(current, measure(indexed)), append(old, measure(legacy))
		}
	}
	t.Logf("packets=%d candidates=7 future_events=%d bytes=%d digest=%s legacy_ns=%v stream_ns=%v",
		7+len(future)/chunk, len(future), len(reference), evidence.HashBytes(reference), nanoseconds(old), nanoseconds(current))
	slices.Sort(old)
	slices.Sort(current)
	t.Logf("legacy_median_ms=%.3f stream_median_ms=%.3f", ms(old[2]), ms(current[2]))
	return reference
}

func encodeRefundReport(t *testing.T, report verification.BehaviorReport) []byte {
	t.Helper()
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func nanoseconds(durations []time.Duration) []int64 {
	out := make([]int64, len(durations))
	for i, duration := range durations {
		out[i] = duration.Nanoseconds()
	}
	return out
}
