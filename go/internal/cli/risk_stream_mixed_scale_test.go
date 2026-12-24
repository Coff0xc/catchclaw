package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

// One writer adds a late revocation for every hundredth root, independently
// of the original task sequence. No update is ever applied to the source.
const (
	mixedBase     = 403
	mixedWrites   = 25
	mixedStride   = 100
	mixedPerWrite = 4
)

type mixedSamples struct {
	Copy        time.Duration   `json:"copy_ns"`
	Writes      []time.Duration `json:"append_ns"`
	Generations []uint64        `json:"read_generations"`
	Paths       []string        `json:"read_paths"`
}

func prepareMixedCopy(t *testing.T, source string) string {
	t.Helper()
	path := os.Getenv("CATCHCLAW_REFUND_TASK_MIXED_COPY")
	if path == "" {
		t.Fatal("set CATCHCLAW_REFUND_TASK_MIXED_COPY to an unused destination")
	}
	in, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(out, in)
	if closeErr := out.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func mixedExports(t *testing.T, policy ingest.Policy) [][]byte {
	t.Helper()
	var exports [][]byte
	for i := range mixedWrites {
		var rows []any
		for j := range mixedPerWrite {
			task := scaleTask((i*mixedPerWrite + j) * mixedStride)
			rows = append(rows, map[string]any{
				"event_id": task + "/revoked", "task_id": task, "authorization_id": task + "/approval",
				"decision": "revoked", "fields": nil, "observed_at": historyTime("10:00:30"),
			})
		}
		exports = append(exports, refundExport(t, policy, "business-approvals",
			fmt.Sprintf("mixed-%02d", i), historyTime("10:10:00"), rows))
	}
	return exports
}

func (m *mixedSamples) append(store *stream.Store, exports [][]byte) error {
	for _, raw := range exports {
		i := len(m.Writes)
		start := time.Now()
		commit, err := store.Append("business-approvals", raw, historyTime("10:20:00"))
		m.Writes = append(m.Writes, time.Since(start))
		if err != nil || commit.Generation != mixedBase+uint64(i)+1 || commit.Replayed || commit.Observations != mixedPerWrite {
			return fmt.Errorf("mixed commit %d: %+v, %v", i, commit, err)
		}
	}
	return nil
}

func mixedExpectation(id int, got stream.Snapshot) (string, int, error) {
	if got.Generation < mixedBase || got.Generation > mixedBase+mixedWrites {
		return "", 0, fmt.Errorf("unexpected mixed generation %d", got.Generation)
	}
	affected := id%mixedStride == 0 && uint64(id/mixedStride) < (got.Generation-mixedBase)*mixedPerWrite
	if slices.Contains(got.Report.ReasonCodes, "authorization_revoked_at_attempt") != affected {
		return "", 0, fmt.Errorf("revocation mismatch for %d at generation %d", id, got.Generation)
	}
	if affected {
		return "delta", 101, nil
	}
	return "block", 100, nil
}

func checkMixedResults(t *testing.T, store *stream.Store) {
	t.Helper()
	at := historyTime("10:10:00")
	for _, id := range []int{0, 1, 9900, 9999} {
		check := func(eventOnly bool) stream.Snapshot {
			var timing stream.QueryTiming
			got, err := store.QueryWithOptions(t.Context(), scaleTask(id), at, at, stream.QueryOptions{EventOnly: eventOnly, Timing: &timing})
			if err != nil {
				t.Fatal(err)
			}
			path, count, err := mixedExpectation(id, got)
			if eventOnly {
				path = "event"
			}
			if err != nil || got.Generation != mixedBase+mixedWrites || !expectedMixedPath(path, timing.Path) || got.SelectedFacts != count {
				t.Fatalf("post-write check %d, generation %d, path %s: %v", id, got.Generation, timing.Path, err)
			}
			return got
		}
		left, right := check(false), check(true)
		if !bytes.Equal(encodeRefundReport(t, left.Report), encodeRefundReport(t, right.Report)) {
			t.Fatal("post-write event path differs from task projection")
		}
	}
}

func expectedMixedPath(want, got string) bool {
	return want == got || (want == "delta" && got == "tail")
}
