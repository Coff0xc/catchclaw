package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Check the retained evidence without opening a store or timing a CI host.
// One command is one observation, never 500 independent process starts.
func TestRefundBatchWaitEvidence(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "docs", "enterprise")
	raw, err := os.ReadFile(filepath.Join(dir, "benchmarks", "refund-batch-wait.json"))
	if err != nil {
		t.Fatal(err)
	}
	report, err := os.ReadFile(filepath.Join(dir, "refund-batch-wait.md"))
	if err != nil {
		t.Fatal(err)
	}
	var data struct {
		Schema string `json:"schema"`
		Copies []struct {
			Start    time.Time     `json:"started_at"`
			Copy     time.Duration `json:"copy_ns"`
			Size     int64         `json:"bytes"`
			Clean    bool          `json:"cleaned"`
			Modified time.Time     `json:"source_last_write"`
			Commands []batchWait   `json:"commands"`
		} `json:"copies"`
	}
	if err := json.Unmarshal(raw, &data); err != nil || data.Schema != "catchclaw.refund-batch-wait/v1" || len(data.Copies) != 12 {
		t.Fatal("expected twelve separate trials", err)
	}
	order := [][]string{
		{"checked", "reuse", "loaded", "prepared"},
		{"prepared", "loaded", "reuse", "checked"},
		{"reuse", "prepared", "checked", "loaded"},
	}
	type group struct {
		mode    string
		restart bool
	}
	sets := map[group][]batchWait{}
	var previous time.Time
	for n, modes := range order {
		ref := batchWaitReference(t, n+1)
		changes := 0
		for _, id := range ref.Tasks {
			if id%mixedStride == 0 {
				changes++
			}
		}
		var output string
		size := 0
		for i, mode := range modes {
			d := data.Copies[4*n+i]
			if d.Copy <= 0 || d.Size != ref.Size || !d.Clean || len(d.Commands) != 2 || d.Modified.IsZero() ||
				!d.Modified.Equal(data.Copies[0].Modified) || !d.Start.After(previous) {
				t.Fatalf("inconsistent copy %d %s", n+1, mode)
			}
			previous = d.Start.Add(d.Copy)
			for j, r := range d.Commands {
				sum, err := hex.DecodeString(r.Output)
				if output == "" {
					output, size = r.Output, r.Bytes
				}
				if err != nil || len(sum) != 32 || r.Output != output || r.Bytes != size || r.Bytes <= 0 || r.Bytes > maxRefundBatchOutput ||
					r.Round != n+1 || r.Seed != ref.Seed || r.Restart != (j == 1) || r.Mode != mode || r.Changed != changes || r.Pages != ref.ResponseDigest ||
					r.First <= 0 || r.First > r.Complete || r.Complete > r.Exit || r.Exit > r.Verified {
					t.Fatalf("inconsistent command %d %s %d", n+1, mode, j)
				}
				previous = previous.Add(r.Verified)
				k := group{mode, r.Restart}
				sets[k] = append(sets[k], r)
			}
		}
	}
	if len(sets) != 8 {
		t.Fatal("missing command group")
	}
	for k, r := range sets {
		if len(r) != 3 {
			t.Fatal("expected three process samples per mode and condition")
		}
		fields := []string{k.mode, map[bool]string{true: "restart", false: "fresh"}[k.restart]}
		for _, fn := range []func(batchWait) time.Duration{
			func(v batchWait) time.Duration { return v.First }, func(v batchWait) time.Duration { return v.Complete },
			func(v batchWait) time.Duration { return v.Exit }, func(v batchWait) time.Duration { return v.Verified },
		} {
			values := []time.Duration{fn(r[0]), fn(r[1]), fn(r[2])}
			slices.Sort(values)
			fields = append(fields, fmt.Sprintf("%.4f", ms(values[1])))
		}
		row := "| " + strings.Join(fields, " | ") + " |"
		if bytes.Count(report, []byte(row)) != 1 {
			t.Fatal("published medians differ", row)
		}
	}
}
