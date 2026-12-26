package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

// Launched only by TestRefundOperatorWait. A fresh directory and the bundled
// demo registration are mandatory. There is no option to modify an input DB.
func TestRefundOperatorInputs(t *testing.T) {
	args := flag.Args()
	if len(args) != 2 || args[0] != "operator-fixtures" {
		return
	}
	root := args[1]
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, base := range []int{428, 3007} {
		dir := filepath.Join(root, strconv.Itoa(base))
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		f := refundBatchFiles{db: filepath.Join(dir, "source.db"), policy: filepath.Join(dir, "policy.json")}
		raw, policy := readRefundPolicy(t)
		writeBatchFile(t, f.policy, raw)
		s := refundPhaseFixture(t, f.db, base)
		id := scaleTask(0)
		late := refundExport(t, policy, "business-approvals", "operator-withdrawal", historyTime("10:11:00"), []any{
			map[string]any{"event_id": id + "/revoked", "task_id": id, "authorization_id": id + "/approval",
				"decision": "revoked", "fields": nil, "observed_at": historyTime("10:00:30")},
		})
		for i := range 2 {
			c := appendRefund(t, s, "business-approvals", late)
			if c.Generation != uint64(base+1) || c.Replayed != (i == 1) {
				t.Fatal("unexpected delivery", c)
			}
		}
		// Check a changed and an unchanged task against all original facts.
		checkRefundDelta(t, s, id, "10:11:00", "tail")
		checkRefundDelta(t, s, scaleTask(1), "10:11:00", "block")
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}

		ids := make([]string, tailReaders)
		for i := range ids {
			ids[i] = scaleTask(tailReaders - i - 1)
		}
		want := f.reference(t, ids, "--known-at", "2026-12-20T10:11:00Z")
		var pages []stream.Page
		if err := json.Unmarshal(want, &pages); err != nil || len(pages) != tailReaders {
			t.Fatal("invalid one-task reference", err)
		}
		for i, p := range pages {
			if p.RootTaskID != ids[i] || p.Generation != uint64(base+1) || p.TransactionCount != 32 || !p.MoreEvidence || len(p.Evidence) != 50 ||
				slices.Contains(p.ReasonCodes, "authorization_revoked_at_attempt") != (ids[i] == id) {
				t.Fatal("unexpected single-task result", i)
			}
		}
		var individual []json.RawMessage
		if err := json.Unmarshal(want, &individual); err != nil {
			t.Fatal(err)
		}
		for _, n := range []int{20, 500} {
			var list []string
			var parts [][]byte
			// Distribute the changed root across lanes on successive passes.
			// Preserve every byte of the individual command's projection.
			for i := range n {
				j := (i + 3*(i/tailReaders)) % tailReaders
				list = append(list, ids[j])
				parts = append(parts, individual[j])
			}
			encoded, err := json.Marshal(list)
			if err != nil {
				t.Fatal(err)
			}
			prefix := filepath.Join(dir, strconv.Itoa(n))
			writeBatchFile(t, prefix+"-tasks.json", encoded)
			expected := append(append([]byte{'['}, bytes.Join(parts, []byte{','})...), ']', '\n')
			if len(expected) > maxRefundBatchOutput {
				t.Fatal("oversized fixture")
			}
			writeBatchFile(t, prefix+"-expected.json", expected)
		}
	}
}
