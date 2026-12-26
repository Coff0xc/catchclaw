package workbench

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/feedsync"
)

func TestFeedSyncCrossChannel(t *testing.T) {
	names := []string{"default", "interrupted", "resume", "complete", "reordered", "duplicate", "missing-page", "missing-window", "cursor-conflict", "before-correction", "corrected", "revoked", "reused-provenance", "stale", "status"}
	checkOfflineModule(t, "feedsync", reviewFeeds, names, 4, 2, func(name string, r feedView) {
		raw, err := feedsync.Scenario(name)
		if err != nil {
			t.Fatal(err)
		}
		native, err := feedsync.Evaluate(raw)
		if err != nil || native.Summary != r.Summary || r.State != native.State || !r.ReadOnly || len(r.Sources) != 2 || len(r.Routes) != 5 || len(r.Leads) != r.Summary.Unclaimed {
			t.Fatal(name, err, r.Summary)
		}
		wire, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{`"perimeter":`, `"cursor":`, `"policy":`, `"evidence_ref":`, `"pages":`, "gateway-c1", "external-c1", "gateway-c2", "external-c2"} {
			if bytes.Contains(wire, []byte(forbidden)) {
				t.Fatal(name, "exposed receiver data", forbidden)
			}
		}
		for i, src := range r.Sources {
			if (src.CursorRef == "") != (native.Sources[i].Cursor == "") || src.FactsDigest != native.Sources[i].FactsDigest {
				t.Fatal(name, "unbound window")
			}
		}
		var rows []triageRow
		feedSignals(r, func(v triageRow) { rows = append(rows, v) })
		if len(rows) != r.Summary.Confirmed+r.Summary.NeedsEvidence+r.Summary.Unclaimed {
			t.Fatal(name, "unexpected work items")
		}
		for _, row := range rows {
			if row.CaseID != "" || row.Assignee != "" || row.Group != "risk" && row.Group != "incomplete" {
				t.Fatal(name, "changed live queue")
			}
		}
		if r.State != "complete" && (r.Summary.Confirmed != 0 || r.Summary.NeedsEvidence != 5 || len(r.Leads) != 0) {
			t.Fatal(name, "a partial feed proved a risk")
		}
	})
}

func TestFeedSyncCorrectsFactsAtTheSameCursor(t *testing.T) {
	view := func(name string) feedView {
		raw, err := feedsync.Scenario(name)
		if err != nil {
			t.Fatal(err)
		}
		r, err := reviewFeeds(raw)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	original, corrected := view("before-correction"), view("corrected")
	a, b := original.Sources[1], corrected.Sources[1]
	if a.CursorRef == "" || a.CursorRef != b.CursorRef || a.FactsDigest == b.FactsDigest || original.Summary.Confirmed != 2 || corrected.Summary.Confirmed != 1 {
		t.Fatal("lost a late correction")
	}
	revoked := view("revoked")
	if revoked.Sources[1].CursorRef != "" || revoked.Sources[1].FactsDigest != "" || revoked.State != "blocked" {
		t.Fatal("withdrawn source is still visible")
	}
}
