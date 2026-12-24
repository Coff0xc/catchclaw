package workbench

import (
	"encoding/json"
	"testing"
)

func TestLinkedCasesCountDistinctCalls(t *testing.T) {
	w := projectedCases(t)
	full := w.linkedCases(true)
	if full == nil || full.Cases != 2 || full.Calls != 2 || full.Effects != 2 || full.Delivered != 1 || len(full.Items) != 2 || full.Items[0].ID == full.Items[1].ID {
		t.Fatal("overlapping cases", full)
	}
	counts := w.linkedCases(false)
	raw, err := json.Marshal(counts)
	if err != nil || string(raw) != `{"cases":2,"calls":2,"effects":2,"delivered":1}` {
		t.Fatal("unexpected viewer projection", string(raw))
	}
	// Invalidate first one, then both original evidence bindings. A known
	// deployment or old case receipt must not restore either link.
	for i, item := range full.Items {
		delete(w.byID, item.ID)
		got := w.linkedCases(true)
		if i == 0 && (got == nil || got.Cases != 1 || got.Calls != 2 || got.Delivered != 1 || got.Items[0].ID == item.ID) {
			t.Fatal("wrong surviving case", got)
		}
		if i == 1 && got != nil {
			t.Fatal("stale case links", got)
		}
	}
}
