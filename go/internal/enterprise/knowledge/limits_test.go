package knowledge

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// The same snapshots may support several calls. Bound expansion of the
// rendered trace separately from the number and size of input records.
func TestBoundedReplay(t *testing.T) {
	in := exampleInput(t, "allowed")
	snapshots, events := []Record{}, []Record{}
	for _, r := range in.Records {
		if r.CallID == "" {
			snapshots = append(snapshots, r)
		} else {
			events = append(events, r)
		}
	}
	in.Records = slices.Clone(snapshots)
	first := in.Paths[0].Calls[0].At
	in.Paths[0].Calls = nil
	for i := range MaxCalls {
		id := fmt.Sprintf("query-%03d", i)
		delta := time.Duration(10*i) * time.Second
		in.Paths[0].Calls = append(in.Paths[0].Calls, Call{CallID: id, At: first.Add(delta), EvidenceRef: id + "-manifest"})
		for _, original := range events {
			r := original
			r.CallID, r.At, r.KnownAt = id, r.At.Add(delta), r.KnownAt.Add(delta)
			r.EvidenceRef = id + "-" + r.SourceID + "-" + r.Branch
			if r.TransferID != "" {
				r.TransferID = id + "-" + r.Branch
			}
			in.Records = append(in.Records, r)
		}
	}
	result := checked(t, in)
	if result.Summary.Verified != MaxCalls || result.Summary.Delivered != MaxCalls {
		t.Fatal("failure at supported call limit")
	}
	for _, r := range slices.Clone(in.Records) {
		copies := 7
		if r.CallID != "" {
			if r.SourceID != "source-retrieval" {
				continue
			}
			copies = 4
		}
		ref := r.EvidenceRef
		for i := range copies {
			r.EvidenceRef = fmt.Sprintf("%s-repeat-%d", ref, i)
			in.Records = append(in.Records, r)
		}
	}
	raw := encoded(t, in)
	if _, err := decode(raw); err != nil {
		t.Fatal("test did not reach the citation limit", err)
	}
	rejected(t, raw)
}

func TestGrantIntervalsAndSessionMemory(t *testing.T) {
	in := exampleInput(t, "before-revocation")
	path := &in.Paths[0]
	path.MemoryKind = "session"
	for i := range in.Records {
		r := &in.Records[i]
		switch r.SourceID {
		case "source-memory":
			r.MemoryKind = path.MemoryKind
		case "source-retrieval":
			r.Via, r.MemoryID, r.MemoryKind = "memory", path.MemoryID, path.MemoryKind
		}
	}
	if count := checked(t, in).Summary; count.Read != 2 || count.Retained != 2 || count.Verified != 2 {
		t.Fatal("session reads did not bind to the right memory")
	}
	// A newer observation with a short validity window must not cause a
	// return to the first grant once that newer observation is stale.
	grant := *row(&in, "acl", "")
	grant.EvidenceRef = "recent-grant"
	grant.At = path.Calls[1].At.Add(-time.Second)
	grant.KnownAt = path.Calls[1].At
	grant.ValidUntil = path.Calls[1].At
	in.Records = append(in.Records, grant)
	f := last(t, in)
	if f.Authorization != "stale" || f.Decision != "pending" {
		t.Fatal("stale grant revived a previous version")
	}
	grant.State, grant.At, grant.ValidUntil, grant.EvidenceRef = "revoked", path.Calls[1].At, in.At.Add(time.Minute), "effective-at-read"
	in.Records = append(in.Records, grant)
	f = last(t, in)
	if f.Authorization != "revoked" || f.Decision != "violation" || !slices.Contains(f.Reasons, "read_after_revocation") {
		t.Fatal("effective-time boundary missed")
	}
}
