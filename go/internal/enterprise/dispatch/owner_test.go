package dispatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func TestOwnerTimerOnlyPinsTheCurrentSharedAssignment(t *testing.T) {
	raw := sample(t)
	plain := openEngine(t, "", raw)
	join := func(_ *bolt.Tx, _ []json.RawMessage, _ string) error { return nil }
	cmd := Command{Action: "change"}
	if _, err := plain.AdvanceWithOwner(&cmd, wall, OwnerTimer{}, join); err == nil {
		t.Fatal("standalone engine accepted a host timer")
	}
	baseline := command(t, plain, cmd, wall)
	before, err := json.Marshal(baseline)
	if err != nil || bytes.Contains(before, []byte("result_digest")) {
		t.Fatal("ordinary output changed")
	}

	db, err := bolt.Open(filepath.Join(t.TempDir(), "local.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e, err := Attach(db, raw, "")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err = e.AdvanceWithOwner(&cmd, wall, OwnerTimer{}, nil); err == nil {
		t.Fatal("accepted a timer without a transaction join")
	}
	s, err := e.AdvanceWithOwner(&cmd, wall, OwnerTimer{}, join)
	if err != nil {
		t.Fatal(err)
	}
	owner, missing := find(t, s, "support-mcp"), find(t, s, "unobserved-mcp")
	expected, err := evidence.HashJSON(s.Reports[0])
	if err != nil || owner.ResultDigest != expected || missing.ResultDigest != "" || s.OwnerTimerFor(missing.ID) != (OwnerTimer{}) {
		t.Fatal("wrong result association")
	}
	receipt := s.OwnerTimerFor(owner.ID)
	if !receipt.Covers(owner) || receipt.Covers(missing) {
		t.Fatal("receipt crossed task boundaries")
	}
	for i := range s.Tasks {
		s.Tasks[i].ResultDigest = ""
	}
	after, err := json.Marshal(s)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("opt-in changed other dispatch data")
	}
	stop := errors.New("publication interrupted")
	prior := view(t, e)
	fail := func(_ *bolt.Tx, _ []json.RawMessage, _ string) error { return stop }
	if _, err = e.AdvanceWithOwner(nil, owner.DueAt, receipt, fail); !errors.Is(err, stop) || !reflect.DeepEqual(prior, view(t, e)) {
		t.Fatal("failed join changed queue")
	}
	next, err := e.AdvanceWithOwner(nil, owner.DueAt, receipt, join)
	if err != nil || next.Coverage.Overdue != 2 || find(t, next, owner.Subject).Overdue {
		t.Fatal("receipt covered the wrong timer")
	}
	again, err := e.AdvanceWithOwner(&Command{Action: "manual"}, owner.DueAt.Add(time.Second), receipt, join)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.AdvanceWithOwner(nil, owner.DueAt.Add(time.Minute), receipt, join); err == nil || !reflect.DeepEqual(again, view(t, e)) {
		t.Fatal("previous check controlled a new assignment")
	}
}
