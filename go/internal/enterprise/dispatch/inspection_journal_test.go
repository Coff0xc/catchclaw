package dispatch

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inspection"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func combinedJournalDB(t *testing.T) *bolt.DB {
	t.Helper()
	db, err := bolt.Open(filepath.Join(t.TempDir(), "journal.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func TestCombinedJournalRejectsMixedRecovery(t *testing.T) {
	db, plan, material := combinedJournalDB(t), testInspectionPlan(t), sample(t)
	seed := func(db *bolt.DB, at time.Time) (Snapshot, string) {
		t.Helper()
		e, err := AttachWithPlan(db, material, "", plan)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		result := command(t, e, planCommand(t, e, IncludeChecks), at)
		return result, evidence.HashBytes(e.raw)
	}
	want, digest := seed(db, wall)
	other, _ := seed(nil, wall.Add(time.Second))
	if len(want.Events) != len(other.Events) || matchAssignment(t, want, "PAY-421").ID == matchAssignment(t, other, "PAY-421").ID {
		t.Fatal("need independent runs of equal length")
	}
	// Both runs have a complete sequence. Only one belongs to this snapshot.
	if err := db.Update(func(tx *bolt.Tx) error {
		for _, event := range other.Events {
			if err := putInspectionEvent(tx, event); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if e, err := AttachWithPlan(db, material, digest, plan); err == nil {
		defer e.Close()
		t.Fatal("accepted the journal of a different run")
	}
}

func putInspectionEvent(tx *bolt.Tx, event Event) error {
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	return tx.Bucket(journalBucket).Put(sequenceKey(event.Sequence), raw)
}

func TestCombinedJournalReadback(t *testing.T) {
	db, plan, material := combinedJournalDB(t), testInspectionPlan(t), sample(t)
	e, err := Attach(db, material, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	reopen := func(p *inspection.Plan) {
		t.Helper()
		want, raw := view(t, e), e.raw
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		next, err := AttachWithPlan(db, material, evidence.HashBytes(raw), p)
		if err != nil {
			t.Fatal(err)
		}
		e = next
		if !bytes.Equal(raw, e.raw) || !reflect.DeepEqual(want, view(t, e)) {
			t.Fatal("reopen changed the existing state")
		}
	}
	// An ingress-only baseline may precede the first opt-in.
	legacy := command(t, e, Command{Action: "manual"}, wall)
	reopen(plan)
	initial := command(t, e, planCommand(t, e, IncludeChecks), wall)
	// An archived delivery cites its original round, even after opt-in.
	receipt := recovery(t, legacy)
	command(t, e, Command{Action: ArchiveReceipt, ArchiveRound: legacy.Round, Receipt: &receipt}, wall)
	command(t, e, Command{Action: "enable", IntervalSeconds: 1}, wall)
	// Eight scheduled windows share each processing timestamp.
	tick(t, e, wall.Add(8*time.Second))
	now := wall.Add(16 * time.Second)
	tick(t, e, now)
	command(t, e, Command{Action: "pause"}, now)
	command(t, e, Command{Action: "repair"}, now)
	last := command(t, e, Command{Action: "follow"}, now)
	if last.Events[0].Sequence <= initial.Events[len(initial.Events)-1].Sequence ||
		matchAssignment(t, initial, "PAY-421") != matchAssignment(t, last, "PAY-421") ||
		matchAssignment(t, initial, "mcp-live").ID == matchAssignment(t, last, "mcp-live").ID {
		t.Fatal("expected both a retained and a recurrent assignment beyond the event tail")
	}
	reopen(plan)
	history, err := e.History(0, 500)
	if err != nil {
		t.Fatal(err)
	}
	read := func() error {
		check, err := AttachWithPlan(nil, material, "", plan)
		if err != nil {
			return err
		}
		defer check.Close()
		return db.View(check.initialize)
	}
	if err := read(); err != nil {
		t.Fatalf("existing queue cannot be verified in a read-only transaction: %v", err)
	}
	checkMismatch := func(name string, original, changed Event) {
		t.Helper()
		write := func(v Event) {
			// Keep both copies of the recent inspection markers in agreement.
			// The final ordinary event tests a mismatch in just the journal.
			if err := db.Update(func(tx *bolt.Tx) error {
				if err := putInspectionEvent(tx, v); err != nil {
					return err
				}
				if v.Sequence < last.Events[0].Sequence || v.Kind == "round_complete" {
					return nil
				}
				state, err := e.decode()
				if err != nil {
					return err
				}
				state.Events[v.Sequence-last.Events[0].Sequence] = v
				raw, err := json.Marshal(state)
				if err != nil {
					return err
				}
				return writeState(tx, raw)
			}); err != nil {
				t.Fatal(err)
			}
		}
		write(changed)
		if err := read(); err == nil {
			t.Errorf("accepted inconsistent %s", name)
		}
		write(original)
	}
	var early, ended, final Event
	for _, event := range history {
		switch event.Kind {
		case "inspection_assigned":
			if event.Reason == matchAssignment(t, initial, "PAY-421").ID {
				early = event
			}
		case "inspection_superseded":
			ended = event
		case "inspection_checked":
			final = event
		}
	}
	if early.Sequence == 0 || ended.Sequence == 0 || final.Sequence == 0 {
		t.Fatal("missing fixture events")
	}
	changed := early
	changed.Reason = final.Reason
	checkMismatch("original handoff", early, changed)
	changed = ended
	changed.Kind = "inspection_refreshed"
	checkMismatch("end of original assignment", ended, changed)
	changed = final
	changed.Reason = early.Reason
	checkMismatch("last check digest", final, changed)
	changed = history[len(history)-1]
	changed.Subject = "periodic"
	checkMismatch("retained event", history[len(history)-1], changed)
	command(t, e, planCommand(t, e, IngressOnly), now)
	reopen(nil)
	command(t, e, Command{Action: "manual"}, now)
	other, err := inspection.New(bytes.Replace(file(t, "../workbench/material/supply.json"), []byte("runtime-v1"), []byte("runtime-revised"), 1))
	if err != nil {
		t.Fatal(err)
	}
	reopen(other)
	one := command(t, e, planCommand(t, e, IncludeChecks), now)
	command(t, e, Command{Action: "revoke"}, now)
	reopen(nil)
	command(t, e, Command{Action: "resume"}, now)
	reopen(plan)
	two := command(t, e, planCommand(t, e, IncludeChecks), now)
	if one.Grant == two.Grant || one.Inspection.Report.Revision == two.Inspection.Report.Revision ||
		matchAssignment(t, one, "PAY-421").ID == matchAssignment(t, two, "PAY-421").ID {
		t.Fatal("different plans or grants shared an assignment")
	}
	reopen(plan)
}
