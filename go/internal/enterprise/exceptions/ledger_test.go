package exceptions

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestExceptionRecoveryAndIdempotence(t *testing.T) {
	s := subject()
	var live, restored Ledger
	var incident Incident
	if _, ok := live.Last(); ok {
		t.Fatal("phantom record")
	}
	for i, name := range []string{"accepted", "revoked", "mitigated", "failed-control", "departed", "self-approval", "false-positive", "expired"} {
		when := cutoff.Add(time.Duration(i) * time.Hour)
		in := material(t, s, name, live.Version(), when)
		if i == 0 {
			incident = *in.Incident
		}
		old := live
		live = update(t, live, in)
		if live.Version() != uint64(i+1) || old.Version()+1 != live.Version() {
			t.Fatal("prior state mutated")
		}
		last, ok := live.Last()
		if !ok || !reflect.DeepEqual(last.Input, in) || last.At != when {
			t.Fatal("missing latest receipt")
		}
		retry := update(t, live, in)
		if !reflect.DeepEqual(live, retry) {
			t.Fatal("exact retry appended a revision")
		}
		raw, err := json.MarshalIndent(in, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		same, err := Update(live, s, raw, when.Add(time.Second))
		if err != nil || !reflect.DeepEqual(live, same) {
			t.Fatal("formatting altered a receipt")
		}
		var persisted Record
		if err := json.Unmarshal(wire(t, last), &persisted); err != nil {
			t.Fatal(err)
		}
		restored, err = Restore(restored, persisted)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Restore(restored, persisted); !errors.Is(err, ErrConflict) {
			t.Fatal("duplicated journal version accepted")
		}
		r := report(t, restored, s, when)
		if !reflect.DeepEqual(report(t, live, s, when), r) || len(r.Incidents) != 1 || r.Incidents[0] != incident || r.History[i].State != "active" {
			t.Fatal("restart altered history or hid the independent event")
		}
		last.Input.Authority.State = "revoked"
		last.Input.Approval.Decision = "denied"
		last.Input.Control.State = "failed"
		if last.Input.Incident != nil {
			last.Input.Incident.State = "closed"
		}
		r.Incidents[0].State = "closed"
		r.History[0].State = "closed"
		if next, _ := live.Last(); !reflect.DeepEqual(next.Input, in) || !reflect.DeepEqual(report(t, live, s, when), report(t, restored, s, when)) {
			t.Fatal("a reader mutated durable facts")
		}
	}
}

func TestRevokedAuthorityOrFailedControlCannotBeReplayed(t *testing.T) {
	s := subject()
	in := material(t, s, "accepted", 0, cutoff)
	original := update(t, Ledger{}, in)
	for _, test := range []struct {
		name   string
		update func(*Input)
	}{
		{"revoked grant", func(in *Input) { in.Authority.State = "revoked" }},
		{"departed", func(in *Input) { in.Authority.State = "departed" }},
		{"changed identity", func(in *Input) { in.Authority.State = "changed" }},
		{"failed control", func(in *Input) {
			in.Control.ObservedAt = in.At
			in.Control.State = "failed"
			in.Control.EvidenceRef = "sim-failed-control"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			last, _ := original.Last()
			change := last.Input
			change.Version = 1
			change.At = cutoff.Add(time.Minute)
			change.KnownAt = change.At
			change.Authority.ObservedAt = change.At
			test.update(&change)
			second := update(t, original, change)
			r := report(t, second, s, change.At)
			if r.Active || !r.ReviewDue || len(r.Incidents) != 1 {
				t.Fatal("old approval still effective")
			}
			last, _ = original.Last()
			old := last.Input
			old.Version = 2
			old.At = cutoff.Add(2 * time.Minute)
			old.KnownAt = old.At
			old.Authority.ObservedAt = old.At
			if got, err := Update(second, s, wire(t, old), old.At); !errors.Is(err, ErrConflict) || !reflect.DeepEqual(second, got) {
				t.Fatal("older receipt overrode later evidence")
			}
			if test.name == "failed control" {
				old.Control.ObservedAt = old.At
				old.Control.EvidenceRef = "sim-control-observed-again"
				fixed := update(t, second, old)
				r = report(t, fixed, s, old.At)
				if !r.Active || len(r.Incidents) != 1 || r.Incidents[0].State != "open" || r.History[1].Reason != "control_failed" {
					t.Fatal("a new control observation closed an incident or lost the original failure")
				}
			}
		})
	}
}

func TestReceiptConflictsDoNotPublish(t *testing.T) {
	s := subject()
	in := material(t, s, "accepted", 0, cutoff)
	l := update(t, Ledger{}, in)
	later := cutoff.Add(10 * time.Minute)
	for _, tc := range []struct {
		name   string
		mutate func(*Input)
	}{
		{"stale version", func(in *Input) { in.Version = 0 }},
		{"relabeled old evidence", func(in *Input) { in.At, in.Authority.ObservedAt = cutoff, cutoff }},
		{"sequence gap", func(in *Input) { in.Version = 2 }},
		{"same cutoff", func(in *Input) { in.At = cutoff; in.KnownAt = cutoff; in.Authority.ObservedAt = cutoff }},
		{"backdated receipt", func(in *Input) { in.At = cutoff.Add(-time.Second); in.Authority.ObservedAt = in.At }},
		{"request edited", func(in *Input) { in.Request.BasisRef = "sim-new-basis" }},
		{"approval edited", func(in *Input) { in.Approval.Decision = "denied" }},
		{"changed control evidence", func(in *Input) { in.Control.ExpiresAt = later }},
		{"incident rewritten", func(in *Input) { in.Incident.EvidenceRef = "sim-edit" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			last, _ := l.Last()
			changed := last.Input
			changed.Version = 1
			changed.At, changed.KnownAt, changed.Authority.ObservedAt = later, later, later
			tc.mutate(&changed)
			if got, err := Update(l, s, wire(t, changed), later); !errors.Is(err, ErrConflict) || !reflect.DeepEqual(l, got) {
				t.Fatalf("conflicting upload: %v", err)
			}
		})
	}
	newer := material(t, s, "mitigated", 1, later)
	l = update(t, l, newer)
	in.Version = 2
	in.At = later.Add(time.Second)
	in.KnownAt = in.At
	in.Authority.ObservedAt = in.At
	if _, err := Update(l, s, wire(t, in), in.At); !errors.Is(err, ErrConflict) {
		t.Fatal("superseded request resurrected")
	}
	r, _ := l.Last()
	r.Digest = evidence.HashBytes([]byte("altered"))
	if _, err := Restore(update(t, Ledger{}, material(t, s, "accepted", 0, cutoff)), r); !errors.Is(err, ErrConflict) {
		t.Fatal("corrupted durable record accepted")
	}
	r.At = time.Time{}
	if _, err := Restore(l, r); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid journal timestamp accepted")
	}
}

func TestBoundedStrictInput(t *testing.T) {
	s := subject()
	in := material(t, s, "accepted", 0, cutoff)
	base := wire(t, in)
	reject := func(t *testing.T, data []byte) {
		t.Helper()
		if got, err := Update(Ledger{}, s, data, cutoff); !errors.Is(err, ErrInvalid) || got.Version() != 0 {
			t.Fatalf("invalid evidence accepted: %v", err)
		}
	}
	for name, raw := range map[string][]byte{
		"unknown field":    bytes.Replace(base, []byte("{"), []byte(`{"note":"private",`), 1),
		"case alias":       bytes.Replace(base, []byte(`"state"`), []byte(`"State"`), 1),
		"duplicated grant": bytes.Replace(base, []byte(`"mode":`), []byte(`"mode":"synthetic","mode":`), 1),
		"null":             bytes.Replace(base, []byte(`"version":0`), []byte(`"version":null`), 1),
		"trailing payload": append(bytes.Clone(base), base...),
		"invalid encoding": append(bytes.Clone(base), 0xff),
		"oversized":        append(bytes.Clone(base), bytes.Repeat([]byte(" "), MaxInputBytes)...),
	} {
		t.Run(name, func(t *testing.T) { reject(t, raw) })
	}
	for name, mutate := range map[string]func(*Input){
		"real mode":           func(in *Input) { in.Mode = "live" },
		"future knowledge":    func(in *Input) { in.KnownAt = cutoff.Add(time.Second) },
		"future observation":  func(in *Input) { in.Control.ObservedAt = cutoff.Add(time.Second) },
		"future grant":        func(in *Input) { in.Authority.ObservedAt = cutoff.Add(time.Second) },
		"foreign identity":    func(in *Input) { in.Authority.SubjectRef = in.Subject.EvidenceRef },
		"foreign control":     func(in *Input) { in.Control.SubjectRef = in.Subject.EvidenceRef },
		"foreign incident":    func(in *Input) { in.Incident.SubjectRef = in.Subject.EvidenceRef },
		"reused source":       func(in *Input) { in.Control.SourceID = in.Authority.SourceID },
		"control as incident": func(in *Input) { in.Incident.EvidenceRef = in.Control.EvidenceRef },
		"closed incident":     func(in *Input) { in.Incident.State = "closed" },
		"unrelated person":    func(in *Input) { in.Approval.ApproverRef = "unknown-person" },
		"executable":          func(in *Input) { in.Request.BasisRef = "sim-$()" },
		"URL":                 func(in *Input) { in.Control.EvidenceRef = "https://example.invalid" },
		"filename":            func(in *Input) { in.Request.BasisRef = "../../secret" },
		"unbounded time":      func(in *Input) { in.Request.ExpiresAt = time.Time{} },
		"empty authority":     func(in *Input) { in.Authority = &Authority{} },
		"raw body":            func(in *Input) { in.Request.ControlRef = "sample record with text" },
	} {
		t.Run(name, func(t *testing.T) {
			x := material(t, s, "accepted", 0, cutoff)
			mutate(&x)
			reject(t, wire(t, x))
		})
	}
	if _, err := Scenario("../input", s, 0, cutoff); !errors.Is(err, ErrInvalid) {
		t.Fatal("unregistered scenario read")
	}
	if _, err := Example(Subject{}, 0, cutoff); !errors.Is(err, ErrInvalid) {
		t.Fatal("missing subject accepted")
	}
	if _, err := Evaluate(Ledger{}, s, time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Fatal("missing clock accepted")
	}
	if bytes.Contains(base, []byte("private")) || strings.Contains(string(base), "file://") {
		t.Fatal("unexpected input body")
	}
}

func TestRecordLimit(t *testing.T) {
	var l Ledger
	s := subject()
	for i := 0; i < MaxVersions; i++ {
		l = update(t, l, material(t, s, "accepted", uint64(i), cutoff.Add(time.Duration(i)*time.Minute)))
	}
	if _, err := Example(s, l.Version(), cutoff); !errors.Is(err, ErrInvalid) {
		t.Fatal("generated an unusable example")
	}
	in := material(t, s, "accepted", 0, cutoff.Add(24*time.Hour))
	in.Version = l.Version()
	if next, err := Update(l, s, wire(t, in), in.At); !errors.Is(err, ErrConflict) || next.Version() != MaxVersions {
		t.Fatal("appending beyond the bound changed the ledger")
	}
}
