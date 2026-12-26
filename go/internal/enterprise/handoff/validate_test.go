package handoff

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func rejected(t *testing.T, raw []byte) {
	t.Helper()
	r, err := Evaluate(raw)
	if !errors.Is(err, ErrInput) || !reflect.DeepEqual(r, Report{}) {
		t.Fatalf("invalid material produced a result: %+v %v", r.Summary, err)
	}
}

func edit(t *testing.T, name string) Input {
	t.Helper()
	b, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	var in Input
	if err := json.Unmarshal(b, &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func TestHandoffStrictSyntheticWire(t *testing.T) {
	b := Sample()
	for _, raw := range [][]byte{nil, []byte("null"), []byte("{}"), append(bytes.Clone(b), '0'),
		bytes.Repeat([]byte{' '}, MaxInput+1), append(bytes.Clone(b), 0xff)} {
		rejected(t, raw)
	}
	for _, tc := range []struct{ old, replacement string }{
		{`"mode": "synthetic"`, `"mode":"field"`},
		{`"mode": "synthetic"`, `"mode":"synthetic","mode":"synthetic"`},
		{`"mode": "synthetic"`, `"Mode":"synthetic"`},
		{`"mode": "synthetic"`, `"mode":"synthetic","state":"met"`},
		{`"mode": "synthetic"`, `"mode":"synthetic","access_token":"not-an-export-field"`},
		{`"closed": false,`, ``},
		{`"disclosed": false`, `"disclosed":null`},
		{`"review": 10,`, ``},
		{`"onboarding": 90,`, ``},
	} {
		altered := bytes.Replace(b, []byte(tc.old), []byte(tc.replacement), 1)
		if bytes.Equal(altered, b) {
			t.Fatal("test did not alter input", tc.old)
		}
		rejected(t, altered)
	}
}

func TestHandoffFrozenLabelsCannotBeReissuedByExport(t *testing.T) {
	for _, change := range []func(*FrozenSet){
		func(f *FrozenSet) { f.ReviewerRef = f.CatchClawActor },
		func(f *FrozenSet) { f.VerifierRef = f.ExistingActor },
		func(f *FrozenSet) { f.MonitorRef = f.GatewayRef },
		func(f *FrozenSet) { f.Rounds[0].Cases[0].Labels[0].Expected.Decision = "clear" },
		func(f *FrozenSet) { f.Rounds[0].Cases[1].Labels = f.Rounds[0].Cases[1].Labels[:2] },
		func(f *FrozenSet) { f.Rounds[1].Cases[0].ObservedAt = f.FrozenAt.Add(time.Hour) },
		func(f *FrozenSet) { f.Rounds[1].First = Existing },
		func(f *FrozenSet) { f.Rounds[1].Cases[0].PairID = f.Rounds[0].Cases[0].PairID },
		func(f *FrozenSet) { f.Rounds = f.Rounds[:1] },
	} {
		v := sampleInput("default")
		change(&v.Frozen)
		digest, err := evidence.HashValue(v.Frozen)
		if err != nil {
			t.Fatal(err)
		}
		v.FrozenDigest, v.CatchClaw.FrozenDigest, v.Existing.FrozenDigest = digest, digest, digest
		rejected(t, rawInput(t, v))
	}
}

func TestHandoffScopeClockAndRoleBoundaries(t *testing.T) {
	for name, change := range map[string]func(*Input){
		"unknown format":     func(v *Input) { v.Schema = ReportSchema },
		"tenant":             func(v *Input) { v.TenantID = "other" },
		"independent scope":  func(v *Input) { v.Existing.Environment = "test" },
		"other region":       func(v *Input) { v.CatchClaw.Region = "elsewhere" },
		"old clock":          func(v *Input) { v.At = v.KnownAt },
		"future":             func(v *Input) { v.KnownAt = v.KnownAt.Add(time.Second) },
		"missing export":     func(v *Input) { v.Existing = Export{} },
		"wrong label set":    func(v *Input) { v.Existing.FrozenDigest = "unverified" },
		"same operator":      func(v *Input) { v.Existing.ActorRef = v.CatchClaw.ActorRef },
		"other method":       func(v *Input) { v.CatchClaw.Flow = Existing },
		"cost overflow":      func(v *Input) { v.CatchClaw.Runs[3].Work.Review = 1441 },
		"negative cost":      func(v *Input) { v.Existing.Runs[1].Work.FalsePositive = -1 },
		"negative setup":     func(v *Input) { *v.CatchClaw.Onboarding = -10 },
		"repeated run":       func(v *Input) { v.CatchClaw.Runs[3] = v.CatchClaw.Runs[0] },
		"unknown pair":       func(v *Input) { v.Existing.Runs[3].PairID = "unknown" },
		"workflow order":     func(v *Input) { v.CatchClaw.Runs[0].StartedAt = v.Existing.Runs[0].StartedAt },
		"mapping omitted":    func(v *Input) { v.CatchClaw.Runs[0].MappingRef = "" },
		"missing rows":       func(v *Input) { v.CatchClaw.Runs[3].Rows = nil },
		"foreign deployment": func(v *Input) { v.Existing.Runs[1].Rows[0].DeploymentID = "other-deployment" },
		"wrong binding":      func(v *Input) { v.CatchClaw.Runs[0].Rows[0].BindingID = v.CatchClaw.Runs[0].Rows[1].BindingID },
		"stale revision":     func(v *Input) { v.Existing.Runs[2].Rows[0].Revision = "deploy-r7" },
		"cross-flow receipt": func(v *Input) {
			v.CatchClaw.Runs[0].Rows[0].Attempts[0].ReceiptRef = v.Existing.Runs[0].Rows[0].Attempts[0].ReceiptRef
		},
		"cross-pair receipt": func(v *Input) {
			v.Existing.Runs[0].Rows[0].Attempts[0].ReceiptRef = v.Existing.Runs[1].Rows[0].Attempts[0].ReceiptRef
		},
		"ambiguous accepted attempt": func(v *Input) { e := &v.CatchClaw.Runs[0].Rows[0]; e.Attempts = append(e.Attempts, e.Attempts[0]) },
		"attempt cap":                func(v *Input) { v.CatchClaw.Runs[0].Rows[0].Attempts = make([]Attempt, 9) },
	} {
		t.Run(name, func(t *testing.T) {
			v := sampleInput("default")
			change(&v)
			rejected(t, rawInput(t, v))
		})
	}
	for name, change := range map[string]func(*Attempt){
		"foreign reviewer":          func(a *Attempt) { a.VerifierRef = "operations-a" },
		"unknown review result":     func(a *Attempt) { a.Status = "pass" },
		"invalid classification":    func(a *Attempt) { a.Decision = "approve" },
		"unknown action":            func(a *Attempt) { a.Action = "delete" },
		"unknown gap":               func(a *Attempt) { a.Gap = "ok" },
		"raw text":                  func(a *Attempt) { a.OwnerRef = "never send free text" },
		"bad identifier":            func(a *Attempt) { a.ReceiptRef = strings.Repeat("a", 129) },
		"reverse time":              func(a *Attempt) { a.DecidedAt = a.TakenAt },
		"skipped step":              func(a *Attempt) { a.TakenAt = time.Time{} },
		"beyond window":             func(a *Attempt) { a.ReviewedAt = a.ReceivedAt.Add(time.Hour) },
		"partial second":            func(a *Attempt) { a.CollectedAt = a.CollectedAt.Add(time.Millisecond) },
		"cancelled yet accepted":    func(a *Attempt) { a.Status = "cancelled" },
		"receipt without timestamp": func(a *Attempt) { a.ReceivedAt = time.Time{} },
		"impossible initial time":   func(a *Attempt) { a.TakenAt = a.TakenAt.Add(-time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			v := sampleInput("default")
			change(&v.Existing.Runs[0].Rows[0].Attempts[0])
			rejected(t, rawInput(t, v))
		})
	}
}

func TestHandoffCriticalErrorRemainsAfterCorrection(t *testing.T) {
	v := edit(t, "rework")
	x := &v.CatchClaw.Runs[0].Rows[0].Attempts[0]
	x.OwnerRef = "team-orders"
	x.Disclosed = true
	v.Existing.Runs[0].Rows[0].Attempts[0].Decision = "clear"
	v.CatchClaw.Runs[1].Rows = v.CatchClaw.Runs[1].Rows[:1]
	v.Existing.Onboarding = nil
	r := result(t, rawInput(t, v))
	first := r.Rows[0]
	if r.State != "stop" || r.Reason != "critical_error" || r.Summary.Critical != 2 ||
		!slices.Equal(first.CatchClaw.Reasons, []string{"disclosure", "wrong_owner"}) ||
		first.CatchClaw.State != "critical" || first.CatchClaw.Rework != 1 || first.CatchClaw.Seconds != nil ||
		first.Existing.Reason != "missed_risk" || r.Summary.Existing.Missing != 1 || r.Summary.CompleteRows != 9 {
		t.Fatal(r.Reasons, first, r.Summary)
	}
	v = edit(t, "duplicate")
	v.CatchClaw.Runs[0].Rows[3].Attempts[0].Closed = true
	r = result(t, rawInput(t, v))
	if r.State != "stop" || r.Summary.Duplicates != 1 || r.Rows[0].CatchClaw.Reason != "wrong_close" {
		t.Fatal(r.Rows[0])
	}
	slices.Reverse(v.CatchClaw.Runs[0].Rows)
	if !reflect.DeepEqual(r, result(t, rawInput(t, v))) {
		t.Fatal("redelivery order changed critical event")
	}
}

func TestHandoffNoSavingsWithoutCompleteCostOrReceipt(t *testing.T) {
	for _, change := range []func(*Input){
		func(v *Input) { v.CatchClaw.Onboarding = nil },
		func(v *Input) { v.Existing.Runs[3].Work = nil },
		func(v *Input) { v.CatchClaw.Runs[0].Work.Supplement = 0 },
		func(v *Input) { v.CatchClaw.Runs[0].Work.Investigation = 0 },
		func(v *Input) { v.Existing.Runs[0].Work.Review = 0 },
	} {
		v := edit(t, "rework")
		change(&v)
		r := result(t, rawInput(t, v))
		if r.State != "hold" || r.Reason != "missing_effort" {
			t.Fatal(r.Reasons)
		}
	}
	for _, change := range []func(*Attempt){
		func(a *Attempt) { a.ReceiptRef = "" },
		func(a *Attempt) { a.EvidenceRef = "other-evidence" },
		func(a *Attempt) { a.Action = "verify" },
		func(a *Attempt) { a.OwnerRef = "" },
		func(a *Attempt) { a.Status = "returned" },
		func(a *Attempt) { a.Decision = "risk" },
	} {
		v := sampleInput("default")
		change(&v.CatchClaw.Runs[0].Rows[1].Attempts[0])
		r := result(t, rawInput(t, v))
		if r.State != "hold" || r.Summary.Waiting != 1 || r.Summary.CompleteRows != 11 {
			t.Fatal(r.Reasons)
		}
	}
}

func TestHandoffUnfinishedStageKeepsOriginalWait(t *testing.T) {
	r := scenario(t, "unfinished")
	q := metric(t, r, "queue").CatchClaw
	receipt := metric(t, r, "receipt").CatchClaw
	rework := metric(t, r, "rework").CatchClaw
	if q.Completed != 12 || q.WaitingSeconds != 0 || receipt.Waiting != 1 || receipt.WaitingSeconds != 3060 ||
		rework.Unknown != 1 || rework.WaitingSeconds != 0 {
		t.Fatal(q, receipt, rework)
	}
}
