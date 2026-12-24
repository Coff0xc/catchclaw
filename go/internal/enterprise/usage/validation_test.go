package usage

import (
	"bytes"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func reject(t *testing.T, raw []byte) {
	t.Helper()
	r, err := Evaluate(raw)
	if err == nil || !reflect.DeepEqual(r, Report{}) || strings.Contains(err.Error(), "secret-fixture") {
		t.Fatalf("expected safe rejection without partial output: %v", err)
	}
}

func TestWireContract(t *testing.T) {
	raw := Sample()
	for _, change := range [][2]string{
		{`"mode": "synthetic"`, `"Mode": "synthetic"`},
		{`"mode": "synthetic"`, `"mode": "synthetic", "mode":"synthetic"`},
		{`"mode": "synthetic"`, `"mode": "synthetic", "prompt":"secret-fixture"`},
		{`"model_ref": "model-alpha"`, `"model_ref": "model-alpha", "completion":"secret-fixture"`},
		{`"amount_micros": 300000`, `"amount_micros": 300000.0`},
		{`"amount_micros": 300000`, `"amount_micros": 3e5`},
		{`"amount_micros": 300000`, `"amount_micros": null`},
		{`"gen_ai.usage.output_tokens": 0,`, ``},
		{`"tokens": 4000`, `"tokens": 9007199254740993`},
	} {
		altered := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(raw, altered) {
			t.Fatalf("fixture marker gone: %s", change[0])
		}
		reject(t, altered)
	}
	reject(t, append(raw, byte(255)))
	reject(t, append(raw, raw...))
	reject(t, make([]byte, ingest.MaxInputBytes+1))
}

func TestFailClosedScopesAndBudgets(t *testing.T) {
	mutations := map[string]func(*Input){
		"mode":                        func(v *Input) { v.Mode = "live" },
		"private payload":             func(v *Input) { v.Tasks[0].ModelRef = "secret-fixture token" },
		"free text inventory":         func(v *Input) { v.Assets.Assets[0].Name = "secret-fixture text" },
		"scope mismatch":              func(v *Input) { v.Assets.Environment = "test" },
		"inventory cutoff mismatch":   func(v *Input) { v.Assets.KnownAt = v.At },
		"foreign inventory source":    func(v *Input) { v.Assets.Sources[0].Authority = "new-office" },
		"source scope":                func(v *Input) { v.Sources[2].TenantID = "other" },
		"source environment":          func(v *Input) { v.Sources[0].Environment = "test" },
		"source region":               func(v *Input) { v.Sources[4].Region = "other" },
		"source window":               func(v *Input) { v.Sources[0].WindowEnd = v.At },
		"switched revision":           func(v *Input) { v.Sources[4].Revision = "router-r18" },
		"crossed source":              func(v *Input) { v.Calls[0].SourceID = v.Sources[2].ID },
		"duplicate authority":         func(v *Input) { v.Sources[2].AuthorityRef = strings.ToUpper(v.Sources[1].AuthorityRef) },
		"inventory office as billing": func(v *Input) { v.Sources[2].AuthorityRef = v.Permit.InventoryAuthority },
		"permission as recovery":      func(v *Input) { v.Sources[4].AuthorityRef = v.Permit.AuthorityRef },
		"evidence reused":             func(v *Input) { v.Bills[0].EvidenceRef = v.Calls[0].EvidenceRef },
		"approval reused":             func(v *Input) { v.Tasks[0].EvidenceRef = v.Permit.EvidenceRef },
		"owner changed":               func(v *Input) { v.Assets.Assets[0].Owner = "other" },
		"same name wrong deployment":  func(v *Input) { v.Assets.Assets[0].ID = "another-router" },
		"same name wrong kind":        func(v *Input) { v.Assets.Kinds[0].ID = "agent"; v.Assets.Assets[0].Kind = "agent" },
		"rebound":                     func(v *Input) { v.Assets.Bindings[0].BindingID = "binding-18" },
		"ambiguous assignment":        func(v *Input) { v.Assets.Bindings = append(v.Assets.Bindings, v.Assets.Bindings[0]) },
		"approval expires on at":      func(v *Input) { v.Permit.ValidUntil = v.At },
		"unknown approval at start":   func(v *Input) { v.Permit.KnownAt = v.At },
		"revocation before approval": func(v *Input) {
			v.Permit.RevokedAt = v.Permit.ValidFrom.Add(-time.Minute)
			v.Permit.RevocationKnownAt = v.At
		},
		"no initial snapshot": func(v *Input) {
			v.Assets.Batches[0].At = v.WindowStart.Add(time.Second)
			v.Assets.Batches[0].KnownAt = v.At
		},
		"no closing snapshot":      func(v *Input) { v.Assets.Batches[1].At = v.WindowEnd.Add(-time.Second) },
		"stale interval":           func(v *Input) { v.Assets.Sources[0].MaxAgeSeconds = 120 },
		"future closing snapshot":  func(v *Input) { v.Assets.Batches[1].KnownAt = v.KnownAt.Add(time.Millisecond) },
		"snapshot incomplete":      func(v *Input) { v.Assets.Batches[0].Complete = false },
		"snapshot binding changed": func(v *Input) { v.Assets.Batches[1].Facts[0].BindingID = "rebound" },
		"snapshot field":           func(v *Input) { v.Assets.Batches[1].Facts[0].Attributes["body"] = "secret-fixture" },
		"unverified identity":      func(v *Input) { v.Assets.Batches[0].Facts[0].Attributes["identity_verified"] = "no" },
		"reused snapshot evidence": func(v *Input) { v.Assets.Batches[1].Facts[0].Evidence = v.Assets.Batches[0].Facts[0].Evidence },
		"version drift":            func(v *Input) { v.Assets.Batches[1].Facts[0].Attributes["deployment_revision"] = "router-r18" },
		"wrong model":              func(v *Input) { v.Meters[0].ModelRef = "other" },
		"wrong task":               func(v *Input) { v.Calls[0].TaskID = v.Tasks[1].TaskID },
		"undeclared attempt":       func(v *Input) { v.Bills[0].AttemptID = "unregistered" },
		"duplicate attempt":        func(v *Input) { v.Tasks[0].AttemptIDs[0] = v.Tasks[1].AttemptIDs[0] },
		"duplicate line":           func(v *Input) { v.Bills[1].LineID = v.Bills[0].LineID },
		"refund":                   func(v *Input) { v.Bills[0].State = "refund" },
		"charge outside window":    func(v *Input) { v.Bills[0].At = v.WindowEnd },
		"billing clock":            func(v *Input) { v.Bills[0].KnownAt = v.WindowStart },
		"runtime clock":            func(v *Input) { v.Calls[0].At = v.WindowStart.Add(-time.Second) },
		"meter clock":              func(v *Input) { v.Meters[0].At = v.At },
		"incident clock":           func(v *Input) { v.Incidents[0].At = v.At },
		"isolation clock":          func(v *Input) { v.Isolations[0].KnownAt = v.WindowStart },
		"recovery clock":           func(v *Input) { v.Recoveries[0].At = v.At.Add(time.Second) },
		"incident id":              func(v *Input) { v.Incidents[0].IncidentID = "" },
		"isolation id":             func(v *Input) { v.Isolations[0].IncidentID = "" },
		"recovery outcome":         func(v *Input) { v.Recoveries[0].Outcome = "ok" },
		"nonmillisecond":           func(v *Input) { v.Calls[0].At = v.Calls[0].At.Add(-time.Microsecond) },
		"currency":                 func(v *Input) { v.Currency = "UNK" },
		"late horizon":             func(v *Input) { v.At = v.WindowStart.Add(maxWindow + time.Second); v.KnownAt = v.At },
		"negative amount":          func(v *Input) { v.Bills[0].AmountMicros = -1 },
		"excess amount":            func(v *Input) { v.Bills[0].AmountMicros = maxAmount + 1 },
		"excess baseline":          func(v *Input) { v.Tasks[0].BaselineMicros = maxBudget + 1 },
		"excess tokens":            func(v *Input) { v.Meters[0].InputTokens = maxQuantity + 1 },
		"excess time":              func(v *Input) { v.Meters[0].ComputeMS = maxQuantity + 1 },
		"unknown policy":           func(v *Input) { v.CurrentPolicy.Limits["other"] = 1 },
		"ambiguous revision":       func(v *Input) { v.CurrentPolicy.Version = v.PreviousPolicy.Version },
		"null limits":              func(v *Input) { v.PreviousPolicy.Limits = nil },
		"negative threshold":       func(v *Input) { v.PreviousPolicy.Limits["tokens"] = -1 },
		"bad ppm":                  func(v *Input) { v.PreviousPolicy.Limits["error_ppm"] = ppm + 1 },
		"oversized tasks":          func(v *Input) { v.Tasks = make([]Task, MaxTasks+1) },
		"oversized attempts":       func(v *Input) { v.Tasks[0].AttemptIDs = make([]string, MaxAttempts+1) },
		"null collection":          func(v *Input) { v.Bills = nil },
		"too many incident ids": func(v *Input) {
			for i := 0; i < maxIncidents; i++ {
				x := v.Incidents[0]
				x.IncidentID = "other-" + strconv.Itoa(i)
				x.EvidenceRef = x.IncidentID
				v.Incidents = append(v.Incidents, x)
			}
		},
	}
	for name, edit := range mutations {
		t.Run(name, func(t *testing.T) {
			in := fixture(t)
			edit(&in)
			reject(t, encode(t, in))
		})
	}
}

func TestLateWithdrawalAndIntermediateDrift(t *testing.T) {
	inventory := fixture(t)
	c, err := catalog.Evaluate(encode(t, inventory.Assets))
	if err != nil || len(c.Assets) != 1 || c.Assets[0].Decision != "expected" || c.Summary.Covered != 1 ||
		c.Assets[0].Key != review(t, inventory).DeploymentKey {
		t.Fatal("independent catalog disagrees with approved deployment")
	}
	inventory.Assets.Rules[0].Operator = "none_of"
	reject(t, encode(t, inventory))
	for _, selectGrant := range []func(*Input) *catalog.Window{
		func(in *Input) *catalog.Window { return &in.Permit.Window },
		func(in *Input) *catalog.Window { return &in.Assets.Sources[0].Window },
		func(in *Input) *catalog.Window { return &in.Assets.Bindings[0].Window },
	} {
		in := fixture(t)
		origin := review(t, in)
		grant := selectGrant(&in)
		grant.RevokedAt = in.WindowStart.Add(time.Minute)
		grant.RevocationKnownAt = in.KnownAt.Add(time.Millisecond)
		if !reflect.DeepEqual(origin, review(t, in)) {
			t.Fatal("future withdrawal disclosed")
		}
		in.KnownAt = grant.RevocationKnownAt
		in.Assets.KnownAt = in.KnownAt
		reject(t, encode(t, in))
	}
	in := fixture(t)
	extra := fixture(t).Assets.Batches[0]
	extra.ID = "intermediate"
	extra.At = in.WindowStart.Add(time.Minute)
	extra.KnownAt = in.At
	extra.Facts[0].Evidence = "intermediate-fact"
	in.Assets.Batches = append(in.Assets.Batches, extra)
	if len(review(t, in).InventorySnapshots) != 3 {
		t.Fatal("intermediate observation dropped")
	}
	extra.Facts[0].Attributes["deployment_revision"] = "reverted-before-end"
	reject(t, encode(t, in))
	extra.Facts[0].Attributes["deployment_revision"] = in.Permit.Revision
	in.Assets.Batches[2].At = in.Assets.Batches[0].At
	reject(t, encode(t, in))
}

func TestIsolationCannotImplyRecovery(t *testing.T) {
	r := scenario(t, "outage")
	ev := r.Availability.Events[0]
	if r.Availability.Recovered != 0 || r.Availability.Isolations != 1 || r.Availability.PostIsolationFailures != 1 ||
		!slices.Equal(ev.PostIsolationTasks, []string{"usage-search"}) || ev.IsolationState != "failure_after_isolation" {
		t.Fatalf("bad drill: %+v", ev)
	}
	in := fixture(t)
	in.Isolations[0].At = in.WindowStart
	bad := review(t, in)
	if bad.Availability.Recovered != 1 || bad.Availability.Isolations != 0 || bad.Availability.Events[0].IsolationState != "isolation_unmatched" {
		t.Fatal("incident attached to unrelated isolation")
	}
	in.Isolations = []Incident{}
	if review(t, in).Availability.Events[0].IsolationState != "isolation_missing" {
		t.Fatal("absent isolation treated as verified")
	}
}
