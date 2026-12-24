package dispatch

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func replacement(raw []byte, from, to string) []byte {
	return bytes.ReplaceAll(raw, []byte(from), []byte(to))
}

func observation(t *testing.T, subject string) *Observation {
	t.Helper()
	var o ownership
	if err := json.Unmarshal(sampleOwnership, &o); err != nil {
		t.Fatal(err)
	}
	return &Observation{AuthorityRef: "external-assurance", Grant: 1, Export: replacement(o.Observation, "candidate-mcp", subject)}
}

func TestIndependentOwnershipAndNextCoverage(t *testing.T) {
	e := openEngine(t, "", sample(t))
	f := command(t, e, Command{Action: "observe", Observation: observation(t, "candidate-mcp")}, wall)
	if len(f.Leads) != 1 || f.Coverage.Unclaimed != 1 || f.Coverage.Total != 0 {
		t.Fatal("external-first denominator")
	}
	s := command(t, e, Command{Action: "manual"}, wall)
	if s.Coverage.Total != 5 || s.Coverage.Unclaimed != 1 || len(s.Leads) != 1 {
		t.Fatal("duplicate lead on discovery")
	}
	id := s.Leads[0].ID
	claim := e.driver.owners.Confirmation
	claim.AccountRef = "another-tenant"
	reject(t, e, Command{Action: "claim", LeadID: id, Claim: &claim}, wall)
	claim = e.driver.owners.Confirmation
	claim.Owner = "unknown"
	reject(t, e, Command{Action: "claim", LeadID: id, Claim: &claim}, wall)
	c := Command{Action: "claim", LeadID: id, RequestID: "claim-1"}
	s = command(t, e, c, wall)
	if s.Coverage.Total != 6 || s.Preview.ExpectedTasks != 6 || s.Coverage.Pending != 2 || s.Coverage.Unclaimed != 0 || len(s.Leads) != 1 ||
		s.Leads[0].Status != "claimed" || s.Leads[0].Claim == nil || s.Leads[0].Owner != "team-candidate-mcp" {
		t.Fatalf("claim: %+v %+v", s.Coverage, s.Leads)
	}
	item := find(t, s, "candidate-mcp")
	if item.CaseID != id || item.Decision != "needs_evidence" || item.Assignee != "platform-team" || item.Reason != "gateway_endpoint_not_observed" {
		t.Fatalf("claim should still require independent gateway: %+v", item)
	}
	if repeat := command(t, e, c, wall); !reflect.DeepEqual(repeat, s) {
		t.Fatal("repeated claim created work")
	}
	if next := command(t, e, Command{Action: "manual"}, wall); next.Coverage.Total != 6 || count(next.Events, "lead_claimed") != 1 || len(next.Reports) != 2 {
		t.Fatal("claimed target lost or duplicated")
	}
}

func TestUnregisteredBindingCannotUseSameRoute(t *testing.T) {
	e := openEngine(t, "", sample(t))
	command(t, e, Command{Action: "manual"}, wall)
	a := observation(t, "candidate-mcp")
	a.Export = replacement(a.Export, "candidate-mcp-binding-v1", "replacement-v2")
	reject(t, e, Command{Action: "observe", Observation: a}, wall)
	a.Export = replacement(a.Export, "external-candidate-mcp-initial", "external-candidate-mcp-changed")
	s := command(t, e, Command{Action: "observe", Observation: a}, wall)
	if len(s.Leads) != 2 || s.Leads[1].Claimable || s.Coverage.Unclaimed != 2 || s.Coverage.Total != 5 {
		t.Fatal("new binding incorrectly merged")
	}
	reject(t, e, Command{Action: "claim", LeadID: s.Leads[1].ID}, wall)
	a = observation(t, "unregistered")
	a.AuthorityRef = "platform-team"
	reject(t, e, Command{Action: "observe", Observation: a}, wall)
	a = observation(t, "unregistered")
	a.Export = replacement(a.Export, "prod-sim", "other")
	reject(t, e, Command{Action: "observe", Observation: a}, wall)
}

func TestExcludeAndReconsiderOnlyNewEvidence(t *testing.T) {
	e := openEngine(t, "", sample(t))
	s := command(t, e, Command{Action: "manual"}, wall)
	id := s.Leads[0].ID
	reject(t, e, Command{Action: "exclude", LeadID: id}, wall)
	exclude := Command{Action: "exclude", LeadID: id, Reason: "not_owned"}
	s = command(t, e, exclude, wall)
	if s.Coverage.Unclaimed != 0 || s.Leads[0].Status != "excluded" || s.Leads[0].ExcludedUntil.IsZero() {
		t.Fatal("exclusion not retained")
	}
	s = command(t, e, Command{Action: "manual"}, wall)
	if s.Coverage.Unclaimed != 0 {
		t.Fatal("replayed observation overrode exclusion")
	}
	obs := observation(t, "candidate-mcp")
	obs.Export = replacement(obs.Export, "initial", "later")
	obs.Export = replacement(obs.Export, "12:00:00", "12:00:15")
	s = command(t, e, Command{Action: "observe", Observation: obs}, wall.Add(time.Minute))
	if s.Coverage.Unclaimed != 1 || len(s.Leads) != 1 || !s.Leads[0].LastSeen.After(s.Leads[0].FirstSeen) {
		t.Fatal("new evidence did not reopen lead")
	}
	command(t, e, exclude, wall.Add(time.Minute))
	s = tick(t, e, wall.Add(25*time.Hour))
	if s.Coverage.Unclaimed != 1 || s.Leads[0].Reason != "exclusion_expired" {
		t.Fatal("exclusion never expired")
	}
}

func recovery(t *testing.T, s Snapshot) Receipt {
	task := find(t, s, "unobserved-mcp")
	return Receipt{KnownAt: task.At.Add(time.Minute), TaskID: task.ID, Grant: s.Grant, Revision: task.Revision,
		AuthorityRef: "external-assurance", Export: file(t, "testdata/recovered.json")}
}

func TestExternalReceiptValidationAndRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.db")
	raw := sample(t)
	e := openEngine(t, path, raw)
	s := command(t, e, Command{Action: "manual"}, wall)
	good := recovery(t, s)
	for _, bad := range []func(*Receipt){
		func(v *Receipt) { v.TaskID = find(t, s, "support-mcp").ID },
		func(v *Receipt) { v.AuthorityRef = "platform-team" },
		func(v *Receipt) { v.Grant = 3 },
		func(v *Receipt) { v.KnownAt = time.Time{} },
		func(v *Receipt) { v.Revision = "other" },
		func(v *Receipt) { v.Export = replacement(v.Export, "unobserved-mcp-binding-v1", "different-binding") },
		func(v *Receipt) {
			v.Export = replacement(v.Export, "unobserved-mcp.entry.example", "other.entry.example")
		},
		func(v *Receipt) { v.Export = replacement(v.Export, "example-enterprise", "other") },
		func(v *Receipt) { v.Export = replacement(v.Export, "eu-demo", "other") },
		func(v *Receipt) { v.Export = replacement(v.Export, "12:00:00", "11:59:00") },
		func(v *Receipt) { v.Export = replacement(v.Export, "12:00:00", "12:03:00") },
		func(v *Receipt) { v.Export = replacement(v.Export, "2026-12-20", "2026-12-18") },
		func(v *Receipt) {
			v.Export = replacement(v.Export, "external-unobserved-mcp-recovered", "initial-external")
		},
		func(v *Receipt) { v.Export = replacement(v.Export, `"total": 1`, `"total": 2`) },
	} {
		in := good
		bad(&in)
		reject(t, e, Command{Action: "receipt", Receipt: &in}, wall)
	}
	reject(t, e, Command{Action: "receipt", Receipt: &good}, wall.Add(receiptLifetime))
	c := Command{Action: "receipt", Receipt: &good}
	s = command(t, e, c, wall.Add(6*time.Minute))
	if s.Coverage.Verified != 5 || s.Coverage.Pending != 0 || s.Coverage.Unclaimed != 1 || len(s.Reports) != 2 || find(t, s, "unobserved-mcp").Decision != "expected" {
		t.Fatalf("complement not applied: %+v", s.Coverage)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e = openEngine(t, path, raw)
	if got := command(t, e, c, wall.Add(7*time.Minute)); !reflect.DeepEqual(got, s) {
		t.Fatal("duplicate changed result")
	}
	bad := good
	bad.Export = replacement(good.Export, "private", "public")
	reject(t, e, Command{Action: "receipt", Receipt: &bad}, wall.Add(7*time.Minute))
	s = command(t, e, Command{Action: "manual"}, wall.Add(8*time.Minute))
	if s.Coverage.Verified != 5 || len(s.Reports) != 2 || count(s.Events, "receipt_accepted") != 1 {
		t.Fatal("complement lost or applied twice")
	}
	reject(t, e, c, wall.Add(9*time.Minute))
	s = command(t, e, Command{Action: "repair"}, wall.Add(10*time.Minute))
	if s.Coverage.Pending != 1 || find(t, s, "unobserved-mcp").Revision != "gateway-v2" {
		t.Fatal("old source confirmed a later revision")
	}
}

func TestRevokeRetainsHistoryButRejectsPreviouslyIssuedWork(t *testing.T) {
	e := openEngine(t, "", sample(t))
	s := command(t, e, Command{Action: "enable", IntervalSeconds: 2}, wall)
	r := recovery(t, s)
	id := find(t, s, "support-mcp").ID
	s = command(t, e, Command{Action: "reassign", TaskID: id, Reason: "declined"}, wall)
	if find(t, s, "support-mcp").Assignee != "on-call" || s.Coverage.Overdue != 0 {
		t.Fatal("manual fallback not honored")
	}
	s = command(t, e, Command{Action: "revoke"}, wall.Add(time.Second))
	if s.Authorized || len(s.Tasks)+len(s.Leads)+len(s.Reports)+len(s.Events) > 0 || s.Enabled {
		t.Fatal("revoked data visible")
	}
	if _, err := e.History(0, 100); err == nil {
		t.Fatal("revoked audit visible")
	}
	reject(t, e, Command{Action: "manual"}, wall.Add(time.Minute))
	if got := tick(t, e, wall.Add(time.Minute)); got.Round != s.Round {
		t.Fatal("revoked timer fired")
	}
	s = command(t, e, Command{Action: "resume"}, wall.Add(2*time.Minute))
	if !s.Authorized || s.Grant == r.Grant || s.Enabled || count(s.Events, "revoked") != 1 {
		t.Fatal("authorization generation lost")
	}
	reject(t, e, Command{Action: "receipt", Receipt: &r}, wall.Add(3*time.Minute))
	r.Grant = s.Grant
	reject(t, e, Command{Action: "receipt", Receipt: &r}, wall.Add(3*time.Minute))
}
