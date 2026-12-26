package toolchange

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestToolChangeScopeAndReadAuthorization(t *testing.T) {
	tests := map[string]func(*Input, *Deployment){
		"receipt-task":            func(_ *Input, d *Deployment) { d.History.Receipts[0].TaskID = d.History.Calls[1].TaskID },
		"receipt-scope":           func(_ *Input, d *Deployment) { d.History.Receipts[0].TenantID = "other" },
		"receipt-binding":         func(_ *Input, d *Deployment) { d.History.Receipts[0].BindingID = "other" },
		"receipt-clock":           func(_ *Input, d *Deployment) { d.History.Receipts[0].At = when(10, 7) },
		"duplicate-call":          func(_ *Input, d *Deployment) { d.History.Calls = append(d.History.Calls, d.History.Calls[0]) },
		"unrecognized-call":       func(_ *Input, d *Deployment) { d.History.Calls[0].TaskID = "another" },
		"stale-call":              func(_ *Input, d *Deployment) { d.History.Calls[0].ToolRevision = "stale" },
		"same-origin":             func(_ *Input, d *Deployment) { d.Read.ReceiverRef = d.Read.CallerRef },
		"missing-approval":        func(_ *Input, d *Deployment) { d.Read.CallSetRef = "other" },
		"wrong-tenant":            func(_ *Input, d *Deployment) { d.Baseline.TenantID = "someone-else" },
		"same-name-other-scope":   func(v *Input, _ *Deployment) { v.Deployments[1].Region = "other" },
		"environment":             func(_ *Input, d *Deployment) { d.Graph.Environment = "stage" },
		"changed-binding":         func(_ *Input, d *Deployment) { d.Candidate.BindingID = "different" },
		"new-incarnation":         func(_ *Input, d *Deployment) { d.Candidate.Revision = "stale" },
		"offer-scope":             func(_ *Input, d *Deployment) { d.Offers[0].Permit.ToolRef = "unknown" },
		"other-graph":             func(_ *Input, d *Deployment) { d.Graph.BaselineRef = "elsewhere" },
		"wrong-candidate":         func(_ *Input, d *Deployment) { d.Read.CandidateRef = "elsewhere" },
		"name-change":             func(_ *Input, d *Deployment) { d.Candidate.Tool.Name = "other_name" },
		"duplicate-deployment":    func(v *Input, d *Deployment) { v.Deployments = append(v.Deployments, *d) },
		"duplicate-task":          func(v *Input, d *Deployment) { d.Graph.Tasks[1].ID = v.Deployments[1].Graph.Tasks[0].ID },
		"duplicate-evidence":      func(_ *Input, d *Deployment) { d.Graph.Needs[0].EvidenceRef = d.Candidate.EvidenceRef },
		"duplicate-offer":         func(_ *Input, d *Deployment) { d.Offers[1].ID = d.Offers[0].ID },
		"unbounded":               func(_ *Input, d *Deployment) { d.Graph.ExpectedTasks = MaxTasks + 1 },
		"too-many-needs":          func(_ *Input, d *Deployment) { d.Graph.Needs = make([]Need, MaxNeeds+1) },
		"too-many-offers":         func(_ *Input, d *Deployment) { d.Offers = make([]Offer, MaxOffers+1) },
		"too-many-deployments":    func(v *Input, _ *Deployment) { v.Deployments = make([]Deployment, MaxDeployments+1) },
		"crossing":                func(_ *Input, d *Deployment) { d.Graph.Needs[0].DependsOn = []string{"task.untrusted"} },
		"negative-cost":           func(_ *Input, d *Deployment) { d.Offers[2].Minutes = -1 },
		"excessive-cost":          func(_ *Input, d *Deployment) { d.Offers[1].Minutes = 1441 },
		"empty-source":            func(_ *Input, d *Deployment) { d.Offers[0].SourceRef = "" },
		"not-yet-known":           func(_ *Input, d *Deployment) { d.Candidate.KnownAt = when(12, 31) },
		"future-graph":            func(_ *Input, d *Deployment) { d.Graph.At = when(12, 1) },
		"backdated":               func(_ *Input, d *Deployment) { d.Candidate.At = d.Baseline.At },
		"past-cutoff":             func(v *Input, _ *Deployment) { v.KnownAt = when(11, 0) },
		"self-approved":           func(_ *Input, d *Deployment) { d.Read.AuthorityRef = d.OwnerRef },
		"revoked":                 func(_ *Input, d *Deployment) { d.Read.RevokedAt = when(11, 0); d.Read.RevocationKnownAt = when(12, 30) },
		"expired":                 func(_ *Input, d *Deployment) { d.Read.ValidUntil = when(12, 30) },
		"missing-revocation-time": func(_ *Input, d *Deployment) { d.Read.RevokedAt = when(10, 0) },
		"baseline-not-covered":    func(_ *Input, d *Deployment) { d.Read.ValidFrom = when(10, 1) },
		"wrong-mode":              func(v *Input, _ *Deployment) { v.Mode = "live" },
		"untrusted-protocol":      func(_ *Input, d *Deployment) { d.Baseline.Protocol = "draft" },
		"unsafe-label":            func(_ *Input, d *Deployment) { d.Candidate.Tool.Description = "a\u202eb" },
	}
	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			v := sampleInput(t, "default")
			edit(&v, &v.Deployments[0])
			r, err := Evaluate(encode(t, v))
			if err == nil || !reflect.DeepEqual(r, Report{}) {
				t.Fatal(err, r)
			}
		})
	}
}

func TestToolChangeStrictJSON(t *testing.T) {
	v := sampleInput(t, "default")
	raw := encode(t, v)
	bad := [][]byte{
		nil, bytes.Repeat([]byte(" "), MaxInput+1), bytes.Replace(raw, []byte(`"mode"`), []byte(`"Mode"`), 1),
		bytes.Replace(raw, []byte(`"inputSchema":{`), []byte(`"inputSchema":{"type":"object",`), 1),
		bytes.Replace(raw, []byte(`"mode":`), []byte(`"mode":"synthetic","mode":`), 1),
		bytes.Replace(raw, []byte(`"tool":{`), []byte(`"tool":{"text":"forbidden",`), 1),
		bytes.Replace(raw, []byte(`"mode":`), []byte(`"unrecognized":1,"mode":`), 1),
		append(bytes.Clone(raw), []byte("{}")...),
	}
	for i, test := range bad {
		if _, err := Evaluate(test); err == nil {
			t.Fatal("accepted", i)
		}
	}
	v.Deployments[0].Candidate.Tool.OutputSchema = json.RawMessage("null")
	if _, err := Evaluate(encode(t, v)); err == nil {
		t.Fatal("null output schema")
	}
}
