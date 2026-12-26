package ticket

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestPolicyRequiresSeparateEventSource(t *testing.T) {
	p := example().policy
	p.ReaderRef = p.EventSource
	if p.valid() {
		t.Fatal("notifier is also independent reader")
	}
	p = example().policy
	p.GrantAuthority = p.EventSource
	if p.valid() {
		t.Fatal("notifier is also granting authority")
	}
}

func TestPermitPrecedesLookups(t *testing.T) {
	tests := []struct {
		name, reason string
		edit         func(*fixture)
	}{
		{"project moved", "ticket_moved", func(x *fixture) { x.Readback.ProjectID = "next" }},
		{"issue reused", "ticket_moved", func(x *fixture) { x.History.IssueID = "other" }},
		{"different site", "ticket_moved", func(x *fixture) { x.Deliveries[0].Event.Data.SiteRef = "other" }},
		{"different subject", "ticket_moved", func(x *fixture) { x.Deliveries[0].Event.Subject = "issue/9999" }},
		{"different plan", "stale_plan", func(x *fixture) { x.Plan.Revision++ }},
		{"rebound row", "stale_plan", func(x *fixture) {
			x.Plan.Targets[0].BindingID = "reassigned"
			forged := x.policy
			forged.Plan = x.Plan
			x.Permit.Binding = forged.binding()
			for i := range x.Deliveries {
				x.Deliveries[i].Event.Data.Binding = x.Permit.Binding
			}
			x.Readback.Binding, x.History.Binding = x.Permit.Binding, x.Permit.Binding
		}},
		{"different intent", "stale_plan", func(x *fixture) { x.Readback.PlanRef = evidence.HashBytes([]byte("old")) }},
		{"different event plan", "stale_plan", func(x *fixture) { x.Deliveries[0].Event.Data.PlanRef = evidence.HashBytes([]byte("old")) }},
		{"different grant", "grant_mismatch", func(x *fixture) { x.Permit.EvidenceRef = "unlisted" }},
		{"different authority", "grant_mismatch", func(x *fixture) { x.Permit.AuthorityRef = x.policy.ReaderRef }},
		{"ticket moved", "ticket_moved", func(x *fixture) { x.Permit.ProjectID = "unauthorized" }},
		{"expanded duration", "grant_mismatch", func(x *fixture) { x.Permit.ValidUntil = at(61) }},
		{"effective expiry", "grant_inactive", func(x *fixture) { x.Permit.ValidUntil = x.At }},
		{"evidence expiry", "grant_inactive", func(x *fixture) { x.Permit.ValidUntil = x.KnownAt }},
		{"late revocation", "grant_revoked", func(x *fixture) { x.Permit.RevokedAt, x.Permit.RevocationKnownAt = at(19), at(42) }},
		{"host withdrawal", "grant_revoked", func(x *fixture) { x.policy.Window.RevokedAt, x.policy.Window.RevocationKnownAt = at(19), at(42) }},
		{"unapproved producer", "source_mismatch", func(x *fixture) { x.Deliveries[0].Event.Source = "urn:other" }},
		{"unapproved reader", "source_mismatch", func(x *fixture) { x.History.ReaderRef = "webhook" }},
		{"read before grant", "source_mismatch", func(x *fixture) { x.Permit.KnownAt = at(8) }},
		{"grant reused for readback", "source_mismatch", func(x *fixture) { x.Readback.EvidenceRef = x.Permit.EvidenceRef }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			x := example()
			test.edit(&x)
			got := x.report(t)
			if got.External.State != "blocked" || got.External.Reason != test.reason {
				t.Fatal(got)
			}
			data := encode(t, got)
			for _, secret := range []string{x.fact.CaseID, x.fact.CaseDigest, x.fact.OwnerRef, x.fact.DeploymentID, "reassigned", "unlisted"} {
				if bytes.Contains(data, []byte(secret)) {
					t.Fatal("looked up or disclosed a blocked target")
				}
			}
		})
	}
	x := example()
	x.Permit.RevokedAt, x.Permit.RevocationKnownAt = at(19), at(43)
	if x.report(t).External.State != "done" {
		t.Fatal("unseen revocation rewrote old knowledge")
	}
}

func TestStrictBoundedInput(t *testing.T) {
	x := example()
	data := encode(t, x.Input)
	replace := func(from, to string) []byte { return bytes.Replace(data, []byte(from), []byte(to), 1) }
	for name, raw := range map[string][]byte{
		"empty":                      nil,
		"trailing":                   append(bytes.Clone(data), data...),
		"alias":                      replace(`"deliveries"`, `"Deliveries"`),
		"case-insensitive duplicate": replace(`"deliveries"`, `"Deliveries":[],"deliveries"`),
		"duplicate":                  replace(`"deliveries"`, `"deliveries":[],"deliveries"`),
		"self assessment":            replace(`"deliveries"`, `"verified":true,"deliveries"`),
		"binary payload":             replace(`"data"`, `"data_base64":"AQ==","data"`),
		"uri":                        replace(`"subject"`, `"url":"https://example.invalid/","subject"`),
		"malformed":                  append(bytes.Clone(data), 0xff),
		"oversized":                  bytes.Repeat([]byte{' '}, MaxBytes+1),
		"nested":                     bytes.Repeat([]byte{'['}, maxPages+4),
	} {
		if _, err := Reconcile(raw, []Policy{x.policy}, nil); !errors.Is(err, errInvalid) {
			t.Fatal(name, err)
		}
	}
	for name, edit := range map[string]func(*fixture){
		"real mode":                func(x *fixture) { x.Mode = "production" },
		"known before effective":   func(x *fixture) { x.KnownAt = at(34) },
		"permit interval":          func(x *fixture) { x.Permit.ValidUntil = x.Permit.ValidFrom },
		"omitted revocation clock": func(x *fixture) { x.Permit.RevokedAt = at(34) },
		"orphan clock":             func(x *fixture) { x.Permit.RevocationKnownAt = at(36) },
		"blank plan":               func(x *fixture) { x.Plan.Targets = nil },
		"missing handoff":          func(x *fixture) { x.Plan.Targets[0].CaseID = "missing" },
		"unknown kind":             func(x *fixture) { x.Plan.Targets[0].Kind = "arbitrary" },
		"ingress with version":     func(x *fixture) { x.Plan.Targets[0].Kind = "ingress" },
		"unknown target release":   func(x *fixture) { x.Plan.Targets[0].Version = "" },
		"duplicate subject":        func(x *fixture) { x.Plan.Targets = append(x.Plan.Targets, x.Plan.Targets[0]) },
		"nil deliveries":           func(x *fixture) { x.Deliveries = nil },
		"delivery before event":    func(x *fixture) { x.Deliveries[0].ReceivedAt = at(0) },
		"unsupported spec":         func(x *fixture) { x.Deliveries[0].Event.SpecVersion = "1.1" },
		"non JSON content":         func(x *fixture) { x.Deliveries[0].Event.ContentType = "text/plain" },
		"bad reference":            func(x *fixture) { x.Deliveries[0].Event.ID = "an invalid reference" },
		"empty source":             func(x *fixture) { x.Deliveries[0].Event.Source = "" },
		"late transition":          func(x *fixture) { x.History.Pages[1].Changes[0].At = at(31) },
		"page overflow":            func(x *fixture) { x.History.Pages[1].Start = maxChanges + 1 },
		"wrong last update":        func(x *fixture) { x.Readback.UpdatedAt = at(31) },
		"missing history body":     func(x *fixture) { x.History.Pages = nil },
	} {
		changed := example()
		edit(&changed)
		if _, err := decode(encode(t, changed.Input)); !errors.Is(err, errInvalid) {
			t.Fatal(name, err)
		}
	}
	for _, policies := range [][]Policy{nil, {x.policy, x.policy}} {
		if _, err := Reconcile(data, policies, nil); err == nil {
			t.Fatal("missing or duplicate policy accepted")
		}
	}
	if _, err := Reconcile(data, []Policy{x.policy}, nil); err == nil {
		t.Fatal("missing lookup accepted")
	}
	testErr := errors.New("restricted")
	if _, err := Reconcile(data, []Policy{x.policy}, func(Target, time.Time, time.Time) (Fact, error) { return Fact{}, testErr }); !errors.Is(err, testErr) {
		t.Fatal("partial projection after access error")
	}
	x.Region = "other"
	if _, err := Reconcile(encode(t, x.Input), []Policy{x.policy}, nil); !errors.Is(err, ErrScope) {
		t.Fatal("wrong tenant scope")
	}
}
