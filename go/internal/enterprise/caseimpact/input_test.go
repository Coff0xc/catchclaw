package caseimpact

import (
	"bytes"
	"testing"
	"time"
)

func TestCaseImpactRejectsAmbiguousEvidence(t *testing.T) {
	x := exercise(t, "supply")
	clean := encoded(t, x.Input)
	replace := func(from, to string) []byte { return bytes.Replace(clean, []byte(from), []byte(to), 1) }
	for label, raw := range map[string][]byte{
		"empty":        []byte("{}"),
		"unknown":      replace(`"approvals"`, `"conclusion":"linked","approvals"`),
		"alias":        replace(`"approvals"`, `"Approvals"`),
		"duplicate":    replace(`"approvals"`, `"approvals":[],"approvals"`),
		"invalid utf8": append(bytes.Clone(clean), 0xff),
		"trailing":     append(bytes.Clone(clean), clean...),
		"oversized":    bytes.Repeat([]byte{' '}, 4<<20+1),
		"wrong mode":   replace("synthetic", "live"),
	} {
		if _, _, err := Evaluate(raw, x.assets, x.events, []Anchor{x.anchor}); err == nil {
			t.Fatal(label)
		}
	}
	for label, change := range map[string]func(*fixture){
		"tenant":                func(x *fixture) { x.TenantID = "other" },
		"region":                func(x *fixture) { x.Witnesses[1].Region = "other" },
		"clock":                 func(x *fixture) { x.KnownAt = x.KnownAt.Add(time.Second) },
		"missing approval list": func(x *fixture) { x.Approvals = nil },
		"missing witness list":  func(x *fixture) { x.Witnesses = nil },
		"mixed approval":        func(x *fixture) { x.Approvals[0].RouteRef = "unrelated" },
		"mixed witness":         func(x *fixture) { x.Witnesses[0].RouteRef = "unrelated" },
		"reverse grant":         func(x *fixture) { x.Approvals[0].ValidUntil = x.Approvals[0].ValidFrom },
		"bad revocation":        func(x *fixture) { x.Approvals[0].RevokedAt = x.At },
		"bad evidence hash":     func(x *fixture) { x.Approvals[0].ObservationRef = "malformed" },
		"backend":               func(x *fixture) { x.Witnesses[1].DeploymentKey = "untrusted" },
		"witness time":          func(x *fixture) { x.Witnesses[0].KnownAt = x.Witnesses[0].At.Add(-time.Second) },
		"anchors":               func(x *fixture) { x.anchor.Scope.Environment = "other" },
		"future anchor":         func(x *fixture) { x.anchor.KnownAt = x.KnownAt.Add(time.Second) },
	} {
		changed := exercise(t, "supply")
		change(&changed)
		if _, _, err := Evaluate(encoded(t, changed.Input), changed.assets, changed.events, []Anchor{changed.anchor}); err == nil {
			t.Fatal(label)
		}
	}
	for _, a := range [][]Anchor{{x.anchor, x.anchor}, make([]Anchor, MaxCases+1)} {
		if _, _, err := Evaluate(clean, x.assets, x.events, a); err == nil {
			t.Fatal("ambiguous or unbounded anchors")
		}
	}
}
