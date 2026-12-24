package caseimpact

import (
	"bytes"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestCaseImpactWithdrawal(t *testing.T) {
	for name, change := range map[string]func(*fixture){
		"removed approval": func(x *fixture) { x.Approvals = []Approval{} },
		"no witnesses":     func(x *fixture) { x.Witnesses = []Witness{} },
		"revoked": func(x *fixture) {
			x.Approvals[0].RevokedAt = x.At.Add(-time.Second)
			x.Approvals[0].RevocationKnownAt = x.KnownAt
		},
		"expired":              func(x *fixture) { x.Approvals[0].ValidUntil = x.KnownAt },
		"late approval":        func(x *fixture) { x.Approvals[0].KnownAt = x.At },
		"unknown approval":     func(x *fixture) { x.Approvals[0].KnownAt = x.KnownAt.Add(time.Second) },
		"partial case history": func(x *fixture) { x.anchor.CaseDigest = evidence.HashBytes([]byte("earlier")) },
		"unknown version":      func(x *fixture) { x.anchor.Version = "" },
		"stale readback":       func(x *fixture) { x.anchor.FreshUntil = x.At.Add(-time.Millisecond) },
		"owner mismatch":       func(x *fixture) { x.anchor.OwnerRef = "previous-team" },
		"case conflict":        func(x *fixture) { x.anchor.Conflict = true },
		"wrong posture source": func(x *fixture) { x.anchor.Connector = "archive" },
		"posture reissued":     func(x *fixture) { x.Approvals[0].AssetEvidence = "reissued-binding" },
		"posture authority":    func(x *fixture) { x.Approvals[0].AssetAuthority = "new-register" },
		"business source":      func(x *fixture) { x.anchor.SourceIDs = []string{x.Approvals[0].Attestor.SourceID} },
		"old posture": func(x *fixture) {
			for i, s := range x.assets.Sources {
				if s.ID == x.anchor.Endpoint.SourceID {
					x.assets.Sources[i].At = x.anchor.ObservedAt.Add(-time.Second)
				}
			}
		},
		"second posture binding": func(x *fixture) {
			for _, b := range x.assets.Bindings {
				if b.Endpoint == x.anchor.Endpoint {
					b.BindingID = "next-version"
					x.assets.Bindings = append(x.assets.Bindings, b)
				}
			}
		},
		"wrong backend":    func(x *fixture) { x.Approvals[0].DeploymentID = "router-live" },
		"wrong grant":      func(x *fixture) { x.Approvals[0].MappingRef = "different-mapping" },
		"self assertion":   func(x *fixture) { x.Approvals[0].Attestor.Authority = x.Approvals[0].AuthorityRef },
		"shared authority": func(x *fixture) { x.Approvals[0].AuthorityRef = "VENDOR-ASSURANCE" },
		"ledger origin":    func(x *fixture) { x.Approvals[0].Attestor.SourceID = x.events.Sources[0].SourceID },
		"shared connector": func(x *fixture) { x.Approvals[0].Attestor.Connector = x.events.Connector },
		"ambiguous authority": func(x *fixture) {
			a := x.Approvals[0]
			a.Attestor.Authority = "different-team"
			x.Approvals = append(x.Approvals, a)
		},
		"witness collision": func(x *fixture) { x.Witnesses[1].EvidenceRef = x.Witnesses[0].EvidenceRef },
		"removed mappings":  func(x *fixture) { x.Mapping.Mappings = []impact.Change{} },
		"unbind": func(x *fixture) {
			for _, m := range x.Mapping.Mappings {
				x.Mapping.Mappings = append(x.Mapping.Mappings, impact.Change{ID: m.ID, Revision: m.Revision + 1,
					KnownAt: x.KnownAt, Action: "unbind", EvidenceRef: "withdraw-" + m.ID})
			}
		},
		"catalog switched version": func(x *fixture) {
			for _, a := range x.assets.Assets {
				if a.ID == x.anchor.AssetID {
					a.Attributes["components/resolved_version"] = "1.3.1"
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := exercise(t, "supply")
			change(&x)
			v, native := x.review(t)
			raw := encoded(t, v)
			if v.State != "unconfirmed" || v.Summary.Linked != 0 || v.Summary.Effects != 0 || v.Summary.Delivered != 0 ||
				v.Summary.Pending == 0 || bytes.Contains(raw, []byte("delivery-0")) || bytes.Contains(raw, []byte("receipt-0")) ||
				native.Summary.Called != 2 {
				t.Fatal("withdrawn association survived or source calls disappeared", v.State, v.Summary, v.Gaps, native.Summary)
			}
		})
	}
}

func TestCaseImpactIndependentOutcomes(t *testing.T) {
	x := exercise(t, "ingress")
	x.Mapping.Mappings[0].Claim.Receipt = nil
	x.Mapping.Mappings[0].Claim.Transfer = nil
	v, native := x.review(t)
	if v.State != "partial" || v.Summary.Linked != 2 || v.Summary.Effects != 1 || v.Summary.Delivered != 0 ||
		v.Summary.Pending == 0 || v.Summary != native.Summary || v.Links[0].ReceiptID != "" || v.Links[0].TransferID != "" {
		t.Fatal("missing receipt promoted to a known result", v.State, v.Summary, v.Gaps)
	}
}

func TestCaseImpactUnknownRevocation(t *testing.T) {
	x := exercise(t, "ingress")
	x.Approvals[0].RevokedAt = x.At.Add(-time.Second)
	x.Approvals[0].RevocationKnownAt = x.KnownAt.Add(time.Second)
	v, _ := x.review(t)
	if v.Summary.Linked != 2 {
		t.Fatal("future revocation changed a historical cut")
	}
	x.Approvals[0].RevocationKnownAt = x.KnownAt
	v, _ = x.review(t)
	if v.Summary.Linked != 0 || v.Summary.Called != 0 || v.DeploymentID != x.anchor.LocalDeployment ||
		bytes.Contains(encoded(t, v), []byte("case-publisher")) {
		t.Fatal("withdrawn backend still visible")
	}
}
