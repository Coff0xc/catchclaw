// Package verifier implements the evidence-sufficiency rules of the acceptance
// system.
//
// Each verifier answers one question: given the evidence that exists, what can
// this machine conclude, and how strongly? The answer is always a pair of axes,
// never a score. Two invariants hold across every verifier here:
//
//   - Absence of evidence is reported as missing, never as satisfied. A control
//     nobody tested cannot pass by default.
//   - "verified" is reserved for evidence the operator captured and whose
//     payload digest recomputes here. Someone else's report, however
//     authoritative, tops out at "supported".
package verifier

import (
	"context"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Verifier type names used in policies.
const (
	TypeHash        = "hash"
	TypeProvenance  = "provenance"
	TypeReplay      = "replay"
	TypeOOB         = "oob"
	TypeConfig      = "config"
	TypeSchema      = "schema"
	TypeModel       = "model_identity"
	TypeStatistical = "statistical"
	TypeProducer    = "producer"
	TypeStatement   = "statement"
	TypeApproval    = "approval"
)

// NewRegistry returns a registry with every built-in verifier installed.
func NewRegistry() *acceptance.Registry {
	registry := acceptance.NewRegistry()
	registry.Register(TypeHash, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
		return &paramVerifier{name: TypeHash, fn: checkHash, spec: spec}, nil
	})
	registry.Register(TypeProvenance, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
		return &paramVerifier{name: TypeProvenance, fn: checkProvenance, spec: spec}, nil
	})
	registry.Register(TypeReplay, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
		return &paramVerifier{name: TypeReplay, fn: checkReplay, spec: spec}, nil
	})
	registry.Register(TypeOOB, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
		return &paramVerifier{name: TypeOOB, fn: checkOOB, spec: spec}, nil
	})
	registry.Register(TypeConfig, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
		return &paramVerifier{name: TypeConfig, fn: checkConfig, spec: spec}, nil
	})
	registry.Register(TypeSchema, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
		return &paramVerifier{name: TypeSchema, fn: checkSchema, spec: spec}, nil
	})
	registry.Register(TypeModel, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
		return &paramVerifier{name: TypeModel, fn: checkModelIdentity, spec: spec}, nil
	})
	registry.Register(TypeStatistical, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
		return &paramVerifier{name: TypeStatistical, fn: checkStatistical, spec: spec}, nil
	})
	registry.Register(TypeProducer, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
		return &paramVerifier{name: TypeProducer, fn: checkProducer, spec: spec}, nil
	})
	registry.Register(TypeStatement, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
		return &paramVerifier{name: TypeStatement, fn: checkStatement, spec: spec}, nil
	})
	registry.Register(TypeApproval, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
		return &paramVerifier{name: TypeApproval, fn: checkApproval, spec: spec}, nil
	})
	return registry
}

// paramVerifier adapts a function into the verifier interface.
type paramVerifier struct {
	name string
	fn   func(acceptance.Verdict, *scope) acceptance.Verdict
	spec acceptance.VerifierSpec
}

// Type implements acceptance.Verifier.
func (p *paramVerifier) Type() string { return p.name }

// Verify implements acceptance.Verifier.
func (p *paramVerifier) Verify(_ context.Context, req acceptance.Request) (acceptance.Verdict, error) {
	base := acceptance.Verdict{Verifier: p.name}
	return p.fn(base, newScope(req, p.spec)), nil
}

// scope is the evidence view a verifier works from: usable items only, already
// narrowed to the claim, plus parameter access.
type scope struct {
	req         acceptance.Request
	spec        acceptance.VerifierSpec
	items       []evidence.Item
	quarantined int
}

func newScope(req acceptance.Request, spec acceptance.VerifierSpec) *scope {
	s := &scope{req: req, spec: spec}
	if req.Bundle == nil {
		return s
	}
	base := req.Bundle.BaseDir()
	for _, item := range req.Items() {
		validID, idErr := item.CheckID()
		if idErr != nil || !validID {
			s.quarantined++
			continue
		}
		switch item.Integrity(base).Status {
		case evidence.IntegrityMismatch, evidence.IntegrityInvalid, evidence.IntegrityMissingFile:
			s.quarantined++
			continue
		}
		s.items = append(s.items, item)
	}
	return s

}

// param reads a verifier parameter, falling back to the claim-level request.
func (s *scope) param(key, fallback string) string {
	if value, ok := s.spec.Params[key]; ok && strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value)
	}
	return strings.TrimSpace(s.req.Param(key, fallback))
}

// kinds returns usable items of the given kinds.
func (s *scope) kinds(names ...string) []evidence.Item {
	var out []evidence.Item
	for _, item := range s.items {
		for _, name := range names {
			if strings.EqualFold(item.Kind, name) {
				out = append(out, item)
				break
			}
		}
	}
	return out
}

// components returns the component references a claim covers, or the single
// component parameter when a verifier is scoped by hand.
func (s *scope) components() []string {
	if explicit := s.param("component", ""); explicit != "" {
		return []string{explicit}
	}
	return s.req.Claim.Components
}

// localIntact reports whether the operator captured the item and its payload
// digest recomputes here. This is the gate on "verified".
func (s *scope) localIntact(item evidence.Item) bool {
	if !item.Local() {
		return false
	}
	if s.req.Bundle == nil {
		return false
	}
	return item.Integrity(s.req.Bundle.BaseDir()).Verified()
}

// levelFor returns the strongest level a set of cited items can support.
func (s *scope) levelFor(items ...evidence.Item) acceptance.Evidence {
	if len(items) == 0 {
		return acceptance.EvidenceMissing
	}
	for _, item := range items {
		if !s.localIntact(item) {
			return acceptance.EvidenceSupported
		}
	}
	return acceptance.EvidenceVerified
}

func (s *scope) ids(items ...evidence.Item) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.ID)
	}
	return out
}

func (s *scope) missing(v acceptance.Verdict, detail string, gaps ...string) acceptance.Verdict {
	v.Evidence = acceptance.EvidenceMissing
	v.Security = acceptance.SecurityUnknown
	v.Detail = detail
	v.Gaps = append(v.Gaps, gaps...)
	return v
}

func (s *scope) note(v acceptance.Verdict, detail string) acceptance.Verdict {
	v.Detail = detail
	return v
}

// constrained records that a safety limit, not a missing test, stopped the check.
func (s *scope) constrained(v acceptance.Verdict, detail string, gaps ...string) acceptance.Verdict {
	v.Evidence = acceptance.EvidenceMissing
	v.Security = acceptance.SecurityConstrained
	v.Detail = detail
	v.Gaps = append(v.Gaps, gaps...)
	return v
}

func matchesComponent(item evidence.Item, components []string) bool {
	if len(components) == 0 || item.Component == "" {
		return true
	}
	for _, component := range components {
		if strings.EqualFold(item.Component, component) {
			return true
		}
	}
	return false
}

func anyOutcome(items []evidence.Item, outcome string) []evidence.Item {
	var out []evidence.Item
	for _, item := range items {
		if strings.EqualFold(item.Outcome, outcome) {
			out = append(out, item)
		}
	}
	return out
}
