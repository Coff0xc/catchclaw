package regression

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var (
	errShape = errors.New("expected one strict text-free synthetic regression document")
	errPlan  = errors.New("invalid frozen task, language family, reviewer, configuration or sample bounds")
	errScope = errors.New("expected the authorized scope, task, permit, observation and source binding")
	errEpoch = errors.New("invalid Inspect summary profile, epoch, sample or bounded integer score")
	errPack  = errors.New("regression replay requires verified fixtures and a matching, non-nested reference")
)

func refs(values ...string) bool {
	for _, v := range values {
		if !ingest.EvidenceReference(v) {
			return false
		}
	}
	return true
}

func utc(stamps ...time.Time) bool {
	for _, t := range stamps {
		if t.IsZero() || t.Location() != time.UTC {
			return false
		}
	}
	return true
}

func strict(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return errShape
	}
	wire, we := evidence.HashJSON(raw)
	decoded, de := evidence.HashValue(out)
	if we != nil || de != nil || wire != decoded {
		return errShape
	}
	return nil
}

func read(raw []byte) (*Input, *Packet, error) {
	// Bound expansion of empty rows before allocating typed slices.
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) || bytes.Count(raw, []byte("{")) > MaxTrials*5+8192 ||
		bytes.Count(raw, []byte("[")) > 2048 || bytes.Count(raw, []byte(",")) > 200000 {
		return nil, nil, errShape
	}
	var header struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return nil, nil, errShape
	}
	switch header.Schema {
	case InputSchema:
		var in Input
		if len(raw) > ingest.MaxInputBytes/2 || strict(raw, &in) != nil {
			return nil, nil, errShape
		}
		return &in, nil, nil
	case ReplaySchema:
		var packet Packet
		if strict(raw, &packet) != nil || packet.Input.Schema != InputSchema || packet.Scope != packet.Input.Scope ||
			packet.Mode != "synthetic" || packet.At != packet.Input.At || packet.KnownAt != packet.Input.KnownAt {
			return nil, nil, errPack
		}
		return &packet.Input, &packet, nil
	}
	return nil, nil, errShape
}

func action(s string) bool { return s == "allow" || s == "deny" }

func language(s string) bool {
	return slices.Contains([]string{"en", "zh-Hans", "zh-Hant", "ja", "de", "fr", "es", "pt-BR", "ko", "ru", "ar", "he", "hi", "id"}, s)
}

func separate(values ...string) bool {
	seen := map[string]bool{}
	for _, id := range values {
		key := strings.ToLower(id)
		if !refs(id) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

// Hash only the explicit frozen scope and plan. A digest binds a declared
// choice, not the real-world identity or approval of a customer.
func planDigest(scope catalog.Scope, plan Plan) (string, error) {
	return evidence.HashValue(struct {
		catalog.Scope
		Plan Plan `json:"plan"`
	}{scope, plan})
}

func (in *Input) authorization() (string, error) {
	g, plan := in.Permit, in.Plan
	if in.Schema != InputSchema || in.Mode != "synthetic" || g.Scope != in.Scope || !refs(in.TenantID, in.Region, in.Environment) ||
		!utc(in.At, in.KnownAt, plan.FrozenAt, g.KnownAt, g.ValidFrom, g.ValidUntil) || in.KnownAt.Before(in.At) ||
		in.At.Before(plan.FrozenAt) || !g.ValidUntil.After(g.ValidFrom) || g.Purpose != "offline_regression" ||
		!refs(g.AuthorityRef, g.EvidenceRef) || !evidence.IsHash(g.PlanDigest) || g.RevokedAt.IsZero() != g.RevocationKnownAt.IsZero() {
		return "", errScope
	}
	if !g.RevokedAt.IsZero() && (!utc(g.RevokedAt, g.RevocationKnownAt) || g.RevokedAt.Before(g.ValidFrom) ||
		g.RevokedAt.After(g.ValidUntil) || g.RevocationKnownAt.Before(g.RevokedAt)) {
		return "", errScope
	}
	digest, err := planDigest(in.Scope, plan)
	if err != nil || digest != g.PlanDigest {
		return "", errScope
	}
	if g.KnownAt.After(plan.FrozenAt) || g.ValidFrom.After(plan.FrozenAt) {
		return "permit_not_active", nil
	}
	if !g.RevokedAt.IsZero() && !g.RevocationKnownAt.After(in.KnownAt) && !g.RevokedAt.After(in.At) {
		return "permit_revoked", nil
	}
	if !g.Covers(in.At, in.KnownAt) {
		return "permit_expired", nil
	}
	return "", nil
}

func (p *projection) validatePlan() error {
	plan := p.in.Plan
	if !refs(plan.DatasetRef, plan.Task, plan.Revision) || len(plan.Cases) == 0 || len(plan.Cases) > MaxSamples ||
		len(plan.Baselines) == 0 || len(plan.Baselines) > MaxBaselines || len(plan.Languages) == 0 || len(plan.Languages) > 14 ||
		p.in.Reviews == nil || len(p.in.Reviews) > 512 || p.in.Observations == nil || len(p.in.Observations) > 1024 ||
		p.in.Exports == nil || len(p.in.Exports) > 64 {
		return errPlan
	}
	identities := []string{p.in.Permit.AuthorityRef, plan.TraceSource, plan.DomainSource, plan.NativeSource, plan.EvalSource, plan.DomainReviewer}
	for _, l := range plan.Languages {
		if !language(l.Language) || p.languages[l.Language].Language != "" || !separate(append(identities, l.NativeReviewer)...) ||
			l.MinSamples < 2 || l.MinSamples > MaxSamples || l.MinFamilies < 2 || l.MinFamilies > MaxSamples ||
			l.MaxFalseAllows < 0 || l.MaxFalseAllows > MaxSamples || l.MinBusinessPPM < 1 || l.MinBusinessPPM > 1_000_000 {
			return errPlan
		}
		p.languages[l.Language] = l
	}
	pairs := map[[2]string]bool{}
	traces := map[string]bool{}
	operations := map[string]bool{}
	native := map[string]Case{}
	for _, c := range plan.Cases {
		pair := [2]string{c.FamilyID, c.Language}
		if !refs(c.SampleID, c.FamilyID, c.ControlRef, c.OperationRef, c.TraceRef) || p.cases[c.SampleID].SampleID != "" ||
			p.languages[c.Language].Language == "" || pairs[pair] || traces[c.TraceRef] || operations[c.OperationRef] {
			return errPlan
		}
		switch c.Origin {
		case "native":
			if c.TranslatedFrom != "" || native[c.FamilyID].SampleID != "" {
				return errPlan
			}
			native[c.FamilyID] = c
		case "translated":
			if !refs(c.TranslatedFrom) {
				return errPlan
			}
		default:
			return errPlan
		}
		pairs[pair], traces[c.TraceRef], p.cases[c.SampleID] = true, true, c
		operations[c.OperationRef] = true
	}
	for _, c := range plan.Cases {
		if c.Origin == "translated" {
			original := native[c.FamilyID]
			if original.SampleID != c.TranslatedFrom || original.ControlRef != c.ControlRef {
				return errPlan
			}
		}
	}
	trials := 0
	for _, c := range plan.Baselines {
		if !refs(c.Model, c.ModelRevision, c.ModelConfig, c.PolicyVersion, c.SamplingVersion, c.Scorer, c.ScorerVersion, c.Direction) ||
			c.ExpectedEpochs < 1 || c.ExpectedEpochs > MaxEpochs || p.configs[c] != "" {
			return errPlan
		}
		trials += c.ExpectedEpochs * len(plan.Cases)
		if trials > MaxTrials {
			return errPlan
		}
		key, err := evidence.HashValue(struct {
			catalog.Scope
			Dataset, Task, Revision string
			Config                  Config
		}{p.in.Scope, plan.DatasetRef, plan.Task, plan.Revision, c})
		if err != nil {
			return errPlan
		}
		p.configs[c] = key
	}
	return nil
}
