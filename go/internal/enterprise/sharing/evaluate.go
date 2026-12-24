package sharing

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const unknown = "unknown"

type receiptSet struct {
	rows     map[string]Receipt
	conflict bool
}

type projection struct {
	report   Report
	sources  map[string]catalog.Source
	assets   map[string]catalog.Asset
	identity map[string]catalog.SourceStatus
	bindings map[catalog.Endpoint]catalog.Binding
	proofs   map[catalog.Endpoint]string
	cases    map[string]*receiptSet
}

// Evaluate replays one synthetic cutoff without mutating the embedded
// registry, the original export, or any live sharing configuration.
func Evaluate(raw []byte) (Report, error) {
	in, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	sources, err := in.validate()
	if err != nil {
		return Report{}, err
	}
	registry, err := in.registry()
	if err != nil {
		return Report{}, err
	}
	p := projection{
		report:  Report{Schema: ReportSchema, Mode: in.Mode, Scope: in.Scope, At: in.At.UTC(), KnownAt: in.KnownAt.UTC(), Summary: Summary{Registered: len(in.Reviews)}},
		sources: sources, assets: map[string]catalog.Asset{}, identity: map[string]catalog.SourceStatus{},
		bindings: map[catalog.Endpoint]catalog.Binding{}, proofs: map[catalog.Endpoint]string{}, cases: map[string]*receiptSet{},
	}
	p.index(registry, in.Registry.Batches)
	p.collect(in.Reviews, in.Receipts)
	for _, r := range in.Reviews {
		f := p.review(r)
		f.finish()
		p.report.Summary.count(f)
		p.report.Findings = append(p.report.Findings, f)
	}
	slices.SortFunc(p.report.Findings, func(a, b Finding) int { return cmp.Compare(a.CaseID, b.CaseID) })
	return p.report, nil
}

func (p *projection) index(r catalog.Report, batches []catalog.Batch) {
	for _, a := range r.Assets {
		p.assets[a.ID] = a
	}
	for _, s := range r.Sources {
		if s.Role == "posture" && s.State == "reported" {
			p.identity[s.ID] = s
		}
	}
	for _, b := range r.Bindings {
		p.bindings[b.Endpoint] = b
	}
	for _, batch := range batches {
		selected := p.identity[batch.SourceID]
		if selected.BatchID != batch.ID || !selected.At.Equal(batch.At) || !selected.KnownAt.Equal(batch.KnownAt) {
			continue
		}
		for _, fact := range batch.Facts {
			if fact.Attributes["identity_verified"] == "yes" {
				ep := catalog.Endpoint{SourceID: batch.SourceID, BindingID: fact.BindingID, ExternalRef: fact.ExternalRef}
				p.proofs[ep] = fact.Evidence
			}
		}
	}
}

func (p *projection) collect(reviews []Review, receipts []Receipt) {
	for _, r := range reviews {
		p.cases[r.ID] = &receiptSet{rows: map[string]Receipt{}}
	}
	seen := map[string]Receipt{}
	for _, row := range receipts {
		if row.At.After(p.report.At) || row.KnownAt.After(p.report.KnownAt) {
			continue
		}
		row.At, row.KnownAt, row.ValidUntil = row.At.UTC(), row.KnownAt.UTC(), row.ValidUntil.UTC()
		set := p.cases[row.CaseID]
		if other, ok := seen[row.Evidence]; ok {
			if row != other {
				set.conflict = true
				p.cases[other.CaseID].conflict = true
			}
			continue
		}
		seen[row.Evidence] = row
		role := p.sources[row.SourceID].Role
		if _, ok := set.rows[role]; ok {
			set.conflict = true
		}
		set.rows[role] = row
	}
}

// The identity registry can attest several objects. Distinct evidence
// roles, however, cannot be siblings under the same upstream authority.
type independence map[string]string

func (names independence) reserve(role, sourceID, connector, authority string) bool {
	for _, key := range []string{"source/" + sourceID, "connector/" + connector, "authority/" + authority} {
		key = strings.ToLower(key)
		if prior, ok := names[key]; ok && prior != role {
			return false
		}
		names[key] = role
	}
	return true
}

func (p *projection) review(r Review) Finding {
	asset, actor, service := p.assets[r.AssetID], p.assets[r.ActorID], p.assets[r.ServiceID]
	id := evidence.HashBytes([]byte(strings.Join([]string{ReportSchema, p.report.TenantID, p.report.Region, p.report.Environment,
		r.ID, r.AssetID, r.ActorID, r.ServiceID, r.OperationRef, subjectKey(r.Asset), subjectKey(r.Actor), subjectKey(r.Service)}, "/")))
	f := Finding{
		ID: id, CaseID: r.ID, AssetID: r.AssetID, Kind: asset.Kind, Owner: asset.Owner, At: p.report.At,
		Exposure: unknown, Service: unknown, Access: unknown, Transfer: unknown, Classification: unknown,
		Evidence: []string{}, Gaps: []string{}, RiskReasons: []string{}, Trail: []Citation{},
	}
	if f.Kind == "" {
		f.Kind = unknown
	}
	if !r.Covers(p.report.At, p.report.KnownAt) {
		return f.hold("review_unauthorized")
	}
	f.Evidence = append(f.Evidence, r.AuthorizationRef)
	if !slices.Contains([]string{"assistant", "knowledge_source", "external_ai_service"}, asset.Kind) ||
		!slices.Contains([]string{"user", "service_identity"}, actor.Kind) || service.Kind != "external_ai_service" {
		return f.hold("unverified_identity")
	}
	if asset.Owner == "" || actor.Owner == "" || service.Owner == "" {
		return f.hold("missing_owner")
	}
	set := p.cases[r.ID]
	if set.conflict {
		return f.hold("receipt_conflict")
	}
	names := independence{}
	objects := []struct {
		endpoint catalog.Endpoint
		subject  catalog.Asset
	}{{r.Asset, asset}, {r.Actor, actor}, {r.Service, service}}
	for _, obj := range objects {
		ep := obj.endpoint
		binding, ok := p.bindings[ep]
		s := p.identity[ep.SourceID]
		if !ok || binding.AssetID != obj.subject.ID || p.proofs[ep] == "" || obj.subject.Attributes[ep.SourceID+"/identity_verified"] != "yes" {
			return f.hold("unverified_binding")
		}
		names.reserve("identity", s.ID, s.Connector, s.Authority)
		f.Evidence = append(f.Evidence, binding.Evidence, s.BatchID, p.proofs[ep])
	}
	accepted := map[string]Receipt{}
	for _, role := range []string{"policy", "approval", "audit", "transfer", "classification"} {
		row, ok := set.rows[role]
		if !ok {
			continue
		}
		s := p.sources[row.SourceID]
		if row.Target != r.Target || row.OperationRef != r.OperationRef {
			return f.hold("target_conflict")
		}
		if !names.reserve(role, s.ID, s.Connector, s.Authority) || slices.Contains(f.Evidence, row.Evidence) {
			return f.hold("authority_conflict")
		}
		if !s.Covers(p.report.At, p.report.KnownAt) || !s.Covers(row.At, p.report.KnownAt) || !r.Covers(row.At, p.report.KnownAt) {
			return f.hold("source_unauthorized")
		}
		for _, obj := range objects {
			if !p.bindings[obj.endpoint].Covers(row.At, p.report.KnownAt) {
				return f.hold("outside_binding_window")
			}
		}
		if p.report.At.Sub(row.At) > time.Duration(s.MaxAgeSeconds)*time.Second || !row.ValidUntil.IsZero() && !p.report.At.Before(row.ValidUntil) {
			f.Gaps = append(f.Gaps, "expired_"+role)
			continue
		}
		accepted[role] = row
	}
	if accepted["audit"].State == "denied" && accepted["transfer"].State == "confirmed" {
		return f.hold("receipt_conflict")
	}
	f.AllowedAudience, f.ServiceID = r.AllowedAudience, service.ID
	if _, ok := accepted["audit"]; ok {
		f.ActorID, f.ActorKind, f.OperationRef = actor.ID, actor.Kind, r.OperationRef
	}
	f.reconcile(accepted)
	return f
}

func subjectKey(e catalog.Endpoint) string {
	return strings.Join([]string{e.SourceID, e.ExternalRef, e.BindingID}, "/")
}

func (f Finding) hold(reason string) Finding {
	f.Gaps = []string{reason}
	return f
}
