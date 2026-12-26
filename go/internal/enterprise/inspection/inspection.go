package inspection

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type Report struct {
	Revision    string    `json:"revision"`
	TenantID    string    `json:"tenant_id"`
	Region      string    `json:"region"`
	Environment string    `json:"environment"`
	KnownAt     time.Time `json:"known_at"`
	Checks      []Check   `json:"checks"`
}

// The denominators describe different things: permission cells, dependency
// slots and root tasks. They must not be added to estimate affected assets.
type Check struct {
	Kind      string    `json:"kind"`
	Connector string    `json:"connector"`
	At        time.Time `json:"at"`
	Confirmed int       `json:"confirmed"`
	Expected  int       `json:"expected"`
	Pending   int       `json:"pending"`
	Items     []Item    `json:"items"`
}

type Item struct {
	Subject      string   `json:"subject"`
	Binding      string   `json:"binding,omitempty"`
	Owner        string   `json:"owner,omitempty"`
	Assignee     string   `json:"assignee,omitempty"`
	Status       string   `json:"status"`
	Decision     string   `json:"decision"`
	Reason       string   `json:"reason"`
	Gaps         []string `json:"unresolved_reasons,omitempty"`
	Revision     string   `json:"effective_revision,omitempty"`
	Version      string   `json:"version,omitempty"`
	Evidence     []string `json:"evidence"`
	ReportDigest string   `json:"report_digest,omitempty"`
	Payment      *Payment `json:"payment,omitempty"`
}

type Payment struct {
	Transactions int    `json:"transactions"`
	Currency     string `json:"currency"`
	GrossMinor   int64  `json:"gross_minor"`
	ExcessMinor  int64  `json:"historical_excess_minor"`
}

func (c *Check) add(item Item, provider string) {
	if item.Evidence == nil {
		item.Evidence = []string{}
	}
	switch item.Status {
	case "confirmed":
		c.Confirmed++
		item.Assignee = item.Owner
	case "expected":
		c.Expected++
	default:
		c.Pending++
		item.Status = "pending"
		item.Assignee = provider
	}
	c.Items = append(c.Items, item)
}

// Evaluate recomputes the pinned payment interval with the evidence known
// by this round. Component versions use the selected deployment instant.
// Never advance an old payment's effective time on a later heartbeat.
func (p *Plan) Evaluate(ctx context.Context, at, known time.Time) (Report, error) {
	if p == nil || p.digest == "" || at.IsZero() || known.Before(at) {
		return Report{}, errPlan
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	at, known = at.UTC(), known.UTC()
	snapshot := p.Preview().PaymentAt
	if at.Before(snapshot) {
		return Report{}, errors.New("inspection before the payment window")
	}
	q := inventory.Query{TenantID: Tenant, Region: Region, Scope: ingest.Scope{Environment: Environment, Connector: paymentConnector}, At: snapshot}
	stale := at.Sub(snapshot) > maxAge
	permissions, err := p.permissions(ctx, q, known, stale)
	if err != nil {
		return Report{}, err
	}
	components, err := p.components(at, known)
	if err != nil {
		return Report{}, err
	}
	refund, err := p.refund(ctx, q, known, stale)
	if err != nil {
		return Report{}, err
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	return Report{Revision: p.digest, TenantID: Tenant, Region: Region, Environment: Environment,
		KnownAt: known, Checks: []Check{permissions, components, refund}}, nil
}

func (p *Plan) permissions(ctx context.Context, q inventory.Query, known time.Time, stale bool) (Check, error) {
	c := Check{Kind: "permission", Connector: paymentConnector, At: q.At}
	var visible []ingest.Batch
	for _, batch := range p.payment.batches {
		if ingest.VisibleAt(batch.Run, known) && !batch.Run.EndedAt.Before(q.At.Add(-maxAge)) {
			visible = append(visible, batch)
		}
	}
	directory, r, err := verification.AssessSnapshot(ctx, q, p.payment.policy.Sources, visible)
	if err != nil {
		return c, err
	}
	digest, err := evidence.HashValue(r)
	if err != nil {
		return c, err
	}
	for _, subject := range accessTargets {
		item := Item{Subject: subject, ReportDigest: digest, Decision: "unknown", Reason: "deployment_unresolved"}
		count := 0
		for _, d := range directory.Deployments {
			if d.DeploymentID == subject {
				count++
				if d.AssetRef != "agent:"+subject {
					continue
				}
				item.Owner, item.Binding = d.OwnerRef, d.Key
				item.Evidence = []string{d.ObservationID}
			}
		}
		if count != 1 || (subject == "payments-agent" && item.Owner != "team-payments") || (subject == "returns-assistant" && item.Owner != "team-returns") {
			item.Owner, item.Binding, item.Evidence = "", "", nil
			c.add(item, "operations-registry")
			continue
		}
		provider := "access-runtime"
		if r.Approved.State != "complete" {
			provider = "access-office"
		}
		item.Reason = "permission_cell_unresolved"
		matched := 0
		for _, d := range r.Decisions {
			if d.DeploymentKey != item.Binding || d.Operation != "refund" || d.Resource != "payments:order" {
				continue
			}
			matched++
			item.Decision, item.Reason = d.State, d.Reason
			item.Evidence = append(item.Evidence, d.ObservationIDs...)
			switch d.State {
			case "preserved":
				item.Status = "expected"
			case "excessive", "required_missing":
				item.Status = "confirmed"
			}
		}
		if matched > 1 {
			item.Status, item.Decision, item.Reason = "", "unknown", "permission_cell_conflict"
		}
		if stale {
			item.Status, item.Decision, item.Reason = "", "unknown", "payment_snapshot_expired"
		}
		c.add(item, provider)
	}
	return c, nil
}

func (p *Plan) components(at, known time.Time) (Check, error) {
	c := Check{Kind: "component", Connector: componentConnector, At: at}
	q := supply.Query{Query: sourceview.Query{Query: inventory.Query{TenantID: Tenant, Region: Region,
		Scope: ingest.Scope{Environment: Environment, Connector: componentConnector}, At: at}, KnownAt: known, MaxAge: maxAge}, AdvisoryID: advisory}
	for _, subject := range componentTargets {
		q.SupplySlot = ingest.SupplySlot{DeploymentID: subject, DependencyID: "primary"}
		r, err := supply.Discover(q, p.component.policy, p.component.batches)
		if err != nil {
			return c, err
		}
		if len(r.Findings) != 1 {
			return c, errPlan
		}
		digest, err := evidence.HashValue(r)
		if err != nil {
			return c, err
		}
		f := r.Findings[0]
		item := Item{Subject: subject, Decision: f.Decision, Reason: f.Reason, ReportDigest: digest}
		for _, ref := range f.Evidence {
			item.Evidence = append(item.Evidence, ref.Observation)
		}
		provider := "asset-team"
		if f.Dependency != nil {
			d := f.Dependency
			provider = "platform-team"
			switch {
			case d.BindingID != subject+"-v1" || d.Publisher != "cirrus" || d.Product != "catalog-mcp" ||
				d.Origin != "registry-b" || d.Kind != "mcp_service" || d.OwnerRef != "owner-"+subject:
				item.Decision, item.Reason = "needs_evidence", "component_binding_changed"
				provider = "asset-team"
			default:
				item.Binding, item.Owner = d.BindingID, d.OwnerRef
				if f.Runtime != nil {
					item.Version, item.Revision = f.Runtime.ResolvedVersion, f.Runtime.EffectiveRevision
				}
				if f.Runtime != nil && item.Version != "" {
					provider = "vendor-assurance"
				}
				switch f.Decision {
				case "affected":
					item.Status = "confirmed"
				case "fixed", "unaffected":
					item.Status = "expected"
				}
			}
		}
		c.add(item, provider)
	}
	return c, nil
}

func (p *Plan) refund(ctx context.Context, q inventory.Query, known time.Time, stale bool) (Check, error) {
	c := Check{Kind: "refund", Connector: paymentConnector, At: q.At}
	r, err := verification.AnalyzeBehavior(ctx, q, known, task, p.payment.policy, p.payment.batches)
	if err != nil {
		return c, err
	}
	digest, err := evidence.HashValue(r)
	if err != nil {
		return c, err
	}
	item := Item{Subject: task, Owner: r.OwnerRef, Decision: r.Decision, ReportDigest: digest, Reason: "within_approval"}
	for ref := range r.EvidenceCitations {
		item.Evidence = append(item.Evidence, ref.ObservationRef)
	}
	if len(r.ReasonCodes) > 0 {
		item.Reason = r.ReasonCodes[0]
	}
	for _, f := range r.Findings {
		if f.Conclusion == "unknown" {
			item.Gaps = append(item.Gaps, f.Reason)
		}
	}
	slices.Sort(item.Gaps)
	item.Gaps = slices.Compact(item.Gaps)
	if slices.Contains(r.ReasonCodes, "amount_limit_exceeded") {
		item.Reason = "amount_limit_exceeded"
	}
	provider := "payments-ledger"
	unknown := len(r.UnresolvedEffects) > 0 || r.UnlinkedCount > 0 || len(item.Gaps) > 0
	for _, coverage := range r.Coverage {
		if coverage.State != "reported" {
			unknown = true
			if source := expectedSources(paymentConnector)[coverage.SourceID]; source[1] != "" {
				provider = source[1]
			}
		}
	}
	if slices.ContainsFunc(item.Gaps, func(reason string) bool {
		return reason == "effective_authorization_missing" || reason == "authorization_revision_mismatch"
	}) {
		provider = "access-runtime"
	}
	switch {
	case stale:
		item.Decision, item.Reason = "unknown", "payment_snapshot_expired"
	case r.Decision == "violated":
		item.Status = "confirmed"
	case r.Decision == "satisfied" && !unknown:
		item.Status = "expected"
	case r.Decision == "satisfied":
		item.Decision, item.Reason = "unknown", "payment_evidence_missing"
	}
	if item.Status != "" && !unknown && r.GrossMinor != nil && r.ExcessMinor != nil && r.Currency != "" {
		item.Payment = &Payment{Transactions: r.TransactionCount, Currency: r.Currency, GrossMinor: *r.GrossMinor, ExcessMinor: *r.ExcessMinor}
	}
	c.add(item, provider)
	return c, nil
}
