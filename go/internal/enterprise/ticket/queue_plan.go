package ticket

import (
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	ApprovalSchema = "catchclaw.synthetic-ticket-approval/v1"
	MaxBatch       = 2
	maxQueueItems  = 128
)

// Directory is registered independently of the ticket export. An absent
// registration keeps an item with ownership review and never grants access.
type Directory struct {
	Scope               catalog.Scope
	Requester, Approver string
	Routes              []Route
	Approvals           map[string]string // approval ID to independently registered digest
}

type Route struct {
	DeploymentID, BindingID, Owner, Backup string
}

func (d Directory) valid() bool {
	if !refs(d.Scope.TenantID, d.Scope.Region, d.Scope.Environment, d.Requester, d.Approver) ||
		d.Requester == d.Approver || len(d.Routes) > maxTargets {
		return false
	}
	if len(d.Approvals) > maxTargets {
		return false
	}
	for id, digest := range d.Approvals {
		if !refs(id) || !evidence.IsHash(digest) {
			return false
		}
	}
	seen := map[[2]string]bool{}
	for _, r := range d.Routes {
		key := [2]string{r.DeploymentID, r.BindingID}
		if seen[key] || !refs(r.DeploymentID, r.BindingID, r.Owner, r.Backup) ||
			r.Owner == r.Backup || r.Owner == d.Approver || r.Backup == d.Approver {
			return false
		}
		seen[key] = true
	}
	return true
}

// Assignment is the exact unit signed off by the synthetic review desk.
// ItemID also commits to the case identity, evidence and plan details.
type Assignment struct {
	ItemID       string `json:"item_id"`
	DeploymentID string `json:"deployment_id"`
	BindingID    string `json:"binding_id"`
	Round        uint64 `json:"round"`
	Owner        string `json:"owner"`
	Backup       string `json:"backup"`
	CaseDigest   string `json:"case_digest"`
}

type QueueApproval struct {
	Schema      string        `json:"schema"`
	ID          string        `json:"approval_id"`
	Scope       catalog.Scope `json:"scope"`
	Binding     Binding       `json:"ticket"`
	Requester   string        `json:"requester"`
	Approver    string        `json:"approver"`
	IssuedAt    time.Time     `json:"issued_at"`
	Until       time.Time     `json:"until"`
	Assignments []Assignment  `json:"assignments"`
}

func ParseQueueApproval(raw []byte) (QueueApproval, error) {
	var a QueueApproval
	if len(raw) > 16<<10 || ingest.DecodeDocument(raw, &a) != nil {
		return QueueApproval{}, errors.New("invalid synthetic approval")
	}
	actual, e1 := evidence.HashJSON(raw)
	expected, e2 := evidence.HashValue(a)
	if e1 != nil || e2 != nil || actual != expected || a.Schema != ApprovalSchema || !refs(a.ID) ||
		len(a.Assignments) < 1 || len(a.Assignments) > MaxBatch {
		return QueueApproval{}, errors.New("unexpected approval fields or batch size")
	}
	return a, nil
}

// QueueItem retains the original review row independently from the local
// routing status. None of the row, ticket or business facts can be amended by
// a delivery acknowledgment.
type QueueItem struct {
	Assignment   Assignment `json:"assignment"`
	Binding      Binding    `json:"ticket"`
	PlanID       string     `json:"plan_id"`
	PlanRevision uint64     `json:"plan_revision"`
	PermitRef    string     `json:"permit_ref"`
	KnownAt      time.Time  `json:"known_at"`
	Until        time.Time  `json:"until"`
	Review       Row        `json:"review"`
	Status       string     `json:"status"`
	ApprovalID   string     `json:"approval_id,omitempty"`
	Recipient    string     `json:"recipient,omitempty"`
	DeliveryID   string     `json:"delivery_id,omitempty"`
	WorkspaceRef string     `json:"workspace_ref,omitempty"`
}

// QueueInput is produced from a trusted local call to Reconcile. The CLI
// reconstructs its own Report and never accepts a caller-supplied conclusion.
type QueueInput struct {
	items   []QueueItem
	summary SourceSummary
}

type SourceSummary struct {
	Ticket   Binding   `json:"ticket"`
	External External  `json:"external"`
	Summary  Summary   `json:"summary"`
	Business *Business `json:"business,omitempty"`
	At       time.Time `json:"at"`
	KnownAt  time.Time `json:"known_at"`
}

// PrepareInput matches the trusted report with the actual exchange and
// independent directory. An external "done" does not choose any case result.
func PrepareInput(exchange []byte, r Report, d Directory) (QueueInput, error) {
	in, err := decode(exchange)
	if err != nil {
		return QueueInput{}, err
	}
	ref, err := evidence.HashValue(in.Plan)
	if err != nil || !d.valid() || r.Binding == nil || r.External.State == "blocked" || r.Schema != ReportSchema ||
		r.Mode != "synthetic" || r.Scope != d.Scope || in.Scope != d.Scope || in.Permit.Binding != *r.Binding ||
		in.Permit.PlanRef != ref || !r.At.Equal(in.At) || !r.KnownAt.Equal(in.KnownAt) ||
		!in.Permit.Covers(in.KnownAt, in.KnownAt) || len(in.Plan.Targets) != len(r.Deployments) ||
		r.Summary.Bindings != len(in.Plan.Targets) {
		return QueueInput{}, ErrScope
	}
	limit := in.Permit.ValidUntil
	if !in.Permit.RevokedAt.IsZero() && in.Permit.RevokedAt.Before(limit) {
		limit = in.Permit.RevokedAt
	}
	p := QueueInput{summary: SourceSummary{Ticket: *r.Binding, External: r.External, Summary: r.Summary, Business: r.Business, At: r.At, KnownAt: r.KnownAt}}
	for i, row := range r.Deployments {
		if row.Target != in.Plan.Targets[i] {
			return QueueInput{}, ErrScope
		}
		a := Assignment{DeploymentID: row.DeploymentID, BindingID: row.BindingID, Round: row.CurrentRound, Owner: row.OwnerRef, CaseDigest: row.CaseDigest}
		for _, route := range d.Routes {
			if route.DeploymentID == row.DeploymentID && route.BindingID == row.BindingID {
				if route.Owner != row.OwnerRef {
					return QueueInput{}, ErrScope
				}
				a.Backup = route.Backup
			}
		}
		status := "backlog"
		switch {
		case a.Backup == "":
			status = "hold_ownership"
		case row.CurrentRound != 0 && row.CurrentRound != row.Round:
			status = "hold_plan"
		case r.External.State != "done" && r.External.State != "reopened" && r.External.State != "in_progress":
			status = "hold_evidence"
		case row.CurrentRound == 0 || !evidence.IsHash(row.CaseDigest) || !validTime(row.At) || !validTime(row.KnownAt) ||
			row.At.After(r.At) || row.KnownAt.Before(row.At) || row.KnownAt.After(r.KnownAt):
			status = "hold_evidence"
		case row.State != "verified" && row.State != "affected" && row.State != "reopened":
			status = "hold_evidence"
		}
		item := QueueItem{Assignment: a, Binding: *r.Binding, PlanID: in.Plan.ID, PlanRevision: in.Plan.Revision,
			PermitRef: in.Permit.EvidenceRef, KnownAt: r.KnownAt, Until: limit, Review: row, Status: status}
		// Notice count, arrival order and duplicate callbacks are not case
		// evidence. They cannot create a second unit of work.
		identity := item
		identity.Review.Next = catalog.Text{} // Localization never changes authority.
		item.Assignment.ItemID, err = evidence.HashValue(struct {
			Scope catalog.Scope
			Item  QueueItem
		}{d.Scope, identity})
		if err != nil {
			return QueueInput{}, err
		}
		p.items = append(p.items, item)
	}
	return p, nil
}

// Preview is for the host operator. The synthetic receiver only sees the
// separate delivery envelope.
func (p QueueInput) Preview() ([]QueueItem, SourceSummary) {
	return p.items, p.summary
}
