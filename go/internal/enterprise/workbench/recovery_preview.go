package workbench

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var errPreviewChanged = errors.New("offline recovery comparison changed, inspect the intended restore again")

// This local projection has its own allowlist. Neither the recovery report nor
// the internal comparison (paths, principals, task IDs) is encoded with it.
type recoveryPreview struct {
	Schema           string `json:"schema"`
	Mode             string `json:"mode"`
	Action           string `json:"action"`
	Digest           string `json:"preview_digest"`
	Periodic         string `json:"periodic_checks"`
	SchedulerStarted bool   `json:"scheduler_started"`
	Tasks            int    `json:"tasks"`
	Reconfirm        int    `json:"owner_receipts_to_renew"`
	Reassign         int    `json:"will_reassign"`
	Overdue          int    `json:"overdue_after_sweep"`
	Reopen           int    `json:"will_reopen_leads"`
	PendingEvidence  int    `json:"pending_evidence"`
	CurrentReceipt   string `json:"current_receipt"`
	ExpiredArchive   int    `json:"expired_archived_receipts"`
	AuditPending     uint64 `json:"unacknowledged_audit_events"`
	AuditPage        string `json:"pending_audit_page"`

	DirectoryGeneration    uint64 `json:"directory_generation,omitempty"`
	DirectoryAnchorMatched bool   `json:"directory_anchor_matched,omitempty"`
}

type recoveryComparison struct {
	delivery      *deliveryRegistration
	clock         func() time.Time
	at            time.Time
	source        os.FileInfo
	locations     string
	checks        dispatch.Snapshot
	before, after dispatch.OwnerTimer
	auditPending  uint64
	page          string
	summary       recoveryPreview
}

func newRecoveryComparison(r recoveryRequest, source os.FileInfo, clock func() time.Time) (*recoveryComparison, error) {
	locations, err := r.previewLocations()
	if err != nil {
		return nil, err
	}
	return &recoveryComparison{source: source, clock: clock, locations: locations}, nil
}

// Bind the intended name as well as local identities. Folder timestamps change
// during our own disposable staging, and names alone can be reused.
func (r recoveryRequest) previewLocations() (string, error) {
	var ids []string
	for _, path := range []string{r.Source, filepath.Join(r.Source, recoveryFile), r.Access, filepath.Dir(r.Target)} {
		f, err := os.Open(path)
		if err != nil {
			return "", errRecoveryInput
		}
		id, err := recoveryFileID(f)
		if errors.Join(err, f.Close()) != nil {
			return "", errRecoveryInput
		}
		ids = append(ids, id)
	}
	return evidence.HashValue(struct {
		Source, Access, Target string
		Files                  []string
	}{r.Source, r.Access, r.Target, ids})
}

func (p *recoveryComparison) capture(s *session, l auditLedger) {
	p.at, p.checks = p.clock().UTC(), s.checkState
	p.before = p.ownerTimer(s)
	// An outstanding page freezes its own high water. Count newer eligible
	// events too, excluding the control records and every confirmed event.
	p.auditPending, p.page = l.eligible-l.status(s.current.head).Through, "none"
	if l.pending != nil {
		p.page = l.state
	}
}

func (p *recoveryComparison) ownerTimer(s *session) dispatch.OwnerTimer {
	if s.access.ownerRealm == "" {
		return dispatch.OwnerTimer{}
	}
	return s.deliveryAuthorityLocked(p.at).ownerTimer(s.current, p.checks)
}

// Compare only non-credential account attributes, registration and effective
// intervals. Credentials are independently checked for every invocation.
func (g recoveryGuard) previewAuthority(now time.Time) (string, error) {
	type account struct {
		Revision, Subject string
		Revoked, Active   bool
	}
	var users []account
	for _, u := range g.policy.Users {
		users = append(users, account{assignmentRevision(u, g.modified), u.SubjectRef, u.Revoked, now.Before(u.Expires)})
	}
	var windows []bool
	for _, r := range g.policy.Responsibilities {
		windows = append(windows, now.Before(r.From), now.Before(r.Until))
		if r.Dispatch != nil {
			b := r.Dispatch.Backup
			windows = append(windows, now.Before(b.From), now.Before(b.Until))
		}
	}
	return evidence.HashValue(struct {
		Scope                                                       boundary
		Realm, Binding, OwnerRealm, Profile, Actor, Site, PolicyPin string
		Directory                                                   identity.DirectoryVersion
		Users                                                       []account
		Mandates                                                    []responsibility
		Windows                                                     []bool
	}{g.source.Scope, g.realm, g.binding, g.policy.OwnerRealm, g.policy.Identity,
		g.caller.Name, g.designation.request.Site, g.designation.pin, g.directory,
		users, g.policy.Responsibilities, windows})
}

func (p *recoveryComparison) project(g recoveryGuard, now time.Time) (recoveryPreview, error) {
	checks := p.checks
	out := recoveryPreview{
		Schema: "catchclaw.recovery-preview/v1", Mode: "synthetic", Action: recoveryInspect,
		Periodic: "not_configured", Tasks: len(checks.Tasks), Overdue: checks.Coverage.Overdue,
		PendingEvidence: checks.Coverage.Pending, CurrentReceipt: "none",
		AuditPending: p.auditPending, AuditPage: p.page,
	}
	if g.designation.request.ExpectedDirectory != "" {
		out.DirectoryGeneration, out.DirectoryAnchorMatched = g.directory.Generation, true
	}
	if checks.Authorized {
		out.Periodic = "paused"
	}
	for _, t := range checks.Tasks {
		if p.before.Covers(t) && !p.after.Covers(t) {
			out.Reconfirm++
		}
	}
	actions := checks.PreviewPausedSweep(now, p.after)
	for i, event := range actions {
		// Match the exact affected tasks while allowing the clock to advance
		// within an unchanged window. No proposed event is published.
		actions[i].At = time.Time{}
		switch event.Kind {
		case "reassigned":
			out.Reassign++
			out.Overdue++
		case "overdue":
			out.Overdue++
		case "exclusion_expired":
			out.Reopen++
		default:
			return recoveryPreview{}, errRecoveryInvalid
		}
	}
	window := checks.CurrentReceipt(now)
	if window != nil {
		out.CurrentReceipt = window.Status
	}
	var archive []string
	for _, old := range checks.PastChecks {
		status := old.ArchiveStatus(checks, now)
		archive = append(archive, status)
		if status == "expired" {
			out.ExpiredArchive++
		}
	}
	auth, err := g.previewAuthority(now)
	if err != nil {
		return recoveryPreview{}, errRecoveryInvalid
	}
	out.Digest, err = evidence.HashValue(struct {
		Summary                               recoveryPreview
		Source, Locations, Authority, Gateway string
		Actions                               []dispatch.Event
		Window                                *dispatch.ReceiptWindow
		Archive                               []string
	}{out, g.designation.request.Expected, p.locations, auth, checks.GatewayTask(now), actions, window, archive})
	return out, err
}

// Called after complete replay and again immediately before linking the
// restored file. A comparison never replaces the live authorization check.
func (g recoveryGuard) ready() error {
	if g.preview != nil {
		if err := g.preview.compare(g); err != nil {
			return err
		}
	}
	if !g.current() {
		return errRecoveryAccess
	}
	return nil
}

func (p *recoveryComparison) compare(g recoveryGuard) error {
	r := g.designation.request
	locations, err := r.previewLocations()
	if err != nil || locations != p.locations {
		return errPreviewChanged
	}
	source, err := r.sourceInfo(recoveryFile)
	if err != nil || !sameRecoveryFile(p.source, source) {
		return errPreviewChanged
	}
	raw, err := readRecoveryFile(filepath.Join(r.Source, recoveryFile), source, maxRecoveryBytes)
	if err != nil || evidence.HashBytes(raw) != r.Expected {
		return errPreviewChanged
	}
	atReplay, err := p.project(g, p.at)
	if err != nil {
		return errRecoveryInvalid
	}
	current, err := p.project(g, p.clock().UTC())
	if err != nil || current != atReplay || r.ExpectedPreview != "" && current.Digest != r.ExpectedPreview {
		return errPreviewChanged
	}
	p.summary = current
	if r.TicketQueue != "" {
		return p.delivery.check(g)
	}
	return nil
}
