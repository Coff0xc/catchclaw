package workbench

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/priority"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Decode each accepted artifact at most once per evaluation. Never derive
// an effective deployment from a remediation's proposed revision.
type prioritySource struct {
	reserved             []string
	deployment, revision string
	effects              []string
	reviewedID           string
}

func (w snapshot) priorityAnchors(scope boundary) ([]priority.Anchor, error) {
	var anchors []priority.Anchor
	cache := map[string]prioritySource{}
	for i := range w.Cases {
		c := &w.Cases[i]
		if !scope.allows(c.Scope) {
			continue
		}
		if len(anchors) >= priority.MaxCases || c.Lifecycle == nil || len(c.Events) == 0 {
			return nil, errors.New("expected bounded cases with current evidence")
		}
		e := c.Events[0]
		a := priority.Anchor{
			Binding: priority.Binding{CaseID: c.ID, CaseDigest: w.caseHistoryDigest(c), Connector: c.Scope.Connector, Round: c.Lifecycle.Round},
			Scope:   catalog.Scope(scope), Kind: c.Kind, Subject: c.Subject, Owner: c.Owner, Risk: c.Lifecycle.Risk,
			At: e.At, KnownAt: e.KnownAt, Reopened: c.Decision == "reopened", Conflict: c.Lifecycle.Conflict,
			Review: c.Lifecycle.CloseRecommended || c.Lifecycle.Reason == "verification_required",
		}
		for _, ev := range c.Events {
			a.KnownAt = laterPriorityTime(a.KnownAt, ev.KnownAt)
		}
		src, ok := cache[e.Artifact]
		if !ok {
			var err error
			src, err = readPrioritySource(w.Artifacts[e.Artifact], c.Kind, e.Review != nil)
			if err != nil {
				return nil, errors.New("missing native priority evidence")
			}
			cache[e.Artifact] = src
		}
		for _, f := range e.Facts {
			switch f.Label {
			case "deployment":
				a.DeploymentID = f.Value
			case "effective_revision":
				a.Revision = f.Value
			case "effective_version":
				a.Version = f.Value
			}
		}
		switch c.Kind {
		case "supply":
			a.DeploymentID = c.Subject
		case "behavior":
			a.DeploymentID, a.Revision = src.deployment, src.revision
			// Tied reports can agree on aggregate totals but differ on the
			// ledger proof. They cannot select an outcome by input order.
			if len(c.Events) == 1 || !c.Events[1].At.Equal(e.At) || !c.Events[1].KnownAt.Equal(e.KnownAt) {
				a.EffectRefs = src.effects
			} else {
				a.Conflict = true
			}
		}
		if e.Review != nil && src.reviewedID != c.ID {
			a.DeploymentID, a.Revision, a.Version = "", "", ""
			a.Conflict = true
		}
		a.Reserved = slices.Clone(src.reserved)
		for _, proof := range e.Evidence {
			a.Reserved = append(a.Reserved, proof.Observation, proof.Run)
		}
		anchors = append(anchors, a)
	}
	if len(anchors) == 0 {
		return nil, errors.New("load scoped case reports or include the original synthetic reports")
	}
	return anchors, nil
}

func readPrioritySource(file Artifact, kind string, review bool) (prioritySource, error) {
	var out prioritySource
	addCoverage := func(items ...sourceview.Coverage) {
		for _, item := range items {
			out.reserved = append(out.reserved, item.SourceID, item.AuthorityRef, item.SourceRun)
		}
	}
	switch {
	case kind == "behavior":
		var report verification.BehaviorReport
		if err := json.Unmarshal(file.Raw, &report); err != nil {
			return out, err
		}
		for _, src := range report.Coverage {
			out.reserved = append(out.reserved, src.SourceID)
			out.reserved = append(out.reserved, src.RunRefs...)
		}
		out.deployment, out.revision, out.effects = priorityBehavior(report)
	case !review:
		var r struct {
			Coverage []sourceview.Coverage `json:"coverage"`
		}
		if err := json.Unmarshal(file.Raw, &r); err != nil {
			return out, err
		}
		addCoverage(r.Coverage...)
	case kind == "supply":
		var v supply.Verification
		if err := json.Unmarshal(file.Raw, &v); err != nil {
			return out, err
		}
		r := v.Readback
		if v.FollowUp != nil {
			r = *v.FollowUp
		}
		if len(r.Findings) == 1 {
			out.reviewedID, _ = supplyEntry(file, r, r.Findings[0]).key.id()
		}
		addCoverage(r.Coverage...)
		addCoverage(v.Business.Coverage)
	case kind == "ingress":
		var v perimeter.Verification
		if err := json.Unmarshal(file.Raw, &v); err != nil {
			return out, err
		}
		r := v.Readback
		if v.FollowUp != nil {
			r = *v.FollowUp
		}
		if len(r.Findings) == 1 {
			out.reviewedID, _ = ingressEntry(file, r, r.Findings[0]).key.id()
		}
		addCoverage(r.Coverage...)
		addCoverage(v.BusinessSource)
	}
	return out, nil
}

// Confirm only settled, attributed violations backed by a ledger citation
// also present on that exact timeline transaction and supported finding.
// A tool success, exposure, affected package or reported severity cannot
// establish that the business event occurred.
func priorityBehavior(r verification.BehaviorReport) (string, string, []string) {
	if r.Rules != verification.BehaviorRuleRevision || r.Schema != verification.BehaviorReportSchema || r.Mode != "synthetic_reported" {
		return "", "", nil
	}
	var deployment string
	transactions := map[string]verification.BehaviorTimelineItem{}
	attempts := map[string]verification.BehaviorTimelineItem{}
	for _, item := range r.Timeline {
		switch item.Kind {
		case "task":
			if item.ID == r.RootTaskID && item.TaskID == r.RootTaskID {
				if !ingest.EvidenceReference(item.DeploymentID) || (deployment != "" && deployment != item.DeploymentID) {
					return "", "", nil
				}
				deployment = item.DeploymentID
			}
		case "transaction":
			if _, ok := transactions[item.ID]; ok {
				return deployment, r.Rules, nil
			}
			transactions[item.ID] = item
		case "attempt":
			if _, ok := attempts[item.AttemptID]; ok {
				return deployment, r.Rules, nil
			}
			attempts[item.AttemptID] = item
		}
	}
	if r.Decision != "violated" || deployment == "" || r.TransactionCount < 1 {
		return deployment, r.Rules, nil
	}
	ledger, calls, ok := priorityRuns(r)
	if !ok {
		return deployment, r.Rules, nil
	}
	proofs := map[string]map[verification.BehaviorCitation]bool{}
	for _, f := range r.Findings {
		if f.Conclusion != "violated" || f.Evidence != "supported" || f.SourceFormat != ingest.BehaviorLedgerSchema ||
			!slices.Contains(r.ReasonCodes, f.Reason) {
			continue
		}
		if proofs[f.Subject] == nil {
			proofs[f.Subject] = map[verification.BehaviorCitation]bool{}
		}
		for _, p := range f.Citations {
			proofs[f.Subject][p] = true
		}
	}
	seen := map[string]bool{}
	var refs []string
	for _, item := range r.UnresolvedEffects {
		seen[item.TransactionID] = true
	}
	for _, item := range r.ConfirmedEffects {
		id := item.TransactionID
		if id == "" || seen[id] {
			return deployment, r.Rules, nil
		}
		seen[id] = true
		if item.Status != "settled" || item.Attribution != "linked_attempt" || item.OperationID == "" ||
			item.AttemptID == "" || item.At == nil || item.At.After(r.At) {
			continue
		}
		call, tx := attempts[item.AttemptID], transactions[id]
		if call.ID != item.AttemptID || call.OperationID != item.OperationID || call.At == nil || call.At.After(*item.At) ||
			tx.At == nil || !tx.At.Equal(*item.At) || tx.OperationID != item.OperationID || tx.AttemptID != item.AttemptID ||
			tx.Status != item.Status || tx.ObjectRef != item.ObjectRef || tx.RecipientRef != item.RecipientRef {
			continue
		}
		if !slices.ContainsFunc(call.Citations, func(p verification.BehaviorCitation) bool {
			start, exists := calls[p.SourceRunRef]
			return exists && !call.At.Before(start) && evidence.IsHash(p.ObservationRef) && p.Revision != ""
		}) {
			continue
		}
		for _, p := range item.Citations {
			start, exists := ledger[p.SourceRunRef]
			if exists && !item.At.Before(start) && evidence.IsHash(p.ObservationRef) && p.Revision != "" &&
				!slices.ContainsFunc(call.Citations, func(c verification.BehaviorCitation) bool { return p.ObservationRef == c.ObservationRef }) &&
				proofs[id][p] && slices.Contains(tx.Citations, p) {
				// Only publish a receipt fingerprint, never a direct lookup
				// handle into the original business ledger.
				ref, _ := evidence.HashValue(p)
				refs = append(refs, ref)
				break
			}
		}
	}
	slices.Sort(refs)
	return deployment, r.Rules, slices.Compact(refs)
}

func priorityRuns(r verification.BehaviorReport) (map[string]time.Time, map[string]time.Time, bool) {
	runs := map[string]map[string]time.Time{}
	src := map[string]bool{}
	seen := map[string]bool{}
	for _, c := range r.Coverage {
		if c.SourceID != "" && src[c.SourceID] {
			return nil, nil, false
		}
		src[c.SourceID] = true
		for _, id := range c.RunRefs {
			if !evidence.IsHash(id) || seen[id] {
				return nil, nil, false
			}
			seen[id] = true
		}
		if c.Format != ingest.BehaviorLedgerSchema && c.Format != ingest.BehaviorInvocationsSchema {
			continue
		}
		if c.State != "reported" || !ingest.EvidenceReference(c.SourceID) || runs[c.Format] != nil ||
			c.WindowStart == nil || c.WindowStart.IsZero() || c.WindowStart.After(r.At) ||
			c.LastComplete == nil || c.LastComplete.Before(r.At) {
			return nil, nil, false
		}
		runs[c.Format] = map[string]time.Time{}
		for _, id := range c.RunRefs {
			runs[c.Format][id] = *c.WindowStart
		}
	}
	return runs[ingest.BehaviorLedgerSchema], runs[ingest.BehaviorInvocationsSchema], len(runs) == 2
}
