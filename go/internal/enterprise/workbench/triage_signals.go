package workbench

import (
	"cmp"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/calibration"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/changeimpact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/governance"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/handoff"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/knowledge"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/portable"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/provenance"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/receiver"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/rehearsal"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sharing"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/toolchange"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/usage"
)

// Findings come from the validated, publishable reports. No original
// export, evidence payload, impersonated actor or draft comparison is read.
func (a analysis) eachSignal(emit func(triageRow)) {
	switch r := a.report.(type) {
	case catalog.Report:
		catalogSignals(r, emit)
	case feedView:
		feedSignals(r, emit)
	case changeimpact.Report:
		changeImpactSignals(r, emit)
	case delegation.Comparison:
		for _, f := range r.Findings {
			if f.Decision == "expected" {
				continue
			}
			emit(triageRow{Group: signalGroup(f.Decision), Decision: f.Decision, Reason: strings.Join(f.ReasonCodes, "/"),
				Subject: f.CallID, Context: f.TaskID, Owner: f.Owner, TargetID: f.ID})
		}
	case sharing.Report:
		for _, f := range r.Findings {
			if f.Decision == "expected" {
				continue
			}
			emit(triageRow{Group: signalGroup(f.Decision), Decision: f.Decision, Reason: f.Reason, Subject: f.AssetID, Context: f.CaseID,
				Owner: f.Owner, TargetID: f.ID, Label: &f.Title})
		}
	case portable.Report:
		portableSignals(r, emit)
	case impact.Report:
		// This report verifies relationships, not causation or violations.
		for _, g := range r.Gaps {
			emit(triageRow{Group: "incomplete", Decision: "needs_evidence", Reason: g.Reason, Subject: r.DeploymentID,
				Context: cmp.Or(g.MappingID, g.AgentID), Label: &g.Action})
		}
	case crmreview.Report:
		emit(crmSignal(r))
	case receiver.Report:
		receiverSignals(r, emit)
	case toolchange.Report:
		toolchangeSignals(r, emit)
	case knowledge.Report:
		knowledgeSignals(r, emit)
	case governance.Report:
		governanceSignals(r, emit)
	case provenance.Report:
		provenanceSignals(r, emit)
	case handoff.Report:
		handoffSignals(r, emit)
	case rehearsal.Report:
		rehearsalSignals(r, emit)
	case regression.Report:
		regressionSignals(r, emit)
	case calibration.Report:
		calibrationSignals(r, emit)
	case usage.Report:
		usageSignals(r, emit)
	}
}

func signalGroup(decision string) string {
	switch decision {
	case "reopened":
		return "recurrence"
	case "confirmed_risk", "failed":
		return "risk"
	case "exceeded":
		return "limit"
	case "ready_to_close":
		return "review"
	default:
		return "incomplete"
	}
}

func catalogSignals(r catalog.Report, emit func(triageRow)) {
	owners := make(map[string]string, len(r.Assets))
	for _, a := range r.Assets {
		owners[a.ID] = a.Owner
	}
	for _, f := range r.Findings {
		if f.Decision == "expected" {
			continue
		}
		emit(triageRow{Group: signalGroup(f.Decision), Decision: f.Decision, Reason: f.Reason, Subject: f.AssetID,
			Context: f.RuleID, Owner: owners[f.AssetID], TargetID: f.AssetID, Label: &f.Title})
	}
	for _, g := range r.Gaps {
		// A gap can also refer to a source or unclaimed item. Do not
		// borrow an asset owner just because the labels coincide.
		emit(triageRow{Group: "incomplete", Decision: "needs_evidence", Subject: g.Subject, Reason: g.Reason})
	}
}

func portableSignals(r portable.Report, emit func(triageRow)) {
	for _, c := range r.Candidates {
		if c.State == "mapped" {
			continue
		}
		emit(triageRow{Group: "incomplete", Decision: "needs_evidence", Reason: c.Reason, Subject: cmp.Or(c.ToAssetID, c.ToRef, c.FromAssetID, c.FromRef, c.ID), Context: c.Kind})
	}
	if r.TraceCoverage == nil {
		return
	}
	for _, span := range r.TraceCoverage.Spans {
		if len(span.Reasons) == 0 {
			continue
		}
		emit(triageRow{Group: "incomplete", Decision: "needs_evidence", Subject: cmp.Or(span.Operation, span.OpenInferenceKind, span.ID), Context: span.ID, Reason: strings.Join(span.Reasons, "/")})
	}
}

func crmSignal(r crmreview.Report) triageRow {
	decision := r.Decision
	if decision == "ready_to_close" && (!r.CloseRecommended || r.Approval.State != "accepted") {
		decision = "needs_evidence"
	}
	return triageRow{Group: signalGroup(decision), Decision: decision, Reason: r.Approval.Reason, Subject: r.Connector,
		Context: r.Summary.CurrentRevision, Owner: r.Current.OwnerRef}
}

func usageSignals(r usage.Report, emit func(triageRow)) {
	for _, f := range r.Findings {
		d := f.Current.Decision
		if d == "skipped" || d == "within" {
			continue
		}
		emit(triageRow{Group: signalGroup(d), Decision: d, Subject: r.DeploymentID, Context: f.TaskID, Reason: f.Rule, Owner: r.OwnerRef})
	}
}
