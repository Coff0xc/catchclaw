package ticket

import (
	"errors"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Same identity as the workbench rollup. An endpoint and its backend may
// cite the very same operation, which must only be counted once.
type operation struct{ deployment, agent, task, operation, call, finding string }

func outcome(l impact.Link, f delegation.Finding) (Outcome, bool) {
	if l.FindingID == "" || f.ID != l.FindingID || f.TaskID != l.TaskID || f.OperationID != l.OperationID ||
		f.CallID != l.CallID || !f.At.Equal(l.At) || f.Delegate != l.Actor || f.Tool != l.Tool || f.Target != l.Target ||
		l.DeploymentKey == "" || l.AgentKey == "" || l.TaskID == "" || l.OperationID == "" || l.CallID == "" {
		return Outcome{}, false
	}
	// Use only effects which survived the exact #160 receipt comparison.
	// Never fill a gap from a deployment-wide total or another call.
	out := Outcome{CallID: l.CallID, FindingID: l.FindingID, Effect: l.Effect, Transfer: l.Transfer, Decision: f.Decision}
	switch l.Effect {
	case "completed", "denied":
		if l.Effect != f.Effect || l.ReceiptID == "" || f.ReceiptID != l.ReceiptID {
			return Outcome{}, false
		}
		out.ReceiptID = l.ReceiptID
	case "unconfirmed":
		out.PendingEvidence = true
	default:
		return Outcome{}, false
	}
	switch l.Transfer {
	case "delivered", "blocked":
		if l.Effect != "completed" || f.Transfer != l.Transfer || l.TransferID == "" || l.Destination != f.ObservedDestination ||
			l.DataClass != f.ObservedDataClass {
			return Outcome{}, false
		}
		out.TransferID = l.TransferID
	case "not_requested":
		if f.Transfer != "not_requested" {
			return Outcome{}, false
		}
	case "unconfirmed":
		if l.Effect == "completed" {
			out.PendingEvidence = true
		}
	default:
		return Outcome{}, false
	}
	return out, true
}

func (in Input) independentOutcomes(f Fact, all map[operation]Outcome) ([]Outcome, error) {
	if len(f.Links) == 0 {
		return nil, nil
	}
	findings := map[string]delegation.Finding{}
	ambiguous := map[string]bool{}
	for _, d := range f.Findings {
		if _, ok := findings[d.ID]; ok {
			ambiguous[d.ID] = true
		}
		findings[d.ID] = d
	}
	seen := map[operation]bool{}
	var rows []Outcome
	for _, l := range f.Links {
		if ambiguous[l.FindingID] || l.At.IsZero() || l.At.After(in.At) {
			continue
		}
		v, ok := outcome(l, findings[l.FindingID])
		if !ok {
			continue
		}
		k := operation{l.DeploymentKey, l.AgentKey, l.TaskID, l.OperationID, l.CallID, l.FindingID}
		// Keep the browser's grouping identical to the backend, even for
		// a repeated finding ID in another agent or deployment.
		ref, err := evidence.HashValue([6]string{k.deployment, k.agent, k.task, k.operation, k.call, k.finding})
		if err != nil {
			return nil, err
		}
		v.OperationRef = ref
		if prior, exists := all[k]; exists && prior != v {
			return nil, errors.New("inconsistent case impact for one operation")
		}
		if !seen[k] {
			rows = append(rows, v)
			seen[k] = true
		}
		all[k] = v
	}
	return slices.Clip(rows), nil
}

func summarize(results map[operation]Outcome) *Business {
	if len(results) == 0 {
		return nil
	}
	out := Business{Calls: len(results)}
	for _, row := range results {
		if row.Effect == "completed" {
			out.Effects++
		}
		if row.Transfer == "delivered" {
			out.Delivered++
		}
		// A proven delegation violation can coexist with a missing result.
		if row.Decision == "confirmed_risk" {
			out.Abnormal++
		}
		if row.PendingEvidence || (row.Decision != "confirmed_risk" && row.Decision != "expected") {
			out.Pending++
		}
	}
	return &out
}
