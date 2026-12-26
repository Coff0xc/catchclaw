package accessreview

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

// CompareCRM consumes the live CRM kernel projection. Inventory.Resolve and
// effective observation times are intentionally private to the live objects.
func CompareCRM(current crmreview.Report) (PolicyReport, error) {
	if current.Schema != crmreview.Schema || current.Mode != "synthetic" || !current.ReadOnly || current.KnownAt.Before(current.At) ||
		current.ReadbackInventory.At.After(current.At) || current.Inventory.At.After(current.ReadbackInventory.At) {
		return PolicyReport{}, errors.New("expected a native CRM review with ordered checkpoints")
	}
	compare := func(directory inventory.Snapshot, permissions exposure.Report, known time.Time, prior *exposure.Matrix) (exposure.Matrix, error) {
		if directory.TenantID != current.TenantID || directory.Region != current.Region ||
			directory.Scope.Environment != current.Environment || directory.Scope.Connector != current.Connector {
			return exposure.Matrix{}, errors.New("CRM checkpoint outside the selected scope")
		}
		var policy exposure.PolicyDecider = exposure.LocalPolicy{}
		if !confirmed(current.Sources, directory, permissions, known) {
			policy = unconfirmedPolicy{}
		}
		return exposure.BuildMatrix(context.Background(), directory, permissions, prior, policy)
	}
	before, err := compare(current.Inventory, current.Exposure, current.Inventory.At, nil)
	if err != nil {
		return PolicyReport{}, err
	}
	after, err := compare(current.ReadbackInventory, current.ReadbackExposure, current.ReadbackInventory.At, &before)
	if err != nil {
		return PolicyReport{}, err
	}
	out := PolicyReport{Baseline: before, Readback: after, Sources: slices.Clone(current.Sources)}
	if f := current.Followup; f != nil {
		if !f.Inventory.At.Equal(current.At) {
			return PolicyReport{}, errors.New("CRM follow-up outside the current checkpoint")
		}
		next, err := compare(f.Inventory, f.Exposure, current.KnownAt, &after)
		if err != nil {
			return PolicyReport{}, err
		}
		out.Followup = &next
	}
	return out, nil
}

// Bind complete source runs to this review's own manifest. A late delivery
// cannot repair the evidence that was available at an earlier checkpoint.
func confirmed(sources []crmreview.Source, directory inventory.Snapshot, permissions exposure.Report, known time.Time) bool {
	valid := func(id, run string) bool {
		matched := false
		for _, s := range sources {
			if s.SourceID != id || s.RunID != run {
				continue
			}
			if matched || s.Digest == "" || s.EndedAt.IsZero() || s.EndedAt.After(directory.At) ||
				s.AvailableAt.Before(s.EndedAt) || s.AvailableAt.After(known) {
				return false
			}
			matched = true
		}
		return matched
	}
	for _, c := range directory.Coverage {
		if c.State == "complete" && !valid(c.SourceID, c.RunID) {
			return false
		}
	}
	return valid(permissions.Approved.SourceID, permissions.Approved.RunID) &&
		valid(permissions.Effective.SourceID, permissions.Effective.RunID)
}

type unconfirmedPolicy struct{}

func (unconfirmedPolicy) Decide(context.Context, exposure.PolicyRequest) (exposure.PolicyResult, error) {
	return exposure.PolicyResult{Decision: "unknown", Reason: "source_manifest_unconfirmed"}, nil
}
