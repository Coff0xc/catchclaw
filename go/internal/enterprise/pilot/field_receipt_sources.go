package pilot

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

type PilotCapture struct {
	AvailableAt time.Time       `json:"available_at"`
	EvidenceRef string          `json:"evidence_ref"`
	Export      json.RawMessage `json:"export"`
}

type ReceiptSource struct {
	Role        string    `json:"role"`
	SourceID    string    `json:"source_id"`
	Format      string    `json:"format"`
	RunID       string    `json:"run_id"`
	InputDigest string    `json:"input_digest"`
	Coverage    string    `json:"coverage"`
	Mode        string    `json:"mode"`
	Sampling    string    `json:"sampling,omitempty"`
	AvailableAt time.Time `json:"available_at"`
	EvidenceRef string    `json:"evidence_ref"`
}

type pilotSourceSet struct {
	policy ingest.Policy
	roles  map[string]string
}

func receiptSources(c FieldContract) (pilotSourceSet, error) {
	scope := ingest.Scope{Environment: c.Scope.Environment, Connector: c.Scope.Connector}
	set := pilotSourceSet{policy: ingest.Policy{Schema: ingest.PolicySchema, TenantID: c.Scope.TenantID,
		Region: c.Scope.Region, Purpose: ingest.ReadOnlyPilotPurpose, DataClass: c.DataClass}, roles: map[string]string{}}
	for _, side := range []struct {
		name    string
		grant   SourceGrant
		formats []string
	}{
		{"control", c.ControlSource, []string{ingest.DirectorySchema, ingest.TasksSchema, ingest.PermissionsSchema,
			ingest.ToolCallsSchema, ingest.ApprovalsSchema}},
		{"ledger", c.LedgerSource, []string{ingest.BusinessSchema}},
	} {
		if len(side.grant.Feeds) != len(side.formats) {
			return set, fmt.Errorf("crm_receipt_requires_authorized_control_and_ledger_feeds")
		}
		formats := map[string]bool{}
		for _, feed := range side.grant.Feeds {
			if !present(feed.SourceID) || set.roles[feed.SourceID] != "" || formats[feed.Format] ||
				!slices.Contains(side.formats, feed.Format) {
				return set, fmt.Errorf("crm_receipt_feed_outside_authorized_source_role")
			}
			set.roles[feed.SourceID], formats[feed.Format] = side.name, true
			set.policy.Sources = append(set.policy.Sources, ingest.Source{ID: feed.SourceID, Schema: feed.Format, Scope: scope})
		}
	}
	return set, nil
}

type receiptBatches struct {
	baseline []ingest.Batch
	visible  []ingest.Batch
	sources  []ReceiptSource
}

func normalizeReceiptCaptures(c FieldContract, pair matchedPair, set pilotSourceSet) (receiptBatches, error) {
	result := receiptBatches{sources: []ReceiptSource{}}
	seen := map[string]ReceiptSource{}
	for _, side := range []struct {
		role     string
		captures []PilotCapture
	}{
		{"control", pair.control.Captures},
		{"ledger", pair.ledger.Captures},
	} {
		for _, capture := range side.captures {
			batch, ref, err := normalizeReceiptCapture(c, pair, set, side.role, capture)
			if err != nil {
				return result, err
			}
			if previous, ok := seen[ref.RunID]; ok {
				if previous != ref {
					return result, fmt.Errorf("crm_receipt_conflicting_repeated_capture")
				}
				continue
			}
			seen[ref.RunID] = ref
			result.visible = append(result.visible, batch)
			result.sources = append(result.sources, ref)
			if !capture.AvailableAt.After(pair.control.CRMReview.BaselineAt) {
				result.baseline = append(result.baseline, batch)
			}
		}
	}
	slices.SortFunc(result.sources, func(a, b ReceiptSource) int { return cmp.Compare(a.RunID, b.RunID) })
	return result, nil
}

func normalizeReceiptCapture(c FieldContract, pair matchedPair, set pilotSourceSet, role string, capture PilotCapture) (ingest.Batch, ReceiptSource, error) {
	var header struct {
		SourceID string `json:"source_id"`
	}
	if !present(capture.EvidenceRef) || capture.AvailableAt.Before(c.EvidenceFrom) || capture.AvailableAt.After(pair.KnownAt) ||
		json.Unmarshal(capture.Export, &header) != nil || set.roles[header.SourceID] != role {
		return ingest.Batch{}, ReceiptSource{}, fmt.Errorf("crm_receipt_capture_outside_source_or_frozen_cutoff")
	}
	batch, err := ingest.NormalizePilotExport(set.policy, header.SourceID, capture.Export, capture.AvailableAt)
	if err != nil {
		return ingest.Batch{}, ReceiptSource{}, err
	}
	run := batch.Run
	if run.EndedAt == nil || run.EndedAt.Before(c.EvidenceFrom) || run.EndedAt.After(capture.AvailableAt) ||
		run.StartedAt != nil && run.StartedAt.Before(c.EvidenceFrom) {
		return ingest.Batch{}, ReceiptSource{}, fmt.Errorf("crm_receipt_capture_time_unproven")
	}
	for _, item := range batch.Observations {
		if item.ObservedAt != nil && (item.ObservedAt.Before(c.EvidenceFrom) || item.ObservedAt.After(*run.EndedAt)) ||
			!receiptProbeInScope(pair, item) {
			return ingest.Batch{}, ReceiptSource{}, fmt.Errorf("crm_receipt_fact_outside_authorized_change_or_time")
		}
	}
	return batch, ReceiptSource{Role: role, SourceID: run.SourceID, Format: run.Format, RunID: run.RunID, InputDigest: run.InputDigest,
		Coverage: run.Completeness, Mode: run.Mode, Sampling: run.Sampling, AvailableAt: capture.AvailableAt.UTC(),
		EvidenceRef: capture.EvidenceRef}, nil
}

func receiptProbeInScope(pair matchedPair, item ingest.Observation) bool {
	switch item.Kind {
	case ingest.ToolCallKind, ingest.BusinessKind, ingest.ApprovalKind:
		var activity struct {
			ingest.Activity
			CorrelationID string               `json:"correlation_id"`
			Probe         *ingest.ProbeBinding `json:"probe"`
		}
		review := pair.control.CRMReview
		return json.Unmarshal(item.Facts, &activity) == nil && activity.Resource == review.Template.Resource &&
			slices.Contains(review.ProbeObjects, activity.ObjectRef) &&
			strings.HasPrefix(activity.CorrelationID, url.PathEscape(pair.ChangeID)+"/") &&
			(item.Kind == ingest.ApprovalKind || activity.Probe != nil && activity.Probe.ChangeID == pair.ChangeID)
	}
	return true
}
