package pilot

import (
	"fmt"
	"slices"
	"time"
)

type PairedMetric struct {
	Pairs              int      `json:"pairs"`
	ComparablePairs    int      `json:"comparable_pairs"`
	ExistingMedian     *float64 `json:"existing_median,omitempty"`
	ProductMedian      *float64 `json:"catchclaw_median,omitempty"`
	ExistingP90        *float64 `json:"existing_p90,omitempty"`
	ProductP90         *float64 `json:"catchclaw_p90,omitempty"`
	MedianReductionPct *float64 `json:"median_paired_reduction_pct,omitempty"`
}

type pair struct{ existing, product float64 }

func paired(pairs []pair) PairedMetric {
	metric := PairedMetric{Pairs: len(pairs)}
	if len(pairs) == 0 {
		return metric
	}
	existing, product, reductions := make([]float64, 0, len(pairs)), make([]float64, 0, len(pairs)), make([]float64, 0, len(pairs))
	for _, p := range pairs {
		existing = append(existing, p.existing)
		product = append(product, p.product)
		if p.existing > 0 {
			reductions = append(reductions, 100*(p.existing-p.product)/p.existing)
		}
	}
	slices.Sort(existing)
	slices.Sort(product)
	metric.ExistingMedian, metric.ProductMedian = median(existing), median(product)
	p90 := len(pairs) - len(pairs)/10 - 1
	metric.ExistingP90, metric.ProductP90 = &existing[p90], &product[p90]
	slices.Sort(reductions)
	metric.ComparablePairs = len(reductions)
	metric.MedianReductionPct = median(reductions)
	return metric
}

func median(sorted []float64) *float64 {
	if len(sorted) == 0 {
		return nil
	}
	middle := len(sorted) / 2
	if len(sorted)%2 != 0 {
		return &sorted[middle]
	}
	value := (sorted[middle-1] + sorted[middle]) / 2
	return &value
}

func (r *Recurrence) measure(closedRoots map[string]bool, followUps []FollowUp) error {
	r.ClosedRoots = len(closedRoots)
	seen := make(map[string]bool, len(followUps))
	for _, record := range followUps {
		if !closedRoots[record.RootCauseID] || seen[record.RootCauseID] || record.ClosedAt.IsZero() ||
			record.ObservedThrough.Before(record.ClosedAt) || record.EvidenceRef == "" ||
			record.ReopenedAt != nil && (record.ReopenedAt.Before(record.ClosedAt) || record.ReopenedAt.After(record.ObservedThrough)) {
			return fmt.Errorf("invalid recurrence observation for root %q", record.RootCauseID)
		}
		seen[record.RootCauseID] = true
		limit := record.ClosedAt.Add(30 * 24 * time.Hour)
		if record.ReopenedAt != nil && !record.ReopenedAt.After(limit) {
			r.RecurredWithin30Days++
		}
		if record.ObservedThrough.Before(limit) {
			r.IncompleteWindow++
		} else {
			r.ObservedTo30Days++
		}
	}
	r.WithoutFollowUp = r.ClosedRoots - len(seen)
	return nil
}

func fieldRequirements(report Report, input Observations) []string {
	requirements := []string{}
	if report.DataClass != "field" {
		requirements = append(requirements, "field_materials_unavailable")
	}
	if input.AuthorizationRef == "" {
		requirements = append(requirements, "authorized_read_only_scope_unrecorded")
	}
	if input.IndependentLabelRef == "" {
		requirements = append(requirements, "independent_human_labels_unrecorded")
	}
	if report.IndependentSources < 2 {
		requirements = append(requirements, "fewer_than_two_independent_sources")
	}
	if report.Processing.ComparablePairs < 20 || report.Investigation.ComparablePairs < 20 {
		requirements = append(requirements, "fewer_than_twenty_complete_root_cause_pairs")
	}
	if input.OnboardingPersonMinutes == nil || input.UpkeepPersonMinutes == nil {
		requirements = append(requirements, "operating_cost_unrecorded")
	}
	if report.Recurrence.ClosedRoots == 0 || report.Recurrence.WithoutFollowUp > 0 || report.Recurrence.IncompleteWindow > 0 {
		requirements = append(requirements, "recurrence_window_incomplete")
	}
	q := report.Product
	if q.Observed != report.LabelCount {
		requirements = append(requirements, "product_observations_incomplete")
	}
	if q.CriticalMisses > 0 || q.EvidenceFalseClearances > 0 || q.FalseClosures > 0 || q.SevereBusinessRegressions > 0 {
		requirements = append(requirements, "critical_quality_threshold_failed")
	}
	if report.Processing.MedianReductionPct == nil || *report.Processing.MedianReductionPct < 30 {
		requirements = append(requirements, "processing_reduction_unvalidated")
	}
	if report.Investigation.MedianReductionPct == nil || *report.Investigation.MedianReductionPct < 50 {
		requirements = append(requirements, "investigation_reduction_unvalidated")
	}
	return requirements
}
