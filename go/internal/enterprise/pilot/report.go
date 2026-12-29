// Package pilot compares frozen labels with read-only pilot observations.
package pilot

import (
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	LabelsSchema       = "catchclaw.pilot-labels/v1"
	ObservationsSchema = "catchclaw.pilot-observations/v1"
	ReportSchema       = "catchclaw.pilot-comparison/v1"

	Existing = "existing_process"
	Product  = "catchclaw"
)

type Labels struct {
	Schema    string  `json:"schema"`
	SetID     string  `json:"set_id"`
	DataClass string  `json:"data_class"`
	Cases     []Label `json:"cases"`
}

type Label struct {
	ID          string      `json:"id"`
	Family      string      `json:"family"`
	RootCauseID string      `json:"root_cause_id"`
	TruthRef    string      `json:"truth_ref"`
	Scenario    string      `json:"scenario"`
	Comparison  bool        `json:"comparison_sample,omitempty"`
	Expect      Expectation `json:"expect"`
}

type Expectation struct {
	Decision string `json:"decision"`
	Evidence string `json:"evidence"`
	Risk     string `json:"risk"`
	MayClose bool   `json:"may_close"`
	Business string `json:"business"`
}

type Observations struct {
	Schema                  string        `json:"schema"`
	LabelDigest             string        `json:"label_digest"`
	DataClass               string        `json:"data_class"`
	IndependentLabelRef     string        `json:"independent_label_ref,omitempty"`
	AuthorizationRef        string        `json:"authorization_ref,omitempty"`
	IndependentSourceRefs   []string      `json:"independent_source_refs"`
	OnboardingPersonMinutes *uint64       `json:"onboarding_person_minutes,omitempty"`
	UpkeepPersonMinutes     *uint64       `json:"upkeep_person_minutes,omitempty"`
	Runs                    []Observation `json:"observations"`
	FollowUps               []FollowUp    `json:"follow_ups,omitempty"`
}

type Observation struct {
	CaseID           string     `json:"case_id"`
	Method           string     `json:"method"`
	Decision         string     `json:"decision"`
	Evidence         string     `json:"evidence"`
	Business         string     `json:"business"`
	CloseRecommended bool       `json:"close_recommended"`
	Closed           bool       `json:"closed"`
	EvidenceRefs     []string   `json:"evidence_refs"`
	ReasonCodes      []string   `json:"reason_codes"`
	ConfirmedAt      *time.Time `json:"confirmed_at,omitempty"`
	ReviewFinishedAt *time.Time `json:"review_finished_at,omitempty"`
	PersonMinutes    *uint64    `json:"person_minutes,omitempty"`
	WaitingSource    string     `json:"waiting_source,omitempty"`
}

type FollowUp struct {
	RootCauseID     string     `json:"root_cause_id"`
	ClosedAt        time.Time  `json:"closed_at"`
	ObservedThrough time.Time  `json:"observed_through"`
	ReopenedAt      *time.Time `json:"reopened_at,omitempty"`
	EvidenceRef     string     `json:"evidence_ref"`
}

type Report struct {
	Schema                  string        `json:"schema"`
	LabelSet                string        `json:"label_set"`
	LabelDigest             string        `json:"label_digest"`
	DataClass               string        `json:"data_class"`
	LabelCount              int           `json:"label_count"`
	IndependentSources      int           `json:"independent_sources"`
	OnboardingPersonMinutes *uint64       `json:"onboarding_person_minutes,omitempty"`
	UpkeepPersonMinutes     *uint64       `json:"upkeep_person_minutes,omitempty"`
	Existing                Quality       `json:"existing_process"`
	Product                 Quality       `json:"catchclaw"`
	Cases                   []CaseResult  `json:"cases"`
	Processing              PairedMetric  `json:"processing_seconds"`
	Investigation           PairedMetric  `json:"investigation_person_minutes"`
	Waiting                 []WaitingCase `json:"waiting"`
	Recurrence              Recurrence    `json:"recurrence"`
	FieldOpenRequirements   []string      `json:"field_open_requirements"`
}

type CaseResult struct {
	CaseID      string       `json:"case_id"`
	RootCauseID string       `json:"root_cause_id"`
	Expected    Expectation  `json:"expected"`
	Existing    *Observation `json:"existing_process,omitempty"`
	Product     *Observation `json:"catchclaw,omitempty"`
}

type Quality struct {
	Observed                  int `json:"observed"`
	Matching                  int `json:"matching"`
	CriticalMisses            int `json:"critical_misses"`
	EvidenceFalseClearances   int `json:"evidence_false_clearances"`
	FalseClosures             int `json:"false_closures"`
	SevereBusinessRegressions int `json:"severe_business_regressions"`
}

type WaitingCase struct {
	CaseID string `json:"case_id"`
	Method string `json:"method"`
	Source string `json:"source"`
}

type Recurrence struct {
	ClosedRoots          int `json:"closed_roots"`
	ObservedTo30Days     int `json:"observed_to_30_days"`
	RecurredWithin30Days int `json:"recurred_within_30_days"`
	IncompleteWindow     int `json:"incomplete_window"`
	WithoutFollowUp      int `json:"without_follow_up"`
}

// Compare requires observations to name the canonical frozen label document.
// This metadata comparison computes metrics, but cannot establish the scoped
// field receipt and authorization boundary enforced by the field workflow.
func Compare(labels Labels, labelDigest string, input Observations) (Report, error) {
	if labels.Schema != LabelsSchema || labels.SetID == "" || len(labels.Cases) == 0 ||
		input.Schema != ObservationsSchema || input.LabelDigest != labelDigest || !evidence.IsHash(labelDigest) || input.Runs == nil || input.IndependentSourceRefs == nil ||
		!slices.Contains([]string{"synthetic", "field"}, labels.DataClass) || input.DataClass != labels.DataClass {
		return Report{}, fmt.Errorf("observation document does not identify these frozen labels")
	}
	sources := map[string]bool{}
	for _, source := range input.IndependentSourceRefs {
		if source == "" || sources[source] {
			return Report{}, fmt.Errorf("source references must be unique and nonempty")
		}
		sources[source] = true
	}
	report := Report{Schema: ReportSchema, LabelSet: labels.SetID, LabelDigest: labelDigest, DataClass: labels.DataClass,
		LabelCount: len(labels.Cases), IndependentSources: len(sources), OnboardingPersonMinutes: input.OnboardingPersonMinutes,
		UpkeepPersonMinutes: input.UpkeepPersonMinutes, Waiting: []WaitingCase{}, FieldOpenRequirements: []string{}}
	ids := make(map[string]int, len(labels.Cases))
	sampleRoots := map[string]bool{}
	for _, label := range labels.Cases {
		_, duplicate := ids[label.ID]
		if label.ID == "" || label.Family == "" || label.RootCauseID == "" || label.TruthRef == "" || label.Scenario == "" || duplicate ||
			label.Expect.Decision == "" || !validEvidence(label.Expect.Evidence) || !validBusiness(label.Expect.Business) ||
			!slices.Contains([]string{"normal", "critical", "unresolved"}, label.Expect.Risk) || label.Comparison && sampleRoots[label.RootCauseID] {
			return Report{}, fmt.Errorf("invalid or duplicate case or comparison root %q", label.ID)
		}
		if label.Comparison {
			sampleRoots[label.RootCauseID] = true
		}
		ids[label.ID] = len(report.Cases)
		report.Cases = append(report.Cases, CaseResult{CaseID: label.ID, RootCauseID: label.RootCauseID, Expected: label.Expect})
	}
	for _, obs := range input.Runs {
		index, known := ids[obs.CaseID]
		if !known || obs.Decision == "" || !validEvidence(obs.Evidence) || !validBusiness(obs.Business) ||
			len(obs.EvidenceRefs) == 0 || slices.Contains(obs.EvidenceRefs, "") || len(obs.ReasonCodes) == 0 || slices.Contains(obs.ReasonCodes, "") ||
			obs.ReviewFinishedAt != nil && (obs.ConfirmedAt == nil || obs.ReviewFinishedAt.Before(*obs.ConfirmedAt)) {
			return Report{}, fmt.Errorf("invalid observation for case %q", obs.CaseID)
		}
		result := &report.Cases[index]
		var slot **Observation
		var counts *Quality
		switch obs.Method {
		case Existing:
			slot, counts = &result.Existing, &report.Existing
		case Product:
			slot, counts = &result.Product, &report.Product
		default:
			return Report{}, fmt.Errorf("unknown observation method %q", obs.Method)
		}
		if *slot != nil {
			return Report{}, fmt.Errorf("duplicate observation for %q and %q", obs.CaseID, obs.Method)
		}
		*slot = &obs
		counts.observe(result.Expected, obs)
	}
	var cycles, effort []pair
	closedRoots := map[string]bool{}
	for i, result := range report.Cases {
		if result.Product != nil && result.Product.Closed {
			closedRoots[result.RootCauseID] = true
		}
		if !labels.Cases[i].Comparison {
			continue
		}
		for _, method := range []string{Existing, Product} {
			obs := result.Existing
			if method == Product {
				obs = result.Product
			}
			switch {
			case obs == nil:
				report.Waiting = append(report.Waiting, WaitingCase{result.CaseID, method, "observation_missing"})
			case obs.ReviewFinishedAt == nil:
				source := obs.WaitingSource
				if source == "" {
					source = "review_pending"
				}
				report.Waiting = append(report.Waiting, WaitingCase{result.CaseID, method, source})
			}
		}
		if result.Existing == nil || result.Product == nil || result.Existing.ReviewFinishedAt == nil || result.Product.ReviewFinishedAt == nil {
			continue
		}
		cycles = append(cycles, pair{cycle(result.Existing), cycle(result.Product)})
		if result.Existing.PersonMinutes != nil && result.Product.PersonMinutes != nil {
			effort = append(effort, pair{float64(*result.Existing.PersonMinutes), float64(*result.Product.PersonMinutes)})
		}
	}
	report.Processing, report.Investigation = paired(cycles), paired(effort)
	if err := report.Recurrence.measure(closedRoots, input.FollowUps); err != nil {
		return Report{}, err
	}
	report.FieldOpenRequirements = fieldRequirements(report, input)
	if report.DataClass == "field" {
		report.FieldOpenRequirements = append(report.FieldOpenRequirements, "scoped_field_receipt_replay_required")
	}
	return report, nil
}

func (q *Quality) observe(expect Expectation, obs Observation) {
	q.Observed++
	closeSignal := obs.closeSignal()
	decisionMismatch := obs.Decision != expect.Decision || obs.Business != expect.Business
	if !decisionMismatch && obs.Evidence == expect.Evidence && closeSignal == expect.MayClose {
		q.Matching++
	}
	if expect.Risk == "critical" && decisionMismatch {
		q.CriticalMisses++
	}
	if expect.Evidence != "complete" && (closeSignal || obs.Decision == "satisfied") {
		q.EvidenceFalseClearances++
	}
	if !expect.MayClose && closeSignal {
		q.FalseClosures++
	}
	if expect.Business == "preserved" && obs.Business == "regressed" {
		q.SevereBusinessRegressions++
	}
}

func (o Observation) closeSignal() bool {
	return o.CloseRecommended || o.Closed || o.Decision == "ready_to_close" || o.Decision == "verified_closed"
}

func validEvidence(v string) bool {
	return slices.Contains([]string{"complete", "incomplete", "conflicting"}, v)
}

func validBusiness(v string) bool {
	return slices.Contains([]string{"preserved", "regressed", "unknown", "not_applicable"}, v)
}

func cycle(obs *Observation) float64 {
	return obs.ReviewFinishedAt.Sub(*obs.ConfirmedAt).Seconds()
}
