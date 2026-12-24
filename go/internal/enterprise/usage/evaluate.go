package usage

import (
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Evaluate is a deterministic offline replay. A failed scope, registration
// or structural check never returns a partial report for a different window.
func Evaluate(raw []byte) (Report, error) {
	in, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	p := newProjection(&in)
	if err = p.inventory(); err != nil {
		return Report{}, err
	}
	if err = p.declarations(); err != nil {
		return Report{}, err
	}
	if err = p.index(); err != nil {
		return Report{}, err
	}
	for _, t := range in.Tasks {
		p.rollup(t)
	}
	if len(p.incidentIDs) > maxIncidents {
		return Report{}, errors.New("too many distinct outage identities")
	}
	p.service()
	// Freeze the visible facts before consulting either policy. Transport
	// redeliveries and all policy-derived fields are excluded. Even conflicting
	// evidence contributes to the fingerprint without choosing a winner.
	frozen := p.report
	frozen.Summary.Duplicates = 0
	p.report.FactsDigest, err = evidence.HashValue(struct {
		Projection   Report
		Observations map[string]time.Time
	}{frozen, p.records})
	if err != nil {
		return Report{}, errors.New("cannot freeze observation set")
	}
	p.compare()
	return p.report, nil
}

func sourceIssue[T comparable](p *projection, role string, s *slot[T], evidence *[]string) string {
	if s != nil {
		*evidence = append(*evidence, s.refs...)
	}
	if !p.complete(role) {
		return role + "_source_incomplete"
	}
	return s.issue(role)
}

func (p *projection) attempt(t *TaskResult, id string) AttemptResult {
	a := AttemptResult{AttemptID: id, Outcome: "unverified", Reasons: []string{}, Evidence: []string{}}
	call, meter, bill := p.calls[id], p.meters[id], p.bills[id]
	if reason := sourceIssue(p, "runtime", call, &a.Evidence); reason != "" {
		a.Reasons = append(a.Reasons, reason)
	} else {
		c := call.value
		a.At, a.KnownAt = c.At, call.known
		a.Outcome, a.Operation, a.RetryOf, a.IncidentID = c.Outcome, c.Operation, c.RetryOf, c.IncidentID
		t.ObservedAttempts++
		if c.Outcome != "success" {
			t.Failed++
		}
		if c.IncidentID != "" {
			p.incidentIDs[c.IncidentID] = true
			p.affected[c.IncidentID] = append(p.affected[c.IncidentID], c)
		}
		pos := len(t.Attempts)
		if pos == 0 {
			if c.RetryOf != "" {
				a.Reasons = append(a.Reasons, "retry_chain_invalid")
			}
		} else {
			prev := t.Attempts[pos-1]
			if c.RetryOf != prev.AttemptID || prev.At.IsZero() || !c.At.After(prev.At) || c.Operation != prev.Operation {
				a.Reasons = append(a.Reasons, "retry_chain_invalid")
			} else {
				t.Retries++
				if prev.Outcome == "success" {
					a.Reasons = append(a.Reasons, "retry_after_success")
				}
			}
		}
	}
	meterReason := sourceIssue(p, "meter", meter, &a.Evidence)
	switch {
	case meterReason != "":
		a.Reasons = append(a.Reasons, meterReason)
	case a.At.IsZero():
		a.Reasons = append(a.Reasons, "meter_unmatched")
	case meter.value.At.Before(a.At):
		a.Reasons = append(a.Reasons, "meter_before_call")
	case meter.value.Unit != "token":
		a.Reasons = append(a.Reasons, "meter_unit_mismatch")
	default:
		m := meter.value
		a.MeterAt, a.MeterKnownAt = m.At, meter.known
		a.InputTokens, a.OutputTokens, a.ComputeMS = &m.InputTokens, &m.OutputTokens, &m.ComputeMS
		t.MeteredAttempts++
		t.Tokens += m.InputTokens + m.OutputTokens
		t.ComputeMS += m.ComputeMS
	}
	billReason := sourceIssue(p, "billing", bill, &a.Evidence)
	if estimate := p.estimates[id]; estimate != nil {
		a.Evidence = append(a.Evidence, estimate.refs...)
		if billReason == "billing_missing" {
			billReason = "estimate_only"
		}
	}
	switch {
	case billReason != "":
		a.Reasons = append(a.Reasons, billReason)
	case a.At.IsZero():
		a.Reasons = append(a.Reasons, "billing_unmatched")
	case bill.value.At.Before(a.At):
		a.Reasons = append(a.Reasons, "billing_before_call")
	case bill.value.Currency != p.in.Currency:
		a.Reasons = append(a.Reasons, "currency_mismatch")
	case bill.value.Unit != "currency_micros":
		a.Reasons = append(a.Reasons, "billing_unit_mismatch")
	default:
		b := bill.value
		a.SettledMicros, a.LineID, a.ChargedAt, a.SettledKnownAt = &b.AmountMicros, b.LineID, b.At, bill.known
		t.SettledAttempts++
		t.SettledMicros += b.AmountMicros
	}
	a.Evidence = unique(a.Evidence)
	return a
}

func (p *projection) rollup(t Task) {
	r := TaskResult{TaskID: t.TaskID, OperationID: t.OperationID, ModelRef: t.ModelRef, BaselineMicros: t.BaselineMicros,
		Evidence: []string{t.EvidenceRef, t.BaselineRef}}
	r.ExpectedAttempts = len(t.AttemptIDs)
	s := &p.report.Summary
	for _, id := range t.AttemptIDs {
		a := p.attempt(&r, id)
		if a.SettledMicros == nil || a.ComputeMS == nil || slices.Contains(a.Reasons, "retry_chain_invalid") {
			s.IncompleteAttempts++
		}
		r.Attempts = append(r.Attempts, a)
	}
	if r.SettledAttempts == r.ExpectedAttempts {
		delta := r.SettledMicros - r.BaselineMicros
		r.CostDeltaMicros = &delta
	}
	s.Tasks++
	s.ExpectedAttempts += r.ExpectedAttempts
	s.ObservedAttempts += r.ObservedAttempts
	s.MeteredAttempts += r.MeteredAttempts
	s.SettledAttempts += r.SettledAttempts
	s.Failed += r.Failed
	s.Retries += r.Retries
	s.Tokens += r.Tokens
	s.ComputeMS += r.ComputeMS
	s.SettledMicros += r.SettledMicros
	p.report.Tasks = append(p.report.Tasks, r)
}

func (p *projection) incident(id string) IncidentResult {
	r := IncidentResult{IncidentID: id, AffectedTasks: []string{}, Evidence: []string{}, Reasons: []string{}}
	outage, recovery := p.incidents[id], p.recoveries[id]
	if reason := sourceIssue(p, "outage", outage, &r.Evidence); reason != "" {
		r.Reasons = append(r.Reasons, reason)
	} else {
		r.StartedAt, r.OutageKnownAt = outage.value.At, outage.known
	}
	if reason := sourceIssue(p, "recovery", recovery, &r.Evidence); reason != "" {
		r.Reasons = append(r.Reasons, reason)
	} else if recovery.value.Outcome != "healthy" {
		r.Reasons = append(r.Reasons, "recovery_unhealthy")
	} else if !r.StartedAt.IsZero() && !recovery.value.At.After(r.StartedAt) {
		r.Reasons = append(r.Reasons, "recovery_not_after_outage")
	}
	if !r.StartedAt.IsZero() {
		for _, c := range p.affected[id] {
			if c.At.Before(r.StartedAt) {
				r.Reasons = append(r.Reasons, "failure_before_outage")
				continue
			}
			if recovery.issue("recovery") == "" && p.complete("recovery") && recovery.value.Outcome == "healthy" && !c.At.Before(recovery.value.At) {
				r.Reasons = append(r.Reasons, "failure_after_recovery")
			}
			r.AffectedTasks = append(r.AffectedTasks, c.TaskID)
			r.Evidence = append(r.Evidence, p.calls[c.AttemptID].refs...)
		}
		if len(r.Reasons) == 0 {
			r.RecoveredAt, r.RecoveryKnownAt = recovery.value.At, recovery.known
			ms := r.RecoveredAt.Sub(r.StartedAt).Milliseconds()
			r.RecoveryMS = &ms
		}
	}
	p.isolation(&r)
	r.AffectedTasks = unique(r.AffectedTasks)
	r.Reasons = unique(r.Reasons)
	r.Evidence = unique(r.Evidence)
	return r
}

// A separate drill receipt can show when isolation took effect. A later
// linked failure warrants review, but cannot alone establish its cause.
func (p *projection) isolation(r *IncidentResult) {
	s := p.isolations[r.IncidentID]
	r.PostIsolationTasks = []string{}
	if reason := sourceIssue(p, "isolation", s, &r.Evidence); reason != "" {
		r.IsolationState = reason
		return
	}
	if r.StartedAt.IsZero() || s.value.At.Before(r.StartedAt) || !r.RecoveredAt.IsZero() && !s.value.At.Before(r.RecoveredAt) {
		r.IsolationState = "isolation_unmatched"
		return
	}
	r.IsolatedAt, r.IsolationKnownAt, r.IsolationState = s.value.At, s.known, "isolation_observed"
	for _, c := range p.affected[r.IncidentID] {
		if !c.At.Before(r.IsolatedAt) {
			r.PostIsolationFailures++
			r.PostIsolationTasks = append(r.PostIsolationTasks, c.TaskID)
			r.IsolationState = "failure_after_isolation"
		}
	}
	r.PostIsolationTasks = unique(r.PostIsolationTasks)
}

func (p *projection) service() {
	a, s := &p.report.Availability, p.report.Summary
	if s.ExpectedAttempts == s.ObservedAttempts {
		n := int64(s.ExpectedAttempts)
		// Round upward, so an integer ppm limit cannot hide a fractional breach.
		rate := (int64(s.Failed)*ppm + n - 1) / n
		a.ErrorPPM = &rate
	}
	var worst int64
	for _, id := range slices.Sorted(maps.Keys(p.incidentIDs)) {
		incident := p.incident(id)
		a.Events = append(a.Events, incident)
		if !incident.IsolatedAt.IsZero() {
			a.Isolations++
		}
		a.PostIsolationFailures += incident.PostIsolationFailures
		if !incident.StartedAt.IsZero() {
			a.Incidents++
		}
		if incident.RecoveryMS != nil {
			a.Recovered++
			worst = max(worst, *incident.RecoveryMS)
		}
		a.AffectedTasks = append(a.AffectedTasks, incident.AffectedTasks...)
	}
	if a.Recovered > 0 && a.Recovered == len(a.Events) {
		a.WorstRecoveryMS = &worst
	}
	a.AffectedTasks = unique(a.AffectedTasks)
}
