package handoff

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

func newRun(c Case, r Run) RunResult {
	return RunResult{MappingRef: r.MappingRef, StartedAt: r.StartedAt, ObservedThrough: r.StartedAt.Add(time.Duration(c.WindowSeconds) * time.Second)}
}

func (r *Report) pair(round Round, c Case, old, newer Run, times *[2]timings) PairResult {
	p := PairResult{PairID: c.PairID, RoundID: round.RoundID, Kind: c.Kind, Origin: c.origin(), ObservedAt: c.ObservedAt, OccurredAt: c.OccurredAt, DueSeconds: c.DueSeconds,
		SourceRef: c.SourceRef, Existing: newRun(c, old), CatchClaw: newRun(c, newer)}
	s := &r.Summary
	s.Pairs++
	for _, l := range c.Labels {
		a, b := compare(c, l, old), compare(c, l, newer)
		times[0].row(c, old.StartedAt, a)
		times[1].row(c, newer.StartedAt, b)
		p.Existing.count(c, a)
		p.CatchClaw.count(c, b)
		s.Rows++
		if a.Seconds != nil && b.Seconds != nil {
			s.CompleteRows++
		}
		r.Rows = append(r.Rows, RowResult{PairID: c.PairID, DeploymentID: l.DeploymentID, BindingID: l.BindingID, Revision: l.Revision,
			Expected: l.Expected, Existing: a.Finding, CatchClaw: b.Finding})
	}
	p.Existing.effort(old.Work, &s.Existing)
	p.CatchClaw.effort(newer.Work, &s.CatchClaw)
	s.add(p.Existing)
	s.add(p.CatchClaw)
	times[0].list(c, p.Existing)
	times[1].list(c, p.CatchClaw)
	return p
}

func (r *Report) round(v Input, round Round, times *[2]timings) {
	rr := RoundResult{RoundID: round.RoundID, First: round.First, MappingRef: v.Frozen.MappingRef, Reused: true, Faster: true}
	costsKnown := true
	for _, c := range round.Cases {
		a, b := v.Existing.run(round, c), v.CatchClaw.run(round, c)
		rr.Reused = rr.Reused && a.MappingRef == rr.MappingRef && b.MappingRef == rr.MappingRef
		p := r.pair(round, c, a, b, times)
		r.Pairs = append(r.Pairs, p)
		rr.Pairs++
		if p.Existing.Seconds != nil && p.CatchClaw.Seconds != nil {
			rr.CompletePairs++
			r.Summary.CompletePairs++
			rr.Faster = rr.Faster && *p.CatchClaw.Seconds < *p.Existing.Seconds
		} else {
			rr.Faster = false
		}
		if p.Existing.Minutes != nil {
			rr.ExistingMinutes += *p.Existing.Minutes
		} else {
			costsKnown = false
		}
		if p.CatchClaw.Minutes != nil {
			rr.CatchClawMinutes += *p.CatchClaw.Minutes
		} else {
			costsKnown = false
		}
	}
	if costsKnown && rr.CompletePairs == rr.Pairs {
		net := rr.ExistingMinutes - rr.CatchClawMinutes
		rr.NetMinutes = &net
	}
	r.Rounds = append(r.Rounds, rr)
}

func (r *Report) decide() {
	s := &r.Summary
	if s.Critical > 0 {
		r.Reasons = append(r.Reasons, "critical_error")
	}
	if s.Duplicates > 0 {
		r.Reasons = append(r.Reasons, "duplicate_delivery")
	}
	if s.Unknown > 0 {
		r.Reasons = append(r.Reasons, "evidence_gap")
	}
	if s.Waiting > 0 {
		r.Reasons = append(r.Reasons, "incomplete_handoff")
	}
	if s.Existing.Missing+s.CatchClaw.Missing > 0 {
		r.Reasons = append(r.Reasons, "missing_effort")
	}
	for _, p := range r.Pairs {
		if p.Origin == "observed" {
			r.Reasons = append(r.Reasons, "unknown_origin")
			break
		}
	}
	switch {
	case s.Critical > 0:
		r.State = "stop"
		r.Action = catalog.Text{EN: "Stop expansion. Review the critical error manually and replay the same case.", ZH: "停止扩大范围，人工复核关键错误后重放同一用例。"}
	case len(r.Reasons) > 0:
		r.State = "hold"
		r.Action = catalog.Text{EN: "Keep the original denominator. Resolve missing evidence or duplicates before comparing effort.", ZH: "保留原分母，补足证据并核对重复记录，再比较工时。"}
	default:
		r.compareRounds()
	}
	if r.State == "stop" || r.State == "hold" {
		for i := range r.Rounds {
			r.Rounds[i].NetMinutes = nil
		}
	}
	r.Reason = r.Reasons[0]
}

func (r *Report) compareRounds() {
	s := &r.Summary
	net := s.Existing.Minutes - s.CatchClaw.Minutes
	s.NetMinutes = &net
	allIn := net + s.Existing.Onboarding - s.CatchClaw.Onboarding
	s.NetIncludingSetup = &allIn
	reused, faster, lower := true, true, true
	for _, round := range r.Rounds {
		reused = reused && round.Reused
		faster = faster && round.Faster
		lower = lower && round.NetMinutes != nil && *round.NetMinutes > 0
	}
	if !reused {
		r.Reasons = append(r.Reasons, "mapping_changed")
	}
	if !faster {
		r.Reasons = append(r.Reasons, "slower_delivery")
	}
	if !lower {
		r.Reasons = append(r.Reasons, "no_net_saving")
	}
	if len(r.Reasons) > 0 {
		r.State = "observe"
		r.Action = catalog.Text{EN: "Continue observing. Check mapping reuse, delivery time and person-minutes in each round.", ZH: "继续观察，逐轮核对映射复用、清单交付耗时和实际人分钟。"}
		return
	}
	r.State = "met"
	r.Reasons = []string{"comparison_met"}
	r.Action = catalog.Text{EN: "Both synthetic rounds met the comparison criteria. Customer evidence and authorization are still required.", ZH: "两轮合成比较条件均满足，客户验证仍需独立授权和现场证据。"}
	payback := float64(max(0, s.CatchClaw.Onboarding-s.Existing.Onboarding)*len(r.Rounds)) / float64(net)
	s.PaybackRounds = &payback
}

// Evaluate uses only the supplied export and the built-in synthetic scope.
// Malformed or out-of-scope inputs never yield partial reports.
func Evaluate(raw []byte) (Report, error) {
	v, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	r := Report{Schema: ReportSchema, Mode: v.Mode, Scope: v.Scope, At: v.At, KnownAt: v.KnownAt, FrozenDigest: v.FrozenDigest, ReadOnly: true,
		ServiceRef: v.Frozen.ServiceRef, LabelRef: v.Frozen.LabelRef, ReviewerRef: v.Frozen.ReviewerRef, VerifierRef: v.Frozen.VerifierRef}
	owners, bindings := map[string]bool{}, map[string]bool{}
	for _, round := range v.Frozen.Rounds {
		for _, c := range round.Cases {
			for _, l := range c.Labels {
				owners[l.Expected.OwnerRef] = true
				bindings[l.BindingID] = true
			}
		}
	}
	r.Summary.Teams, r.Summary.Deployments = len(owners), len(bindings)
	if v.Existing.Onboarding == nil {
		r.Summary.Existing.Missing++
	} else {
		r.Summary.Existing.OnboardingRecorded = true
		r.Summary.Existing.Onboarding = *v.Existing.Onboarding
	}
	if v.CatchClaw.Onboarding == nil {
		r.Summary.CatchClaw.Missing++
	} else {
		r.Summary.CatchClaw.OnboardingRecorded = true
		r.Summary.CatchClaw.Onboarding = *v.CatchClaw.Onboarding
	}
	var times [2]timings
	for _, round := range v.Frozen.Rounds {
		r.round(v, round, &times)
	}
	r.Timing = metrics(&times[0], &times[1])
	r.decide()
	return r, nil
}
