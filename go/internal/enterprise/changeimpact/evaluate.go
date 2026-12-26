package changeimpact

import (
	"slices"
	"strings"
)

func decision(s *Setting, m Route) string {
	if !slices.Contains(s.AllowedActions, m.Action) {
		return "deny"
	}
	if m.Units > s.ApprovalAbove {
		return "review"
	}
	return "allow"
}

// Re-evaluate each task's original declarations. Check.Full is the tool
// engine's forward walk from a single task through its needs. It does not
// consume Check.Reverse, a posted amount, a cached result or an oracle.
func replay(m Route, b, a *Setting, tool bool) []string {
	why := []string{}
	if tool {
		why = append(why, "tool.contract")
	}
	if m.ModelID != "" && b.ModelRevision != a.ModelRevision {
		why = append(why, "model.revision")
	}
	before, after := decision(b, m), decision(a, m)
	if before != after {
		if before == "deny" || after == "deny" {
			why = append(why, "policy.action")
		} else {
			why = append(why, "policy.approval")
		}
	}
	return unique(why)
}

func (x *sources) traverse(c *context, t *Task) {
	if len(t.Gaps) > 0 {
		return
	}
	m := x.current[t.TaskID]
	d := c.deployment
	t.PreviousReasons = replay(m, d.Baseline, d.Previous, false)
	t.FullReasons = replay(m, d.Baseline, d.Candidate, slices.Contains(c.tool.Check.Full, t.TaskID))
	t.Previous = len(t.PreviousReasons) > 0
	t.Full = len(t.FullReasons) > 0
	t.IncrementalReasons = unique(t.IncrementalReasons)
	t.Incremental = len(t.IncrementalReasons) > 0
}

func (r *Report) record(t *Task) {
	t.Reasons = slices.Clone(t.IncrementalReasons)
	if r.Method == "full" {
		t.Reasons = slices.Clone(t.FullReasons)
	}
	t.Affected = len(t.Reasons) > 0
	switch {
	case len(t.Gaps) > 0:
		t.Status, t.Transition = "unverified", "unknown"
		r.Summary.Unknown++
	case t.Affected:
		r.Summary.Affected++
		t.Status, t.Transition = "review", "retained"
		if !t.Previous {
			t.Transition = "entered"
			r.Summary.Entered++
		}
	default:
		t.Status, t.Transition = "unaffected", "unchanged"
		if t.Previous {
			t.Transition = "left"
			r.Summary.Left++
		}
	}
	if t.Expected == nil {
		return
	}
	if *t.Expected {
		r.Summary.Expected++
		if *t.Critical {
			r.Summary.CriticalExpected++
		}
		if !t.Incremental {
			r.Summary.MissedBefore++
			if *t.Critical {
				r.Summary.CriticalMissedBefore++
			}
		}
		if !t.Affected {
			r.Summary.MissedAfter++
			if *t.Critical {
				r.Summary.CriticalMissedAfter++
			}
		}
	} else {
		if t.Incremental {
			r.Summary.ExtraBefore++
		}
		if t.Affected {
			r.Summary.ExtraAfter++
		}
	}
}

func (x *sources) compare(r *Report, contexts map[string]*context, tasks map[string]*Task) {
	bins, failures := x.openIndex(tasks)
	r.IncrementalAvailable = bins != nil
	r.FallbackReasons = append(r.FallbackReasons, failures...)
	for _, c := range contexts {
		bins.affected(c, tasks)
	}
	// The reference traversal always runs, even on a valid index. No
	// performance or completeness claim follows from the two paths agreeing.
	for i := range r.Tasks {
		t := &r.Tasks[i]
		x.traverse(contexts[t.DeploymentID], t)
		r.Summary.FullVisited++
		if len(t.Gaps) == 0 {
			r.Summary.Evaluated++
		}
		if r.IncrementalAvailable && !slices.Equal(t.IncrementalReasons, t.FullReasons) {
			r.Summary.Differences++
			r.FallbackReasons = append(r.FallbackReasons, "computation_disagreement")
		}
	}
	attachLabels(r, tasks)
	if r.OracleID == "" {
		r.Gaps = append(r.Gaps, "labels_unavailable")
		r.FallbackReasons = append(r.FallbackReasons, "labels_unavailable")
	}
	for i := range r.Tasks {
		t := &r.Tasks[i]
		if t.Expected != nil {
			if r.IncrementalAvailable && *t.Expected != t.Incremental {
				r.FallbackReasons = append(r.FallbackReasons, "label_disagreement")
			}
			if *t.Expected != t.Full || *t.ExpectedAuthorized != t.Authorized {
				r.Gaps = append(r.Gaps, "label_mismatch")
				r.FallbackReasons = append(r.FallbackReasons, "label_disagreement")
			}
		}
	}
	r.FallbackReasons = unique(r.FallbackReasons)
	if len(r.FallbackReasons) > 0 {
		r.Method = "full"
	}
	r.Gaps = unique(r.Gaps)
	if len(r.Gaps) > 0 {
		r.Coverage = "unverified"
	}
	for i := range r.Tasks {
		r.record(&r.Tasks[i])
	}
}

// Evaluate accepts original synthetic evidence, never report fields or
// truth labels. A failed or incomplete index cannot narrow the result.
func Evaluate(raw []byte) (Report, error) {
	x, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	r := Report{Schema: ReportSchema, Mode: x.in.Mode, Scope: x.in.Scope, At: x.in.At, KnownAt: x.in.KnownAt,
		SuggestionsOnly: true, Method: "incremental", Coverage: "complete", PrimaryDigest: x.digest,
		Tasks: []Task{}, Deployments: []Review{}, Gaps: []string{}, FallbackReasons: []string{}}
	contexts := map[string]*context{}
	agents := map[string]bool{}
	for i, t := range x.tools.Deployments {
		c := x.bind(t)
		contexts[t.DeploymentID] = c
		if c.review.AgentID != "" {
			agents[c.review.AgentID] = true
		}
		r.Deployments = append(r.Deployments, c.review)
		r.Gaps = append(r.Gaps, c.review.Gaps...)
		r.FallbackReasons = append(r.FallbackReasons, c.review.Gaps...)
		for _, task := range x.in.Tools.Deployments[i].Graph.Tasks {
			row := x.task(c, task.ID)
			if x.corrected[task.ID] {
				r.FallbackReasons = append(r.FallbackReasons, "binding_correction")
			}
			r.Gaps = append(r.Gaps, row.Gaps...)
			r.FallbackReasons = append(r.FallbackReasons, row.Gaps...)
			r.Tasks = append(r.Tasks, row)
		}
	}
	r.Summary = Summary{Deployments: len(r.Deployments), Agents: len(agents), Tasks: len(r.Tasks)}
	r.Summary.DeclaredTasks = x.tools.Summary.ExpectedTasks
	r.Summary.Unlisted = r.Summary.DeclaredTasks - r.Summary.Tasks
	r.PrimaryCoverage = "complete"
	if len(r.Gaps) > 0 || r.Summary.Unlisted > 0 {
		r.PrimaryCoverage = "unverified"
	}
	slices.SortFunc(r.Tasks, func(a, b Task) int { return strings.Compare(a.TaskID, b.TaskID) })
	tasks := map[string]*Task{}
	for i := range r.Tasks {
		tasks[r.Tasks[i].TaskID] = &r.Tasks[i]
	}
	x.compare(&r, contexts, tasks)
	return r, nil
}
