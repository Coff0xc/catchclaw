package handoff

import (
	"slices"
	"time"
)

// Match pilot/metrics.go: average both middle observations and use nearest
// rank for P90. None of the missing or unfinished observations are zeroes.
type series struct {
	data             []int64
	pending, unknown int
	waitSeconds      int64
}

func (a *series) add(value int64)  { a.data = append(a.data, value) }
func (a *series) wait(value int64) { a.pending++; a.waitSeconds += value }

func (a *series) summarize() Distribution {
	n := len(a.data)
	d := Distribution{Total: n + a.pending + a.unknown, Completed: n, Unknown: a.unknown, Waiting: a.pending, WaitingSeconds: a.waitSeconds}
	if n > 0 {
		slices.Sort(a.data)
		median := float64(a.data[(n-1)/2]+a.data[n/2]) / 2
		p90 := a.data[n-n/10-1]
		d.MedianSeconds = &median
		d.P90Seconds = &p90
	}
	return d
}

type timings struct {
	source, queue, collection, decision, receipt, rework, occurrence, observation, advisory series
}

// Only the stage in progress can accrue waiting time. A later stage without
// a start is unknown, and does not inherit the whole observation window.
func (a *series) stage(start, finish, cutoff time.Time) {
	switch {
	case start.IsZero():
		a.unknown++
	case finish.IsZero():
		a.wait(seconds(start, cutoff))
	default:
		a.add(seconds(start, finish))
	}
}

func (t *timings) row(c Case, start time.Time, a assessment) {
	delay := c.delay()
	if c.Kind != "advisory" {
		if c.OccurredAt.IsZero() {
			t.occurrence.unknown++
		} else if a.Seconds == nil {
			t.occurrence.wait(a.WaitingSeconds)
		} else {
			t.occurrence.add(*a.Seconds)
		}
		if a.Seconds == nil {
			t.observation.wait(a.WaitingSeconds - delay)
		} else {
			t.observation.add(*a.Seconds - delay)
		}
	}
	if a.duplicates > 0 {
		// Do not choose one of two conflicting histories by delivery order.
		for _, stage := range []*series{&t.queue, &t.collection, &t.decision, &t.receipt, &t.rework} {
			stage.unknown++
		}
		return
	}
	first := a.first
	cutoff := start.Add(time.Duration(c.WindowSeconds) * time.Second)
	t.queue.stage(start, first.TakenAt, cutoff)
	t.collection.stage(first.TakenAt, first.CollectedAt, cutoff)
	t.decision.stage(first.CollectedAt, first.DecidedAt, cutoff)
	t.receipt.stage(first.DecidedAt, first.ReceivedAt, cutoff)
	var final time.Time
	if a.Seconds != nil {
		final = start.Add(time.Duration(*a.Seconds-delay) * time.Second)
	}
	t.rework.stage(first.ReceivedAt, final, cutoff)
}

func (t *timings) list(c Case, r RunResult) {
	if c.Kind == "advisory" {
		if r.Seconds != nil {
			t.advisory.add(*r.Seconds)
		} else {
			t.advisory.wait(r.WaitingSeconds)
		}
	} else if c.OccurredAt.IsZero() {
		t.source.unknown++
	} else {
		t.source.add(c.delay())
	}
}

func metrics(a, b *timings) []Metric {
	return []Metric{
		{"source_delay", a.source.summarize(), b.source.summarize()},
		{"queue", a.queue.summarize(), b.queue.summarize()},
		{"collection", a.collection.summarize(), b.collection.summarize()},
		{"decision", a.decision.summarize(), b.decision.summarize()},
		{"receipt", a.receipt.summarize(), b.receipt.summarize()},
		{"rework", a.rework.summarize(), b.rework.summarize()},
		{"from_occurrence", a.occurrence.summarize(), b.occurrence.summarize()},
		{"from_observation", a.observation.summarize(), b.observation.summarize()},
		{"advisory_list", a.advisory.summarize(), b.advisory.summarize()},
	}
}
