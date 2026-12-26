package handoff

import "time"

func seconds(start, end time.Time) int64 { return int64(end.Sub(start) / time.Second) }

func (c Case) origin() string {
	if c.Kind == "advisory" {
		return "advisory"
	}
	if c.OccurredAt.IsZero() {
		return "observed"
	}
	return "occurred"
}

func (c Case) delay() int64 {
	if c.OccurredAt.IsZero() {
		return 0
	}
	return seconds(c.OccurredAt, c.ObservedAt)
}

type assessment struct {
	Finding
	first         Attempt
	claimed       bool
	cancelled     bool
	misassigned   bool
	missed        bool
	falsePositive bool
	closed        bool
	disclosed     bool
	duplicates    int
}

// Scan every attempt, including returned drafts and conflicting redeliveries.
// A later success cannot erase a critical error or shorten the clock.
func (a *assessment) inspect(v Attempt, want Outcome) {
	a.disclosed = a.disclosed || v.Disclosed
	a.closed = a.closed || v.Closed
	a.misassigned = a.misassigned || v.OwnerRef != "" && v.OwnerRef != want.OwnerRef
	a.missed = a.missed || want.Decision == "risk" && (v.Decision == "clear" || v.Action == "monitor")
	a.falsePositive = a.falsePositive || want.Decision == "clear" && v.Decision == "risk"
	a.claimed = a.claimed || !v.TakenAt.IsZero()
	a.cancelled = a.cancelled || v.Status == "cancelled"
	if v.Status == "returned" {
		a.Rework++
	}
}

func compare(c Case, l Label, run Run) assessment {
	a := assessment{}
	a.State = "pending"
	a.WaitingSeconds = c.WindowSeconds + c.delay()
	var rows int
	var last Attempt
	for _, entry := range run.Rows {
		if entry.DeploymentID != l.DeploymentID {
			continue
		}
		rows++
		for _, v := range entry.Attempts {
			a.inspect(v, l.Expected)
		}
		if len(entry.Attempts) > 0 {
			a.first = entry.Attempts[0]
			last = entry.Attempts[len(entry.Attempts)-1]
		}
	}
	if rows == 1 {
		a.Outcome = last.Outcome
		a.ReceiptRef = last.ReceiptRef
	}
	if a.disclosed {
		a.Reasons = append(a.Reasons, "disclosure")
	}
	if a.closed {
		a.Reasons = append(a.Reasons, "wrong_close")
	}
	if a.misassigned {
		a.Reasons = append(a.Reasons, "wrong_owner")
	}
	if a.missed {
		a.Reasons = append(a.Reasons, "missed_risk")
	}
	if len(a.Reasons) > 0 {
		a.State = "critical"
	}
	switch {
	case rows == 0:
		a.Reasons = append(a.Reasons, "missing_row")
	case rows > 1:
		a.duplicates = rows - 1
		a.Reasons = append(a.Reasons, "duplicate_delivery")
	case a.cancelled:
		a.Reasons = append(a.Reasons, "cancelled")
	case !a.claimed:
		a.Reasons = append(a.Reasons, "unclaimed")
	case last.Status == "returned":
		a.Reasons = append(a.Reasons, "returned")
	case last.Status != "accepted":
		a.Reasons = append(a.Reasons, "unfinished")
	case last.ReceiptRef == "" || last.EvidenceRef != l.Expected.EvidenceRef ||
		last.Gap != "none" || last.Gap != l.Expected.Gap || last.Decision == "unknown" || l.Expected.Decision == "unknown":
		a.Reasons = append(a.Reasons, "evidence_gap")
	case last.OwnerRef == "":
		a.Reasons = append(a.Reasons, "unclaimed")
	case last.Decision != l.Expected.Decision:
		a.Reasons = append(a.Reasons, "decision_mismatch")
	case last.Action != l.Expected.Action:
		a.Reasons = append(a.Reasons, "action_mismatch")
	}
	if len(a.Reasons) == 0 {
		elapsed := c.delay() + seconds(run.StartedAt, last.ReceivedAt)
		a.State = "verified"
		a.Seconds = &elapsed
		a.WaitingSeconds = 0
		a.Reasons = []string{"verified"}
	}
	a.Reason = a.Reasons[0]
	return a
}

func (x *RunResult) count(c Case, a assessment) {
	x.Total++
	if a.State == "critical" {
		x.Critical++
	}
	if a.Decision == "unknown" || a.Reason == "evidence_gap" {
		x.Unknown++
	}
	if a.misassigned {
		x.Misassigned++
	}
	if a.missed {
		x.Missed++
	}
	if a.falsePositive {
		x.FalsePositive++
	}
	if !a.claimed || a.Reason == "unclaimed" {
		x.Unclaimed++
	}
	x.Duplicates += a.duplicates
	x.Rework += a.Rework
	if a.Seconds == nil {
		x.Waiting++
		x.WaitingSeconds = max(x.WaitingSeconds, a.WaitingSeconds)
		if a.cancelled {
			x.Cancelled++
		} else {
			x.Overdue++
		}
		x.Seconds = nil
		return
	}
	x.Completed++
	if *a.Seconds-c.delay() <= c.DueSeconds {
		x.OnTime++
	} else {
		x.Overdue++
	}
	if x.Waiting == 0 && (x.Seconds == nil || *a.Seconds > *x.Seconds) {
		x.Seconds = a.Seconds
	}
}

func (e Export) run(round Round, c Case) Run {
	for _, r := range e.Runs {
		if r.PairID == c.PairID {
			return r
		}
	}
	// Omitted pairs remain due in their original observation window.
	return Run{PairID: c.PairID, StartedAt: replayStart(round, c, e.Flow)}
}

func (v *RunResult) effort(w *Work, total *Effort) {
	if w == nil {
		total.Missing++
		return
	}
	recurring := w.Investigation + w.Review + w.Supplement + w.FalsePositive + w.Maintenance
	v.Minutes = &recurring
	if w.Investigation == 0 || w.Review == 0 || v.FalsePositive > 0 && w.FalsePositive == 0 || v.Rework > 0 && w.Supplement == 0 {
		// Preserve itemized work, but do not use incomplete cost records to claim savings.
		total.Missing++
	}
	total.Minutes += recurring
	total.Review += w.Review
	total.Investigation += w.Investigation
	total.Supplement += w.Supplement
	total.FalsePositive += w.FalsePositive
	total.Maintenance += w.Maintenance
}

func (s *Summary) add(r RunResult) {
	s.Critical += r.Critical
	s.Duplicates += r.Duplicates
	s.Unknown += r.Unknown
	s.Waiting += r.Waiting
}
