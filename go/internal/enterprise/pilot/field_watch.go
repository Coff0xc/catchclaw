package pilot

import (
	"fmt"
	"slices"
	"time"
)

const watchDuration = 30 * 24 * time.Hour

type FieldWatch struct {
	Schema       string      `json:"schema"`
	FreezeDigest string      `json:"freeze_digest"`
	Roots        []WatchRoot `json:"roots"`
}

type WatchRoot struct {
	RootCauseID string    `json:"root_cause_id"`
	ClosedAt    time.Time `json:"closed_at"`
	CloseRef    string    `json:"close_receipt_ref"`
	Version     string    `json:"closed_version"`
	Coverage    []Window  `json:"coverage"`
	FirstReopen *Reopen   `json:"first_reopen,omitempty"`
}

type Window struct {
	From       time.Time `json:"from"`
	Through    time.Time `json:"through"`
	ControlRef string    `json:"control_evidence_ref"`
	LedgerRef  string    `json:"ledger_evidence_ref"`
}

type Reopen struct {
	At          time.Time `json:"at"`
	Version     string    `json:"version"`
	EvidenceRef string    `json:"evidence_ref"`
}

type WatchResult struct {
	RootCauseID       string     `json:"root_cause_id"`
	State             string     `json:"state"`
	ClosedAt          *time.Time `json:"closed_at,omitempty"`
	WindowEndsAt      *time.Time `json:"window_ends_at,omitempty"`
	ContiguousThrough *time.Time `json:"contiguous_through,omitempty"`
	RecurredWithin30D bool       `json:"recurred_within_30_days"`
	Closure           *WatchRoot `json:"closure,omitempty"`
}

type closedRoot struct {
	version    string
	earliestAt time.Time
	original   *PriorClosure
}

func (w FieldWatch) measure(closed map[string]closedRoot, now time.Time) ([]WatchResult, Recurrence, error) {
	byRoot := make(map[string]WatchRoot, len(w.Roots))
	for _, entry := range w.Roots {
		root, known := closed[entry.RootCauseID]
		if !known || byRoot[entry.RootCauseID].RootCauseID != "" || !entry.valid(root, now) {
			return nil, Recurrence{}, fmt.Errorf("watch_entry_lacks_matching_closure_or_has_invalid_evidence_window")
		}
		byRoot[entry.RootCauseID] = entry
	}
	keys := make([]string, 0, len(closed))
	for id := range closed {
		keys = append(keys, id)
	}
	slices.Sort(keys)
	results := make([]WatchResult, 0, len(keys))
	totals := Recurrence{ClosedRoots: len(keys)}
	for _, id := range keys {
		entry, exists := byRoot[id]
		if !exists {
			results = append(results, WatchResult{RootCauseID: id, State: "missing"})
			totals.WithoutFollowUp++
			continue
		}
		result := entry.summarize(now)
		results = append(results, result)
		if result.State == "complete" {
			totals.ObservedTo30Days++
		} else {
			totals.IncompleteWindow++
		}
		if result.RecurredWithin30D {
			totals.RecurredWithin30Days++
		}
	}
	return results, totals, nil
}

func (w WatchRoot) valid(root closedRoot, now time.Time) bool {
	if !present(w.CloseRef) || w.Version != root.version || w.ClosedAt.Before(root.earliestAt) || w.ClosedAt.After(now) ||
		w.Coverage == nil {
		return false
	}
	if root.original != nil && (!w.ClosedAt.Equal(root.original.At) || w.CloseRef != root.original.Ref) {
		return false
	}
	if r := w.FirstReopen; r != nil && (!present(r.Version, r.EvidenceRef) || r.EvidenceRef == w.CloseRef ||
		r.At.Before(w.ClosedAt) || r.At.After(now)) {
		return false
	}
	for _, window := range w.Coverage {
		if !present(window.ControlRef, window.LedgerRef) || window.ControlRef == window.LedgerRef ||
			window.From.Before(w.ClosedAt) || !window.Through.After(window.From) || window.Through.After(now) {
			return false
		}
	}
	return true
}

func (w WatchRoot) summarize(now time.Time) WatchResult {
	deadline := w.ClosedAt.Add(watchDuration)
	coveredThrough := w.ClosedAt
	w.Coverage = slices.Clone(w.Coverage)
	slices.SortFunc(w.Coverage, func(a, b Window) int {
		if cmp := a.From.Compare(b.From); cmp != 0 {
			return cmp
		}
		return a.Through.Compare(b.Through)
	})
	state := "pending_window"
	for _, interval := range w.Coverage {
		if !coveredThrough.Before(deadline) {
			break
		}
		if interval.From.After(coveredThrough) {
			state = "coverage_gap"
			break
		}
		if interval.Through.After(coveredThrough) {
			coveredThrough = interval.Through
		}
	}
	switch {
	case !coveredThrough.Before(deadline):
		state = "complete"
	case !now.Before(deadline):
		state = "coverage_gap"
	}
	return WatchResult{RootCauseID: w.RootCauseID, State: state, ClosedAt: &w.ClosedAt,
		WindowEndsAt: &deadline, ContiguousThrough: &coveredThrough, Closure: &w,
		RecurredWithin30D: w.FirstReopen != nil && !w.FirstReopen.At.After(deadline)}
}
