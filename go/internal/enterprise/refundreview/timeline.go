package refundreview

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Timeline keeps two incompatible ledgers separate. Only the final original
// window identifies the report that an operator can match to an existing case.
type Timeline struct {
	OriginalDigest string           `json:"original_digest"`
	Original       []TimelineWindow `json:"original"`
	Control        []TimelineWindow `json:"control"`
}

// TimelineWindow projects the stream decision, including source gaps. Reasons
// and money come from the native report. A missing total stays null.
type TimelineWindow struct {
	Stage        string    `json:"stage"`
	At           time.Time `json:"at"`
	KnownAt      time.Time `json:"known_at"`
	Generation   uint64    `json:"generation"`
	Decision     string    `json:"decision"`
	Reasons      []string  `json:"reasons"`
	Gaps         []string  `json:"gaps"`
	Calls        int       `json:"calls"`
	Transactions int       `json:"transactions"`
	Unresolved   int       `json:"unresolved"`
	GrossMinor   *int64    `json:"gross_minor"`
	NetMinor     *int64    `json:"net_minor"`
	ExcessMinor  *int64    `json:"excess_minor"`
	Currency     string    `json:"currency"`
	Citations    int       `json:"citations"`
	FullReplay   bool      `json:"full_replay"`
}

var errTimeline = errors.New("synthetic refund timeline unavailable")

// ReplayTimeline evaluates only the embedded T-17 exercise. No caller can
// supply a database, select another task, or alter the policy or the cutoffs.
func ReplayTimeline(ctx context.Context) (result Timeline, err error) {
	if err := ctx.Err(); err != nil {
		return Timeline{}, err
	}
	dir, err := os.MkdirTemp("", "catchclaw-refund-")
	if err != nil {
		return Timeline{}, errTimeline
	}
	defer func() {
		// Never expose filesystem paths, partial results or a canceled run.
		if cleanup := os.RemoveAll(dir); cleanup != nil || err != nil {
			result, err = Timeline{}, errTimeline
		}
		if canceled := ctx.Err(); canceled != nil {
			result, err = Timeline{}, canceled
		}
	}()

	result.Original, result.OriginalDigest, err = replayTrack(ctx, filepath.Join(dir, "original.db"), "default")
	if err != nil {
		return Timeline{}, err
	}
	result.Control, _, err = replayTrack(ctx, filepath.Join(dir, "control.db"), "late-revocation")
	return result, err
}

type timelineStep struct {
	stage     string
	at, known time.Time
	marker    *stream.SourceSignal
}

func timelineSteps(in Input, control bool) []timelineStep {
	at := in.At
	if !control {
		// These are event cutoffs within the one export collected at 10:10.
		return []timelineStep{
			{"attempted", at.Add(-9 * time.Minute), in.KnownAt, nil},
			{"first_settlement", at.Add(-8 * time.Minute), in.KnownAt, nil},
			{"second_settlement", at.Add(-7 * time.Minute), in.KnownAt, nil},
			{"original", at, in.KnownAt, nil},
		}
	}
	// These two synthetic witnesses supplement only the balanced ledger.
	gap := &stream.SourceSignal{SourceID: "business-ledger", State: "gap", At: at.Add(-6 * time.Minute), KnownAt: at.Add(15 * time.Second), EvidenceRef: "synthetic-ledger-interruption"}
	restored := &stream.SourceSignal{SourceID: "business-ledger", State: "reconciled", At: at, KnownAt: at.Add(45 * time.Second), EvidenceRef: "synthetic-ledger-reconciliation"}
	return []timelineStep{
		{"balanced", at, at, nil},
		{"interrupted", at, gap.KnownAt, gap},
		{"reconciled", at, restored.KnownAt, restored},
		{"revoked", at, in.KnownAt, nil},
	}
}

// timelineExports separates the late approval by its own collection clock,
// regardless of the order of exports in the embedded scenario.
func timelineExports(in Input) (initial, late []stream.Export, err error) {
	for _, raw := range in.Exports {
		var source struct {
			ID      string    `json:"source_id"`
			EndedAt time.Time `json:"ended_at"`
		}
		if json.Unmarshal(raw, &source) != nil || source.EndedAt.IsZero() || source.EndedAt.After(in.KnownAt) {
			return nil, nil, errTimeline
		}
		export := stream.Export{Source: source.ID, Data: raw}
		if source.EndedAt.After(in.At) {
			late = append(late, export)
		} else {
			initial = append(initial, export)
		}
	}
	return initial, late, nil
}

func replayTrack(ctx context.Context, path, scenario string) (windows []TimelineWindow, digest string, err error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	raw, err := Scenario(scenario)
	if err != nil {
		return nil, "", err
	}
	in, err := decode(raw)
	if err != nil || in.RootTaskID != "T-17" {
		return nil, "", errTimeline
	}
	initial, late, err := timelineExports(in)
	if err != nil {
		return nil, "", err
	}
	store, err := stream.Open(path, in.Policy, in.Scope, false)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = closeErr
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if _, err := store.AppendBatch(initial, in.At); err != nil {
		return nil, "", err
	}
	for _, step := range timelineSteps(in, scenario == "late-revocation") {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		if step.marker != nil {
			if _, err := store.Mark(*step.marker); err != nil {
				return nil, "", err
			}
		}
		if step.stage == "revoked" {
			if _, err := store.AppendBatch(late, step.known); err != nil {
				return nil, "", err
			}
		}
		snap, err := store.Query(ctx, in.RootTaskID, step.at, step.known, true)
		if err != nil {
			return nil, "", err
		}
		windows = append(windows, projectWindow(step.stage, snap))
		if step.stage == "original" {
			data, err := json.Marshal(snap.Report)
			if err != nil {
				return nil, "", err
			}
			digest, err = evidence.HashJSON(data)
			if err != nil {
				return nil, "", err
			}
		}
	}
	return windows, digest, nil
}

func projectWindow(stage string, snap stream.Snapshot) TimelineWindow {
	r := snap.Report
	w := TimelineWindow{
		Stage: stage, At: r.At, KnownAt: r.KnownAt, Generation: snap.Generation,
		Decision: snap.Decision, Reasons: append([]string{}, r.ReasonCodes...), Gaps: []string{},
		Calls: r.ObservedCallCount, Transactions: r.TransactionCount, Unresolved: len(r.UnresolvedEffects),
		GrossMinor: r.GrossMinor, NetMinor: r.NetMinor, ExcessMinor: r.ExcessMinor, Currency: r.Currency, FullReplay: snap.ComparedFullReplay,
	}
	for _, gap := range snap.Gaps {
		w.Gaps = append(w.Gaps, gap.SourceID)
	}
	for range r.EvidenceCitations {
		w.Citations++
	}
	return w
}
