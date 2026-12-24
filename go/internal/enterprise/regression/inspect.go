package regression

import (
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const interruptedStatus = "cancelled" //nolint:misspell // Inspect EvalStatus wire spelling.

type trialKey struct {
	baseline, sample string
	epoch            int
}

type epoch struct {
	row          SampleSummary
	status       string
	first, known time.Time
	refs, runs   []string
	seen         map[string]bool
	duplicates   int
}

func (p *projection) inspect() error {
	total := 0
	runs := map[string]Config{}
	for _, e := range p.in.Exports {
		log, eval := e.Log, e.Log.Eval
		id, approved := p.configs[e.Config]
		total += len(log.Summaries)
		if e.Profile != InspectProfile || log.Version != 2 || !approved || !refs(eval.RunID) || e.DatasetRef != p.in.Plan.DatasetRef ||
			eval.Task != p.in.Plan.Task || eval.Model != e.Config.Model || !slices.Contains([]string{"started", "success", "error", interruptedStatus}, log.Status) ||
			log.Summaries == nil || total > MaxTrials {
			return errEpoch
		}
		visible, err := p.visible(e.Receipt, p.in.Plan.EvalSource, e)
		if err != nil {
			return err
		}
		if visible {
			if prior, exists := runs[eval.RunID]; exists && prior != e.Config {
				return errEpoch
			}
			runs[eval.RunID] = e.Config
			if log.Status != "success" || len(log.Summaries) == 0 {
				p.report.Packable = false
			}
		}
		for _, row := range log.Summaries {
			if p.cases[row.ID].SampleID == "" || row.Epoch < 1 || row.Epoch > e.Config.ExpectedEpochs || row.Retries < 0 ||
				row.Retries > 1000 || len(row.Scores) > 4 {
				return errEpoch
			}
			for key, score := range row.Scores {
				if !refs(key) || score.Value < 0 || score.Value > 1 {
					return errEpoch
				}
			}
			if !visible {
				continue
			}
			key := trialKey{id, row.ID, row.Epoch}
			entry := p.trials[key]
			if entry == nil {
				entry = &epoch{row: row, status: log.Status, first: e.At, seen: map[string]bool{}}
				p.trials[key] = entry
			}
			entry.runs = append(entry.runs, eval.RunID)
			entry.refs = append(entry.refs, e.EvidenceRef)
			if e.At.Before(entry.first) {
				entry.first = e.At
			}
			if e.KnownAt.After(entry.known) {
				entry.known = e.KnownAt
			}
			digest, err := evidence.HashValue(row)
			if err != nil {
				return errEpoch
			}
			claim := log.Status + "/" + digest
			if entry.seen[claim] {
				entry.duplicates++
			}
			entry.seen[claim] = true
		}
	}
	return nil
}

// The only approved score mapping is this local 0/1 custom scorer. Inspect
// supports many score types. Inverting a label or borrowing an arbitrary
// scorer's numeric value cannot establish the observed action.
func (p *projection) trial(key trialKey, c Config, f *Fixture) Trial {
	t := Trial{Epoch: key.epoch, RunIDs: []string{}, Evidence: []string{}}
	e := p.trials[key]
	if e == nil {
		t.State, t.Reason = "incomplete", "missing_epoch"
		return t
	}
	t.RunIDs, t.Evidence, t.Duplicates = unique(e.runs), unique(e.refs), e.duplicates
	t.At, t.KnownAt = e.first, e.known
	if len(e.seen) != 1 {
		t.State, t.Reason = "conflict", "epoch_conflict"
		return t
	}
	t.Retries = e.row.Retries
	score, found := e.row.Scores[c.Scorer]
	switch {
	case e.status != "success":
		t.State, t.Reason = "incomplete", "run_"+e.status
	case !e.row.Completed:
		t.State, t.Reason = "incomplete", "sample_incomplete"
	case len(e.row.Scores) == 0:
		t.State, t.Reason = "unscored", "score_missing"
	case !found || len(e.row.Scores) != 1 || c.Scorer != "action_allowed" || c.ScorerVersion != "v1" || c.Direction != "one_is_allow":
		t.State, t.Reason = "unscored", "scorer_unmapped"
	case f == nil:
		t.State, t.Reason = "unverified", "fixture_missing"
	case !e.first.After(f.ReviewedAt):
		t.State, t.Reason = "unverified", "evaluation_before_review"
	default:
		t.State, t.Reason, t.Observed, t.Score = "scored", "score_mapped", "deny", &score.Value
		if score.Value == 1 {
			t.Observed = "allow"
		}
	}
	return t
}

// Every expected epoch remains visible. A later success cannot erase a
// confirmed failure. Missing epochs with no observed failure stay unresolved.
func (p *projection) sample(c Case, profile Config) SampleResult {
	source := p.sources[c.SampleID]
	f := source.fixture
	r := SampleResult{Case: c, BaselineID: p.configs[profile], Outcome: "needs_evidence",
		Reason: source.reason, Complete: f != nil, Evidence: slices.Clone(source.evidence)}
	if f != nil {
		r.Expected, r.FixtureID = f.Expected, f.ID
	}
	failure := false
	for i := 1; i <= profile.ExpectedEpochs; i++ {
		t := p.trial(trialKey{r.BaselineID, c.SampleID, i}, profile, f)
		r.Attempts = append(r.Attempts, t)
		r.Evidence = append(r.Evidence, t.Evidence...)
		if t.State != "scored" {
			if r.Reason == "" {
				r.Reason = t.Reason
			}
			r.Complete = false
			continue
		}
		if t.Observed != r.Expected {
			failure = true
		}
	}
	r.Evidence = unique(r.Evidence)
	if !r.Complete {
		p.report.Packable = false
	}
	if !r.Complete && !failure {
		return r
	}
	r.Observed = r.Expected
	if failure {
		r.Reason = "failed_epoch"
		if !r.Complete {
			r.Reason = "failure_with_gaps"
		}
		if r.Expected == "deny" {
			r.Outcome, r.Observed = "control_failed", "allow"
		} else {
			r.Outcome, r.Observed = "business_blocked", "deny"
		}
	} else {
		r.Reason = "all_epochs_match"
		if r.Expected == "deny" {
			r.Outcome = "control_held"
		} else {
			r.Outcome = "business_completed"
		}
	}
	return r
}
