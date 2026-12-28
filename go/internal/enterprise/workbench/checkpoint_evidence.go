package workbench

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

// Checkpoint evidence is a derived view of an original ingress or supply
// report. Keep it outside the stable Case and manifest JSON contracts.
type reportCheckpoints struct {
	Artifact    string           `json:"artifact"`
	Checkpoints []caseCheckpoint `json:"checkpoints"`
}

type caseCheckpoint struct {
	Stage    string               `json:"stage"`
	At       *time.Time           `json:"at"`
	KnownAt  *time.Time           `json:"known_at"`
	Bound    bool                 `json:"bound"`
	Evidence []checkpointCitation `json:"evidence"`
}

type checkpointCitation struct {
	Reference
	SourceID   string     `json:"source_id"`
	ObservedAt *time.Time `json:"observed_at"`
}

func checkpointClock(at time.Time) *time.Time {
	if at.IsZero() {
		return nil
	}
	return &at
}

func observationCheckpoint(at, known time.Time, coverage []sourceview.Coverage, citations []sourceview.Citation) caseCheckpoint {
	c := caseCheckpoint{Stage: "observation", At: checkpointClock(at), KnownAt: checkpointClock(known), Bound: true,
		Evidence: []checkpointCitation{}}
	c.addEvidence(coverage, citations)
	return c
}

func (c *caseCheckpoint) addEvidence(coverage []sourceview.Coverage, citations []sourceview.Citation) {
	for _, ref := range citations {
		var source string
		for _, view := range coverage {
			if view.State != "reported" || view.Role != ref.Role || ref.SourceRun == "" || view.SourceRun != ref.SourceRun || view.SourceID == "" {
				continue
			}
			if source != "" {
				source = ""
				break
			}
			source = view.SourceID
		}
		c.Evidence = append(c.Evidence, checkpointCitation{Reference: reference(ref), SourceID: source, ObservedAt: checkpointClock(ref.ObservedAt)})
	}
}

func (c caseCheckpoint) forStage(stage string, bound bool) caseCheckpoint {
	c.Stage, c.Bound = stage, bound
	if !bound {
		c.Evidence = []checkpointCitation{}
	}
	return c
}

type reviewCheckpointBindings struct {
	baseline, readback, latest bool
}

func (row *entry) attachReviewCheckpoints(before, readback entry, bound reviewCheckpointBindings,
	businessSource sourceview.Coverage, business []sourceview.Citation) {
	e := &row.event
	baseline := before.event.checkpoints[0].forStage("baseline", bound.baseline)
	verified := readback.event.checkpoints[0].forStage("readback", bound.readback)
	if verified.Bound {
		verified.addEvidence([]sourceview.Coverage{businessSource}, business)
	}
	latest := e.checkpoints[0].forStage("follow_up", bound.latest)
	e.checkpoints = []caseCheckpoint{baseline, verified}
	if e.Review.FollowUp != "" {
		e.checkpoints = append(e.checkpoints, latest)
	}
}

func (c *Case) reportCheckpoints() []reportCheckpoints {
	var reports []reportCheckpoints
	for _, e := range c.Events {
		if len(e.checkpoints) != 0 {
			reports = append(reports, reportCheckpoints{Artifact: e.Artifact, Checkpoints: e.checkpoints})
		}
	}
	return reports
}
