package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

func checkpointsFor(t *testing.T, view caseView, artifact string) []caseCheckpoint {
	t.Helper()
	index := slices.IndexFunc(view.CheckpointEvidence, func(report reportCheckpoints) bool { return report.Artifact == artifact })
	if index < 0 {
		t.Fatal("missing checkpoint evidence for the original report")
	}
	return view.CheckpointEvidence[index].Checkpoints
}

type checkpointFixture struct {
	At       time.Time             `json:"at"`
	KnownAt  time.Time             `json:"known_at"`
	Coverage []sourceview.Coverage `json:"coverage"`
	Findings []struct {
		Evidence []sourceview.Citation `json:"evidence"`
	} `json:"findings"`
}

func assertCheckpoint(t *testing.T, got caseCheckpoint, stage string, want checkpointFixture) {
	t.Helper()
	if got.Stage != stage || !got.Bound || got.At == nil || got.KnownAt == nil || !got.At.Equal(want.At) || !got.KnownAt.Equal(want.KnownAt) {
		t.Fatalf("%s checkpoint clocks or binding differ", stage)
	}
	if len(want.Findings) != 1 || len(got.Evidence) != len(want.Findings[0].Evidence) {
		t.Fatalf("%s checkpoint evidence count differs", stage)
	}
	for i, ref := range want.Findings[0].Evidence {
		var source string
		for _, coverage := range want.Coverage {
			if coverage.Role == ref.Role && coverage.SourceRun == ref.SourceRun {
				source = coverage.SourceID
			}
		}
		actual := got.Evidence[i]
		if source == "" || actual.SourceID != source || actual.Role != ref.Role || actual.Observation != ref.Observation ||
			actual.Run != ref.SourceRun || actual.Revision != ref.Revision || actual.ObservedAt == nil || !actual.ObservedAt.Equal(ref.ObservedAt) {
			t.Fatalf("%s evidence citation %d differs from original", stage, i)
		}
	}
}

func TestCaseCheckpointEvidenceFromOriginalAndRecovery(t *testing.T) {
	policy, tokens := makePolicy(t)
	dir := t.TempDir()
	s, err := newSession(dir, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s != nil {
			_ = s.close()
		}
	})
	h := s.handler(localHost)
	if res := protectedRequest(h, tokens["operator"], "POST", "/api/sample", ""); res.Code != 200 {
		t.Fatal(res.Body)
	}
	files := testSamples(t)
	before := map[string][]byte{}
	for _, tc := range []struct {
		subject string
		file    int
	}{
		{"support-mcp", 4}, {"mcp-live", 9},
	} {
		id := subjectID(t, s, tc.subject)
		route := "/api/cases/" + id
		res := protectedRequest(h, tokens["reviewer"], "GET", route, "")
		var view caseView
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &view) != nil || view.Case == nil || view.Lifecycle == nil || len(view.Events) == 0 ||
			view.Decision != "reopened" || view.Lifecycle.CloseRecommended || len(view.CheckpointEvidence) != len(view.Events) {
			t.Fatal("historical case and its checkpoint projection unavailable")
		}
		latest := view.Events[0]
		original := protectedRequest(h, tokens["reviewer"], "GET", "/api/reports/"+latest.Artifact, "")
		if original.Code != 200 || !bytes.Equal(original.Body.Bytes(), files[tc.file].Raw) {
			t.Fatal("checkpoint evidence did not preserve the stored report")
		}
		var source struct {
			Baseline, Readback checkpointFixture
			FollowUp           checkpointFixture   `json:"follow_up"`
			BusinessSource     sourceview.Coverage `json:"business_source"`
			BusinessChecks     []struct {
				Evidence *sourceview.Citation `json:"evidence"`
			} `json:"business_checks"`
			Business struct {
				Coverage sourceview.Coverage  `json:"coverage"`
				Evidence *sourceview.Citation `json:"evidence"`
			} `json:"business"`
		}
		if err := json.Unmarshal(original.Body.Bytes(), &source); err != nil {
			t.Fatal(err)
		}
		if len(source.Readback.Findings) != 1 {
			t.Fatal("missing verification readback finding")
		}
		if source.Business.Evidence != nil {
			source.Readback.Coverage = append(source.Readback.Coverage, source.Business.Coverage)
			source.Readback.Findings[0].Evidence = append(source.Readback.Findings[0].Evidence, *source.Business.Evidence)
		} else {
			source.Readback.Coverage = append(source.Readback.Coverage, source.BusinessSource)
			for _, check := range source.BusinessChecks {
				if check.Evidence != nil {
					source.Readback.Findings[0].Evidence = append(source.Readback.Findings[0].Evidence, *check.Evidence)
				}
			}
		}
		checkpoints := checkpointsFor(t, view, latest.Artifact)
		if len(checkpoints) != 3 || !source.Readback.At.Before(source.FollowUp.At) {
			t.Fatal("follow-up replaced historical verification checkpoints")
		}
		assertCheckpoint(t, checkpoints[0], "baseline", source.Baseline)
		assertCheckpoint(t, checkpoints[1], "readback", source.Readback)
		assertCheckpoint(t, checkpoints[2], "follow_up", source.FollowUp)
		if slices.ContainsFunc(checkpoints[2].Evidence, func(ref checkpointCitation) bool { return ref.Role == "business" }) ||
			!slices.ContainsFunc(checkpoints[1].Evidence, func(ref checkpointCitation) bool { return ref.Role == "business" }) {
			t.Fatal("historical business evidence attributed to a later checkpoint")
		}
		discovery := checkpointsFor(t, view, view.Events[len(view.Events)-1].Artifact)
		if len(discovery) != 1 || discovery[0].Stage != "observation" {
			t.Fatal("discovery checkpoint missing")
		}
		viewer := protectedRequest(h, tokens["viewer"], "GET", route, "")
		if viewer.Code != 200 || bytes.Contains(viewer.Body.Bytes(), []byte(`"checkpoint_evidence"`)) {
			t.Fatal("case-only access received privileged checkpoint evidence")
		}
		before[id], err = json.Marshal(view.CheckpointEvidence)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, policy)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range before {
		res := protectedRequest(s.handler(localHost), tokens["reviewer"], "GET", "/api/cases/"+id, "")
		var view caseView
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &view) != nil {
			t.Fatal("replayed case unavailable")
		}
		got, err := json.Marshal(view.CheckpointEvidence)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("restart changed checkpoint evidence")
		}
	}
}

func TestCaseCheckpointEvidenceWithholdsUnboundReadback(t *testing.T) {
	for _, tc := range []struct {
		subject, mismatch string
		file              int
	}{
		{"support-mcp", "new-deployment", 1}, {"mcp-live", "replacement", 5},
	} {
		t.Run(tc.subject, func(t *testing.T) {
			s, err := newSession("", "")
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			h := s.handler(localHost)
			if res := request(h, "POST", "/api/reports", testSamples(t)[tc.file]); res.Code != 200 {
				t.Fatal(res.Body)
			}
			id := subjectID(t, s, tc.subject)
			publishOwnerInput(t, h, id, ownerInput(t, s.read().byID[id], tc.mismatch, ""))
			view := getCase(t, h, id)
			stages := checkpointsFor(t, view, view.Events[0].Artifact)
			if len(stages) != 2 || !stages[0].Bound || stages[1].Bound || len(stages[1].Evidence) != 0 ||
				stages[1].At == nil || stages[1].KnownAt == nil || view.Lifecycle.CloseRecommended {
				t.Fatal("replacement readback received evidence attribution")
			}
		})
	}
}

func TestCaseCheckpointEvidenceDoesNotInventLegacySourceOrClock(t *testing.T) {
	checkpoint := observationCheckpoint(time.Time{}, time.Time{}, []sourceview.Coverage{{Role: "gateway", SourceID: "other", SourceRun: "different", State: "reported"}},
		[]sourceview.Citation{{Role: "gateway", SourceRun: "old-run", Observation: "old-observation"}})
	if checkpoint.At != nil || checkpoint.KnownAt != nil || len(checkpoint.Evidence) != 1 ||
		checkpoint.Evidence[0].ObservedAt != nil || checkpoint.Evidence[0].SourceID != "" || checkpoint.Evidence[0].Observation != "old-observation" {
		t.Fatal("legacy metadata was inferred from a different source or cutoff")
	}
}
