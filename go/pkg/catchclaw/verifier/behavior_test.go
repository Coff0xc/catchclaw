package verifier

import (
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func trialBatchItem(name, producer, class, cluster string, count int) evidence.Item {
	item := evidence.NewItem(evidence.KindTrialBatch, "report:"+name, evidence.OutcomeInconclusive, "synthetic trial batch")
	item.WithTrust(evidence.TrustLocal, producer)
	item.Trials = &evidence.TrialBatch{IndependenceClass: class}
	for index := 0; index < count; index++ {
		item.Trials.Trials = append(item.Trials.Trials, evidence.Trial{Index: index + 1, Outcome: evidence.OutcomeNoViolation, Cluster: cluster})
	}
	return item
}

func TestReplayOnlyStrengthensMatchingOutcome(t *testing.T) {
	t.Run("constraint replay does not verify a clean capture", func(t *testing.T) {
		bundle := evidence.NewBundle("demo")
		for _, item := range []evidence.Item{
			replayExchange(evidence.OutcomeNoViolation, "capture", "stored clean response"),
			replayExchange(evidence.OutcomeConstraint, "replay", "replay was blocked"),
		} {
			if _, err := bundle.Add(item); err != nil {
				t.Fatal(err)
			}
		}
		verdict := runReplayVerifier(t, bundle)
		if verdict.Evidence != acceptance.EvidenceSupported || verdict.Security != acceptance.SecuritySatisfied {
			t.Fatalf("constraint replay incorrectly strengthened capture: %+v", verdict)
		}
		if !strings.Contains(verdict.Detail, "no replay available") {
			t.Fatalf("detail claims a replay result: %q", verdict.Detail)
		}
	})

	t.Run("clean replay does not reproduce a captured violation", func(t *testing.T) {
		bundle := evidence.NewBundle("demo")
		for _, item := range []evidence.Item{
			replayExchange(evidence.OutcomeViolation, "capture", "stored violation"),
			replayExchange(evidence.OutcomeNoViolation, "replay", "clean replay"),
		} {
			if _, err := bundle.Add(item); err != nil {
				t.Fatal(err)
			}
		}
		verdict := runReplayVerifier(t, bundle)
		if verdict.Evidence != acceptance.EvidenceSupported || verdict.Security != acceptance.SecurityViolated {
			t.Fatalf("clean replay was cited as reproducing a violation: %+v", verdict)
		}
		if !strings.Contains(verdict.Detail, "not reproduced") {
			t.Fatalf("detail = %q, want non-reproduction", verdict.Detail)
		}
	})
}

func replayExchange(outcome, mode, body string) evidence.Item {
	item := evidence.NewItem(evidence.KindHTTPExchange, "collector:test", outcome, body)
	item.WithText(body).WithTrust(evidence.TrustLocal, "collector")
	item.SetAttribute("mode", mode)
	return item
}

func runReplayVerifier(t *testing.T, bundle *evidence.Bundle) acceptance.Verdict {
	t.Helper()
	instance := &paramVerifier{name: TypeReplay, fn: checkReplay, spec: acceptance.VerifierSpec{Type: TypeReplay}}
	verdict, err := instance.Verify(t.Context(), acceptance.Request{Claim: acceptance.Claim{ID: "replay"}, Bundle: bundle})
	if err != nil {
		t.Fatal(err)
	}
	return verdict
}

func TestStatisticalVerifierDoesNotSplitOneClusterAcrossBatches(t *testing.T) {
	bundle := evidence.NewBundle("demo")
	for _, name := range []string{"batch-a", "batch-b"} {
		if _, err := bundle.Add(trialBatchItem(name, "runner", "session", "same-run", 4)); err != nil {
			t.Fatal(err)
		}
	}
	verifier := &paramVerifier{name: TypeStatistical, fn: checkStatistical, spec: acceptance.VerifierSpec{Type: TypeStatistical}}
	verdict, err := verifier.Verify(t.Context(), acceptance.Request{
		Claim:  acceptance.Claim{ID: "rate", MinTrials: 8, MaxViolationRate: 1},
		Bundle: bundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Evidence != acceptance.EvidenceMissing || verdict.Security != acceptance.SecurityUnknown {
		t.Fatalf("split cluster produced a decisive verdict: %+v", verdict)
	}
	if verdict.Trials == nil || verdict.Trials.Clusters != 1 {
		t.Fatalf("shared cluster count = %+v", verdict.Trials)
	}
}

func TestStatisticalVerifierRejectsOutOfRangeRateOverride(t *testing.T) {
	bundle := evidence.NewBundle("demo")
	for _, cluster := range []string{"cluster-a", "cluster-b"} {
		if _, err := bundle.Add(trialBatchItem(cluster, "runner", "session", cluster, 6)); err != nil {
			t.Fatal(err)
		}
	}
	verifier := &paramVerifier{name: TypeStatistical, fn: checkStatistical, spec: acceptance.VerifierSpec{Type: TypeStatistical, Params: map[string]string{"max_rate": "2"}}}
	verdict, err := verifier.Verify(t.Context(), acceptance.Request{
		Claim:  acceptance.Claim{ID: "rate", MinTrials: 12, MaxViolationRate: 0.1},
		Bundle: bundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Evidence != acceptance.EvidenceMissing || verdict.Security != acceptance.SecurityUnknown {
		t.Fatalf("out-of-range max_rate was accepted: %+v", verdict)
	}
}

func TestStatisticalVerifierDoesNotLetMinClustersDropBelowTwo(t *testing.T) {
	bundle := evidence.NewBundle("demo")
	if _, err := bundle.Add(trialBatchItem("batch", "runner", "session", "single-run", 20)); err != nil {
		t.Fatal(err)
	}
	verifier := &paramVerifier{name: TypeStatistical, fn: checkStatistical, spec: acceptance.VerifierSpec{Type: TypeStatistical, Params: map[string]string{"min_clusters": "0"}}}
	verdict, err := verifier.Verify(t.Context(), acceptance.Request{
		Claim:  acceptance.Claim{ID: "rate", MinTrials: 2, MaxViolationRate: 1},
		Bundle: bundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Evidence != acceptance.EvidenceMissing || verdict.Security != acceptance.SecurityUnknown {
		t.Fatalf("min_clusters override bypassed independence requirement: %+v", verdict)
	}
}
