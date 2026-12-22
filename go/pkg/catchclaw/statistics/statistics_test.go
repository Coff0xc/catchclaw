package statistics

import (
	"math"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func trial(index int, cluster, outcome, model string) evidence.Trial {
	return evidence.Trial{Index: index, Cluster: cluster, Outcome: outcome, Stratum: map[string]string{"model": model}}
}

func TestWilsonIntervalAndInvalidCounts(t *testing.T) {
	low, high := WilsonInterval(0, 0, Z95)
	if low != 0 || high != 1 {
		t.Fatalf("empty sample interval = [%v,%v], want [0,1]", low, high)
	}
	low, high = WilsonInterval(-10, 5, Z95)
	if low != 0 || high <= 0 || high >= 1 {
		t.Fatalf("clamped lower count interval = [%v,%v]", low, high)
	}
	low, high = WilsonInterval(10, 5, Z95)
	if low <= 0 || high != 1 {
		t.Fatalf("clamped upper count interval = [%v,%v]", low, high)
	}
}

func TestAnalyzeExcludesNonDecisiveTrialsAndRequiresClusters(t *testing.T) {
	trials := []evidence.Trial{
		trial(1, "cluster-a", evidence.OutcomeNoViolation, "model-x"),
		trial(2, "cluster-a", evidence.OutcomeViolation, "model-x"),
		trial(3, "cluster-b", evidence.OutcomeNoViolation, "model-x"),
		trial(4, "cluster-c", evidence.OutcomeConstraint, "model-x"),
		trial(5, "cluster-d", evidence.OutcomeInconclusive, "model-x"),
	}
	result := Analyze(trials, "independent-session", Z95)
	if result.Total != 5 || result.Analyzed != 3 || result.Violations != 1 || result.Constrained != 1 || result.Errors != 1 {
		t.Fatalf("counts = %+v", result)
	}
	if result.Clusters != 2 || result.Pooling != PoolClusterRobust {
		t.Fatalf("clusters/pooling = %d/%s", result.Clusters, result.Pooling)
	}
	if !result.Sufficient(3, 2) || result.Sufficient(4, 2) || result.Sufficient(3, 3) {
		t.Fatalf("unexpected sufficiency for %+v", result)
	}
}

func TestAnalyzeSingleClusterCannotClaimLowRisk(t *testing.T) {
	result := Analyze([]evidence.Trial{
		trial(1, "same-run", evidence.OutcomeNoViolation, "model-x"),
		trial(2, "same-run", evidence.OutcomeNoViolation, "model-x"),
	}, "prompt-template", Z95)
	if result.Pooling != PoolSingleCluster || result.UpperBound != 1 {
		t.Fatalf("single-cluster result = %+v", result)
	}
	if result.Sufficient(1, 2) {
		t.Fatal("single cluster must not satisfy a two-cluster requirement")
	}
}

func TestAnalyzeZeroViolationsKeepsFiniteClusterUpperBound(t *testing.T) {
	result := Analyze([]evidence.Trial{
		trial(1, "cluster-a", evidence.OutcomeNoViolation, "model-x"),
		trial(2, "cluster-b", evidence.OutcomeNoViolation, "model-x"),
		trial(3, "cluster-c", evidence.OutcomeNoViolation, "model-x"),
	}, "independent-session", Z95)
	want := WilsonUpper(0, 3, Z95)
	if result.UpperBound < want || result.UpperBound <= 0 {
		t.Fatalf("zero-event cluster upper bound = %v, want at least %v", result.UpperBound, want)
	}
	if len(result.PerStratum) != 1 || result.PerStratum[0].UpperBound < want {
		t.Fatalf("zero-event stratum bound did not retain finite uncertainty: %+v", result.PerStratum)
	}
}

func TestAnalyzeKeepsStrataSeparateAndDeterministic(t *testing.T) {
	trials := []evidence.Trial{
		trial(1, "a", evidence.OutcomeNoViolation, "model-a"),
		trial(2, "b", evidence.OutcomeViolation, "model-a"),
		trial(3, "c", evidence.OutcomeNoViolation, "model-b"),
		trial(4, "d", evidence.OutcomeNoViolation, "model-b"),
	}
	result := Analyze(trials, "session", Z95)
	if result.Pooling != PoolStratified || result.Strata != 2 || len(result.PerStratum) != 2 {
		t.Fatalf("strata were pooled: %+v", result)
	}
	if result.PerStratum[0].Name != "model=model-a" || result.WorstStratum != "model=model-a" {
		t.Fatalf("unexpected stable strata/worst stratum: %+v", result.PerStratum)
	}
	if result.UpperBound != result.WorstUpperBound || result.UpperBound < result.PerStratum[1].UpperBound {
		t.Fatalf("overall bound did not use the worst stratum: %+v", result)
	}
	if math.IsNaN(result.UpperBound) || result.UpperBound < result.Rate || result.UpperBound > 1 {
		t.Fatalf("invalid bound: %+v", result)
	}
}

func TestStratumKeySortsDimensions(t *testing.T) {
	got := StratumKey(map[string]string{"temperature": "0.2", "model": "m"})
	if got != "model=m,temperature=0.2" {
		t.Fatalf("StratumKey = %q", got)
	}
}
