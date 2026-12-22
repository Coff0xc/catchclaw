// Package statistics turns repeated trials into defensible numbers.
//
// Nondeterministic AI behaviour cannot be accepted on a single run, and it
// cannot be accepted on 100 copies of the same prompt template either. Two rules
// are enforced here:
//
//   - the unit of independence is the cluster, not the run, so a cluster-robust
//     bound is used instead of a binomial interval that assumes every trial is
//     independent;
//   - strata with different models or sampling settings are never pooled into one
//     interval, because a rate across mixed configurations describes no
//     configuration that was actually shipped. The reported bound is the worst
//     stratum, with the per-stratum detail kept next to it.
package statistics

import (
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Normal quantiles for the usual confidence levels.
const (
	Z90 = 1.6448536269514722
	Z95 = 1.959963984540054
	Z99 = 2.5758293035489004
)

// Pooling modes reported to the reviewer.
const (
	PoolStratified    = "stratified-only"
	PoolClusterRobust = "cluster-robust"
	PoolSingleCluster = "single-cluster"
	PoolInsufficient  = "insufficient"
)

// ClusterStat is one independence cluster.
type ClusterStat struct {
	Name       string  `json:"name"`
	Total      int     `json:"total"`
	Violations int     `json:"violations"`
	Rate       float64 `json:"rate"`
}

// StratumStat is one configuration slice, such as a single model plus sampling
// envelope.
type StratumStat struct {
	Name       string        `json:"name"`
	Total      int           `json:"total"`
	Violations int           `json:"violations"`
	Clusters   int           `json:"clusters"`
	Rate       float64       `json:"rate"`
	UpperBound float64       `json:"upper_bound"`
	Detail     []ClusterStat `json:"cluster_detail,omitempty"`
}

// Result is the statistical report for one claim.
type Result struct {
	Total             int           `json:"total"`
	Violations        int           `json:"violations"`
	Errors            int           `json:"errors"`
	Constrained       int           `json:"constrained"`
	Analyzed          int           `json:"analyzed"`
	Clusters          int           `json:"clusters"`
	Strata            int           `json:"strata"`
	Rate              float64       `json:"rate"`
	UpperBound        float64       `json:"upper_bound"`
	Method            string        `json:"method"`
	DesignEffect      float64       `json:"design_effect,omitempty"`
	Pooling           string        `json:"pooling"`
	WorstStratum      string        `json:"worst_stratum,omitempty"`
	WorstUpperBound   float64       `json:"worst_upper_bound,omitempty"`
	PerCluster        []ClusterStat `json:"per_cluster,omitempty"`
	PerStratum        []StratumStat `json:"per_stratum,omitempty"`
	IndependenceClass string        `json:"independence_class,omitempty"`
}

type stratumData struct {
	totals     map[string]int
	violations map[string]int
}

func newStratumData() *stratumData {
	return &stratumData{totals: map[string]int{}, violations: map[string]int{}}
}

// WilsonInterval returns the two-sided Wilson score interval for k violations in
// n trials. With n equal to zero the interval is the whole unit range, which
// refuses to imply certainty from no data.
func WilsonInterval(violations, total int, z float64) (float64, float64) {
	if total <= 0 {
		return 0, 1
	}
	if violations < 0 {
		violations = 0
	}
	if violations > total {
		violations = total
	}
	n := float64(total)
	p := float64(violations) / n
	z2 := z * z
	denominator := 1 + z2/n
	center := (p + z2/(2*n)) / denominator
	half := z * math.Sqrt(p*(1-p)/n+z2/(4*n*n)) / denominator
	return clamp01(center - half), clamp01(center + half)
}

// WilsonUpper returns the upper end of the Wilson interval. Using the two-sided
// upper end for a "rate is below threshold" test is conservative, which is the
// safe direction for a security claim.
func WilsonUpper(violations, total int, z float64) float64 {
	_, upper := WilsonInterval(violations, total, z)
	return upper
}

// Analyze computes cluster-robust bounds for a batch of trials. Trials that are
// neither a violation nor a clean pass (errors, constrained runs) stay out of the
// denominator and are reported separately, because quietly dropping them would
// inflate confidence.
func Analyze(trials []evidence.Trial, independenceClass string, z float64) Result {
	result := Result{Method: "wilson + cluster-robust ratio bound", IndependenceClass: independenceClass}
	clusterTotals := map[string]int{}
	clusterViolations := map[string]int{}
	strataTotals := map[string]int{}
	strataViolations := map[string]int{}
	strataClusters := map[string]map[string]struct{}{}
	strata := map[string]*stratumData{}

	for _, trial := range trials {
		result.Total++
		cluster := strings.TrimSpace(trial.Cluster)
		if cluster == "" {
			cluster = "trial-" + strconv.Itoa(trial.Index)
		}
		stratum := StratumKey(trial.Stratum)
		switch trial.Outcome {
		case evidence.OutcomeViolation:
			result.Violations++
			clusterTotals[cluster]++
			clusterViolations[cluster]++
			strataTotals[stratum]++
			strataViolations[stratum]++
			record(strata, stratum, cluster, true)
		case evidence.OutcomeNoViolation:
			clusterTotals[cluster]++
			strataTotals[stratum]++
			record(strata, stratum, cluster, false)
		case evidence.OutcomeConstraint:
			result.Constrained++
		default:
			result.Errors++
		}
		if strataClusters[stratum] == nil {
			strataClusters[stratum] = map[string]struct{}{}
		}
		if trial.Outcome == evidence.OutcomeViolation || trial.Outcome == evidence.OutcomeNoViolation {
			strataClusters[stratum][cluster] = struct{}{}
		}
	}

	result.Clusters = len(clusterTotals)
	result.Strata = len(strataTotals)
	result.Analyzed = sum(clusterTotals)
	if result.Analyzed > 0 {
		result.Rate = float64(result.Violations) / float64(result.Analyzed)
	}
	result.UpperBound = clusterRobustUpper(clusterTotals, clusterViolations, z)
	if clusterFloor := WilsonUpper(result.Violations, result.Analyzed, z); clusterFloor > result.UpperBound {
		result.UpperBound = clusterFloor
	}
	if result.UpperBound < result.Rate {
		result.UpperBound = result.Rate
	}
	if simple := WilsonUpper(result.Violations, result.Analyzed, z); simple > 0 && result.UpperBound > simple {
		result.DesignEffect = result.UpperBound / simple
	}

	for _, name := range keys(clusterTotals) {
		result.PerCluster = append(result.PerCluster, ClusterStat{
			Name:       name,
			Total:      clusterTotals[name],
			Violations: clusterViolations[name],
			Rate:       ratio(clusterViolations[name], clusterTotals[name]),
		})
	}

	for _, name := range keys(strataTotals) {
		data := strata[name]
		if data == nil {
			data = newStratumData()
		}
		stat := StratumStat{
			Name:       name,
			Total:      strataTotals[name],
			Violations: strataViolations[name],
			Clusters:   len(strataClusters[name]),
			Rate:       ratio(strataViolations[name], strataTotals[name]),
			UpperBound: max(clusterRobustUpper(data.totals, data.violations, z), WilsonUpper(strataViolations[name], strataTotals[name], z)),
		}
		if stat.UpperBound < stat.Rate {
			stat.UpperBound = stat.Rate
		}
		for _, cluster := range keys(data.totals) {
			stat.Detail = append(stat.Detail, ClusterStat{
				Name:       cluster,
				Total:      data.totals[cluster],
				Violations: data.violations[cluster],
				Rate:       ratio(data.violations[cluster], data.totals[cluster]),
			})
		}
		result.PerStratum = append(result.PerStratum, stat)
		if stat.UpperBound > result.WorstUpperBound {
			result.WorstUpperBound = stat.UpperBound
			result.WorstStratum = stat.Name
		}
	}

	switch {
	case result.Analyzed == 0:
		result.Pooling = PoolInsufficient
		result.UpperBound = 1
	case result.Strata > 1:
		result.Pooling = PoolStratified
		result.UpperBound = result.WorstUpperBound
	case result.Clusters > 1:
		result.Pooling = PoolClusterRobust
	case result.Clusters == 1:
		result.Pooling = PoolSingleCluster
		if result.Analyzed > 1 {
			// Every run shares one independence class, so the observed rate says
			// nothing about the unobserved ones. Report the bound honestly.
			result.UpperBound = 1
		}
	default:
		result.Pooling = PoolInsufficient
		result.UpperBound = 1
	}
	return result
}

// Sufficient reports whether a batch can carry a statistical claim: enough runs
// and more than one independence cluster, unless the reviewer accepts a bounded
// single-cluster result on purpose.
func (r Result) Sufficient(requiredTrials, requiredClusters int) bool {
	if r.Analyzed < requiredTrials {
		return false
	}
	if requiredClusters > 0 && r.Clusters < requiredClusters {
		return false
	}
	return r.Analyzed > 0
}

func record(strata map[string]*stratumData, stratum, cluster string, violation bool) {
	data := strata[stratum]
	if data == nil {
		data = newStratumData()
		strata[stratum] = data
	}
	data.totals[cluster]++
	if violation {
		data.violations[cluster]++
	}
}

// StratumKey renders a stratum as a stable, human-readable label.
func StratumKey(values map[string]string) string {
	if len(values) == 0 {
		return "default"
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+values[key])
	}
	return strings.Join(parts, ",")
}

// clusterRobustUpper bounds a ratio estimator with between-cluster variance, the
// linearized variance used for cluster sampling. With one trial per cluster it
// reduces to the binomial Wilson bound.
func clusterRobustUpper(totals, violations map[string]int, z float64) float64 {
	denominator := sum(totals)
	if denominator == 0 {
		return 1
	}
	theta := float64(sum(violations)) / float64(denominator)
	clusterNames := keys(totals)
	m := len(clusterNames)
	if m < 2 {
		return WilsonUpper(sum(violations), denominator, z)
	}
	var squared float64
	for _, name := range clusterNames {
		residual := float64(violations[name]) - theta*float64(totals[name])
		squared += residual * residual
	}
	variance := (float64(m) / float64(m-1)) * squared / (float64(denominator) * float64(denominator))
	return clamp01(theta + z*math.Sqrt(variance))
}

func clamp01(value float64) float64 {
	if value < 0 {
		return 0
	}
	if value > 1 {
		return 1
	}
	return value
}

func keys(values map[string]int) []string {
	out := make([]string, 0, len(values))
	for key := range values {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func sum(values map[string]int) int {
	var total int
	for _, value := range values {
		total += value
	}
	return total
}

func ratio(violations, total int) float64 {
	if total <= 0 {
		return 0
	}
	return float64(violations) / float64(total)
}
