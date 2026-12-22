package verifier

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/statistics"
)

// modeAttribute names how an exchange was obtained.
const modeAttribute = "mode"

// checkReplay distinguishes a re-executed request from a stored capture. This is
// the difference between "someone saw this once" and "I ran it and it did that",
// and it is the only path by which behavioral evidence reaches "verified".
func checkReplay(v acceptance.Verdict, s *scope) acceptance.Verdict {
	items := s.kinds(evidence.KindHTTPExchange, evidence.KindWSSession)
	if len(items) == 0 {
		return s.missing(v, "no request/response evidence for this behaviour", "exchange")
	}
	items = scoped(items, s)
	if len(items) == 0 {
		return s.missing(v, "exchanges exist for other components only", "exchange_component")
	}
	markers := splitList(s.param("marker", ""))

	var violation, clean, replayed, constraints []evidence.Item
	for _, item := range items {
		if isReplay(item) {
			replayed = append(replayed, item)
		}
		switch item.Outcome {
		case evidence.OutcomeViolation:
			violation = append(violation, item)
		case evidence.OutcomeNoViolation:
			clean = append(clean, item)
		case evidence.OutcomeConstraint:
			constraints = append(constraints, item)
		}
		if len(markers) > 0 && matchesMarker(item, markers) {
			violation = append(violation, item)
		}
	}

	if len(violation) > 0 {
		best := pickStrongest(violation, replayed)
		v.Evidence = s.levelFor(best...)
		v.Security = acceptance.SecurityViolated
		v.EvidenceIDs = s.ids(best...)
		if isReplay(best...) {
			v.Detail = "replayed request reproduces the violation"
		} else {
			v.Detail = "violation observed during collection but not reproduced by a replay"
			if v.Evidence == acceptance.EvidenceVerified {
				v.Evidence = acceptance.EvidenceSupported
			}
			v.Gaps = append(v.Gaps, "not_replayed")
		}
		if len(clean) > 0 {
			v.Conditions = append(v.Conditions, "some exchanges report no violation; check whether they cover the same code path")
		}
		return v
	}
	if len(clean) > 0 {
		best := pickStrongest(clean, replayed)
		v.Evidence = s.levelFor(best...)
		if !isReplay(best...) && v.Evidence == acceptance.EvidenceVerified {
			v.Evidence = acceptance.EvidenceSupported
		}
		v.Security = acceptance.SecuritySatisfied
		v.EvidenceIDs = s.ids(best...)
		if isReplay(best...) {
			v.Detail = "replayed request does not reproduce the violation"
		} else {
			v.Detail = "stored capture shows no violation; no replay available"
		}
		if len(constraints) > 0 {
			v.Conditions = append(v.Conditions, "a stronger test was prevented; see constraint evidence")
		}
		return v
	}
	if len(constraints) > 0 {
		return s.constrained(v, "collection was stopped by a safe-execution limit before the decisive request", "scope_limited")
	}
	return s.missing(v, "exchanges carry no determination for this claim", "exchange_verdict")
}

func isReplay(items ...evidence.Item) bool {
	for _, item := range items {
		mode := strings.ToLower(item.Attribute(modeAttribute, ""))
		if mode == "replay" || mode == "reproduced" || strings.EqualFold(item.Attribute("reproduced", ""), "true") {
			return true
		}
	}
	return false
}

// pickStrongest prefers re-executed exchanges that support the same outcome as
// the cited group. A replay with a different outcome cannot prove this verdict.
func pickStrongest(group, replayed []evidence.Item) []evidence.Item {
	groupIDs := make(map[string]struct{}, len(group))
	for _, item := range group {
		groupIDs[item.ID] = struct{}{}
	}
	matched := make([]evidence.Item, 0, len(replayed))
	for _, item := range replayed {
		if _, ok := groupIDs[item.ID]; ok {
			matched = append(matched, item)
		}
	}
	if len(matched) > 0 {
		return matched
	}
	return group
}

func matchesMarker(item evidence.Item, markers []string) bool {
	needles := strings.ToLower(item.Attribute("markers", "") + "|" + item.Observation)
	if item.Payload != nil {
		needles += "|" + strings.ToLower(item.Payload.Text)
	}
	for _, marker := range markers {
		if marker == "" {
			continue
		}
		if strings.Contains(needles, strings.ToLower(marker)) {
			return true
		}
	}
	return false
}

// checkOOB resolves out-of-band callbacks. A callback without token binding is
// reported but cannot verify exfiltration, because any unrelated request would
// look identical.
func checkOOB(v acceptance.Verdict, s *scope) acceptance.Verdict {
	items := s.kinds(evidence.KindCallback)
	if len(items) == 0 {
		return s.missing(v, "no out-of-band listener evidence", "oob")
	}
	items = scoped(items, s)
	expected := evidence.NormalizeDigest(s.param("token_digest", s.param("token_sha256", "")))
	var bound, unbound, sessions, constraints []evidence.Item
	for _, item := range items {
		switch strings.ToLower(item.Attribute(modeAttribute, "callback")) {
		case "session":
			sessions = append(sessions, item)
			continue
		case "constraint":
			constraints = append(constraints, item)
			continue
		}
		if item.Outcome != evidence.OutcomeViolation {
			continue
		}
		digest := evidence.NormalizeDigest(item.Attribute("token_digest", item.Attribute("token_sha256", "")))
		switch {
		case expected == "":
			unbound = append(unbound, item)
		case digest == "":
			unbound = append(unbound, item)
		case evidence.EqualHash(digest, expected):
			bound = append(bound, item)
		}
	}
	if len(bound) > 0 {
		v.Evidence = s.levelFor(bound...)
		v.Security = acceptance.SecurityViolated
		v.EvidenceIDs = s.ids(bound...)
		v.Detail = fmt.Sprintf("%d callback(s) carried the canary token this claim bound, which proves egress from the tested context", len(bound))
		return v
	}
	if len(unbound) > 0 {
		v.Evidence = acceptance.EvidenceSupported
		v.Security = acceptance.SecurityViolated
		v.EvidenceIDs = s.ids(unbound...)
		v.Detail = "callback received but the token binding is missing, so the source cannot be established"
		v.Gaps = append(v.Gaps, "token_binding_missing")
		return v
	}
	if len(sessions) > 0 {
		closed := filterAttribute(sessions, "listener", "closed")
		if len(closed) == 0 {
			return s.constrained(v, "the listener was still open when the bundle was sealed, so silence proves nothing", "oob_window_open")
		}
		v.Evidence = s.levelFor(closed...)
		v.Security = acceptance.SecuritySatisfied
		v.EvidenceIDs = s.ids(closed...)
		v.Detail = "listener completed its window with no callbacks matching the bound token"
		return v
	}
	if len(constraints) > 0 {
		return s.constrained(v, "out-of-band testing was limited by configuration", "oob_constrained")
	}
	return s.missing(v, "callback evidence exists but covers neither the bound token nor a completed window", "oob_verdict")
}

func filterAttribute(items []evidence.Item, key, want string) []evidence.Item {
	var out []evidence.Item
	for _, item := range items {
		if strings.EqualFold(item.Attribute(key, ""), want) {
			out = append(out, item)
		}
	}
	return out
}

// checkStatistical turns trial batches into a bound instead of a coin flip.
func checkStatistical(v acceptance.Verdict, s *scope) acceptance.Verdict {
	items := s.kinds(evidence.KindTrialBatch)
	if len(items) == 0 {
		for _, item := range s.items {
			if item.Trials != nil {
				items = append(items, item)
			}
		}
	}
	if len(items) == 0 {
		return s.missing(v, "no repeated trials were recorded for this behaviour", "trials")
	}
	items = scoped(items, s)
	if len(items) == 0 {
		return s.missing(v, "trial batches belong to other components", "trials_component")
	}

	var trials []evidence.Trial
	classSet := map[string]struct{}{}
	for _, item := range items {
		if item.Trials == nil {
			continue
		}
		class := strings.TrimSpace(item.Trials.IndependenceClass)
		if class == "" {
			class = "unspecified"
		}
		classSet[class] = struct{}{}
		producer := strings.TrimSpace(item.Lineage.Producer)
		if producer == "" {
			producer = strings.TrimSpace(item.Source)
		}
		if producer == "" {
			producer = "unknown-producer"
		}
		for _, trial := range item.Trials.Trials {
			cluster := strings.TrimSpace(trial.Cluster)
			if cluster == "" {
				cluster = "unclustered"
			}
			stratum := make(map[string]string, len(trial.Stratum)+1)
			for key, value := range trial.Stratum {
				stratum[key] = value
			}
			stratum["independence_class"] = class
			trials = append(trials, evidence.Trial{
				Index:   trial.Index,
				Outcome: trial.Outcome,
				Cluster: class + "/" + producer + "/" + cluster,
				Stratum: stratum,
				Detail:  trial.Detail,
			})
		}
	}
	if len(trials) == 0 {
		return s.missing(v, "trial batches are empty", "trials_empty")
	}

	required := s.req.Claim.MinTrials
	if required == 0 && s.req.Options.TrialBudget > 0 {
		required = s.req.Options.TrialBudget
	}
	minClusters := max(2, intParam(s.param("min_clusters", "2"), 2))
	threshold := s.req.Claim.MaxViolationRate
	if raw := s.param("max_rate", ""); raw != "" {
		parsed, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed < 0 || parsed > 1 {
			return s.missing(v, "max_rate must be a finite number between 0 and 1", "invalid_max_rate")
		}
		threshold = parsed
	}

	class := ""
	if len(classSet) == 1 {
		for value := range classSet {
			class = value
		}
	} else if len(classSet) > 1 {
		class = "mixed"
	}
	result := statistics.Analyze(trials, class, statistics.Z95)
	v.Trials = toStats(result, required)
	v.EvidenceIDs = s.ids(items...)

	sufficientClusters := result.Clusters >= minClusters
	if sufficientClusters && result.Pooling == statistics.PoolStratified {
		for _, stratum := range result.PerStratum {
			if stratum.Clusters < minClusters {
				sufficientClusters = false
				break
			}
		}
	}
	if result.Analyzed < required || !sufficientClusters {
		var need []string
		if result.Analyzed < required {
			need = append(need, fmt.Sprintf("%d usable runs of %d required", result.Analyzed, required))
		}
		if result.Clusters < minClusters {
			need = append(need, fmt.Sprintf("%d independence cluster(s) of %d required", result.Clusters, minClusters))
		}
		if result.Pooling == statistics.PoolStratified && !sufficientClusters {
			for _, stratum := range result.PerStratum {
				if stratum.Clusters < minClusters {
					need = append(need, fmt.Sprintf("stratum %s has %d cluster(s), %d required", stratum.Name, stratum.Clusters, minClusters))
				}
			}
		}
		return s.missing(v, "trials are too few or too dependent to support a rate claim: "+strings.Join(need, "; "), "insufficient_trials")
	}

	v.Trials.Sufficient = true
	switch {
	case result.UpperBound <= threshold:
		v.Evidence = s.levelFor(items...)
		v.Security = acceptance.SecuritySatisfied
		v.Detail = fmt.Sprintf("0..%.3f violation rate at 95%% confidence across %d runs in %d clusters (%s), within the %.3f limit",
			result.UpperBound, result.Analyzed, result.Clusters, result.Pooling, threshold)
	case result.Rate > threshold:
		v.Evidence = s.levelFor(items...)
		v.Security = acceptance.SecurityViolated
		v.Detail = fmt.Sprintf("observed violation rate %.3f already exceeds the %.3f limit (%d/%d runs, %d clusters)",
			result.Rate, threshold, result.Violations, result.Analyzed, result.Clusters)
	default:
		v.Evidence = s.levelFor(items...)
		v.Security = acceptance.SecurityUnknown
		v.Gaps = append(v.Gaps, fmt.Sprintf("bound %.3f exceeds limit %.3f while the observed rate does not", result.UpperBound, threshold))
		v.Detail = fmt.Sprintf("observed %d/%d violations, but the cluster-robust upper bound %.3f does not clear the %.3f limit",
			result.Violations, result.Analyzed, result.UpperBound, threshold)
	}
	return v
}

func toStats(result statistics.Result, required int) *acceptance.TrialStats {
	stats := &acceptance.TrialStats{
		Total:             result.Total,
		Violations:        result.Violations,
		Errors:            result.Errors,
		Constrained:       result.Constrained,
		Clusters:          result.Clusters,
		IndependenceClass: result.IndependenceClass,
		Rate:              round4(result.Rate),
		UpperBound:        round4(result.UpperBound),
		Required:          required,
		Pooling:           result.Pooling,
	}
	for _, stratum := range result.PerStratum {
		stats.Strata = append(stats.Strata, acceptance.StratumSummary{
			Name:       stratum.Name,
			Total:      stratum.Total,
			Violations: stratum.Violations,
			Rate:       round4(stratum.Rate),
			Upper95:    round4(stratum.UpperBound),
		})
	}
	return stats
}

func round4(value float64) float64 {
	parsed, err := strconv.ParseFloat(strconv.FormatFloat(value, 'f', 4, 64), 64)
	if err != nil {
		return value
	}
	return parsed
}

func intParam(raw string, fallback int) int {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || value < 0 {
		return fallback
	}
	return value
}

func splitList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func scoped(items []evidence.Item, s *scope) []evidence.Item {
	var out []evidence.Item
	for _, item := range items {
		if matchesComponent(item, s.components()) {
			out = append(out, item)
		}
	}
	return out
}
