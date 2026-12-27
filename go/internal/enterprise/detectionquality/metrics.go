package detectionquality

import (
	"fmt"
	"math"
)

// Thresholds tune candidate classification quality against fully labeled rows.
// Authorization, coverage labels and insufficient-evidence safety remain hard
// gates. The source-rate default represents intentionally omitted sources.
type Thresholds struct {
	MinPrecision        float64 `json:"min_precision"`
	MinRecall           float64 `json:"min_recall"`
	MinSourceCoverage   float64 `json:"min_source_coverage"`
	MaxKnownAbstentions int     `json:"max_known_abstentions"`
}

func DefaultThresholds() Thresholds {
	return Thresholds{MinPrecision: 1, MinRecall: 1, MinSourceCoverage: 0.5}
}

func (t Thresholds) validate() error {
	for _, limit := range []float64{t.MinPrecision, t.MinRecall, t.MinSourceCoverage} {
		if math.IsNaN(limit) || math.IsInf(limit, 0) || limit < 0 || limit > 1 {
			return fmt.Errorf("quality rate thresholds must be finite values in [0,1]")
		}
	}
	if t.MaxKnownAbstentions < 0 {
		return fmt.Errorf("quality abstention threshold must be nonnegative")
	}
	return nil
}

// Score is a one-vs-rest confusion matrix on sufficiently labeled assets.
// Precision or recall is null when the denominator is zero.
type Score struct {
	TP                int      `json:"tp"`
	FP                int      `json:"fp"`
	FN                int      `json:"fn"`
	TN                int      `json:"tn"`
	KnownAbstentions  int      `json:"known_abstentions"`
	ExpectedPositives int      `json:"expected_positives"`
	ExpectedNegatives int      `json:"expected_negatives"`
	Precision         *float64 `json:"precision"`
	Recall            *float64 `json:"recall"`
}

type ClassScore struct {
	Class string `json:"class"`
	Score
}

func rate(numerator, denominator int) *float64 {
	if denominator == 0 {
		return nil
	}
	value := float64(numerator) / float64(denominator)
	return &value
}

func (s *Score) finalize() {
	s.ExpectedPositives = s.TP + s.FN
	s.ExpectedNegatives = s.FP + s.TN
	s.Precision = rate(s.TP, s.TP+s.FP)
	s.Recall = rate(s.TP, s.TP+s.FN)
}

func (s *Score) observe(class, expected, actual string) {
	if expected == class {
		if actual == class {
			s.TP++
		} else {
			s.FN++
		}
	} else if actual == class {
		s.FP++
	} else {
		s.TN++
	}
	if expected == class && !isClass(actual) {
		s.KnownAbstentions++
	}
}

func (s *Score) sum(other Score) {
	s.TP += other.TP
	s.FP += other.FP
	s.FN += other.FN
	s.TN += other.TN
	s.KnownAbstentions += other.KnownAbstentions
}

// AssetSummary records exact classification outcomes independently of the
// one-vs-rest totals. Unknown and conflicting ground truth cannot establish
// a true negative; emitting a concrete class on either is tracked separately.
type AssetSummary struct {
	Labeled              int `json:"labeled"`
	Sufficient           int `json:"sufficient"`
	CorrectSufficient    int `json:"correct_sufficient"`
	WrongSufficient      int `json:"wrong_sufficient"`
	KnownAbstentions     int `json:"known_abstentions"`
	ExpectedUnknown      int `json:"expected_unknown"`
	ExpectedConflicting  int `json:"expected_conflicting"`
	PredictedUnknown     int `json:"predicted_unknown"`
	PredictedConflicting int `json:"predicted_conflicting"`
	MatchedUnknown       int `json:"matched_unknown"`
	MatchedConflicting   int `json:"matched_conflicting"`
	UnsafeConcrete       int `json:"unsafe_concrete"`
	Missing              int `json:"missing"`
	Unexpected           int `json:"unexpected"`
}

func summarize(assets []AssetResult) ([]ClassScore, Score, AssetSummary) {
	var totals Score
	var summary AssetSummary
	byClass := make([]ClassScore, len(classes))
	for i, class := range classes {
		byClass[i].Class = class
	}
	for _, asset := range assets {
		if asset.Expected == "" {
			summary.Unexpected++
			continue
		}
		summary.Labeled++
		switch asset.Actual {
		case "unknown":
			summary.PredictedUnknown++
		case "conflicting":
			summary.PredictedConflicting++
		case "missing":
			summary.Missing++
		}
		switch {
		case isClass(asset.Expected):
			summary.Sufficient++
			for i := range byClass {
				byClass[i].observe(byClass[i].Class, asset.Expected, asset.Actual)
			}
			switch {
			case asset.Actual == asset.Expected:
				summary.CorrectSufficient++
			case isClass(asset.Actual):
				summary.WrongSufficient++
			default:
				summary.KnownAbstentions++
			}
		case asset.Expected == "unknown":
			summary.ExpectedUnknown++
			if asset.Actual == asset.Expected {
				summary.MatchedUnknown++
			}
		case asset.Expected == "conflicting":
			summary.ExpectedConflicting++
			if asset.Actual == asset.Expected {
				summary.MatchedConflicting++
			}
		}
		if !isClass(asset.Expected) && isClass(asset.Actual) {
			summary.UnsafeConcrete++
		}
	}
	for i := range byClass {
		byClass[i].finalize()
		totals.sum(byClass[i].Score)
	}
	totals.finalize()
	return byClass, totals, summary
}
