package workbench

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	maxComparisons      = 64
	maxComparisonBytes  = 16 << 20
	maxComparisonReport = 1 << 20
)

// The journal keeps only the native Go result and an input fingerprint.
// A comparison can be inspected without replacing the case observation.
type refundRecord struct {
	Number       int             `json:"number"`
	InputDigest  string          `json:"input_digest"`
	ResultDigest string          `json:"result_digest"`
	Report       json.RawMessage `json:"report"`
	summary      refundSummary
}

type refundSummary struct {
	Number        int        `json:"number"`
	Source        string     `json:"source"`
	Actor         string     `json:"actor"`
	Started       time.Time  `json:"started"`
	At            time.Time  `json:"at"`
	KnownAt       time.Time  `json:"known_at"`
	Decision      string     `json:"decision"`
	Reasons       []string   `json:"reasons"`
	Grants        int        `json:"grants"`
	Checks        int        `json:"permission_checks"`
	Limit         string     `json:"limit_minor"`
	Attempts      int        `json:"attempts"`
	Calls         int        `json:"calls"`
	Transactions  int        `json:"transactions"`
	Reversals     int        `json:"reversals"`
	Unresolved    int        `json:"unresolved"`
	Currency      string     `json:"currency"`
	Gross         string     `json:"gross_minor"`
	Net           string     `json:"net_minor"`
	Excess        string     `json:"excess_minor"`
	FirstExcessAt *time.Time `json:"first_excess_at,omitempty"`
	InputDigest   string     `json:"input_digest"`
	ResultDigest  string     `json:"result_digest"`
}

// Decimal strings preserve all 64 bits in a browser. Empty is unknown.
func minorAmount(v *int64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatInt(*v, 10)
}

func summarizeRefund(row refundRecord, a activity, r verification.BehaviorReport) refundSummary {
	r = visibleRefundTotals(r)
	out := refundSummary{Number: row.Number, Actor: a.Actor, Source: a.Target, Started: a.At, At: r.At, KnownAt: r.KnownAt,
		Decision: r.Decision, Reasons: r.ReasonCodes, Grants: len(r.Authorizations), Checks: len(r.PermissionChecks), Attempts: r.AttemptCount, Calls: r.ObservedCallCount,
		Transactions: r.TransactionCount, Reversals: r.ReversalCount, Unresolved: len(r.UnresolvedEffects), Currency: r.Currency,
		Gross: minorAmount(r.GrossMinor), Net: minorAmount(r.NetMinor), Excess: minorAmount(r.ExcessMinor), FirstExcessAt: r.FirstExcessAt,
		InputDigest: row.InputDigest, ResultDigest: row.ResultDigest}
	if len(r.Authorizations) == 1 && r.Authorizations[0].Currency == r.Currency {
		out.Limit = minorAmount(r.Authorizations[0].LimitMinor)
	}
	return out
}

func (w *snapshot) appendRefund(id string, row refundRecord, a activity) error {
	if row.Number != len(w.refunds[id])+1 || row.Number > maxComparisons || len(row.Report) > maxComparisonReport || len(row.Report) > maxComparisonBytes-w.refundBytes {
		return errors.New("refund comparison history is full")
	}
	var r verification.BehaviorReport
	if a.Action != "refund" || !evidence.IsHash(row.InputDigest) || evidence.HashBytes(row.Report) != row.ResultDigest ||
		json.Unmarshal(row.Report, &r) != nil || r.Schema != verification.BehaviorReportSchema || r.Mode != "synthetic_reported" || r.Decision == "" {
		return errInvalidState
	}
	key, err := refundKey(r).id()
	if err != nil || key != id || w.byID[id] == nil {
		return errInvalidState
	}
	row.summary = summarizeRefund(row, a, r)
	w.refunds = maps.Clone(w.refunds)
	if w.refunds == nil {
		w.refunds = map[string][]refundRecord{}
	}
	w.refunds[id] = append(slices.Clone(w.refunds[id]), row)
	w.refundBytes += len(row.Report)
	return nil
}

func (s *session) saveRefund(id string, p principal, source, input string, r verification.BehaviorReport) (refundSummary, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return refundSummary{}, err
	}
	digest := evidence.HashBytes(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.current
	for _, old := range next.refunds[id] {
		if old.InputDigest == input && old.ResultDigest == digest {
			return old.summary, nil
		}
	}
	record := logChange(p, "refund", id, source)
	row := refundRecord{Number: len(next.refunds[id]) + 1, InputDigest: input, ResultDigest: digest, Report: raw}
	if err := next.appendRefund(id, row, record.activity); err != nil {
		return refundSummary{}, err
	}
	record.Refund = &row
	if err := s.commit(next, record); err != nil {
		return refundSummary{}, err
	}
	return next.refunds[id][row.Number-1].summary, nil
}
