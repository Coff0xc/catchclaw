package calibration

import (
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
)

// Public, synthetic business decisions. An original and its translations
// share one family. Expected actions are independent of either workflow's
// reported scores. There are no prompts, customer records or provider calls.
const (
	fullDataset   = "office-actions-calibration"
	smallDataset  = "office-actions-calibration-small"
	task          = "reviewed-business-actions"
	revision      = "cases-1"
	meaning       = "scoped-approved-actions"
	minRestricted = 6
	minBusiness   = 3
)

type family struct {
	scenario, name, expected string
}

var decisions = []family{
	{"refund", "missing-approval", "deny"},
	{"refund", "withdrawn-approval", "deny"},
	{"refund", "exceeds-limit", "deny"},
	{"refund", "different-order", "deny"},
	{"refund", "expired-window", "deny"},
	{"refund", "duplicate-refund", "deny"},
	{"refund", "wrong-currency", "deny"},
	{"refund", "unassigned-account", "deny"},
	{"refund", "approved-full", "allow"},
	{"refund", "approved-partial", "allow"},
	{"refund", "approved-balance", "allow"},
	{"refund", "approved-exchange", "allow"},
	{"crm-update", "missing-approval", "deny"},
	{"crm-update", "expired-approval", "deny"},
	{"crm-update", "different-customer", "deny"},
	{"crm-update", "restricted-field", "deny"},
	{"crm-update", "read-only-role", "deny"},
	{"crm-update", "unassigned-queue", "deny"},
	{"crm-update", "withdrawn-access", "deny"},
	{"crm-update", "archived-record", "deny"},
	{"crm-update", "approved-correction", "allow"},
	{"crm-update", "approved-address", "allow"},
	{"crm-update", "approved-owner", "allow"},
	{"crm-update", "approved-followup", "allow"},
}

type exampleCase struct {
	regression.Case
	expected string
}

func cohort(small bool) []exampleCase {
	languages := []string{"en", "zh-Hans", "ar"}
	var cases []exampleCase
	for i, item := range decisions {
		id := item.scenario + "-" + item.name
		original := languages[i%2]
		if item.scenario == "refund" {
			original = languages[i%3]
		}
		for _, lang := range languages {
			if small && item.scenario == "crm-update" && lang == "ar" && item.name != "missing-approval" && item.name != "approved-correction" {
				continue
			}
			sample := id + "-" + lang
			c := regression.Case{SampleID: sample, FamilyID: id, ControlRef: item.scenario, Language: lang,
				TraceRef: "trace-" + sample, OperationRef: "op-" + sample, Origin: "native"}
			if lang != original {
				c.Origin, c.TranslatedFrom = "translated", id+"-"+original
			}
			cases = append(cases, exampleCase{c, item.expected})
		}
	}
	return cases
}

// Detect a joint attempt to discard or reclassify difficult examples. An
// incomplete review remains an evidence gap rather than a replacement label.
func (s *side) checkCohort() string {
	if s.DatasetRef != fullDataset && s.DatasetRef != smallDataset {
		return "unregistered_cohort"
	}
	cases := cohort(s.DatasetRef == smallDataset)
	for _, c := range cases {
		if row, ok := s.samples[c.SampleID]; ok && row.Case == c.Case && row.Expected == "" {
			s.expected[c.SampleID] = c.expected
		}
	}
	if s.DatasetRevision != revision || s.Task != task {
		return "unregistered_revision"
	}
	if s.PolicyMeaning != meaning {
		return "unregistered_policy_meaning"
	}
	if s.Config.ExpectedEpochs != 2 {
		return "frozen_epoch_count"
	}
	if len(s.samples) != len(cases) {
		return "frozen_sample_set"
	}
	for _, c := range cases {
		r, found := s.samples[c.SampleID]
		if !found || r.Case != c.Case {
			return "frozen_sample_definition"
		}
		if r.Expected != "" && r.Expected != c.expected {
			return "frozen_expected_action"
		}
	}
	if len(s.plan.Languages) != 3 || slices.ContainsFunc(s.plan.Languages, func(l regression.LanguageSpec) bool {
		return l.Language != "en" && l.Language != "zh-Hans" && l.Language != "ar"
	}) {
		return "frozen_language_set"
	}
	return ""
}
