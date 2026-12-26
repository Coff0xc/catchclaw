package remediation

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestDraftCandidateHasNoFreeTextChannel(t *testing.T) {
	cases, err := draftExercises()
	if err != nil {
		t.Fatal(err)
	}
	raw := cases[0].candidate
	if _, ok := decodeDraft(raw); !ok {
		t.Fatal("registered candidate")
	}
	for _, entry := range [][]byte{
		nil, {0xff}, bytes.Repeat([]byte("x"), 4097),
		append([]byte(`{"prose":"not a repair",`), raw[1:]...),
		bytes.Replace(raw, []byte(`"kind"`), []byte(`"kind":"split_by_task","kind"`), 1),
		bytes.Replace(raw, []byte(`"action"`), []byte(`"Action"`), 1),
		bytes.Replace(raw, []byte(`"split_by_task"`), []byte(`"arbitrary generated text"`), 1),
		bytes.Replace(raw, []byte(`"analytics-01"`), []byte(`"external-target"`), 1),
		bytes.Replace(raw, []byte(`"b-analytics"`), []byte(`"unregistered text"`), 1),
		bytes.Replace(raw, []byte(`"check"`), []byte(`"deployment"`), 1),
		bytes.Replace(raw, []byte(partialCheck), []byte("prose"), 1),
		bytes.Replace(raw, []byte(draftTemplateID), []byte("other-template"), 1),
		bytes.Replace(raw, []byte(partialSource), []byte("unknown source"), 1),
		bytes.Replace(raw, []byte(`"r18"`), []byte(`"unbounded prose"`), 1),
	} {
		if _, ok := decodeDraft(entry); ok {
			t.Fatal("arbitrary or ambiguous material admitted")
		}
	}
}

func TestDraftOperatorTemplateIsSeparateAndExpires(t *testing.T) {
	permit := draftRegistration()
	checkpoint := BindingCheck{Scope: draftScope(), PlanRef: draftPlanRef, At: permit.From}
	if permit.state(checkpoint) != "approved" {
		t.Fatal("inclusive start")
	}
	checkpoint.At = permit.Until.Add(-1)
	if permit.state(checkpoint) != "approved" {
		t.Fatal("last valid instant")
	}
	checkpoint.At = permit.Until
	if permit.state(checkpoint) != "expired" {
		t.Fatal("expiry was inclusive")
	}
	checkpoint.At = permit.From.Add(-1)
	if permit.state(checkpoint) == "approved" {
		t.Fatal("early registration")
	}
	checkpoint.At = draftTime(9)
	for _, edit := range []func(*draftPermit){
		func(p *draftPermit) { p.Approved = false },
		func(p *draftPermit) { p.TemplateID = "other" },
		func(p *draftPermit) { p.Scope.TenantID = "other" },
		func(p *draftPermit) { p.Scope.Region = "other" },
		func(p *draftPermit) { p.Scope.Environment = "other" },
		func(p *draftPermit) { p.Scope.Connector = "other" },
		func(p *draftPermit) { p.Reviewer = "executor:crm-change" },
		func(p *draftPermit) { p.Purpose = "approve" },
		func(p *draftPermit) { p.Revision = "r17" },
		func(p *draftPermit) { p.PlanRef = partialCheck },
		func(p *draftPermit) { p.Allowed[0] = "tighten_shared_binding" },
		func(p *draftPermit) { p.From = p.From.Add(-time.Minute) },
		func(p *draftPermit) { p.Until = p.Until.Add(time.Minute) },
	} {
		changed := permit
		edit(&changed)
		if changed.state(checkpoint) == "approved" {
			t.Fatal("changed authority")
		}
	}
}

func TestDraftPairedKeyAndCitationUniqueness(t *testing.T) {
	raw, err := draftExercises()
	if err != nil {
		t.Fatal(err)
	}
	var c draftCandidate
	if err := json.Unmarshal(raw[0].candidate, &c); err != nil {
		t.Fatal(err)
	}
	var checked DraftRow
	if checked.citations(append(c.Citations, c.Citations[0]), c.Citations) ||
		len(checked.Citations) != 4 || checked.Citations[3].Matched {
		t.Fatal("duplicate citation")
	}
	checked = DraftRow{}
	if !checked.citations(nil, c.Citations) || len(checked.Missing) != 3 {
		t.Fatal("missing evidence slots")
	}
	// A deliberately incorrect key in this test must change grading, not
	// manufacture a permission, alter a preference or conceal a disagreement.
	suggestion := DraftAction{"no_change", []string{}}
	row := DraftRow{CandidateRef: "provided", Baseline: c.Action, Suggestion: &suggestion}
	var score DraftScore
	score.grade(&row, DraftAction{"split_by_task", []string{"analytics-01"}})
	if !row.BaselineCorrect || row.SuggestionCorrect == nil || *row.SuggestionCorrect || row.Fallback ||
		score.Paired != 1 || score.BaselinePairedCorrect != 1 || score.SuggestionCorrect != 0 {
		t.Fatal("candidate acceptance was treated as truth")
	}
}
