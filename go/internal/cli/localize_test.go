package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLocalizeDecisionFactsParity(t *testing.T) {
	fixture := filepath.Join("..", "..", "..", "examples", "acceptance", "decision-facts.json")
	file, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var original any
	if err := json.Unmarshal(file, &original); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		lang, language, text, fallback string
	}{
		{"en", "en", "Release decision: Insufficient evidence", ""},
		{"zh-Hans", "zh-Hans", "发布结论：证据不足", ""},
		{"zh-Hant-HK", "en", "Release decision: Insufficient evidence", "unsupported_language"},
	} {
		t.Run(test.lang, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			err := localize([]string{fixture, "--lang", test.lang, "--json"}, &out, &diagnostics)
			if err != nil || diagnostics.Len() != 0 {
				t.Fatalf("localize: %v, %q", err, diagnostics.String())
			}
			var view localizedFacts
			if err := json.Unmarshal(out.Bytes(), &view); err != nil {
				t.Fatal(err)
			}
			var facts any
			if err := json.Unmarshal(view.Facts, &facts); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(facts, original) {
				t.Fatalf("machine facts changed in %s output", test.lang)
			}
			if view.RequestedLanguage != test.lang || view.CatalogVersion == "" || len(view.Messages) != 4 ||
				view.Messages[0].Text != test.text || view.Messages[0].Language != test.language || view.Messages[0].Fallback != test.fallback {
				t.Fatalf("view = %+v", view)
			}
		})
	}
}

func TestLocalizeRejectsConflictingOutcome(t *testing.T) {
	file := filepath.Join(t.TempDir(), "decision-facts.json")
	data := `{"schema":"catchclaw.decision-facts/v1","profile_id":"example","outcome":"reject","messages":[
		{"reason_code":"RELEASE_DECISION","message_key":"decision.outcome","params":{"outcome":"accept"}}
	]}`
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, diagnostics bytes.Buffer
	err := localize([]string{file}, &out, &diagnostics)
	if err == nil || !strings.Contains(err.Error(), "disagrees") || out.Len() != 0 {
		t.Fatalf("output = %q, err = %v", out.String(), err)
	}
}

func TestLocalizeOptInReviewKeepsMachineJSON(t *testing.T) {
	file := filepath.Join(t.TempDir(), "facts.json")
	data := `{"schema":"catchclaw.decision-facts/v1","profile_id":"example","outcome":"reject","opaque":{"sequence":9007199254740993},"messages":[
        {"reason_code":"RELEASE_DECISION","message_key":"decision.outcome","params":{"outcome":"reject"}},
        {"reason_code":"OPEN_CASES","message_key":"risk.ledger.open","params":{"count":1},"extra":"kept"},
        {"reason_code":"MISSING_EFFECTIVE_STATE","message_key":"verification.missing_effective_state","params":{"deployment_id":"中\u202e文-1","count":2}}
    ]}`
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	var old, reviewed, diagnostics bytes.Buffer
	if err := localize([]string{file, "--lang", "zh-Hans", "--json"}, &old, &diagnostics); err != nil {
		t.Fatal(err)
	}
	var legacy struct {
		Facts             json.RawMessage `json:"facts"`
		RequestedLanguage string          `json:"requested_language"`
		CatalogVersion    string          `json:"message_catalog"`
		Messages          []struct {
			Text      string `json:"text"`
			Direction string `json:"direction"`
			Language  string `json:"language"`
			Fallback  string `json:"fallback,omitempty"`
		} `json:"messages"`
	}
	reader := json.NewDecoder(bytes.NewReader(old.Bytes()))
	reader.DisallowUnknownFields()
	if err := reader.Decode(&legacy); err != nil {
		t.Fatalf("old reader broke %v", err)
	}
	if err := localize([]string{file, "--json", "--lang", "zh-Hans", "--review"}, &reviewed, &diagnostics); err != nil {
		t.Fatal(err)
	}
	var got localizedFacts
	if err := json.Unmarshal(reviewed.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Messages) != 3 || len(got.TranslationReview) != 3 || got.TranslationReview[0].Outcome != "reject" ||
		got.Messages[0].Text != "发布结论：拒绝" || got.Messages[2].Text != legacy.Messages[2].Text || !strings.Contains(got.Messages[2].Text, "中�文-1") {
		t.Fatalf("review metadata disagrees %+v", got)
	}
	var before, after bytes.Buffer
	if err := json.Compact(&before, []byte(data)); err != nil {
		t.Fatal(err)
	}
	if err := json.Compact(&after, got.Facts); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before.Bytes(), after.Bytes()) || !bytes.Equal(got.Facts, legacy.Facts) {
		t.Fatal("machine JSON or opaque extension changed")
	}
	for _, meta := range got.TranslationReview {
		if meta.CatalogVersion != legacy.CatalogVersion || meta.Basis != "technical_baseline" || meta.CatalogLanguage != "zh-Hans" ||
			meta.FallbackPart != "" || meta.Form != "other" {
			t.Fatalf("wrong review %+v", meta)
		}
	}
}

func TestLocalizeReviewPseudolanguagesAndFallback(t *testing.T) {
	file := filepath.Join("..", "..", "..", "examples", "acceptance", "decision-facts.json")
	for _, tc := range []struct{ tag, language, direction, reason string }{
		{"zh-Hant-HK", "en", "ltr", "unsupported_language"},
		{"not_a_language!", "en", "ltr", "invalid_language"},
		{"en-XA", "en-XA", "ltr", ""},
		{"ar-XB", "ar-XB", "rtl", ""},
	} {
		var out, diagnostics bytes.Buffer
		if err := localize([]string{"--review", "--json", "--lang", tc.tag, file}, &out, &diagnostics); err != nil {
			t.Fatal(err)
		}
		var got localizedFacts
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Messages) == 0 || len(got.Messages) != len(got.TranslationReview) || diagnostics.Len() != 0 {
			t.Fatal("unaligned review")
		}
		for i, m := range got.Messages {
			meta := got.TranslationReview[i]
			if m.Language != tc.language || m.Direction != tc.direction || m.Fallback != tc.reason || meta.CatalogLanguage != "en" ||
				(meta.FallbackPart == "language") != (tc.reason != "") {
				t.Fatalf("%s %+v %+v", tc.tag, m, meta)
			}
		}
		if tc.reason != "" {
			out.Reset()
			if err := localize([]string{"--lang", tc.tag, file}, &out, &diagnostics); err != nil || !strings.Contains(diagnostics.String(), tc.reason) ||
				!strings.Contains(out.String(), "Release decision: Insufficient evidence") {
				t.Fatalf("text fallback %v %q", err, diagnostics.String())
			}
		}
	}
}

func TestLocalizeRejectsAmbiguousMachineDecisions(t *testing.T) {
	file := filepath.Join(t.TempDir(), "facts.json")
	data := `{"schema":"catchclaw.decision-facts/v1","profile_id":"example","outcome":"hold","messages":[{"reason_code":"RELEASE_DECISION","message_key":"decision.outcome","params":{"outcome":"hold"}}]}`
	for _, bad := range []string{
		strings.Replace(data, `"outcome":"hold"`, `"outcome":"accept","outcome":"hold"`, 1),
		strings.Replace(data, `"outcome":"hold"`, `"Outcome":"accept","outcome":"hold"`, 1),
		strings.Replace(data, `"message_key"`, `"MESSAGE_KEY"`, 1),
		strings.Replace(data, `"params"`, `"params":{},"params"`, 1),
		strings.ReplaceAll(data, `"hold"`, `"pending-review"`),
	} {
		if err := os.WriteFile(file, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, diagnostics bytes.Buffer
		if err := localize([]string{file, "--json", "--review"}, &out, &diagnostics); err == nil || out.Len() != 0 {
			t.Fatal("accepted ambiguous facts")
		}
	}
	var out, diagnostics bytes.Buffer
	if err := localize([]string{file, "--review"}, &out, &diagnostics); err == nil || out.Len() != 0 {
		t.Fatal("review flag concealed in plain text")
	}
}
