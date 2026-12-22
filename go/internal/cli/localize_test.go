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
