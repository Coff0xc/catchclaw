package i18n

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func sampleMessage(count string) Message {
	return Message{
		ReasonCode: "MISSING_EFFECTIVE_STATE",
		MessageKey: "verification.missing_effective_state",
		Params: map[string]json.RawMessage{
			"deployment_id": json.RawMessage(`"crm-01"`),
			"count":         json.RawMessage(count),
		},
	}
}

func TestCatalogLanguagePluralAndFallback(t *testing.T) {
	catalog, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		requested, count, language, fallback, text string
	}{
		{"en-US", "1", "en", "", "1 effective-state observation."},
		{"en-GB", "0", "en", "", "0 effective-state observations."},
		{"en-Arab", "1", "en", "unsupported_language", "1 effective-state observation."},
		{"en", "1200", "en", "", "1,200 effective-state observations."},
		{"zh-Hans-CN", "1", "zh-Hans", "", "缺少 1 条"},
		{"zh-CN", "2", "zh-Hans", "", "缺少 2 条"},
		{"zh-Hant-HK", "1", "en", "unsupported_language", "1 effective-state observation."},
		{"invalid_language!", "2", "en", "invalid_language", "2 effective-state observations."},
		{"fr", "2", "en", "unsupported_language", "2 effective-state observations."},
	} {
		t.Run(test.requested, func(t *testing.T) {
			got, err := catalog.Render(test.requested, sampleMessage(test.count))
			if err != nil || got.Language != test.language || got.Fallback != test.fallback || !strings.Contains(got.Text, test.text) {
				t.Fatalf("render = %+v, %v", got, err)
			}
		})
	}

	delete(catalog.locales["zh-Hans"].Messages, "verification.missing_effective_state")
	got, err := catalog.Render("zh-Hans", sampleMessage("2"))
	if err != nil || got.Language != "en" || got.Fallback != "missing_translation" || !strings.Contains(got.Text, "2 effective-state observations.") {
		t.Fatalf("missing translation fallback = %+v, %v", got, err)
	}
}

func TestCatalogPseudoLocalesPreserveIdentifiers(t *testing.T) {
	catalog, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	fact := sampleMessage("2")
	base, err := catalog.Render("en", fact)
	if err != nil {
		t.Fatal(err)
	}
	accented, err := catalog.Render("en-XA", fact)
	if err != nil || accented.Language != "en-XA" || accented.Direction != "ltr" ||
		!strings.Contains(accented.Text, "crm-01") || !strings.HasPrefix(accented.Text, "［Déplóymént") ||
		len([]rune(accented.Text)) <= len([]rune(base.Text)) {
		t.Fatalf("accented display = %+v, %v", accented, err)
	}
	rtl, err := catalog.Render("ar-XB", fact)
	if err != nil || rtl.Language != "ar-XB" || rtl.Direction != "rtl" ||
		!strings.HasPrefix(rtl.Text, "\u2067") || !strings.HasSuffix(rtl.Text, "\u2069") ||
		!strings.Contains(rtl.Text, "\u2068crm-01\u2069") {
		t.Fatalf("right-to-left display = %+v, %v", rtl, err)
	}
}

func TestCatalogConfirmsOutcomeTranslations(t *testing.T) {
	catalog, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for value, want := range map[string]string{"accept": "接受", "hold": "暂缓", "reject": "拒绝", "insufficient_evidence": "证据不足"} {
		fact := Message{
			ReasonCode: "RELEASE_DECISION",
			MessageKey: "decision.outcome",
			Params:     map[string]json.RawMessage{"outcome": json.RawMessage(`"` + value + `"`)},
		}
		got, err := catalog.Render("zh-Hans", fact)
		if err != nil || got.Text != "发布结论："+want {
			t.Errorf("%s rendered as %+v, %v", value, got, err)
		}
	}
}

func TestCatalogRejectsInvalidMessagesAndTemplates(t *testing.T) {
	catalog, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		alter func(*Message)
		err   error
	}{
		{"unknown key", func(m *Message) { m.MessageKey = "unregistered.key" }, ErrUnknownMessage},
		{"wrong reason code", func(m *Message) { m.ReasonCode = "RELEASE_DECISION" }, ErrMessageParams},
		{"missing parameter", func(m *Message) { delete(m.Params, "count") }, ErrMessageParams},
		{"extra parameter", func(m *Message) { m.Params["extra"] = json.RawMessage("true") }, ErrMessageParams},
		{"count string", func(m *Message) { m.Params["count"] = json.RawMessage(`"2"`) }, ErrMessageParams},
		{"fractional count", func(m *Message) { m.Params["count"] = json.RawMessage("2.5") }, ErrMessageParams},
		{"negative count", func(m *Message) { m.Params["count"] = json.RawMessage("-1") }, ErrMessageParams},
		{"null identifier", func(m *Message) { m.Params["deployment_id"] = json.RawMessage("null") }, ErrMessageParams},
	} {
		t.Run(test.name, func(t *testing.T) {
			fact := sampleMessage("2")
			test.alter(&fact)
			if _, err := catalog.Render("en", fact); !errors.Is(err, test.err) {
				t.Fatalf("error = %v, want %v", err, test.err)
			}
		})
	}
	spec := contracts["verification.missing_effective_state"]
	for _, template := range []string{"{count}", "{count} {deployment_id} {unregistered}", "{count} {deployment_id} {broken"} {
		if err := validateTemplate(template, spec); err == nil {
			t.Errorf("template %q passed", template)
		}
	}
}

func TestCatalogEscapesControlCharactersInDisplayValues(t *testing.T) {
	catalog, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	fact := sampleMessage("2")
	fact.Params["deployment_id"] = json.RawMessage(`"site\u001b\u202e-01"`)
	got, err := catalog.Render("en", fact)
	if err != nil || !strings.Contains(got.Text, "site��-01") || strings.ContainsAny(got.Text, "\u001b\u202e") {
		t.Fatalf("display = %+v, %v", got, err)
	}
}
