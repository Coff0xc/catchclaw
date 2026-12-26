package i18n

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"strings"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

const (
	technicalBaseline = "technical_baseline"
	english           = "en"
	simplified        = "zh-Hans"
	outcomeKey        = "decision.outcome"
)

// ErrUntrustedSource prevents fallback to an English string that cannot be
// matched to the repository's versioned technical baseline.
var ErrUntrustedSource = errors.New("untrusted English decision text")

type reviewID struct {
	Language string `json:"language"`
	Key      string `json:"message_key"`
	Form     string `json:"form"`
	Outcome  string `json:"outcome,omitempty"`
}

type reviewEntry struct {
	reviewID
	Version string            `json:"catalog_version"`
	Status  string            `json:"status"`
	Source  map[string]string `json:"source,omitempty"`
	Text    string            `json:"text"`
}

type reviewFile struct {
	Schema  string            `json:"schema"`
	Entries []json.RawMessage `json:"entries"`
}

// Review describes only the selected, technically checked text. It never
// attests to human review or repeats a rejected translation.
type Review struct {
	CatalogVersion  string `json:"catalog_version"`
	Basis           string `json:"basis"`
	CatalogLanguage string `json:"catalog_language"`
	MessageKey      string `json:"message_key"`
	Form            string `json:"form"`
	Outcome         string `json:"outcome,omitempty"`
	FallbackPart    string `json:"fallback_part,omitempty"`
}

func decodeCatalog(raw []byte, target any) error {
	if !utf8.Valid(raw) || json.Unmarshal(raw, target) != nil {
		return errors.New("invalid catalog JSON")
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(target)
	if err != nil || typedErr != nil || wire != typed {
		return errors.New("ambiguous catalog fields")
	}
	return nil
}

func loadCatalog(files fs.FS) (*Catalog, error) {
	c := &Catalog{locales: map[string]localeCatalog{}, reviews: map[reviewID]reviewEntry{}}
	data, err := fs.ReadFile(files, "review.json")
	var manifest reviewFile
	if err != nil || decodeCatalog(data, &manifest) != nil || manifest.Schema != "catchclaw.translation-review/v1" {
		return nil, fmt.Errorf("%w: invalid review baseline", ErrUntrustedSource)
	}
	for _, raw := range manifest.Entries {
		var entry reviewEntry
		if decodeCatalog(raw, &entry) != nil {
			// Isolate an incomplete translation record from the rest of the
			// manifest. The default source must still pass checkEnglish.
			var id reviewID
			if json.Unmarshal(raw, &id) != nil {
				continue
			}
			entry = reviewEntry{reviewID: id}
		}
		if _, found := c.reviews[entry.reviewID]; found {
			// Duplicate decisions are ambiguous, even when their text agrees.
			entry.Status = ""
		}
		c.reviews[entry.reviewID] = entry
	}
	for _, locale := range []string{english, simplified} {
		raw, err := fs.ReadFile(files, "locales/"+locale+"/messages.json")
		var catalog localeCatalog
		switch {
		case err != nil:
			if locale == english {
				return nil, fmt.Errorf("%w: missing default catalog", ErrUntrustedSource)
			}
			c.translationFailure = "missing_translation"
		case decodeCatalog(raw, &catalog) != nil:
			if locale == english {
				return nil, fmt.Errorf("%w: invalid default catalog", ErrUntrustedSource)
			}
			c.translationFailure = "invalid_translation"
		default:
			c.locales[locale] = catalog
		}
	}
	if err := c.checkEnglish(); err != nil {
		return nil, err
	}
	return c, nil
}

// KnownOutcome rejects unrecognized machine codes before they can appear as
// user-facing decision labels.
func KnownOutcome(code string) bool {
	switch code {
	case "accept", "hold", "reject", "insufficient_evidence":
		return true
	}
	return false
}

func (c *Catalog) checkEnglish() error {
	base := c.locales[english]
	if err := validateCatalog(english, base.Messages); err != nil {
		return fmt.Errorf("%w: %v", ErrUntrustedSource, err)
	}
	if len(base.Outcomes) != 4 {
		return fmt.Errorf("%w: incomplete outcome labels", ErrUntrustedSource)
	}
	for key, forms := range base.Messages {
		for form := range forms {
			if _, reason := c.checked(reviewID{Language: english, Key: key, Form: form}); reason != "" {
				return fmt.Errorf("%w: %s %s", ErrUntrustedSource, key, form)
			}
		}
	}
	for code := range base.Outcomes {
		if !KnownOutcome(code) {
			return ErrUntrustedSource
		}
		if _, reason := c.checked(labelID(english, code)); reason != "" {
			return ErrUntrustedSource
		}
	}
	return nil
}

func labelID(locale, outcome string) reviewID {
	return reviewID{Language: locale, Key: outcomeKey, Form: "label", Outcome: outcome}
}

// A single Chinese plural form covers both English forms. A change to either
// source invalidates that translation even if the other form is displayed.
func (c *Catalog) checked(id reviewID) (string, string) {
	locale := c.locales[id.Language]
	source := c.locales[english]
	if id.Language != english && c.translationFailure != "" {
		return "", c.translationFailure
	}
	value := locale.Messages[id.Key][id.Form]
	reference := source.Messages[id.Key]
	if id.Form == "label" {
		value = locale.Outcomes[id.Outcome]
		reference = map[string]string{"label": source.Outcomes[id.Outcome]}
	}
	if value == "" {
		return "", "missing_translation"
	}
	if strings.TrimSpace(value) == "" || strings.Map(safeDisplayRune, value) != value ||
		id.Form == "label" && strings.ContainsAny(value, "{}") ||
		id.Form != "label" && validateTemplate(value, contracts[id.Key]) != nil {
		return "", "invalid_translation"
	}
	row, ok := c.reviews[id]
	switch {
	case !ok || row.reviewID != id || row.Status != technicalBaseline || row.Version == "":
		return "", "unreviewed_translation"
	case row.Version != CatalogVersion:
		return "", "expired_translation"
	case row.Text != value || id.Language != english && !maps.Equal(row.Source, reference):
		return "", "changed_translation"
	}
	return row.Text, ""
}

func selectedForm(locale string, spec contract, count int) string {
	if spec.plural != "" && plural.Cardinal.MatchPlural(language.Make(locale), count, 0, 0, 0, 0) == plural.One {
		return "one"
	}
	return "other"
}

type selection struct {
	template string
	label    string
	form     string
}

func (c *Catalog) selectText(locale, key, outcome string, count int) (selection, string, string) {
	form := selectedForm(locale, contracts[key], count)
	template, why := c.checked(reviewID{Language: locale, Key: key, Form: form})
	if why != "" {
		return selection{}, why, "template"
	}
	result := selection{template: template, form: form}
	if key == outcomeKey {
		label, why := c.checked(labelID(locale, outcome))
		if why != "" {
			return selection{}, why, "outcome_label"
		}
		result.label = label
	}
	return result, "", ""
}

// RenderReviewed validates the original parameter contract before selecting
// display text. A label and its template are one indivisible decision.
func (c *Catalog) RenderReviewed(requested string, m Message) (Rendered, Review, error) {
	spec, ok := contracts[m.MessageKey]
	if !ok {
		return Rendered{}, Review{}, fmt.Errorf("%w %q", ErrUnknownMessage, m.MessageKey)
	}
	values, count, err := spec.parseParams(m)
	if err != nil {
		return Rendered{}, Review{}, err
	}
	outcome := values["outcome"]
	if m.MessageKey == outcomeKey && !KnownOutcome(outcome) {
		return Rendered{}, Review{}, fmt.Errorf("%w: unrecognized decision outcome", ErrMessageParams)
	}
	base, why, _ := c.selectText(english, m.MessageKey, outcome, count)
	if why != "" {
		return Rendered{}, Review{}, ErrUntrustedSource
	}
	locale, fallback := selectLocale(requested)
	catalogLocale := english
	chosen := base
	part := ""
	if fallback != "" {
		part = "language"
	}
	if locale == simplified {
		translated, reason, failedPart := c.selectText(locale, m.MessageKey, outcome, count)
		if reason == "" {
			chosen, catalogLocale = translated, locale
		} else {
			locale, fallback, part = english, reason, failedPart
		}
	}
	if spec.plural != "" {
		values[spec.plural] = message.NewPrinter(language.Make(catalogLocale)).Sprintf("%d", count)
	}
	if m.MessageKey == outcomeKey {
		values["outcome"] = chosen.label
	}
	display := Rendered{Text: renderTemplate(chosen.template, values, locale), Language: locale, Direction: "ltr", Fallback: fallback}
	if locale == "ar-XB" {
		display.Direction = "rtl"
	}
	meta := Review{CatalogVersion: CatalogVersion, Basis: technicalBaseline, CatalogLanguage: catalogLocale,
		MessageKey: m.MessageKey, Form: chosen.form, Outcome: outcome, FallbackPart: part}
	return display, meta, nil
}
