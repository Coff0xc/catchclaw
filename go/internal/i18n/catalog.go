// Package i18n renders acceptance facts using embedded message catalogs.
package i18n

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

const CatalogVersion = "s0-1"

//go:embed locales/*/messages.json
var resources embed.FS

var placeholder = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)

var (
	ErrUnknownMessage = errors.New("unknown message key")
	ErrMessageParams  = errors.New("invalid message parameters")
)

// Message is the language-independent record sent by the decision facts exporter.
type Message struct {
	ReasonCode string                     `json:"reason_code"`
	MessageKey string                     `json:"message_key"`
	Params     map[string]json.RawMessage `json:"params"`
}

type contract struct {
	reasonCode string
	strings    []string
	plural     string
}

var contracts = map[string]contract{
	"decision.outcome": {
		reasonCode: "RELEASE_DECISION",
		strings:    []string{"outcome"},
	},
	"decision.blocker": {
		reasonCode: "RELEASE_BLOCKER",
		strings:    []string{"rule", "claim_id", "severity"},
	},
	"risk.ledger.open": {
		reasonCode: "OPEN_CASES",
		plural:     "count",
	},
	"risk.case.affected": {
		reasonCode: "AFFECTED_DEPLOYMENTS",
		plural:     "count",
		strings:    []string{"case_id"},
	},
	"risk.case.protected": {
		reasonCode: "PROTECTED_DEPENDENCIES",
		plural:     "count",
		strings:    []string{"case_id"},
	},
	"risk.case.review": {
		reasonCode: "NEEDS_EVIDENCE",
		plural:     "count",
		strings:    []string{"case_id"},
	},
	"verification.missing_effective_state": {
		reasonCode: "MISSING_EFFECTIVE_STATE",
		strings:    []string{"deployment_id"},
		plural:     "count",
	},
}

type catalogEntries map[string]map[string]string

type localeCatalog struct {
	Messages catalogEntries    `json:"messages"`
	Outcomes map[string]string `json:"outcomes"`
}

type Catalog struct {
	locales map[string]localeCatalog
}

// Rendered describes the display language for a single message.
type Rendered struct {
	Text      string `json:"text"`
	Language  string `json:"language"`
	Direction string `json:"direction"`
	Fallback  string `json:"fallback,omitempty"`
}

func Load() (*Catalog, error) {
	catalog := &Catalog{locales: make(map[string]localeCatalog)}
	for _, locale := range []string{"en", "zh-Hans"} {
		data, err := resources.ReadFile("locales/" + locale + "/messages.json")
		if err != nil {
			return nil, err
		}
		var entries localeCatalog
		if err := json.Unmarshal(data, &entries); err != nil {
			return nil, fmt.Errorf("decode catalog %s: %w", locale, err)
		}
		if err := validateCatalog(locale, entries.Messages); err != nil {
			return nil, fmt.Errorf("validate catalog %s: %w", locale, err)
		}
		for _, outcome := range []string{"accept", "hold", "reject", "insufficient_evidence"} {
			if entries.Outcomes[outcome] == "" {
				return nil, fmt.Errorf("validate catalog %s: missing label for outcome %q", locale, outcome)
			}
		}
		catalog.locales[locale] = entries
	}
	return catalog, nil
}

func validateCatalog(locale string, entries catalogEntries) error {
	for key, forms := range entries {
		spec, ok := contracts[key]
		if !ok {
			return fmt.Errorf("%w %q", ErrUnknownMessage, key)
		}
		if forms["other"] == "" {
			return fmt.Errorf("%s is missing the other form", key)
		}
		if spec.plural != "" && locale == "en" && forms["one"] == "" {
			return fmt.Errorf("%s is missing the one form", key)
		}
		for form, template := range forms {
			if form != "other" && (form != "one" || spec.plural == "") {
				return fmt.Errorf("%s has unsupported form %q", key, form)
			}
			if err := validateTemplate(template, spec); err != nil {
				return fmt.Errorf("%s %s: %w", key, form, err)
			}
		}
	}
	if locale == "en" {
		for key := range contracts {
			if _, ok := entries[key]; !ok {
				return fmt.Errorf("default catalog is missing %q", key)
			}
		}
	}
	return nil
}

func validateTemplate(template string, spec contract) error {
	matches := placeholder.FindAllStringSubmatch(template, -1)
	allowed := make(map[string]bool)
	for _, name := range spec.strings {
		allowed[name] = false
	}
	if spec.plural != "" {
		allowed[spec.plural] = false
	}
	for _, match := range matches {
		name := match[1]
		if _, ok := allowed[name]; !ok {
			return fmt.Errorf("unexpected placeholder %q", name)
		}
		allowed[name] = true
	}
	for name, seen := range allowed {
		if !seen {
			return fmt.Errorf("missing placeholder %q", name)
		}
	}
	if strings.ContainsAny(placeholder.ReplaceAllString(template, ""), "{}") {
		return errors.New("invalid placeholder syntax")
	}
	return nil
}

func (spec contract) parseParams(m Message) (map[string]string, int, error) {
	values := make(map[string]string)
	var count int
	if m.ReasonCode != spec.reasonCode {
		return nil, 0, fmt.Errorf("%w: reason code %q does not match %q", ErrMessageParams, m.ReasonCode, m.MessageKey)
	}
	for _, name := range spec.strings {
		raw := m.Params[name]
		var value string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
			return nil, 0, fmt.Errorf("%w: %s must be a string", ErrMessageParams, name)
		}
		values[name] = value
	}
	if spec.plural != "" {
		value, err := strconv.Atoi(string(m.Params[spec.plural]))
		if err != nil || value < 0 {
			return nil, 0, fmt.Errorf("%w: %s must be a nonnegative integer", ErrMessageParams, spec.plural)
		}
		count = value
		values[spec.plural] = strconv.Itoa(count)
	}
	if len(values) != len(m.Params) {
		return nil, 0, fmt.Errorf("%w: unexpected parameter for %q", ErrMessageParams, m.MessageKey)
	}
	return values, count, nil
}

// selectLocale preserves writing-system boundaries when the requested tag is
// not installed. The English catalog is the documented fallback.
func selectLocale(requested string) (string, string) {
	tag, err := language.Parse(requested)
	if err != nil {
		return "en", "invalid_language"
	}
	switch tag.String() {
	case "en-XA", "ar-XB":
		return tag.String(), ""
	}
	base, _ := tag.Base()
	script, _ := tag.Script()
	switch base.String() {
	case "en":
		if script.String() == "Latn" {
			return "en", ""
		}
	case "zh":
		if script.String() == "Hans" {
			return "zh-Hans", ""
		}
	}
	return "en", "unsupported_language"
}

// Render keeps parameter values intact in the fact, and formats a separate
// display string. The fallback reason is set only when a translation was
// unavailable or the language tag was invalid.
func (c *Catalog) Render(requested string, m Message) (Rendered, error) {
	spec, ok := contracts[m.MessageKey]
	if !ok {
		return Rendered{}, fmt.Errorf("%w %q", ErrUnknownMessage, m.MessageKey)
	}
	values, count, err := spec.parseParams(m)
	if err != nil {
		return Rendered{}, err
	}
	locale, fallback := selectLocale(requested)
	result := Rendered{Language: locale, Direction: "ltr", Fallback: fallback}
	catalogLocale := locale
	if locale == "en-XA" || locale == "ar-XB" {
		catalogLocale = "en"
	}
	forms, ok := c.locales[catalogLocale].Messages[m.MessageKey]
	if !ok {
		catalogLocale = "en"
		result.Language, result.Fallback = "en", "missing_translation"
		forms = c.locales[catalogLocale].Messages[m.MessageKey]
	}
	template := forms["other"]
	if spec.plural != "" {
		tag := language.Make(catalogLocale)
		if singular := forms["one"]; singular != "" && plural.Cardinal.MatchPlural(tag, count, 0, 0, 0, 0) == plural.One {
			template = singular
		}
		values[spec.plural] = message.NewPrinter(tag).Sprintf("%d", count)
	}
	if m.MessageKey == "decision.outcome" {
		if label := c.locales[catalogLocale].Outcomes[values["outcome"]]; label != "" {
			values["outcome"] = label
		}
	}
	result.Text = renderTemplate(template, values, locale)
	if locale == "ar-XB" {
		result.Direction = "rtl"
	}
	return result, nil
}

func renderTemplate(template string, values map[string]string, locale string) string {
	var output strings.Builder
	switch locale {
	case "en-XA":
		output.WriteRune('［')
	case "ar-XB":
		output.WriteRune('\u2067') // right-to-left isolate
	}
	start := 0
	for _, match := range placeholder.FindAllStringSubmatchIndex(template, -1) {
		writeLiteral(&output, template[start:match[0]], locale)
		value := values[template[match[2]:match[3]]]
		if locale == "ar-XB" {
			output.WriteRune('\u2068') // first strong isolate for unmodified parameters
		}
		output.WriteString(strings.Map(safeDisplayRune, value))
		if locale == "ar-XB" {
			output.WriteRune('\u2069')
		}
		start = match[1]
	}
	writeLiteral(&output, template[start:], locale)
	switch locale {
	case "en-XA":
		for range utf8.RuneCountInString(template) / 4 {
			output.WriteRune('～')
		}
		output.WriteRune('］')
	case "ar-XB":
		output.WriteRune('\u2069')
	}
	return output.String()
}

func safeDisplayRune(r rune) rune {
	if unicode.IsControl(r) || (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') {
		return '\ufffd'
	}
	return r
}

var accents = strings.NewReplacer("a", "á", "e", "é", "i", "í", "o", "ó", "u", "ú",
	"A", "Á", "E", "É", "I", "Í", "O", "Ó", "U", "Ú")

func writeLiteral(out *strings.Builder, literal, locale string) {
	if locale == "en-XA" {
		literal = accents.Replace(literal)
	}
	out.WriteString(literal)
}
