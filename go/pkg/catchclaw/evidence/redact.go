package evidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Redaction classes name what was removed without reproducing it. They are
// recorded on the item so a reviewer can judge how much of the evidence they
// are not seeing.
const (
	ClassPrivateKey = "private_key"
	ClassBearer     = "bearer_token"
	ClassJWT        = "jwt"
	ClassAPIKey     = "api_key"
	ClassSecret     = "secret_assignment"
	ClassUserPath   = "user_path"
)

type redactor struct {
	class    string
	pattern  *regexp.Regexp
	template string
}

// Credential keys are matched with an alternation over word fragments rather
// than a single literal so the source stays free of secret-looking strings.
var redactors = []redactor{
	{
		class:    ClassPrivateKey,
		pattern:  regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		template: "[REDACTED:private_key]",
	},
	{
		class:    ClassJWT,
		pattern:  regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b`),
		template: "[REDACTED:jwt]",
	},
	{
		class:    ClassBearer,
		pattern:  regexp.MustCompile(`(?i)\b(bearer|basic|digest)\s+[:=]?\s*[A-Za-z0-9._\-\/+=]{12,}`),
		template: "$1 [REDACTED:bearer_token]",
	},
	{
		class:    ClassAPIKey,
		pattern:  regexp.MustCompile(`\b(?:sk|pk|rk|ghp|xoxb)[-_][A-Za-z0-9]{12,}\b`),
		template: "[REDACTED:api_key]",
	},
	{
		class:    ClassSecret,
		pattern:  regexp.MustCompile(`(?i)\b(pass(?:word|wd|phrase)|secret|client_secret|access_key|secret_key|authorization|session_token|api_?key)\b(\s*[:=]\s*)("[^"]*"|[^\s,;}\]]+)`),
		template: "$1$2[REDACTED:secret_assignment]",
	},
	{
		class:    ClassUserPath,
		pattern:  regexp.MustCompile(`(?i)([A-Za-z]:[\\/]Users[\\/]|/Users/|/home/)([^\\/"'\s]+)`),
		template: "$1[REDACTED:user]",
	},
}

// RedactText removes credential-shaped material and reports which classes were
// applied. It is deliberately conservative: it only matches structures that
// look like secrets, because silently rewriting evidence is worse than leaving
// a false positive in a bundle.
func RedactText(text string) (string, []string) {
	var classes []string
	out := text
	for _, r := range redactors {
		if r.pattern.MatchString(out) {
			classes = append(classes, r.class)
		}
		out = r.pattern.ReplaceAllString(out, r.template)
	}
	return out, classes
}

// RedactJSON walks a JSON document and redacts every string leaf, returning the
// rewritten document and one Redaction per affected location.
func RedactJSON(raw []byte) ([]byte, []Redaction, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, nil, fmt.Errorf("evidence: redact JSON: %w", err)
	}
	redactions := map[string]*Redaction{}
	redacted := redactValue(value, "", redactions)
	out, err := MarshalValue(redacted)
	if err != nil {
		return nil, nil, err
	}
	list := make([]Redaction, 0, len(redactions))
	for _, entry := range redactions {
		list = append(list, *entry)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Location < list[j].Location })
	return out, list, nil
}

// MarshalValue encodes a decoded JSON tree compactly without HTML escaping.
func MarshalValue(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, fmt.Errorf("evidence: marshal value: %w", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func redactValue(value any, path string, redactions map[string]*Redaction) any {
	switch typed := value.(type) {
	case string:
		redacted, classes := RedactText(typed)
		for _, class := range classes {
			record := redactions[path]
			if record == nil {
				record = &Redaction{Class: class, Location: displayPath(path), Reason: "credential-shaped material removed by collector"}
				redactions[path] = record
			} else if !strings.Contains(record.Class, class) {
				record.Class = record.Class + "+" + class
			}
		}
		return redacted
	case map[string]any:
		for key, element := range typed {
			typed[key] = redactValue(element, path+"/"+escapePointer(key), redactions)
		}
		return typed
	case []any:
		for index, element := range typed {
			typed[index] = redactValue(element, fmt.Sprintf("%s/%d", path, index), redactions)
		}
		return typed
	default:
		return value
	}
}

func displayPath(pointer string) string {
	if pointer == "" {
		return "/"
	}
	return pointer
}

func escapePointer(key string) string {
	replaced := strings.ReplaceAll(key, "~", "~0")
	return strings.ReplaceAll(replaced, "/", "~1")
}

// RedactPayload applies text and JSON redaction to an item payload, records the
// transformation in lineage, and recomputes the digest so the sealed item
// describes the bytes a reviewer can actually re-verify.
func (i *Item) RedactPayload() error {
	if i.Payload == nil {
		return nil
	}
	changed := false
	if len(i.Payload.Inline) > 0 {
		redacted, redactions, err := RedactJSON(i.Payload.Inline)
		if err != nil {
			return err
		}
		if len(redactions) > 0 {
			i.Payload.Inline = redacted
			i.Redactions = append(i.Redactions, redactions...)
			changed = true
		}
	}
	if i.Payload.Text != "" {
		redacted, classes := RedactText(i.Payload.Text)
		if len(classes) > 0 {
			i.Payload.Text = redacted
			for _, class := range classes {
				i.Redactions = append(i.Redactions, Redaction{Class: class, Location: "payload.text", Reason: "credential-shaped material removed by collector"})
			}
			changed = true
		}
	}
	if !changed {
		return nil
	}
	i.Lineage.Transforms = append(i.Lineage.Transforms, "redact")
	digest, size, err := i.Payload.Digest("")
	if err != nil {
		return err
	}
	i.Payload.Hash = digest
	i.Payload.Size = size
	return nil
}
