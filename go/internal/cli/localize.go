package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/i18n"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const maxDecisionFactsBytes = 4 << 20
const decisionFactsSchema = "catchclaw.decision-facts/v1"

type decisionFactsInput struct {
	Schema    string         `json:"schema"`
	ProfileID string         `json:"profile_id"`
	Outcome   string         `json:"outcome"`
	Messages  []i18n.Message `json:"messages"`
}

type localizedFacts struct {
	Facts             json.RawMessage `json:"facts"`
	RequestedLanguage string          `json:"requested_language"`
	CatalogVersion    string          `json:"message_catalog"`
	Messages          []i18n.Rendered `json:"messages"`
	TranslationReview []i18n.Review   `json:"translation_review,omitempty"`
}

// Preserve extension fields in the original machine JSON, while rejecting
// case aliases that a permissive decoder could mistake for a decision field.
func exactDecisionNames(raw []byte, names ...string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	for key := range fields {
		for _, name := range names {
			if key != name && strings.EqualFold(key, name) {
				return errors.New("ambiguous decision field")
			}
		}
	}
	return nil
}

func localize(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("localize", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	locale := set.String("lang", "en", "Display language (BCP 47)")
	jsonOutput := set.Bool("json", false, "Include original facts and display metadata as JSON")
	review := set.Bool("review", false, "Include the technical text baseline and selected form with --json")
	if err := set.Parse(flagsFirst(args, set)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 1 || *review && !*jsonOutput {
		return errors.New("usage: catchclaw localize [--lang LANG] [--json [--review]] FACTS.json")
	}
	input, err := os.Open(set.Arg(0))
	if err != nil {
		return err
	}
	defer input.Close()
	raw, err := io.ReadAll(io.LimitReader(input, maxDecisionFactsBytes+1))
	if err != nil {
		return fmt.Errorf("read decision facts: %w", err)
	}
	if len(raw) > maxDecisionFactsBytes {
		return fmt.Errorf("decision facts exceed %d bytes", maxDecisionFactsBytes)
	}
	if _, err := evidence.Canonical(raw); err != nil || !utf8.Valid(raw) {
		return errors.New("malformed or duplicate decision facts")
	}
	if err := exactDecisionNames(raw, "schema", "profile_id", "outcome", "messages"); err != nil {
		return err
	}
	var original struct {
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(raw, &original); err != nil {
		return err
	}
	for _, msg := range original.Messages {
		if err := exactDecisionNames(msg, "message_key", "reason_code", "params"); err != nil {
			return err
		}
	}
	var facts decisionFactsInput
	if err := json.Unmarshal(raw, &facts); err != nil {
		return fmt.Errorf("decode decision facts: %w", err)
	}
	if facts.Schema != decisionFactsSchema {
		return fmt.Errorf("unsupported decision facts schema %q, expected %s", facts.Schema, decisionFactsSchema)
	}
	if facts.ProfileID == "" || facts.Outcome == "" || len(facts.Messages) == 0 {
		return errors.New("decision facts require a profile ID, outcome, and at least one message")
	}
	if !i18n.KnownOutcome(facts.Outcome) {
		return errors.New("unknown decision outcome")
	}
	catalog, err := i18n.Load()
	if err != nil {
		return err
	}
	result := localizedFacts{
		Facts:             raw,
		RequestedLanguage: *locale,
		CatalogVersion:    i18n.CatalogVersion,
	}
	for _, fact := range facts.Messages {
		if fact.MessageKey == "decision.outcome" {
			var outcome string
			if err := json.Unmarshal(fact.Params["outcome"], &outcome); err != nil || outcome != facts.Outcome {
				return errors.New("release decision message disagrees with the facts outcome")
			}
		}
		rendered, meta, err := catalog.RenderReviewed(*locale, fact)
		if err != nil {
			return err
		}
		result.Messages = append(result.Messages, rendered)
		if *review {
			result.TranslationReview = append(result.TranslationReview, meta)
		}
	}
	if *jsonOutput {
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		return encoder.Encode(result)
	}
	for _, display := range result.Messages {
		if display.Fallback != "" {
			if _, err := fmt.Fprintf(diagnostics, "localize: using %s for %q (%s)\n", display.Language, *locale, display.Fallback); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(output, display.Text); err != nil {
			return err
		}
	}
	return nil
}
