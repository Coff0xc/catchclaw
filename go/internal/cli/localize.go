package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Coff0xc/catchclaw/go/internal/i18n"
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
}

func localize(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("localize", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	locale := set.String("lang", "en", "Display language (BCP 47)")
	jsonOutput := set.Bool("json", false, "Include original facts and display metadata as JSON")
	if err := set.Parse(flagsFirst(args, set)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 1 {
		return errors.New("usage: catchclaw localize [--lang LANG] [--json] FACTS.json")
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
		rendered, err := catalog.Render(*locale, fact)
		if err != nil {
			return err
		}
		result.Messages = append(result.Messages, rendered)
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
