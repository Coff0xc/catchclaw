package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ledger"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/i18n"
)

func runRiskShow(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk show", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	flags := addRiskScopeFlags(set)
	lang := set.String("lang", "", "Display language, for example en or zh-Hans")
	historyID := set.String("history", "", "Show the immutable event history for a case ID")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 {
		return errors.New("unexpected case view arguments")
	}
	query, _, root, err := flags.open(false)
	if err != nil {
		return err
	}
	defer root.Close()
	book, err := ledger.Open(root, risk.ScopeFor(query))
	if err != nil {
		return err
	}
	if *historyID != "" {
		if *lang != "" {
			return errors.New("case history is available as machine-readable JSON")
		}
		_, history, err := book.History(*historyID)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(history)
	}
	state, err := book.Load()
	if err != nil {
		return err
	}
	if *lang == "" {
		return json.NewEncoder(output).Encode(state)
	}
	return renderCases(*lang, state, output, diagnostics)
}

func renderCases(lang string, state ledger.State, out, diagnostics io.Writer) error {
	catalog, err := i18n.Load()
	if err != nil {
		return err
	}
	render := func(key, reason, id string, count int) error {
		params := map[string]json.RawMessage{"count": json.RawMessage(strconv.Itoa(count))}
		if id != "" {
			encoded, err := json.Marshal(id)
			if err != nil {
				return err
			}
			params["case_id"] = encoded
		}
		display, err := catalog.Render(lang, i18n.Message{ReasonCode: reason, MessageKey: key, Params: params})
		if err != nil {
			return err
		}
		if display.Fallback != "" {
			if _, err := fmt.Fprintf(diagnostics, "risk show uses %s (%s)\n", display.Language, display.Fallback); err != nil {
				return err
			}
		}
		_, err = fmt.Fprintln(out, display.Text)
		return err
	}
	open := 0
	for _, c := range state.Cases {
		if c.State != "verified_closed" {
			open++
		}
	}
	if err := render("risk.ledger.open", "OPEN_CASES", "", open); err != nil {
		return err
	}
	for _, c := range state.Cases {
		if c.State == "verified_closed" {
			continue
		}
		if err := render("risk.case.affected", "AFFECTED_DEPLOYMENTS", c.ID, len(c.Affected)); err != nil {
			return err
		}
		if len(c.Protected) != 0 {
			if err := render("risk.case.protected", "PROTECTED_DEPENDENCIES", c.ID, len(c.Protected)); err != nil {
				return err
			}
		}
		missing := 0
		for _, d := range c.Affected {
			if d.State == "needs_evidence" {
				missing++
			}
		}
		if missing != 0 {
			if err := render("risk.case.review", "NEEDS_EVIDENCE", c.ID, missing); err != nil {
				return err
			}
		}
	}
	return nil
}
