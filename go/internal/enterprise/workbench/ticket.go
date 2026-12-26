package workbench

import (
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const ticketBundleSchema = "catchclaw.ticket-bundle/v1"

// This self-contained input is CLI-only. An interactive comparison can
// supply just Exchange and must refer to the active workspace evidence.
type ticketBundle struct {
	Schema     string            `json:"schema"`
	Mode       string            `json:"mode"`
	Exchange   json.RawMessage   `json:"exchange"`
	Reports    []json.RawMessage `json:"reports"`
	Assets     json.RawMessage   `json:"assets,omitempty"`
	Delegation json.RawMessage   `json:"delegation,omitempty"`
	Impact     json.RawMessage   `json:"impact,omitempty"`
}

func ticketModule() module {
	return module{sample: func() []byte { raw, _ := ticketScenario("default"); return raw }, scenario: ticketScenario, transient: true,
		evaluate: func(raw []byte, _ snapshot) (analysis, error) {
			r, err := evaluateTicketBundle(raw)
			if err != nil {
				return analysis{}, err
			}
			return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r}, nil
		}}
}

func ticketScope() boundary {
	s := ticketPolicy(false).Scope
	return boundary{s.TenantID, s.Region, s.Environment}
}

func evaluateTicketBundle(raw []byte) (ticket.Report, error) {
	var b ticketBundle
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &b) != nil ||
		b.Schema != ticketBundleSchema || b.Mode != "synthetic" || len(b.Exchange) == 0 || len(b.Exchange) > ticket.MaxBytes ||
		len(b.Reports) == 0 || len(b.Reports) > maxReports {
		return ticket.Report{}, errors.New("expected one bounded synthetic ticket bundle")
	}
	actual, e1 := evidence.HashJSON(raw)
	expected, e2 := evidence.HashValue(b)
	if e1 != nil || e2 != nil || actual != expected {
		return ticket.Report{}, errors.New("unexpected ticket bundle fields")
	}
	files := make([]Artifact, 0, len(b.Reports))
	for i, data := range b.Reports {
		files = append(files, Artifact{Filename: fmt.Sprintf("ticket-case-%d.json", i+1), Raw: data})
	}
	var w snapshot
	var err error
	if b.Assets != nil || b.Delegation != nil || b.Impact != nil {
		w, err = caseImpactSnapshot(files, b.Assets, b.Delegation)
		if err == nil {
			var pair analysis
			pair, err = resolveCaseImpact(b.Impact, w)
			if err == nil {
				err = pair.bindInput(impactModule(), b.Impact)
			}
			if err == nil {
				w.analyses["impact"] = pair
			}
		}
	} else {
		w, err = (snapshot{}).merge(files)
	}
	if err != nil {
		return ticket.Report{}, errors.New("invalid original reports or paired case impact evidence")
	}
	scope := ticketScope()
	for _, c := range w.Cases {
		if !scope.allows(c.Scope) {
			return ticket.Report{}, ticket.ErrScope
		}
	}
	return w.reconcileTicket(b.Exchange, principal{})
}
