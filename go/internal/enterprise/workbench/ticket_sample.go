package workbench

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func ticketTime(minute int) time.Time { return time.Date(2026, 12, 20, 12, minute, 0, 0, time.UTC) }

// Both plans are compiled synthetic allowlists. Never construct an
// authorization from an uploaded issue or from arbitrary workspace cases.
func ticketPolicy(paired bool) ticket.Policy {
	scope := catalog.Scope{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim"}
	p := ticket.Policy{Scope: scope, Issue: ticket.Issue{SiteRef: "demo-eu", ProjectID: "10001", IssueID: "7001"},
		Plan:           ticket.Plan{ID: "mcp-rollout", Revision: 3},
		Window:         catalog.Window{KnownAt: ticketTime(6), ValidFrom: ticketTime(6), ValidUntil: ticketTime(60)},
		GrantAuthority: "ticket-governance", PermitRef: "ticket-audit-7001", ReaderRef: "independent-ticket-export",
		EventSource: "urn:catchclaw:synthetic:ticket:demo-eu"}
	targets := []string{"mcp-live", "mcp-secondary", "mcp-unknown"}
	round := uint64(1)
	if paired {
		p.Issue.IssueID = "7002"
		p.Plan.ID, p.PermitRef = "mcp-followup", "ticket-audit-7002"
		p.Window.KnownAt, p.Window.ValidFrom = ticketTime(31), ticketTime(31)
		targets = []string{"mcp-live", "support-mcp"}
		round = 2
	}
	for _, name := range targets {
		key := caseKey{Scope: scoped(scope.TenantID, scope.Region, ingest.Scope{Environment: scope.Environment, Connector: "dependency-inventory"}),
			Kind: "supply", Subject: name, Context: "DEMO-MCP-01", Slot: "primary", Binding: name + "-v1",
			Origin: ingest.SupplyComponent{Kind: "mcp_service", Publisher: "cirrus", Product: "catalog-mcp", Origin: "registry-b"}}
		target := ticket.Target{DeploymentID: name, OwnerRef: "owner-" + name, Round: round, ChangeRef: "upgrade-" + name,
			Revision: "runtime-upgraded", Version: "1.3.1", CheckRef: "dependency-smoke"}
		if paired {
			target.ChangeRef, target.Revision = "repeat-upgrade-"+name, "runtime-followup"
		}
		if name == "support-mcp" {
			key = caseKey{Scope: scoped(scope.TenantID, scope.Region, ingest.Scope{Environment: scope.Environment, Connector: "public-ingress"}),
				Kind: "ingress", Subject: name, Binding: "support-mcp-binding-v1", Route: "support-mcp.entry.example"}
			target = ticket.Target{DeploymentID: "deployment-support-mcp", OwnerRef: "team-support-mcp", Round: round,
				ChangeRef: "restore-support-gateway", Revision: "gateway-v4"}
		}
		target.Kind, target.Connector, target.BindingID = key.Kind, key.Scope.Connector, key.Binding
		target.CaseID, _ = key.id()
		p.Plan.Targets = append(p.Plan.Targets, target)
	}
	return p
}

func ticketFixture(scenario string) (ticket.Input, error) {
	p := ticketPolicy(scenario == "paired")
	ref, err := evidence.HashValue(p.Plan)
	if err != nil {
		return ticket.Input{}, err
	}
	bind := ticket.Binding{Issue: p.Issue, PlanRef: ref}
	observation := func(id string) ticket.Observation {
		return ticket.Observation{Binding: bind, ReaderRef: p.ReaderRef, EvidenceRef: id, At: ticketTime(40), KnownAt: ticketTime(41)}
	}
	in := ticket.Input{Schema: ticket.InputSchema, Mode: "synthetic", Scope: p.Scope, At: ticketTime(42), KnownAt: ticketTime(55), Plan: p.Plan,
		Permit:  ticket.Permit{Window: p.Window, Binding: bind, AuthorityRef: p.GrantAuthority, EvidenceRef: p.PermitRef},
		History: &ticket.History{Observation: observation("status-history")}}
	changes := []ticket.Change{
		{Transition: ticket.Transition{ID: "history-100", From: "10000", To: "10001"}, At: ticketTime(33)},
		{Transition: ticket.Transition{ID: "history-101", From: "10001", To: "10002", Resolution: "20001"}, At: ticketTime(38)},
	}
	if scenario == "late" {
		changes = append(changes, ticket.Change{Transition: ticket.Transition{ID: "history-102", From: "10002", To: "10003"}, At: ticketTime(39)})
	}
	for i, c := range changes {
		event := ticket.Event{SpecVersion: "1.0", ID: "notice-" + c.ID, Source: p.EventSource, Type: "org.catchclaw.synthetic.ticket.status.v1",
			Subject: "issue/" + p.Issue.IssueID, Time: c.At, ContentType: "application/json", Data: ticket.Data{Binding: bind, Transition: c.Transition}}
		in.Deliveries = append(in.Deliveries, ticket.Delivery{Event: event, ReceivedAt: c.At.Add(time.Minute)})
		in.History.Pages = append(in.History.Pages, ticket.Page{Start: i, Total: len(changes), Last: i+1 == len(changes), Changes: []ticket.Change{c}})
	}
	last := changes[len(changes)-1]
	in.Readback = &ticket.Readback{Observation: observation("status-readback"), ChangeID: last.ID, UpdatedAt: last.At, StatusID: last.To, Resolution: last.Resolution}
	switch scenario {
	case "default", "rollback", "paired":
	case "late":
		in.Deliveries[1].ReceivedAt = ticketTime(54)
		in.Deliveries[1], in.Deliveries[2] = in.Deliveries[2], in.Deliveries[1]
	case "duplicate":
		d := in.Deliveries[1]
		d.ReceivedAt = ticketTime(54)
		in.Deliveries = append(in.Deliveries, d)
		d.Event.ID = "notice-redelivery"
		in.Deliveries = append(in.Deliveries, d)
	case "conflict":
		d := in.Deliveries[1]
		d.Event.Data.Resolution = "20002"
		in.Deliveries = append(in.Deliveries, d)
	case "missing":
		in.History.Pages = in.History.Pages[1:]
	case "missing-readback":
		in.Readback = nil
	case "moved":
		in.Readback.ProjectID = "10002"
	case "revoked":
		in.Permit.RevokedAt, in.Permit.RevocationKnownAt = ticketTime(40), ticketTime(54)
	case "expired":
		in.Permit.ValidUntil = in.At
	case "stale-plan":
		in.Plan.Revision--
	default:
		return ticket.Input{}, errors.New("unknown synthetic ticket exercise")
	}
	return in, nil
}

func ticketScenario(scenario string) ([]byte, error) {
	in, err := ticketFixture(scenario)
	if err != nil {
		return nil, err
	}
	bundle := ticketBundle{Schema: ticketBundleSchema, Mode: "synthetic"}
	bundle.Exchange, err = json.Marshal(in)
	if err != nil {
		return nil, err
	}
	var files []Artifact
	if scenario == "paired" {
		var inputs map[string][]byte
		files, inputs, err = caseImpactExercise()
		bundle.Assets, bundle.Delegation, bundle.Impact = inputs["catalog"], inputs["delegation"], inputs["impact"]
	} else {
		stage := "upgrade"
		if scenario == "rollback" {
			stage = "rollback"
		}
		files, err = exercise(stage)
	}
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		bundle.Reports = append(bundle.Reports, file.Raw)
	}
	return json.MarshalIndent(bundle, "", "  ")
}
