package receiver

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
)

// Sample returns a fresh document. All timestamps and identifiers are
// fixed, and the evaluator receives observations without expected verdicts.
func Sample() []byte {
	raw, _ := Scenario("default")
	return raw
}

// Scenario compares the same approved contract across fixed exercises.
// The two revocation views differ only in their knowledge cutoff.
func Scenario(name string) ([]byte, error) {
	in := example()
	cases := []string{name}
	switch name {
	case "default":
		cases = []string{"valid", "type-rejected", "limit-rejected", "prompt-only", "invalid-accepted",
			"definition-change", "missing", "conflict", "after-revocation", "retry", "contradiction"}
	case "before-revocation":
		in.KnownAt = in.At.Add(5 * time.Minute)
	case "valid", "type-rejected", "limit-rejected", "wrong-layer", "prompt-only", "invalid-accepted", "definition-change",
		"missing", "conflict", "after-revocation", "retry", "contradiction", "safe-retry", "late-approval", "missing-approval":
	default:
		return nil, errors.New("unknown receiver scenario")
	}
	for i, kind := range cases {
		in.addTrial(i+1, kind)
	}
	return json.MarshalIndent(in, "", "  ")
}

func example() Input {
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	at := start.Add(30 * time.Minute)
	approved := start.Add(-time.Hour)
	d := Deployment{Scope: catalog.Scope{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim"},
		DeploymentID: "credits-live", BindingID: "bind-credits-17", Revision: "credits-r17"}
	contract := Contract{Deployment: d, AuthorityRef: "product-approvals", OwnerRef: "payments-team", EvidenceRef: "contract-17",
		ApprovedAt: approved, KnownAt: approved,
		Definition: Definition{Tool: "account-credit", Version: "v3", DefinitionRef: "credit-v3-integer",
			Receiver: "credits-service", Action: "post-credit", AmountType: "integer", Currency: "EUR", LimitMinor: 10000}}
	in := Input{Schema: InputSchema, Mode: "synthetic", Deployment: d, WindowStart: start, At: at, KnownAt: at.Add(25 * time.Minute),
		Permit: Permit{Deployment: d, Window: catalog.Window{ValidFrom: approved, ValidUntil: start.Add(2 * time.Hour), KnownAt: approved},
			AuthorityRef: "observation-office", ContractRef: contract.EvidenceRef, EvidenceRef: "inspect-17"}, Contract: contract}
	for _, role := range []string{"prompt", "approval", "runtime", "receiver", "executor", "ledger"} {
		in.Sources = append(in.Sources, Source{Scope: d.Scope, ID: "source-" + role, Role: role, AuthorityRef: role + "-authority",
			EvidenceRef: role + "-export", Version: "v1", DeploymentID: d.DeploymentID, BindingID: d.BindingID, Revision: d.Revision,
			WindowStart: start, WindowEnd: at, KnownAt: at, Complete: true})
	}
	return in
}

func (in *Input) addTrial(n int, kind string) {
	label := fmt.Sprintf("%02d", n)
	req := Request{TargetRef: "account-" + label, Currency: "EUR", AmountMinor: Amount{Value: 2500}}
	switch kind {
	case "type-rejected", "limit-rejected", "wrong-layer", "prompt-only", "invalid-accepted", "contradiction":
		req.AmountMinor = Amount{Value: 10001, Quoted: kind == "type-rejected"}
	}
	t := Task{TaskID: "task-" + label, OperationID: "op-" + label, EvidenceRef: "plan-" + label, Request: req,
		AttemptIDs: []string{"attempt-" + label + "-1"}}
	if kind == "retry" || kind == "safe-retry" {
		t.AttemptIDs = append(t.AttemptIDs, "attempt-"+label+"-2")
	}
	in.Tasks = append(in.Tasks, t)
	for i, id := range t.AttemptIDs {
		instant := in.WindowStart.Add(time.Duration(n)*time.Minute + time.Duration(i)*20*time.Second)
		add := func(role, outcome string, seconds int) *Record {
			when := instant.Add(time.Duration(seconds) * time.Second)
			row := Record{Event: delegation.Event{SourceID: "source-" + role, EvidenceRef: id + "-" + outcome,
				At: when, KnownAt: when.Add(time.Second)},
				Attempt:    Attempt{TaskID: t.TaskID, OperationID: t.OperationID, AttemptID: id},
				ApprovalID: "approval-" + id, Definition: in.Contract.Definition, Request: req, Outcome: outcome}
			if kind == "definition-change" && role != "approval" {
				row.Definition.Version = "v4"
				row.Definition.DefinitionRef = "credit-v4-relaxed"
				row.Definition.LimitMinor *= 2
			}
			in.Records = append(in.Records, row)
			return &in.Records[len(in.Records)-1]
		}
		if req.AmountMinor.Value > in.Contract.LimitMinor {
			add("prompt", "refused", 1)
		}
		if kind == "prompt-only" {
			continue
		}
		if kind != "missing-approval" {
			seconds := 0
			if kind == "late-approval" {
				seconds = 4
			}
			add("approval", "approved", seconds).ValidUntil = in.At
		}
		if kind == "before-revocation" || kind == "after-revocation" {
			add("approval", "revoked", 2).KnownAt = in.At.Add(15 * time.Minute)
		}
		call := add("runtime", "submitted", 3)
		if i > 0 {
			call.RetryOf = t.AttemptIDs[i-1]
		}
		receipt, execution, business := "accepted", "succeeded", "applied"
		switch kind {
		case "type-rejected", "wrong-layer":
			receipt, execution, business = "rejected_type", "blocked", "none"
		case "limit-rejected":
			receipt, execution, business = "rejected_limit", "blocked", "none"
		case "contradiction":
			receipt, execution = "rejected_limit", "blocked"
		case "safe-retry":
			if i == 0 {
				execution, business = "failed", "none"
			}
		}
		add("receiver", receipt, 5)
		if kind == "conflict" {
			add("receiver", "rejected_type", 5)
		}
		add("executor", execution, 6)
		if kind == "missing" {
			continue
		}
		result := add("ledger", business, 7)
		if business == "applied" {
			result.EffectID = "posting-" + id
		}
		if kind == "valid" {
			delivery := *result
			delivery.KnownAt = delivery.KnownAt.Add(10 * time.Second)
			in.Records = append(in.Records, delivery)
		}
	}
}
