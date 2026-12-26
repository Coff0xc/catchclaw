// Package inspection evaluates the three additional checks in the local
// scheduled exercise. It has no transport, persistence or publication rights.
package inspection

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

//go:embed payments.json
var payments []byte

const (
	Tenant             = "example-enterprise"
	Region             = "eu-demo"
	Environment        = "prod-sim"
	paymentConnector   = "payments-shift"
	componentConnector = "dependency-inventory"
	task               = "PAY-421"
	advisory           = "DEMO-MCP-01"
	maxAge             = time.Hour
	maxBundle          = 256 << 10
)

var (
	errPlan          = errors.New("invalid synthetic inspection plan")
	accessTargets    = [...]string{"payments-agent", "returns-assistant"}
	componentTargets = [...]string{"mcp-live", "mcp-secondary", "mcp-unknown"}
)

type material struct {
	Policy  json.RawMessage   `json:"policy"`
	Exports []json.RawMessage `json:"exports"`
	// Supplied with the component exercise. A requested change does not
	// establish either an effective version or an approved closure.
	Changes []json.RawMessage `json:"changes,omitempty"`
}

type sourceSet struct {
	policy  ingest.Policy
	batches []ingest.Batch
}

// Plan owns its normalized inputs. Callers can only select cutoffs.
type Plan struct {
	payment, component sourceSet
	digest             string
}

// Preview is a copy. The targets are an independent denominator even if
// a later source omits a deployment or no longer resolves a binding.
type Preview struct {
	Revision           string    `json:"revision"`
	PermissionTargets  []string  `json:"permission_targets"`
	ComponentTargets   []string  `json:"component_targets"`
	Task               string    `json:"task"`
	Advisory           string    `json:"advisory"`
	PaymentConnector   string    `json:"payment_connector"`
	ComponentConnector string    `json:"component_connector"`
	PaymentAt          time.Time `json:"payment_at"`
	LifetimeMS         int64     `json:"lifetime_ms"`
}

func (p *Plan) Preview() Preview {
	return Preview{
		Revision: p.digest, PermissionTargets: append([]string(nil), accessTargets[:]...),
		ComponentTargets: append([]string(nil), componentTargets[:]...), Task: task, Advisory: advisory,
		PaymentConnector: paymentConnector, ComponentConnector: componentConnector,
		PaymentAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), LifetimeMS: maxAge.Milliseconds(),
	}
}

// New takes the operator's bundled supply exports. No part of this plan
// can be selected by a case upload, an endpoint name or a receipt.
func New(supply []byte) (*Plan, error) {
	return build(payments, supply)
}

func build(payment, supply []byte) (*Plan, error) {
	p := new(Plan)
	var err error
	p.payment, err = readSources(payment, paymentConnector)
	if err != nil {
		return nil, err
	}
	p.component, err = readSources(supply, componentConnector)
	if err != nil {
		return nil, err
	}
	p.digest, err = evidence.HashValue(struct {
		Schema    string
		Preview   Preview
		Payment   json.RawMessage
		Component json.RawMessage
	}{"catchclaw.inspection-plan/v1", p.Preview(), payment, supply})
	if err != nil {
		return nil, err
	}
	return p, nil
}

// The plan is local and closed. A different operator registration requires
// a new plan. Missing exports from a registered source are evaluated below.
func expectedSources(connector string) map[string][2]string {
	if connector == paymentConnector {
		return map[string][2]string{
			"directory":             {ingest.DirectorySchema, "operations-registry"},
			"approved-tasks":        {ingest.TasksSchema, "access-office"},
			"effective-permissions": {ingest.PermissionsSchema, "access-runtime"},
			"task-instances":        {ingest.BehaviorTasksSchema, "workflow-log"},
			"business-approvals":    {ingest.BehaviorGrantsSchema, "finance-controls"},
			"tool-runtime":          {ingest.BehaviorInvocationsSchema, "refund-service"},
			"business-ledger":       {ingest.BehaviorLedgerSchema, "payments-ledger"},
		}
	}
	return map[string][2]string{
		"inventory": {ingest.SupplyInventorySchema, "asset-team"},
		"runtime":   {ingest.SupplyRuntimeSchema, "platform-team"},
		"advisory":  {ingest.SupplyAdvisorySchema, "vendor-assurance"},
		"business":  {ingest.SupplyBusinessSchema, "business-assurance"},
	}
}

func readSources(raw []byte, connector string) (sourceSet, error) {
	var m material
	if len(raw) > maxBundle || ingest.DecodeDocument(raw, &m) != nil || len(m.Exports) > 32 || len(m.Changes) > 8 {
		return sourceSet{}, fmt.Errorf("%w: %s envelope", errPlan, connector)
	}
	policy, err := ingest.ParsePolicy(m.Policy)
	if err != nil || policy.TenantID != Tenant || policy.Region != Region || policy.DataClass != "synthetic" ||
		policy.Purpose != "risk_assessment" || len(policy.Sources) > 16 {
		return sourceSet{}, fmt.Errorf("%w: %s policy", errPlan, connector)
	}
	scope := ingest.Scope{Environment: Environment, Connector: connector}
	sources := expectedSources(connector)
	if len(policy.Sources) != len(sources) {
		return sourceSet{}, errPlan
	}
	for _, s := range policy.Sources {
		if s.Scope != scope || sources[s.ID] != [2]string{s.Schema, s.AuthorityRef} {
			return sourceSet{}, fmt.Errorf("%w: %s source registration", errPlan, connector)
		}
	}
	if connector == paymentConnector && (len(policy.CaseOwners) != 1 || policy.CaseOwnerFor(scope) != "team-payments") {
		return sourceSet{}, fmt.Errorf("%w: %s payment accountability", errPlan, connector)
	}
	out := sourceSet{policy: policy}
	seen := map[string]bool{}
	for i, export := range m.Exports {
		var header struct {
			Source string    `json:"source_id"`
			End    time.Time `json:"ended_at"`
		}
		if json.Unmarshal(export, &header) != nil || header.End.IsZero() {
			return sourceSet{}, fmt.Errorf("%w: %s export header", errPlan, connector)
		}
		route, err := policy.Authorize(header.Source, Region)
		if err != nil {
			return sourceSet{}, fmt.Errorf("%w: %s source authorization", errPlan, connector)
		}
		// This sealed fixture uses the export end as the earliest time a
		// reader could have received the source. No host clock is consulted.
		batch, err := ingest.Normalize(route, export, header.End)
		if err != nil || batch.Run.StartedAt == nil || batch.Run.EndedAt == nil || seen[batch.Run.RunID] {
			return sourceSet{}, fmt.Errorf("%w: %s export %d", errPlan, connector, i)
		}
		seen[batch.Run.RunID] = true
		out.batches = append(out.batches, batch)
	}
	return out, nil
}
