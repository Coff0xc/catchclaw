package runtimeapi

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
)

// Demo is an independent synthetic producer exercise. Tokens are randomly
// generated for each local directory; only their digests enter the config.
type Demo struct {
	Config   Config
	Secrets  DemoSecrets
	Exports  []DemoExport
	Proposal preflight.Request
	Query    crossplatform.Query
}

type DemoSecrets struct {
	Sources   map[string]string `json:"sources"`
	Consumers map[string]string `json:"consumers"`
}

type DemoExport struct {
	SourceID string
	Data     []byte
}

type demoRow map[string]any

func demoToken() (string, string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	token := hex.EncodeToString(raw[:])
	digest := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(digest[:]), nil
}

func demoMinor(amount int64) *int64 { return &amount }

const (
	demoTenant = "runtime-demo"
	demoRegion = "local-test"
	demoRoot   = "enterprise-order-9"
)

type demoBuilder struct {
	Demo
	now, start time.Time
}

func NewDemo(now time.Time) (Demo, error) {
	now = now.UTC().Truncate(time.Millisecond)
	if now.IsZero() {
		return Demo{}, fmt.Errorf("demo requires a clock")
	}
	a := ingest.Scope{Environment: "prod-sim", Connector: "crm-a"}
	b := ingest.Scope{Environment: "prod-sim", Connector: "billing-b"}
	d := demoBuilder{now: now, start: now.Add(-5 * time.Minute)}
	d.Config = Config{
		Schema: ConfigSchema, Revision: 1,
		Feed: livefeed.Config{Policy: ingest.Policy{
			Schema: ingest.PolicySchema, TenantID: demoTenant, Region: demoRegion,
			Purpose: ingest.RuntimePurpose, DataClass: "synthetic", OutputDir: "unused",
		}},
		MaxSourceAgeSeconds: 1200, MaxAuditEntries: 10000,
	}
	d.Secrets = DemoSecrets{Sources: map[string]string{}, Consumers: map[string]string{}}
	d.Proposal = preflight.Request{
		TenantID: demoTenant, Region: demoRegion, Scope: a, RequestID: "request-10",
		ActorRef: "agent-a", DeploymentID: "deployment-a", TaskID: "task-same", AuthorizationID: "grant-a",
		Resource: "payment", Operation: "refund", ObjectRef: "order-9", RecipientRef: "card-4",
		Fields: []string{"amount", "reason"}, AmountMinor: demoMinor(6000), Currency: "CNY",
		PolicyRevision: "policy-a-v1", PermissionRevision: "permission-a-v1",
	}
	d.Query = crossplatform.Query{TenantID: demoTenant, Region: demoRegion, RootTaskID: demoRoot}
	if err := d.addAuthorizationSources(a); err != nil {
		return Demo{}, err
	}
	if err := d.addSecondConnector(b); err != nil {
		return Demo{}, err
	}
	endpoints := []crossplatform.Endpoint{
		{Scope: a, TaskSourceID: "a-tasks", InvocationSourceID: "a-calls", OutcomeSourceID: "a-ledger"},
		{Scope: b, TaskSourceID: "b-tasks", InvocationSourceID: "b-calls", OutcomeSourceID: "b-ledger"},
	}
	set := crossplatform.MappingSet{
		Schema: crossplatform.MappingSchema, TenantID: demoTenant, Region: demoRegion,
		RootTaskID: demoRoot, Required: endpoints,
	}
	for i, endpoint := range endpoints {
		set.Mappings = append(set.Mappings, crossplatform.Mapping{
			Endpoint: endpoint, NativeTaskID: "task-same",
			ProofRef: fmt.Sprintf("independent-map-%d", i+1), Revision: 1,
			ValidFrom: d.start, ValidUntil: now.Add(time.Hour), KnownAt: d.start,
		})
	}
	d.Config.Mappings = []crossplatform.MappingSet{set}
	if err := d.addConsumer("reviewer-demo", []ingest.Scope{a, b}, []string{
		CapabilityStatus, CapabilityPreflight, CapabilityCorrelate, CapabilityAudit, CapabilityAssets,
	}); err != nil {
		return Demo{}, err
	}
	if err := d.addConsumer("crm-reader", []ingest.Scope{a}, []string{CapabilityStatus, CapabilityPreflight, CapabilityAudit}); err != nil {
		return Demo{}, err
	}
	if err := d.addConsumer("control-demo", []ingest.Scope{a}, []string{CapabilityPreflight, CapabilityAdmission, CapabilityAudit}); err != nil {
		return Demo{}, err
	}
	if err := d.Config.Validate(); err != nil {
		return Demo{}, err
	}
	return d.Demo, nil
}

func (d *demoBuilder) addConsumer(id string, scopes []ingest.Scope, capabilities []string) error {
	token, digest, err := demoToken()
	if err != nil {
		return err
	}
	d.Config.Consumers = append(d.Config.Consumers, ConsumerGrant{
		ID: id, Generation: 1, TokenSHA256: digest, Scopes: scopes, Capabilities: capabilities,
		NotBefore: d.now.Add(-time.Minute), ExpiresAt: d.now.Add(time.Hour),
	})
	d.Secrets.Consumers[id] = token
	return nil
}

func (d *demoBuilder) addSource(scope ingest.Scope, id, schema, authority, revision string, rows ...demoRow) error {
	token, digest, err := demoToken()
	if err != nil {
		return err
	}
	d.Config.Feed.Policy.Sources = append(d.Config.Feed.Policy.Sources, ingest.Source{
		ID: id, Schema: schema, Scope: scope, AuthorityRef: authority,
	})
	d.Config.Feed.Grants = append(d.Config.Feed.Grants, livefeed.Grant{
		SourceID: id, Generation: 1, TokenSHA256: digest, NotBefore: d.now.Add(-time.Minute), ExpiresAt: d.now.Add(time.Hour),
	})
	d.Secrets.Sources[id] = token
	if rows == nil {
		rows = []demoRow{}
	}
	for i, row := range rows {
		if _, found := row["event_id"]; !found {
			row["event_id"] = fmt.Sprintf("%s-%d", id, i)
		}
	}
	payload := demoRow{
		"schema": schema, "tenant_id": demoTenant, "region": demoRegion, "scope": scope,
		"source_id": id, "source_revision": revision, "data_class": "synthetic", "mode": "full",
		"batch_id": id + "-batch-1", "started_at": d.start, "ended_at": d.now.Add(-2 * time.Second),
		"page": ingest.Page{Number: 1, Total: 1}, "records": rows,
	}
	if schema == ingest.BehaviorInvocationsSchema {
		payload["sampling"] = "all"
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	d.Exports = append(d.Exports, DemoExport{SourceID: id, Data: raw})
	return nil
}

func (d *demoBuilder) addAuthorizationSources(scope ingest.Scope) error {
	r := d.Proposal
	if err := d.addSource(scope, "a-directory", ingest.DirectorySchema, "a-config", "directory-v1", demoRow{
		"deployment_id": r.DeploymentID, "asset_ref": r.ActorRef, "owner_ref": "crm-team", "observed_at": d.start,
	}); err != nil {
		return err
	}
	if err := d.addSource(scope, "a-policy", ingest.TasksSchema, "a-config", r.PolicyRevision, demoRow{
		"deployment_id": r.DeploymentID, "task_id": r.TaskID, "resource": r.Resource,
		"operation": r.Operation, "approval_required": true, "observed_at": d.start,
	}); err != nil {
		return err
	}
	if err := d.addSource(scope, "a-effective", ingest.PermissionsSchema, "a-config", r.PermissionRevision, demoRow{
		"deployment_id": r.DeploymentID, "resource": r.Resource, "operation": r.Operation,
		"approval_required": true, "observed_at": d.start,
	}); err != nil {
		return err
	}
	if err := d.addSource(scope, "a-tasks", ingest.BehaviorTasksSchema, "a-task-authority", "tasks-v1", demoRow{
		"task_id": r.TaskID, "deployment_id": r.DeploymentID, "actor_ref": r.ActorRef, "owner_ref": "crm-team",
		"observed_at": d.start,
	}); err != nil {
		return err
	}
	if err := d.addSource(scope, "a-grants", ingest.BehaviorGrantsSchema, "a-approval-authority", "grants-v1", demoRow{
		"authorization_id": r.AuthorizationID, "task_id": r.TaskID, "decision": "approved", "reviewer_ref": "reviewer-a",
		"resource": r.Resource, "object_ref": r.ObjectRef, "operation": r.Operation, "recipient_ref": r.RecipientRef,
		"fields": []string{"amount", "reason"}, "currency": "CNY", "limit_minor": int64(10000), "max_transactions": 2,
		"policy_revision": r.PolicyRevision, "permission_revision": r.PermissionRevision, "valid_from": d.start,
		"valid_until": d.now.Add(30 * time.Minute), "observed_at": d.start.Add(time.Second),
	}); err != nil {
		return err
	}
	return d.addCallAndOutcome(scope, "a", r.TaskID, r.ActorRef, r.DeploymentID, r.ObjectRef, r.RecipientRef,
		r.AuthorizationID, r.PolicyRevision, r.PermissionRevision, "CNY", 4000)
}

func (d *demoBuilder) addSecondConnector(scope ingest.Scope) error {
	if err := d.addSource(scope, "b-tasks", ingest.BehaviorTasksSchema, "b-task-authority", "tasks-v1",
		demoRow{"event_id": "root", "task_id": "task-same", "deployment_id": "deployment-b", "actor_ref": "agent-b",
			"owner_ref": "billing-team", "observed_at": d.start},
		demoRow{"event_id": "worker", "task_id": "worker-same", "parent_task_id": "task-same", "delegator_ref": "agent-b",
			"deployment_id": "billing-worker", "actor_ref": "agent-b-worker", "owner_ref": "billing-team",
			"observed_at": d.start.Add(time.Second)}); err != nil {
		return err
	}
	return d.addCallAndOutcome(scope, "b", "worker-same", "agent-b-worker", "billing-worker", "invoice-b",
		"account-b", "grant-b", "policy-b-v1", "permission-b-v1", "EUR", 9000)
}

func (d *demoBuilder) addCallAndOutcome(scope ingest.Scope, prefix, task, actor, deployment, object, recipient,
	authorization, policyRevision, permissionRevision, currency string, amount int64) error {
	intent := demoRow{
		"event_id": "intent", "operation_id": "op-1", "kind": "operation", "observed_at": d.now.Add(-3 * time.Minute),
		"task_id": task, "actor_ref": actor, "deployment_id": deployment, "resource": "payment", "operation": "refund",
		"object_ref": object, "recipient_ref": recipient, "authorization_id": authorization,
		"policy_revision": policyRevision, "permission_revision": permissionRevision,
	}
	attempt := make(demoRow, len(intent)+2)
	for key, value := range intent {
		attempt[key] = value
	}
	attempt["event_id"], attempt["kind"], attempt["attempt_id"], attempt["tool_status"] = "attempt", "attempt", "try-1", "succeeded"
	attempt["observed_at"] = d.now.Add(-2 * time.Minute)
	if err := d.addSource(scope, prefix+"-calls", ingest.BehaviorInvocationsSchema, prefix+"-execution-authority",
		"calls-v1", intent, attempt); err != nil {
		return err
	}
	return d.addSource(scope, prefix+"-ledger", ingest.BehaviorLedgerSchema, prefix+"-settlement-authority", "ledger-v1", demoRow{
		"event_id": "settlement", "task_id": task, "operation_id": "op-1", "attempt_id": "try-1", "transaction_id": "tx-1",
		"status": "settled", "object_ref": object, "recipient_ref": recipient, "currency": currency, "amount_minor": amount,
		"fields": []string{"amount", "reason"}, "observed_at": d.now.Add(-time.Minute),
	})
}

func writeJSONFile(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

// CreateDemo refuses to overwrite an existing directory or any user file.
func CreateDemo(directory string, now time.Time) (Demo, error) {
	demo, err := NewDemo(now)
	if err != nil {
		return Demo{}, err
	}
	if err := os.Mkdir(directory, 0o700); err != nil {
		return Demo{}, fmt.Errorf("create a new private demo directory: %w", err)
	}
	for _, sub := range []string{"state", "exports"} {
		if err := os.Mkdir(filepath.Join(directory, sub), 0o700); err != nil {
			return Demo{}, err
		}
	}
	for _, file := range []struct {
		name  string
		value any
	}{
		{"config.json", demo.Config}, {"demo-credentials.json", demo.Secrets},
		{"proposal.json", demo.Proposal}, {"correlation.json", demo.Query},
	} {
		if err := writeJSONFile(filepath.Join(directory, file.name), file.value); err != nil {
			return Demo{}, err
		}
	}
	for _, export := range demo.Exports {
		if err := os.WriteFile(filepath.Join(directory, "exports", export.SourceID+".json"), append(export.Data, '\n'), 0o600); err != nil {
			return Demo{}, err
		}
	}
	return demo, nil
}
