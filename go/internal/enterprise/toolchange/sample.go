package toolchange

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

const (
	oldInput       = `{"type":"object","properties":{"account":{"type":"string"},"scope":{"type":"string"}},"required":["account"],"additionalProperties":false}`
	shuffledInput  = `{"required":["account"],"additionalProperties":false,"properties":{"scope":{"type":"string"},"account":{"type":"string"}},"type":"object"}`
	newInput       = `{"type":"object","properties":{"account":{"type":"string"},"scope":{"type":"string"}},"required":["scope","account"],"additionalProperties":false}`
	oldOutput      = `{"type":"object","properties":{"status":{"type":"string"}},"required":["status"]}`
	newOutput      = `{"type":"object","properties":{"status":{"type":"string"},"currency":{"type":"string"}},"required":["status"]}`
	newDescription = "Look up account status for an explicit scope."
)

func when(hour, minute int) time.Time { return time.Date(2026, 12, 20, hour, minute, 0, 0, time.UTC) }

func specimen(scope catalog.Scope, id string) Deployment {
	key := Binding{Scope: scope, ServiceRef: "account-service", DeploymentID: id, BindingID: id + "-boundary", Revision: "map-3", ToolRef: id + "-lookup"}
	grant := func(purpose string) Permit {
		return Permit{Binding: key, Window: catalog.Window{ValidFrom: when(9, 0), ValidUntil: when(14, 0), KnownAt: when(9, 0)},
			AuthorityRef: "review-board", EvidenceRef: id + "-grant-" + purpose}
	}
	b := Snapshot{Binding: key, At: when(10, 0), KnownAt: when(10, 5), Protocol: CurrentProtocol, ToolRevision: "build-1", EvidenceRef: id + "-old",
		Tool: Tool{Name: "lookup_account", Description: "Look up account status.", InputSchema: json.RawMessage(oldInput), OutputSchema: json.RawMessage(oldOutput)}}
	a := b
	a.At = when(11, 0)
	a.KnownAt = when(11, 5)
	a.EvidenceRef = id + "-new"
	a.Tool.InputSchema = json.RawMessage(shuffledInput)
	g := Graph{Binding: key, BaselineRef: b.EvidenceRef, CandidateRef: a.EvidenceRef, EvidenceRef: id + "-graph",
		At: when(11, 30), KnownAt: when(11, 35), Complete: true, ExpectedTasks: 4}
	for _, row := range []struct {
		task, need       string
		parents, sources []string
	}{
		{"read", "request", []string{"input", "version"}, []string{"gateway", "joint"}},
		{"authorize", "permission", []string{"need.request"}, []string{"access", "joint"}},
		{"deliver", "receipt", []string{"output"}, []string{"ledger"}},
		{"guidance", "guidance", []string{"description"}, []string{"guides"}},
	} {
		g.Needs = append(g.Needs, Need{ID: row.need, EvidenceRef: id + "-evidence-" + row.need, ExpectedEdges: len(row.parents), DependsOn: row.parents, ApprovedSources: row.sources})
		g.Tasks = append(g.Tasks, Task{ID: id + "-" + row.task, ClaimID: id + "-claim-" + row.task, ValidatorID: id + "-validator-" + row.task, ExpectedNeeds: 1, Needs: []string{row.need}})
	}
	history := CallSet{Binding: key, EvidenceRef: id + "-history"}
	for i, t := range g.Tasks {
		c := Call{Binding: key, ID: "call-" + t.ID, TaskID: t.ID, DefinitionRef: b.EvidenceRef, ToolRevision: b.ToolRevision, SourceRef: "observed-client", EvidenceRef: "request-" + t.ID, At: when(10, 10+i), KnownAt: when(10, 30)}
		history.Calls = append(history.Calls, c)
		if i != 2 {
			c.SourceRef = "observed-receiver"
			c.EvidenceRef = "received-" + t.ID
			c.At = when(10, 15+i)
			history.Receipts = append(history.Receipts, c)
		}
	}
	offer := func(source string, minutes int, needs ...string) Offer {
		p := SourceRead{Permit: grant(source), SourceRef: source, CandidateRef: a.EvidenceRef, ToolRevision: a.ToolRevision, Needs: slices.Clone(needs)}
		return Offer{ID: id + "-" + source, SourceRef: source, CandidateRef: a.EvidenceRef, ToolRevision: a.ToolRevision, Permit: p, Needs: needs, Minutes: minutes}
	}
	offers := []Offer{offer("gateway", 8, "request"), offer("access", 9, "permission"), offer("joint", 12, "request", "permission"),
		offer("guides", 6, "guidance"), offer("ledger", 7, "receipt")}
	offers[4].Permit.RevokedAt = when(11, 50)
	offers[4].Permit.RevocationKnownAt = when(12, 15)
	return Deployment{Binding: key, OwnerRef: id + "-owner", History: history, Read: ReviewRead{Permit: grant("review"), CallSetRef: history.EvidenceRef, CallerRef: "observed-client", ReceiverRef: "observed-receiver", BaselineRef: b.EvidenceRef, CandidateRef: a.EvidenceRef, GraphRef: g.EvidenceRef},
		Baseline: b, Candidate: a, Graph: g, Offers: offers}
}

func version(d *Deployment) {
	d.Candidate.ToolRevision = "build-2"
	for i := range d.Offers {
		d.Offers[i].ToolRevision = "build-2"
		d.Offers[i].Permit.ToolRevision = "build-2"
	}
}

func changeAll(d *Deployment) {
	version(d)
	d.Candidate.Tool.InputSchema = json.RawMessage(newInput)
	d.Candidate.Tool.OutputSchema = json.RawMessage(newOutput)
	d.Candidate.Tool.Description = newDescription
}

// Scenario returns a fresh, deterministic input. It never loads user data.
func Scenario(name string) ([]byte, error) {
	v := Input{Schema: InputSchema, Mode: "synthetic", Scope: catalog.Scope{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim"}, At: when(12, 0), KnownAt: when(12, 30)}
	v.Deployments = []Deployment{specimen(v.Scope, "support"), specimen(v.Scope, "warehouse")}
	d := &v.Deployments[0]
	switch name {
	case "default":
		changeAll(d)
	case "key-order":
	case "required":
		d.Candidate.Tool.InputSchema = json.RawMessage(newInput)
	case "output":
		d.Candidate.Tool.OutputSchema = json.RawMessage(newOutput)
	case "description":
		d.Candidate.Tool.Description = newDescription
	case "version":
		version(d)
	case "protocol":
		d.Baseline.Protocol = PreviousProtocol
	case "missing-edge":
		d.Candidate.Tool.InputSchema = json.RawMessage(newInput)
		d.Graph.Needs[1].DependsOn = []string{}
	case "cycle":
		d.Candidate.Tool.InputSchema = json.RawMessage(newInput)
		n := &d.Graph.Needs[0]
		n.ExpectedEdges++
		n.DependsOn = append(n.DependsOn, "need.permission")
	case "before-revocation":
		changeAll(d)
		v.KnownAt = when(12, 10)
	case "no-source":
		changeAll(d)
		d.Offers = []Offer{}
	case "both-deployments":
		changeAll(d)
		changeAll(&v.Deployments[1])
	default:
		return nil, ErrInput
	}
	return json.MarshalIndent(v, "", "  ")
}

// Sample is the two-deployment change scenario, after a late revocation.
func Sample() []byte { raw, _ := Scenario("default"); return raw }
