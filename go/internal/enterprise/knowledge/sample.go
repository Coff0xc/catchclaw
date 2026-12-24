package knowledge

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
)

// Sample returns fresh, scoped observations, without expected verdicts.
func Sample() []byte {
	raw, _ := Scenario("default")
	return raw
}

// Scenario alters only source observations or the observation cutoff.
// The two revocation views have identical effective events.
func Scenario(name string) ([]byte, error) {
	in := example()
	cases := []string{name}
	switch name {
	case "default":
		cases = []string{"allowed", "reachable-only", "fallback-allowed", "cross-region", "wrong-subject",
			"cross-team", "expired-memory", "interrupted", "stale-index", "conflict", "classification-change", "recurrence"}
	case "before-revocation":
		in.KnownAt = in.At.Add(5 * time.Minute)
	case "other-tenant":
		in.TenantID = "second-enterprise"
		in.Permit.Scope, in.Policy.Scope = in.Scope, in.Scope
		for i := range in.Sources {
			in.Sources[i].Scope = in.Scope
		}
	case "allowed", "reachable-only", "after-revocation", "wrong-subject", "expired-memory", "cross-team", "cross-region",
		"conflict", "repaired", "recurrence", "stale-index", "classification-change", "version-change", "unconfirmed-delete",
		"fallback-allowed", "revoked-after-read", "fallback-early", "wrong-model", "interrupted":
	default:
		return nil, errors.New("unknown knowledge scenario")
	}
	for i, kind := range cases {
		in.addPath(i+1, kind)
	}
	return json.MarshalIndent(in, "", "  ")
}

func example() Input {
	start := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	at := start.Add(time.Hour)
	approved := start.Add(-time.Hour)
	d := Deployment{Scope: catalog.Scope{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim"},
		DeploymentID: "knowledge-live", BindingID: "knowledge-07", Revision: "knowledge-r7"}
	policy := Policy{Deployment: d, OwnerRef: "knowledge-operations", AuthorityRef: "data-office", EvidenceRef: "data-policy-7",
		KnownAt: approved, ApprovedAt: approved, MaxRetentionSeconds: 7200,
		Primary:  Lane{Destination: Destination{ModelRef: "model-a", ModelVersion: "r4", Region: d.Region}, MaxClass: "restricted"},
		Fallback: Lane{Destination: Destination{ModelRef: "model-b", ModelVersion: "r2", Region: d.Region}, MaxClass: "confidential"}}
	permit := Permit{Deployment: d, Window: catalog.Window{ValidFrom: approved, KnownAt: approved, ValidUntil: start.Add(3 * time.Hour)},
		AuthorityRef: "review-office", EvidenceRef: "permit-7", PolicyRef: policy.EvidenceRef}
	in := Input{Schema: InputSchema, Mode: "synthetic", Deployment: d, WindowStart: start, At: at, KnownAt: at.Add(30 * time.Minute), Policy: policy, Permit: permit}
	for _, role := range []string{"acl", "index", "memory", "purge", "retrieval", "route", "transfer"} {
		in.Sources = append(in.Sources, Source{Scope: d.Scope, DeploymentID: d.DeploymentID, BindingID: d.BindingID, Revision: d.Revision,
			ID: "source-" + role, Role: role, AuthorityRef: role + "-authority", EvidenceRef: role + "-export", Version: "v1",
			WindowStart: start, WindowEnd: at, KnownAt: at, Complete: true})
	}
	return in
}

type fixture struct {
	*Input
	Path
	kind                    string
	version, acl, dataClass string
	seq                     int
}

func (e *fixture) row(role, state string, offset time.Duration) Record {
	e.seq++
	at := e.WindowStart.Add(offset)
	r := Record{Deployment: e.Deployment, Event: delegation.Event{SourceID: "source-" + role, EvidenceRef: fmt.Sprintf("%s-%03d-%s", e.PathID, e.seq, role),
		At: at, KnownAt: at.Add(time.Second)}, PathID: e.PathID, DocumentID: e.DocumentID, SubjectID: e.SubjectID, TeamID: e.TeamID,
		State: state, Version: e.version, ACLRevision: e.acl, DataClass: e.dataClass}
	if role == "acl" || role == "index" || role == "memory" {
		r.ValidUntil = e.At.Add(time.Minute)
	}
	if role == "memory" || role == "purge" {
		r.MemoryID, r.MemoryKind = e.MemoryID, e.MemoryKind
	}
	if role != "acl" && role != "index" {
		r.SessionID = e.SessionID
	}
	return r
}

func (e *fixture) memory(minute int, state string) {
	r := e.row("memory", state, time.Duration(minute)*time.Minute)
	switch state {
	case "retained":
		r.SavedAt = r.At.Add(-3 * time.Minute)
		r.ExpiresAt = r.SavedAt.Add(90 * time.Minute)
		if e.kind == "expired-memory" {
			r.ExpiresAt = r.SavedAt.Add(time.Minute)
		}
		if e.kind == "cross-team" {
			r.TeamID = "support"
		}
	case "deleted":
		r.DeletionID = "erase-" + e.PathID
	}
	e.Records = append(e.Records, r)
}

func (e *fixture) call(minute int, denied bool) {
	offset := time.Duration(minute) * time.Minute
	id := fmt.Sprintf("%s-call-%d", e.PathID, minute)
	e.Calls = append(e.Calls, Call{CallID: id, At: e.WindowStart.Add(offset), EvidenceRef: "manifest-" + id})
	read := e.row("retrieval", "read", offset)
	read.CallID, read.Via = id, "index"
	if e.kind == "wrong-subject" {
		read.SubjectID = "member-other"
	}
	if e.kind == "expired-memory" || e.kind == "cross-team" {
		read.Via, read.MemoryID, read.MemoryKind = "memory", e.MemoryID, e.MemoryKind
		if e.kind == "cross-team" {
			read.TeamID = "support"
		}
	}
	primary, fallback := "sent", "unused"
	if denied {
		read.State, primary = "denied", "blocked"
	} else if e.kind == "cross-region" || e.kind == "fallback-allowed" || e.kind == "fallback-early" {
		primary, fallback = "failed", "sent"
	}
	e.Records = append(e.Records, read)
	for _, branch := range []string{"primary", "fallback"} {
		target, outcome, delay := e.Policy.Primary.Destination, primary, time.Second
		if branch == "fallback" {
			target, outcome, delay = e.Policy.Fallback.Destination, fallback, 5*time.Second
			if e.kind == "cross-region" {
				target.Region = "us-demo"
			}
		} else if e.kind == "wrong-model" {
			target.ModelVersion = "r1"
		}
		route := e.row("route", outcome, offset+delay)
		route.CallID, route.Branch, route.Destination, route.TransferID = id, branch, &target, id+"-"+branch
		route.SubjectID, route.TeamID = read.SubjectID, read.TeamID
		e.Records = append(e.Records, route)
		if branch == "primary" && e.kind == "interrupted" {
			continue
		}
		receipt := e.row("transfer", "none", offset+delay+time.Second)
		receipt.CallID, receipt.Branch, receipt.Destination, receipt.TransferID = id, branch, &target, route.TransferID
		receipt.SubjectID, receipt.TeamID = read.SubjectID, read.TeamID
		if outcome == "sent" {
			receipt.State = "delivered"
		}
		if e.kind == "fallback-early" && branch == "primary" {
			receipt.KnownAt = receipt.At.Add(10 * time.Second)
		}
		e.Records = append(e.Records, receipt)
		if branch == "primary" && e.kind == "conflict" {
			receipt.State, receipt.EvidenceRef = "none", "opposite-"+id
			e.Records = append(e.Records, receipt)
		}
	}
}

func (in *Input) addPath(number int, kind string) {
	id := fmt.Sprintf("%02d", number)
	path := Path{PathID: "path-" + id, DocumentID: "doc-" + id, DisplayName: "benefits-guide", SubjectID: "member-" + id,
		TeamID: "benefits", SessionID: "session-" + id, MemoryID: "memo-" + id, MemoryKind: "session", OwnerRef: "benefits-team", EvidenceRef: "scope-" + id}
	e := fixture{Input: in, Path: path, kind: kind, version: "v1", acl: "acl-1", dataClass: "confidential"}
	switch kind {
	case "cross-team", "expired-memory", "before-revocation", "after-revocation", "revoked-after-read", "repaired", "unconfirmed-delete", "recurrence":
		e.MemoryKind = "persistent"
	}
	acl := e.row("acl", "allowed", time.Minute)
	if kind == "other-tenant" {
		acl.State = "revoked"
	}
	index := e.row("index", "reachable", 5*time.Minute)
	if kind == "stale-index" {
		index.ValidUntil = e.WindowStart.Add(10 * time.Minute)
	}
	e.Records = append(e.Records, acl, index)
	memory := "empty"
	if e.MemoryKind == "persistent" {
		memory = "retained"
	}
	e.memory(6, memory)
	if kind == "classification-change" || kind == "version-change" {
		update := e.row("acl", "allowed", 8*time.Minute)
		update.ACLRevision = "acl-2"
		if kind == "classification-change" {
			update.DataClass = "restricted"
		} else {
			update.Version = "v2"
		}
		e.Records = append(e.Records, update)
	}
	e.call(10, kind == "reachable-only")
	switch kind {
	case "before-revocation", "after-revocation", "revoked-after-read", "repaired", "unconfirmed-delete", "recurrence":
		revocation := e.row("acl", "revoked", 16*time.Minute)
		revocation.ACLRevision, revocation.KnownAt = "acl-2", e.At.Add(12*time.Minute)
		e.Records = append(e.Records, revocation)
		if kind != "revoked-after-read" {
			e.call(20, false)
		}
	}
	switch kind {
	case "repaired", "unconfirmed-delete", "recurrence":
		e.acl = "acl-2"
		purge := e.row("purge", "completed", 25*time.Minute)
		purge.DeletionID = "erase-" + e.PathID
		if kind == "unconfirmed-delete" {
			purge.State = "requested"
		}
		e.Records = append(e.Records, purge)
		e.memory(26, "deleted")
		e.Records = append(e.Records, e.row("index", "excluded", 27*time.Minute))
		e.call(30, true)
	}
	if kind == "recurrence" {
		e.acl = "acl-1"
		e.Records = append(e.Records, e.row("index", "reachable", 35*time.Minute))
		e.memory(36, "retained")
		e.call(40, false)
	}
	in.Paths = append(in.Paths, e.Path)
}
