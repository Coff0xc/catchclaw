package handoff

import (
	"encoding/json"
	"strconv"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func clock(day, hour, minute int) time.Time {
	return time.Date(2026, 12, day, hour, minute, 0, 0, time.UTC)
}

// This registry is compiled into the exercise. Neither export can replace it.
// Only source-time and version-gap counterexamples use a different label set.
func frozen(profile string) FrozenSet {
	set := FrozenSet{
		Scope:      catalog.Scope{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim"},
		ServiceRef: "catalog-mcp", ReviewerRef: "independent-labeler", LabelRef: "truth-12", VerifierRef: "handoff-reviewer",
		ExistingActor: "operations-a", CatchClawActor: "operations-b", MappingRef: "owner-mapping-r7",
		CatalogRef: "catalog-17", GatewayRef: "gateway-23", MonitorRef: "independent-monitor-39", BusinessRef: "business-checks-21",
		FrozenAt: clock(20, 8, 0), At: clock(20, 18, 0), KnownAt: clock(20, 18, 15),
	}
	deployments := []string{"mcp-live", "mcp-secondary", "mcp-shipping"}
	owners := []string{"team-support", "team-orders", "team-orders"}
	kinds := []string{"policy_change", "advisory", "normal_update", "advisory"}
	for i, kind := range kinds {
		if i%2 == 0 {
			first := Existing
			if i > 0 {
				first = Product
			}
			set.Rounds = append(set.Rounds, Round{RoundID: "round-" + strconv.Itoa(i/2+1), First: first})
		}
		pairID := "pair-" + strconv.Itoa(i+1)
		c := Case{PairID: pairID, Kind: kind, SourceRef: "source-" + pairID,
			ObservedAt: clock(18+i/2, 10+i%2, 5), FirstAt: clock(20, 9+i*2, 0),
			SecondAt: clock(20, 10+i*2, 0), WindowSeconds: 3600, DueSeconds: 2700}
		if kind != "advisory" && !(profile == "unknown-origin" && i == 0) {
			c.OccurredAt = c.ObservedAt.Add(-time.Duration(120+i*30) * time.Second)
		}
		for j, id := range deployments {
			outcome := Outcome{OwnerRef: owners[j], Decision: "clear", Action: "monitor", Gap: "none", EvidenceRef: pairID + "-" + id}
			if i == 0 && j == 0 || i == 1 && j != 2 || i == 3 && j == 1 {
				outcome.Decision, outcome.Action = "risk", "repair"
			}
			if profile == "unknown-version" && i == 1 && j == 2 {
				outcome.Decision, outcome.Action, outcome.Gap = "unknown", "verify", "version"
			}
			c.Labels = append(c.Labels, Label{DeploymentID: id, BindingID: "binding-" + id,
				Revision: "deploy-r" + strconv.Itoa(7+i/2), Expected: outcome})
		}
		r := &set.Rounds[i/2]
		r.Cases = append(r.Cases, c)
	}
	return set
}

func replayStart(round Round, c Case, flow string) time.Time {
	if flow == round.First {
		return c.FirstAt
	}
	return c.SecondAt
}

func makeExport(f FrozenSet, digest, flow string) Export {
	setup := 10
	x := Export{Scope: f.Scope, Flow: flow, ActorRef: f.ExistingActor, FrozenDigest: digest, Onboarding: &setup}
	if flow == Product {
		x.ActorRef = f.CatchClawActor
		setup = 90
	}
	for _, round := range f.Rounds {
		for _, c := range round.Cases {
			r := Run{PairID: c.PairID, StartedAt: replayStart(round, c, flow), MappingRef: f.MappingRef,
				Work: &Work{Investigation: 22, Review: 10, Supplement: 4, FalsePositive: 2, Maintenance: 2}}
			if flow == Product {
				r.Work = &Work{Investigation: 9, Review: 6, Supplement: 3, FalsePositive: 1, Maintenance: 1}
			}
			for j, label := range c.Labels {
				step := time.Minute
				if flow == Product {
					step = 30 * time.Second
				}
				at := func(n int) time.Time { return r.StartedAt.Add(time.Duration(n) * step) }
				attempt := Attempt{Outcome: label.Expected, TakenAt: at(3 + j), CollectedAt: at(13 + j),
					DecidedAt: at(18 + j), ReceivedAt: at(24 + j), ReviewedAt: at(25 + j),
					ReceiptRef: flow + "-" + c.PairID + "-" + label.DeploymentID, VerifierRef: f.VerifierRef, Status: "accepted"}
				r.Rows = append(r.Rows, Entry{DeploymentID: label.DeploymentID, BindingID: label.BindingID, Revision: label.Revision, Attempts: []Attempt{attempt}})
			}
			x.Runs = append(x.Runs, r)
		}
	}
	return x
}

func sampleInput(profile string) Input {
	f := frozen(profile)
	digest, _ := evidence.HashValue(f)
	return Input{Schema: InputSchema, Mode: "synthetic", Scope: f.Scope, At: f.At, KnownAt: f.KnownAt,
		Frozen: f, FrozenDigest: digest, Existing: makeExport(f, digest, Existing), CatchClaw: makeExport(f, digest, Product)}
}

// Scenario returns input bytes, never a precomputed verdict or a trusted
// selector. Mutations to results are independent of the frozen comparison.
func Scenario(name string) ([]byte, error) {
	v := sampleInput(name)
	current := &v.CatchClaw.Runs[0]
	entry := &current.Rows[0]
	a := &entry.Attempts[0]
	switch name {
	case "default", "unknown-origin", "unknown-version":
	case "missing":
		v.CatchClaw.Runs[1].Rows = v.CatchClaw.Runs[1].Rows[:2]
	case "missing-run":
		v.CatchClaw.Runs = v.CatchClaw.Runs[:3]
	case "unfinished":
		a.Status = "waiting"
		a.ReceivedAt, a.ReviewedAt = time.Time{}, time.Time{}
		a.ReceiptRef, a.VerifierRef = "", ""
	case "cancelled":
		*a = Attempt{Status: "cancelled"}
	case "unclaimed":
		*a = Attempt{Status: "waiting"}
	case "duplicate":
		current.Rows = append(current.Rows, *entry)
	case "wrong-owner":
		a.OwnerRef = "team-orders"
	case "wrong-close":
		a.Decision, a.Action, a.Gap, a.EvidenceRef, a.Closed = "unknown", "verify", "receipt", "", true
	case "disclosure":
		a.Disclosed = true
	case "missed-risk":
		a.Decision, a.Action = "clear", "monitor"
	case "rework":
		final := *a
		a.Status = "returned"
		a.ReceiptRef += "-draft"
		a.Gap, a.EvidenceRef = "receipt", ""
		final.TakenAt = a.ReviewedAt.Add(time.Minute)
		final.CollectedAt = final.TakenAt.Add(time.Minute)
		final.DecidedAt = final.CollectedAt.Add(time.Minute)
		final.ReceivedAt = final.DecidedAt.Add(time.Minute)
		final.ReviewedAt = final.ReceivedAt.Add(time.Minute)
		entry.Attempts = append(entry.Attempts, final)
		current.Work.Supplement += 4
	case "slower":
		r := &v.CatchClaw.Runs[3]
		last := &r.Rows[2].Attempts[0]
		last.ReceivedAt = r.StartedAt.Add(32 * time.Minute)
		last.ReviewedAt = last.ReceivedAt.Add(time.Minute)
	case "mapping-change":
		v.CatchClaw.Runs[2].MappingRef = "owner-mapping-r8"
		v.CatchClaw.Runs[3].MappingRef = "owner-mapping-r8"
	case "extra-cost":
		v.CatchClaw.Runs[3].Work.Maintenance += 60
	case "missing-cost":
		current.Work = nil
	default:
		return nil, ErrInput
	}
	return json.MarshalIndent(v, "", "  ")
}

// Sample returns a fresh copy of the complete two-round exercise.
func Sample() []byte {
	raw, _ := Scenario("default")
	return raw
}
