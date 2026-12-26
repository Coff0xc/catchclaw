package dispatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

func claimCandidate(t *testing.T, e *Engine) Snapshot {
	t.Helper()
	initial := command(t, e, Command{Action: "change"}, wall)
	if initial.GatewayTask(wall) != "" || initial.Coverage.Total != 5 || initial.Coverage.Unclaimed != 1 {
		t.Fatal("unregistered candidate entered coverage")
	}
	if _, ok := ExampleGateway(initial, initial.Leads[0].ID, "aligned", wall); ok {
		t.Fatal("unclaimed gateway example")
	}
	v := command(t, e, Command{Action: "claim", LeadID: initial.Leads[0].ID}, wall)
	task := find(t, v, "candidate-mcp")
	if v.GatewayTask(wall) != task.ID || task.Decision != "needs_evidence" || task.Revision != "" ||
		v.Coverage.Total != 6 || v.Coverage.Verified != 4 || v.Coverage.Pending != 2 || v.ClaimedGateway != nil || len(v.Reports) != 2 {
		t.Fatal("claim alone supplied evidence or failed to request it")
	}
	return v
}

func gateSample(t *testing.T, v Snapshot, sample string, now time.Time) Command {
	t.Helper()
	task := find(t, v, "candidate-mcp")
	c, ok := ExampleGateway(v, task.ID, sample, now)
	if !ok || c.Action != ClaimedGateway || c.Receipt == nil || c.Receipt.TaskID != task.ID || c.Receipt.Grant != v.Grant {
		t.Fatal("no gateway sample for active task")
	}
	return c
}

func TestClaimedGatewayFrozenOutcomesAndRestart(t *testing.T) {
	for _, tt := range []struct {
		name, decision, reason, status string
		verified, pending              int
	}{
		{"aligned", "expected", "controls_as_expected", "complete", 5, 1},
		{"disputed", "needs_evidence", "authentication_not_reconciled", "needs_evidence", 4, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := sample(t)
			path := filepath.Join(t.TempDir(), "dispatch.db")
			e := openEngine(t, path, raw)
			before := claimCandidate(t, e)
			now := wall.Add(6 * time.Minute)
			c := gateSample(t, before, tt.name, now)
			c.RequestID = "candidate-readback"
			other := gateSample(t, before, "aligned", now)
			if tt.name == "aligned" {
				other = gateSample(t, before, "disputed", now)
			}
			v := command(t, e, c, now)
			g := v.ClaimedGateway
			row := find(t, v, "candidate-mcp")
			if g == nil || g.Decision != tt.decision || row.Decision != tt.decision || g.Reason != tt.reason || row.Reason != tt.reason ||
				row.Status != tt.status || g.TaskID != row.ID || g.CaseID != row.CaseID || row.Revision != "candidate-gateway-v1" ||
				g.Revision != row.Revision || g.Grant != v.Grant || g.Round != 2 || g.Confirmation != v.Leads[0].Claim.ConfirmationRef ||
				g.External != v.Leads[0].EvidenceRef || g.Observation == g.External || g.Observation == "" || g.Registration == "" ||
				g.AuthorityRef != "platform-team" || !g.ReceivedAt.Equal(now) || !g.KnownAt.Equal(gatewayKnownAt) ||
				!g.ObservedAt.Equal(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)) || g.Digest == "" || g.SourceRun == "" {
				t.Fatalf("gateway delivery %+v, task %+v", g, row)
			}
			if v.Coverage.Total != 6 || v.Coverage.Pending != tt.pending || v.Coverage.Verified != tt.verified ||
				v.Coverage.Confirmed != 2 || v.Coverage.Overdue != 0 || len(v.Events) != len(before.Events)+1 ||
				count(v.Events, "claimed_gateway_received") != 1 || count(v.Events, "receipt_accepted") != 0 ||
				count(v.Events, "receipt_archived") != 0 || !reflect.DeepEqual(v.PastChecks, before.PastChecks) ||
				!reflect.DeepEqual(v.Leads, before.Leads) || !reflect.DeepEqual(v.Tasks[:5], before.Tasks[:5]) ||
				!reflect.DeepEqual(v.Reports[:2], before.Reports) || len(v.Reports) != 3 || v.GatewayTask(now) != "" {
				t.Fatal("changed original five, historical deliveries or coverage")
			}
			var report perimeter.Report
			if err := json.Unmarshal(v.Reports[2], &report); err != nil || len(report.Findings) != 1 ||
				report.Findings[0].Decision != tt.decision || report.Findings[0].EndpointID != "candidate-mcp" ||
				len(report.Findings[0].Evidence) != 3 || report.Findings[0].Gateway == nil || report.Findings[0].External == nil {
				t.Fatal("new report does not contain exactly the sixth item with three sources")
			}
			if !bytes.Equal(v.Reports[0], bytes.TrimSpace(file(t, "../workbench/sample/ingress-discovery.json"))) {
				t.Fatal("five-entry CLI fixture changed")
			}
			reject(t, e, other, now)
			if err := e.Close(); err != nil {
				t.Fatal(err)
			}
			e = openEngine(t, path, raw)
			if replay := command(t, e, c, now); !reflect.DeepEqual(replay, v) {
				t.Fatal("restart lost deduplication")
			}
			c.RequestID = ""
			if replay := command(t, e, c, now); !reflect.DeepEqual(replay, v) {
				t.Fatal("same receipt created a second result")
			}
			next := command(t, e, Command{Action: "manual"}, now)
			t3 := find(t, next, "candidate-mcp")
			if next.GatewayTask(now) != "" || t3.ID == row.ID || t3.Revision != "" || t3.Decision != "needs_evidence" ||
				!reflect.DeepEqual(next.ClaimedGateway, g) || next.Coverage.Verified != 4 || len(next.Reports) != 3 ||
				!slices.ContainsFunc(t3.Requests, func(r Request) bool {
					return r.Role == "gateway" && r.Status == "missing" && r.LastValidAt.Equal(g.ObservedAt)
				}) {
				t.Fatal("next cycle represented a prior source as a new delivery")
			}
			reject(t, e, c, now)
			c.Receipt.TaskID = t3.ID
			reject(t, e, c, now)
		})
	}
}

func TestClaimedGatewayAtomicFailure(t *testing.T) {
	e := openEngine(t, filepath.Join(t.TempDir(), "rollback.db"), sample(t))
	v := claimCandidate(t, e)
	c := gateSample(t, v, "aligned", wall)
	c.RequestID = "gateway-join"
	failure := errors.New("host rejection")
	_, err := e.ApplyTo(c, wall, func(_ *bolt.Tx, reports []json.RawMessage, digest string) error {
		if len(reports) != 1 || digest == "" {
			t.Fatal("expected one isolated report")
		}
		return failure
	})
	if !errors.Is(err, failure) || !reflect.DeepEqual(v, view(t, e)) {
		t.Fatal("failed transaction retained receipt", err)
	}
	if command(t, e, c, wall).ClaimedGateway == nil {
		t.Fatal("rollback consumed the synthetic run")
	}
}

func TestClaimedGatewayRequiresLiveEnrollmentAndExactExport(t *testing.T) {
	e := openEngine(t, "", sample(t))
	v := claimCandidate(t, e)
	good := gateSample(t, v, "aligned", wall)
	for _, at := range []time.Time{{}, wall.Add(-time.Second), wall.Add(receiptLifetime), wall.Add(time.Hour)} {
		if v.GatewayTask(at) != "" {
			t.Fatal("offered a gateway sample outside its window")
		}
		reject(t, e, good, at)
	}
	for _, bad := range []Command{
		{Action: ClaimedGateway},
		{Action: ClaimedGateway, Receipt: good.Receipt, ArchiveRound: 1},
		{Action: ClaimedGateway, Receipt: good.Receipt, Reason: "expected"},
		{Action: "receipt", Receipt: good.Receipt},
		{Action: ArchiveReceipt, Receipt: good.Receipt, ArchiveRound: 1},
		{Action: "change", Observation: &Observation{Grant: v.Grant, AuthorityRef: "platform-team", Export: good.Receipt.Export}},
	} {
		reject(t, e, bad, wall)
	}
	for _, modify := range []func(*Receipt){
		func(r *Receipt) { r.TaskID = v.Tasks[0].ID },
		func(r *Receipt) { r.Grant++ },
		func(r *Receipt) { r.KnownAt = time.Time{} },
		func(r *Receipt) { r.KnownAt = r.KnownAt.Add(-time.Second) },
		func(r *Receipt) { r.AuthorityRef = "external-assurance" },
		func(r *Receipt) { r.Revision = "candidate-gateway-v2" },
		func(r *Receipt) { r.Export = nil },
		func(r *Receipt) { r.Export = sampleOwnership },
		func(r *Receipt) {
			r.Export = replacement(r.Export, "candidate-mcp.entry.example", "other.entry.example")
		},
		func(r *Receipt) { r.Export = replacement(r.Export, "candidate-mcp-binding-v1", "other-binding") },
		func(r *Receipt) { r.Export = replacement(r.Export, "candidate-gateway-v1", "candidate-gateway-v2") },
		func(r *Receipt) { r.Export = replacement(r.Export, "example-enterprise", "other-tenant") },
		func(r *Receipt) { r.Export = replacement(r.Export, "eu-demo", "other-region") },
		func(r *Receipt) { r.Export = replacement(r.Export, "prod-sim", "other-environment") },
		func(r *Receipt) { r.Export = replacement(r.Export, "public-ingress", "other-connector") },
		func(r *Receipt) {
			r.Export = replacement(r.Export, `"source_id": "gateway"`, `"source_id": "external"`)
		},
		func(r *Receipt) { r.Export = replacement(r.Export, `"total": 1`, `"total": 2`) },
		func(r *Receipt) { r.Export = replacement(r.Export, "required", "optional") },
		func(r *Receipt) { r.Export = replacement(r.Export, "12:00:00", "12:01:00") },
		func(r *Receipt) { r.Export = replacement(r.Export, "2026-12-20", "2026-12-18") },
	} {
		r := *good.Receipt
		modify(&r)
		reject(t, e, Command{Action: ClaimedGateway, Receipt: &r}, wall)
	}
	// A substituted claim, missing registration, stale clock or different
	// observation cannot be filled from the immutable example itself.
	for _, modify := range []func(*state){
		func(s *state) { s.Leads[0].Claim = nil },
		func(s *state) { s.Leads[0].ClaimGrant = 0 },
		func(s *state) { s.Leads[0].Claim.AccountRef = "other-account" },
		func(s *state) { s.Leads[0].Claim.RegistrationRef = "other-registration" },
		func(s *state) { s.Leads[0].Claim.ConfirmationRef = "different-approval" },
		func(s *state) { s.Leads[0].EvidenceRef = "different-observation" },
		func(s *state) { s.Leads[0].Claimable = false },
		func(s *state) { s.Leads[0].Owner = "new-team" },
		func(s *state) { s.Tasks[5].RouteRef = "new.entry.example" },
		func(s *state) { s.Tasks[5].BindingID = "new-binding" },
		func(s *state) { s.Tasks[5].Requests[0].Observations = nil },
		func(s *state) { s.Tasks[5].Requests[1].Assignee = "other-platform" },
		func(s *state) { s.Tasks[5].Requests[2].ObservedAt = time.Time{} },
		func(s *state) { s.Tasks[5].ExpiresAt = s.Tasks[5].ExpiresAt.Add(time.Second) },
		func(s *state) { s.Window = wall.Add(time.Second).Format(time.RFC3339Nano) },
		func(s *state) { s.Round++ },
	} {
		s, err := e.decode()
		if err != nil {
			t.Fatal(err)
		}
		modify(&s)
		if err := e.advance(&s, good, wall); err == nil {
			t.Fatal("altered enrollment accepted")
		}
	}
	revoked := command(t, e, Command{Action: "revoke"}, wall)
	if revoked.ClaimedGateway != nil || revoked.Authorized || len(revoked.Tasks) > 0 {
		t.Fatal("revoked data still visible")
	}
	reject(t, e, good, wall)
	renewed := command(t, e, Command{Action: "resume"}, wall)
	reject(t, e, good, wall)
	good.Receipt.Grant = renewed.Grant
	good.Receipt.TaskID = find(t, renewed, "candidate-mcp").ID
	if renewed.GatewayTask(wall) != "" {
		t.Fatal("renewal silently authorized previous claim")
	}
	reject(t, e, good, wall)
}

func TestClaimedGatewayOverlapAndOtherReceipts(t *testing.T) {
	e := openEngine(t, "", sample(t))
	v := claimCandidate(t, e)
	late := gateSample(t, v, "aligned", wall)
	next := command(t, e, Command{Action: "manual"}, wall.Add(time.Minute))
	now := wall.Add(2 * time.Minute)
	reject(t, e, late, now)
	fresh := gateSample(t, next, "aligned", now)
	if fresh.Receipt.TaskID == late.Receipt.TaskID || next.Round == v.Round {
		t.Fatal("requests not scoped to their original cycles")
	}
	ext := recovery(t, next)
	archive, ok := ExampleArchive(next, next.PastChecks[0].Task.ID, now)
	if !ok {
		t.Fatal("no historical external example")
	}
	h := command(t, e, archive, now)
	if h.ClaimedGateway != nil || h.GatewayTask(now) != fresh.Receipt.TaskID {
		t.Fatal("historical receipt filled gateway gap")
	}
	c := command(t, e, Command{Action: "receipt", Receipt: &ext}, now)
	if c.ClaimedGateway != nil || c.Coverage.Verified != 5 || c.GatewayTask(now) != fresh.Receipt.TaskID {
		t.Fatal("current external receipt filled gateway gap")
	}
	// Two callers may submit the same source. Only one delivery is emitted.
	errs := make(chan error, 8)
	for range cap(errs) {
		go func() { _, err := e.Apply(fresh, now); errs <- err }()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	all := view(t, e)
	if all.Coverage.Verified != 6 || all.ClaimedGateway == nil || count(all.Events, "claimed_gateway_received") != 1 ||
		count(all.Events, "receipt_archived") != 1 || count(all.Events, "receipt_accepted") != 1 ||
		!reflect.DeepEqual(all.PastChecks, c.PastChecks) || !reflect.DeepEqual(all.Tasks[:5], c.Tasks[:5]) {
		t.Fatal("the three receipt paths shared a delivery")
	}
}

func TestClaimedGatewayAfterFollowUpAndSupervisorExpiry(t *testing.T) {
	e := openEngine(t, "", sample(t))
	v := command(t, e, Command{Action: "change"}, wall)
	command(t, e, Command{Action: "repair"}, wall)
	command(t, e, Command{Action: "follow"}, wall)
	claimed := command(t, e, Command{Action: "claim", LeadID: v.Leads[0].ID}, wall)
	received := command(t, e, gateSample(t, claimed, "aligned", wall), wall)
	if received.Coverage.Verified != 4 || !reflect.DeepEqual(received.Tasks[:5], claimed.Tasks[:5]) ||
		find(t, received, "support-mcp").Decision != "reopened" {
		t.Fatal("post-follow-up receipt changed another deployment")
	}
	d := newDrill(t)
	a, _ := d.acquire(t)
	first := deliver(t, a, Command{Action: "change", RequestID: "discovery"})
	second := deliver(t, a, Command{Action: "claim", RequestID: "register", LeadID: first.Leads[0].ID})
	c := gateSample(t, second, "aligned", wall)
	c.RequestID = "candidate-readback"
	d.nominate("worker-b", 2, 1, wall.Add(receiptLifetime-time.Second))
	b, _ := d.acquire(t)
	attempt, err := b.Prepare(c)
	if err != nil {
		t.Fatal(err)
	}
	d.now = wall.Add(receiptLifetime)
	if _, err := attempt.Commit(); !errors.Is(err, errFenced) || !reflect.DeepEqual(reconcile(t, b).Snapshot, second) {
		t.Fatal("supervisor published expired gateway evidence", err)
	}
}
