package workbench

import (
	"encoding/binary"
	"encoding/json"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func actionNotice(t *testing.T, f *deliveryFixture, role string) notice {
	t.Helper()
	for _, n := range getOverview(t, f.h, f.key[role]).Notices {
		if n.ID == f.id {
			return n
		}
	}
	t.Fatal("missing secondary notice")
	return notice{}
}

func latestBrief(t *testing.T, f *deliveryFixture, role string) deliveredBrief {
	t.Helper()
	var b deliveredBrief
	if err := json.Unmarshal(f.call(role, "GET", f.route+"/brief", "", 200), &b); err != nil || b.CaseID != f.id {
		t.Fatalf("invalid brief: %v", err)
	}
	return b
}

func firstAcknowledgment(t *testing.T, f *deliveryFixture) *confirmation {
	t.Helper()
	f.assign(0, "local-operator")
	before := latestBrief(t, f, "operator")
	if before.Confirmation == nil || before.Confirmed != nil || before.Confirmation.Exercise {
		t.Fatal("invalid original confirmation")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(before.Confirmation), 200)
	return before.Confirmation
}

func TestAdvisoryActionPersonalReadAndConfirmedBrief(t *testing.T) {
	f := advisoryRecipientFixture(t)
	roles := []string{"operator", "admin", "reviewer", "viewer"}
	baseline := map[string]notice{}
	for _, role := range roles {
		n := actionNotice(t, f, role)
		if acknowledge(f.h, f.key[role], n) != 200 {
			t.Fatal("mark initial notice", role)
		}
		baseline[role] = actionNotice(t, f, role)
	}
	original := firstAcknowledgment(t, f)
	done := latestBrief(t, f, "operator")
	_, first := f.state("received")
	if done.Confirmed == nil || done.Confirmed.Revision != original.Revision || !done.Confirmed.At.Equal(first.Received) ||
		done.Confirmed.Exercise || done.Confirmation == nil || *done.Confirmation != *original {
		t.Fatal("already acknowledged brief lacks current version or time")
	}
	f.call("viewer", "GET", f.route+"/brief", "", 403)
	if a := latestBrief(t, f, "admin"); a.Confirmed != nil || a.Confirmation != nil {
		t.Fatal("another reader saw the recipient approval")
	}
	f.call("admin", "POST", "/api/advisories/sample/upgrade", "", 200)
	renewal := actionNotice(t, f, "operator")
	if renewal.Reason != "action_changed" || !renewal.Unread || !renewal.Latest || renewal.Revision <= baseline["operator"].Revision {
		t.Fatal("recipient did not receive the action notice")
	}
	for _, role := range roles[1:] {
		n := actionNotice(t, f, role)
		if n.Unread || n.Latest || n.Reason == "action_changed" || n.Revision != baseline[role].Revision ||
			acknowledge(f.h, f.key[role], renewal) != 409 {
			t.Fatal("targeted action leaked to", role)
		}
	}
	if acknowledge(f.h, f.key["operator"], baseline["operator"]) != 409 {
		t.Fatal("outdated receipt remained current")
	}
	prior := f.s.read()
	for range 2 {
		if acknowledge(f.h, f.key["operator"], renewal) != 200 {
			t.Fatal("mark changed action read")
		}
	}
	if f.s.read().sequence != prior.sequence+1 || prior.inbox.actions[f.id].read || actionNotice(t, f, "operator").Unread {
		t.Fatal("mark not personal, immutable or idempotent")
	}
	f.open()
	_, stale := f.state("stale")
	if !stale.Read || actionNotice(t, f, "operator").Unread || !stale.Published.Equal(renewal.At) {
		t.Fatal("lost personal read or publication on restore")
	}
	b := latestBrief(t, f, "operator")
	if b.Confirmed != nil || b.Confirmation == nil || b.Confirmation.Revision == original.Revision || b.EN == done.EN || b.ZH == done.ZH {
		t.Fatal("obsolete receipt appeared in new brief or action failed to change")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(original), 409)
	body := receiptBody(b.Confirmation)
	start := f.s.read().sequence
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			r := protectedRequest(f.h, f.key["operator"], "POST", f.route+"/receipt", body)
			if r.Code != 200 {
				t.Errorf("parallel receipt %d", r.Code)
			}
		})
	}
	wg.Wait()
	if f.s.read().sequence != start+1 {
		t.Fatal("parallel posts created multiple receipts")
	}
	d, got := f.state("received")
	if got.Elapsed == nil || !got.Published.Equal(renewal.At) || d.FromPublication == nil || d.FromPublication.Samples != 1 ||
		*got.Elapsed != got.Received.Sub(renewal.At).Milliseconds() {
		t.Fatal("receipt counted from wrong clock")
	}
	for range 2 {
		f.open()
		again := latestBrief(t, f, "operator")
		if again.Confirmed == nil || again.Confirmed.Revision != b.Confirmation.Revision || !again.Confirmed.At.Equal(got.Received) ||
			again.ZH != b.ZH || again.EN != b.EN || actionNotice(t, f, "operator").Unread {
			t.Fatal("reopening changed the current brief")
		}
		seq := f.s.read().sequence
		f.call("operator", "POST", f.route+"/receipt", body, 200)
		if f.s.read().sequence != seq {
			t.Fatal("old clients repeating a current receipt rewrote history")
		}
	}
	f.call("admin", "POST", "/api/advisories/sample/upgrade", "", 200)
	f.call("admin", "POST", "/api/advisories/sample/rollback", "", 200)
	_, stable := f.state("received")
	if !reflect.DeepEqual(stable, got) || actionNotice(t, f, "operator").Unread || mcpAdvisory(t, f.s.read()).Reopened != 1 {
		t.Fatal("retry or live-only rollback republished the unchanged secondary action")
	}
}

func TestAdvisoryActionRequiresValidPriorAcknowledgment(t *testing.T) {
	for _, mode := range []string{"unassigned", "assigned", "brief-only", "mandate-withdrawn", "replaced-assignee", "expired", "changed-approval"} {
		t.Run(mode, func(t *testing.T) {
			f := advisoryRecipientFixture(t)
			n := actionNotice(t, f, "operator")
			if acknowledge(f.h, f.key["operator"], n) != 200 {
				t.Fatal("mark read")
			}
			switch mode {
			case "unassigned":
			case "assigned":
				f.assign(0, "local-operator")
			case "brief-only":
				f.assign(0, "local-operator")
				if f.brief("operator") == nil {
					t.Fatal("missing brief")
				}
			default:
				firstAcknowledgment(t, f)
				grant := f.grant
				switch mode {
				case "mandate-withdrawn":
					f.mandates()
				case "replaced-assignee":
					f.assign(1, "local-admin")
				case "expired":
					grant.Until = time.Now().UTC().Add(-time.Minute)
					f.mandates(grant)
				case "changed-approval":
					grant.Approval = "different-signoff"
					f.mandates(grant)
				}
			}
			f.call("admin", "POST", "/api/advisories/sample/upgrade", "", 200)
			got := actionNotice(t, f, "operator")
			if got.Reason == "action_changed" || got.Unread || got.Latest || got.Revision != n.Revision ||
				len(f.s.read().inbox.actions) > 0 {
				t.Fatal("created an unnecessary action reminder", mode)
			}
		})
	}
}

func TestAdvisoryActionReassignmentAndCorrection(t *testing.T) {
	for _, mode := range []string{"withdraw", "replace", "correction"} {
		t.Run(mode, func(t *testing.T) {
			f := advisoryRecipientFixture(t)
			firstAcknowledgment(t, f)
			f.call("operator", "POST", "/api/advisories/sample/upgrade", "", 200)
			u := actionNotice(t, f, "operator")
			second := f.brief("operator")
			if u.Reason != "action_changed" || second == nil {
				t.Fatal("missing renewed action")
			}
			f.call("operator", "POST", f.route+"/receipt", receiptBody(second), 200)
			if latestBrief(t, f, "operator").Confirmed == nil {
				t.Fatal("missing confirmation")
			}
			switch mode {
			case "withdraw":
				f.mandates()
				if b := latestBrief(t, f, "operator"); b.Confirmed != nil || b.Confirmation != nil {
					t.Fatal("withdrawn recipient saw a valid approval")
				}
				f.call("operator", "POST", f.route+"/receipt", receiptBody(second), 409)
			case "replace":
				f.assign(1, "local-admin")
				f.call("operator", "POST", f.route+"/receipt", receiptBody(second), 403)
				f.call("operator", "GET", f.route+"/brief", "", 403)
				grant := f.grant
				grant.Assignee = "local-admin"
				f.mandates(grant)
				b := latestBrief(t, f, "admin")
				if b.Confirmed != nil || b.Confirmation == nil || b.Confirmation.Revision == second.Revision {
					t.Fatal("replacement inherited a signed brief")
				}
			case "correction":
				publish := func(a Artifact) {
					t.Helper()
					p := leasedActor(t, f.s, f.key["operator"])
					if _, err := f.s.publish([]Artifact{a}, p, "import"); err != nil {
						t.Fatal(err)
					}
				}
				publish(advisoryInput(t, vendorReport(t, "mcp-live", 46, true)))
				if b := latestBrief(t, f, "operator"); b.Confirmation != nil || b.Confirmed != nil {
					t.Fatal("withdrawn statement retained confirmed brief")
				}
				publish(advisoryInput(t, vendorReport(t, "mcp-live", 49, false)))
				f.call("operator", "POST", f.route+"/receipt", receiptBody(second), 409)
				if b := latestBrief(t, f, "operator"); b.Confirmed != nil || b.Confirmation == nil || b.Confirmation.Revision == second.Revision {
					t.Fatal("correction revived an old receipt")
				}
			}
			f.open()
			if got := actionNotice(t, f, "operator"); got.Reason == "action_changed" || got.Revision == u.Revision || acknowledge(f.h, f.key["operator"], u) != 409 {
				t.Fatal("stale designation remained current after restart")
			}
		})
	}
}

// Recreate older forms of a final v1 import in a disposable synthetic fixture.
func replayEarlierImport(t *testing.T, f *deliveryFixture, strip func(*change) error) {
	t.Helper()
	last := f.s.read().sequence
	if err := f.s.db.Update(func(tx *bolt.Tx) error {
		key := binary.BigEndian.AppendUint64(nil, last)
		j := tx.Bucket(journal)
		var r change
		if err := json.Unmarshal(j.Get(key), &r); err != nil {
			return err
		}
		if r.Sequence != last {
			return errInvalidState
		}
		if err := strip(&r); err != nil {
			return err
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if err := j.Put(key, raw); err != nil {
			return err
		}
		return putHeader(tx, f.s.access.workspaceHeader(evidence.HashBytes(raw), last))
	}); err != nil {
		t.Fatal(err)
	}
	f.open()
}

func TestAdvisoryActionPreInboxRestart(t *testing.T) {
	f := advisoryRecipientFixture(t)
	replayEarlierImport(t, f, func(r *change) error {
		if r.Sequence != 1 || len(r.Changed) == 0 {
			return errInvalidState
		}
		r.Changed = nil
		return nil
	})
	firstAcknowledgment(t, f)
	f.call("operator", "POST", "/api/advisories/sample/upgrade", "", 200)
	u := actionNotice(t, f, "operator")
	if u.Reason != "action_changed" || acknowledge(f.h, f.key["operator"], u) != 200 {
		t.Fatal("missing new action in a migrated inbox")
	}
	f.open()
	_, row := f.state("stale")
	if !row.Read || !row.Published.Equal(u.At) {
		t.Fatal("a personal notice or its read state was lost on replay")
	}
	b := latestBrief(t, f, "operator")
	if b.Confirmed != nil || b.Confirmation == nil {
		t.Fatal("receipt for a superseded action survived migration")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(b.Confirmation), 200)
	f.open()
	_, received := f.state("received")
	if !received.Read || !received.Published.Equal(u.At) || latestBrief(t, f, "operator").Confirmed == nil {
		t.Fatal("lost current acknowledgment on second restart")
	}
}

// An old log records the live change but has no personal action publication.
func TestAdvisoryActionLegacyJournalPreservesOriginalClocks(t *testing.T) {
	f := advisoryRecipientFixture(t)
	old := firstAcknowledgment(t, f)
	_, was := f.state("received")
	f.call("operator", "POST", "/api/advisories/sample/upgrade", "", 200)
	replayEarlierImport(t, f, func(r *change) error {
		if len(r.ActionUpdates) != 1 {
			return errInvalidState
		}
		r.ActionUpdates = nil
		return nil
	})
	d, row := f.state("stale")
	if d.Received != 0 || !row.Previous.Equal(was.Received) || !row.Observed.Equal(was.Observed) || !row.KnownAt.Equal(was.KnownAt) ||
		!row.Published.Equal(was.Published) || actionNotice(t, f, "operator").Reason == "action_changed" {
		t.Fatal("legacy restore fabricated a publication or reused a stale confirmation")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(old), 409)
	b := latestBrief(t, f, "operator")
	if b.Confirmation == nil || b.Confirmed != nil || b.Confirmation.Revision == old.Revision {
		t.Fatal("legacy brief reused the previous receipt")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(b.Confirmation), 200)
	f.open()
	_, confirmed := f.state("received")
	if !confirmed.Published.Equal(was.Published) || !confirmed.Observed.Equal(was.Observed) || latestBrief(t, f, "operator").Confirmed == nil {
		t.Fatal("legacy receipt disappeared on a second restart")
	}
}

func TestAdvisoryActionLateImportAndTransactionFailure(t *testing.T) {
	f := advisoryRecipientFixture(t)
	first := firstAcknowledgment(t, f)
	w := f.s.read()
	original := w.byID[f.id].Events[0]
	late := vendorReport(t, "mcp-live", 15, false)
	late.KnownAt = late.At.Add(34 * time.Minute)
	files := []Artifact{advisoryInput(t, late)}
	who := leasedActor(t, f.s, f.key["operator"])
	next, err := w.merge(files)
	if err != nil {
		t.Fatal(err)
	}
	// Fail after staging the report and the new notice. None of the
	// temporary delivery, case or publication state may survive.
	test := logChange(who, "import", "", "")
	test.lease = nil
	if err := f.s.commit(next, test); err == nil || !reflect.DeepEqual(w.inbox, f.s.read().inbox) || f.s.read().head != w.head {
		t.Fatal("failed lease check partially published the sibling action")
	}
	f.open()
	f.call("operator", "POST", f.route+"/receipt", receiptBody(first), 200)
	publish := func(a Artifact) {
		t.Helper()
		if _, err := f.s.publish([]Artifact{a}, leasedActor(t, f.s, f.key["operator"]), "import"); err != nil {
			t.Fatal(err)
		}
	}
	publish(files[0])
	v := actionNotice(t, f, "operator")
	_, row := f.state("stale")
	if v.Reason != "action_changed" || !v.At.Equal(row.Published) || !v.At.Equal(f.s.read().inbox.last.At) ||
		!v.KnownAt.Equal(original.KnownAt) || !row.Observed.Equal(original.signal.ObservedAt) ||
		v.At.Equal(late.At) || v.At.Equal(late.KnownAt) || !row.Assigned.Equal(w.inbox.delivery[f.id].assigned.At) {
		t.Fatal("late arrival borrowed a sibling clock")
	}
	revision := f.brief("operator")
	if revision == nil || revision.Revision == first.Revision {
		t.Fatal("no new summary")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(revision), 200)
	_, ack := f.state("received")
	publish(files[0])
	publish(advisoryInput(t, vendorReport(t, "mcp-live", 10, false)))
	unchanged := actionNotice(t, f, "operator")
	_, got := f.state("received")
	if v.Revision != unchanged.Revision || !reflect.DeepEqual(got, ack) {
		t.Fatal("duplicate or older evidence reset the publication clock")
	}
}

func TestAdvisoryActionExerciseAcknowledgmentHasNoPersonalRenewal(t *testing.T) {
	f := &deliveryFixture{t: t, dir: t.TempDir()}
	f.open()
	t.Cleanup(func() { _ = f.s.close() })
	f.call("operator", "POST", "/api/advisories/sample/discovery", "", 200)
	f.id = subjectID(t, f.s, "mcp-secondary")
	f.route = "/api/cases/" + f.id
	f.assign(0, "on-call")
	open := latestBrief(t, f, "operator")
	if open.Confirmation == nil || !open.Confirmation.Exercise || open.Confirmed != nil {
		t.Fatal("missing exercise")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(open.Confirmation), 200)
	b := latestBrief(t, f, "operator")
	if b.Confirmed == nil || !b.Confirmed.Exercise || b.Confirmed.At.IsZero() || b.Confirmed.Revision != open.Confirmation.Revision {
		t.Fatal("exercise not labeled as such")
	}
	f.call("operator", "POST", "/api/advisories/sample/upgrade", "", 200)
	if len(f.s.read().inbox.actions) != 0 || latestBrief(t, f, "operator").Confirmed != nil {
		t.Fatal("exercise became a protected acknowledgment")
	}
}
