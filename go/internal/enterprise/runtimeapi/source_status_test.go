package runtimeapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
)

func statusSource(t *testing.T, report statusReport, id string) sourceStatus {
	t.Helper()
	for _, source := range report.Sources {
		if source.SourceID == id {
			return source
		}
	}
	t.Fatal("missing visible source", id)
	return sourceStatus{}
}

func TestScopedSourceProvenanceAndReceiptState(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		for i := range c.Feed.Policy.Sources {
			source := &c.Feed.Policy.Sources[i]
			switch source.ID {
			case "a-directory":
				source.AuthorityRef = ""
			case "a-policy":
				source.AuthorityRef = "B-task-authority"
			case "a-effective":
				source.AuthorityRef = "b-task-authority"
			}
		}
		for i := range c.Feed.Grants {
			grant := &c.Feed.Grants[i]
			if grant.SourceID == "a-grants" {
				grant.ExpiresAt = time.Now().Add(-time.Second)
			}
		}
	})
	broad := demoConsumerHeaders(f.Demo, "reviewer-demo")
	narrow := demoConsumerHeaders(f.Demo, "crm-reader")
	var protectedValues []string
	for _, credentials := range []map[string]string{f.Secrets.Sources, f.Secrets.Consumers} {
		for _, token := range credentials {
			protectedValues = append(protectedValues, token)
		}
	}
	for _, grant := range f.Config.Feed.Grants {
		protectedValues = append(protectedValues, grant.TokenSHA256)
	}
	for _, grant := range f.Config.Consumers {
		protectedValues = append(protectedValues, grant.TokenSHA256)
	}
	get := func(headers map[string]string) statusReport {
		t.Helper()
		var raw json.RawMessage
		f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusOK, &raw)
		for _, value := range protectedValues {
			if bytes.Contains(raw, []byte(value)) {
				t.Fatal("status exposed a credential or digest")
			}
		}
		var report statusReport
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		if report.Schema != "catchclaw.runtime-source-status/v1" || slices.ContainsFunc(report.Sources, func(source sourceStatus) bool {
			return source.Provenance.IndependenceVerified || source.Fresh != (source.ReceiptState == "fresh")
		}) {
			t.Fatal("status declared unverified independence or changed freshness semantics")
		}
		return report
	}
	assertScope := func(report statusReport, count, registrations int) {
		t.Helper()
		if len(report.Sources) != count {
			t.Fatal("status crossed scope boundary", len(report.Sources))
		}
		for _, id := range []string{"a-policy", "a-effective"} {
			p := statusSource(t, report, id).Provenance
			if p.AuthorityState != "registered_shared_in_view" || p.VisibleAuthorityRegistrations != registrations || p.AuthorityRef == "" {
				t.Fatal("authority registration grouping did not respect visible scope", id, p)
			}
		}
		unknown := statusSource(t, report, "a-directory").Provenance
		if unknown != (sourceProvenance{AuthorityState: "unknown"}) {
			t.Fatal("missing authority was upgraded", unknown)
		}
	}
	f.send(t, http.MethodGet, StatusPath, nil, nil, http.StatusUnauthorized, nil)
	full := get(broad)
	assertScope(full, 10, 3)
	if b := statusSource(t, full, "b-tasks"); b.Provenance.VisibleAuthorityRegistrations != 3 {
		t.Fatal("shared authority was not recognized across two permitted scopes")
	}
	local := get(narrow)
	assertScope(local, 7, 2)
	if slices.ContainsFunc(local.Sources, func(source sourceStatus) bool {
		return source.Scope != f.Proposal.Scope
	}) {
		t.Fatal("narrow source view contains foreign scopes")
	}
	if task := statusSource(t, local, "a-tasks"); task.ReceiptState != "waiting" ||
		task.Provenance.AuthorityState != "registered_single_in_view" || task.Provenance.VisibleAuthorityRegistrations != 1 {
		t.Fatal("registered single source was confused with received evidence or independent proof", task)
	}
	if expired := statusSource(t, local, "a-grants"); expired.Active || expired.ReceiptState != "inactive" || expired.Fresh {
		t.Fatal("expired source was marked fresh", expired)
	}

	push := func(id, sequence string, code int) {
		t.Helper()
		i := slices.IndexFunc(f.Exports, func(batch DemoExport) bool { return batch.SourceID == id })
		if i < 0 {
			t.Fatal("missing synthetic source export", id)
		}
		headers := demoProducerHeaders(f.Demo, id)
		headers[livefeed.SequenceHeader] = sequence
		if err := exchange(context.Background(), f.client, f.server.url, http.MethodPost, livefeed.PushPath,
			headers, f.Exports[i].Data, code, nil); err != nil {
			t.Fatal(err)
		}
	}
	push("a-policy", "1", http.StatusCreated)
	push("a-effective", "2", http.StatusConflict)
	received := get(narrow)
	fresh := statusSource(t, received, "a-policy")
	gap := statusSource(t, received, "a-effective")
	if fresh.ReceiptState != "fresh" || fresh.LastSequence != 1 || fresh.LastReceivedAt.IsZero() ||
		gap.ReceiptState != "gap" || gap.LastSequence != 0 || !gap.Gap {
		t.Fatal("receipt states disagree with accepted receipt or sequence gap", fresh, gap)
	}

	config := cloneConfig(t, f.Config)
	producer := slices.IndexFunc(config.Feed.Grants, func(grant livefeed.Grant) bool { return grant.SourceID == "a-policy" })
	if producer < 0 {
		t.Fatal("missing source grant")
	}
	config.Revision++
	config.Feed.Grants[producer].Generation++
	config.Feed.Grants[producer].Revoked = true
	f.save(t, config)
	revoked := get(narrow)
	assertScope(revoked, 7, 2)
	withdrawn := statusSource(t, revoked, "a-policy")
	if withdrawn.Active || withdrawn.ReceiptState != "inactive" || !withdrawn.LastReceivedAt.Equal(fresh.LastReceivedAt) {
		t.Fatal("withdrawn source lost durable prior receipt or showed active evidence", withdrawn)
	}
	if err := f.server.close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	server, err := startDemoServer(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	f.server = server
	restored := get(narrow)
	assertScope(restored, 7, 2)
	if statusSource(t, restored, "a-policy") != withdrawn || statusSource(t, restored, "a-effective") != gap {
		t.Fatal("restarted source status did not preserve withdrawal and durable gap/receipt")
	}
	producerToken, digest, err := demoToken()
	if err != nil {
		t.Fatal(err)
	}
	protectedValues = append(protectedValues, producerToken, digest)
	config.Revision++
	config.Feed.Grants[producer].Generation++
	config.Feed.Grants[producer].Revoked = false
	config.Feed.Grants[producer].TokenSHA256 = digest
	f.save(t, config)
	renewed := get(narrow)
	assertScope(renewed, 7, 2)
	if statusSource(t, renewed, "a-policy") != fresh {
		t.Fatal("same-registration renewal did not recover previous receipt state")
	}

	consumer := slices.IndexFunc(config.Consumers, func(grant ConsumerGrant) bool { return grant.ID == "reviewer-demo" })
	if consumer < 0 {
		t.Fatal("missing broad consumer grant")
	}
	config.Revision++
	config.Consumers[consumer].Generation++
	config.Consumers[consumer].Revoked = true
	f.save(t, config)
	f.send(t, http.MethodGet, StatusPath, broad, nil, http.StatusUnauthorized, nil)
	token, digest, err := demoToken()
	if err != nil {
		t.Fatal(err)
	}
	protectedValues = append(protectedValues, token, digest)
	config.Revision++
	config.Consumers[consumer].Generation++
	config.Consumers[consumer].Revoked = false
	config.Consumers[consumer].Scopes = config.Consumers[consumer].Scopes[:1]
	config.Consumers[consumer].TokenSHA256 = digest
	f.save(t, config)
	f.send(t, http.MethodGet, StatusPath, broad, nil, http.StatusUnauthorized, nil)
	broad[ConsumerGenerationHeader] = "3"
	broad["Authorization"] = "Bearer " + token
	narrowed := get(broad)
	assertScope(narrowed, 7, 2)
	t.Log("authority registration count: two authorized scopes=3, one scope=2; waiting, receipt, gap, expiry, withdrawal, restart and renewal verified")
}

func TestReceiptStateBoundary(t *testing.T) {
	at := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		source runtimeview.SourceState
		want   string
	}{
		{runtimeview.SourceState{}, "inactive"},
		{runtimeview.SourceState{Active: true, Gap: true}, "gap"},
		{runtimeview.SourceState{Active: true}, "waiting"},
		{runtimeview.SourceState{Active: true, LastReceivedAt: at.Add(-time.Minute)}, "fresh"},
		{runtimeview.SourceState{Active: true, LastReceivedAt: at.Add(-time.Minute - time.Nanosecond)}, "stale"},
		{runtimeview.SourceState{Active: true, LastReceivedAt: at.Add(time.Nanosecond)}, "stale"},
	} {
		if got := receiptState(tc.source, at, time.Minute); got != tc.want {
			t.Fatal("unexpected receipt status", tc.want, got)
		}
	}
}
