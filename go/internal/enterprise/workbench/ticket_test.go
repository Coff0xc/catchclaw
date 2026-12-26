package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

const ticketAPI = "/api/tickets/"

func ticketJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func ticketGet(t *testing.T, h http.Handler, name string) []byte {
	t.Helper()
	r := request(h, "GET", ticketAPI+name)
	if r.Code != 200 || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(name, r.Code, r.Body)
	}
	return r.Body.Bytes()
}

func TestTicketOfflineAndBrowserRecomputeTheSameOriginalReports(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	standard := ticket.Summary{Bindings: 3, Verified: 1, Affected: 1, Pending: 1}
	rollback := ticket.Summary{Bindings: 3, Reopened: 1, Affected: 1, Pending: 1}
	paired := ticket.Summary{Bindings: 2, Reopened: 2}
	for _, tc := range []struct {
		name, state, reason string
		summary             ticket.Summary
	}{
		{"default", "done", "history_and_readback_match", standard},
		{"rollback", "done", "history_and_readback_match", rollback},
		{"duplicate", "done", "history_and_readback_match", standard},
		{"late", "reopened", "history_and_readback_match", standard},
		{"paired", "done", "history_and_readback_match", paired},
		{"missing", "unconfirmed", "history_incomplete", standard},
		{"missing-readback", "unconfirmed", "readback_missing", standard},
		{"conflict", "conflict", "delivery_conflict", standard},
		{"moved", "blocked", "ticket_moved", ticket.Summary{}},
		{"revoked", "blocked", "grant_revoked", ticket.Summary{}},
		{"expired", "blocked", "grant_inactive", ticket.Summary{}},
		{"stale-plan", "blocked", "stale_plan", ticket.Summary{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle := ticketGet(t, h, "template/bundle-"+tc.name)
			if tc.name == "default" {
				var sample bytes.Buffer
				if err := Run([]string{"--analyze", "ticket"}, &sample, io.Discard); err != nil || !bytes.Equal(sample.Bytes(), bundle) {
					t.Fatal("default CLI template differs from browser bundle", err)
				}
			}
			input := filepath.Join(t.TempDir(), "ticket-bundle.json")
			if err := os.WriteFile(input, bundle, 0600); err != nil {
				t.Fatal(err)
			}
			var cli bytes.Buffer
			if err := Run([]string{"--analyze", "ticket", "--input", input}, &cli, io.Discard); err != nil {
				t.Fatal(err)
			}
			example := ticketGet(t, h, "example/"+tc.name)
			var r ticket.Report
			if !bytes.Equal(example, cli.Bytes()) || json.Unmarshal(example, &r) != nil || r.Schema != ticket.ReportSchema || r.Mode != "synthetic" ||
				!r.At.Equal(ticketTime(42)) || !r.KnownAt.Equal(ticketTime(55)) || r.External.State != tc.state || r.External.Reason != tc.reason || r.Summary != tc.summary {
				t.Fatalf("mismatched clocks, decisions or output bytes, status=%+v summary=%+v rows=%+v", r.External, r.Summary, r.Deployments)
			}
			if tc.name != "paired" && (r.Business != nil || bytes.Contains(example, []byte(`"business":`))) {
				t.Fatal("inferred business results without approved links")
			}
			switch tc.name {
			case "default":
				a, b, c := r.Deployments[0], r.Deployments[1], r.Deployments[2]
				if a.State != "verified" || a.VersionSeen != "1.3.1" || a.VerifiedAt.IsZero() || b.State != "affected" ||
					c.State != "pending" || c.Reason != "version_unknown" || c.VersionSeen != "" {
					t.Fatal("ticket conflated three deployments")
				}
			case "rollback":
				if a := r.Deployments[0]; a.CaseID != ticketPolicy(false).Plan.Targets[0].CaseID || a.State != "reopened" || a.CurrentRound != 2 || a.VersionSeen != "1.3.0" || !a.VerifiedAt.IsZero() {
					t.Fatal("rollback reused a favorable review or opened a new case", a)
				}
			case "duplicate":
				if r.External.Duplicates != 2 || r.External.Notices != 2 || !r.External.ReceivedAt.Equal(ticketTime(39)) {
					t.Fatal("retry changed the ticket")
				}
			case "late":
				if !r.External.EffectiveAt.Equal(ticketTime(39)) || !r.External.ReceivedAt.Equal(ticketTime(40)) {
					t.Fatal("arrival order replaced effective order")
				}
			case "paired":
				assertTicketPair(t, r)
			}
			if tc.state == "blocked" && (r.Binding != nil || len(r.Deployments) > 0 || bytes.Contains(example, []byte("mcp-live"))) {
				t.Fatal("unapproved lookup")
			}
		})
	}
	if w := s.read(); w.sequence != 0 || len(w.Cases) != 0 || len(w.analyses) != 0 {
		t.Fatal("example modified workspace")
	}
}

func assertTicketPair(t *testing.T, r ticket.Report) {
	t.Helper()
	if r.Business == nil || r.Business.Calls != 2 || r.Business.Effects != 2 || r.Business.Delivered != 1 || len(r.Deployments) != 2 {
		t.Fatal("missing or duplicated paired business effects", r.Business, r.Deployments)
	}
	a, b := r.Deployments[0], r.Deployments[1]
	if len(a.Calls) != 2 || !reflect.DeepEqual(a.Calls, b.Calls) || a.CaseID == b.CaseID || a.VersionSeen != "1.3.0" || b.RevisionSeen != "gateway-v3" {
		t.Fatal("lost the case-specific bindings", a, b)
	}
}

func TestTicketBundleRejectsUntrustedConclusions(t *testing.T) {
	for _, name := range []string{"default", "paired"} {
		t.Run(name, func(t *testing.T) {
			raw, err := ticketScenario(name)
			if err != nil {
				t.Fatal(err)
			}
			expected, err := evaluateTicketBundle(raw)
			if err != nil {
				t.Fatal(err)
			}
			var b ticketBundle
			if err := json.Unmarshal(raw, &b); err != nil {
				t.Fatal(err)
			}
			b.Reports = append(b.Reports, b.Reports[0])
			repeated, err := evaluateTicketBundle(ticketJSON(t, b))
			if err != nil || !reflect.DeepEqual(expected, repeated) {
				t.Fatal("duplicate report created work", err)
			}
			original := b.Reports[0]
			b.Reports[0] = bytes.Replace(original, []byte(`"decision"`), []byte(`"self_assessment"`), 1)
			if _, err := evaluateTicketBundle(ticketJSON(t, b)); err == nil {
				t.Fatal("unchecked case material")
			}
			b.Reports[0] = original
			other, err := samples.ReadFile("sample/refund-behavior.json")
			if err != nil {
				t.Fatal(err)
			}
			mixed := b
			mixed.Reports = append(mixed.Reports, other)
			for _, invalid := range [][]byte{ticketJSON(t, mixed), append(bytes.Clone(raw), raw...),
				bytes.Replace(raw, []byte(`"reports"`), []byte(`"Reports"`), 1),
				bytes.Replace(raw, []byte("synthetic"), []byte("live"), 1), ticketJSON(t, expected), b.Exchange} {
				if _, err := evaluateTicketBundle(invalid); err == nil {
					t.Fatal("ambiguous, unsupported or mixed input accepted")
				}
			}
			if name == "paired" {
				b.Delegation = nil
				if _, err := evaluateTicketBundle(ticketJSON(t, b)); err == nil {
					t.Fatal("partial paired sources accepted")
				}
			}
		})
	}
}
