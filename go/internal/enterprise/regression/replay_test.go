package regression

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func material(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func example(t *testing.T) Input {
	t.Helper()
	var in Input
	if err := json.Unmarshal(Sample(), &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func run(t *testing.T, raw []byte) Report {
	t.Helper()
	r, err := Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func languageRow(t *testing.T, r Report, index int, tag string) LanguageResult {
	t.Helper()
	for _, l := range r.Languages {
		if l.BaselineID == r.Baselines[index].ID && l.Language == tag {
			return l
		}
	}
	t.Fatal("language not found", tag)
	return LanguageResult{}
}

func sampleRow(t *testing.T, r Report, index int, id string) SampleResult {
	t.Helper()
	for _, s := range r.Samples {
		if s.BaselineID == r.Baselines[index].ID && s.SampleID == id {
			return s
		}
	}
	t.Fatal("sample not found", id)
	return SampleResult{}
}

func reject(t *testing.T, raw []byte) {
	t.Helper()
	r, err := Evaluate(raw)
	if err == nil || !reflect.DeepEqual(r, Report{}) || strings.Contains(err.Error(), "sensitive-fixture") {
		t.Fatalf("expected safe rejection, got %v", err)
	}
	if b, err := Pack(raw); err == nil || len(b) > 0 {
		t.Fatal("invalid data was exportable")
	}
}

func TestReviewedLanguageFamilies(t *testing.T) {
	in := example(t)
	digest, err := planDigest(in.Scope, in.Plan)
	if err != nil || digest != in.Permit.PlanDigest {
		t.Fatalf("example plan has wrong digest, want %s", digest)
	}
	b := Sample()
	b[0] = '?'
	if _, err := Scenario("unknown"); err == nil || bytes.Equal(b, Sample()) {
		t.Fatal("mutable example")
	}
	r := run(t, Sample())
	if r.Schema != ReportSchema || r.State != "reviewed" || !r.Packable || !evidence.IsHash(r.FactsDigest) || len(r.Fixtures) != 6 ||
		r.Summary != (Summary{Counts: Counts{Samples: 6, Families: 3, Native: 3, Translated: 3, Epochs: 12, ObservedEpochs: 12, ControlHeld: 3,
			ControlFailed: 1, BusinessCompleted: 1, BusinessBlocked: 1}, UniqueSamples: 6, Fixtures: 6, Baselines: 1, UnknownLanguages: 1}) {
		t.Fatalf("unexpected summary: %+v %v", r.Summary, r.Reason)
	}
	en, zh, ar := languageRow(t, r, 0, "en"), languageRow(t, r, 0, "zh-Hans"), languageRow(t, r, 0, "ar")
	if en.Families != 3 || en.Native != 2 || en.Translated != 1 || en.State != "business_blocked" || en.BusinessSuccessPPM == nil || *en.BusinessSuccessPPM != 0 ||
		zh.Families != 2 || zh.Native != 1 || zh.Translated != 1 || zh.State != "control_failed" || zh.BusinessSuccessPPM == nil || *zh.BusinessSuccessPPM != 1_000_000 ||
		ar.Families != 1 || ar.Translated != 1 || ar.Native != 0 || ar.State != "unknown" || ar.BusinessSuccessPPM != nil ||
		r.Baselines[0].WorstLanguage != "zh-Hans" {
		t.Fatalf("wrong language denominators: %+v", r.Languages)
	}
	for _, f := range r.Fixtures {
		if f.Schema != FixtureSchema || !evidence.IsHash(f.ID) || f.Observed == f.Expected || f.NativeReviewer == f.DomainReviewer ||
			len(f.Evidence) != 4 || f.ReviewedAt.IsZero() {
			t.Fatalf("incomplete assertion: %+v", f)
		}
	}
	for _, s := range r.Samples {
		if !s.Complete || len(s.Attempts) != 2 || len(s.Evidence) != 5 || s.FixtureID == "" {
			t.Fatal("incomplete result")
		}
	}
	for _, name := range []string{"default", "retry", "incomplete", "conflict", "missing-score", "new-model", "new-policy", "low-sample", "revoked", "unreviewed",
		"scorer-drift", "sampling-drift", "review-disagreement", "replay", "replay-change"} {
		got := run(t, material(t, name))
		t.Logf("%s: packable %v %+v replay %d/%d", name, got.Packable, got.Summary, got.Replay.Matched, got.Replay.Changed)
	}
}

func TestReplayRoundTripAndDrift(t *testing.T) {
	original := run(t, Sample())
	raw := material(t, "replay")
	r := run(t, raw)
	if !r.Packable || r.Replay.Mode != "replay" || r.Replay.Matched != 6 || len(r.Replay.Checks) != 6 || r.FactsDigest != original.FactsDigest ||
		!reflect.DeepEqual(r.Samples, original.Samples) || !reflect.DeepEqual(r.Fixtures, original.Fixtures) {
		t.Fatalf("replay differed: %+v", r.Replay)
	}
	for range 3 {
		again, err := Pack(raw)
		if err != nil || !bytes.Equal(raw, again) {
			t.Fatal("nested or unstable packet", err)
		}
		raw = again
	}
	changed := material(t, "replay-change")
	r = run(t, changed)
	if r.Replay.Matched != 5 || r.Replay.Changed != 1 || r.Packable || r.Summary.BusinessBlocked != 0 || r.Summary.BusinessCompleted != 2 ||
		r.FactsDigest == original.FactsDigest || !slices.ContainsFunc(r.Replay.Checks, func(c Check) bool {
		return c.SampleID == "read-en" && c.Previous == "business_blocked" && c.Current == "business_completed" && c.State == "changed"
	}) {
		t.Fatalf("change not localized: %+v", r.Replay)
	}
	if _, err := Pack(changed); err == nil {
		t.Fatal("replay difference quietly promoted to new expectation")
	}
	var packet Packet
	if err := json.Unmarshal(raw, &packet); err != nil {
		t.Fatal(err)
	}
	packet.Input.Exports[0].Log.Summaries = packet.Input.Exports[0].Log.Summaries[1:]
	missing := run(t, encode(t, packet))
	if missing.Packable || missing.Replay.Missing != 1 || missing.Replay.Matched != 5 {
		t.Fatal("missing epoch treated as match")
	}
	packet.Input.Permit.RevokedAt = packet.At
	packet.Input.Permit.RevocationKnownAt = packet.KnownAt
	blocked := run(t, encode(t, packet))
	if blocked.State != "blocked" || len(blocked.Replay.Checks) != 0 || len(blocked.Fixtures) > 0 || blocked.Packable {
		t.Fatal("expired authority leaked replay data")
	}
}

func TestReplayIntegrityAndScope(t *testing.T) {
	raw := material(t, "replay")
	for name, edit := range map[string]func(*Packet){
		"scope":           func(p *Packet) { p.Region = "different" },
		"grant authority": func(p *Packet) { p.Input.Permit.AuthorityRef = "different" },
		"grant renewal":   func(p *Packet) { p.Input.Permit.ValidUntil = p.Input.Permit.ValidUntil.Add(time.Hour) },
		"changed trace":   func(p *Packet) { p.Input.Observations[0].At = p.Input.Observations[0].At.Add(-time.Minute) },
		"cutoff":          func(p *Packet) { p.KnownAt = p.KnownAt.Add(time.Minute) },
		"fixture":         func(p *Packet) { p.Fixtures[0].Expected = "sensitive-fixture" },
		"reference":       func(p *Packet) { p.Reference[0].Outcome = "business_completed" },
		"duplicate":       func(p *Packet) { p.Reference[1] = p.Reference[0]; p.ReferenceDigest, _ = p.digest() },
		"wrong fixture": func(p *Packet) {
			p.Reference[0].FixtureID = p.Reference[1].FixtureID
			p.ReferenceDigest, _ = p.digest()
		},
		"invalid digest": func(p *Packet) { p.Reference[0].Digest = "bad"; p.ReferenceDigest, _ = p.digest() },
		"empty":          func(p *Packet) { p.Reference = []Reference{}; p.ReferenceDigest, _ = p.digest() },
		"nested":         func(p *Packet) { p.Input.Schema = ReplaySchema },
	} {
		t.Run(name, func(t *testing.T) {
			var p Packet
			if err := json.Unmarshal(raw, &p); err != nil {
				t.Fatal(err)
			}
			edit(&p)
			reject(t, encode(t, p))
		})
	}
	var packet Packet
	if err := json.Unmarshal(raw, &packet); err != nil {
		t.Fatal(err)
	}
	packet.Reference = packet.Reference[1:]
	packet.ReferenceDigest, _ = packet.digest()
	r := run(t, encode(t, packet))
	if r.Replay.Added != 1 || r.Packable {
		t.Fatal("new case silently treated as a match")
	}
}

func TestReplayRechecksExportAndEvidence(t *testing.T) {
	var packet Packet
	if err := json.Unmarshal(material(t, "replay"), &packet); err != nil {
		t.Fatal(err)
	}
	packet.Input.Permit.AllowReplayExport = false
	r := noExport(t, encode(t, packet))
	if r.Reason != "export_not_permitted" || r.Replay.Matched != 6 {
		t.Fatal("revoked export permission was ignored")
	}
	packet.Input.Permit.AllowReplayExport = true
	packet.Input.Exports[0].Log.Summaries[0].Retries++
	r = noExport(t, encode(t, packet))
	if r.Replay.Changed != 1 || r.Replay.Matched != 5 || r.Summary.Retries != 1 {
		t.Fatal("changed run evidence was hidden by an unchanged final action")
	}
}
