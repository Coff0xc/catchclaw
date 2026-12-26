package recheck

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func (e exercise) stored(t *testing.T) (string, entry, []byte) {
	t.Helper()
	names, err := os.ReadDir(e.cache)
	if err != nil || len(names) != 1 {
		t.Fatalf("expected a single derived file %v %+v", err, names)
	}
	path := filepath.Join(e.cache, names[0].Name())
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored entry
	if err := decode(data, &stored); err != nil || !stored.valid() {
		t.Fatalf("invalid stored entry %v", err)
	}
	return path, stored, data
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSignedArchiveRemainsNative(t *testing.T) {
	e := setup(t)
	e.seed(t)
	_, stored, _ := e.stored(t)
	r, err := loadReceiver(e.path("current"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := stored.Body.Profile.SaveProfile(path); err != nil {
		t.Fatal(err)
	}
	archived, err := acceptance.LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := attestation.VerifyProfile(archived, r.active[r.SignerID])
	if err != nil || !verified.Trusted || !verified.Valid || acceptance.VerifyEmbeddedSignature(archived) != nil {
		t.Fatal("legacy signature verification failed")
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Run(t.Context(), e.path("current"), before, e.root, true); err == nil {
		t.Fatal("archived decision accepted as a request")
	}
	if _, err := Run(t.Context(), e.path("current"), Sample(), nil, false); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !slices.Equal(before, after) {
		t.Fatal("archived signed material was changed")
	}
}

func TestDerivedCorruptionAndInterruptedWrite(t *testing.T) {
	e := setup(t)
	first := e.seed(t)
	path, stored, data := e.stored(t)
	write(t, filepath.Join(e.cache, ".recheck-stage-crash"), []byte("{"))
	if out := e.run(t, "current", "default"); out.Hits != 1 {
		t.Fatal("abandoned stage superseded valid cache")
	}
	changed := stored
	changed.Body.ExpiresAt = changed.Body.ExpiresAt.Add(time.Hour)
	changed.Body.Pins.TTLSeconds += 3600
	promoted := stored
	promoted.Body.Profile.Decision.Outcome = "edited"
	for _, bad := range [][]byte{[]byte("{"), []byte("{}"), raw(t, changed), raw(t, promoted), raw(t, stored.Body.Profile), data[:len(data)/2]} {
		write(t, path, bad)
		out := e.run(t, "current", "default")
		if out.VerifierCalls != 1 || !slices.Contains(out.Results[0].Reasons, "derived_damaged") ||
			out.Results[0].Profile.ProfileID != first.Results[0].Profile.ProfileID {
			t.Fatalf("corrupt state reused %+v", out)
		}
		if next := e.run(t, "current", "default"); next.Hits != 1 {
			t.Fatal("damaged state not repaired")
		}
	}
}

func TestEmbeddedKeyCannotAuthorizeItself(t *testing.T) {
	ours, other := setup(t), setup(t)
	ours.seed(t)
	other.seed(t)
	path, _, _ := ours.stored(t)
	_, _, foreign := other.stored(t)
	write(t, path, foreign)
	if out := ours.run(t, "current", "default"); out.VerifierCalls != 1 || !slices.Contains(out.Results[0].Reasons, "trust_rotated") {
		t.Fatal("foreign signed document promoted itself")
	}
	r, err := loadReceiver(ours.path("current"))
	if err != nil {
		t.Fatal(err)
	}
	// A read-only hit and --full need no signing material.
	if err := os.Remove(filepath.Join(ours.dir, privateFile(r.SignerID))); err != nil {
		t.Fatal(err)
	}
	if out := ours.run(t, "current", "default"); out.VerifierCalls != 0 || out.Hits != 1 {
		t.Fatal("a hit attempted to sign")
	}
	if _, err := Run(t.Context(), ours.path("current"), Sample(), nil, false); err != nil {
		t.Fatal(err)
	}
}

func TestReceiverRereadAndScopeIsolation(t *testing.T) {
	e := setup(t)
	e.seed(t)
	path, _, prior := e.stored(t)
	r, err := loadReceiver(e.path("current"))
	if err != nil {
		t.Fatal(err)
	}
	r.Bindings[0].Sources[0].Window.RevokedAt = r.At
	r.Bindings[0].Sources[0].Window.RevocationKnownAt = r.Now
	write(t, e.path("current"), raw(t, r.Receiver))
	out := e.run(t, "current", "default")
	if out.Denied != 1 || out.VerifierCalls != 0 {
		t.Fatal("receiver grant was not reread")
	}
	current, err := os.ReadFile(path)
	if err != nil || !slices.Equal(prior, current) {
		t.Fatal("denial changed state")
	}

	other, err := loadReceiver(e.path("renewed"))
	if err != nil {
		t.Fatal(err)
	}
	other.Scope.Region = "other"
	write(t, e.path("other"), raw(t, other.Receiver))
	out = e.run(t, "other", "cross-scope")
	if out.Misses != 1 || out.Hits != 0 {
		t.Fatal("shared cache across regions")
	}
	var in Input
	if err := decode(sample(t, "cross-scope"), &in); err != nil {
		t.Fatal(err)
	}
	c, reason, err := other.prepare(in.Requests[0])
	if err != nil || reason != "" {
		t.Fatal("bad fixture")
	}
	slot, err := c.slot()
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(e.cache, slot), prior)
	if out := e.run(t, "other", "cross-scope"); !slices.Contains(out.Results[0].Reasons, "scope_mismatch") || out.VerifierCalls != 1 {
		t.Fatal("misplaced cache entry reused across regions")
	}
}

func TestCurrentTrustAndIdentity(t *testing.T) {
	for name, tc := range map[string]struct {
		reason string
		change func(*Receiver)
	}{
		"trust-expiry": {"trust_expired", func(r *Receiver) {
			r.Trust[0].Window.ValidUntil = r.Now
			second, err := attestation.ParsePublicPEM([]byte(r.Trust[1].PublicPEM))
			if err != nil {
				t.Fatal(err)
			}
			r.SignerID = second.KeyID
		}},
		"inactive-anchor":   {"signing_authority_inactive", func(r *Receiver) { r.Trust[0].Window.ValidUntil = r.Now }},
		"verifier-identity": {"verifier_changed", func(r *Receiver) { r.Verifier.Name = "another-verifier" }},
		"trust-context":     {"trust_context_changed", func(r *Receiver) { r.Trust[1].Window.ValidUntil = r.Now }},
		"subject-release":   {"subject_changed", func(r *Receiver) { r.Bindings[0].Subject.Release = "other-release" }},
		"source-window":     {"grant_inactive", func(r *Receiver) { r.Bindings[0].Sources[0].Window.ValidUntil = r.Now }},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.seed(t)
			r, err := loadReceiver(e.path("current"))
			if err != nil {
				t.Fatal(err)
			}
			tc.change(&r.Receiver)
			write(t, e.path("current"), raw(t, r.Receiver))
			out := e.run(t, "current", "default")
			if out.Hits != 0 || !slices.Contains(out.Results[0].Reasons, tc.reason) {
				t.Fatalf("wrong reason %+v", out.Results)
			}
		})
	}
}

func TestConcurrentMixedWritersAndReaders(t *testing.T) {
	e := setup(t)
	e.seed(t)
	const n = 12
	inputs := [][]byte{Sample(), sample(t, "corrected"), sample(t, "producer")}
	errors := make(chan error, n)
	var workers sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		workers.Go(func() {
			<-start
			out, err := Run(t.Context(), e.path("current"), inputs[i%len(inputs)], e.root, true)
			if err != nil {
				errors <- err
				return
			}
			row := out.Results[0]
			if row.FullMatch == nil || !*row.FullMatch || row.Profile.CheckIntegrity() != nil {
				errors <- fmt.Errorf("invalid result %d", i)
			}
		})
	}
	close(start)
	workers.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
	e.stored(t)
	_ = e.run(t, "current", "default")
	if e.run(t, "current", "default").Hits != 1 {
		t.Fatal("last independent comparison was not reusable")
	}
}

func TestExactSourceCoverage(t *testing.T) {
	e := setup(t)
	e.seed(t)
	var in Input
	if err := decode(Sample(), &in); err != nil {
		t.Fatal(err)
	}
	r, err := loadReceiver(e.path("current"))
	if err != nil {
		t.Fatal(err)
	}
	q := &in.Requests[0]
	extra := r.Bindings[0].Sources[0]
	extra.GrantRef, extra.SourceID, extra.AuthorityRef = "other-grant", "other-source", "other-authority"
	r.Bindings[0].Sources = append(r.Bindings[0].Sources, extra)
	write(t, e.path("current"), raw(t, r.Receiver))
	if out := e.run(t, "current", "default"); out.Denied != 1 || out.Results[0].Reasons[0] != "source_coverage_changed" {
		t.Fatal("omitted second source")
	}
	q.Sources = append(q.Sources, Source{SourceID: extra.SourceID, AuthorityRef: extra.AuthorityRef, GrantRef: extra.GrantRef, Revision: "v1"})
	second := q.Bundle.Items[0]
	second.Source, second.Lineage.Actor, second.Lineage.Trust = extra.SourceID, extra.AuthorityRef, evidence.TrustFirst
	if err := second.Seal(""); err != nil {
		t.Fatal(err)
	}
	q.Bundle.Items = append(q.Bundle.Items, second)
	digest, err := q.Bundle.Digest()
	if err != nil {
		t.Fatal(err)
	}
	r.Bindings[0].Sources[0].LocalBundles = []string{digest}
	write(t, e.path("current"), raw(t, r.Receiver))
	out, err := Run(t.Context(), e.path("current"), raw(t, in), e.root, true)
	if err != nil || out.Misses != 1 || !slices.Contains(out.Results[0].Reasons, "grants_changed") || out.Results[0].Profile.Receipts[0].Evidence != acceptance.EvidenceSupported {
		t.Fatalf("lost producer trust boundary %v %+v", err, out)
	}
	q.Sources[1].Revision = "v2"
	next, err := Run(t.Context(), e.path("current"), raw(t, in), e.root, true)
	if err != nil || next.Misses != 1 || !slices.Contains(next.Results[0].Reasons, "sources_changed") {
		t.Fatal("second source revision not pinned")
	}
	r.Bindings[0].Sources[1].MaxAgeSeconds = 30
	write(t, e.path("current"), raw(t, r.Receiver))
	stale, err := Run(t.Context(), e.path("current"), raw(t, in), e.root, true)
	if err != nil || stale.Misses != 1 || !slices.Contains(stale.Results[0].Reasons, "evidence_stale") || stale.Results[0].Profile.Receipts[0].Evidence != acceptance.EvidenceMissing {
		t.Fatal("stale second source silently raised the first source to verified")
	}
}
