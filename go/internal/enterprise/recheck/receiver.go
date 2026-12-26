package recheck

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

type receiver struct {
	Receiver
	keyDir      string
	anchors     map[string]Anchor
	active      map[string]attestation.Trust
	trustDigest string
}

func decode(raw []byte, v any) error {
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) || ingest.DecodeDocument(raw, v) != nil {
		return errors.New("expected one bounded synthetic recheck document")
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(v)
	if err != nil || typedErr != nil || wire != typed {
		return errors.New("expected exact recheck fields")
	}
	return nil
}

func readRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("expected a bounded regular receiver file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.New("cannot read bounded receiver file")
	}
	return raw, nil
}

func validWindow(w catalog.Window) bool {
	if w.KnownAt.IsZero() || w.ValidFrom.IsZero() || !w.ValidUntil.After(w.ValidFrom) ||
		w.RevokedAt.IsZero() != w.RevocationKnownAt.IsZero() {
		return false
	}
	return w.RevokedAt.IsZero() || (!w.RevokedAt.Before(w.ValidFrom) && !w.RevocationKnownAt.Before(w.KnownAt) && !w.RevocationKnownAt.Before(w.RevokedAt))
}

func reference(values ...string) bool {
	for _, v := range values {
		if !ingest.EvidenceReference(v) {
			return false
		}
	}
	return true
}

func loadReceiver(path string) (receiver, error) {
	raw, err := readRegular(path, ingest.MaxInputBytes)
	if err != nil {
		return receiver{}, err
	}
	r := receiver{keyDir: filepath.Dir(path), anchors: map[string]Anchor{}, active: map[string]attestation.Trust{}}
	if err := decode(raw, &r.Receiver); err != nil {
		return receiver{}, err
	}
	if r.Schema != ReceiverSchema || r.Mode != synthetic || !reference(r.Scope.TenantID, r.Scope.Region, r.Scope.Environment, r.Verifier.Name, r.Verifier.Version) ||
		r.At.IsZero() || r.Now.Before(r.At) || r.At.Nanosecond() != 0 || r.TTLSeconds < 1 || r.TTLSeconds > 86400 ||
		len(r.Bindings) < 1 || len(r.Bindings) > maxRows || len(r.Trust) < 1 || len(r.Trust) > maxSources ||
		len(r.Policy.Claims)+len(r.Policy.Rules) > maxRows || r.Policy.Validate() != nil {
		return receiver{}, errors.New("invalid receiver scope, evaluation clocks or limits")
	}
	r.At, r.Now = r.At.UTC(), r.Now.UTC()
	seen := map[string]bool{}
	for _, b := range r.Bindings {
		if !reference(b.ID, b.Subject.Name, b.Subject.Version, b.Subject.ProductID) || seen[b.ID] || len(b.Sources) > maxSources ||
			len(b.Subject.Components) > maxItems {
			return receiver{}, errors.New("unique bounded subject bindings required")
		}
		seen[b.ID] = true
		registered := map[string]bool{}
		for _, g := range b.Sources {
			if !reference(g.SourceID, g.AuthorityRef, g.GrantRef, g.Component, g.Producer) || registered[g.SourceID] ||
				!validWindow(g.Window) || g.MaxAgeSeconds < 1 || g.MaxAgeSeconds > 86400 || len(g.LocalBundles) > maxItems {
				return receiver{}, errors.New("invalid source registration or grant")
			}
			for _, id := range g.LocalBundles {
				if !evidence.IsHash(id) {
					return receiver{}, errors.New("invalid local material identity")
				}
			}
			registered[g.SourceID] = true
		}
	}
	var current []string
	for _, a := range r.Trust {
		pub, err := attestation.ParsePublicPEM([]byte(a.PublicPEM))
		if err != nil || !validWindow(a.Window) || !reference(pub.Principal) || r.anchors[pub.KeyID].PublicPEM != "" {
			return receiver{}, errors.New("distinct receiver trust anchors and valid windows required")
		}
		r.anchors[pub.KeyID] = a
		if a.Window.Covers(r.Now, r.Now) {
			r.active[pub.KeyID] = *pub
			current = append(current, pub.KeyID)
		}
	}
	if r.anchors[r.SignerID].PublicPEM == "" {
		return receiver{}, errors.New("receiver signer is not registered")
	}
	r.trustDigest, err = evidence.HashValue(struct {
		Signer  string
		Anchors []Anchor
		Current []string
	}{r.SignerID, r.Trust, current})
	return r, err
}

// Verify scope, grants, native identities and current eligibility before
// touching derived state. A source claiming local trust cannot self-pin.
func (r receiver) prepare(q Request) (candidate, string, error) {
	if q.Scope != r.Scope {
		return candidate{}, "scope_mismatch", nil
	}
	i := slices.IndexFunc(r.Bindings, func(b Binding) bool { return b.ID == q.BindingID })
	if i < 0 {
		return candidate{}, "binding_not_registered", nil
	}
	b := r.Bindings[i]
	if q.Subject != b.Subject.Name+"@"+b.Subject.Version || q.Bundle.Subject != q.Subject {
		return candidate{}, "subject_mismatch", nil
	}
	if _, ok := r.active[r.SignerID]; !ok {
		return candidate{}, "signing_authority_inactive", nil
	}
	if len(q.Sources) == 0 || len(q.Sources) != len(b.Sources) {
		return candidate{}, "source_coverage_changed", nil
	}
	grants := map[string]Grant{}
	for _, g := range b.Sources {
		if !g.Window.Covers(r.At, r.Now) || !g.Window.Covers(r.Now, r.Now) {
			return candidate{}, "grant_inactive", nil
		}
		grants[g.SourceID] = g
	}
	covered := map[string]bool{}
	for _, s := range q.Sources {
		g, ok := grants[s.SourceID]
		if !ok || covered[s.SourceID] || g.AuthorityRef != s.AuthorityRef || g.GrantRef != s.GrantRef || !reference(s.Revision) {
			return candidate{}, "source_identity_mismatch", nil
		}
		covered[s.SourceID] = true
	}
	if q.Bundle.Schema != evidence.BundleSchema || q.Bundle.Items == nil || len(q.Bundle.Items) > maxItems {
		return candidate{}, "invalid_bundle", nil
	}
	// Ref paths are never passed to an integrity checker.
	for _, item := range q.Bundle.Items {
		p := item.Payload
		if p == nil || p.Ref != "" || p.Encoding != evidence.EncodingJSON || len(p.Inline) == 0 || p.Data != "" || p.Text != "" {
			return candidate{}, "inline_json_required", nil
		}
	}
	if q.Bundle.Validate() != nil {
		return candidate{}, "invalid_evidence", nil
	}
	digest, err := q.Bundle.Digest()
	if err != nil {
		return candidate{}, "", err
	}
	c := candidate{bundle: q.Bundle}
	c.bundle.Items = []evidence.Item{}
	present := map[string]bool{}
	for _, item := range q.Bundle.Items {
		g, ok := grants[item.Source]
		if !ok || item.Component != g.Component || item.Lineage.Actor != g.AuthorityRef || item.Lineage.Producer != g.Producer {
			return candidate{}, "evidence_source_mismatch", nil
		}
		captured, err := time.Parse(time.RFC3339Nano, item.CapturedAt)
		if err != nil || captured.After(r.At) || !g.Window.Covers(captured, r.Now) {
			return candidate{}, "capture_outside_grant", nil
		}
		if item.Local() && !slices.Contains(g.LocalBundles, digest) {
			return candidate{}, "unapproved_local_evidence", nil
		}
		if !r.Now.Before(captured.Add(time.Duration(g.MaxAgeSeconds) * time.Second)) {
			c.stale = true
			continue
		}
		present[item.Source] = true
		c.bundle.Items = append(c.bundle.Items, item)
	}
	// Do not silently improve the verdict by dropping a stale or missing
	// counterexample from one required source and accepting the other.
	if c.stale || len(present) != len(grants) {
		c.bundle.Items = []evidence.Item{}
	}
	plan, err := acceptance.Compile(b.Subject, r.Policy)
	if err != nil || len(plan.Claims) < 1 || len(plan.Claims) > maxRows || plan.CheckIdentity() != nil {
		return candidate{}, "", errors.New("invalid receiver acceptance plan")
	}
	registry := verifier.NewRegistry()
	var implementations []string
	for _, claim := range plan.Claims {
		if len(claim.Verifiers) < 1 || len(claim.Verifiers) > maxSources {
			return candidate{}, "", errors.New("invalid verifier count")
		}
		for _, v := range claim.Verifiers {
			if !registry.Supports(v.Type) || v.Type != strings.ToLower(strings.TrimSpace(v.Type)) {
				return candidate{}, "", errors.New("unsupported built-in verifier")
			}
			implementations = append(implementations, v.Type)
		}
	}
	c.plan = plan
	c.pins = pins{Scope: r.Scope, BindingID: b.ID, At: r.At, Verifier: r.Verifier,
		Engine:   "catchclaw/acceptance-v1@" + buildinfo.Version + ":" + strings.Join(implementations, ","),
		Evidence: digest, Plan: plan.PlanID, Trust: r.trustDigest, TTLSeconds: r.TTLSeconds}
	for _, x := range []struct {
		dst *string
		v   any
	}{
		{&c.pins.Subject, b.Subject}, {&c.pins.Grants, b.Sources}, {&c.pins.Sources, q.Sources},
		{&c.pins.Policy, plan.Policy}, {&c.pins.Eligible, c.bundle},
	} {
		*x.dst, err = evidence.HashValue(x.v)
		if err != nil {
			return candidate{}, "", err
		}
	}
	return c, "", nil
}
