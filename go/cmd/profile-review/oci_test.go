package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/disclosure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/reviewoci"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

const (
	confidential = "not-for-logs"
	stableTag    = "org.opencontainers.image.ref.name"
	configMedia  = "application/vnd.oci.image.config.v1+json"
)

type obj map[string]any

func requireOCI(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func readOCI(t *testing.T, name string) []byte {
	t.Helper()
	v, err := os.ReadFile(name)
	requireOCI(t, err)
	return v
}
func putOCI(t *testing.T, name string, v []byte) {
	t.Helper()
	requireOCI(t, os.WriteFile(name, v, 0o600))
}
func rawOCI(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	requireOCI(t, err)
	return b
}
func digestOCI(t *testing.T, v any) string {
	t.Helper()
	d, err := evidence.HashValue(v)
	requireOCI(t, err)
	return d
}
func tempOCI(t *testing.T) string {
	t.Helper()
	path, err := filepath.EvalSymlinks(t.TempDir())
	requireOCI(t, err)
	return path
}

type layoutFixture struct {
	root    string
	entries []obj
}

func newLayout(t *testing.T) *layoutFixture {
	t.Helper()
	l := &layoutFixture{root: tempOCI(t)}
	requireOCI(t, os.MkdirAll(filepath.Join(l.root, "blobs", "sha256"), 0o700))
	putOCI(t, filepath.Join(l.root, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`))
	return l
}
func (l *layoutFixture) path(d reviewoci.Descriptor) string {
	return filepath.Join(l.root, "blobs", "sha256", strings.TrimPrefix(d.Digest, "sha256:"))
}
func (l *layoutFixture) blob(t *testing.T, media string, raw []byte) reviewoci.Descriptor {
	t.Helper()
	d := reviewoci.Descriptor{MediaType: media, Digest: evidence.HashBytes(raw), Size: int64(len(raw))}
	putOCI(t, l.path(d), raw)
	return d
}
func (l *layoutFixture) index(t *testing.T) {
	t.Helper()
	putOCI(t, filepath.Join(l.root, "index.json"), rawOCI(t, obj{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": l.entries}))
}
func (l *layoutFixture) register(t *testing.T, d reviewoci.Descriptor, kind string) {
	t.Helper()
	e := obj{"mediaType": d.MediaType, "size": d.Size, "digest": d.Digest}
	if kind == "" {
		for _, entry := range l.entries {
			delete(entry, "annotations")
		}
		e["annotations"] = obj{stableTag: "current"}
	} else {
		e["artifactType"] = kind
	}
	l.entries = append(l.entries, e)
	l.index(t)
}
func (l *layoutFixture) image(t *testing.T, label string) reviewoci.Descriptor {
	t.Helper()
	config := l.blob(t, configMedia, rawOCI(t, obj{"os": "linux", "architecture": "amd64", "config": obj{"Labels": obj{"synthetic": label}}, "rootfs": obj{"type": "layers", "diff_ids": []string{}}}))
	subject := l.blob(t, reviewoci.ImageManifest, rawOCI(t, obj{"schemaVersion": 2, "mediaType": reviewoci.ImageManifest, "config": config, "layers": []obj{}}))
	l.register(t, subject, "")
	return subject
}

type delivery struct {
	req      reviewoci.Request
	scope    disclosure.Scope
	binding  reviewoci.Binding
	files    []string
	proposal reviewoci.Proposal
}

// Only this fixture issues synthetic grants. The application has no
// signing, approval, attachment, tag-moving or layout-writing operation.
func approvedDelivery(t *testing.T, l *layoutFixture, subject reviewoci.Descriptor, level string) *delivery {
	t.Helper()
	return approvedWithRegistry(t, l, subject, level, verifier.NewRegistry())
}

func approvedWithRegistry(t *testing.T, l *layoutFixture, subject reviewoci.Descriptor, level string, registry *acceptance.Registry) *delivery {
	t.Helper()
	home := tempOCI(t)
	path := func(name string) string { return filepath.Join(home, name) }
	now := time.Now().UTC().Truncate(time.Second)
	plan, err := acceptance.LoadPlan(fixturePath(t, "operator/plan.json"))
	requireOCI(t, err)
	bundle, err := evidence.LoadBundle(fixturePath(t, "archive/evidence.json"))
	requireOCI(t, err)
	p, semantics, err := acceptance.BuildProfileWithSemantics(t.Context(), plan, bundle, registry, acceptance.Options{Now: now.Add(-time.Hour), Seed: subject.Digest}, acceptance.Tool{Name: "catchclaw", Version: buildinfo.Version})
	requireOCI(t, err)
	k, err := attestation.Generate(confidential)
	requireOCI(t, err)
	requireOCI(t, attestation.Sign(p, k))
	putOCI(t, path("profile.json"), rawOCI(t, p))
	putOCI(t, path("semantics.json"), rawOCI(t, semantics))
	requireOCI(t, bundle.Save(path("evidence.json")))
	packed := profilereview.Pack(profilereview.PackRequest{Profile: path("profile.json"), Semantics: path("semantics.json"), Bundle: path("evidence.json"), Out: path("archive")})
	if packed.State != profilereview.Packed {
		t.Fatal(packed.Reason)
	}
	policy := profilereview.Policy{Schema: profilereview.PolicySchema, Mode: "synthetic", PlanID: plan.PlanID, ProfileID: p.ProfileID,
		ManifestDigest: packed.ManifestDigest, ProductID: p.Subject.ProductID, SubjectName: p.Subject.Name, KeyID: k.KeyID, Principal: confidential,
		PublisherVersion: buildinfo.Version, ReviewerVersion: buildinfo.Version, ValidFrom: now.Add(-24 * time.Hour), ValidUntil: now.Add(24 * time.Hour)}
	requireOCI(t, os.Mkdir(path("operator"), 0o700))
	putOCI(t, path("operator/plan.json"), rawOCI(t, plan))
	putOCI(t, path("operator/trust.pem"), attestation.PublicPEM(k.Public, k.KeyID, k.Principal))
	putOCI(t, path("operator/policy.json"), rawOCI(t, policy))
	origin := disclosure.Origin{Schema: disclosure.OriginSchema, Tenant: "tenant", Region: "east", Purpose: "offline_profile_review", Manifest: policy.ManifestDigest, Policy: digestOCI(t, policy)}
	recipient := disclosure.Recipient{Schema: disclosure.RecipientSchema, ID: "local-operator", Tenant: origin.Tenant, Region: origin.Region, Purpose: origin.Purpose, Level: level}
	files := []string{"manifest.json", "profile.json", "evidence.json", "semantics.json"}
	fields := files
	if level == disclosure.Summary {
		files = []string{"summary.json"}
		fields = []string{"archive_reference", "source_difference", "receipts", "replay_limits"}
		recipient.Region = "west"
	}
	scope := disclosure.Scope{Schema: disclosure.ScopeSchema, Mode: "synthetic", Level: level, Fields: fields, Purpose: origin.Purpose,
		Tenant: origin.Tenant, Region: origin.Region, Policy: origin.Policy, Manifest: origin.Manifest,
		Recipient: digestOCI(t, recipient), ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)}
	putOCI(t, path("origin.json"), rawOCI(t, origin))
	putOCI(t, path("recipient.json"), rawOCI(t, recipient))
	putOCI(t, path("scope.json"), rawOCI(t, scope))
	copyReq := disclosure.Request{Dir: path("archive"), Operator: path("operator"), Origin: path("origin.json"),
		Scope: path("scope.json"), Recipient: path("recipient.json"), Now: now}
	draft := disclosure.Prepare(t.Context(), copyReq)
	if draft.State != "prepared" {
		t.Fatal(draft.Reason)
	}
	grant := disclosure.Grant{Schema: disclosure.GrantSchema, Status: "approved", Scope: scope, Expected: draft.Digest}
	copyReq.Grant, copyReq.Scope, copyReq.Out = path("grant.json"), "", path("copy")
	putOCI(t, copyReq.Grant, rawOCI(t, grant))
	if made := disclosure.Create(t.Context(), copyReq); made.State != "created" {
		t.Fatal(made.Reason)
	}
	req := reviewoci.Request{Layout: l.root, Subject: subject.Digest, Dir: copyReq.Out, Grant: copyReq.Grant, Recipient: copyReq.Recipient, Now: now}
	if level == disclosure.Original {
		req.Operator = copyReq.Operator
		req.Origin = copyReq.Origin
	}
	result := reviewoci.Plan(t.Context(), req)
	if result.State != "proposed" || result.Proposal == nil || result.Proposal.Pair.CopyDigest != draft.Digest || result.Proposal.Pair.Subject != subject {
		t.Fatal(result.Reason)
	}
	return &delivery{req: req, files: files, scope: scope, proposal: *result.Proposal}
}

func (d *delivery) attach(t *testing.T, l *layoutFixture) reviewoci.Request {
	t.Helper()
	var m struct {
		Config reviewoci.Descriptor
		Layers []reviewoci.Descriptor
	}
	requireOCI(t, json.Unmarshal([]byte(d.proposal.Manifest), &m))
	if len(m.Layers) != len(d.files) || l.blob(t, m.Config.MediaType, []byte("{}")) != m.Config {
		t.Fatal("manifest shape")
	}
	for i, name := range d.files {
		layer := m.Layers[i]
		if l.blob(t, layer.MediaType, readOCI(t, filepath.Join(d.req.Dir, name))) != layer {
			t.Fatal("wrong layer")
		}
	}
	descriptor := l.blob(t, reviewoci.ImageManifest, []byte(d.proposal.Manifest))
	if descriptor != d.proposal.Pair.Artifact {
		t.Fatal("wrong proposed digest")
	}
	l.register(t, descriptor, d.proposal.Pair.ArtifactType)
	req := d.req
	req.Dir = ""
	req.Artifact = descriptor.Digest
	req.Binding = filepath.Join(filepath.Dir(d.req.Grant), "binding.json")
	d.binding = reviewoci.Binding{Schema: reviewoci.BindingSchema, Mode: "synthetic", Status: "approved", Pair: d.proposal.Pair, ValidFrom: d.scope.ValidFrom, ValidUntil: d.scope.ValidUntil}
	putOCI(t, req.Binding, rawOCI(t, d.binding))
	return req
}

func ociFlags(r reviewoci.Request) []string {
	args := []string{"check-oci", "--layout", r.Layout, "--subject", r.Subject, "--grant", r.Grant, "--recipient", r.Recipient}
	if r.Dir != "" {
		args[0] = "plan-oci"
		args = append(args, "--dir", r.Dir)
	} else {
		args = append(args, "--artifact", r.Artifact, "--binding", r.Binding)
	}
	if r.Operator != "" {
		args = append(args, "--operator", r.Operator, "--origin", r.Origin)
	}
	return args
}

func ociCLI(t *testing.T, r reviewoci.Request, want int, args ...string) ociResponse {
	t.Helper()
	var out bytes.Buffer
	status := run(slices.Concat(ociFlags(r), args), &out, r.Now)
	if status != want || out.Len() > 32<<10 || bytes.Contains(out.Bytes(), []byte(confidential)) || bytes.Contains(out.Bytes(), []byte("ed25519:")) || bytes.Contains(out.Bytes(), []byte(r.Layout)) {
		t.Fatalf("unexpected status or disclosure %d", status)
	}
	var answer ociResponse
	requireOCI(t, json.Unmarshal(out.Bytes(), &answer))
	if answer.Review.ExitCode() != want || answer.Display == "" {
		t.Fatal("result disagrees with exit code")
	}
	return answer
}

func rejectedOCI(t *testing.T, r reviewoci.Request, why string) {
	t.Helper()
	got := reviewoci.Check(t.Context(), r)
	if got.State != "rejected" || got.Reason != why || got.Proposal != nil || got.Ceiling != "none" {
		t.Fatalf("wanted %s, got %s/%s", why, got.State, got.Reason)
	}
}

// Use a prior synthetic interpretation of the same recorded observations.
// The verifier neither generates new observations nor runs a model.
type historicalOCI struct{}

func (historicalOCI) Type() string { return verifier.TypeStatistical }
func (historicalOCI) Verify(_ context.Context, req acceptance.Request) (acceptance.Verdict, error) {
	return acceptance.Verdict{Evidence: acceptance.EvidenceSupported, Security: acceptance.SecurityViolated,
		EvidenceIDs: []string{req.Items()[0].ID}, Detail: confidential}, nil
}

func TestOCIHistoricalDifference(t *testing.T) {
	l := newLayout(t)
	image := l.image(t, "history")
	registry := acceptance.NewRegistry()
	registry.RegisterVerifier(historicalOCI{})
	x := approvedWithRegistry(t, l, image, disclosure.Original, registry)
	r := x.attach(t, l)
	local := disclosure.Check(t.Context(), disclosure.Request{Dir: x.req.Dir, Operator: r.Operator,
		Origin: r.Origin, Grant: r.Grant, Recipient: r.Recipient, Now: r.Now})
	got := ociCLI(t, r, 2)
	if local.State != "different" || got.Review.State != local.State || got.Review.Ceiling != "historical_replay_only" {
		t.Fatal("signed historical difference was lost")
	}
}

func TestOCIImmutablePairAndMovedTag(t *testing.T) {
	l := newLayout(t)
	first := l.image(t, "first")
	a := approvedDelivery(t, l, first, disclosure.Original)
	plan := ociCLI(t, a.req, 2)
	if !reflect.DeepEqual(plan.Review.Proposal, &a.proposal) || plan.Review.Ceiling != "proposal_only" {
		t.Fatal("different proposal")
	}
	ar := a.attach(t, l)
	if ociCLI(t, ar, 0).Review.State != "reproduced" {
		t.Fatal("failed original replay")
	}
	other := approvedDelivery(t, l, first, disclosure.Summary)
	sr := other.attach(t, l)
	second := l.image(t, "second")
	b := approvedDelivery(t, l, second, disclosure.Original)
	br := b.attach(t, l)
	slices.Reverse(l.entries)
	l.entries = append(l.entries, obj{"mediaType": "application/vnd.test.unknown", "digest": evidence.HashBytes([]byte("not selected")), "size": 12})
	l.index(t)
	for _, r := range []reviewoci.Request{ar, br} {
		en := ociCLI(t, r, 0, "--lang", "en")
		zh := ociCLI(t, r, 0, "--lang", "zh")
		if en.Display == zh.Display || !reflect.DeepEqual(en.Review, zh.Review) || en.Review.Ceiling != "historical_replay_only" {
			t.Fatal("language changed facts")
		}
	}
	if got := ociCLI(t, sr, 2); got.Review.State != "delivery_only" || got.Review.Ceiling != "delivery_only" {
		t.Fatal("summary elevated")
	}
	bad := ar
	bad.Subject = br.Subject
	rejectedOCI(t, bad, "binding_mismatch")
	bad = ar
	bad.Artifact = sr.Artifact
	rejectedOCI(t, bad, "binding_mismatch")
	bad = ar
	bad.Grant, bad.Recipient, bad.Operator, bad.Origin = br.Grant, br.Recipient, br.Operator, br.Origin
	rejectedOCI(t, bad, "grant_mismatch")
	bad = ar
	bad.Subject = "current"
	rejectedOCI(t, bad, "invalid_request")
	bad = ar
	bad.Subject = "../" + ar.Subject
	rejectedOCI(t, bad, "invalid_request")
	ociCLI(t, ar, 1, "--tag", "current")
	ociCLI(t, ar, 1, "--subject", ar.Subject)
	ociCLI(t, ar, 1, "--out", "not-for-logs")
	t.Log("two subjects remained retrievable after current moved. Independent summary stayed delivery_only")
}

func TestOCIMissingBlobRecoveryAndRoleLimits(t *testing.T) {
	l := newLayout(t)
	image := l.image(t, "one")
	x := approvedDelivery(t, l, image, disclosure.Original)
	r := x.attach(t, l)
	var subject struct{ Config reviewoci.Descriptor }
	var attached struct {
		Config reviewoci.Descriptor
		Layers []reviewoci.Descriptor
	}
	requireOCI(t, json.Unmarshal(readOCI(t, l.path(image)), &subject))
	requireOCI(t, json.Unmarshal([]byte(x.proposal.Manifest), &attached))
	for _, pair := range []struct {
		d   reviewoci.Descriptor
		why string
	}{
		{image, "subject_invalid"}, {subject.Config, "subject_invalid"}, {x.proposal.Pair.Artifact, "artifact_subject_mismatch"},
		{attached.Config, "artifact_config_invalid"}, {attached.Layers[2], "layer_content_invalid"},
	} {
		path := l.path(pair.d)
		original := readOCI(t, path)
		requireOCI(t, os.Remove(path))
		rejectedOCI(t, r, pair.why)
		altered := bytes.Clone(original)
		altered[0] ^= 1
		putOCI(t, path, altered)
		rejectedOCI(t, r, pair.why)
		putOCI(t, path, append(bytes.Clone(original), ' '))
		rejectedOCI(t, r, pair.why)
		putOCI(t, path, original)
		if got := reviewoci.Check(t.Context(), r); got.State != "reproduced" {
			t.Fatal(got.Reason)
		}
	}
	bad := r
	bad.Now = x.binding.ValidUntil
	rejectedOCI(t, bad, "binding_inactive")
	bad = r
	bad.Binding = filepath.Join(l.root, "grant.json")
	putOCI(t, bad.Binding, rawOCI(t, x.binding))
	rejectedOCI(t, bad, "invalid_request")
	bad = r
	bad.Layout = "https://" + confidential
	rejectedOCI(t, bad, "invalid_request")
	grant := x.binding
	grant.RevokedAt = r.Now
	putOCI(t, r.Binding, rawOCI(t, grant))
	rejectedOCI(t, r, "binding_inactive")
	putOCI(t, r.Binding, rawOCI(t, x.binding))
	putOCI(t, r.Recipient, []byte("{}"))
	rejectedOCI(t, r, "review_denied")
}

func TestOCIInnerReferencesMustMatchApproval(t *testing.T) {
	l := newLayout(t)
	x := approvedDelivery(t, l, l.image(t, "original"), disclosure.Original)
	r := x.attach(t, l)
	wrong := l.image(t, "other")
	for _, tc := range []struct {
		name, reason string
		change       func(obj, []any)
	}{
		{"other subject", "artifact_subject_mismatch", func(m obj, _ []any) { m["subject"] = wrong }},
		{"summary type", "artifact_subject_mismatch", func(m obj, _ []any) { m["artifactType"] = reviewoci.SummaryType }},
		{"wrong config", "artifact_config_invalid", func(m obj, _ []any) { m["config"] = wrong }},
		{"swapped layers", "layers_invalid", func(_ obj, l []any) { l[0], l[1] = l[1], l[0] }},
		{"extra layer", "layers_invalid", func(m obj, l []any) { m["layers"] = append(l, l[0]) }},
		{"wrong media", "layers_invalid", func(_ obj, l []any) { l[1].(map[string]any)["mediaType"] = configMedia }},
		{"wrong size", "layer_content_invalid", func(_ obj, l []any) { l[1].(map[string]any)["size"] = 1 }},
		{"excessive size", "layers_invalid", func(_ obj, l []any) { l[1].(map[string]any)["size"] = 17 << 20 }},
		{"digest path", "layers_invalid", func(_ obj, l []any) { l[1].(map[string]any)["digest"] = "sha256:../escape" }},
		{"remote URL", "artifact_subject_mismatch", func(_ obj, l []any) { l[1].(map[string]any)["urls"] = []string{"https://example.invalid/never"} }},
		{"path annotation", "artifact_subject_mismatch", func(_ obj, l []any) {
			l[1].(map[string]any)["annotations"] = obj{"org.opencontainers.image.title": "../escape"}
		}},
		{"inline alternate", "artifact_subject_mismatch", func(_ obj, l []any) { l[1].(map[string]any)["data"] = "e30=" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var manifest obj
			requireOCI(t, json.Unmarshal([]byte(x.proposal.Manifest), &manifest))
			tc.change(manifest, manifest["layers"].([]any))
			replacement := l.blob(t, reviewoci.ImageManifest, rawOCI(t, manifest))
			l.register(t, replacement, reviewoci.OriginalType)
			// Even a valid outer digest and a synthetic binding for it cannot
			// make a foreign subject or malformed inner descriptor acceptable.
			b := x.binding
			b.Pair.Artifact = replacement
			bad := r
			bad.Artifact = replacement.Digest
			putOCI(t, bad.Binding, rawOCI(t, b))
			rejectedOCI(t, bad, tc.reason)
		})
	}
	putOCI(t, r.Binding, rawOCI(t, x.binding))
	l.entries = append(l.entries, l.entries[1])
	l.index(t)
	rejectedOCI(t, r, "artifact_descriptor_mismatch")
}

func TestOCIPrepareRequiresExactApprovedCopy(t *testing.T) {
	l := newLayout(t)
	image := l.image(t, "x")
	x := approvedDelivery(t, l, image, disclosure.Original)
	putOCI(t, filepath.Join(x.req.Dir, "manifest.json"), []byte("{}"))
	if got := reviewoci.Plan(t.Context(), x.req); got.State != "rejected" || got.Proposal != nil {
		t.Fatal("unapproved proposal published")
	}
	y := approvedDelivery(t, l, image, disclosure.Summary)
	putOCI(t, filepath.Join(y.req.Dir, "profile.json"), []byte("forbidden"))
	if got := reviewoci.Plan(t.Context(), y.req); got.State != "rejected" || got.Proposal != nil {
		t.Fatal("summary picked up raw material")
	}
}

func TestOCIRejectsIndirectBlob(t *testing.T) {
	l := newLayout(t)
	x := approvedDelivery(t, l, l.image(t, "local"), disclosure.Original)
	r := x.attach(t, l)
	name := l.path(x.binding.Pair.Artifact)
	other := filepath.Join(tempOCI(t), "same-digest")
	putOCI(t, other, readOCI(t, name))
	requireOCI(t, os.Remove(name))
	if err := os.Symlink(other, name); err != nil {
		t.Skip("link creation unavailable")
	}
	rejectedOCI(t, r, "artifact_subject_mismatch")
}
