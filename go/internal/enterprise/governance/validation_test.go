package governance

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
)

func reject(t *testing.T, raw []byte) {
	t.Helper()
	r, err := Evaluate(raw)
	if err == nil || !reflect.DeepEqual(r, Report{}) || strings.Contains(err.Error(), "sensitive-fixture") {
		t.Fatalf("expected safe rejection, got %v", err)
	}
}

func TestSignatureAndTrustAreNotClaimedByInput(t *testing.T) {
	pinned, parseErr := attestation.ParsePublicPEM(reviewSigner)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	publicRoot := base64.StdEncoding.EncodeToString(pinned.Public)
	for name, edit := range map[string]func(*SignedDecision){
		"actor":               func(d *SignedDecision) { d.Body.ActorRef = "someone-else" },
		"owner":               func(d *SignedDecision) { d.Body.Reviewed.Release.OwnerRef = "another-owner" },
		"provider":            func(d *SignedDecision) { d.Body.Reviewed.Release.ProviderRef = "different" },
		"release":             func(d *SignedDecision) { d.Body.Reviewed.Release.ReleaseRef = "release-18" },
		"evidence":            func(d *SignedDecision) { d.Body.Reviewed.InputDigest = d.Body.Reviewed.FactsDigest },
		"impact":              func(d *SignedDecision) { d.Body.Reviewed.Summary.BusinessBlocked = 0 },
		"group":               func(d *SignedDecision) { d.Body.Reviewed.Summary.InsufficientGroups = 0 },
		"key":                 func(d *SignedDecision) { d.Signature.KeyID = "ed25519:0000000000000000" },
		"embedded public key": func(d *SignedDecision) { d.Signature.PublicKey = publicRoot },
		"trust note":          func(d *SignedDecision) { d.Signature.TrustNote = "sensitive-fixture" },
		"identity":            func(d *SignedDecision) { d.Signature.Description = "sensitive-fixture" },
		"algorithm":           func(d *SignedDecision) { d.Signature.Algorithm = "undefined" },
		"empty signature":     func(d *SignedDecision) { d.Signature.Value = "" },
		"malformed signature": func(d *SignedDecision) { d.Signature.Value = strings.Repeat("!", len(d.Signature.Value)) },
		"wrong digest":        func(d *SignedDecision) { d.Signature.Digest = d.Body.Reviewed.FactsDigest },
		"missing digest":      func(d *SignedDecision) { d.Signature.Digest = "" },
		"date":                func(d *SignedDecision) { d.Signature.SignedAt = d.Body.KnownAt.Format(time.RFC3339Nano) },
		"issue and date": func(d *SignedDecision) {
			d.Body.IssuedAt = d.Body.KnownAt
			d.Signature.SignedAt = d.Body.IssuedAt.Format(time.RFC3339Nano)
		},
		"mode":  func(d *SignedDecision) { d.Body.Mode = "production" },
		"scope": func(d *SignedDecision) { d.Body.Region = "foreign" },
	} {
		t.Run(name, func(t *testing.T) {
			in := example(t, "default")
			edit(in.Review)
			r := run(t, encode(t, in))
			if r.State != "invalid" || (r.SignatureState != "invalid" && r.SignatureState != "untrusted") || r.Decision != nil ||
				bytes.Contains(encode(t, r), []byte("sensitive-fixture")) || r.Summary.Impacts != 2 {
				t.Fatalf("untrusted decision exposed or reused %s %s", r.State, r.Reason)
			}
		})
	}
	in := example(t, "default")
	in.Review.SetSignature(nil)
	if r := run(t, encode(t, in)); r.State != "pending" || r.SignatureState != "missing" || r.Decision != nil {
		t.Fatal("body without signature accepted")
	}
	in.Review.SetKeyInfo("ed25519", "not-a-root", publicRoot, "")
	if r := run(t, encode(t, in)); r.SignatureState != "untrusted" {
		t.Fatal("claimed public key promoted")
	}
}

func TestStrictScopeReleaseAndOriginalEvaluation(t *testing.T) {
	for name, edit := range map[string]func(*Input){
		"mode":                func(in *Input) { in.Mode = "production" },
		"schema":              func(in *Input) { in.Schema = DecisionSchema },
		"foreign tenant":      func(in *Input) { in.TenantID = "foreign" },
		"foreign region":      func(in *Input) { in.Region = "foreign" },
		"foreign environment": func(in *Input) { in.Environment = "foreign" },
		"bad query time":      func(in *Input) { in.At = in.KnownAt.Add(time.Second) },
		"non UTC":             func(in *Input) { in.At = in.At.In(time.FixedZone("region", 3600)) },
		"before reviewable":   func(in *Input) { in.At = in.Review.Body.Reviewed.KnownAt.Add(-time.Second) },
		"unknown baseline":    func(in *Input) { in.Release.BaselineID = in.Review.Body.Reviewed.GroupsDigest },
		"release label":       func(in *Input) { in.Release.BaselineID = in.Release.ReleaseRef },
		"owner":               func(in *Input) { in.Release.OwnerRef = "sensitive-fixture name@example.invalid" },
		"provider":            func(in *Input) { in.Release.ProviderRef = "" },
		"purpose":             func(in *Input) { in.Release.UseRef = strings.Repeat("x", 129) },
		"missing report":      func(in *Input) { in.Regression = nil },
		"wrong source":        func(in *Input) { in.Regression = Sample() },
	} {
		t.Run(name, func(t *testing.T) { in := example(t, "default"); edit(&in); reject(t, encode(t, in)) })
	}
	in := example(t, "default")
	r, err := regression.Evaluate(in.Regression)
	if err != nil {
		t.Fatal(err)
	}
	in.Regression = encode(t, r)
	reject(t, encode(t, in))
	packet, err := regression.Pack(regression.Sample())
	if err != nil {
		t.Fatal(err)
	}
	in.Regression = json.RawMessage(packet)
	reject(t, encode(t, in))
	v := source(t, example(t, "default"))
	v.Exports[0].Region = "foreign"
	in.Regression = encode(t, v)
	reject(t, encode(t, in))
}

func TestStrictPrivateFieldsAndLimits(t *testing.T) {
	for _, pair := range [][2]string{
		{`"mode": "synthetic"`, `"Mode":"synthetic"`},
		{`"mode": "synthetic"`, `"mode":"synthetic","mode":"synthetic"`},
		{`"release": {`, `"note":"sensitive-fixture","release":{`},
		{`"review": {`, `"review":{"reviewer_email":"sensitive-fixture",`},
		{`"signature": {`, `"signature":{"public_root":"sensitive-fixture",`},
		{`"scores": {`, `"prompt":"sensitive-fixture","scores":{`},
		{`"groups": 3`, `"groups":3,"groups":3`},
	} {
		raw := bytes.Replace(Sample(), []byte(pair[0]), []byte(pair[1]), 1)
		if bytes.Equal(raw, Sample()) {
			t.Fatal("missing example marker", pair[0])
		}
		reject(t, raw)
	}
	reject(t, append(Sample(), byte(255)))
	reject(t, append(Sample(), Sample()...))
	raw := append(Sample(), bytes.Repeat([]byte(" "), MaxInputBytes-len(Sample()))...)
	if r := run(t, raw); r.State != "recorded" {
		t.Fatal("valid size boundary rejected")
	}
	reject(t, append(raw, ' '))
	reject(t, bytes.Repeat([]byte("{"), 30001))
	reject(t, bytes.Repeat([]byte("["), 2101))
	reject(t, bytes.Repeat([]byte(","), 201001))
}
