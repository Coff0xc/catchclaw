package recheck

import (
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

// Native public examples from examples/acceptance/evidence.
//
//go:embed testdata/approval.json
var fixture []byte

type examples struct {
	Baseline   evidence.Bundle `json:"baseline"`
	Correction evidence.Bundle `json:"correction"`
}

func scope() catalog.Scope {
	return catalog.Scope{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim"}
}

func Sample() []byte {
	raw, err := Scenario("default")
	if err != nil {
		panic(err)
	}
	return raw
}

func Scenario(name string) ([]byte, error) {
	var f examples
	if err := decode(fixture, &f); err != nil {
		return nil, err
	}
	partner := f.Baseline
	partner.Items = slices.Clone(partner.Items)
	partner.Items[0].Lineage.Trust = evidence.TrustFirst
	if err := partner.Items[0].Seal(""); err != nil {
		return nil, err
	}
	request := func(id, revision string, bundle evidence.Bundle) Request {
		return Request{Scope: scope(), BindingID: id, Subject: f.Baseline.Subject,
			Sources: []Source{{SourceID: "local:config-snapshot", AuthorityRef: "example-operator", GrantRef: "approval-" + id, Revision: revision}},
			Bundle:  bundle}
	}
	base := request("agent-eu", "v1", f.Baseline)
	in := Input{Schema: InputSchema, Mode: synthetic, Requests: []Request{base}}
	q := &in.Requests[0]
	switch name {
	case "default":
	case "corrected":
		q.Bundle = f.Correction
	case "source-revision":
		q.Sources[0].Revision = "v2"
	case "producer":
		q.Bundle = partner
	case "missing":
		q.Bundle.Items = []evidence.Item{}
	case "cross-scope":
		q.Scope.Region = "other"
	case "seed-batch":
		in.Requests = append(in.Requests, request("agent-retry", "v1", f.Baseline), request("agent-partner", "v1", f.Baseline))
	case "mixed":
		in.Requests = append(in.Requests, request("agent-retry", "v2", f.Correction), request("agent-partner", "v1", partner),
			request("agent-held", "v1", f.Baseline))
	default:
		return nil, errors.New("unknown receipt recheck scenario")
	}
	return json.MarshalIndent(in, "", "  ")
}

func demoPolicy() acceptance.Policy {
	return acceptance.Policy{Schema: acceptance.PolicySchema, Name: "strict-ai-release", RequireEvidence: acceptance.RequireVerifiedOnly,
		BlockOn: []string{acceptance.BlockSecurityViolated, acceptance.BlockEvidenceConflictedCritical, acceptance.BlockEvidenceConflicted,
			acceptance.BlockToolSchemaDrift, acceptance.BlockModelIdentityDrift, acceptance.BlockCriticalCoverage,
			acceptance.BlockMissingApproval, acceptance.BlockBaselineRegression, acceptance.BlockRequireVerified, acceptance.BlockOpenChallenge},
		MinimumCriticalCoverage: 1, Claims: []acceptance.Claim{{ID: "external-egress.approval-required", Title: "External action approval is enabled in configuration",
			Statement: "The configuration for this external action sets approval_required to true.", Control: "ai.egress.approval", Severity: "critical", Critical: true,
			Components: []string{"component:webhook-post"}, Verifiers: []acceptance.VerifierSpec{{Type: verifier.TypeConfig,
				Params: map[string]string{"path": "approval_required", "equals": "true"}}},
			Rationale: "A locally captured configuration snapshot must show approval enabled."}}}
}

// Init creates a new private synthetic receiver. Every exercise gets fresh
// disposable signing identities. Private keys never enter the delivery.
func Init(dir string) error {
	var f examples
	if err := decode(fixture, &f); err != nil {
		return err
	}
	var accepted []string
	for _, b := range []evidence.Bundle{f.Baseline, f.Correction} {
		digest, err := b.Digest()
		if err != nil {
			return err
		}
		accepted = append(accepted, digest)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	t := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	w := catalog.Window{KnownAt: t.Add(-time.Hour), ValidFrom: t.Add(-time.Hour), ValidUntil: t.Add(time.Hour)}
	r := Receiver{Schema: ReceiverSchema, Mode: synthetic, Scope: scope(), At: t.Add(time.Minute), Now: t.Add(2 * time.Minute),
		TTLSeconds: 600, Policy: demoPolicy(), Verifier: acceptance.Tool{Name: "catchclaw-config", Version: "demo-v1"}}
	for _, name := range []string{"receiver-first", "receiver-second"} {
		key, err := attestation.Generate(name)
		if err != nil {
			return err
		}
		if err := key.SavePrivate(filepath.Join(dir, privateFile(key.KeyID))); err != nil {
			return err
		}
		r.Trust = append(r.Trust, Anchor{PublicPEM: string(attestation.PublicPEM(key.Public, key.KeyID, key.Principal)), Window: w})
		if r.SignerID == "" {
			r.SignerID = key.KeyID
		}
	}
	for _, id := range []string{"agent-eu", "agent-retry", "agent-partner", "agent-held"} {
		g := Grant{SourceID: "local:config-snapshot", GrantRef: "approval-" + id, AuthorityRef: "example-operator",
			Producer: "catchclaw", Component: "component:webhook-post", Window: w, MaxAgeSeconds: 1800, LocalBundles: accepted}
		if id == "agent-held" {
			g.Window.RevokedAt, g.Window.RevocationKnownAt = t.Add(90*time.Second), r.Now
		}
		r.Bindings = append(r.Bindings, Binding{ID: id, Subject: acceptance.Subject{Name: "example.ai-service", Version: "1.0.0", ProductID: "example.ai-service"}, Sources: []Grant{g}})
	}
	alternate, err := attestation.ParsePublicPEM([]byte(r.Trust[1].PublicPEM))
	if err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	for _, name := range []string{"current", "expired", "lifetime", "stale", "policy", "upgrade", "reevaluated", "renewed", "withdrawn", "rotated", "revoked"} {
		var cfg Receiver
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
		switch name {
		case "expired":
			cfg.Now = t.Add(12 * time.Minute)
		case "lifetime":
			cfg.TTLSeconds = 300
		case "stale":
			cfg.Now = t.Add(30 * time.Minute)
		case "policy":
			cfg.Policy.RequireEvidence = acceptance.RequireVerifiedOrSupported
			cfg.Policy.BlockOn = slices.DeleteFunc(cfg.Policy.BlockOn, func(v string) bool { return v == acceptance.BlockRequireVerified })
		case "upgrade":
			cfg.Verifier.Version = "demo-v2"
		case "reevaluated":
			cfg.At = r.Now
		case "renewed":
			cfg.Bindings[0].Sources[0].Window.ValidUntil = t.Add(2 * time.Hour)
		case "withdrawn":
			window := &cfg.Bindings[0].Sources[0].Window
			window.RevokedAt, window.RevocationKnownAt = t.Add(90*time.Second), r.Now
		case "rotated", "revoked":
			cfg.SignerID = alternate.KeyID
			if name == "revoked" {
				cfg.Trust[0].Window.RevokedAt, cfg.Trust[0].Window.RevocationKnownAt = t.Add(90*time.Second), r.Now
			}
		}
		data, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name+".json"), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
