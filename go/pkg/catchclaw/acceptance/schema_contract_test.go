package acceptance_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/challenge"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/drift"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaBaseURL = "https://catchclaw.dev/schemas/"

type offlineSchemaLoader struct{}

func (offlineSchemaLoader) Load(uri string) (any, error) {
	return nil, fmt.Errorf("schema %q was not registered locally", uri)
}

func acceptanceSchemaCompiler(t *testing.T, directory string) *jsonschema.Compiler {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	compiler.UseLoader(offlineSchemaLoader{})
	matches, err := filepath.Glob(filepath.Join(directory, "*.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if err := compiler.AddResource(schemaBaseURL+filepath.Base(path), doc); err != nil {
			t.Fatal(err)
		}
	}
	return compiler
}

func TestPublishedAcceptanceSchemas(t *testing.T) {
	examples, subject := loadAcceptanceExamples(t)
	compiler := acceptanceSchemaCompiler(t, filepath.Join(examples, "..", "..", "schemas"))
	overlay, err := acceptance.LoadOverlay(filepath.Join(examples, "overlay.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := acceptance.LoadPolicy(filepath.Join(examples, "policy-statistical.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := acceptance.Compile(*subject, *policy)
	if err != nil {
		t.Fatal(err)
	}
	bundle, _, err := acceptance.LoadEvidencePaths([]string{filepath.Join(examples, "evidence", "statistical.bundle.json")}, acceptance.EvidenceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	registry := verifier.NewRegistry()
	clock := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	tool := acceptance.Tool{Name: "catchclaw-test", Version: "fixture"}
	profile, err := acceptance.BuildProfile(t.Context(), plan, bundle, registry, acceptance.Options{Now: clock}, tool)
	if err != nil || len(profile.Receipts) == 0 {
		t.Fatalf("build acceptance profile: %v", err)
	}
	key, err := attestation.Generate("schema-contract")
	if err != nil {
		t.Fatal(err)
	}
	if err := attestation.Sign(profile, key); err != nil {
		t.Fatal(err)
	}
	baseline, err := acceptance.BuildProfile(t.Context(), plan, bundle, registry, acceptance.Options{Now: clock.Add(-time.Hour)}, tool)
	if err != nil {
		t.Fatal(err)
	}
	report, err := drift.Compare(baseline, profile, bundle)
	if err != nil {
		t.Fatal(err)
	}
	objection, err := challenge.Run(t.Context(), profile, profile.Receipts[0].ClaimID, bundle, challenge.Options{
		Actor: "schema-reviewer",
		Now:   clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := attestation.Sign(objection, key); err != nil {
		t.Fatal(err)
	}
	gate, err := acceptance.Gate(profile, report.Findings, []acceptance.Challenge{*objection}, clock.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name, required, malformed string
		payload                   any
		badValue                  any
	}{
		{"evidence-bundle-v1", "items", "created_at", bundle, "invalid-date"},
		{"assurance-overlay-v1", "subject", "producers", overlay, []any{map[string]any{"name": "source", "trust": "unsupported"}}},
		{"release-policy-v1", "name", "require_evidence", policy, "unsupported"},
		{"acceptance-plan-v1", "plan_id", "policy", plan, map[string]any{"schema": acceptance.PolicySchema, "name": 42}},
		{"acceptance-receipt-v2", "claim_id", "evidence", profile.Receipts[0], "unsupported"},
		{"acceptance-profile-v2", "receipts", "receipts", profile, []any{map[string]any{"schema": acceptance.ReceiptSchema}}},
		{"acceptance-drift-v1", "findings", "findings", report, []any{map[string]any{"kind": "configuration_change"}}},
		{"acceptance-challenge-v1", "verdict", "signature", objection, map[string]any{"key_id": "test"}},
		{"acceptance-gate-v1", "final_decision", "challenges", gate, []any{map[string]any{"schema": acceptance.ChallengeSchema}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			schema, err := compiler.Compile(schemaBaseURL + test.name + ".schema.json")
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(test.payload)
			if err != nil {
				t.Fatal(err)
			}
			payload, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(payload); err != nil {
				t.Fatalf("emitted document does not match schema: %v", err)
			}
			fields, ok := payload.(map[string]any)
			if !ok {
				t.Fatalf("expected object, got %T", payload)
			}
			required := fields[test.required]
			delete(fields, test.required)
			if err := schema.Validate(fields); err == nil {
				t.Errorf("schema accepted missing %s", test.required)
			}
			fields[test.required] = required
			fields[test.malformed] = test.badValue
			if err := schema.Validate(fields); err == nil {
				t.Errorf("schema accepted invalid %s", test.malformed)
			}
		})
	}
}
