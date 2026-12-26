package compatibility_test

// Compiled as a standalone test against each archived module by
// verify-acceptance-compatibility.mjs. Only the synthetic matrix uses it.
import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/drift"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaBase = "https://catchclaw.dev/schemas/"

type offline struct{}

func (offline) Load(uri string) (any, error) {
	return nil, fmt.Errorf("unregistered schema reference %s", uri)
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	check(t, err)
	return raw
}

func save(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.MarshalIndent(value, "", "  ")
	check(t, err)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	check(t, err)
	_, err = f.Write(append(raw, '\n'))
	check(t, err)
	check(t, f.Close())
}

func loadComparison(t *testing.T, folder string) (*acceptance.Profile, *evidence.Bundle, *drift.Report) {
	t.Helper()
	before, err := acceptance.LoadProfile(filepath.Join(folder, "statistical.profile.json"))
	check(t, err)
	check(t, before.CheckIntegrity())
	after, err := acceptance.LoadProfile(filepath.Join(folder, "vulnerable.profile.json"))
	check(t, err)
	check(t, after.CheckIntegrity())
	bundle, err := evidence.LoadBundle(filepath.Join(folder, "vulnerable.bundle.json"))
	check(t, err)
	check(t, bundle.Validate())
	report, err := drift.Compare(before, after, bundle)
	check(t, err)
	return after, bundle, report
}

// Neither legacy CLI emits a standalone drift document or normalized
// overlay. Export these two projections with the writer's own Go APIs.
func TestEmitWriterProjections(t *testing.T) {
	writer := os.Getenv("COMPAT_WRITER")
	if writer == "" {
		t.Skip("run via verify-acceptance-compatibility.mjs")
	}
	folder := filepath.Join(writer, "published")
	overlay, err := acceptance.LoadOverlay(filepath.Join(writer, "examples", "acceptance", "overlay.yaml"))
	check(t, err)
	_, _, report := loadComparison(t, folder)
	save(t, filepath.Join(folder, "drift.json"), report)
	save(t, filepath.Join(folder, "overlay.json"), overlay)
}

type result struct {
	Format          string `json:"format"`
	Accepted        int    `json:"accepted"`
	MissingRejected int    `json:"missing_rejected"`
	InvalidRejected int    `json:"invalid_rejected"`
}

// Follow every evaluated bundle and receipt, including those from a fresh
// replay. The rewrapped bundle may have a different creation timestamp.
func checkReferences(t *testing.T, folder, name string, plan *acceptance.Plan) {
	t.Helper()
	profile, err := acceptance.LoadProfile(filepath.Join(folder, name+".profile.json"))
	check(t, err)
	check(t, profile.CheckIntegrity())
	bundle, err := evidence.LoadBundle(filepath.Join(folder, name+".bundle.json"))
	check(t, err)
	check(t, bundle.Validate())
	policyDigest, err := evidence.HashValue(plan.Policy)
	check(t, err)
	bundleDigest, err := bundle.Digest()
	check(t, err)
	if plan.PlanID != profile.PlanID || policyDigest != profile.PolicyDigest || profile.BundleDigest != bundleDigest || len(profile.Receipts) != 1 {
		t.Fatal("plan, policy, profile or bundle mismatch", name)
	}
	receipt := profile.Receipts[0]
	if _, ok := plan.Claim(receipt.ClaimID); !ok || receipt.BundleDigest != bundleDigest || len(receipt.EvidenceIDs) == 0 {
		t.Fatal("receipt does not cite its claim and evaluated evidence", name)
	}
	for _, ref := range receipt.EvidenceIDs {
		if _, ok := bundle.Find(ref); !ok {
			t.Fatal("receipt cites absent evidence", name, ref)
		}
	}
}

func TestPublishedCrossVersionContracts(t *testing.T) {
	reader, writer := os.Getenv("COMPAT_READER"), os.Getenv("COMPAT_WRITER")
	if writer == "" || reader == "" {
		t.Skip("run via verify-acceptance-compatibility.mjs")
	}
	folder := filepath.Join(writer, "published")

	profile, _, comparison := loadComparison(t, folder)
	receipt := profile.Receipts[0]
	samples := filepath.Join(writer, "examples", "acceptance")
	overlay, err := acceptance.LoadOverlay(filepath.Join(folder, "overlay.json"))
	check(t, err)
	inventory, err := acceptance.LoadBOM(filepath.Join(samples, "bom.cdx.json"))
	check(t, err)
	subject, err := overlay.Apply(inventory)
	check(t, err)
	var plans, profiles, bundles []string
	for _, name := range []string{"statistical", "benign", "vulnerable", "contradicted"} {
		policyPath := "policy-strict.yaml"
		if name == "statistical" {
			policyPath = "policy-statistical.yaml"
		}
		policy, err := acceptance.LoadPolicy(filepath.Join(samples, policyPath))
		check(t, err)
		rebuilt, err := acceptance.Compile(*subject, *policy)
		check(t, err)
		planFile := filepath.Join(folder, name+".plan.json")
		plan, err := acceptance.LoadPlan(planFile)
		check(t, err)
		check(t, plan.CheckOverlay(overlay))
		if rebuilt.PlanID != plan.PlanID {
			t.Fatal("different compiled plan", name)
		}
		plans = append(plans, planFile)
		bundles = append(bundles, filepath.Join(folder, name+".sealed.json"))
		for _, base := range []string{folder, "."} {
			checkReferences(t, base, name, plan)
			profiles = append(profiles, filepath.Join(base, name+".profile.json"))
			bundles = append(bundles, filepath.Join(base, name+".bundle.json"))
		}
	}
	var gate acceptance.GateReport
	var objection acceptance.Challenge
	var published drift.Report
	for file, dst := range map[string]any{"gate.json": &gate, "challenge.json": &objection, "drift.json": &published} {
		check(t, json.Unmarshal(read(t, filepath.Join(folder, file)), dst))
	}
	if gate.ProfileID != profile.ProfileID || gate.BaselineID != comparison.BaselineID || objection.ProfileID != profile.ProfileID ||
		objection.ClaimID != receipt.ClaimID || objection.ReceiptHash != receipt.ReceiptHash ||
		len(gate.Challenges) != 1 || !reflect.DeepEqual(gate.Challenges[0], objection) {
		t.Fatal("gate and challenge must cite the same profile and receipt")
	}
	comparison.GeneratedAt = published.GeneratedAt
	if len(comparison.Findings) == 0 || !reflect.DeepEqual(*comparison, published) || !reflect.DeepEqual(published.Findings, gate.Drift) {
		t.Fatal("writer and reader drift must agree with the CLI gate")
	}
	type contract struct {
		name                    string
		files                   []string
		member, required, field string
		invalid                 any
	}
	contracts := []contract{
		{"evidence-bundle-v1", bundles, "", "items", "created_at", "not-a-date"},
		{"assurance-overlay-v1", []string{filepath.Join(folder, "overlay.json")}, "", "subject", "producers", []any{map[string]any{"name": "producer", "trust": "unsupported"}}},
		{"release-policy-v1", plans, "policy", "name", "require_evidence", "unsupported"},
		{"acceptance-plan-v1", plans, "", "plan_id", "policy", map[string]any{"schema": acceptance.PolicySchema, "name": 42}},
		{"acceptance-receipt-v2", profiles, "receipts", "claim_id", "evidence", "unsupported"},
		{"acceptance-profile-v2", profiles, "", "receipts", "receipts", []any{map[string]any{"schema": acceptance.ReceiptSchema}}},
		{"acceptance-drift-v1", []string{filepath.Join(folder, "drift.json")}, "", "findings", "findings", []any{map[string]any{"kind": "configuration_change"}}},
		{"acceptance-challenge-v1", []string{filepath.Join(folder, "challenge.json")}, "", "verdict", "verdict", "unsupported"},
		{"acceptance-gate-v1", []string{filepath.Join(folder, "gate.json"), "gate.json", "accepted-gate.json"}, "", "final_decision", "challenges", []any{map[string]any{"schema": acceptance.ChallengeSchema}}},
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	compiler.UseLoader(offline{})
	for _, c := range contracts {
		file := c.name + ".schema.json"
		data, err := jsonschema.UnmarshalJSON(bytes.NewReader(read(t, filepath.Join(reader, "schemas", file))))
		check(t, err)
		check(t, compiler.AddResource(schemaBase+file, data))
	}
	results := make([]result, 0, len(contracts))
	for _, c := range contracts {
		t.Run(c.name, func(t *testing.T) {
			schema, err := compiler.Compile(schemaBase + c.name + ".schema.json")
			check(t, err)
			row := result{Format: c.name}
			for _, file := range c.files {
				doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(read(t, file)))
				check(t, err)
				if c.member != "" {
					doc = doc.(map[string]any)[c.member]
					if c.member == "receipts" {
						doc = doc.([]any)[0]
					}
				}
				check(t, schema.Validate(doc))
				fields := doc.(map[string]any)
				required, found := fields[c.required]
				if !found {
					t.Fatal("missing baseline field", c.required)
				}
				delete(fields, c.required)
				if schema.Validate(fields) == nil {
					t.Fatal("accepted missing field", c.required)
				}
				fields[c.required] = required
				fields[c.field] = c.invalid
				if schema.Validate(fields) == nil {
					t.Fatal("accepted malformed field", c.field)
				}
				row.Accepted++
				row.MissingRejected++
				row.InvalidRejected++
			}
			results = append(results, row)
		})
	}
	if !t.Failed() {
		save(t, "formats.json", results)
	}
}
