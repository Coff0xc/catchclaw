package provenance

import (
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

//go:embed sample.json
var base []byte

//go:embed proofs.json
var observations []byte

// Sample returns fresh bytes for the signed synthetic exercise.
func Sample() []byte {
	raw, _ := Scenario("default")
	return raw
}

// Scenario changes source data rather than injecting verdicts. The closed
// example set has only offline test receipts. No signing key is shipped.
func Scenario(name string) ([]byte, error) {
	in, err := example(name)
	if err != nil {
		return nil, err
	}
	var fixtures map[string]Proof
	if err := json.Unmarshal(observations, &fixtures); err != nil {
		return nil, err
	}
	if name != "missing-proof" {
		proof, ok := fixtures[name]
		if !ok {
			proof = fixtures["default"]
		}
		if name == "tampered" {
			proof.ExpiresAt = proof.ExpiresAt.Add(time.Minute)
		}
		in.Proof = &proof
	}
	return json.MarshalIndent(in, "", "  ")
}

func example(name string) (Input, error) {
	var in Input
	if err := json.Unmarshal(base, &in); err != nil {
		return Input{}, err
	}
	switch name {
	case "default", "missing-proof", "scope-mismatch", "untrusted-key", "tampered":
	case "expired-proof":
		in.KnownAt = in.At.Add(30 * time.Minute)
	case "missing-statement":
		in.Exports = slices.DeleteFunc(in.Exports, func(ex Export) bool { return ex.Role == "in-toto" })
	case "missing-version", "alias-conflict", "foreign-version", "unknown-predicate", "vex-conflict",
		"untrusted-builder", "missing-material", "other-process", "other-subject", "affected":
		for i := range in.Exports {
			if err := adjust(&in.Exports[i], name); err != nil {
				return Input{}, err
			}
		}
	default:
		return Input{}, errors.New("unknown provenance scenario")
	}
	return in, nil
}

// Only the fixed, embedded exercise reaches these transforms.
func adjust(ex *Export, name string) error {
	var data map[string]any
	if err := json.Unmarshal(ex.Data, &data); err != nil {
		return err
	}
	switch ex.Role {
	case "cyclonedx":
		if name == "missing-version" {
			delete(data["components"].([]any)[1].(map[string]any), "version")
		}
	case "syft":
		p := data["artifacts"].([]any)[0].(map[string]any)
		if name == "alias-conflict" {
			p["name"] = "unrelated-alias"
		}
		if name == "foreign-version" {
			p["purl"] = strings.Replace(p["purl"].(string), "@2.0.0", "@1.0.0", 1)
			p["version"] = "1.0.0"
		}
	case "in-toto":
		pred := data["predicate"].(map[string]any)
		build := pred["buildDefinition"].(map[string]any)
		switch name {
		case "unknown-predicate":
			data["predicateType"] = "https://example.invalid/other/v1"
		case "untrusted-builder":
			pred["runDetails"].(map[string]any)["builder"].(map[string]any)["id"] = "https://builder.example.invalid/unapproved/v1"
		case "missing-material":
			build["resolvedDependencies"] = build["resolvedDependencies"].([]any)[:1]
		case "other-process":
			build["buildType"] = "https://build.example.invalid/other/v1"
		case "other-subject":
			data["subject"].([]any)[0].(map[string]any)["digest"] = map[string]string{"sha256": strings.Repeat("f", 64)}
		}
	case "openvex":
		statements := data["statements"].([]any)
		row := statements[0].(map[string]any)
		if name == "vex-conflict" {
			conflict := map[string]any{"vulnerability": row["vulnerability"], "products": row["products"].([]any)[:1],
				"status": "affected", "action_statement": "request-vendor-review"}
			data["statements"] = append(statements, conflict)
		}
		if name == "affected" {
			row["status"], row["action_statement"] = "affected", "upgrade-needed"
		}
	}
	raw, err := json.Marshal(data)
	ex.Data = raw
	return err
}
