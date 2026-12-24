package provenance

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"
)

func reject(t *testing.T, raw []byte) {
	t.Helper()
	r, err := Evaluate(raw)
	if err == nil || !reflect.DeepEqual(r, Report{}) {
		t.Fatal("invalid review produced a report")
	}
	if strings.Contains(err.Error(), "untrusted-input") {
		t.Fatal("input disclosed in error")
	}
}

func TestReviewScopeAndLimits(t *testing.T) {
	raw := Sample()
	for _, bad := range [][]byte{nil, {0xff}, append(raw, raw...), bytes.Repeat([]byte(" "), 8<<20+1),
		bytes.Repeat([]byte("["), 8193), bytes.Repeat([]byte("{}"), 20001),
		bytes.Replace(raw, []byte(`"mode":`), []byte(`"mode":"synthetic","mode":`), 1),
		bytes.Replace(raw, []byte(`"mode":`), []byte(`"Mode":`), 1),
		bytes.Replace(raw, []byte(`"mode":`), []byte(`"token":"untrusted-input","mode":`), 1)} {
		reject(t, bad)
	}
	cases := map[string]func(*Input){
		"not synthetic":                func(v *Input) { v.Mode = "live" },
		"incorrect schema":             func(v *Input) { v.Schema = "unknown" },
		"permit from another tenant":   func(v *Input) { v.Permit.TenantID = "other" },
		"rebound grant":                func(v *Input) { v.Permit.BindingID = "other" },
		"renamed component":            func(v *Input) { v.Permit.Component.Product = "other" },
		"other publisher":              func(v *Input) { v.Permit.Component.Publisher = "other" },
		"mutable release":              func(v *Input) { v.Permit.PURL = "pkg:generic/atelier/credit-assist@latest" },
		"short digest":                 func(v *Input) { v.Permit.Digest = "sha256:123" },
		"read grant expired":           func(v *Input) { v.Permit.ValidUntil = v.KnownAt },
		"grant absent when collected":  func(v *Input) { v.Permit.ValidFrom = v.At },
		"late read permit":             func(v *Input) { v.Permit.KnownAt = v.At.Add(time.Minute) },
		"missing withdrawal time":      func(v *Input) { v.Permit.RevocationKnownAt = v.At },
		"missing withdrawal knowledge": func(v *Input) { v.Permit.RevokedAt = v.At },
		"reversed time":                func(v *Input) { v.KnownAt = v.At.Add(-time.Second) },
		"precision loss":               func(v *Input) { v.At = v.At.Add(time.Nanosecond) },
		"missing sources":              func(v *Input) { v.Exports = nil },
		"extra source":                 func(v *Input) { v.Exports = append(v.Exports, v.Exports[0]) },
		"foreign tenant":               func(v *Input) { v.Exports[0].TenantID = "other" },
		"foreign region":               func(v *Input) { v.Exports[1].Region = "other" },
		"foreign environment":          func(v *Input) { v.Exports[2].Environment = "other" },
		"other binding":                func(v *Input) { v.Exports[3].BindingID = "other" },
		"another slot":                 func(v *Input) { v.Exports[4].DependencyID = "other" },
		"other revision":               func(v *Input) { v.Exports[1].Revision = "other" },
		"later event":                  func(v *Input) { v.Exports[0].At = v.KnownAt },
		"impossible delivery":          func(v *Input) { v.Exports[1].KnownAt = v.Permit.ValidFrom },
		"same role":                    func(v *Input) { v.Exports[0].Role = v.Exports[1].Role },
		"unknown role":                 func(v *Input) { v.Exports[0].Role = "arbitrary" },
		"same source":                  func(v *Input) { v.Exports[1].ID = v.Exports[3].ID },
		"same issuer":                  func(v *Input) { v.Exports[2].AuthorityRef = strings.ToUpper(v.Exports[1].AuthorityRef) },
		"reuse evidence":               func(v *Input) { v.Exports[0].EvidenceRef = v.Permit.EvidenceRef },
		"issuer mismatch":              func(v *Input) { export(v, "openvex").AuthorityRef = "other" },
		"unknown signature data":       func(v *Input) { v.Proof.Signature.PublicKey = "untrusted-input" },
		"new trust note":               func(v *Input) { v.Proof.Signature.TrustNote = "untrusted-input" },
		"missing digest":               func(v *Input) { v.Proof.Signature.Digest = "" },
		"signed metadata substitution": func(v *Input) { v.Proof.Signature.SignedAt = v.At.Format(time.RFC3339) },
		"empty proof window":           func(v *Input) { v.Proof.ExpiresAt = v.Proof.IssuedAt },
		"issued after delivery":        func(v *Input) { v.Proof.KnownAt = v.Permit.KnownAt },
		"proof and source reuse":       func(v *Input) { v.Proof.EvidenceRef = v.Proof.SourceRef },
		"unknown proof":                func(v *Input) { v.Proof.Schema = "other" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			v := input(t, "default")
			edit(&v)
			reject(t, encode(t, v))
		})
	}
}

type object = map[string]any

func entry(d object, key string, i int) object { return d[key].([]any)[i].(object) }

func TestStrictExportProfiles(t *testing.T) {
	cases := []struct {
		name, role string
		change     func(object)
	}{
		{"future SPDX", "spdx", func(d object) { d["spdxVersion"] = "SPDX-4.0" }},
		{"credential field", "spdx", func(d object) { d["creationInfo"].(object)["token"] = "untrusted-input" }},
		{"unknown digest", "spdx", func(d object) { entry(entry(d, "packages", 0), "checksums", 0)["checksumValue"] = "123" }},
		{"duplicate digests", "spdx", func(d object) {
			p := entry(d, "packages", 0)
			p["checksums"] = []any{entry(p, "checksums", 0), entry(p, "checksums", 0)}
		}},
		{"ambiguous release", "spdx", func(d object) { entry(d, "packages", 0)["versionInfo"] = "1.0.0" }},
		{"package label", "spdx", func(d object) { entry(d, "packages", 0)["name"] = "not a synthetic label" }},
		{"old inventory", "cyclonedx", func(d object) { d["specVersion"] = "1.5" }},
		{"duplicate component", "cyclonedx", func(d object) { entry(d, "components", 2)["bom-ref"] = "training-rows" }},
		{"unrecognized data purpose", "cyclonedx", func(d object) { entry(entry(d, "components", 1), "properties", 0)["value"] = "text" }},
		{"different object", "cyclonedx", func(d object) { entry(d, "components", 0)["type"] = "file" }},
		{"ambiguous data", "cyclonedx", func(d object) { entry(d, "components", 1)["purl"] = "pkg:generic/other/item@1" }},
		{"duplicate card link", "cyclonedx", func(d object) {
			q := entry(d, "components", 0)["modelCard"].(object)["modelParameters"].(object)
			entry(q, "datasets", 1)["ref"] = "training-rows"
		}},
		{"future Syft", "syft", func(d object) { d["schema"].(object)["version"] = "17.0.0" }},
		{"file path", "syft", func(d object) { entry(d, "files", 0)["location"].(object)["path"] = "../../untrusted-input" }},
		{"missing relation child", "syft", func(d object) { entry(d, "artifactRelationships", 0)["child"] = "other" }},
		{"other relation", "syft", func(d object) { entry(d, "artifactRelationships", 0)["type"] = "depends-on" }},
		{"id collision", "syft", func(d object) { entry(d, "artifacts", 0)["id"] = "model-file" }},
		{"mismatched package", "syft", func(d object) { entry(d, "artifacts", 0)["version"] = "0.0.0" }},
		{"wrong statement type", "in-toto", func(d object) { d["_type"] = "https://example.invalid/Statement/v1" }},
		{"no subjects", "in-toto", func(d object) { d["subject"] = []any{} }},
		{"unknown subject algorithm", "in-toto", func(d object) { entry(d, "subject", 0)["digest"] = object{"sha1": strings.Repeat("1", 40)} }},
		{"invalid material", "in-toto", func(d object) {
			b := d["predicate"].(object)["buildDefinition"].(object)
			entry(b, "resolvedDependencies", 1)["digest"] = object{"sha256": "123"}
		}},
		{"extra parameter", "in-toto", func(d object) {
			b := d["predicate"].(object)["buildDefinition"].(object)
			b["externalParameters"].(object)["execute"] = "untrusted-input"
		}},
		{"VEX version", "openvex", func(d object) { d["@context"] = "https://openvex.dev/ns/v9" }},
		{"third party", "openvex", func(d object) { d["author"] = "other-vendor" }},
		{"later publication", "openvex", func(d object) { d["timestamp"] = "2026-12-20T11:16:00Z" }},
		{"unversioned product", "openvex", func(d object) {
			entry(entry(d, "statements", 0), "products", 0)["@id"] = "pkg:generic/atelier/credit-assist"
		}},
		{"unqualified status", "openvex", func(d object) { entry(d, "statements", 0)["status"] = "not_affected" }},
		{"unrecognized status", "openvex", func(d object) { entry(d, "statements", 0)["status"] = "under_investigated" }},
		{"missing vendor action", "openvex", func(d object) { delete(entry(d, "statements", 1), "action_statement") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := input(t, "default")
			adjustSource(t, &v, tc.role, tc.change)
			reject(t, encode(t, v))
		})
	}
}

func TestUnknownEvidenceStaysPending(t *testing.T) {
	cases := []struct {
		role, rule, reason string
		change             func(object)
	}{
		{"spdx", "K-B1", "spdx_release_unmatched", func(d object) { delete(entry(d, "packages", 0), "checksums") }},
		{"cyclonedx", "K-B2", "dataset_pair_missing", func(d object) { delete(entry(d, "components", 0), "modelCard") }},
		{"cyclonedx", "K-B2", "dataset_purpose_unresolved", func(d object) { delete(entry(d, "components", 2), "properties") }},
		{"cyclonedx", "K-B2", "dataset_digest_unresolved", func(d object) {
			entry(d, "components", 1)["hashes"] = entry(d, "components", 2)["hashes"]
		}},
		{"cyclonedx", "K-B2", "model_release_unmatched", func(d object) { delete(entry(d, "components", 0), "version") }},
		{"cyclonedx", "K-B2", "dataset_version_missing", func(d object) { d["components"] = d["components"].([]any)[:2] }},
		{"syft", "K-B3", "inventory_alignment_missing", func(d object) { d["artifactRelationships"] = []any{} }},
		{"syft", "K-B3", "alias_or_digest_conflict", func(d object) {
			entry(entry(d, "files", 0), "digests", 0)["value"] = strings.Repeat("9", 64)
		}},
		{"in-toto", "K-B4", "subject_identity_conflict", func(d object) { entry(d, "subject", 1)["name"] = "credit-assist" }},
		{"in-toto", "K-B6", "materials_unresolved", func(d object) {
			b := d["predicate"].(object)["buildDefinition"].(object)
			entry(b, "resolvedDependencies", 1)["uri"] = "urn:dataset:unrelated:3.0"
		}},
		{"openvex", "K-B5", "vendor_status_missing", func(d object) {
			d["statements"] = d["statements"].([]any)[1:]
		}},
		{"openvex", "K-B5", "vendor_investigating", func(d object) { entry(d, "statements", 0)["status"] = "under_investigation" }},
	}
	for _, tc := range cases {
		t.Run(tc.reason, func(t *testing.T) {
			v := input(t, "default")
			adjustSource(t, &v, tc.role, tc.change)
			reason(t, run(t, v), tc.rule, tc.reason)
		})
	}
	for _, field := range []string{"impact_statement", "justification"} {
		v := input(t, "default")
		adjustSource(t, &v, "openvex", func(d object) {
			s := entry(d, "statements", 0)
			s["status"], s[field] = "not_affected", "component_not_present"
		})
		r := run(t, v)
		if r.Products[1].Basis != "component_not_present" || r.Summary.Verified != 6 {
			t.Fatal("scoped vendor basis lost")
		}
	}
}
