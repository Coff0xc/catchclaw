package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

func sampleClock() time.Time {
	return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
}

func TestSampleAndExplicitLocalFileEntry(t *testing.T) {
	var result bytes.Buffer
	if err := run([]string{"--demo"}, &result, io.Discard, sampleClock); err != nil {
		t.Fatal(err)
	}
	var report supply.PatchReviewReport
	if err := json.Unmarshal(result.Bytes(), &report); err != nil || report.Schema != supply.PatchReportSchema || len(report.Checkpoints) != 6 {
		t.Fatal("unexpected report", err)
	}
	if bytes.Contains(result.Bytes(), []byte(`"runtime_conflict"`)) {
		t.Fatal("ordinary report unexpectedly contains runtime conflict evidence")
	}
	root := t.TempDir()
	registration, evidence := supply.PatchReviewSample()
	regPath, dataPath := filepath.Join(root, "registration.json"), filepath.Join(root, "evidence.json")
	for path, body := range map[string][]byte{regPath: registration, dataPath: evidence} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var external bytes.Buffer
	if err := run([]string{"--registration", regPath, "--evidence", dataPath}, &external, io.Discard, sampleClock); err != nil ||
		!bytes.Equal(result.Bytes(), external.Bytes()) {
		t.Fatal("explicit files did not reproduce the demo report", err)
	}
}

func TestLocalFilesReportRuntimeOnlyDependencyAsPending(t *testing.T) {
	registration, evidence := supply.PatchReviewSample()
	var data map[string]any
	if err := json.Unmarshal(evidence, &data); err != nil {
		t.Fatal(err)
	}
	inventory := data["captures"].([]any)[0].(map[string]any)["document"].(map[string]any)
	inventory["records"] = slices.DeleteFunc(inventory["records"].([]any), func(raw any) bool {
		return raw.(map[string]any)["deployment_id"] == "deployment-main"
	})
	data["deployment_id"] = "deployment-main"
	evidence, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	regPath, dataPath := filepath.Join(root, "registration.json"), filepath.Join(root, "evidence.json")
	for path, body := range map[string][]byte{regPath: registration, dataPath: evidence} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--registration", regPath, "--evidence", dataPath}
	var output bytes.Buffer
	if err := run(args, &output, io.Discard, sampleClock); err != nil {
		t.Fatal(err)
	}
	var report supply.PatchReviewReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || len(report.Checkpoints) != 6 {
		t.Fatal("unexpected report", err)
	}
	for _, point := range report.Checkpoints {
		if len(point.Findings) != 1 || point.Findings[0].Decision != "needs_evidence" ||
			point.Findings[0].Reason != "inventory_record_missing" || point.Findings[0].Runtime == nil || point.Findings[0].RuntimeConflict != nil || point.Findings[0].Recommendation != nil {
			t.Fatal("runtime-only finding not preserved", point.Findings)
		}
	}
	output.Reset()
	if err := run(append(args, "--format", "html"), &output, io.Discard, sampleClock); err != nil {
		t.Fatal(err)
	}
	page := output.String()
	for _, value := range []string{"Runtime-reported identity, inventory binding pending", "Runtime observation citation", "deployment-main-binding", "inventory_record_missing", "runtime-original"} {
		if !strings.Contains(page, value) {
			t.Fatal("HTML missing runtime evidence distinction", value)
		}
	}
	if strings.Contains(page, "synthetic-patch-1-2-4") || strings.Contains(page, "Fixed version observed after affected") {
		t.Fatal("HTML claimed a patch or fix without confirmed inventory identity")
	}
}

func TestLocalFilesReportConflictingRuntimeAsUnboundEvidence(t *testing.T) {
	registration, original := supply.PatchReviewSample()
	var data map[string]any
	if err := json.Unmarshal(original, &data); err != nil {
		t.Fatal(err)
	}
	for _, raw := range data["captures"].([]any) {
		capture := raw.(map[string]any)
		if capture["source_id"] != "authorized-runtime" {
			continue
		}
		for _, value := range capture["document"].(map[string]any)["records"].([]any) {
			row := value.(map[string]any)
			if row["deployment_id"] == "deployment-main" {
				row["binding_id"] = "reported-different-binding"
				row["product_ref"] = "reported-different-product"
			}
		}
	}
	data["deployment_id"], data["dependency_id"] = "deployment-main", "primary"
	evidence, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	regPath, dataPath := filepath.Join(root, "registration.json"), filepath.Join(root, "evidence.json")
	for path, body := range map[string][]byte{regPath: registration, dataPath: evidence} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--registration", regPath, "--evidence", dataPath}
	var output bytes.Buffer
	if err := run(args, &output, io.Discard, sampleClock); err != nil {
		t.Fatal(err)
	}
	var report supply.PatchReviewReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || len(report.Checkpoints) != 6 {
		t.Fatal("unexpected report", err)
	}
	for i, point := range report.Checkpoints {
		if len(point.Findings) != 1 {
			t.Fatal("deployment filter changed", i)
		}
		f := point.Findings[0]
		if f.Decision != "needs_evidence" || f.Reason != "deployed_identity_mismatch" || f.Runtime != nil || f.RuntimeConflict == nil ||
			f.RuntimeConflict.ReportedRuntime.BindingID != "reported-different-binding" || f.RuntimeConflict.ReportedRuntime.Product != "reported-different-product" ||
			f.RuntimeConflict.Evidence.Role != "runtime" || f.Recommendation != nil || f.ObservedFix || f.Recurred {
			t.Fatal("conflicting runtime was not retained as pending evidence", i, f)
		}
	}
	output.Reset()
	if err := run(append(args, "--format", "html"), &output, io.Discard, sampleClock); err != nil {
		t.Fatal(err)
	}
	page := output.String()
	for _, value := range []string{
		"Runtime-reported identity conflicts with inventory", "运行回读身份与清单冲突", "reported-different-binding", "reported-different-product",
		"deployment-main-binding", "Reported version / 报告版本", "Unknown / 身份绑定未确认", "runtime-fixed", "Conflicting runtime observation citation",
		"deployed_identity_mismatch", report.Checkpoints[0].Findings[0].RuntimeConflict.Evidence.Observation,
	} {
		if !strings.Contains(page, value) {
			t.Fatal("HTML missing conflict identity, pending state or citation", value)
		}
	}
	for _, unwanted := range []string{"synthetic-patch-1-2-4", "Fixed version observed after affected", "Affected version recurred"} {
		if strings.Contains(page, unwanted) {
			t.Fatal("HTML inferred a patch or repair from unbound runtime evidence")
		}
	}
}

func TestInvalidInputAndHelp(t *testing.T) {
	var help bytes.Buffer
	if err := run([]string{"--help"}, io.Discard, &help, sampleClock); !errors.Is(err, flag.ErrHelp) ||
		!strings.Contains(help.String(), "registration") || !strings.Contains(help.String(), "evidence") {
		t.Fatal("missing CLI help", err)
	}
	for _, args := range [][]string{
		nil, {"--demo", "--registration", "x"}, {"--registration", "x"},
		{"--registration", "https://example.invalid/registration", "--evidence", "data.json"},
		{"--registration", `\\example.invalid\registration`, "--evidence", "data.json"},
		{"--demo", "extra"}, {"--unrecognized"},
	} {
		var result bytes.Buffer
		if err := run(args, &result, io.Discard, sampleClock); err == nil || result.Len() != 0 {
			t.Fatalf("invalid input accepted: %v", args)
		}
	}
	var expired bytes.Buffer
	if err := run([]string{"--demo"}, &expired, io.Discard, func() time.Time {
		return time.Date(2032, 1, 1, 0, 0, 0, 0, time.UTC)
	}); err == nil || expired.Len() != 0 {
		t.Fatal("expired sample authorization produced evidence")
	}
	invalidRegistration := filepath.Join(t.TempDir(), "unapproved.json")
	if err := os.WriteFile(invalidRegistration, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"--registration", invalidRegistration, "--evidence", "nonexistent-evidence.json"}, io.Discard, io.Discard, sampleClock)
	if err == nil || !strings.Contains(err.Error(), "registration required") {
		t.Fatal("evidence read preceded the authorization check", err)
	}
}
