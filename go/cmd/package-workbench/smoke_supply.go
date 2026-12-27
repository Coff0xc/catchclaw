package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
)

// The package contains the same separately supplied evidence and approval
// used by the embedded exercise. Test the actual archived executable and its
// fail-closed authorization boundary.
func smokeSupplyReview(root string, command func(string, ...string) ([]byte, error)) error {
	const registrationPath = "examples/supply-review/registration.json"
	const evidencePath = "examples/supply-review/evidence.json"
	demo, err := command(supplyReviewProgram, "--demo")
	if err != nil {
		return fmt.Errorf("packaged supply patch review exercise failed: %w", err)
	}
	var report struct {
		Schema      string `json:"schema"`
		DataClass   string `json:"data_class"`
		Checkpoints []struct {
			Findings []struct {
				DeploymentID   string `json:"deployment_id"`
				Decision       string `json:"decision"`
				PatchState     string `json:"patch_state"`
				ObservedFix    bool   `json:"fixed_version_observed_after_affected"`
				Recurred       bool   `json:"affected_version_recurred"`
				Recommendation *struct {
					TargetVersion string `json:"target_version"`
					PatchRef      string `json:"patch_ref"`
				} `json:"recommendation"`
			} `json:"findings"`
		} `json:"checkpoints"`
	}
	if json.Unmarshal(demo, &report) != nil || report.Schema != "catchclaw.supply-patch-review/v1" ||
		report.DataClass != "synthetic" || len(report.Checkpoints) != 6 || len(report.Checkpoints[0].Findings) != 10 {
		return fmt.Errorf("packaged supply review returned unexpected report")
	}
	want := []string{"affected", "fixed", "affected", "needs_evidence", "needs_evidence", "affected"}
	for i, point := range report.Checkpoints {
		matched := false
		for _, finding := range point.Findings {
			if finding.DeploymentID != "deployment-main" {
				continue
			}
			if matched || finding.Decision != want[i] ||
				i == 0 && (finding.PatchState != "recommended_for_review" || finding.Recommendation == nil || finding.Recommendation.TargetVersion != "1.2.4" || finding.Recommendation.PatchRef != "synthetic-patch-1-2-4") ||
				i == 1 && !finding.ObservedFix || i == 2 && !finding.Recurred {
				return fmt.Errorf("packaged supply review disagreed with checkpoint %d", i)
			}
			matched = true
		}
		if !matched {
			return fmt.Errorf("packaged supply review missing checkpoint evidence")
		}
	}
	page, err := command(supplyReviewProgram, "--demo", "--format", "html")
	if err != nil || !bytes.Contains(page, []byte("Supply patch review")) || !bytes.Contains(page, []byte("synthetic-patch-1-2-4")) ||
		!bytes.Contains(page, []byte("Affected version recurred")) || !bytes.Contains(page, []byte("Content-Security-Policy")) ||
		bytes.Contains(page, []byte("<script")) || bytes.Contains(page, []byte("<form")) {
		return fmt.Errorf("packaged supply HTML review did not render expected evidence")
	}
	return smokeReviewInputs(root, command, supplyReviewProgram, registrationPath, evidencePath, demo)
}

func smokeReviewInputs(root string, command func(string, ...string) ([]byte, error), program, registrationPath, evidencePath string, demo []byte) error {
	explicit, err := command(program, "--registration", registrationPath, "--evidence", evidencePath)
	var embeddedReport, explicitReport map[string]json.RawMessage
	if err != nil || json.Unmarshal(demo, &embeddedReport) != nil || json.Unmarshal(explicit, &explicitReport) != nil {
		return fmt.Errorf("packaged explicit %s review failed", program)
	}
	// Each actual review binds its own authorization check instant.
	delete(embeddedReport, "authorization_checked_at")
	delete(explicitReport, "authorization_checked_at")
	if !reflect.DeepEqual(embeddedReport, explicitReport) {
		return fmt.Errorf("packaged independent %s review fixtures disagree", program)
	}
	registration, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(registrationPath)))
	var denied map[string]json.RawMessage
	if err != nil || json.Unmarshal(registration, &denied) != nil {
		return fmt.Errorf("packaged registration missing")
	}
	denied["revoked"] = json.RawMessage("true")
	data, err := json.Marshal(denied)
	revokedPath := "revoked-" + program + "-registration.json"
	if err != nil || os.WriteFile(filepath.Join(root, revokedPath), data, 0o600) != nil {
		return fmt.Errorf("could not prepare package authorization-negative fixture")
	}
	output, err := command(program, "--registration", revokedPath, "--evidence", evidencePath)
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 1 || len(output) != 0 {
		return fmt.Errorf("packaged %s review accepted revoked registration", program)
	}
	return nil
}
