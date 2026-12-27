package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

func smokePerimeterReview(root string, command func(string, ...string) ([]byte, error)) error {
	const registrationPath = "examples/perimeter-review/registration.json"
	const evidencePath = "examples/perimeter-review/evidence.json"
	demo, err := command(perimeterReviewProgram, "--demo")
	if err != nil {
		return fmt.Errorf("packaged perimeter posture review failed: %w", err)
	}
	type finding struct {
		EndpointID string   `json:"endpoint_id"`
		Decision   string   `json:"decision"`
		Reasons    []string `json:"reason_codes"`
		Restored   bool     `json:"posture_restored_after_risk"`
		Recurred   bool     `json:"confirmed_risk_recurred"`
	}
	var report struct {
		Schema      string `json:"schema"`
		DataClass   string `json:"data_class"`
		Checkpoints []struct {
			InventoryEndpoints *int      `json:"inventory_endpoints"`
			Findings           []finding `json:"findings"`
		} `json:"checkpoints"`
	}
	if json.Unmarshal(demo, &report) != nil || report.Schema != "catchclaw.perimeter-posture-review/v1" ||
		report.DataClass != "synthetic" || len(report.Checkpoints) != 6 || len(report.Checkpoints[0].Findings) != 9 ||
		report.Checkpoints[0].InventoryEndpoints == nil || *report.Checkpoints[0].InventoryEndpoints != 9 {
		return fmt.Errorf("packaged perimeter review returned unexpected report")
	}
	for _, endpoint := range []struct{ id, reason string }{{"api-private", "unexpected_public_exposure"}, {"mcp-public", "public_authentication_weakened"}} {
		var states []finding
		for _, point := range report.Checkpoints {
			i := slices.IndexFunc(point.Findings, func(f finding) bool { return f.EndpointID == endpoint.id })
			if i < 0 {
				return fmt.Errorf("packaged perimeter review omitted a tracked endpoint")
			}
			states = append(states, point.Findings[i])
		}
		if states[0].Decision != "confirmed_risk" || !slices.Contains(states[0].Reasons, endpoint.reason) ||
			states[1].Decision != "expected" || !states[1].Restored || states[2].Recurred || states[2].Decision == "confirmed_risk" ||
			states[3].Decision != "confirmed_risk" || !states[3].Recurred || states[4].Decision != "needs_evidence" ||
			states[5].Decision != "confirmed_risk" || states[5].Recurred {
			return fmt.Errorf("packaged perimeter review lost restoration, two-clock or recurrence semantics")
		}
	}
	page, err := command(perimeterReviewProgram, "--demo", "--format", "html")
	if err != nil || !bytes.Contains(page, []byte("api-private")) || !bytes.Contains(page, []byte("mcp-public")) ||
		!bytes.Contains(page, []byte("Content-Security-Policy")) || bytes.Contains(page, []byte("<script")) || bytes.Contains(page, []byte("<form")) {
		return fmt.Errorf("packaged perimeter HTML review did not render expected evidence")
	}
	return smokeReviewInputs(root, command, perimeterReviewProgram, registrationPath, evidencePath, demo)
}
