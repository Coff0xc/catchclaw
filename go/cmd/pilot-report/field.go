package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/pilot"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func runField(args []string, out, diagnostics io.Writer, now time.Time) error {
	const usage = "pilot-report field admit|freeze|report --contract PATH [--renewal PATH] [--bundle DIR]"
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(diagnostics, usage)
		return flag.ErrHelp
	}
	stage := args[0]
	if stage != "admit" && stage != "freeze" && stage != "report" {
		return fmt.Errorf("usage: %s", usage)
	}
	fs := flag.NewFlagSet("pilot-report field "+stage, flag.ContinueOnError)
	fs.SetOutput(diagnostics)
	contractPath := fs.String("contract", "", "independently managed pilot authorization")
	var renewals []string
	fs.Func("renewal", "independently managed renewal; repeat in authorization order", func(path string) error {
		renewals = append(renewals, path)
		return nil
	})
	bundlePath := fs.String("bundle", "", "local directory holding the scoped pilot documents")
	requireReady := fs.Bool("require-ready", false, "fail after writing the report when field requirements remain open")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *contractPath == "" || stage != "admit" && *bundlePath == "" ||
		stage == "admit" && *bundlePath != "" || stage != "report" && *requireReady ||
		stage == "freeze" && len(renewals) > 0 {
		return fmt.Errorf("usage: %s", usage)
	}

	authorization, err := readFieldAuthorization(*contractPath, renewals, now)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if stage == "admit" {
		contract := authorization.active
		return enc.Encode(map[string]any{"schema": "catchclaw.pilot-admission/v1",
			"status": "contract_checks_passed", "data_class": contract.DataClass, "pilot_id": contract.PilotID,
			"scope": contract.Scope, "workflow": contract.Workflow, "contract_digest": authorization.activeDigest,
			"authorization_ref": contract.AuthorizationRef})
	}

	root, err := os.OpenRoot(*bundlePath)
	if err != nil {
		return err
	}
	defer root.Close()
	frozen := pilot.Freeze{Schema: pilot.FreezeSchema, FrozenAt: now.UTC(), ContractDigest: authorization.originalDigest}
	if stage == "freeze" {
		material, err := loadFieldEvidence(root, &frozen)
		if err != nil {
			return err
		}
		if err := material.Validate(authorization.original, frozen); err != nil {
			return err
		}
		return enc.Encode(frozen)
	}

	result, err := fieldReport(root, authorization, frozen, now)
	if err != nil {
		return err
	}
	if err := enc.Encode(result); err != nil {
		return err
	}
	if *requireReady && result.Status != "ready_for_independent_review" {
		return fmt.Errorf("field_acceptance_requirements_open")
	}
	return nil
}

type fieldAuthorization struct {
	original, active             pilot.FieldContract
	originalDigest, activeDigest string
}

func readFieldAuthorization(path string, renewals []string, now time.Time) (fieldAuthorization, error) {
	original, digest, err := readFieldContract(path)
	if err != nil {
		return fieldAuthorization{}, err
	}
	authority := fieldAuthorization{original: original, active: original, originalDigest: digest, activeDigest: digest}
	seen := map[string]bool{original.AuthorizationRef: true}
	for _, path := range renewals {
		next, nextDigest, err := readFieldContract(path)
		if err != nil {
			return fieldAuthorization{}, err
		}
		if seen[next.AuthorizationRef] {
			return fieldAuthorization{}, fmt.Errorf("renewal_authorization_chain_mismatch")
		}
		if err := authority.active.AuthorizeRenewal(next, now); err != nil {
			return fieldAuthorization{}, err
		}
		seen[next.AuthorizationRef] = true
		authority.active, authority.activeDigest = next, nextDigest
	}
	return authority, authority.active.ValidateAt(now)
}

func readFieldContract(path string) (pilot.FieldContract, string, error) {
	var contract pilot.FieldContract
	raw, err := readDocument(path, &contract)
	if err != nil {
		return contract, "", fmt.Errorf("read pilot contract: %w", err)
	}
	digest, err := evidence.HashJSON(raw)
	return contract, digest, err
}

func fieldReport(root *os.Root, authorization fieldAuthorization, expected pilot.Freeze, now time.Time) (pilot.FieldReport, error) {
	var recorded pilot.Freeze
	if _, err := readFieldDocument(root, "freeze.json", &recorded); err != nil {
		return pilot.FieldReport{}, err
	}
	if recorded.FrozenAt.IsZero() || recorded.FrozenAt.After(now) {
		return pilot.FieldReport{}, fmt.Errorf("freeze_time_invalid")
	}
	if err := authorization.original.ValidateAt(recorded.FrozenAt); err != nil {
		return pilot.FieldReport{}, err
	}
	expected.FrozenAt = recorded.FrozenAt
	material, err := loadFieldEvidence(root, &expected)
	if err != nil {
		return pilot.FieldReport{}, err
	}
	if recorded != expected {
		return pilot.FieldReport{}, fmt.Errorf("frozen_pilot_inputs_changed")
	}
	var measurements pilot.FieldMeasurements
	if _, err := readFieldDocument(root, "measurements.json", &measurements); err != nil {
		return pilot.FieldReport{}, err
	}
	var watch pilot.FieldWatch
	if _, err := readFieldDocument(root, "watch.json", &watch); err != nil {
		return pilot.FieldReport{}, err
	}
	return material.CompareField(authorization.original, authorization.active.AuthorizationRef, recorded, measurements, watch, now)
}

func loadFieldEvidence(root *os.Root, frozen *pilot.Freeze) (pilot.FieldEvidence, error) {
	var material pilot.FieldEvidence
	for _, file := range []struct {
		name   string
		value  any
		digest *string
	}{
		{"labels.json", &material.Labels, &frozen.LabelsDigest},
		{"pairs.json", &material.Cohort, &frozen.CohortDigest},
		{"control-export.json", &material.Control, &frozen.ControlDigest},
		{"ledger-export.json", &material.Ledger, &frozen.LedgerDigest},
	} {
		digest, err := readFieldDocument(root, file.name, file.value)
		if err != nil {
			return material, err
		}
		*file.digest = digest
	}
	return material, frozen.Seal()
}

func readFieldDocument(root *os.Root, name string, target any) (string, error) {
	info, err := root.Stat(name)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s must be a regular file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := ingest.ReadBounded(f)
	if err == nil {
		err = ingest.DecodeDocument(raw, target)
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return evidence.HashJSON(raw)
}
