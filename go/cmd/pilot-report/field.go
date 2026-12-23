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
	const usage = "pilot-report field admit|freeze|report --contract PATH [--bundle DIR]"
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
	bundlePath := fs.String("bundle", "", "local directory holding the scoped pilot documents")
	requireReady := fs.Bool("require-ready", false, "fail after writing the report when field requirements remain open")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *contractPath == "" || stage != "admit" && *bundlePath == "" ||
		stage == "admit" && *bundlePath != "" || stage != "report" && *requireReady {
		return fmt.Errorf("usage: %s", usage)
	}

	var contract pilot.FieldContract
	raw, err := readDocument(*contractPath, &contract)
	if err != nil {
		return fmt.Errorf("read pilot contract: %w", err)
	}
	if err := contract.ValidateAt(now); err != nil {
		return err
	}
	digest, err := evidence.HashJSON(raw)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if stage == "admit" {
		return enc.Encode(map[string]any{"schema": "catchclaw.pilot-admission/v1",
			"status": "contract_checks_passed", "data_class": contract.DataClass, "pilot_id": contract.PilotID,
			"scope": contract.Scope, "workflow": contract.Workflow, "contract_digest": digest})
	}

	root, err := os.OpenRoot(*bundlePath)
	if err != nil {
		return err
	}
	defer root.Close()
	frozen := pilot.Freeze{Schema: pilot.FreezeSchema, FrozenAt: now.UTC(), ContractDigest: digest}
	if stage == "freeze" {
		material, err := loadFieldEvidence(root, &frozen)
		if err != nil {
			return err
		}
		if err := material.Validate(contract, frozen); err != nil {
			return err
		}
		return enc.Encode(frozen)
	}

	result, err := fieldReport(root, contract, frozen, now)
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

func fieldReport(root *os.Root, contract pilot.FieldContract, expected pilot.Freeze, now time.Time) (pilot.FieldReport, error) {
	var recorded pilot.Freeze
	if _, err := readFieldDocument(root, "freeze.json", &recorded); err != nil {
		return pilot.FieldReport{}, err
	}
	if recorded.FrozenAt.IsZero() || recorded.FrozenAt.After(now) {
		return pilot.FieldReport{}, fmt.Errorf("freeze_time_invalid")
	}
	if err := contract.ValidateAt(recorded.FrozenAt); err != nil {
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
	return material.CompareField(contract, recorded, measurements, watch, now)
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
