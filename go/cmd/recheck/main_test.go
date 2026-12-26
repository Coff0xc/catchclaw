package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/recheck"
)

func command(t *testing.T, input []byte, args ...string) []byte {
	t.Helper()
	var out, stderr bytes.Buffer
	if err := run(args, bytes.NewReader(input), &out, &stderr); err != nil {
		t.Fatalf("%v %v %s", args, err, stderr.String())
	}
	return out.Bytes()
}

func TestRecheckRestart(t *testing.T) {
	if len(os.Args) > 4 && os.Args[2] == "--" && os.Args[3] == "recheck-restart" {
		if err := run(os.Args[4:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := filepath.Join(t.TempDir(), "operator")
	state := t.TempDir()
	command(t, nil, "--init", dir)
	baseline := command(t, nil, "--sample")
	file := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(file, baseline, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--receiver", filepath.Join(dir, "current.json"), "--input", file}
	withState := append([]string{"--state", state}, args...)
	var first, hit, full recheck.Report
	if err := json.Unmarshal(command(t, nil, withState...), &first); err != nil || first.Misses != 1 || first.VerifierCalls != 1 {
		t.Fatalf("seed failed %v %+v", err, first)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	proc := exec.Command(exe, append([]string{"-test.run=^TestRecheckRestart$", "--", "recheck-restart"}, withState...)...)
	data, err := proc.CombinedOutput()
	if err != nil {
		t.Fatalf("restart failed %v %s", err, data)
	}
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&hit); err != nil || hit.Hits != 1 || hit.VerifierCalls+hit.ComparisonCalls != 0 {
		t.Fatalf("expected a real zero-call hit %v %+v", err, hit)
	}
	if err := json.Unmarshal(command(t, nil, append(args, "--full")...), &full); err != nil || full.VerifierCalls != 1 ||
		!reflect.DeepEqual(full.Results[0].Profile, hit.Results[0].Profile) || !reflect.DeepEqual(first.Results[0].Profile, hit.Results[0].Profile) {
		t.Fatalf("rollback differs %v", err)
	}
	t.Logf("calls cold=%d restart=%d full=%d profile=%s receipt=%s", first.VerifierCalls, hit.VerifierCalls, full.VerifierCalls, hit.Results[0].Profile.ProfileID, hit.Results[0].Profile.Receipts[0].ReceiptHash)
}

func TestCLIMatrix(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "operator")
	command(t, nil, "--init", dir)
	check := func(root, config, name string) recheck.Report {
		t.Helper()
		sample := command(t, nil, "--scenario", name)
		data := command(t, sample, "--input", "-", "--state", root, "--receiver", filepath.Join(dir, config+".json"), "--compare")
		var report recheck.Report
		if err := json.Unmarshal(data, &report); err != nil {
			t.Fatal(err)
		}
		for _, result := range report.Results {
			if result.FullMatch == nil || !*result.FullMatch {
				t.Fatal("incomplete comparison")
			}
		}
		t.Logf("%s/%s hit=%d miss=%d denied=%d calls=%d comparison=%d reasons=%v", config, name, report.Hits, report.Misses, report.Denied, report.VerifierCalls, report.ComparisonCalls, report.Results[0].Reasons)
		return report
	}
	state := t.TempDir()
	check(state, "current", "seed-batch")
	if r := check(state, "current", "mixed"); r.Hits != 1 || r.Misses != 2 || r.Denied != 1 || r.VerifierCalls != 2 || r.ComparisonCalls != 3 {
		t.Fatal("wrong mixed-batch calls")
	}
	if r := check(state, "current", "mixed"); r.Hits != 3 || r.Denied != 1 || r.VerifierCalls != 0 {
		t.Fatal("mixed retry reran verifier")
	}
	for _, config := range []string{"policy", "upgrade", "expired", "renewed", "lifetime", "reevaluated", "rotated", "revoked", "stale", "withdrawn"} {
		state = t.TempDir()
		check(state, "current", "default")
		changed := check(state, config, "default")
		if changed.Hits != 0 || (changed.Denied == 1) != (config == "withdrawn") {
			t.Fatal("unexpected stale reuse")
		}
	}
}

func TestInvalidCLI(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{}, {"--sample", "--scenario", "mixed"}, {"--sample", "--state", dir}, {"--scenario", "invalid"}, {"--init", dir},
		{"--input", "-", "--receiver", "missing"}, {"--input", "-", "--receiver", "-", "--full"}, {"--input", "-", "--receiver", "missing", "--full", "--compare"},
		{"--state", dir, "--full", "--input", "-", "--receiver", "missing"}, {"--sample", "unexpected"},
	} {
		var out, stderr bytes.Buffer
		if err := run(args, bytes.NewReader(nil), &out, &stderr); err == nil || out.Len() != 0 {
			t.Fatalf("accepted %v", args)
		}
	}
}
