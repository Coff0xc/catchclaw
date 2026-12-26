package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/feedsync"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

func command(t *testing.T, stdin []byte, args ...string) []byte {
	t.Helper()
	var out, stderr bytes.Buffer
	if err := run(args, bytes.NewReader(stdin), &out, &stderr); err != nil {
		t.Fatalf("%v: %v %s", args, err, stderr.String())
	}
	return out.Bytes()
}

func TestCLIReplayAndCompatibility(t *testing.T) {
	raw := command(t, nil, "--sample")
	var first feedsync.Report
	if err := json.Unmarshal(command(t, raw, "--input", "-"), &first); err != nil {
		t.Fatal(err)
	}
	if first.Summary.Registered != 5 || first.Summary.Unclaimed != 1 {
		t.Fatal("incomplete exercise")
	}
	var native perimeter.Report
	if err := json.Unmarshal(command(t, raw, "--input", "-", "--perimeter"), &native); err != nil {
		t.Fatal(err)
	}
	if native.Schema != "catchclaw.ingress-risk/v1" || !reflect.DeepEqual(first.Perimeter, native) {
		t.Fatal("compatibility report changed")
	}
}

func TestCLIJournal(t *testing.T) {
	// Re-enter this test binary with only the CLI inputs. A process-local
	// cache cannot rescue a journal that omitted a staged page or cursor.
	if len(os.Args) > 4 && os.Args[2] == "--" && os.Args[3] == "ingress-restart" {
		if err := run(os.Args[4:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			t.Fatal(err)
		}
		return
	}
	contract := filepath.Join(t.TempDir(), "contract.json")
	if err := os.WriteFile(contract, command(t, nil, "--sample", "--part", "contract"), 0o600); err != nil {
		t.Fatal(err)
	}
	synchronize := func(state, name string) []byte {
		t.Helper()
		page := command(t, nil, "--scenario", name, "--part", "delivery")
		args := []string{"--input", "-", "--state", state, "--contract", contract,
			"--at", "2026-12-20T12:06:00Z", "--known-at", "2026-12-20T12:07:00Z"}
		if name != "resume" {
			return command(t, page, args...)
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, append([]string{"-test.run=^TestCLIJournal$", "--", "ingress-restart"}, args...)...)
		cmd.Stdin = bytes.NewReader(page)
		result, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("restart %v: %s", err, result)
		}
		var report json.RawMessage
		if err := json.NewDecoder(bytes.NewReader(result)).Decode(&report); err != nil {
			t.Fatal(err)
		}
		return append(report, '\n')
	}
	state := t.TempDir()
	interrupted := synchronize(state, "interrupted")
	var partial feedsync.Report
	if json.Unmarshal(interrupted, &partial) != nil || partial.State != "partial" || partial.Summary.NeedsEvidence != 5 ||
		partial.Summary.PendingPages != 1 {
		t.Fatal("partial delivery was promoted")
	}
	resume := synchronize(state, "resume")
	complete := synchronize(t.TempDir(), "complete")
	status := synchronize(state, "status")
	if !bytes.Equal(resume, complete) || !bytes.Equal(status, complete) {
		t.Fatal("CLI restart differs from uninterrupted import")
	}
}

func TestCLIRejectsMixedAuthority(t *testing.T) {
	partial := command(t, nil, "--scenario", "interrupted")
	for _, args := range [][]string{
		{}, {"--scenario", "absent"}, {"--part", "delivery", "--input", "-"}, {"--sample", "--part", "invalid"},
		{"--sample", "--scenario", "duplicate"}, {"--sample", "--input", "-"}, {"--input", "-", "--perimeter"},
		{"--input", "-", "--state", t.TempDir()}, {"--input", "-", "--contract", "some-file"},
		{"--input", "-", "extra-argument"}, {"--input", "-", "--known-at", "2026-12-20T12:07:00Z"},
	} {
		var out, stderr bytes.Buffer
		if err := run(args, bytes.NewReader(partial), &out, &stderr); err == nil || out.Len() != 0 {
			t.Fatalf("accepted invalid arguments %v", args)
		}
	}
}
