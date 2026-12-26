//go:build reviewintegration

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
)

// Both commands are real processes. All signing material lives only in a
// Go test temporary directory and verification proceeds without the secret.
func TestNativeChallengeReviewOffline(t *testing.T) {
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOSUMDB", "off")
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	temp := t.TempDir()
	runTool := func(exe string, want int, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, args...)
		cmd.Dir = root
		var errout bytes.Buffer
		cmd.Stderr = &errout
		raw, err := cmd.Output()
		var failed *exec.ExitError
		code := 0
		if err != nil {
			if !errors.As(err, &failed) {
				t.Fatal(err)
			}
			code = failed.ExitCode()
		}
		if code != want {
			t.Fatalf("CLI status %d, expected %d", code, want)
		}
		if filepath.Base(exe) == "review-summary" || filepath.Base(exe) == "review-summary.exe" {
			if bytes.Contains(raw, []byte(private)) || bytes.Contains(errout.Bytes(), []byte(private)) {
				t.Fatal("input exposed")
			}
		}
		return raw
	}
	build := func(name, pkg string) string {
		path := filepath.Join(temp, name)
		if runtime.GOOS == "windows" {
			path += ".exe"
		}
		runTool("go", 0, "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-o", path, pkg)
		return path
	}
	cli, review := build("catchclaw", "."), build("review-summary", "./cmd/review-summary")
	f := disputeSample(t, time.Now().UTC().Truncate(time.Second))
	files := f.cli(t)
	profile := files.base[slices.Index(files.base, "--profile")+1]
	publisher := files.base[slices.Index(files.base, "--trust")+1]
	runTool(cli, 0, "accept", "verify", profile, "--trust", publisher)
	correctionCheck(t, runTool(review, 2, files.prepare...), "signed_review_required")
	signed := runTool(review, 2, files.confirm...)
	correctionCheck(t, signed, "independent_correction_verified")
	if err := os.Remove(files.key); err != nil {
		t.Fatal(err)
	}
	if got := runTool(review, 2, files.verify...); !bytes.Equal(signed, got) {
		t.Fatal("offline replay changed")
	}
	plain := runTool(review, 2, files.base...)
	if !bytes.Contains(plain, []byte(acceptance.BlockOpenChallenge)) {
		t.Fatal("rollback lost objection")
	}
	report := filepath.Join(temp, "gate.json")
	args := slices.Concat([]string{"accept", "gate", profile, "--strict", "--out", report}, files.base[3:])
	runTool(cli, 2, args...)
	raw, err := os.ReadFile(report)
	var gate acceptance.GateReport
	if err != nil || json.Unmarshal(raw, &gate) != nil || gate.AcceptanceDecision.Outcome != acceptance.OutcomeAccept ||
		gate.Final.Outcome != acceptance.OutcomeHold || len(gate.Challenges) != 1 ||
		!slices.ContainsFunc(gate.Final.Blockers, func(b acceptance.Blocker) bool { return b.Rule == acceptance.BlockOpenChallenge }) {
		t.Fatal("native gate did not retain the baseline objection")
	}
	runTool(cli, 0, "accept", "verify", profile, "--trust", publisher)
	t.Log("offline review resolved one objection and retained release hold. Native rollback held the original objection. Candidate verified before and after.")
}
