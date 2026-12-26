package workbench

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The build job supplies a separately checked out, pinned pre-fix Go tree.
// Only synthetic fixtures are shared between the two standalone binaries.
func TestTenantRecoveryAcrossVersions(t *testing.T) {
	base := os.Getenv("CATCHCLAW_RECOVERY_BASE_GO")
	if base == "" {
		t.Skip("requires a trusted historical checkout")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	build := func(dir, name string) string {
		t.Helper()
		bin := filepath.Join(t.TempDir(), name+".exe")
		cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-o", bin, "./cmd/catchclaw-workbench")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOWORK=off")
		if err := cmd.Run(); err != nil {
			t.Fatalf("build %s: %v", name, err)
		}
		return bin
	}
	old, current := build(base, "before"), build("../../..", "after")
	run := func(bin string, args []string) recoveryReport {
		t.Helper()
		raw, err := exec.CommandContext(ctx, bin, append([]string{"--recovery"}, args...)...).Output()
		var report recoveryReport
		if err != nil || json.Unmarshal(raw, &report) != nil || !report.Verified || report.SchedulerStarted ||
			report.Action != args[0] || report.Cases == 0 || report.Originals == 0 || report.Sequence == 0 {
			t.Fatalf("invalid %s result from %s", args[0], filepath.Base(bin))
		}
		return report
	}
	cross := func(t *testing.T, f recoveryFixture, advance func()) {
		t.Helper()
		before := loadRecoveryBytes(t, f.source, localJournalFile)
		from, next := filepath.Join(f.root, "old-image"), filepath.Join(f.root, "new-state")
		converted, rollback := filepath.Join(f.root, "new-image"), filepath.Join(f.root, "rollback")
		first := run(old, f.args("backup", f.source, from, ""))
		if advance != nil {
			advance()
		}
		restored := run(current, f.args("restore", from, next, first.Digest))
		second := run(current, f.args("backup", next, converted, ""))
		check := run(old, f.args("restore", converted, rollback, second.Digest))
		again := run(current, f.args("backup", rollback, filepath.Join(f.root, "checked"), ""))
		if !bytes.Equal(before, loadRecoveryBytes(t, f.source, localJournalFile)) ||
			restored.Digest != first.Digest || check.Digest != second.Digest || again != second {
			t.Fatal("source, independently recorded digest or rolled back logical state changed")
		}
		for _, got := range []recoveryReport{restored, second, check, again} {
			if got.Head != first.Head || got.Sequence != first.Sequence || got.Cases != first.Cases ||
				got.Originals != first.Originals || got.Scope != first.Scope || got.DispatchEvents != first.DispatchEvents ||
				got.Analyses != first.Analyses {
				t.Fatal("business state changed across versions")
			}
		}
		if advance == nil {
			if first.Digest != second.Digest || restored.RestoredDigest != "" || restored.DirectoryGeneration != 0 {
				t.Fatal("local policy produced a different image")
			}
		} else if restored.DirectoryGeneration != 2 || second.DirectoryGeneration != 2 ||
			restored.RestoredDigest != second.Digest || first.Digest == second.Digest || restored.RestoredBytes != second.Bytes {
			t.Fatal("the directory revision did not survive the round trip")
		}
		t.Logf("5 operations passed, journal=%d cases=%d originals=%d events=%d directory=%d", first.Sequence,
			first.Cases, first.Originals, first.DispatchEvents, second.DirectoryGeneration)
	}
	t.Run("local", func(t *testing.T) {
		cross(t, recoveryWorkspace(t), nil)
	})
	t.Run("directory", func(t *testing.T) {
		f := newIdentityFixture(t)
		token := f.login(t, "operator")
		if r := f.request("POST", "/api/sample", token, "", nil); r.Code != 200 {
			t.Fatal("fixture unavailable")
		}
		f.close(t)
		cross(t, f.recoveryFixture, func() {
			f.dir.Generation++
			f.dir.Users.Resources[1].Active = false
			f.writeDirectory(t)
		})
	})
}
