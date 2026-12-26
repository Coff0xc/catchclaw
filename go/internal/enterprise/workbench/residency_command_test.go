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

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Exercise the real local CLI and its restricted recovery child. No server,
// browser, remote destination or downloaded executable is used.
func TestResidencyStandalone(t *testing.T) {
	if os.Getenv("CATCHCLAW_RESIDENCY_SMOKE") != "1" {
		t.Skip("opt in to the locally compiled standalone command")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	f := recoveryWorkspace(t)
	audit := auditFixture{dir: f.source, policy: f.policy, tokens: f.tokens}
	audit.open(t)
	page := audit.call(t, "page", audit.status(t).Revision, nil, 200)
	status := audit.status(t)
	if err := audit.s.close(); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(f.root, "workbench.exe")
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", binary, "../../../cmd/catchclaw-workbench")
	build.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local")
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}
	call := func(args []string, ok bool) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, binary, append([]string{"--recovery"}, args...)...)
		cmd.Dir = f.root
		var diag bytes.Buffer
		cmd.Stderr = &diag
		raw, err := cmd.Output()
		if (err == nil) != ok || (!ok && len(raw) != 0) || (ok && diag.Len() != 0) {
			t.Fatalf("action=%s expected success=%t error=%v", args[0], ok, err)
		}
		if !ok {
			audit.private(t, diag.Bytes())
		}
		return raw
	}
	p := exampleDesignation(t, f)
	setDesignation(t, f, p)
	vault, summary := p.Sites[0].Directory, p.Sites[1].Directory
	backup, clone := filepath.Join(vault, "backup"), filepath.Join(vault, "clone")
	wrong := filepath.Join(summary, "forbidden")
	for _, op := range []string{"backup", "audit-page", "restore"} {
		digest := ""
		if op != "backup" {
			digest = status.BatchID
		}
		call(residencyArgs(f, op, f.source, wrong, digest, "totals"), false)
	}
	if _, err := os.Stat(wrong); !os.IsNotExist(err) {
		t.Fatal("rejected request created a destination")
	}
	var receipt recoveryReport
	raw := call(residencyArgs(f, "backup", f.source, backup, "", "vault"), true)
	if json.Unmarshal(raw, &receipt) != nil || !receipt.Verified || receipt.Digest != evidence.HashBytes(loadRecoveryBytes(t, backup, recoveryFile)) {
		t.Fatal("invalid standalone backup")
	}
	call(residencyArgs(f, "inspect", backup, wrong, receipt.Digest, "totals"), false)
	noRecoveryTarget(t, wrong)
	inspect := residencyArgs(f, "inspect", backup, clone, receipt.Digest, "vault")
	preview := parseAudit[recoveryPreview](t, call(inspect, true))
	if !evidence.IsHash(preview.Digest) || preview.Tasks != 5 || preview.AuditPage != "pending" || preview.SchedulerStarted {
		t.Fatal("invalid standalone inspection")
	}
	noRecoveryTarget(t, clone)
	restore := residencyArgs(f, "restore", backup, clone, receipt.Digest, "vault")
	call(append(restore, "--expect-preview", receipt.Digest), false)
	noRecoveryTarget(t, clone)
	call(append(restore, "--expect-preview", preview.Digest), true)
	pageDir := filepath.Join(vault, "page")
	call(residencyArgs(f, "audit-page", clone, pageDir, status.BatchID, "vault"), true)
	assertProjectionFile(t, pageDir, "audit-page.json", page)
	remote := filepath.Join(summary, "counts")
	output := call(residencyArgs(f, "support-counts", clone, remote, "", "totals"), true)
	if !bytes.Equal(output, append(auditBytes(t, supportProjection(receipt)), '\n')) {
		t.Fatal("inconsistent standalone counts")
	}
	audit.private(t, output)
	assertProjectionFile(t, remote, "support-counts.json", output)
	t.Logf("standalone rejected 4 cross-region detail requests and a stale preview, completed backup, inspection, restore, audit page and counts %s", output)
}
