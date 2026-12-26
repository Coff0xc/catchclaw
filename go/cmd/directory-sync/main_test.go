package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestDirectorySyncCLI(t *testing.T) {
	work := t.TempDir()
	bin := filepath.Join(work, "directory-sync.exe")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-buildvcs=false", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "GOSUMDB=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %.300s", err, out)
	}
	invoke := func(want int, argv ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, argv...)
		cmd.Dir = work
		raw, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want {
			t.Fatalf("exit %v, want %d, %.170s", err, want, raw)
		}
		for _, s := range []string{work, "never-show-this", "local-operator", "sub-01", "https://", "g-ops", "u-01", "broker.example.invalid"} {
			if bytes.Contains(raw, []byte(s)) {
				t.Fatal("sensitive diagnostic")
			}
		}
		return raw
	}
	exerciseSyncCLI(t, work, invoke)
}

func TestDirectorySyncArgumentsAndOutput(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	invoke := func(want int, args ...string) []byte {
		t.Helper()
		var out, diagnostics bytes.Buffer
		if got := run(args, &out, &diagnostics); got != want || want == 0 && diagnostics.Len() != 0 || want != 0 && out.Len() != 0 {
			t.Fatalf("incorrect stream or exit %d, expected %d", got, want)
		}
		if strings.Contains(diagnostics.String(), "never-show-this") {
			t.Fatal("private argument in error")
		}
		return out.Bytes()
	}
	invoke(0, "--help")
	invoke(2)
	invoke(2, "--example", "demo", "--status")
	invoke(2, "--identity", "never-show-this")
	exerciseSyncCLI(t, work, invoke)
}

func exerciseSyncCLI(t *testing.T, work string, invoke func(int, ...string) []byte) {
	t.Helper()
	var example struct {
		Digest string `json:"manifest_digest"`
	}
	if json.Unmarshal(invoke(0, "--example", "demo"), &example) != nil || !evidence.IsHash(example.Digest) {
		t.Fatal("missing example")
	}
	invoke(1, "--example", "demo")
	invoke(1, "--example", "../never-show-this")
	invoke(2, "--never-show-this")
	base := []string{"--identity", "demo/identity.json", "--tenant", "example-enterprise", "--region", "eu-demo", "--environment", "prod-sim"}
	cmd := func(want int, extra ...string) identity.SyncResult {
		t.Helper()
		raw := invoke(want, append(base, extra...)...)
		var result identity.SyncResult
		if want == 0 && json.Unmarshal(raw, &result) != nil {
			t.Fatal("invalid status")
		}
		return result
	}
	start := cmd(0, "--status")
	if start.State != "full_snapshot" || start.Generation != 1 || start.Publication != nil {
		t.Fatal("base")
	}
	batch := []string{"--manifest", "demo/manifest.json", "--pages", "demo/pages", "--expected-manifest", example.Digest}
	preview := cmd(0, batch...)
	if preview.State != "preview" || preview.Publication == nil || len(preview.Publication.Changes) != 2 || !evidence.IsHash(preview.ChangeDigest) {
		t.Fatal("preview")
	}
	cmd(2, append(batch, "--publish")...)
	cmd(2, append(batch, "--expected-manifest", example.Digest)...)
	cmd(1, append(batch, "--publish", "--expected-changes", "sha256:"+strings.Repeat("0", 64))...)
	if cmd(0, "--status").DirectoryDigest != start.DirectoryDigest {
		t.Fatal("preview changed the cursor")
	}
	files, err := os.ReadDir(filepath.Join(work, "demo"))
	if err != nil || len(files) != 4 {
		t.Fatal("dry run wrote local state")
	}
	publish := append(batch, "--publish", "--expected-changes", preview.ChangeDigest)
	first := cmd(0, publish...)
	second := cmd(0, publish...)
	current := cmd(0, "--status")
	var window identity.ChangeWindow
	if json.Unmarshal(invoke(0, append(base, "--since", start.DirectoryDigest)...), &window) != nil ||
		len(window.Records) != 1 || window.Records[0].ChangeDigest != preview.ChangeDigest || window.DirectoryDigest != current.DirectoryDigest {
		t.Fatal("could not resume from the previous publication")
	}
	cmd(2, "--status", "--since", start.DirectoryDigest)
	cmd(1, "--since", "never-show-this")
	if first.State != "published" || second.State != "already_published" || current.State != "published" {
		t.Fatal("cursor state")
	}
	for _, r := range []identity.SyncResult{first, second, current} {
		if r.DirectoryDigest != preview.DirectoryDigest || r.Generation != 2 || r.ChangeDigest != preview.ChangeDigest ||
			r.Publication == nil || len(r.Publication.Changes) != 2 || r.Publication.BaseDigest != start.DirectoryDigest {
			t.Fatal("duplicate delivery or receipt changed")
		}
	}
}
