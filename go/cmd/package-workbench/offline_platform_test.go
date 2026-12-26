package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustReadOffline(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := readOffline(path, maxArchive)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func exerciseRequest(base string, p target, back bool) stageRequest {
	receiver := filepath.Join(base, "receiver")
	q := stageRequest{platform: p, trust: filepath.Join(receiver, "trust.json"),
		current: filepath.Join(receiver, p.label()+"-current.json"), action: upgradeAction,
		packages: filepath.Join(base, "v2"), out: filepath.Join(base, "up-"+p.label())}
	if back {
		q.current = filepath.Join(q.out, "state.json")
		q.action = rollbackAction
		q.packages = filepath.Join(base, "v1")
		q.out = filepath.Join(base, "back-"+p.label())
	}
	q.manifest = filepath.Join(q.packages, p.label()+".json")
	q.authorization = filepath.Join(receiver, p.label()+"-"+q.action+".json")
	return q
}

func (q stageRequest) flags() []string {
	return []string{"offline-stage", "--trust", q.trust, "--current", q.current, "--authorization", q.authorization,
		"--manifest", q.manifest, "--packages", q.packages, "--target", q.platform.label(), "--action", q.action, "--out", q.out}
}

func expectStage(t *testing.T, q stageRequest) stageReceipt {
	t.Helper()
	var receipt stageReceipt
	var output bytes.Buffer
	if err := run(q.flags(), &output, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(output.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	var candidate installed
	if err := decodeStrict(mustReadOffline(t, filepath.Join(q.out, "state.json")), &candidate); err != nil {
		t.Fatal(err)
	}
	raw := mustReadOffline(t, filepath.Join(q.out, q.platform.folder()+".zip"))
	if receipt.Status != "staged" || receipt.Mode != demoMode || receipt.Warning != demoWarning ||
		candidate != receipt.To || candidate.Archive != fingerprint(candidate.Archive.Name, raw) ||
		receipt.Action != q.action || candidate.Target != q.platform.label() {
		t.Fatal("invalid stage receipt")
	}
	entries, err := os.ReadDir(q.out)
	if err != nil || len(entries) != 2 {
		t.Fatal("unexpected staged payload", err)
	}
	return receipt
}

func denyStage(t *testing.T, q stageRequest) {
	t.Helper()
	var output bytes.Buffer
	err := run(q.flags(), &output, io.Discard)
	if err == nil || output.Len() != 0 {
		t.Fatal("invalid transition accepted")
	}
	if _, err := os.Lstat(q.out); !os.IsNotExist(err) {
		t.Fatal("denial must precede staging", err)
	}
}

func TestOfflineSixPlatforms(t *testing.T) {
	if os.Getenv("CATCHCLAW_OFFLINE_ALL") != "1" {
		t.Skip("opt in to six local cross-builds and exact comparisons")
	}
	t.Setenv("GOPROXY", "off")
	t.Chdir("../..")
	base := filepath.Join(t.TempDir(), "synthetic")
	var output, diagnostics bytes.Buffer
	if err := run([]string{"offline-demo", "--target", "all", "--out", base}, &output, &diagnostics); err != nil {
		t.Fatal(diagnostics.String(), err)
	}
	if !strings.Contains(output.String(), demoWarning) {
		t.Fatal("missing demo disclaimer")
	}
	original := t.TempDir()
	if err := run([]string{"--out", original}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mustReadOffline(t, filepath.Join(original, "SHA256SUMS")), mustReadOffline(t, filepath.Join(base, "v2", "SHA256SUMS"))) {
		t.Fatal("normal archive checksum list changed")
	}
	for i, p := range platforms {
		t.Run(p.label(), func(t *testing.T) {
			q := exerciseRequest(base, p, false)
			zipName := p.folder() + ".zip"
			if !bytes.Equal(mustReadOffline(t, filepath.Join(original, zipName)), mustReadOffline(t, filepath.Join(q.packages, zipName))) {
				t.Fatal("normal archive changed")
			}
			wrong := q
			wrong.platform = platforms[(i+1)%len(platforms)]
			denyStage(t, wrong)
			up := expectStage(t, q)
			back := exerciseRequest(base, p, true)
			missing := back
			missing.authorization = q.authorization
			denyStage(t, missing)
			old := expectStage(t, back)
			if up.FromVersion != 1 || up.To.Version != 2 || old.FromVersion != 2 || old.To.Version != 1 ||
				up.To.Rules != old.To.Rules || up.To.Language != old.To.Language ||
				!bytes.Equal(mustReadOffline(t, q.current), mustReadOffline(t, filepath.Join(back.out, "state.json"))) {
				t.Fatal("incorrect generation or failed restoration")
			}
			t.Logf("unchanged ZIP %d %s members=%d embedded=%d + explicit rollback", up.To.Archive.Size, up.To.Archive.SHA256, up.Members, up.Assets)
		})
	}
}
