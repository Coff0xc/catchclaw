package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Only this opt-in local test executes anything. Build directly from two
// receiver-controlled source trees, never from an archive or external path.
type localBuild struct {
	pin    installed
	binary string
}

func buildForCheck(t *testing.T, p target, s demoSigners, src, dir string, v uint64) localBuild {
	t.Helper()
	t.Chdir(src)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	r, err := p.localRelease(dir, v, s.publisher.KeyID, false)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := s.sealBuilds(dir, []release{r})
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(t.TempDir(), p.executable())
	if _, err := p.goTool("build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", binary, "./cmd/"+program); err != nil {
		t.Fatal(err)
	}
	t.Logf("generation=%d %s ZIP=%d %s binary=%s rules=%s language=%s assets=%d members=%d", v, p.label(), r.Archive.Size, r.Archive.SHA256, r.Binary.SHA256, r.Rules, r.Language, len(r.Assets), len(r.Members))
	return localBuild{pins[0], binary}
}

func (b localBuild) check(t *testing.T, fixture string, state installed) []byte {
	t.Helper()
	if state != b.pin || fingerprint(filepath.Base(b.binary), mustReadOffline(t, b.binary)) != state.Binary {
		t.Fatal("independently built local binary differs from the authorized state")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, b.binary, "--reports", fixture, "--check")
	cmd.Dir = t.TempDir()
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("independent --check failed: %v %s", err, raw)
	}
	var workspace struct {
		Mode  string            `json:"mode"`
		Cases []json.RawMessage `json:"cases"`
	}
	if err := json.Unmarshal(raw, &workspace); err != nil || workspace.Mode != demoMode || len(workspace.Cases) == 0 {
		t.Fatal("expected a nonempty synthetic workspace", err)
	}
	t.Logf("verified generation=%d --check cases=%d bytes=%d %s", state.Version, len(workspace.Cases), len(raw), evidence.HashBytes(raw))
	return raw
}

func copyReports(t *testing.T, source string) string {
	t.Helper()
	dst := t.TempDir()
	original := filepath.Join(source, "internal", "enterprise", "workbench", "sample")
	files, err := os.ReadDir(original)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, f := range files {
		if filepath.Ext(f.Name()) != ".json" {
			continue
		}
		raw := mustReadOffline(t, filepath.Join(original, f.Name()))
		if err := privateWrite(root, f.Name(), raw); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func directorySnapshot(t *testing.T, paths ...string) string {
	t.Helper()
	var files []content
	for _, dir := range paths {
		list, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range list {
			path := filepath.Join(dir, f.Name())
			files = append(files, fingerprint(path, mustReadOffline(t, path)))
		}
	}
	digest, err := evidence.HashValue(files)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

// These are exact inventories for the #203 fixture. Git archives of the
// same commit have different JS and CSS bytes with core.autocrlf enabled.
// Only the local historic test has this allowlist. Never normalize signed
// release bytes or treat the two content fingerprints as interchangeable.
const (
	priorLanguageLF   = "sha256:a54bd842762160bd72068f1c8db5202ea3d891ac29277d648839df6ee4e5f0b2"
	priorLanguageCRLF = "sha256:c471bb5443465fb45e32d44bc65da956f64a3e7815d7cd7a6f86c904f9776ca4"
	priorWindowsRules = "sha256:279600116438edf9557533122a2f056ad869d9ad76a7c2f8e844f07f3f5d24a3"
	priorLinuxRules   = "sha256:0b4458f2c4a4cc598f620a9d03b7cd9e1fc19abfb6664cb62a6651fdf0cd4e65"
)

func previous203(target, rules, language string) bool {
	if language != priorLanguageLF && language != priorLanguageCRLF {
		return false
	}
	// The Go source closure is platform-specific. Pin each measured
	// native target separately and require the exact UI on every host.
	switch target {
	case "windows-amd64":
		return rules == priorWindowsRules
	case "linux-amd64":
		return rules == priorLinuxRules
	default:
		return evidence.IsHash(rules)
	}
}

func TestPrevious203ContentIdentities(t *testing.T) {
	for _, lang := range []string{priorLanguageLF, priorLanguageCRLF} {
		if !previous203("windows-amd64", priorWindowsRules, lang) || !previous203("linux-amd64", priorLinuxRules, lang) ||
			previous203("windows-amd64", priorLinuxRules, lang) || previous203("linux-amd64", priorWindowsRules, lang) ||
			previous203("linux-amd64", priorLinuxRules, evidence.HashBytes([]byte(lang))) {
			t.Fatal("unexpected historic source acceptance")
		}
	}
}

func TestOfflinePrevious203(t *testing.T) {
	if os.Getenv("CATCHCLAW_OFFLINE_PREVIOUS_203") != "1" {
		t.Skip("requires a locally provisioned, trusted #203 source checkout and a native Go toolchain")
	}
	t.Setenv("GOPROXY", "off")
	current, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	previous := filepath.Join(current, "..", "dist", "platform-100", "recovery-from-203", "go")
	p := target{runtime.GOOS, runtime.GOARCH}
	s, err := newDemoSigners()
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	receiver := filepath.Join(base, "receiver")
	v1, v2 := filepath.Join(base, "v1"), filepath.Join(base, "v2")
	fixture := copyReports(t, current)
	old := buildForCheck(t, p, s, previous, v1, 1)
	if !previous203(p.label(), old.pin.Rules, old.pin.Language) {
		t.Fatal("expected the byte-preserved #203 source fixture")
	}
	original := old.check(t, fixture, old.pin)
	next := buildForCheck(t, p, s, current, v2, 2)
	if err := s.writeReceiver(receiver, []installed{old.pin}, []installed{next.pin}, time.Now()); err != nil {
		t.Fatal(err)
	}
	inputs := []string{receiver, fixture, v1, v2}
	before := directorySnapshot(t, inputs...)
	q := exerciseRequest(base, p, false)
	checkOfflineRejections(t, q, s)
	changed := q
	changed.packages = v1
	denyStage(t, changed)
	if !bytes.Equal(original, old.check(t, fixture, old.pin)) {
		t.Fatal("previous version changed after rejected upgrade")
	}
	up := expectStage(t, q)
	if _, err := q.stage(time.Now); err == nil {
		t.Fatal("earlier stage overwritten")
	}
	if !bytes.Equal(original, next.check(t, fixture, up.To)) {
		t.Fatal("new generation differs from previous workspace")
	}
	back := exerciseRequest(base, p, true)
	wrong := back
	wrong.authorization = q.authorization
	denyStage(t, wrong)
	if !bytes.Equal(original, next.check(t, fixture, up.To)) {
		t.Fatal("rejected rollback changed the new generation")
	}
	down := expectStage(t, back)
	if !bytes.Equal(original, old.check(t, fixture, down.To)) {
		t.Fatal("authorized rollback differs from previous workspace")
	}
	if before != directorySnapshot(t, inputs...) {
		t.Fatal("staging mutated the original inputs")
	}
}

// Exercise the receiver with actual signed workbench documents, a real ZIP,
// and genuine but inconsistent publisher metadata. Every rejection is
// tested before attempting the authorized transition on unchanged inputs.
func checkOfflineRejections(t *testing.T, q stageRequest, s demoSigners) {
	t.Helper()
	a, err := loadAuthorities(mustReadOffline(t, q.trust))
	if err != nil {
		t.Fatal(err)
	}
	g, err := authenticate[permit](mustReadOffline(t, q.authorization), a.receiver)
	if err != nil {
		t.Fatal(err)
	}
	r, err := authenticate[release](mustReadOffline(t, q.manifest), a.publisher)
	if err != nil {
		t.Fatal(err)
	}
	altered := func(body any) string {
		path := filepath.Join(t.TempDir(), "changed.json")
		if err := os.WriteFile(path, mustOfflineJSON(t, body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	bad := q
	current := g.Body.From
	current.Version++
	bad.current = altered(current)
	denyStage(t, bad)
	bad = q
	modified := g
	modified.Body.ExpiresAt = modified.Body.ExpiresAt.Add(time.Hour)
	bad.authorization = altered(modified)
	denyStage(t, bad)
	bad = q
	wrong := r
	wrong.Body.Version++
	bad.manifest = altered(wrong)
	denyStage(t, bad)
	bad = q
	bad.authorization = ""
	denyStage(t, bad)

	for i, mutate := range []func(*release){
		func(r *release) { r.Version++ },
		func(r *release) { r.Archive.Size++ },
		func(r *release) { r.Archive.SHA256 = g.Body.From.Archive.SHA256 },
		func(r *release) { r.Binary.SHA256 = g.Body.From.Archive.SHA256 },
		func(r *release) { r.Members = r.Members[1:] },
		func(r *release) { r.Checksums = r.Binary.SHA256 },
		func(r *release) { r.Toolchain = "go1.0" },
		func(r *release) { r.Rules = r.Language },
		func(r *release) { r.Language = r.Rules },
		func(r *release) { r.Assets = r.Assets[1:] },
		func(r *release) { r.EngineSources = r.Binary.SHA256 },
	} {
		body := r.Body
		mutate(&body)
		candidate, err := signOffline(body, s.publisher)
		if err != nil {
			t.Fatal(err)
		}
		bad = q
		bad.manifest = altered(candidate)
		denyStage(t, bad)
		// A new generation over the same bytes is blocked by the original
		// grant. All other mutations also violate the package contents.
		if i == 0 {
			continue
		}
		next, err := pin(candidate)
		if err != nil {
			t.Fatal(err)
		}
		consent, err := s.authorize(g.Body.From, next, upgradeAction, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		bad.authorization = altered(consent)
		denyStage(t, bad)
	}
	for _, step := range []int{1, 2, 3} {
		n := 0
		clock := func() time.Time {
			n++
			if n >= step {
				return g.Body.ExpiresAt
			}
			return g.Body.NotBefore
		}
		expiring := q
		expiring.out = filepath.Join(t.TempDir(), "candidate")
		if _, err := expiring.stage(clock); err == nil || n != step {
			t.Fatal("authorization did not expire at requested step", step)
		}
		if _, err := os.Stat(filepath.Join(expiring.out, "state.json")); !os.IsNotExist(err) {
			t.Fatal("expired staging committed state")
		}
		if _, err := os.Stat(filepath.Join(expiring.out, q.platform.folder()+".zip")); !os.IsNotExist(err) {
			t.Fatal("expired stage left a candidate ZIP")
		}
	}
}
