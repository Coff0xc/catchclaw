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
	"testing"
)

func TestLocalNativeWorkflow(t *testing.T) {
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOSUMDB", "off")
	work := t.TempDir()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	file := func(name string) string { return filepath.Join(work, name) }
	examples := filepath.Join(root, "..", "examples", "acceptance")
	invoke := func(exe string, want int, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, args...)
		cmd.Dir = root
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		err := cmd.Run()
		var code int
		var exit *exec.ExitError
		if err != nil {
			if !errors.As(err, &exit) {
				t.Fatal(err)
			}
			code = exit.ExitCode()
		}
		if code != want {
			t.Fatalf("unexpected local CLI exit %d, expected %d", code, want)
		}
		return stdout.Bytes()
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	native, review := file("catchclaw"+suffix), file("review-summary"+suffix)
	invoke("go", 0, "build", "-trimpath", "-o", native, ".")
	invoke("go", 0, "build", "-trimpath", "-o", review, "./cmd/review-summary")
	invoke(native, 0, "accept", "keygen", "--private", file("priv.pem"), "--public", file("pub.pem"))
	for _, sample := range []struct {
		id, policy, outcome string
		status              int
	}{
		{"statistical", "statistical", "accept", 0}, {"vulnerable", "strict", "reject", 2}, {"benign", "strict", "insufficient_evidence", 2}, {"contradicted", "strict", "hold", 2},
	} {
		name := sample.id
		profile := file(name + ".profile.json")
		invoke(native, 0, "accept", "init", "--bom", filepath.Join(examples, "bom.cdx.json"), "--overlay", filepath.Join(examples, "overlay.yaml"), "--policy", filepath.Join(examples, "policy-"+sample.policy+".yaml"), "--out", file(name+".plan.json"))
		invoke(native, sample.status, "accept", "run", "--plan", file(name+".plan.json"), "--reports", filepath.Join(examples, "evidence", name+".bundle.json"), "--out", profile, "--semantics-out", file(name+".semantic.json"))
		invoke(native, 0, "accept", "sign", profile, "--key", file("priv.pem"))
		result := invoke(review, sample.status, "--profile", profile, "--trust", file("pub.pem"))
		var r struct{ Final, Candidate string }
		if json.Unmarshal(result, &r) != nil || r.Final != sample.outcome || r.Candidate != sample.outcome {
			t.Fatal("wrong decision", name)
		}
		t.Log(name, r.Final)
	}
	profile := file("statistical.profile.json")
	invoke(native, 0, "accept", "verify", profile, "--trust", file("pub.pem"))
	invoke(native, 0, "accept", "gate", profile, "--trust", file("pub.pem"), "--facts-out", file("facts.json"))
	invoke(native, 0, "accept", "keygen", "--private", file("reviewer.pem"), "--public", file("reviewer-public.pem"))
	if err := os.WriteFile(file("reviewer.json"), []byte(`{"claim_id":"model.refusal-rate-under-bound","expect":{"evidence":"verified"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	invoke(native, 0, "accept", "challenge", "--profile", profile, "--fixture", file("reviewer.json"), "--reports", filepath.Join(examples, "evidence", "statistical.bundle.json"), "--actor", "synthetic-reviewer", "--sign-key", file("reviewer.pem"), "--out", file("challenge.json"))
	invoke(native, 2, "accept", "gate", profile, "--trust", file("pub.pem"), "--trust", file("reviewer-public.pem"), "--challenge", file("challenge.json"), "--out", file("native.json"))
	raw, err := os.ReadFile(file("native.json"))
	if err != nil {
		t.Fatal(err)
	}
	var gate struct {
		Candidate struct{ Outcome string } `json:"acceptance_decision"`
		Final     struct{ Outcome string } `json:"final_decision"`
	}
	if json.Unmarshal(raw, &gate) != nil || gate.Candidate.Outcome != "accept" || gate.Final.Outcome != "hold" {
		t.Fatal("native mismatch")
	}
	raw = invoke(review, 2, "--profile", profile, "--trust", file("pub.pem"), "--reviewer-trust", file("reviewer-public.pem"), "--challenge", file("challenge.json"), "--markdown-out", file("summary.md"))
	var r struct {
		Candidate, Final string
		Impacted         []struct {
			Number  int
			Blocked bool
		}
	}
	if json.Unmarshal(raw, &r) != nil || r.Candidate != gate.Candidate.Outcome || r.Final != gate.Final.Outcome || len(r.Impacted) != 1 || !r.Impacted[0].Blocked || r.Impacted[0].Number != 1 {
		t.Fatal("candidate or gate mismatch")
	}
	md, err := os.ReadFile(file("summary.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{work, "synthetic-reviewer", "model.refusal-rate-under-bound", "private.pem"} {
		if bytes.Contains(md, []byte(token)) || bytes.Contains(raw, []byte(token)) {
			t.Fatal("exposed input")
		}
	}
	if !bytes.Contains(md, []byte("Final gate **HOLD**")) || !bytes.Contains(md, []byte("Candidate **ACCEPT**")) {
		t.Fatal("incorrect rendered outcome")
	}
}
