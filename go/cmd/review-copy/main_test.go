package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/disclosure"
)

const examples = "../../internal/enterprise/disclosure/testdata/"
const source = "../../internal/enterprise/profilereview/testdata/legacy/"

func realPath(t *testing.T, name string) string {
	t.Helper()
	path, err := filepath.EvalSymlinks(name)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func invoke(t *testing.T, exit int, args ...string) response {
	t.Helper()
	var out bytes.Buffer
	code := run(args, &out, time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC))
	if code != exit || out.Len() > 1024 {
		t.Fatalf("unexpected exit %d or output length %d", code, out.Len())
	}
	for _, v := range []string{"CREDENTIAL-PLACEHOLDER", "synthetic-company", "independent-reviewer", "Example AI Service",
		"region-west", "region-east", "ed25519:", "BEGIN PUBLIC KEY", "model.refusal-rate-under-bound", "operator/", "testdata/"} {
		if bytes.Contains(out.Bytes(), []byte(v)) {
			t.Fatal("command disclosed an input value")
		}
	}
	var result response
	if json.Unmarshal(out.Bytes(), &result) != nil || result.Display == "" || result.Result.ExitCode() != exit {
		t.Fatal("missing or inconsistent closed response")
	}
	return result
}

func TestReviewCopyCommandSeparatesDisplayAndDelivery(t *testing.T) {
	archive := realPath(t, source+"archive")
	operator := realPath(t, source+"operator")
	origin := realPath(t, examples+"origin.json")
	for _, level := range []string{"summary", "original"} {
		t.Run(level, func(t *testing.T) {
			scope := realPath(t, examples+"scope-"+level+".json")
			recipient := realPath(t, examples+"recipient-"+level+".json")
			grant := realPath(t, examples+"grant-"+level+".json")
			var before []byte
			var first disclosure.Result
			shown := map[string]bool{}
			for _, lang := range []string{"en", "zh", "pseudo"} {
				proposal := invoke(t, 0, "prepare", "--archive", archive, "--operator", operator, "--origin", origin,
					"--scope", scope, "--recipient", recipient, "--lang", lang)
				parent := realPath(t, t.TempDir())
				out := filepath.Join(parent, "delivery")
				created := invoke(t, 0, "create", "--archive", archive, "--operator", operator, "--origin", origin,
					"--grant", grant, "--recipient", recipient, "--out", out, "--lang", lang)
				if proposal.Result.State != "prepared" || created.Result.State != "created" || created.Result.Digest != proposal.Result.Digest {
					t.Fatal("scope did not bind the copy")
				}
				args := []string{"check", "--dir", out, "--grant", grant, "--recipient", recipient, "--lang", lang}
				file, expected, exit := "summary.json", "delivery_only", 2
				if level == "original" {
					file, expected, exit = "profile.json", "reproduced", 0
					args = append(args, "--operator", operator, "--origin", origin)
				}
				checked := invoke(t, exit, args...)
				if checked.Result.State != expected || checked.Result.Digest != created.Result.Digest || shown[checked.Display] {
					t.Fatal("unexpected recipient verification state or language")
				}
				shown[checked.Display] = true
				current, err := os.ReadFile(filepath.Join(out, file))
				if err != nil {
					t.Fatal(err)
				}
				if before == nil {
					before = current
					first = checked.Result
				} else if !bytes.Equal(before, current) || first != checked.Result {
					t.Fatal("translation changed the delivered bytes or verification state")
				}
			}
		})
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestReviewCopyCommandRejectsOverridesAndBoundsErrors(t *testing.T) {
	root := realPath(t, t.TempDir())
	args := []string{"create", "--archive", realPath(t, source+"archive"), "--operator", realPath(t, source+"operator"),
		"--origin", realPath(t, examples+"origin.json"), "--grant", realPath(t, examples+"grant-summary.json"),
		"--recipient", realPath(t, examples+"recipient-original.json"), "--out", filepath.Join(root, "CREDENTIAL-PLACEHOLDER")}
	r := invoke(t, 1, args...)
	if r.Result.Reason != "wrong_recipient" {
		t.Fatal("unexpected target was accepted")
	}
	for _, flag := range []string{"--region", "--level", "--lang", "--recipient", "--grant", "--scope", "--out", "--now"} {
		invoke(t, 1, append(args, flag, "CREDENTIAL-PLACEHOLDER")...)
	}
	members, err := os.ReadDir(root)
	if err != nil || len(members) != 0 {
		t.Fatal("rejected command created files")
	}
	var buf bytes.Buffer
	if run([]string{"--help"}, &buf, time.Time{}) != 0 || !bytes.Contains(buf.Bytes(), []byte("prepare")) {
		t.Fatal("missing usage")
	}
	if run([]string{"--help"}, shortWriter{}, time.Time{}) != 1 || run(nil, shortWriter{}, time.Time{}) != 1 {
		t.Fatal("ignored response write failure")
	}
}
