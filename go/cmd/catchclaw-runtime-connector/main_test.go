package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
)

var files = []string{"policy.json", "registration.json", "traces.otlp.json"}

func args(dst string) []string {
	return []string{"--policy", files[0], "--registration", files[1], "--input", files[2], "--output", dst}
}
func syntheticTime() time.Time { return time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC) }

func workspace(t *testing.T) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	for _, name := range files {
		b, err := os.ReadFile(filepath.Join("..", "..", "internal", "enterprise", "runtimeconnector", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if err = r.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func projected(t *testing.T, root *os.Root, dst string) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := run(root, args(dst), &out, syntheticTime); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != "{\"calls\":2,\"duplicates\":1,\"skipped\":1,\"sampling\":\"unknown\"}" {
		t.Fatal("expected only local counters")
	}
	raw, err := root.ReadFile(dst)
	if err != nil || bytes.Contains(raw, []byte("PRIVATE-FIXTURE")) {
		t.Fatal("missing or unsanitized projection")
	}
	return raw
}

func TestLocalFiles(t *testing.T) {
	root := workspace(t)
	if err := root.Mkdir("local", 0o700); err != nil {
		t.Fatal(err)
	}
	first := projected(t, root, "local/result.json")
	again := projected(t, root, "again.json")
	if !bytes.Equal(first, again) {
		t.Fatal("not replayable")
	}
	if err := run(root, args("again.json"), io.Discard, syntheticTime); !errors.Is(err, errOutput) {
		t.Fatal("replaced prior output")
	}
	for _, name := range files {
		before, err := root.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := run(root, args(name), io.Discard, syntheticTime); !errors.Is(err, errOutput) {
			t.Fatal("permitted input overwrite")
		}
		after, err := root.ReadFile(name)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("modified an input")
		}
	}
	var help bytes.Buffer
	if err := run(root, []string{"--help"}, &help, syntheticTime); err != nil || !strings.Contains(help.String(), "--registration") {
		t.Fatal("help unavailable")
	}
}

func TestLocalFailures(t *testing.T) {
	for name, command := range map[string][]string{
		"no flags":            {},
		"unknown secret flag": {"--PRIVATE-FIXTURE"},
		"unavailable input":   {"--policy", files[0], "--registration", files[1], "--input", "PRIVATE-FIXTURE", "--output", "new"},
		"unexpected argument": append(args("new"), "PRIVATE-FIXTURE"),
		"ambiguous flag":      {"--policy=" + files[0], "--registration=" + files[1], "--input=PRIVATE-FIXTURE", "--input=" + files[2], "--output=new"},
		"parent":              args("../PRIVATE-FIXTURE"),
		"remote path":         args("//PRIVATE-FIXTURE/path"),
		"scheme":              args("https://PRIVATE-FIXTURE/path"),
		"absent directory":    args("PRIVATE-FIXTURE/new"),
	} {
		t.Run(name, func(t *testing.T) {
			root := workspace(t)
			var out bytes.Buffer
			err := run(root, command, &out, syntheticTime)
			if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "PRIVATE-FIXTURE") {
				t.Fatal("ambiguous input accepted or echoed")
			}
			assertNoOutput(t, root)
		})
	}
}

func assertNoOutput(t *testing.T, root *os.Root) {
	t.Helper()
	entries, err := os.ReadDir(root.Name())
	if err != nil || len(entries) != len(files) {
		t.Fatal("retained output or temporary file")
	}
}

func TestRefuseInputsBeforeWriting(t *testing.T) {
	root := workspace(t)
	if err := root.WriteFile(files[2], bytes.Repeat([]byte{1}, runtimeconnector.MaxDocumentBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(root, args("new"), io.Discard, syntheticTime); !errors.Is(err, errInput) {
		t.Fatal("oversized export accepted")
	}
	if err := root.WriteFile(files[1], []byte("{\"PRIVATE-FIXTURE\":true}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(root, args("new"), io.Discard, syntheticTime); err == nil || err.Error() != "invalid_registration" {
		t.Fatal("trace was read before authorization")
	}
	assertNoOutput(t, root)
	root = workspace(t)
	clock := syntheticTime
	if err := run(root, args("new"), io.Discard, func() time.Time {
		now := clock()
		clock = func() time.Time { return time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC) }
		return now
	}); err == nil || err.Error() != "registration_inactive" {
		t.Fatal("expiration after open ignored")
	}
	assertNoOutput(t, root)
}
