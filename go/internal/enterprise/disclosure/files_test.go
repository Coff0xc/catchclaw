package disclosure

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestReviewCopyCleansInterruptedAndFailedOutputs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		failAt int
		why    string
	}{
		{"summary", 1, "output_unavailable"},
		{"corrupt", 1, "output_unavailable"},
		{"original", 2, "output_unavailable"},
		{"cancellation", 1, "interrupted"},
		{"unrelated-entry", 1, "cleanup_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			x := sample(t, Summary, false)
			out := x.req.Out
			const blocked = "CREDENTIAL-PLACEHOLDER"
			content := files{"profile.json": []byte(blocked), "evidence.json": []byte(blocked), "manifest.json": []byte("end")}
			if tc.name == "summary" {
				content = files{"summary.json": []byte("redacted")}
			}
			count := 0
			writePartial := func(w io.Writer, b []byte) error {
				count++
				if count != tc.failAt {
					return writeMember(w, b)
				}
				if tc.name == "corrupt" {
					return writeMember(w, []byte("invalid"))
				}
				if tc.name == "cancellation" {
					cancel()
					return writeMember(w, b)
				}
				if tc.name == "unrelated-entry" {
					write(t, filepath.Join(out, "retain-me"), []byte("unrelated"))
				}
				_, err := w.Write(b[:1])
				must(t, err)
				return io.ErrShortWrite
			}
			got := publish(ctx, out, content, writePartial)
			if got != tc.why || count != tc.failAt {
				t.Fatal("write error was lost", got, count)
			}
			if tc.name == "unrelated-entry" {
				members, err := os.ReadDir(out)
				must(t, err)
				if len(members) != 1 || members[0].Name() != "retain-me" {
					t.Fatal("removed unrelated data or left private material")
				}
			} else {
				noOutput(t, x.req)
			}
		})
	}
}

func TestReviewCopyKeepsExistingContentAndRejectsLinkedFiles(t *testing.T) {
	x := sample(t, Summary, false)
	x.approve(t)
	must(t, os.Mkdir(x.req.Out, 0700))
	old := filepath.Join(x.req.Out, "summary.json")
	write(t, old, []byte("untouched"))
	rejection(t, Create(t.Context(), x.req), "output_unavailable")
	if string(read(t, old)) != "untouched" {
		t.Fatal("overwrote prior delivery")
	}
	q := x.req
	q.Out = filepath.Join(q.Dir, "nested")
	rejection(t, Create(t.Context(), q), "output_unavailable")
	q.Out = filepath.Join(q.Operator, "nested")
	rejection(t, Create(t.Context(), q), "output_unavailable")

	x = sample(t, Original, false)
	x.approve(t)
	alias := filepath.Join(filepath.Dir(x.req.Dir), "alias")
	if err := os.Symlink(filepath.Dir(x.req.Out), alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	q = x.req
	q.Out = filepath.Join(alias, "copy")
	rejection(t, Create(t.Context(), q), "output_unavailable")
	linked := filepath.Join(filepath.Dir(x.req.Dir), "recipient-link.json")
	must(t, os.Symlink(x.req.Recipient, linked))
	q = x.req
	q.Recipient = linked
	rejection(t, Create(t.Context(), q), "wrong_recipient")
	noOutput(t, x.req)
}

func TestReviewCopyRefusesSelfAuthorizationAndExtraInput(t *testing.T) {
	x := sample(t, Summary, false)
	x.approve(t)
	q := x.req
	q.Grant = filepath.Join(q.Dir, "grant.json")
	write(t, q.Grant, marshal(t, x.grant))
	rejection(t, Create(t.Context(), q), "invalid_grant")
	rejection(t, Create(t.Context(), x.req), "source_unverified")
	noOutput(t, x.req)
	x = sample(t, Summary, false)
	x.approve(t)
	for _, raw := range [][]byte{
		[]byte(`{"schema":"x","schema":"y"}`),
		append(marshal(t, x.grant), []byte(`{"unexpected":"CREDENTIAL-PLACEHOLDER"}`)...),
		make([]byte, controlLimit+1),
	} {
		write(t, x.req.Grant, raw)
		rejection(t, Create(t.Context(), x.req), "invalid_grant")
		noOutput(t, x.req)
	}
}
