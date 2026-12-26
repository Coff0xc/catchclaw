package main

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
)

func message(t *testing.T, id any, method string, params fields) []byte {
	t.Helper()
	m := fields{"jsonrpc": "2.0", "method": method}
	if id != nil {
		m["id"] = id
	}
	if params != nil {
		m["params"] = params
	}
	return encoded(t, m)
}

func hello(version string) fields {
	return fields{"protocolVersion": version, "clientInfo": fields{"name": sensitive, "version": "1"}, "capabilities": fields{}}
}

func parameters(version string) fields {
	params := fields{}
	if version == modern {
		params["_meta"] = fields{protocolKey: modern, capabilitiesKey: fields{}, clientKey: fields{"name": sensitive, "version": "1"}}
	}
	return params
}

func resourceParams(version string) fields {
	p := parameters(version)
	p["uri"] = resourceURI
	return p
}

func startup(r profilereview.Request, version string) []string {
	return []string{"--protocol", version, "--dir", r.Dir, "--policy", r.Policy, "--trust", r.Trust, "--plan", r.Plan}
}

func TestReadOnlyLaunch(t *testing.T) {
	r := fixture(t)
	base := startup(r, modern)
	for _, bad := range [][]string{
		startup(r, "2026-01-01"), slices.Concat(base, []string{"--out", sensitive}),
		slices.Concat(base[:8], []string{"--dir", sensitive}), slices.Concat(base[:8], []string{"--plan", "https://" + sensitive}),
		slices.Concat(base[:8], []string{"--plan", "//remote/" + sensitive}), slices.Concat(base[:8], []string{"--tools", sensitive}),
	} {
		var out, diag bytes.Buffer
		if run(bad, strings.NewReader(""), &out, &diag) != 1 || out.Len() != 0 || strings.Contains(diag.String(), sensitive) {
			t.Fatal("invalid startup accepted")
		}
	}
	if run([]string{"--help"}, strings.NewReader(""), io.Discard, io.Discard) != 0 {
		t.Fatal("help failed")
	}
}

func TestProtocolRejectsAmbiguity(t *testing.T) {
	for _, raw := range []string{
		"[]", "null", "{", `{"jsonrpc":"2.0","id":null,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":1,"id":2,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"a","\u0075ri":"b"}}`,
		`{"jsonrpc":"2.0","id":"account@example.invalid","method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":1.5,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":9007199254740992,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":1,"method":"resources/list","Params":{}}`,
		string([]byte{0xff}),
	} {
		if _, bad := parse([]byte(raw)); bad.Error == nil || bad.ID != nil {
			t.Fatal("ambiguous frame accepted")
		}
	}
}

func TestModernRequestNeverBorrowsPriorContext(t *testing.T) {
	p := protocol{version: modern}
	for _, tt := range []struct {
		method string
		params fields
		code   int
	}{
		{"resources/read", resourceParams(modern), 0},
		{"resources/read", resourceParams(legacy), -32602},
		{"resources/read", fields{"uri": resourceURI, "_meta": fields{protocolKey: modern}}, -32602},
		{"resources/list", fields{"_meta": fields{protocolKey: legacy, capabilitiesKey: fields{}}}, -32022},
		{"server/discover", fields{"_meta": fields{protocolKey: sensitive, capabilitiesKey: fields{}}}, -32602},
		{"server/discover", fields{"_meta": fields{protocolKey: modern, capabilitiesKey: "x"}}, -32602},
		{"initialize", hello(legacy), -32602},
		{"tools/call", parameters(modern), -32601},
	} {
		r, _ := parse(message(t, 1, tt.method, tt.params))
		reply := p.route(r)
		var code int
		if reply.Error != nil {
			code = reply.Error.Code
		}
		if code != tt.code || bytes.Contains(encoded(t, reply), []byte(sensitive)) {
			t.Fatalf("%s code %d", tt.method, code)
		}
	}
}

func TestCancellationDropsLateResult(t *testing.T) {
	p := protocol{version: modern}
	var out bytes.Buffer
	s := stream{out: &out, jobs: make(chan *operation, queueDepth), active: map[any]*operation{}}
	started := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		s.process(modern, func(ctx context.Context) (summary, bool) {
			close(started)
			<-ctx.Done()
			return summary{State: sensitive}, true
		})
	}()
	s.handle(&p, message(t, "read", "resources/read", resourceParams(modern)))
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("read did not begin")
	}
	s.handle(&p, message(t, nil, cancellation, fields{"requestId": "read"}))
	close(s.jobs)
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("read not canceled")
	}
	if out.Len() != 0 {
		t.Fatal("sent a late response")
	}
}

func TestTruncatedFramesAreTerminal(t *testing.T) {
	for _, line := range []string{"{", strings.Repeat("x", maxFrame+1) + "\n", strings.Repeat("x", maxFrame*2) + "\n{}\n"} {
		var out bytes.Buffer
		if serve(strings.NewReader(line), &out, modern, func(context.Context) (summary, bool) { panic("unexpected read") }) ||
			bytes.Count(out.Bytes(), []byte("\n")) != 1 || !bytes.Contains(out.Bytes(), []byte("-32600")) {
			t.Fatal("invalid frame not contained")
		}
	}
}
