package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditReceiptOfflineAndRegisteredHTTP(t *testing.T) {
	policy, tokens := makePolicy(t)
	session, err := newSession(t.TempDir(), policy)
	if err != nil {
		t.Fatal(err)
	}
	defer session.close()
	h := session.handler(localHost)
	const path = "/api/audit/export"
	if v := protectedRequest(h, tokens["operator"], "POST", "/api/sample", ""); v.Code != 200 {
		t.Fatal(v.Code)
	}
	for _, role := range []string{"viewer", "operator", "reviewer"} {
		if v := protectedRequest(h, tokens[role], "GET", path, ""); v.Code != 403 {
			t.Fatal(role, v.Code)
		}
	}
	state := func() auditStatus {
		t.Helper()
		v := protectedRequest(h, tokens["admin"], "GET", path, "")
		var result auditStatus
		if v.Code != 200 || json.Unmarshal(v.Body.Bytes(), &result) != nil {
			t.Fatal(v.Body)
		}
		return result
	}
	post := func(name string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		v := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "http://"+localHost+path+"/"+name, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tokens["admin"])
		r.Header.Set("Origin", "http://"+localHost)
		r.Header.Set("X-CatchClaw-Session", "synthetic")
		r.Header.Set("X-CatchClaw-Revision", state().Revision)
		h.ServeHTTP(v, r)
		return v
	}
	first := state()
	v := post("page", nil)
	if first.State != "ready" || v.Code != 200 || v.Header().Get("Cache-Control") != "no-store" || state().State != "pending" {
		t.Fatal(v.Code)
	}
	f := filepath.Join(t.TempDir(), "local.json")
	if err = os.WriteFile(f, v.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = Run([]string{"--audit-receipt", f}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	ack := post("verify", v.Body.Bytes())
	if ack.Code != 200 || !bytes.Equal(bytes.TrimSpace(out.Bytes()), bytes.TrimSpace(ack.Body.Bytes())) || state().Through != 0 {
		t.Fatal("offline verification mismatch")
	}
	if post("failed", nil).Code != 200 || post("receipt", ack.Body.Bytes()).Code != 409 || state().Through != 0 {
		t.Fatal("accepted failed delivery")
	}
	retry := post("page", nil)
	if !bytes.Equal(v.Body.Bytes(), retry.Body.Bytes()) || post("receipt", out.Bytes()).Code != 200 || state().Through != 1 || state().HasMore {
		t.Fatal("retry or acknowledgement changed the batch")
	}
	bad := filepath.Join(t.TempDir(), "invalid.json")
	if err = os.WriteFile(bad, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, a := range [][]string{{"--audit-receipt"}, {"--audit-receipt", bad}, {"--audit-receipt", filepath.Dir(f)}, {"--audit-receipt", f, "--open"}, {"--audit-receipt", f, "--port", "8888"}} {
		out.Reset()
		if Run(a, &out, io.Discard) == nil || out.Len() != 0 {
			t.Fatal("accepted unsafe arguments")
		}
	}
}
