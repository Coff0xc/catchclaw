package workbench

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Run the real login page in an isolated Chrome profile on demand. Browser
// authorization uses an intercepted redirect from the local fake issuer.
// Server-side code exchange and key reads use the normal TLS test transport.
// There is no test override in the application binary or browser trust store.
func TestWorkbenchIdentityBrowser(t *testing.T) {
	if os.Getenv("CATCHCLAW_IDENTITY_BROWSER") != "1" {
		t.Skip("requires Node 24 and Chrome")
	}
	f := newIdentityFixture(t)
	server := httptest.NewUnstartedServer(nil)
	host := server.Listener.Addr().String()
	proof := rand.Text()
	f.provider.mu.Lock()
	f.provider.host = host
	f.provider.mu.Unlock()
	app := f.s.handler(host)
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/authorize" && r.Method == "GET" && r.Host == host && r.Header.Get("X-Local-Test") == proof {
			f.provider.ServeHTTP(w, r)
			return
		}
		app.ServeHTTP(w, r)
	})
	server.Start()
	defer server.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../../../scripts/workbench-smoke.mjs", "--bin", exe, "--identity-test")
	cmd.Env = append(os.Environ(), "CATCHCLAW_TEST_APP="+server.URL, "CATCHCLAW_TEST_ISSUER="+f.cfg.Issuer, "CATCHCLAW_TEST_PROOF="+proof)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("local identity browser: %v\n%s", err, out)
	} else {
		t.Log(string(out))
	}
	f.provider.mu.Lock()
	defer f.provider.mu.Unlock()
	if f.provider.exchanges != 1 {
		t.Fatalf("unexpected token exchange count %d", f.provider.exchanges)
	}
}
