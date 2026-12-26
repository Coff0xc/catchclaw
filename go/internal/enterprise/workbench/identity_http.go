package workbench

import (
	"io"
	"net/http"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The only off-origin navigation we accept is the exact, top-level
// authorization response. It cannot establish a session, even with a
// matching code and state. Never interpolate callback data into HTML.
func (s *session) handleCallback(res http.ResponseWriter, req *http.Request, host string) bool {
	if s.access.directory == nil || !s.interactive || req.URL.Path != identity.CallbackPath {
		return false
	}
	dest, mode := req.Header.Get("Sec-Fetch-Dest"), req.Header.Get("Sec-Fetch-Mode")
	if req.Method != http.MethodGet || req.RequestURI != identity.CallbackPath+"?"+req.URL.RawQuery ||
		len(req.Header.Values("Authorization")) != 0 || req.ContentLength != 0 ||
		!singleOptionalHeader(req, "Sec-Fetch-Dest", "document") || !singleOptionalHeader(req, "Sec-Fetch-Mode", "navigate") ||
		(dest == "") != (mode == "") || s.access.directory.Callback(host, req.URL.RawQuery) != nil {
		http.Error(res, "Sign-in was not accepted. Return to the workspace and start again.", http.StatusBadRequest)
		return true
	}
	res.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(res, `<!doctype html><html lang="en"><meta charset="utf-8"><title>CatchClaw</title><script src="/assets/identity-return.js" defer></script><body>Returning to CatchClaw… <span lang="zh-Hans">正在返回工作台…</span></body></html>`)
	return true
}

func singleOptionalHeader(req *http.Request, name, value string) bool {
	v := req.Header.Values(name)
	return len(v) == 0 || len(v) == 1 && v[0] == value
}

func (s *session) identityRoutes(mux *http.ServeMux, host string) {
	if s.access.directory == nil {
		return
	}
	for _, op := range []string{"start", "finish", "logout"} {
		path := "/api/identity/" + op
		mux.HandleFunc("POST "+path, func(res http.ResponseWriter, req *http.Request) {
			// The outer handler already enforces the listener, origin, fetch
			// site and local action header. Reject aliases, queries and bodies
			// that might supply an alternate issuer, redirect or requested role.
			if req.RequestURI != path || op != "logout" && len(req.Header.Values("Authorization")) != 0 {
				http.Error(res, "invalid identity request", http.StatusBadRequest)
				return
			}
			raw, err := io.ReadAll(http.MaxBytesReader(res, req.Body, 128))
			if err != nil || (op == "finish") != (len(raw) > 0) {
				http.Error(res, "unexpected identity input", http.StatusBadRequest)
				return
			}
			if op == "logout" {
				if digest, ok := bearerDigest(req); ok {
					// A revoked user must still be able to discard an existing session.
					s.access.directory.Logout(digest)
				}
				res.WriteHeader(http.StatusNoContent)
				return
			}
			defer s.pinIdentity()
			p, err := s.access.identityPolicy()
			if err == nil && op == "start" {
				if grants, err := s.access.directory.Eligible(p); err == nil && len(grants) > 0 {
					if start, err := s.access.directory.Begin(host); err == nil && s.pinIdentity() {
						writeJSON(res, start)
						return
					}
				}
			}
			if err == nil && op == "finish" {
				if account, err := s.access.directory.Finish(req.Context(), host, string(raw), p); err == nil {
					digest := evidence.HashBytes([]byte(account.Token))
					// A local policy change during the HTTPS exchange must not
					// publish a usable credential, even for the same account name.
					if u, ok := s.access.identityPrincipal(digest, req.Context().Done()); ok && s.access.current(u) && s.pinIdentity() {
						writeJSON(res, account)
						return
					}
					s.access.directory.Logout(digest)
				}
			}
			http.Error(res, "sign-in unavailable, start again", http.StatusForbidden)
		})
	}
}

func bearerDigest(req *http.Request) (string, bool) {
	token, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !ok || len(req.Header.Values("Authorization")) != 1 || len(token) < 26 || len(token) > 256 || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return evidence.HashBytes([]byte(token)), true
}
