package runtimeapi

import (
	"net"
	"net/http"
	"strings"
)

// Browser requests carry an Origin or Fetch Metadata header. Apply an
// additional same-origin boundary to the local workbench.
func browserRequest(req *http.Request) bool {
	return len(req.Header.Values("Origin")) != 0 || len(req.Header.Values("Sec-Fetch-Site")) != 0
}

func sameLocalBrowser(req *http.Request) bool {
	host, _, err := net.SplitHostPort(req.Host)
	if err != nil {
		host = strings.Trim(req.Host, "[]")
	}
	if !net.ParseIP(host).IsLoopback() {
		return false
	}
	origins := req.Header.Values("Origin")
	sites := req.Header.Values("Sec-Fetch-Site")
	if len(sites) > 1 || len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none" {
		return false
	}
	scheme := "http://"
	if req.TLS != nil {
		scheme = "https://"
	}
	return len(origins) == 0 || len(origins) == 1 && origins[0] == scheme+req.Host
}

func (c Config) browserWorkspaceEnabled() bool {
	return c.Feed.Policy.DataClass == "synthetic" || c.EnableFieldWorkspace
}

func (s *Service) browserWorkspace(w http.ResponseWriter, req *http.Request) bool {
	if !sameLocalBrowser(req) {
		errorJSON(w, http.StatusForbidden, "browser_origin_denied")
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshLocked(); err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
		return false
	}
	if !s.config.browserWorkspaceEnabled() {
		errorJSON(w, http.StatusForbidden, "browser_workspace_unavailable")
		return false
	}
	return true
}
