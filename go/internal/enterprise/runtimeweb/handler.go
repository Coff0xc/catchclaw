// Package runtimeweb serves the loopback-only synthetic runtime workbench.
// It has no access to receiver state, consumer grants or credentials.
package runtimeweb

import (
	_ "embed"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/deskui"
)

//go:embed web/index.html
var index []byte

//go:embed web/runtime.css
var style []byte

//go:embed web/runtime.js
var script []byte

// Handler expects the unmodified /runtime/ prefix. The runtime service owns
// authentication of all /v1/runtime requests and selection of synthetic mode.
func Handler() http.Handler { return http.HandlerFunc(serve) }

func loopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = strings.Trim(address, "[]")
	}
	return net.ParseIP(host).IsLoopback()
}

func serve(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	scheme := "http://"
	if r.TLS != nil {
		scheme = "https://"
	}
	origins, sites := r.Header.Values("Origin"), r.Header.Values("Sec-Fetch-Site")
	if !loopback(r.RemoteAddr) || !loopback(r.Host) || len(origins) > 1 || len(sites) > 1 ||
		(len(origins) == 1 && origins[0] != scheme+r.Host) ||
		(len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.EscapedPath() != r.URL.Path {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var body []byte
	switch r.URL.Path {
	case "/runtime/":
		h.Set("Content-Type", "text/html; charset=utf-8")
		body = index
	case "/runtime/runtime.css":
		h.Set("Content-Type", "text/css; charset=utf-8")
		body = style
	case "/runtime/runtime.js":
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		body = script
	case "/runtime/design.css":
		h.Set("Content-Type", "text/css; charset=utf-8")
		body = deskui.Theme
	case "/runtime/inter.woff2":
		h.Set("Content-Type", "font/woff2")
		body = deskui.Inter
	case "/runtime/mono.woff2":
		h.Set("Content-Type", "font/woff2")
		body = deskui.Mono
	case "/runtime/inter-license.txt":
		h.Set("Content-Type", "text/plain; charset=utf-8")
		body = deskui.InterLicense
	case "/runtime/mono-license.txt":
		h.Set("Content-Type", "text/plain; charset=utf-8")
		body = deskui.MonoLicense
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}
