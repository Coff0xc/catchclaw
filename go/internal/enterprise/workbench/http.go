package workbench

import (
	"embed"
	"encoding/json"
	"net/http"
)

//go:embed web/index.html web/app.js web/style.css
var web embed.FS

// Handler serves a loaded workspace. The caller binds the exact loopback host
// supplied here. Each allowed asset and report is selected from memory.
func (w Workspace) Handler(host string) http.Handler {
	mux := http.NewServeMux()
	serveAsset := func(route, file, media string) {
		raw, err := web.ReadFile("web/" + file)
		if err != nil {
			panic(err) // Compile-time embedded files must be present.
		}
		mux.HandleFunc("GET "+route, func(res http.ResponseWriter, _ *http.Request) {
			res.Header().Set("Content-Type", media)
			_, _ = res.Write(raw)
		})
	}
	serveAsset("/{$}", "index.html", "text/html; charset=utf-8")
	serveAsset("/assets/app.js", "app.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/style.css", "style.css", "text/css; charset=utf-8")

	summaries := make([]Summary, 0, len(w.Cases))
	cases := make(map[string]*Case, len(w.Cases))
	for i := range w.Cases {
		c := &w.Cases[i]
		summaries = append(summaries, c.Summary)
		cases[c.ID] = c
	}
	mux.HandleFunc("GET /api/cases", func(res http.ResponseWriter, _ *http.Request) {
		writeJSON(res, struct {
			Mode  string    `json:"mode"`
			Cases []Summary `json:"cases"`
		}{w.Mode, summaries})
	})
	mux.HandleFunc("GET /api/cases/{id}", func(res http.ResponseWriter, req *http.Request) {
		c := cases[req.PathValue("id")]
		if c == nil {
			http.NotFound(res, req)
			return
		}
		writeJSON(res, c)
	})
	mux.HandleFunc("GET /api/reports/{id}", func(res http.ResponseWriter, req *http.Request) {
		artifact, ok := w.Artifacts[req.PathValue("id")]
		if !ok {
			http.NotFound(res, req)
			return
		}
		res.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = res.Write(artifact.Raw)
	})
	return http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {
		res.Header().Set("Cache-Control", "no-store")
		res.Header().Set("X-Content-Type-Options", "nosniff")
		res.Header().Set("Referrer-Policy", "no-referrer")
		res.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		if req.Host != host {
			http.Error(res, "unexpected workbench host", http.StatusBadRequest)
			return
		}
		origin, site := req.Header.Get("Origin"), req.Header.Get("Sec-Fetch-Site")
		if (origin != "" && origin != "http://"+host) || (site != "" && site != "none" && site != "same-origin") {
			http.Error(res, "workbench request is outside the local origin", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(res, req)
	})
}

func writeJSON(res http.ResponseWriter, value any) {
	res.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(res).Encode(value)
}
