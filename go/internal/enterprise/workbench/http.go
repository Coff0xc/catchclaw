package workbench

import (
	"bytes"
	"embed"
	"encoding/json"
	"net/http"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/deskui"
)

//go:embed web/index.html web/*.js web/style.css web/home.css
var web embed.FS

// Handler serves a loaded workspace. The caller binds the exact loopback host
// supplied here. Each allowed asset and report is selected from memory.
func (w Workspace) Handler(host string) http.Handler {
	return (&session{current: indexWorkspace(w, nil)}).handler(host)
}

// InteractiveHandler starts an empty process-local workspace. No path on the
// host filesystem is accepted from the browser.
func InteractiveHandler(host string) http.Handler {
	s, _ := newSession("", "")
	return s.handler(host)
}

func (s *session) handler(host string) http.Handler {
	mux := http.NewServeMux()
	serve := func(route, media string, raw []byte) {
		mux.HandleFunc("GET "+route, func(res http.ResponseWriter, _ *http.Request) {
			res.Header().Set("Content-Type", media)
			_, _ = res.Write(raw)
		})
	}
	embedded := func(file string) []byte {
		raw, err := web.ReadFile("web/" + file)
		if err != nil {
			panic(err)
		}
		return raw
	}
	serveAsset := func(route, file, media string) { serve(route, media, embedded(file)) }
	scripts := moduleScripts(serveAsset)
	index := bytes.Replace(embedded("index.html"), []byte("  <!--module-scripts-->"), []byte(scripts), 1)
	serve("/{$}", "text/html; charset=utf-8", index)
	serveAsset("/assets/operations.js", "operations.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/preferences.js", "preferences.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/identity.js", "identity.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/identity-return.js", "identity-return.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/audit.js", "audit.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/analysis.js", "analysis.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/checks.js", "checks.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/advisories.js", "advisories.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/imports.js", "imports.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/app.js", "app.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/navigation.js", "navigation.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/exceptions.js", "exceptions.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/triage.js", "triage.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/shift.js", "shift.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/home.js", "home.js", "text/javascript; charset=utf-8")
	serveAsset("/assets/home.css", "home.css", "text/css; charset=utf-8")
	serveAsset("/assets/style.css", "style.css", "text/css; charset=utf-8")
	serve("/assets/design.css", "text/css; charset=utf-8", deskui.Theme)
	serve("/assets/inter.woff2", "font/woff2", deskui.Inter)
	serve("/assets/mono.woff2", "font/woff2", deskui.Mono)
	serve("/assets/inter-license.txt", "text/plain; charset=utf-8", deskui.InterLicense)
	serve("/assets/mono-license.txt", "text/plain; charset=utf-8", deskui.MonoLicense)

	api := func(pattern, permission string, fn http.HandlerFunc) {
		mux.HandleFunc(pattern, s.guard(permission, fn))
	}
	if s.interactive {
		s.identityRoutes(mux, host)
		api("GET /api/tickets/example/{scenario}", evidenceAccess, s.ticketExample)
		api("GET /api/tickets/template/{scenario}", evidenceAccess, s.ticketTemplate)
		api("POST /api/tickets/current", evidenceAccess, s.ticketCurrent)
		if s.ticketQueue != nil {
			api("POST /api/tickets/queue", evidenceAccess, s.ticketCurrent)
			api("POST /api/tickets/handoff", manage, s.ticketCurrent)
		}
		api("GET /api/triage", readCases, s.searchTriage)
		api("POST /api/triage", readCases, s.searchTriage)
		api("GET /api/session", readCases, func(res http.ResponseWriter, req *http.Request) {
			writeJSON(res, actor(req))
		})
		api("POST /api/exercises/{profile}", manage, s.startExercise)
		api("POST /api/sample", manage, s.importReports)
		api("POST /api/sample/inspect", manage, s.importReports)
		api("POST /api/cases/{id}/read", readCases, s.markRead)
		api("GET /api/exceptions", readCases, s.exceptionQueue)
		api("GET /api/cases/{id}/exception", readCases, s.getException)
		api("GET /api/cases/{id}/exception/example/{scenario}", manage, s.exampleException)
		api("POST /api/cases/{id}/exception", manage, s.applyException)
		api("POST /api/reports", manage, s.importReports)
		api("POST /api/reports/inspect", manage, s.importReports)
		api("POST /api/cases/{id}/verify/{source}", verify, s.verifyCase)
		api("POST /api/cases/{id}/refund-timeline", verify, s.refundTimeline)
		api("POST /api/cases/{id}/refund/{source}", verify, s.compareRefund)
		api("GET /api/cases/{id}/refund/sample", verify, s.refundTemplate)
		api("GET /api/cases/{id}/refund/{number}", evidenceAccess, s.refundReport)
		api("GET /api/cases/{id}/refund/handoff/{revision}", evidenceAccess, s.exportRefundHandoff)
		api("GET /api/cases/{id}/material", verify, s.downloadInput)
		api("POST /api/cases/{id}/handoff", manage, s.handoff)
		api("GET /api/audit", auditAccess, s.activityLog)
		api("GET /api/audit/export", auditAccess, s.auditExportStatus)
		api("POST /api/audit/export/page", auditAccess, s.auditExportPage)
		api("POST /api/audit/export/verify", auditAccess, s.auditExportVerify)
		api("POST /api/audit/export/receipt", auditAccess, s.auditExportReceipt)
		api("POST /api/audit/export/failed", auditAccess, s.auditExportFailed)
		api("GET /api/advisories", readCases, s.advisoryList)
		api("POST /api/advisories/sample/{stage}", manage, s.loadAdvisory)
		api("GET /api/cases/{id}/brief", evidenceAccess, s.handoffBrief)
		api("POST /api/cases/{id}/receipt", manage, s.confirmDelivery)
		if s.checks != nil {
			api("GET /api/shift", readCases, s.getShift)
			api("POST /api/shift/{step}", manage, s.advanceShift)
			api("POST /api/shift/impact/review", manage, s.reviewShiftImpact)
			api("GET /api/checks", readCases, s.getChecks)
			api("POST /api/checks", manage, s.applyChecks)
			api("GET /api/checks/example", manage, s.exampleReceipt)
			api("POST /api/checks/receipt", manage, s.applyChecks)
		}
		api("POST /api/catalog/trace", readCases, s.traceCatalog)
		api("GET /api/priority/template", manage, s.priorityTemplate)
		api("GET /api/priority/template/{id}", manage, s.priorityTemplate)
		api("GET /api/analysis/{module}", readCases, s.getAnalysis)
		api("GET /api/analysis/regression/pack", evidenceAccess, s.regressionPack)
		api("GET /api/analysis/crm/drafts", manage, s.compareDrafts)
		api("POST /api/analysis/crm/drafts", manage, s.chooseDraft)
		api("GET /api/analysis/{module}/sample", manage, s.analysisExample)
		api("GET /api/analysis/{module}/alternate", manage, s.analysisExample)
		api("GET /api/analysis/{module}/compare/{scenario}", manage, s.compareAnalysis)
		api("POST /api/analysis/{module}/{source}", manage, s.runAnalysis)
	}
	api("GET /api/home", readCases, s.listCases)
	api("GET /api/cases", readCases, s.listCases)
	api("GET /api/cases/{id}", readCases, s.caseView)
	api("GET /api/cases/{id}/projection", readCases, s.caseProjection)
	api("GET /api/reports/{id}", evidenceAccess, s.original)
	return http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {
		res.Header().Set("Cache-Control", "no-store")
		res.Header().Set("X-Content-Type-Options", "nosniff")
		res.Header().Set("Referrer-Policy", "no-referrer")
		res.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		if req.Host != host {
			http.Error(res, "unexpected workbench host", http.StatusBadRequest)
			return
		}
		if s.handleCallback(res, req, host) {
			return
		}
		if len(req.Header.Values("Origin")) > 1 || len(req.Header.Values("Sec-Fetch-Site")) > 1 || len(req.Header.Values("X-CatchClaw-Session")) > 1 {
			http.Error(res, "ambiguous workbench headers", http.StatusForbidden)
			return
		}
		origin, site := req.Header.Get("Origin"), req.Header.Get("Sec-Fetch-Site")
		if s.interactive && req.Method == http.MethodPost && (origin != "http://"+host || req.Header.Get("X-CatchClaw-Session") != "synthetic") {
			http.Error(res, "expected a same-origin synthetic workspace action", http.StatusForbidden)
			return
		}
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

type workspaceView struct {
	workspaceIdentity
	Cases []Summary `json:"cases"`
	workspaceActivity
}

type workspaceIdentity struct {
	Mode        string    `json:"mode"`
	Interactive bool      `json:"interactive"`
	Persistent  bool      `json:"persistent"`
	Checks      bool      `json:"checks"`
	Protected   bool      `json:"protected"`
	Scope       *boundary `json:"scope,omitempty"`
	Actor       principal `json:"actor"`
	Permissions []string  `json:"permissions"`
	Reports     int       `json:"reports"`
}

type workspaceActivity struct {
	LatestImport *updateStamp          `json:"latest_import,omitempty"`
	Deployments  map[string]string     `json:"deployments,omitempty"`
	Assignments  map[string]assignment `json:"assignments,omitempty"`
	Overview     *overview             `json:"overview,omitempty"`
	Assignees    []string              `json:"assignees,omitempty"`
}

func (s *session) listCases(res http.ResponseWriter, req *http.Request) {
	p := actor(req)
	w, home := s.overviewSnapshot(req.URL.Path == "/api/home" && s.interactive, p)
	view := workspaceView{
		workspaceIdentity: workspaceIdentity{Mode: w.Mode, Interactive: s.interactive, Persistent: s.db != nil,
			Protected: s.access.path != "", Actor: p, Permissions: p.permissions(), Reports: len(w.Artifacts)},
		Cases:             w.summaries,
		workspaceActivity: workspaceActivity{Overview: home, Assignments: w.assignments},
	}
	// List searches use the very same authorized publication as the rows.
	// Keep ordinary summaries and the read-only manifest byte-compatible.
	if values := req.Header.Values("X-CatchClaw-Deployments"); len(values) == 1 && values[0] == "current" {
		view.Deployments = w.endpointDeployments()
	}
	if importFeedback(req) && s.interactive && p.can(manage) && home == nil && w.inbox.last.Revision != 0 {
		view.LatestImport = &w.inbox.last
	}
	view.Checks = s.checks != nil
	if view.Protected {
		view.Scope = &s.access.scope
		if p.can(manage) {
			view.Assignees = s.access.assignees()
		}
	}
	w.summaryJSON.write(res, view)
}

func (s *session) original(res http.ResponseWriter, req *http.Request) {
	artifact, ok := s.read().Artifacts[req.PathValue("id")]
	if !ok {
		http.NotFound(res, req)
		return
	}
	if err := s.auditRead(actor(req), "original", artifact.ID); err != nil {
		http.Error(res, err.Error(), http.StatusInternalServerError)
		return
	}
	res.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = res.Write(artifact.Raw)
}
