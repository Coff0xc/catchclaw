package runtimeapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeweb"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	StatusPath               = "/v1/runtime/status"
	DecisionPath             = "/v1/runtime/authorize"
	CorrelationPath          = "/v1/runtime/correlate"
	AuditPath                = "/v1/runtime/audit"
	AuditPagePath            = "/v1/runtime/audit/page"
	AdmissionPath            = "/v1/runtime/admit"
	HealthPath               = "/healthz"
	ReadyPath                = "/readyz"
	OperationsPath           = "/v1/runtime/operations"
	AssetsPath               = "/v1/runtime/assets"
	AssetRelationsPath       = "/v1/runtime/relations"
	ConsumerHeader           = "X-CatchClaw-Consumer"
	ConsumerGenerationHeader = "X-CatchClaw-Consumer-Generation"

	maxProducerBody = 1 << 20
	maxReviewBody   = 64 << 10
	maxResultBytes  = 8 << 20
)

// Service hosts a local HTTP boundary. The configuration and its two
// independent transaction stores are owned by the local operator.
type Service struct {
	mu                      sync.Mutex
	startedAt               time.Time
	configPath              string
	config                  Config
	digest                  string
	control                 *controlStore
	auditPageKey            [32]byte
	feed                    *livefeed.Store
	closed                  bool
	needsRecovery           bool
	workerCancel            context.CancelFunc
	workerDone              chan struct{}
	workerWake              chan struct{}
	workerNext              int
	workerStatus            map[ingest.Scope]workerResult
	assetWorkerNext         int
	assetWorkerStatus       map[ingest.Scope]workerResult
	correlationWorkerNext   int
	correlationWorkerStatus map[string]workerResult
	closeOnce               sync.Once
	closeErr                error
}

func regularIfPresent(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("runtime state path must be a regular file")
	}
	return nil
}

func Open(directory, configPath string) (*Service, error) {
	var auditPageKey [32]byte
	if _, err := rand.Read(auditPageKey[:]); err != nil {
		return nil, errors.New("runtime audit continuation unavailable")
	}
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() {
		return nil, errors.New("an existing private runtime state directory is required")
	}
	config, err := ReadConfig(configPath)
	if err != nil {
		return nil, err
	}
	feedPath := filepath.Join(directory, "runtime-events.db")
	controlPath := filepath.Join(directory, "runtime-control.db")
	_, feedErr := os.Lstat(feedPath)
	_, controlErr := os.Lstat(controlPath)
	if feedErr == nil && errors.Is(controlErr, os.ErrNotExist) {
		return nil, errors.New("runtime events require their matching control store")
	}
	control, err := openControl(directory)
	if err != nil {
		return nil, err
	}
	pending, err := control.prepare(config)
	if err != nil {
		_ = control.db.Close()
		return nil, err
	}
	if errors.Is(feedErr, os.ErrNotExist) && pending.previous.Revision != 0 {
		_ = control.db.Close()
		return nil, errors.New("runtime control store requires its matching event store")
	}
	if err := regularIfPresent(feedPath); err != nil {
		_ = control.db.Close()
		return nil, err
	}
	feed, err := livefeed.OpenBound(feedPath, config.Feed, control.instance)
	if err != nil {
		_ = control.db.Close()
		return nil, errors.New("runtime event receiver unavailable")
	}
	if err := control.commit(pending); err != nil {
		_ = feed.Close()
		_ = control.db.Close()
		return nil, err
	}
	digest, err := configDigest(config)
	if err != nil {
		_ = feed.Close()
		_ = control.db.Close()
		return nil, err
	}
	s := &Service{startedAt: time.Now().UTC(), configPath: configPath, config: config, digest: digest, control: control, auditPageKey: auditPageKey, feed: feed}
	s.startWorker()
	return s, nil
}

func (s *Service) Close() error {
	s.closeOnce.Do(func() {
		s.workerCancel()
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		<-s.workerDone
		s.mu.Lock()
		defer s.mu.Unlock()
		s.closeErr = errors.Join(s.feed.Close(), s.control.db.Close())
	})
	return s.closeErr
}

// Refresh under the publication lock. A malformed or rolled-back file holds
// all protected endpoints. If one of the two stores fails to accept the new
// config, no response using the candidate is published. The next request may
// recover with the same authorized revision after the operator fixes it.
func (s *Service) refreshLocked() error {
	if s.closed {
		return errors.New("runtime service closed")
	}
	config, err := ReadConfig(s.configPath)
	if err != nil {
		return err
	}
	digest, err := configDigest(config)
	if err != nil {
		return err
	}
	if digest == s.digest && !s.needsRecovery {
		return nil
	}
	pending, err := s.control.prepare(config)
	if err != nil {
		return err
	}
	if err := s.feed.Reload(config.Feed); err != nil {
		return err
	}
	if err := s.control.commit(pending); err != nil {
		s.needsRecovery = true
		return err
	}
	s.config, s.digest, s.needsRecovery = config, digest, false
	s.resetWorkerLocked()
	return nil
}

func oneHeader(req *http.Request, name string) string {
	values := req.Header.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func bearer(req *http.Request) string {
	value := oneHeader(req, "Authorization")
	token, ok := strings.CutPrefix(value, "Bearer ")
	if !ok || !validToken(token) {
		return ""
	}
	return token
}

func generation(req *http.Request, name string) uint64 {
	value := oneHeader(req, name)
	generation, err := strconv.ParseUint(value, 10, 64)
	if err != nil || strconv.FormatUint(generation, 10) != value {
		return 0
	}
	return generation
}

func authenticateConsumer(config Config, req *http.Request, now time.Time) (ConsumerGrant, bool) {
	grant, ok := config.consumer(oneHeader(req, ConsumerHeader))
	if !ok || generation(req, ConsumerGenerationHeader) != grant.Generation ||
		!grant.active(now) || !tokenMatches(grant.TokenSHA256, bearer(req)) {
		return ConsumerGrant{}, false
	}
	return grant, true
}

func authorizeProducer(config Config, req *http.Request, now time.Time) bool {
	id := oneHeader(req, livefeed.SourceHeader)
	gen := generation(req, livefeed.GenerationHeader)
	for _, grant := range config.Feed.Grants {
		if grant.SourceID == id && grant.Generation == gen && !grant.Revoked &&
			!now.Before(grant.NotBefore) && now.Before(grant.ExpiresAt) &&
			tokenMatches(grant.TokenSHA256, bearer(req)) {
			return true
		}
	}
	return false
}

func localPeer(req *http.Request) bool {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	return err == nil && net.ParseIP(host).IsLoopback()
}

func errorJSON(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, struct {
		Code string `json:"code"`
	}{code})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (s *Service) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if !localPeer(req) {
		errorJSON(w, http.StatusForbidden, "local_peer_required")
		return
	}
	if req.URL.RawQuery != "" || req.URL.ForceQuery || req.URL.EscapedPath() != req.URL.Path {
		errorJSON(w, http.StatusBadRequest, "query_parameters_not_supported")
		return
	}
	if browserRequest(req) && !sameLocalBrowser(req) {
		errorJSON(w, http.StatusForbidden, "browser_origin_denied")
		return
	}
	if strings.HasPrefix(req.URL.Path, "/runtime/") {
		if !s.browserWorkspace(w, req) {
			return
		}
		runtimeweb.Handler().ServeHTTP(w, req)
		return
	}
	switch req.URL.Path {
	case HealthPath, ReadyPath:
		if req.Method != http.MethodGet {
			errorJSON(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if req.URL.Path == ReadyPath {
			s.ready(w, req)
		} else {
			s.health(w)
		}
	case livefeed.PushPath:
		if req.Method != http.MethodPost {
			errorJSON(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		s.accept(w, req)
	case StatusPath, AuditPath, OperationsPath:
		if req.Method != http.MethodGet {
			errorJSON(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		switch req.URL.Path {
		case StatusPath:
			s.status(w, req)
		case AuditPath:
			s.audit(w, req)
		case OperationsPath:
			s.operations(w, req)
		}
	case DecisionPath, CorrelationPath, AdmissionPath, AssetsPath, AssetRelationsPath, AuditPagePath:
		if req.Method != http.MethodPost {
			errorJSON(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		switch req.URL.Path {
		case AdmissionPath:
			s.admit(w, req)
		case DecisionPath:
			s.decide(w, req)
		case CorrelationPath:
			s.correlate(w, req)
		case AssetsPath:
			s.assets(w, req)
		case AssetRelationsPath:
			s.assetRelations(w, req)
		case AuditPagePath:
			s.auditContinuation(w, req)
		}
	default:
		errorJSON(w, http.StatusNotFound, "unknown_runtime_endpoint")
	}
}

func (s *Service) health(w http.ResponseWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshLocked(); err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{"ready"})
}

func readBody(w http.ResponseWriter, req *http.Request, max int64) ([]byte, bool) {
	media, params, err := mime.ParseMediaType(oneHeader(req, "Content-Type"))
	if err != nil || media != "application/json" || len(req.Header.Values("Content-Encoding")) != 0 ||
		len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8")) {
		errorJSON(w, http.StatusUnsupportedMediaType, "json_required")
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, max))
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			errorJSON(w, http.StatusRequestEntityTooLarge, "body_too_large")
		} else {
			errorJSON(w, http.StatusBadRequest, "body_unavailable")
		}
		return nil, false
	}
	return body, true
}

// Read the bounded producer body after its first authentication, then check
// the current operator config again before passing it to the durable receiver.
// The publication lock orders this commit against decision publication.
func (s *Service) accept(w http.ResponseWriter, req *http.Request) {
	s.mu.Lock()
	err := s.refreshLocked()
	authed := err == nil && authorizeProducer(s.config, req, time.Now().UTC())
	browserDenied := browserRequest(req) && s.config.Feed.Policy.DataClass == "field"
	s.mu.Unlock()
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
		return
	}
	if browserDenied {
		errorJSON(w, http.StatusForbidden, "browser_review_only")
		return
	}
	if !authed {
		errorJSON(w, http.StatusUnauthorized, "producer_not_authorized")
		return
	}
	raw, ok := readBody(w, req, maxProducerBody)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshLocked(); err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
		return
	}
	if browserRequest(req) && s.config.Feed.Policy.DataClass == "field" {
		errorJSON(w, http.StatusForbidden, "browser_review_only")
		return
	}
	if !authorizeProducer(s.config, req, time.Now().UTC()) {
		errorJSON(w, http.StatusUnauthorized, "producer_not_authorized")
		return
	}
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.ContentLength = int64(len(raw))
	s.feed.Handler().ServeHTTP(w, req)
}

type consumerContext struct {
	config Config
	grant  ConsumerGrant
}

func (s *Service) begin(w http.ResponseWriter, req *http.Request, capability string) (consumerContext, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshLocked(); err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
		return consumerContext{}, false
	}
	if browserRequest(req) && !s.config.browserWorkspaceEnabled() {
		errorJSON(w, http.StatusForbidden, "browser_workspace_unavailable")
		return consumerContext{}, false
	}
	if browserRequest(req) && s.config.Feed.Policy.DataClass == "field" && capability == CapabilityAdmission {
		errorJSON(w, http.StatusForbidden, "browser_review_only")
		return consumerContext{}, false
	}
	grant, ok := authenticateConsumer(s.config, req, time.Now().UTC())
	if !ok {
		errorJSON(w, http.StatusUnauthorized, "consumer_not_authorized")
		return consumerContext{}, false
	}
	if !slices.Contains(grant.Capabilities, capability) {
		errorJSON(w, http.StatusForbidden, "capability_denied")
		return consumerContext{}, false
	}
	return consumerContext{s.config, grant}, true
}

// Validate the original grant after evaluation, including expiry and any
// operator change. A caller may retry after a config change.
func (s *Service) current(w http.ResponseWriter, req *http.Request, c consumerContext) bool {
	if err := s.refreshLocked(); err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
		return false
	}
	grant, ok := authenticateConsumer(s.config, req, time.Now().UTC())
	if !ok || grant.ID != c.grant.ID || grant.Generation != c.grant.Generation {
		errorJSON(w, http.StatusUnauthorized, "consumer_not_authorized")
		return false
	}
	if s.config.Revision != c.config.Revision {
		errorJSON(w, http.StatusConflict, "runtime_config_changed")
		return false
	}
	return true
}

func scopedPolicy(policy ingest.Policy, scopes []ingest.Scope) ingest.Policy {
	filter := func(scope ingest.Scope) bool { return slices.Contains(scopes, scope) }
	policy.Sources = slices.DeleteFunc(slices.Clone(policy.Sources), func(source ingest.Source) bool {
		return !filter(source.Scope)
	})
	policy.CaseOwners = slices.DeleteFunc(slices.Clone(policy.CaseOwners), func(entry ingest.CaseOwner) bool {
		return !filter(entry.Scope)
	})
	policy.VerificationReviewers = slices.DeleteFunc(slices.Clone(policy.VerificationReviewers), func(entry ingest.VerificationReviewer) bool {
		return !filter(entry.Scope)
	})
	return policy
}

// Limit reads to the exact scopes needed by a review. A large unrelated
// connector cannot exhaust the receipt extraction budget of a smaller one.
func (s *Service) snapshot(w http.ResponseWriter, req *http.Request, c consumerContext, scopes []ingest.Scope) (runtimeview.Snapshot, ingest.Policy, bool) {
	policy := scopedPolicy(c.config.Feed.Policy, scopes)
	snapshot, err := s.feed.SnapshotScoped(req.Context(), c.config.SnapshotLimit, scopes)
	if err != nil || snapshot.Validate(policy) != nil {
		errorJSON(w, http.StatusServiceUnavailable, "evidence_unavailable")
		return runtimeview.Snapshot{}, ingest.Policy{}, false
	}
	active := make(map[string]bool, len(snapshot.Sources))
	for _, source := range snapshot.Sources {
		active[source.SourceID] = source.Active
	}
	for _, received := range snapshot.Batches {
		if !active[received.Batch.Run.SourceID] {
			errorJSON(w, http.StatusServiceUnavailable, "evidence_unavailable")
			return runtimeview.Snapshot{}, ingest.Policy{}, false
		}
	}
	return snapshot, policy, true
}

type sourceStatus struct {
	runtimeview.SourceState
	Format string `json:"format"`
	Fresh  bool   `json:"fresh"`
}

type statusReport struct {
	Schema         string         `json:"schema"`
	DataClass      string         `json:"data_class"`
	TenantID       string         `json:"tenant_id"`
	Region         string         `json:"region"`
	CapturedAt     time.Time      `json:"captured_at"`
	Generation     uint64         `json:"generation"`
	Complete       bool           `json:"complete"`
	PreflightMode  string         `json:"preflight_mode"`
	Sources        []sourceStatus `json:"sources"`
	Capabilities   []string       `json:"capabilities"`
	ConfigRevision uint64         `json:"config_revision"`
}

func (s *Service) status(w http.ResponseWriter, req *http.Request) {
	c, ok := s.begin(w, req, CapabilityStatus)
	if !ok {
		return
	}
	snapshot, _, ok := s.snapshot(w, req, c, c.grant.Scopes)
	if !ok {
		return
	}
	report := statusReport{
		Schema:    "catchclaw.runtime-source-status/v1",
		DataClass: c.config.Feed.Policy.DataClass,
		TenantID:  snapshot.TenantID, Region: snapshot.Region,
		CapturedAt: snapshot.CapturedAt, Generation: snapshot.Generation,
		Complete: snapshot.Complete, Sources: []sourceStatus{},
		PreflightMode: "bounded_snapshot", Capabilities: slices.Clone(c.grant.Capabilities), ConfigRevision: c.config.Revision,
	}
	if c.config.SnapshotLimit == 0 {
		report.PreflightMode = "incremental"
	}
	maxAge := time.Duration(c.config.MaxSourceAgeSeconds) * time.Second
	for _, state := range snapshot.Sources {
		if !c.grant.permits(CapabilityStatus, state.Scope) {
			continue
		}
		age := snapshot.CapturedAt.Sub(state.LastReceivedAt)
		for _, source := range c.config.Feed.Policy.Sources {
			if source.ID == state.SourceID {
				report.Sources = append(report.Sources, sourceStatus{
					SourceState: state, Format: source.Schema,
					Fresh: state.Active && !state.Gap && !state.LastReceivedAt.IsZero() && age >= 0 && age <= maxAge,
				})
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current(w, req, c) {
		writeJSON(w, http.StatusOK, report)
	}
}

func (s *Service) audit(w http.ResponseWriter, req *http.Request) {
	c, ok := s.begin(w, req, CapabilityAudit)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(w, req, c) {
		return
	}
	page, err := s.control.auditPage(c.grant)
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "audit_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func reviewExpiry(c consumerContext, sources []runtimeview.SourceState) time.Time {
	until := c.grant.ExpiresAt
	for _, grant := range c.config.Feed.Grants {
		if grant.ExpiresAt.Before(until) && slices.ContainsFunc(sources, func(source runtimeview.SourceState) bool {
			return source.SourceID == grant.SourceID && source.Active
		}) {
			until = grant.ExpiresAt
		}
	}
	return until
}

func (s *Service) evaluateProposal(w http.ResponseWriter, req *http.Request, c consumerContext, request preflight.Request) (preflight.Decision, runtimeview.Snapshot, bool) {
	if c.config.SnapshotLimit == 0 {
		decision, snapshot, _, err := s.feed.EvaluatePreflight(req.Context(), request,
			time.Duration(c.config.MaxSourceAgeSeconds)*time.Second, c.grant.ExpiresAt)
		if err != nil {
			errorJSON(w, http.StatusServiceUnavailable, "evidence_unavailable")
			return preflight.Decision{}, runtimeview.Snapshot{}, false
		}
		return decision, snapshot, true
	}
	snapshot, policy, ok := s.snapshot(w, req, c, []ingest.Scope{request.Scope})
	if !ok {
		return preflight.Decision{}, runtimeview.Snapshot{}, false
	}
	decision := preflight.EvaluateBounded(snapshot, policy, request, snapshot.CapturedAt,
		time.Duration(c.config.MaxSourceAgeSeconds)*time.Second, reviewExpiry(c, snapshot.Sources))
	return decision, snapshot, true
}

func (s *Service) decide(w http.ResponseWriter, req *http.Request) {
	c, ok := s.begin(w, req, CapabilityPreflight)
	if !ok {
		return
	}
	raw, ok := readBody(w, req, maxReviewBody)
	if !ok {
		return
	}
	var request preflight.Request
	if decodeStrict(raw, &request) != nil || !ingest.EvidenceReference(request.RequestID) {
		errorJSON(w, http.StatusBadRequest, "invalid_proposal")
		return
	}
	if request.TenantID != c.config.Feed.Policy.TenantID || request.Region != c.config.Feed.Policy.Region ||
		!c.grant.permits(CapabilityPreflight, request.Scope) {
		errorJSON(w, http.StatusForbidden, "scope_denied")
		return
	}
	scopes := []ingest.Scope{request.Scope}
	decision, snapshot, ok := s.evaluateProposal(w, req, c, request)
	if !ok {
		return
	}
	// Bind an exact proposal to its request identity across restart. Each
	// authorized retry is still recomputed from the current evidence.
	proposal, err := json.Marshal(request)
	if err != nil {
		errorJSON(w, http.StatusBadRequest, "invalid_proposal")
		return
	}
	entry := AuditEntry{
		Kind: "preflight", ConsumerID: c.grant.ID, Scopes: scopes,
		ConfigRevision: c.config.Revision, SnapshotGeneration: snapshot.Generation,
		SubjectRef: request.RequestID, Decision: decision.Decision, ResultRef: decision.DecisionID,
	}
	var validUntil *time.Time
	if decision.Decision == "allow" {
		validUntil = decision.ValidUntil
		if validUntil == nil {
			errorJSON(w, http.StatusServiceUnavailable, "decision_unavailable")
			return
		}
	}
	s.publish(w, req, c, entry, decision, evidence.HashBytes(proposal), validUntil, snapshot.Sources)
}

type correlationResponse struct {
	crossplatform.Report
	IndexProgress *livefeed.CorrelationProgress `json:"index_progress,omitempty"`
}

func (s *Service) correlate(w http.ResponseWriter, req *http.Request) {
	c, ok := s.begin(w, req, CapabilityCorrelate)
	if !ok {
		return
	}
	raw, ok := readBody(w, req, maxReviewBody)
	if !ok {
		return
	}
	var query crossplatform.Query
	if decodeStrict(raw, &query) != nil || !ingest.EvidenceReference(query.RootTaskID) {
		errorJSON(w, http.StatusBadRequest, "invalid_correlation_query")
		return
	}
	if query.TenantID != c.config.Feed.Policy.TenantID || query.Region != c.config.Feed.Policy.Region {
		errorJSON(w, http.StatusForbidden, "scope_denied")
		return
	}
	set, found := c.config.mapping(query.RootTaskID)
	if !found || !c.grant.covers(set) {
		errorJSON(w, http.StatusForbidden, "scope_or_mapping_denied")
		return
	}
	var scopes []ingest.Scope
	for _, endpoint := range set.Required {
		if !slices.Contains(scopes, endpoint.Scope) {
			scopes = append(scopes, endpoint.Scope)
		}
	}
	var snapshot runtimeview.Snapshot
	var result correlationResponse
	var err error
	if c.config.SnapshotLimit == 0 {
		var progress livefeed.CorrelationProgress
		result.Report, snapshot, progress, err = s.feed.EvaluateCorrelation(req.Context(), set, query, c.grant.ExpiresAt)
		if errors.Is(err, livefeed.ErrCorrelationQuery) {
			errorJSON(w, http.StatusBadRequest, "invalid_correlation_query")
			return
		}
		result.IndexProgress = &progress
	} else {
		var policy ingest.Policy
		snapshot, policy, ok = s.snapshot(w, req, c, scopes)
		if !ok {
			return
		}
		if query.At.IsZero() {
			query.At = snapshot.CapturedAt
		}
		if query.KnownAt.IsZero() {
			query.KnownAt = snapshot.CapturedAt
		}
		if query.At.After(snapshot.CapturedAt) || query.KnownAt.After(snapshot.CapturedAt) {
			errorJSON(w, http.StatusBadRequest, "future_cutoff_denied")
			return
		}
		result.Report, err = crossplatform.Evaluate(snapshot, policy, set, query)
	}
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "correlation_unavailable")
		return
	}
	data, err := json.Marshal(result)
	if err != nil || len(data) > maxResultBytes {
		errorJSON(w, http.StatusServiceUnavailable, "correlation_unavailable")
		return
	}
	entry := AuditEntry{
		Kind: "correlation", ConsumerID: c.grant.ID, Scopes: scopes,
		ConfigRevision: c.config.Revision, SnapshotGeneration: snapshot.Generation,
		SubjectRef: query.RootTaskID, Decision: result.Decision, ResultRef: evidence.HashBytes(data),
	}
	s.publish(w, req, c, entry, json.RawMessage(data), "", nil, snapshot.Sources)
}

// Compare the actual source heads and active grants for the reviewed scopes.
// A global generation may advance because a different connector received
// evidence. That fact alone does not invalidate a scoped authorization.
func (s *Service) currentEvidence(w http.ResponseWriter, ctx context.Context, previous []runtimeview.SourceState) bool {
	var scopes []ingest.Scope
	for _, source := range previous {
		if !slices.Contains(scopes, source.Scope) {
			scopes = append(scopes, source.Scope)
		}
	}
	current, err := s.feed.SourceStates(ctx, scopes)
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "evidence_unavailable")
		return false
	}
	if len(previous) != len(current.Sources) {
		errorJSON(w, http.StatusConflict, "evidence_changed")
		return false
	}
	for _, before := range previous {
		after, found := current.Source(before.SourceID)
		if !found || before.Scope != after.Scope || before.Active != after.Active ||
			before.Gap != after.Gap || before.LastSequence != after.LastSequence ||
			!before.LastReceivedAt.Equal(after.LastReceivedAt) {
			errorJSON(w, http.StatusConflict, "evidence_changed")
			return false
		}
	}
	return true
}

// Past correlation cutoffs remain reproducible when new events arrive, but
// a source which was active at capture must still be authorized for disclosure.
func (s *Service) currentSources(sources []runtimeview.SourceState, now time.Time) bool {
	for _, source := range sources {
		if !source.Active {
			continue
		}
		found := false
		for _, grant := range s.config.Feed.Grants {
			if grant.SourceID == source.SourceID && !grant.Revoked && !now.Before(grant.NotBefore) && now.Before(grant.ExpiresAt) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (s *Service) publish(w http.ResponseWriter, req *http.Request, c consumerContext, entry AuditEntry, result any, binding string, validUntil *time.Time, sources []runtimeview.SourceState) {
	data, err := json.Marshal(result)
	if err != nil || len(data) > maxResultBytes {
		errorJSON(w, http.StatusServiceUnavailable, "review_result_unavailable")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(w, req, c) {
		return
	}
	if entry.Kind == "preflight" && !s.currentEvidence(w, req.Context(), sources) {
		return
	}
	entry.At = time.Now().UTC()
	if !s.currentSources(sources, entry.At) {
		errorJSON(w, http.StatusConflict, "source_authority_changed")
		return
	}
	if validUntil != nil && !entry.At.Before(*validUntil) {
		errorJSON(w, http.StatusConflict, "decision_expired_before_publication")
		return
	}
	receipt, err := s.control.appendAudit(entry, binding, s.config.MaxAuditEntries)
	if errors.Is(err, errRequestConflict) {
		errorJSON(w, http.StatusConflict, "request_identity_conflict")
		return
	}
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "audit_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Result  json.RawMessage `json:"result"`
		Receipt AuditEntry      `json:"review_receipt"`
	}{data, receipt})
}
