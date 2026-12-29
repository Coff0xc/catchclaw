package runtimeapi

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
)

type workerResult struct {
	LastAttemptAt       time.Time `json:"last_attempt_at"`
	LastCompletedAt     time.Time `json:"last_completed_at"`
	Result              string    `json:"result"`
	AppliedBatches      uint64    `json:"applied_batches"`
	Attempts            uint64    `json:"attempts"`
	FailedAttempts      uint64    `json:"failed_attempts"`
	TotalAppliedBatches uint64    `json:"total_applied_batches"`
}

func (result *workerResult) begin() {
	result.LastAttemptAt = time.Now().UTC()
	result.Attempts++
	result.Result, result.AppliedBatches = "idle", 0
}

func (result *workerResult) finish(applied uint64, err error) {
	result.LastCompletedAt = time.Now().UTC()
	switch {
	case err != nil:
		// Worker telemetry never exposes raw evidence or filesystem errors.
		result.Result = "failed"
		result.FailedAttempts++
	case applied > 0:
		result.Result = "advanced"
		result.AppliedBatches = applied
		result.TotalAppliedBatches += applied
	}
}

func registeredScopes(config Config) []ingest.Scope {
	var scopes []ingest.Scope
	for _, source := range config.Feed.Policy.Sources {
		if !slices.Contains(scopes, source.Scope) {
			scopes = append(scopes, source.Scope)
		}
	}
	return scopes
}

func registeredAssetScopes(config Config) []ingest.Scope {
	var scopes []ingest.Scope
	for _, source := range config.Feed.Policy.Sources {
		if (source.Schema == ingest.DirectorySchema || source.Schema == ingest.AssetInventorySchema) &&
			!slices.Contains(scopes, source.Scope) {
			scopes = append(scopes, source.Scope)
		}
	}
	return scopes
}

func (c Config) backgroundBatchLimit() int {
	if c.BackgroundPreflightBatchLimit != 0 {
		return c.BackgroundPreflightBatchLimit
	}
	return livefeed.MaxPreflightSegmentBatches
}

func (s *Service) startWorker() {
	ctx, cancel := context.WithCancel(context.Background())
	s.workerCancel = cancel
	s.workerDone = make(chan struct{})
	s.workerWake = make(chan struct{}, 1)
	s.workerStatus = make(map[ingest.Scope]workerResult)
	s.assetWorkerStatus = make(map[ingest.Scope]workerResult)
	s.correlationWorkerStatus = make(map[string]workerResult)
	go s.workerLoop(ctx)
}

// Only a successfully adopted config may wake or reset the worker. A disabled
// worker holds no timer and does no checkpoint work.
func (s *Service) resetWorkerLocked() {
	clear(s.workerStatus)
	clear(s.assetWorkerStatus)
	clear(s.correlationWorkerStatus)
	s.workerNext = 0
	s.assetWorkerNext = 0
	s.correlationWorkerNext = 0
	select {
	case s.workerWake <- struct{}{}:
	default:
	}
}

type workerSchedule struct {
	interval time.Duration
	due      time.Time
}

func (schedule *workerSchedule) configure(milliseconds int, at time.Time) {
	interval := time.Duration(milliseconds) * time.Millisecond
	if schedule.interval == interval {
		return
	}
	schedule.interval = interval
	schedule.due = time.Time{}
	if interval > 0 {
		schedule.due = at.Add(interval)
	}
}

func (schedule workerSchedule) ready(at time.Time) bool {
	return !schedule.due.IsZero() && !schedule.due.After(at)
}

func (s *Service) workerLoop(ctx context.Context) {
	defer close(s.workerDone)
	var preflight, assets, correlation workerSchedule
	for ctx.Err() == nil {
		s.mu.Lock()
		now := time.Now()
		preflight.configure(s.config.BackgroundPreflightIntervalMS, now)
		assets.configure(s.config.BackgroundAssetIntervalMS, now)
		correlation.configure(s.config.BackgroundCorrelationIntervalMS, now)
		s.mu.Unlock()
		var timer *time.Timer
		var tick <-chan time.Time
		var due time.Time
		for _, schedule := range []workerSchedule{preflight, assets, correlation} {
			if !schedule.due.IsZero() && (due.IsZero() || schedule.due.Before(due)) {
				due = schedule.due
			}
		}
		if !due.IsZero() {
			timer = time.NewTimer(time.Until(due))
			tick = timer.C
		}
		select {
		case <-ctx.Done():
		case <-s.workerWake:
		case <-tick:
			// Each projection has its own deadline. A faster interval never
			// postpones another projection's due work.
			if preflight.ready(time.Now()) {
				s.workerStep(ctx, false)
				preflight.due = time.Now().Add(preflight.interval)
			}
			if assets.ready(time.Now()) {
				s.workerStep(ctx, true)
				assets.due = time.Now().Add(assets.interval)
			}
			if correlation.ready(time.Now()) {
				s.correlationWorkerStep(ctx)
				correlation.due = time.Now().Add(correlation.interval)
			}
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// A single scope and a single bounded transaction per tick prevent an
// unbounded catch-up from monopolizing the request publication lock.
func (s *Service) workerStep(ctx context.Context, assets bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.refreshLocked() != nil {
		return
	}
	var scopes []ingest.Scope
	var next *int
	var status map[ingest.Scope]workerResult
	var interval int
	if assets {
		scopes = registeredAssetScopes(s.config)
		next, status, interval = &s.assetWorkerNext, s.assetWorkerStatus, s.config.BackgroundAssetIntervalMS
	} else {
		scopes = registeredScopes(s.config)
		next, status, interval = &s.workerNext, s.workerStatus, s.config.BackgroundPreflightIntervalMS
	}
	if interval == 0 || len(scopes) == 0 {
		return
	}
	scope := scopes[*next%len(scopes)]
	*next = (*next + 1) % len(scopes)
	result := status[scope]
	result.begin()
	var applied uint64
	var err error
	if assets {
		var progress livefeed.AssetIndexProgress
		progress, err = s.feed.AdvanceAssetIndex(ctx, scope)
		applied = progress.AppliedBatches
	} else {
		applied, err = s.feed.AdvancePreflight(ctx, scope, s.config.backgroundBatchLimit())
	}
	result.finish(applied, err)
	status[scope] = result
}

// A mapping tick advances one bounded receiver segment. Overlapping mappings
// share the durable source checkpoint and cannot apply the same receipt twice.
func (s *Service) correlationWorkerStep(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.refreshLocked() != nil || s.config.BackgroundCorrelationIntervalMS == 0 || len(s.config.Mappings) == 0 {
		return
	}
	set := s.config.Mappings[s.correlationWorkerNext%len(s.config.Mappings)]
	s.correlationWorkerNext = (s.correlationWorkerNext + 1) % len(s.config.Mappings)
	result := s.correlationWorkerStatus[set.RootTaskID]
	result.begin()
	progress, err := s.feed.AdvanceCorrelation(ctx, set)
	result.finish(progress.AppliedBatches, err)
	s.correlationWorkerStatus[set.RootTaskID] = result
}

type assetOperations struct {
	livefeed.AssetIndexProgress
	Fresh  bool          `json:"fresh"`
	Worker *workerResult `json:"worker,omitempty"`
}

type scopeOperations struct {
	livefeed.ScopeProgress
	Fresh  bool            `json:"fresh"`
	Worker *workerResult   `json:"worker,omitempty"`
	Asset  assetOperations `json:"asset"`
}

type correlationOperations struct {
	RootTaskID string `json:"root_task_id"`
	livefeed.CorrelationProgress
	Fresh  bool          `json:"fresh"`
	Worker *workerResult `json:"worker,omitempty"`
}

type operationsReport struct {
	Schema                       string                  `json:"schema"`
	ConfigRevision               uint64                  `json:"config_revision"`
	RuntimeStartedAt             time.Time               `json:"runtime_started_at"`
	ReviewWritesReady            bool                    `json:"review_writes_ready"`
	BackgroundEnabled            bool                    `json:"background_enabled"`
	IntervalMS                   int                     `json:"interval_ms"`
	BatchLimit                   int                     `json:"batch_limit"`
	AssetBackgroundEnabled       bool                    `json:"asset_background_enabled"`
	AssetIntervalMS              int                     `json:"asset_interval_ms"`
	Scopes                       []scopeOperations       `json:"scopes"`
	CorrelationBackgroundEnabled *bool                   `json:"correlation_background_enabled,omitempty"`
	CorrelationIntervalMS        *int                    `json:"correlation_interval_ms,omitempty"`
	Correlations                 []correlationOperations `json:"correlations,omitempty"`
}

func operationFresh(at time.Time, oldest *time.Time, relevant, blocked int, maxAge time.Duration) bool {
	if relevant == 0 || blocked != 0 || oldest == nil {
		return false
	}
	age := at.Sub(*oldest)
	return age >= 0 && age <= maxAge
}

// Worker counters can contain attempts from previous source grant windows.
// Omit the cumulative statistics if any asset source in the scope is now
// inactive. Current durable asset progress already excludes inactive positions.
func assetWorkerVisible(config Config, scope ingest.Scope, at time.Time) bool {
	for _, source := range config.Feed.Policy.Sources {
		if source.Scope != scope || source.Schema != ingest.DirectorySchema && source.Schema != ingest.AssetInventorySchema {
			continue
		}
		found := slices.ContainsFunc(config.Feed.Grants, func(grant livefeed.Grant) bool {
			return grant.SourceID == source.ID && !grant.Revoked && activeWindow(grant.NotBefore, grant.ExpiresAt, at)
		})
		if !found {
			return false
		}
	}
	return true
}

func assetOperationSourcesCurrent(config Config, progress []livefeed.AssetIndexProgress, now time.Time) bool {
	for _, p := range progress {
		for _, source := range config.Feed.Policy.Sources {
			if source.Scope != p.Scope || source.Schema != ingest.DirectorySchema && source.Schema != ingest.AssetInventorySchema {
				continue
			}
			for _, grant := range config.Feed.Grants {
				if grant.SourceID == source.ID && !grant.Revoked &&
					activeWindow(grant.NotBefore, grant.ExpiresAt, p.CapturedAt) != activeWindow(grant.NotBefore, grant.ExpiresAt, now) {
					return false
				}
			}
		}
	}
	return true
}

func preflightScopeSources(config Config, scope ingest.Scope) []string {
	var ids []string
	for _, source := range config.Feed.Policy.Sources {
		if source.Scope == scope && livefeed.PreflightSource(source) {
			ids = append(ids, source.ID)
		}
	}
	return ids
}

func preflightWorkerVisible(config Config, scope ingest.Scope, at time.Time) bool {
	for _, id := range preflightScopeSources(config, scope) {
		if !sourceGrantActive(config, id, at) {
			return false
		}
	}
	return true
}

func preflightOperationSourcesCurrent(config Config, progress []livefeed.ScopeProgress, now time.Time) bool {
	for _, p := range progress {
		for _, id := range preflightScopeSources(config, p.Scope) {
			if sourceGrantActive(config, id, p.CapturedAt) != sourceGrantActive(config, id, now) {
				return false
			}
		}
	}
	return true
}

func requiredCorrelationSources(set crossplatform.MappingSet) []string {
	var ids []string
	for _, endpoint := range set.Required {
		ids = append(ids, endpoint.TaskSourceID, endpoint.InvocationSourceID, endpoint.OutcomeSourceID)
	}
	return ids
}

func sourceGrantActive(config Config, id string, at time.Time) bool {
	return slices.ContainsFunc(config.Feed.Grants, func(grant livefeed.Grant) bool {
		return grant.SourceID == id && !grant.Revoked && activeWindow(grant.NotBefore, grant.ExpiresAt, at)
	})
}

func correlationWorkerVisible(config Config, set crossplatform.MappingSet, at time.Time) bool {
	for _, id := range requiredCorrelationSources(set) {
		if !sourceGrantActive(config, id, at) {
			return false
		}
	}
	return true
}

func correlationOperationSourcesCurrent(config Config, report []correlationOperations, now time.Time) bool {
	for _, item := range report {
		set, ok := config.mapping(item.RootTaskID)
		if !ok {
			return false
		}
		for _, id := range requiredCorrelationSources(set) {
			if sourceGrantActive(config, id, item.CapturedAt) != sourceGrantActive(config, id, now) {
				return false
			}
		}
	}
	return true
}

func (s *Service) operations(w http.ResponseWriter, req *http.Request) {
	c, ok := s.begin(w, req, CapabilityOperations)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(w, req, c) {
		return
	}
	progress, err := s.feed.PreflightProgress(req.Context(), c.grant.Scopes)
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "operations_unavailable")
		return
	}
	assets, err := s.feed.AssetIndexProgress(req.Context(), c.grant.Scopes)
	if err != nil || len(assets) != len(progress) {
		errorJSON(w, http.StatusServiceUnavailable, "operations_unavailable")
		return
	}
	report := operationsReport{
		Schema:                 "catchclaw.runtime-operations/v1",
		ConfigRevision:         c.config.Revision,
		RuntimeStartedAt:       s.startedAt,
		BackgroundEnabled:      c.config.BackgroundPreflightIntervalMS != 0,
		IntervalMS:             c.config.BackgroundPreflightIntervalMS,
		BatchLimit:             c.config.backgroundBatchLimit(),
		AssetBackgroundEnabled: c.config.BackgroundAssetIntervalMS != 0,
		AssetIntervalMS:        c.config.BackgroundAssetIntervalMS,
		Scopes:                 make([]scopeOperations, 0, len(progress)),
	}
	maxAge := time.Duration(c.config.MaxSourceAgeSeconds) * time.Second
	for i, p := range progress {
		a := assets[i]
		if p.Scope != a.Scope {
			errorJSON(w, http.StatusServiceUnavailable, "operations_unavailable")
			return
		}
		item := scopeOperations{ScopeProgress: p, Asset: assetOperations{AssetIndexProgress: a}}
		item.Fresh = operationFresh(p.CapturedAt, p.OldestActiveReceiptAt, p.RelevantSources, p.BlockedSources, maxAge)
		item.Asset.Fresh = operationFresh(a.CapturedAt, a.OldestActiveReceiptAt, a.RelevantSources, a.BlockedSources, maxAge)
		if worker, found := s.workerStatus[p.Scope]; found && report.BackgroundEnabled && preflightWorkerVisible(c.config, p.Scope, p.CapturedAt) {
			item.Worker = &worker
		}
		if worker, found := s.assetWorkerStatus[p.Scope]; found && report.AssetBackgroundEnabled && assetWorkerVisible(c.config, p.Scope, a.CapturedAt) {
			item.Asset.Worker = &worker
		}
		report.Scopes = append(report.Scopes, item)
	}
	// The root and its aggregate progress are disclosed only to an operator
	// who already has both operations and full correlation scope authority.
	for _, set := range c.config.Mappings {
		if c.config.SnapshotLimit != 0 || !c.grant.covers(set) {
			continue
		}
		p, err := s.feed.CorrelationProgress(req.Context(), set)
		if err != nil {
			errorJSON(w, http.StatusServiceUnavailable, "operations_unavailable")
			return
		}
		item := correlationOperations{RootTaskID: set.RootTaskID, CorrelationProgress: p,
			Fresh: operationFresh(p.CapturedAt, p.OldestActiveReceiptAt, p.RequiredSources, p.BlockedSources, maxAge)}
		if worker, found := s.correlationWorkerStatus[set.RootTaskID]; found &&
			c.config.BackgroundCorrelationIntervalMS != 0 && correlationWorkerVisible(c.config, set, p.CapturedAt) {
			item.Worker = &worker
		}
		report.Correlations = append(report.Correlations, item)
	}
	if len(report.Correlations) != 0 {
		enabled := c.config.BackgroundCorrelationIntervalMS != 0
		report.CorrelationBackgroundEnabled = &enabled
		report.CorrelationIntervalMS = &c.config.BackgroundCorrelationIntervalMS
	}
	if !s.current(w, req, c) {
		return
	}
	report.ReviewWritesReady, err = s.control.reviewWritesReady(c.config.Revision, s.digest, c.config.MaxAuditEntries)
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "operations_unavailable")
		return
	}
	// The metadata read is gated by current authority above. Recheck once
	// more before publishing any readiness or scoped progress.
	if !s.current(w, req, c) {
		return
	}
	now := time.Now().UTC()
	if !preflightOperationSourcesCurrent(c.config, progress, now) ||
		!assetOperationSourcesCurrent(c.config, assets, now) ||
		!correlationOperationSourcesCurrent(c.config, report.Correlations, now) {
		errorJSON(w, http.StatusConflict, "source_authority_changed")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

// Re-read the bounded operator configuration before publishing readiness.
// This second check never installs a different configuration: the next
// probe may adopt it and check its own stores and projections.
func (s *Service) readyConfigCurrent(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	config, err := ReadConfig(s.configPath)
	if err != nil || config.Revision != s.config.Revision {
		return false
	}
	digest, err := configDigest(config)
	return err == nil && digest == s.digest && ctx.Err() == nil
}

// Readiness covers availability of the current accepted config and both
// durable stores. Missing coverage is a review hold, not server downtime.
func (s *Service) ready(w http.ResponseWriter, req *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refreshLocked() != nil {
		errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
		return
	}
	if _, err := s.control.reviewWritesReady(s.config.Revision, s.digest, s.config.MaxAuditEntries); err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
		return
	}
	if _, err := s.feed.SourceStates(req.Context(), registeredScopes(s.config)); err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
		return
	}
	if s.config.SnapshotLimit == 0 {
		if _, err := s.feed.PreflightProgress(req.Context(), registeredScopes(s.config)); err != nil {
			errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
			return
		}
		for _, set := range s.config.Mappings {
			if _, err := s.feed.CorrelationProgress(req.Context(), set); err != nil {
				errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
				return
			}
		}
	}
	if _, err := s.feed.AssetIndexProgress(req.Context(), registeredScopes(s.config)); err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
		return
	}
	if !s.readyConfigCurrent(req.Context()) {
		errorJSON(w, http.StatusServiceUnavailable, "runtime_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{"ready"})
}
