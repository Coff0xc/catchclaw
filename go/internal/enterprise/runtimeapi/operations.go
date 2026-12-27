package runtimeapi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	bolt "go.etcd.io/bbolt"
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

func registeredScopes(config Config) []ingest.Scope {
	var scopes []ingest.Scope
	for _, source := range config.Feed.Policy.Sources {
		if !slices.Contains(scopes, source.Scope) {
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
	go s.workerLoop(ctx)
}

// Only a successfully adopted config may wake or reset the worker. A disabled
// worker holds no timer and does no checkpoint work.
func (s *Service) resetWorkerLocked() {
	clear(s.workerStatus)
	s.workerNext = 0
	select {
	case s.workerWake <- struct{}{}:
	default:
	}
}

func (s *Service) workerLoop(ctx context.Context) {
	defer close(s.workerDone)
	for ctx.Err() == nil {
		s.mu.Lock()
		interval := time.Duration(s.config.BackgroundPreflightIntervalMS) * time.Millisecond
		s.mu.Unlock()
		var timer *time.Timer
		var tick <-chan time.Time
		if interval > 0 {
			timer = time.NewTimer(interval)
			tick = timer.C
		}
		select {
		case <-ctx.Done():
		case <-s.workerWake:
		case <-tick:
			s.workerStep(ctx)
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// A single scope and a single bounded transaction per tick prevent an
// unbounded catch-up from monopolizing the request publication lock.
func (s *Service) workerStep(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.refreshLocked() != nil || s.config.BackgroundPreflightIntervalMS == 0 {
		return
	}
	scopes := registeredScopes(s.config)
	if len(scopes) == 0 {
		return
	}
	scope := scopes[s.workerNext%len(scopes)]
	s.workerNext = (s.workerNext + 1) % len(scopes)
	result := s.workerStatus[scope]
	result.LastAttemptAt = time.Now().UTC()
	result.Attempts++
	result.Result, result.AppliedBatches = "idle", 0
	applied, err := s.feed.AdvancePreflight(ctx, scope, s.config.backgroundBatchLimit())
	result.LastCompletedAt = time.Now().UTC()
	switch {
	case err != nil:
		// Do not surface source payload, filesystem path, or database errors.
		result.Result = "failed"
		result.FailedAttempts++
	case applied > 0:
		result.Result = "advanced"
		result.AppliedBatches = applied
		result.TotalAppliedBatches += applied
	}
	s.workerStatus[scope] = result
}

type scopeOperations struct {
	livefeed.ScopeProgress
	Fresh  bool          `json:"fresh"`
	Worker *workerResult `json:"worker,omitempty"`
}

type operationsReport struct {
	Schema            string            `json:"schema"`
	BackgroundEnabled bool              `json:"background_enabled"`
	IntervalMS        int               `json:"interval_ms"`
	BatchLimit        int               `json:"batch_limit"`
	Scopes            []scopeOperations `json:"scopes"`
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
	report := operationsReport{
		Schema:            "catchclaw.runtime-operations/v1",
		BackgroundEnabled: c.config.BackgroundPreflightIntervalMS != 0,
		IntervalMS:        c.config.BackgroundPreflightIntervalMS,
		BatchLimit:        c.config.backgroundBatchLimit(),
		Scopes:            make([]scopeOperations, 0, len(progress)),
	}
	maxAge := time.Duration(c.config.MaxSourceAgeSeconds) * time.Second
	for _, p := range progress {
		item := scopeOperations{ScopeProgress: p}
		if p.RelevantSources != 0 && p.BlockedSources == 0 && p.OldestActiveReceiptAt != nil {
			age := p.CapturedAt.Sub(*p.OldestActiveReceiptAt)
			item.Fresh = age >= 0 && age <= maxAge
		}
		if worker, found := s.workerStatus[p.Scope]; found && report.BackgroundEnabled {
			item.Worker = &worker
		}
		report.Scopes = append(report.Scopes, item)
	}
	if s.current(w, req, c) {
		writeJSON(w, http.StatusOK, report)
	}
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
	if err := s.control.db.View(func(tx *bolt.Tx) error {
		record, err := loadControl(tx)
		if err == nil && (record.Revision != s.config.Revision || record.Digest != s.digest) {
			return errors.New("runtime control config mismatch")
		}
		return err
	}); err != nil {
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
	}
	writeJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{"ready"})
}
