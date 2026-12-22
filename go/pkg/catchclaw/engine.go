package catchclaw

import (
	"fmt"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/core"
	"github.com/Coff0xc/catchclaw/go/internal/scan"
)

type Option func(*engineOptions)

type engineOptions struct {
	registry *Registry
}

// WithRegistry runs the engine against an explicit module registry.
func WithRegistry(registry *Registry) Option {
	return func(options *engineOptions) {
		if registry != nil {
			options.registry = registry
		}
	}
}

type Engine struct {
	scanner  *scan.Scanner
	registry *Registry
}

// New creates an embeddable scan engine. Without WithRegistry, the engine takes
// a snapshot of the built-in modules at construction time.
func New(cfg Config, options ...Option) *Engine {
	settings := engineOptions{registry: DefaultRegistry()}
	for _, option := range options {
		if option != nil {
			option(&settings)
		}
	}
	if settings.registry == nil {
		settings.registry = DefaultRegistry()
	}
	return &Engine{
		scanner:  scan.NewScannerWithRegistry(cfg.toCore(), settings.registry.inner),
		registry: settings.registry,
	}
}

func (e *Engine) Scan(target Target) (*ScanResult, error) {
	internalTarget, err := target.toCore()
	if err != nil {
		return nil, err
	}
	result := resultFromCore(e.scanner.Scan(internalTarget))
	return result, scanExecutionError(result)
}

func (e *Engine) ScanMany(targets []Target) ([]*ScanResult, error) {
	internalTargets := make([]core.Target, 0, len(targets))
	for index, target := range targets {
		internalTarget, err := target.toCore()
		if err != nil {
			return nil, fmt.Errorf("target %d: %w", index+1, err)
		}
		internalTargets = append(internalTargets, internalTarget)
	}
	results := e.scanner.ScanMulti(internalTargets)
	converted := make([]*ScanResult, 0, len(results))
	var scanErr error
	for _, result := range results {
		convertedResult := resultFromCore(result)
		converted = append(converted, convertedResult)
		if scanErr == nil {
			scanErr = scanExecutionError(convertedResult)
		}
	}
	return converted, scanErr
}

func scanExecutionError(result *ScanResult) error {
	if result == nil || len(result.Errors) == 0 {
		return nil
	}
	return fmt.Errorf("catchclaw: scan incomplete: %s", strings.Join(result.Errors, "; "))
}

func (e *Engine) Registry() *Registry {
	return e.registry
}

func (e *Engine) ModuleCount() int {
	return e.registry.Count()
}
