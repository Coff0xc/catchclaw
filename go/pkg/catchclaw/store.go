package catchclaw

import (
	"fmt"

	"github.com/Coff0xc/catchclaw/go/internal/artifacts"
	"github.com/Coff0xc/catchclaw/go/internal/core"
)

type RunSummary struct {
	Targets         int    `json:"targets"`
	Findings        int    `json:"findings"`
	Confirmed       int    `json:"confirmed"`
	Signals         int    `json:"signals"`
	RiskScore       int    `json:"risk_score"`
	HighestSeverity string `json:"highest_severity,omitempty"`
}

type RunRecord struct {
	Version     int           `json:"version"`
	ID          string        `json:"id"`
	CreatedAt   string        `json:"created_at"`
	ToolVersion string        `json:"tool_version"`
	Summary     RunSummary    `json:"summary"`
	Results     []*ScanResult `json:"results"`
}

type RunEntry struct {
	ID          string `json:"id"`
	CreatedAt   string `json:"created_at"`
	ToolVersion string `json:"tool_version"`
	RunSummary
}

type RunStore struct {
	inner *artifacts.Store
}

func OpenRunStore(dir string) (*RunStore, error) {
	store, err := artifacts.Open(dir)
	if err != nil {
		return nil, err
	}
	return &RunStore{inner: store}, nil
}

func DefaultRunStoreDir() string {
	return artifacts.DefaultDir()
}

func (s *RunStore) Root() string {
	if s == nil || s.inner == nil {
		return ""
	}
	return s.inner.Root()
}

func (s *RunStore) Save(results []*ScanResult) (*RunRecord, string, error) {
	if s == nil || s.inner == nil {
		return nil, "", fmt.Errorf("run store is not open")
	}
	converted := make([]*core.ScanResult, 0, len(results))
	for index, result := range results {
		internalResult, err := resultToCore(result)
		if err != nil {
			return nil, "", fmt.Errorf("result %d: %w", index+1, err)
		}
		converted = append(converted, internalResult)
	}
	record, path, err := s.inner.Save(converted)
	if err != nil {
		return nil, "", err
	}
	return runRecordFromInternal(record), path, nil
}

func (s *RunStore) List() ([]RunEntry, error) {
	if s == nil || s.inner == nil {
		return nil, fmt.Errorf("run store is not open")
	}
	entries, err := s.inner.List()
	if err != nil {
		return nil, err
	}
	converted := make([]RunEntry, 0, len(entries))
	for _, entry := range entries {
		converted = append(converted, RunEntry{
			ID:          entry.ID,
			CreatedAt:   entry.CreatedAt,
			ToolVersion: entry.ToolVersion,
			RunSummary: RunSummary{
				Targets:         entry.Targets,
				Findings:        entry.Findings,
				Confirmed:       entry.Confirmed,
				Signals:         entry.Signals,
				RiskScore:       entry.RiskScore,
				HighestSeverity: entry.HighestSeverity,
			},
		})
	}
	return converted, nil
}

func (s *RunStore) Load(id string) (*RunRecord, error) {
	if s == nil || s.inner == nil {
		return nil, fmt.Errorf("run store is not open")
	}
	record, err := s.inner.Load(id)
	if err != nil {
		return nil, err
	}
	return runRecordFromInternal(record), nil
}

func runRecordFromInternal(record *artifacts.Record) *RunRecord {
	converted := &RunRecord{
		Version:     record.Version,
		ID:          record.ID,
		CreatedAt:   record.CreatedAt,
		ToolVersion: record.ToolVersion,
		Summary: RunSummary{
			Targets:         record.Summary.Targets,
			Findings:        record.Summary.Findings,
			Confirmed:       record.Summary.Confirmed,
			Signals:         record.Summary.Signals,
			RiskScore:       record.Summary.RiskScore,
			HighestSeverity: record.Summary.HighestSeverity,
		},
		Results: make([]*ScanResult, 0, len(record.Results)),
	}
	for _, result := range record.Results {
		converted.Results = append(converted.Results, resultFromCore(result))
	}
	return converted
}
