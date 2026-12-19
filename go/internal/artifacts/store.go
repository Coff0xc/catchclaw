package artifacts

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/internal/core"
)

const (
	RecordVersion = 1
	maxRecordSize = 64 << 20
)

var runIDPattern = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$`)

type Summary struct {
	Targets         int    `json:"targets"`
	Findings        int    `json:"findings"`
	Confirmed       int    `json:"confirmed"`
	Signals         int    `json:"signals"`
	RiskScore       int    `json:"risk_score"`
	HighestSeverity string `json:"highest_severity,omitempty"`
}

type Record struct {
	Version     int                `json:"version"`
	ID          string             `json:"id"`
	CreatedAt   string             `json:"created_at"`
	ToolVersion string             `json:"tool_version"`
	Summary     Summary            `json:"summary"`
	Results     []*core.ScanResult `json:"results"`
}

type Entry struct {
	ID          string `json:"id"`
	CreatedAt   string `json:"created_at"`
	ToolVersion string `json:"tool_version"`
	Summary
}

type Store struct {
	root string
}

func Open(dir string) (*Store, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, fmt.Errorf("artifact store directory is required")
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve artifact store: %w", err)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create artifact store: %w", err)
	}
	return &Store{root: root}, nil
}

func DefaultDir() string {
	if configured := strings.TrimSpace(os.Getenv("CATCHCLAW_STORE")); configured != "" {
		return configured
	}
	if configDir, err := os.UserConfigDir(); err == nil && configDir != "" {
		return filepath.Join(configDir, "catchclaw", "runs")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".catchclaw", "runs")
	}
	return filepath.Join(".", ".catchclaw-runs")
}

func (s *Store) Root() string {
	if s == nil {
		return ""
	}
	return s.root
}

func (s *Store) Save(results []*core.ScanResult) (*Record, string, error) {
	if s == nil || s.root == "" {
		return nil, "", fmt.Errorf("artifact store is not open")
	}
	if len(results) == 0 {
		return nil, "", fmt.Errorf("no scan results to save")
	}
	now := time.Now().UTC()
	id, err := newRunID(now)
	if err != nil {
		return nil, "", err
	}
	record := &Record{
		Version:     RecordVersion,
		ID:          id,
		CreatedAt:   now.Format(time.RFC3339Nano),
		ToolVersion: buildinfo.Version,
		Summary:     summarize(results),
		Results:     results,
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("encode run record: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxRecordSize {
		return nil, "", fmt.Errorf("run record exceeds %d bytes", maxRecordSize)
	}
	path := filepath.Join(s.root, id+".json")
	if err := writeAtomic(path, data); err != nil {
		return nil, "", err
	}
	return record, path, nil
}

func (s *Store) List() ([]Entry, error) {
	if s == nil || s.root == "" {
		return nil, fmt.Errorf("artifact store is not open")
	}
	files, err := os.ReadDir(s.root)
	if err != nil {
		return nil, fmt.Errorf("list artifact store: %w", err)
	}
	entries := make([]Entry, 0, len(files))
	for _, file := range files {
		if file.IsDir() || strings.HasPrefix(file.Name(), ".") || strings.ToLower(filepath.Ext(file.Name())) != ".json" {
			continue
		}
		id := strings.TrimSuffix(file.Name(), filepath.Ext(file.Name()))
		record, err := s.Load(id)
		if err != nil {
			return nil, err
		}
		entries = append(entries, Entry{
			ID:          record.ID,
			CreatedAt:   record.CreatedAt,
			ToolVersion: record.ToolVersion,
			Summary:     record.Summary,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].CreatedAt == entries[j].CreatedAt {
			return entries[i].ID > entries[j].ID
		}
		return entries[i].CreatedAt > entries[j].CreatedAt
	})
	return entries, nil
}

func (s *Store) Load(id string) (*Record, error) {
	if s == nil || s.root == "" {
		return nil, fmt.Errorf("artifact store is not open")
	}
	if !runIDPattern.MatchString(id) {
		return nil, fmt.Errorf("invalid run ID %q", id)
	}
	path := filepath.Join(s.root, id+".json")
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open run %s: %w", id, err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxRecordSize+1))
	if err != nil {
		return nil, fmt.Errorf("read run %s: %w", id, err)
	}
	if len(data) > maxRecordSize {
		return nil, fmt.Errorf("run %s exceeds %d bytes", id, maxRecordSize)
	}
	var record Record
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, fmt.Errorf("decode run %s: %w", id, err)
	}
	if record.Version != RecordVersion {
		return nil, fmt.Errorf("run %s uses unsupported version %d", id, record.Version)
	}
	if record.ID != id {
		return nil, fmt.Errorf("run file %s contains mismatched ID %q", id, record.ID)
	}
	return &record, nil
}

func newRunID(now time.Time) (string, error) {
	random := make([]byte, 6)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate run ID: %w", err)
	}
	return now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(random), nil
}

func summarize(results []*core.ScanResult) Summary {
	summary := Summary{Targets: len(results)}
	findings := make([]core.Finding, 0)
	highest := core.Info
	for _, result := range results {
		if result == nil {
			continue
		}
		summary.Findings += len(result.Findings)
		summary.Confirmed += result.CountConfirmed()
		for _, finding := range result.Findings {
			findings = append(findings, finding)
			if finding.Severity > highest {
				highest = finding.Severity
			}
		}
	}
	summary.Signals = summary.Findings - summary.Confirmed
	summary.RiskScore = core.RiskScoreForFindings(findings)
	if len(findings) > 0 {
		summary.HighestSeverity = strings.ToLower(highest.String())
	}
	return summary
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".run-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary run file: %w", err)
	}
	tempPath := temp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("set run file permissions: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write run file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync run file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close run file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("publish run file: %w", err)
	}
	cleanup = false
	return nil
}
