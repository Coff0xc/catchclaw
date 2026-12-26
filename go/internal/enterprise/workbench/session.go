package workbench

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

//go:embed sample/*.json
var samples embed.FS

// Readers keep an immutable snapshot, including the original report bytes.
// Only writers serialize. A failed batch never publishes any of its entries.
type session struct {
	interactive    bool
	timelineActive bool
	mu             sync.RWMutex
	current        snapshot
	db             *bolt.DB
	access         accessControl
	checks         *dispatch.Engine
	checkState     dispatch.Snapshot
	checkError     bool
	ticketQueue    *ticket.WorkspaceQueue
}

type snapshot struct {
	Workspace
	runs           map[string][]reviewRun
	byID           map[string]*Case
	summaries      []Summary
	summaryJSON    *summaryEncoding
	rows           []entry
	assignments    map[string]assignment
	history        map[string][]assignment
	audit          []activity
	sequence       uint64
	head           string
	analyses       map[string]analysis
	refunds        map[string][]refundRecord
	refundBytes    int
	exceptions     map[string]exceptionLedger
	inbox          inbox
	caseExercise   caseExerciseHistory
	shiftHistory   shiftPublications
	drafts         draftLog
	dispatchDigest string
}

func indexWorkspace(w Workspace, rows []entry) snapshot {
	s := snapshot{Workspace: w, rows: rows, byID: make(map[string]*Case), summaries: make([]Summary, 0, len(w.Cases))}
	for i := range w.Cases {
		c := &w.Cases[i]
		s.byID[c.ID] = c
		s.summaries = append(s.summaries, c.Summary)
	}
	// The interactive importer owns these immutable rows. A static workspace
	// supplied by a caller can still have externally held pointers.
	if rows != nil && len(s.summaries) >= 64 && len(s.summaries) <= 2048 {
		s.summaryJSON = &summaryEncoding{}
	}
	return s
}

func (s *session) read() snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current
}

type receipt struct {
	Added   int `json:"added"`
	Skipped int `json:"skipped"`
	Reports int `json:"reports"`
	Cases   int `json:"cases"`
}

func (s *session) publish(files []Artifact, p principal, action string) (receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.publishLocked(files, p, action)
}

func (s *session) publishLocked(files []Artifact, p principal, action string) (receipt, error) {
	next, err := s.current.merge(files)
	if err != nil {
		return receipt{}, err
	}
	if !s.inScope(next) {
		return receipt{}, outsideImportScope()
	}
	added := len(next.Artifacts) - len(s.current.Artifacts)
	if err := s.commit(next, logChange(p, action, "", "")); err != nil {
		return receipt{}, err
	}
	return receipt{added, len(files) - added, len(next.Artifacts), len(next.Cases)}, nil
}

func (old snapshot) merge(files []Artifact) (snapshot, error) {
	return old.mergeSelection(files, nil)
}

func (old snapshot) mergeSelection(files []Artifact, selected map[string]bool) (snapshot, error) {
	positions := make(map[string]int, len(files))
	w := Workspace{Mode: "synthetic", Artifacts: make(map[string]Artifact)}
	rows := append([]entry(nil), old.rows...)
	seen := map[string]bool{}
	total := 0
	for id, a := range old.Artifacts {
		w.Artifacts[id] = a
		seen[a.digest] = true
		total += len(a.Raw)
	}
	for i, a := range files {
		if !utf8.Valid(a.Raw) || !json.Valid(a.Raw) {
			return old, &importProblem{"json", i + 1, fmt.Errorf("%s: expected a single UTF-8 JSON report", a.Filename)}
		}
		digest, err := evidence.HashJSON(a.Raw)
		if err != nil {
			return old, &importProblem{"json", i + 1, fmt.Errorf("%s: ambiguous JSON", a.Filename)}
		}
		if selected != nil {
			selected[digest] = true
		}
		if seen[digest] {
			continue
		}
		total += len(a.Raw)
		if len(w.Artifacts) >= maxReports || total > maxTotal || len(a.Raw) > ingest.MaxInputBytes {
			return old, &importProblem{"capacity", i + 1, fmt.Errorf("session limit is 32 reports, 8 MiB each and 32 MiB total")}
		}
		a.ID, a.digest = "r"+strconv.Itoa(len(w.Artifacts)+1), digest
		positions[a.ID] = i + 1
		entries, err := decodeArtifact(a)
		if err != nil {
			return old, &importProblem{"report", i + 1, fmt.Errorf("%s: %.200s", a.Filename, err.Error())}
		}
		if err := validateEntries(entries); err != nil {
			return old, &importProblem{"conflict", i + 1, fmt.Errorf("%s: %w", a.Filename, err)}
		}
		seen[digest], w.Artifacts[a.ID] = true, a
		rows = append(rows, entries...)
	}
	index := map[caseKey]int{}
	for _, row := range rows {
		if err := w.add(index, row); err != nil {
			return old, &importProblem{"conflict", positions[row.event.Artifact], fmt.Errorf("%s: %w", row.event.Filename, err)}
		}
	}
	w.finish()
	next := indexWorkspace(w, rows)
	next.runs = old.runs
	next.assignments, next.history = old.assignments, old.history
	next.retireOwnerAssignments(old.byID)
	next.audit, next.sequence, next.head = old.audit, old.sequence, old.head
	next.analyses = old.analyses
	next.refunds, next.refundBytes = old.refunds, old.refundBytes
	next.dispatchDigest = old.dispatchDigest
	next.inbox = old.inbox
	next.caseExercise = old.caseExercise
	next.shiftHistory = old.shiftHistory
	next.drafts = old.drafts
	next.exceptions = old.exceptions
	return next, nil
}

func sampleReports() ([]Artifact, error) {
	raw, err := samples.ReadFile("sample/workspace.json")
	if err != nil {
		return nil, err
	}
	var m manifest
	if err := ingest.DecodeDocument(raw, &m); err != nil || m.Schema != schema || m.Mode != "synthetic" {
		return nil, fmt.Errorf("invalid sample manifest")
	}
	var files []Artifact
	for _, name := range m.Reports {
		data, err := samples.ReadFile("sample/" + name)
		if err != nil {
			return nil, err
		}
		files = append(files, Artifact{Filename: name, Raw: data})
	}
	return files, nil
}

func uploadedReports(res http.ResponseWriter, req *http.Request) ([]Artifact, error) {
	req.Body = http.MaxBytesReader(res, req.Body, maxTotal+(1<<20))
	reader, err := req.MultipartReader()
	if err != nil {
		return nil, &importProblem{"format", 0, fmt.Errorf("expected a multipart report upload")}
	}
	var files []Artifact
	for {
		part, err := reader.NextPart()
		if err == io.EOF && len(files) > 0 {
			return files, nil
		}
		if err != nil || len(files) >= maxReports {
			return nil, &importProblem{"capacity", 0, fmt.Errorf("expected 1 to 32 JSON reports, up to 32 MiB total")}
		}
		name := part.FileName()
		if part.FormName() != "reports" || len(name) > 255 || strings.ContainsAny(name, ":/\\") ||
			!strings.HasSuffix(strings.ToLower(name), ".json") || !utf8.ValidString(name) {
			return nil, &importProblem{"format", len(files) + 1, fmt.Errorf("select .json report files")}
		}
		raw, err := ingest.ReadBounded(part)
		if err != nil {
			return nil, &importProblem{"size", len(files) + 1, fmt.Errorf("%s: cannot read report, limit 8 MiB", name)}
		}
		files = append(files, Artifact{Filename: name, Raw: raw})
	}
}
