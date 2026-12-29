// Package workbench presents synthetic Go reports in local workspaces.
package workbench

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	schema     = "catchclaw.workbench-input/v1"
	maxReports = 32
	maxTotal   = 32 << 20
)

type manifest struct {
	Schema  string   `json:"schema"`
	Mode    string   `json:"mode"`
	Reports []string `json:"reports"`
}

type Workspace struct {
	Mode      string              `json:"mode"`
	Cases     []Case              `json:"cases"`
	Artifacts map[string]Artifact `json:"-"`
}

// Check keeps the existing manifest JSON envelope byte-compatible for
// unchanged cases. The API additionally exposes the separate lifecycle axes.
func (w Workspace) Check() Workspace {
	w.Cases = slices.Clone(w.Cases)
	for i := range w.Cases {
		w.Cases[i].Lifecycle = nil
	}
	return w
}

type Artifact struct {
	ID       string
	Filename string
	Raw      json.RawMessage
	digest   string // Canonical input digest. The original bytes stay intact.
}

type Scope struct {
	TenantID string `json:"tenant_id"`
	Region   string `json:"region"`
	ingest.Scope
}

type Summary struct {
	ID           string           `json:"id"`
	Kind         string           `json:"kind"`
	Subject      string           `json:"subject"`
	Context      string           `json:"context,omitempty"`
	Owner        string           `json:"owner,omitempty"`
	Scope        Scope            `json:"scope"`
	Decision     string           `json:"decision"`
	At           time.Time        `json:"at"`
	Reviewed     bool             `json:"reviewed"`
	Lifecycle    *risk.Projection `json:"lifecycle,omitempty"`
	AdvisoryHold *advisoryHold    `json:"advisory_hold,omitempty"`
}

type Case struct {
	Summary
	Events             []Event `json:"events"`
	advisoryReissuedAt time.Time
}

type Event struct {
	At          time.Time   `json:"at"`
	KnownAt     time.Time   `json:"known_at"`
	Owner       string      `json:"owner,omitempty"`
	Decision    string      `json:"decision"`
	Reasons     []string    `json:"reasons"`
	Facts       []Fact      `json:"facts"`
	Evidence    []Reference `json:"evidence"`
	Coverage    []Coverage  `json:"coverage"`
	Artifact    string      `json:"artifact"`
	Filename    string      `json:"filename"`
	Review      *Review     `json:"review,omitempty"`
	refund      *refundAmounts
	legacyOwner string // Reconstruct earlier journal entries, never grant current authority.
	signal      risk.Signal
	prior       []risk.Signal
	checkpoints []caseCheckpoint
}

type Fact struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type Reference struct {
	Role        string `json:"role,omitempty"`
	Observation string `json:"observation"`
	Run         string `json:"run"`
	Revision    string `json:"revision,omitempty"`
}

type Coverage struct {
	Role  string `json:"role"`
	State string `json:"state"`
}

type Review struct {
	KernelCaseID     string    `json:"kernel_case_id"`
	ChangeRef        string    `json:"change_ref"`
	AppliedAt        time.Time `json:"applied_at"`
	Baseline         string    `json:"baseline"`
	Readback         string    `json:"readback"`
	FollowUp         string    `json:"follow_up,omitempty"`
	CloseRecommended bool      `json:"close_recommended"`
	Checks           []Check   `json:"checks"`
}

type Check struct {
	Label    string     `json:"label"`
	State    string     `json:"state"`
	Reason   string     `json:"reason,omitempty"`
	Evidence *Reference `json:"evidence,omitempty"`
}

type caseKey struct {
	Scope   Scope
	Kind    string
	Subject string
	Context string
	Binding string
	Route   string
	Slot    string
	Origin  ingest.SupplyComponent
}

func (k caseKey) id() (string, error) {
	id, err := evidence.HashValue(k)
	return strings.TrimPrefix(id, evidence.HashPrefix), err
}

type entry struct {
	key   caseKey
	owner string
	event Event
}

func Load(dir string) (Workspace, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Workspace{}, err
	}
	defer root.Close()
	raw, err := readRegular(root, "workspace.json")
	if err != nil {
		return Workspace{}, err
	}
	var m manifest
	if err := ingest.DecodeDocument(raw, &m); err != nil {
		return Workspace{}, fmt.Errorf("decode workspace.json: %w", err)
	}
	if m.Schema != schema || m.Mode != "synthetic" || len(m.Reports) == 0 || len(m.Reports) > maxReports {
		return Workspace{}, fmt.Errorf("workspace must declare 1 to 32 synthetic reports using %s", schema)
	}
	w := Workspace{Mode: m.Mode, Artifacts: make(map[string]Artifact), Cases: []Case{}}
	byCase := map[caseKey]int{}
	names := map[string]bool{}
	total := 0
	for i, name := range m.Reports {
		key := strings.ToLower(name)
		if name == "" || filepath.Base(name) != name || filepath.Ext(name) != ".json" || strings.ContainsAny(name, `:/\`) ||
			!ingest.EvidenceReference(name) || key == "workspace.json" || names[key] {
			return Workspace{}, fmt.Errorf("invalid or duplicate report filename in workspace manifest")
		}
		names[key] = true
		raw, err := readRegular(root, name)
		if err != nil {
			return Workspace{}, err
		}
		total += len(raw)
		if total > maxTotal {
			return Workspace{}, fmt.Errorf("workspace reports exceed 32 MiB")
		}
		digest, err := evidence.HashJSON(raw)
		if err != nil || !utf8.Valid(raw) || !json.Valid(raw) {
			return Workspace{}, fmt.Errorf("report %s: expected one unambiguous JSON document", name)
		}
		a := Artifact{ID: "r" + strconv.Itoa(i+1), Filename: name, Raw: raw, digest: digest}
		rows, err := decodeArtifact(a)
		if err != nil {
			return Workspace{}, fmt.Errorf("report %s: %w", name, err)
		}
		if len(rows) > 0 {
			if err := validateEntries(rows); err != nil {
				return Workspace{}, fmt.Errorf("report %s: %w", name, err)
			}
		}
		w.Artifacts[a.ID] = a
		for _, row := range rows {
			if err := w.add(byCase, row); err != nil {
				return Workspace{}, fmt.Errorf("report %s: %w", name, err)
			}
		}
	}
	w.finish()
	return w, nil
}

func readRegular(root *os.Root, name string) ([]byte, error) {
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must open as a regular file", name)
	}
	return ingest.ReadBounded(f)
}

func (w *Workspace) add(index map[caseKey]int, row entry) error {
	k, event := row.key, row.event
	if event.Review == nil {
		event.legacyOwner = row.owner
	}
	event.Owner = event.citedOwner(k.Kind, row.owner)
	if k.Scope.TenantID == "" || k.Scope.Region == "" || k.Scope.Environment == "" || k.Scope.Connector == "" ||
		k.Subject == "" || event.At.IsZero() || event.KnownAt.Before(event.At) || event.Decision == "" {
		return fmt.Errorf("case is missing scope, identity, cutoff or decision")
	}
	if i, ok := index[k]; ok {
		w.Cases[i].Events = append(w.Cases[i].Events, event)
		return nil
	}
	id, err := k.id()
	if err != nil {
		return err
	}
	index[k] = len(w.Cases)
	w.Cases = append(w.Cases, Case{Summary: Summary{ID: id, Kind: k.Kind,
		Subject: k.Subject, Context: k.Context, Scope: k.Scope}, Events: []Event{event}})
	return nil
}

func (w *Workspace) finish() []advisoryView {
	for i := range w.Cases {
		c := &w.Cases[i]
		slices.SortFunc(c.Events, func(a, b Event) int {
			if order := cmp.Or(b.At.Compare(a.At), b.KnownAt.Compare(a.KnownAt)); order != 0 {
				return order
			}
			// For tied compatible evidence, show the independent review first.
			if (a.Review == nil) != (b.Review == nil) {
				if a.Review == nil {
					return 1
				}
				return -1
			}
			return cmp.Compare(w.Artifacts[a.Artifact].digest, w.Artifacts[b.Artifact].digest)
		})
		owner, projection, decision := projectEvents(c.Kind, c.Events)
		c.At, c.Owner = c.Events[0].At, owner
		c.Reviewed = slices.ContainsFunc(c.Events, func(e Event) bool { return e.Review != nil })
		c.Lifecycle, c.Decision = &projection, decision
		c.AdvisoryHold = nil
	}
	groups := w.applyAdvisoryHolds()
	slices.SortFunc(w.Cases, func(a, b Case) int {
		return cmp.Or(b.At.Compare(a.At), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Subject, b.Subject), cmp.Compare(a.ID, b.ID))
	})
	return groups
}
