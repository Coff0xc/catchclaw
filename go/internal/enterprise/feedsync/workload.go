package feedsync

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	authorityReserve     = 2 << 10
	accessFrameSchema    = "catchclaw.ingress-authority-frame/v1"
	protectedFrameSchema = "catchclaw.ingress-protected-frame/v1"
)

// accessStamp is a monotone record of the observed public authority. It
// carries no lease, signature, key material, filesystem path or bearer data.
type accessStamp struct {
	Binding    string `json:"binding_digest"`
	Authority  string `json:"authority_digest"`
	Key        string `json:"key_digest"`
	Generation uint64 `json:"generation"`
	Version    uint64 `json:"key_version"`
	Active     bool   `json:"active"`
}

func (a *accessStamp) advances(old *accessStamp) bool {
	if a == nil || !evidence.IsHash(a.Binding) || !evidence.IsHash(a.Authority) || !evidence.IsHash(a.Key) ||
		a.Generation == 0 || a.Version == 0 || a.Generation > 1<<53-1 || a.Version > 1<<53-1 {
		return false
	}
	return old == nil || a.Binding == old.Binding && a.Generation > old.Generation && a.Authority != old.Authority &&
		a.Version >= old.Version && (a.Version == old.Version) == (a.Key == old.Key)
}

func (f frame) permittedBy(prev frame) bool {
	if prev.Workload == nil {
		return f.Schema == frameSchema && f.Workload == nil
	}
	return f.Schema == protectedFrameSchema && f.Workload != nil && f.Workload.Active && *f.Workload == *prev.Workload
}

// WorkloadEvent is safe to retain in local operational logs. A successful
// broker check does not grant access to a missing or withdrawn source.
type WorkloadEvent struct {
	Schema     string    `json:"schema"`
	Action     string    `json:"action"`
	Outcome    string    `json:"outcome"`
	At         time.Time `json:"at"`
	Generation uint64    `json:"generation,omitempty"`
	Version    uint64    `json:"key_version,omitempty"`
}

type workloadGate struct {
	path                          string
	status                        bool
	now                           func() time.Time
	state                         *os.Root
	j                             *journal
	scope                         catalog.Scope
	connector, contract, document string
	readContract                  func() ([]byte, error)
	checked, observed             bool
}

func (g *workloadGate) action() string {
	if g.status {
		return "ingress.status"
	}
	return "ingress.receive"
}

func (g *workloadGate) open(root *os.Root, j *journal, c Contract) error {
	contract, err := c.identity(&[2]revocation{})
	if err != nil || j.last.Frame.Sequence > 0 && j.last.Frame.ContractDigest != contract || g.status && j.last.Frame.At.IsZero() {
		return errWorkloadDenied
	}
	g.scope, g.connector, g.contract = c.scope(), c.Inventory.Scope.Connector, contract
	g.state, g.j = root, j
	return g.recheck()
}

// Even a denied request can be the first observation of a newer withdrawal
// or rotation. Persist that fact without accepting a page, grant or timestamp.
// The same no-overwrite sequence serializes authority and delivery commits.
func (g *workloadGate) observe(a accessStamp) error {
	last := g.j.last
	old := last.Frame.Workload
	if old != nil && *old == a {
		g.observed = true
		return nil
	}
	if !a.advances(old) {
		return errWorkloadDenied
	}
	f := frame{Schema: accessFrameSchema, Sequence: last.Frame.Sequence + 1, Previous: last.Digest,
		ContractDigest: g.contract, At: last.Frame.At, KnownAt: last.Frame.KnownAt,
		Revocations: last.Frame.Revocations, Pages: []Page{}, Workload: &a}
	if !f.follows(last) || g.j.publish(g.state, f, nil) != nil {
		return errWorkloadSync
	}
	g.observed = true
	if g.checked {
		return errWorkloadChanged
	}
	return nil
}

// Read the broker afresh at intake, immediately before linking a staged
// page and again before releasing the already encoded report. A renewal in
// flight must retry, even when the new grant has the same privileges.
func (g *workloadGate) recheck() error {
	root, err := os.OpenRoot(g.path)
	if err != nil {
		return errBrokerOffline
	}
	defer root.Close()
	first, auth, err := g.authority(root)
	if err != nil {
		return err
	}
	if err := g.observe(first); err != nil {
		return err
	}
	// Stop ordinary access when there is no capacity to retain a newer
	// authorization floor. A withdrawal may itself use the reserved slot.
	if !auth.Active {
		return errWorkloadWithdrawn
	}
	if g.j.last.Frame.Sequence >= maxFrames || g.j.bytes > ingest.MaxInputBytes-authorityReserve {
		return errWorkloadSync
	}
	permit, err := g.permission(root, auth)
	if err != nil {
		return err
	}
	if !permit.covers(g.now()) {
		return errWorkloadExpired
	}
	raw, err := g.readContract()
	if err != nil || evidence.HashBytes(raw) != g.document {
		return errWorkloadChanged
	}
	current, _, err := g.authority(root)
	if err != nil {
		return err
	}
	if first != current {
		if err := g.observe(current); err != nil {
			return err
		}
		return errWorkloadChanged
	}
	// Detect a partial handoff when only the lease has been replaced.
	repeated, err := g.permission(root, auth)
	if err != nil {
		return err
	}
	if repeated != permit {
		return errWorkloadChanged
	}
	info, err := root.Stat(".")
	if err != nil {
		return errBrokerOffline
	}
	live, err := os.Lstat(g.path)
	if err != nil || !live.IsDir() || !os.SameFile(info, live) {
		return errBrokerOffline
	}
	if _, err := g.state.Lstat(frameName(g.j.last.Frame.Sequence + 1)); !errors.Is(err, os.ErrNotExist) {
		return errWorkloadChanged
	}
	if !permit.covers(g.now()) {
		return errWorkloadExpired
	}
	g.checked = true
	return nil
}

// ReceiveProtected is the sole protected public entry point. Always use the
// real wall clock for permissions, independent of historical data cutoffs.
// Errors are deliberately collapsed to fixed classes for local operators.
func ReceiveProtected(root *os.Root, readContract func() ([]byte, error), delivery []byte, at, known time.Time, directory string, statusOnly bool, output io.Writer) (WorkloadEvent, error) {
	g := workloadGate{path: directory, status: statusOnly, now: time.Now, readContract: readContract}
	err := g.receive(root, delivery, at, known, output)
	event := WorkloadEvent{Schema: "catchclaw.ingress-access-event/v1", Action: g.action(), At: time.Now().UTC()}
	if g.observed && g.j != nil && g.j.last.Frame.Workload != nil {
		a := g.j.last.Frame.Workload
		event.Generation, event.Version = a.Generation, a.Version
	}
	switch err {
	case nil:
		event.Outcome = "reported"
	case errBrokerOffline:
		event.Outcome = "unavailable"
	case errWorkloadExpired:
		event.Outcome = "expired"
	case errWorkloadWithdrawn:
		event.Outcome = "withdrawn"
	case errWorkloadDenied:
		event.Outcome = "denied"
	case errWorkloadChanged:
		event.Outcome = "changed"
	case errWorkloadOutput:
		event.Outcome = "output_failed"
	default:
		event.Outcome = "ingest_failed"
		err = errWorkloadSync
	}
	return event, err
}

func (g *workloadGate) receive(root *os.Root, delivery []byte, at, known time.Time, output io.Writer) error {
	if g.path == "" || g.path == "-" || output == nil || g.readContract == nil {
		return errWorkloadDenied
	}
	path, err := filepath.Abs(g.path)
	vol := filepath.VolumeName(path)
	if err != nil || strings.HasPrefix(vol, "\\\\") || strings.HasPrefix(vol, "//") || strings.Contains(path[len(vol):], ":") {
		return errWorkloadDenied
	}
	g.path = path
	contract, err := g.readContract()
	if err != nil {
		return errWorkloadSync
	}
	g.document = evidence.HashBytes(contract)
	result, err := syncPages(root, contract, delivery, at, known, g)
	if err != nil {
		return err
	}
	var payload bytes.Buffer
	enc := json.NewEncoder(&payload)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		return errWorkloadSync
	}
	if err := g.recheck(); err != nil {
		return err
	}
	if n, err := output.Write(payload.Bytes()); err != nil || n != payload.Len() {
		return errWorkloadOutput
	}
	return nil
}
