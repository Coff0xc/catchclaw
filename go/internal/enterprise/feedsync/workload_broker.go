package feedsync

import (
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	enrollmentSchema  = "catchclaw.ingress-workload/v1"
	authoritySchema   = "catchclaw.ingress-broker/v1"
	leaseSchema       = "catchclaw.ingress-lease/v1"
	maxBrokerDocument = 8192
	maxLifetime       = 5 * time.Minute
)

// The operator controls enrollment. The broker separately supplies its current
// key and a short-lived signed permission, never a credential for the sender.
// The contract digest excludes only the two append-only source withdrawals.
type enrollment struct {
	Schema    string            `json:"schema"`
	Mode      string            `json:"mode"`
	Scope     catalog.Scope     `json:"scope"`
	Connector string            `json:"connector"`
	Contract  string            `json:"contract_digest"`
	Workload  string            `json:"workload_ref"`
	KeyRef    string            `json:"key_ref"`
	BrokerKey ed25519.PublicKey `json:"broker_public_key"`
}

type authority struct {
	Schema     string            `json:"schema"`
	Enrollment string            `json:"enrollment_digest"`
	Generation uint64            `json:"generation"`
	KeyVersion uint64            `json:"key_version"`
	Key        ed25519.PublicKey `json:"public_key"`
	Active     bool              `json:"active"`
	Permit     string            `json:"permit_digest,omitempty"`
}

type lease struct {
	Schema     string    `json:"schema"`
	Enrollment string    `json:"enrollment_digest"`
	Generation uint64    `json:"generation"`
	Version    uint64    `json:"key_version"`
	Action     string    `json:"action"`
	From       time.Time `json:"valid_from"`
	Until      time.Time `json:"valid_until"`
}

type signed[T any] struct {
	Body      T      `json:"body"`
	Signature []byte `json:"signature"`
}

func (s signed[T]) verified(key ed25519.PublicKey) bool {
	body, err := evidence.CanonicalValue(s.Body)
	return err == nil && len(key) == ed25519.PublicKeySize && len(s.Signature) == ed25519.SignatureSize &&
		ed25519.Verify(key, body, s.Signature)
}

// Only fixed filenames are opened under an independently configured root.
// No path, content or provider diagnostic escapes on failure.
func brokerDocument(root *os.Root, name string, dest any) error {
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > maxBrokerDocument ||
		runtime.GOOS != "windows" && before.Mode().Perm()&0077 != 0 {
		return errBrokerOffline
	}
	f, err := root.Open(name)
	if err != nil {
		return errBrokerOffline
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return errBrokerOffline
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBrokerDocument+1))
	if err != nil || int64(len(raw)) != before.Size() {
		return errBrokerOffline
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return errBrokerOffline
	}
	if decode(raw, dest) != nil {
		return errWorkloadDenied
	}
	return nil
}

func (g *workloadGate) authority(root *os.Root) (accessStamp, authority, error) {
	var reg enrollment
	if err := brokerDocument(root, "enrollment.json", &reg); err != nil {
		return accessStamp{}, authority{}, err
	}
	digest, err := evidence.HashValue(reg)
	if err != nil || reg.Schema != enrollmentSchema || reg.Mode != synthetic || reg.Scope != g.scope ||
		reg.Connector != g.connector || reg.Contract != g.contract || !ingest.EvidenceReference(reg.Workload) ||
		!ingest.EvidenceReference(reg.KeyRef) || len(reg.BrokerKey) != ed25519.PublicKeySize {
		return accessStamp{}, authority{}, errWorkloadDenied
	}
	var response signed[authority]
	if err := brokerDocument(root, "current.json", &response); err != nil {
		return accessStamp{}, authority{}, err
	}
	a := response.Body
	if a.Schema != authoritySchema || a.Enrollment != digest || len(a.Key) != ed25519.PublicKeySize || a.Key.Equal(reg.BrokerKey) || !response.verified(reg.BrokerKey) ||
		a.Active && !evidence.IsHash(a.Permit) || !a.Active && a.Permit != "" ||
		a.Generation == 0 || a.Generation > 1<<53-1 || a.KeyVersion == 0 || a.KeyVersion > 1<<53-1 {
		return accessStamp{}, authority{}, errWorkloadDenied
	}
	id, err := evidence.HashValue(a)
	if err != nil {
		return accessStamp{}, authority{}, errWorkloadDenied
	}
	// Pin both the independent registration and its local transport location.
	binding, err := evidence.HashValue([2]string{digest, g.path})
	if err != nil {
		return accessStamp{}, authority{}, errWorkloadDenied
	}
	return accessStamp{Binding: binding, Authority: id, Key: evidence.HashBytes(a.Key),
		Generation: a.Generation, Version: a.KeyVersion, Active: a.Active}, a, nil
}

func (l lease) covers(now time.Time) bool {
	return !now.Before(l.From) && now.Before(l.Until)
}

func (g *workloadGate) permission(root *os.Root, a authority) (lease, error) {
	var doc signed[lease]
	if err := brokerDocument(root, "lease.json", &doc); err != nil {
		return lease{}, err
	}
	l := doc.Body
	digest, err := evidence.HashValue(l)
	if err != nil || digest != a.Permit || l.Schema != leaseSchema || l.Enrollment != a.Enrollment ||
		l.Generation != a.Generation || l.Version != a.KeyVersion || l.Action != g.action() ||
		l.From.Location() != time.UTC || l.Until.Location() != time.UTC ||
		!doc.verified(a.Key) || l.From.IsZero() || !l.Until.After(l.From) || l.Until.Sub(l.From) > maxLifetime {
		return lease{}, errWorkloadDenied
	}
	return l, nil
}

var (
	errBrokerOffline     = errors.New("workload broker unavailable")
	errWorkloadDenied    = errors.New("workload authorization denied")
	errWorkloadChanged   = errors.New("workload authorization changed, retry")
	errWorkloadExpired   = errors.New("workload lease outside its validity window")
	errWorkloadWithdrawn = errors.New("workload authorization withdrawn")
	errWorkloadSync      = errors.New("protected ingestion or journal validation failed")
	errWorkloadOutput    = errors.New("protected report delivery failed")
)
