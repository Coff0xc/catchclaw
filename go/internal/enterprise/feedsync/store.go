package feedsync

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	frameSchema = "catchclaw.ingress-sync-frame/v1"
	maxFrames   = 256
	stagePrefix = ".ingress-stage-"
)

type revocation struct {
	RevokedAt time.Time `json:"revoked_at,omitzero"`
	KnownAt   time.Time `json:"known_at,omitzero"`
}

type frame struct {
	Schema         string        `json:"schema"`
	Sequence       int           `json:"sequence"`
	Previous       string        `json:"previous"`
	ContractDigest string        `json:"contract_digest"`
	At             time.Time     `json:"at"`
	KnownAt        time.Time     `json:"known_at"`
	Revocations    [2]revocation `json:"revocations"`
	Pages          []Page        `json:"pages"`
	Workload       *accessStamp  `json:"workload,omitempty"`
}

type entry struct {
	Frame  frame  `json:"frame"`
	Digest string `json:"digest"`
}

type journal struct {
	last     entry
	bytes    int
	receipts []Receipt
}

// Sync accepts native source pages only. The operator supplies the root,
// contract and clocks independently. All pages in this delivery receive the
// same local timestamp. The immutable journal stores no supplied decisions.
func Sync(root *os.Root, contractRaw, deliveryRaw []byte, at, knownAt time.Time) (Report, error) {
	return syncPages(root, contractRaw, deliveryRaw, at, knownAt, nil)
}

func syncPages(root *os.Root, contractRaw, deliveryRaw []byte, at, knownAt time.Time, gate *workloadGate) (Report, error) {
	if root == nil {
		return Report{}, errors.New("dedicated ingress state directory required")
	}
	var c Contract
	var d Delivery
	if err := decode(contractRaw, &c); err != nil {
		return Report{}, err
	}
	if err := decode(deliveryRaw, &d); err != nil {
		return Report{}, err
	}
	if d.Schema != DeliverySchema || d.Mode != synthetic || d.Pages == nil || len(d.Pages) > maxPages {
		return Report{}, errors.New("expected a bounded synthetic delivery")
	}
	r, err := newReceiver(c, at, knownAt)
	if err != nil {
		return Report{}, err
	}
	j, err := loadJournal(root, gate != nil)
	if err != nil {
		return Report{}, err
	}
	if gate != nil {
		if err := gate.open(root, &j, c); err != nil {
			return Report{}, err
		}
	}
	next, err := r.nextFrame(j.last)
	if err != nil {
		return Report{}, err
	}
	if gate != nil && gate.status && (len(d.Pages) != 0 || !next.samePosition(j.last.Frame)) {
		return Report{}, errWorkloadDenied
	}
	retries, err := j.stage(r, &next, d.Pages)
	if err != nil {
		return Report{}, err
	}
	out, err := r.evaluate(j.receipts)
	if err != nil {
		return Report{}, err
	}
	out.Summary.Duplicates += retries
	if len(next.Pages) == 0 && next.samePosition(j.last.Frame) {
		return out, nil
	}
	if err := j.publish(root, next, gate); err != nil {
		return Report{}, err
	}
	return out, nil
}

// The receiver registration cannot be redefined inside a state directory.
// The sole permitted contract change appends irrevocable withdrawal times.
func (r receiver) nextFrame(last entry) (frame, error) {
	next := frame{Schema: frameSchema, Sequence: last.Frame.Sequence + 1, Previous: last.Digest,
		At: r.at, KnownAt: r.known, Pages: []Page{}, Workload: last.Frame.Workload}
	if next.Workload != nil {
		next.Schema = protectedFrameSchema
	}
	digest, err := r.contract.identity(&next.Revocations)
	if err != nil {
		return frame{}, err
	}
	next.ContractDigest = digest
	if !next.follows(last) {
		return frame{}, errors.New("receiver contract, withdrawal history or clock cannot be replaced")
	}
	return next, nil
}

func (c Contract) identity(withdrawals *[2]revocation) (string, error) {
	c.Grants = slices.Clone(c.Grants)
	for i := range c.Grants {
		w := &c.Grants[i].Window
		withdrawals[i] = revocation{RevokedAt: w.RevokedAt.UTC(), KnownAt: w.RevocationKnownAt.UTC()}
		w.RevokedAt, w.RevocationKnownAt = time.Time{}, time.Time{}
	}
	return evidence.HashValue(c)
}

func (f frame) samePosition(prev frame) bool {
	return prev.At.Equal(f.At) && prev.KnownAt.Equal(f.KnownAt) && prev.Revocations == f.Revocations
}

func (f frame) follows(last entry) bool {
	prev := last.Frame
	if f.Sequence != prev.Sequence+1 || f.Previous != last.Digest || f.Pages == nil ||
		!evidence.IsHash(f.ContractDigest) || prev.Sequence != 0 && f.ContractDigest != prev.ContractDigest {
		return false
	}
	if f.Schema == accessFrameSchema {
		return len(f.Pages) == 0 && f.samePosition(prev) && f.Workload.advances(prev.Workload)
	}
	if !f.permittedBy(prev) || f.At.IsZero() || f.At.Before(prev.At) || f.KnownAt.Before(f.At) || f.KnownAt.Before(prev.KnownAt) {
		return false
	}
	for i, rev := range f.Revocations {
		old := prev.Revocations[i]
		if !old.RevokedAt.IsZero() && rev != old || rev.RevokedAt.IsZero() != rev.KnownAt.IsZero() ||
			rev.KnownAt.After(f.KnownAt) || rev.KnownAt.Before(rev.RevokedAt) {
			return false
		}
	}
	return true
}

func (j *journal) stage(r receiver, next *frame, pages []Page) (int, error) {
	seen := make(map[string]bool)
	for _, receipt := range j.receipts {
		digest, err := evidence.HashValue(receipt.Page)
		if err != nil {
			return 0, err
		}
		seen[digest] = true
	}
	duplicates := 0
	for _, p := range pages {
		if p.Export.EndedAt.After(r.at) {
			return 0, errors.New("delivery extends beyond receiver cutoff")
		}
		digest, err := evidence.HashValue(p)
		if err != nil {
			return 0, err
		}
		if seen[digest] {
			duplicates++
			continue
		}
		seen[digest] = true
		i := slices.IndexFunc(r.sources, func(s source) bool { return p.Export.SourceID == s.grant.SourceID })
		if i < 0 {
			return 0, errors.New("source not registered for synchronization")
		}
		g := r.sources[i].grant.Window
		if !g.Covers(r.at, r.known) || !g.Covers(r.known, r.known) || !g.Covers(p.Export.StartedAt, r.known) {
			return 0, errors.New("delivery outside receiver grant, submit withdrawals with an empty delivery")
		}
		next.Pages = append(next.Pages, p)
		j.receipts = append(j.receipts, Receipt{KnownAt: r.known, Page: p, sequence: next.Sequence})
	}
	return duplicates, nil
}

func frameName(n int) string { return fmt.Sprintf("ingress-%04d.json", n) }

func loadJournal(root *os.Root, protected bool) (journal, error) {
	j := journal{receipts: []Receipt{}}
	dir, err := root.Open(".")
	if err != nil {
		return journal{}, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(maxFrames + 33)
	if err != nil && !errors.Is(err, io.EOF) {
		return journal{}, err
	}
	if len(entries) > maxFrames+32 {
		return journal{}, errors.New("ingress journal or staging limit exceeded")
	}
	var names []string
	for _, file := range entries {
		if !file.Type().IsRegular() {
			return journal{}, errors.New("non-regular ingress state file")
		}
		if !strings.HasPrefix(file.Name(), stagePrefix) {
			names = append(names, file.Name())
		}
	}
	slices.Sort(names)
	for i, name := range names {
		if i >= maxFrames || name != frameName(i+1) {
			return journal{}, errors.New("unexpected file or missing ingress journal frame")
		}
		data, err := readFrame(root, name, ingest.MaxInputBytes-j.bytes)
		if err != nil {
			return journal{}, err
		}
		var e entry
		if decode(data, &e) != nil || !e.Frame.follows(j.last) || len(j.receipts)+len(e.Frame.Pages) > maxPages {
			return journal{}, errors.New("invalid ingress journal sequence")
		}
		if (e.Frame.Workload != nil) != protected {
			return journal{}, errWorkloadDenied
		}
		digest, err := evidence.HashValue(e.Frame)
		if err != nil || digest != e.Digest {
			return journal{}, errors.New("corrupt ingress journal frame")
		}
		for _, p := range e.Frame.Pages {
			j.receipts = append(j.receipts, Receipt{KnownAt: e.Frame.KnownAt, Page: p, sequence: e.Frame.Sequence})
		}
		j.bytes += len(data)
		j.last = e
	}
	return j, nil
}

func readFrame(root *os.Root, name string, remaining int) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, int64(remaining)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > remaining {
		return nil, errors.New("ingress journal size limit exceeded")
	}
	return raw, nil
}

// As in ingest.Publish, publish by no-overwrite hard link. A process stopping
// before the link leaves an ignored stage file. A racing writer must retry.
func (j *journal) publish(root *os.Root, next frame, gate *workloadGate) error {
	digest, err := evidence.HashValue(next)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(entry{Frame: next, Digest: digest})
	if err != nil {
		return err
	}
	limit, frames := ingest.MaxInputBytes, maxFrames
	// A protected page can never use the final slot for recording a
	// subsequent rotation or withdrawal. That slot is metadata-only.
	if next.Schema == protectedFrameSchema {
		limit -= authorityReserve
		frames--
	}
	if j.bytes+len(raw) > limit || next.Sequence > frames {
		return errors.New("ingress journal full, preserve it and replay into a new receiver")
	}
	stage := stagePrefix + rand.Text()
	f, err := root.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer root.Remove(stage)
	_, writeErr := f.Write(raw)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if gate != nil {
		if err := gate.recheck(); err != nil {
			return err
		}
	}
	if err := root.Link(stage, frameName(next.Sequence)); err != nil {
		return fmt.Errorf("ingress journal commit failed, retry from the committed prefix: %w", err)
	}
	j.last = entry{Frame: next, Digest: digest}
	j.bytes += len(raw)
	return nil
}
