package ingest

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func indexQuarantinePath(policy Policy, scope Scope) (string, error) {
	key, err := evidence.HashValue(struct {
		Tenant string
		Region string
		Scope  Scope
	}{policy.TenantID, policy.Region, scope})
	if err != nil {
		return "", err
	}
	return filepath.Join(packetIndexDir, ".quarantined-"+strings.TrimPrefix(key, evidence.HashPrefix)+".json"), nil
}

func indexQuarantined(root *os.Root, policy Policy, scope Scope) (bool, error) {
	path, err := indexQuarantinePath(policy, scope)
	if err != nil {
		return false, err
	}
	_, err = root.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// QuarantinePacketIndex keeps the affected scope on full replay after a
// disagreement. Rebuilding releases the active marker and keeps the comparison
// evidence in the derived index directory.
func QuarantinePacketIndex(root *os.Root, policy Policy, scope Scope, at time.Time, field string, selection PacketSelection, reference []Batch) error {
	path, err := indexQuarantinePath(policy, scope)
	if err != nil {
		return err
	}
	policyRef, err := evidence.HashValue(policy)
	if err != nil {
		return err
	}
	refs := make([]string, 0, len(reference))
	for _, batch := range reference {
		refs = append(refs, batch.Run.RunID+"/"+batch.Run.InputDigest)
	}
	slices.Sort(refs)
	marker := struct {
		Schema     string          `json:"schema"`
		At         time.Time       `json:"at"`
		Scope      Scope           `json:"scope"`
		Field      string          `json:"first_differing_field"`
		PolicyRef  string          `json:"policy_ref"`
		Selection  PacketSelection `json:"selection"`
		References []string        `json:"full_replay_source_refs"`
	}{"catchclaw.packet-index-quarantine/v1", at, scope, field, policyRef, selection, refs}
	if err := root.Mkdir(packetIndexDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	data, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	archive := filepath.Join(packetIndexDir, ".comparison-"+strings.TrimPrefix(evidence.HashBytes(data), evidence.HashPrefix)+".json")
	stage := filepath.Join(packetIndexDir, ".comparison-stage-"+rand.Text())
	f, err := root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer root.Remove(stage)
	_, writeErr := f.Write(append(data, '\n'))
	syncErr, closeErr := f.Sync(), f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := root.Link(stage, archive); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := root.Link(archive, path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

func clearIndexQuarantine(root *os.Root, policy Policy) error {
	seen := map[Scope]bool{}
	for _, source := range policy.Sources {
		if seen[source.Scope] {
			continue
		}
		seen[source.Scope] = true
		path, err := indexQuarantinePath(policy, source.Scope)
		if err != nil {
			return err
		}
		if err := root.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
