package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	trustSchema    = "catchclaw.workbench-offline-trust/v1"
	releaseSchema  = "catchclaw.workbench-offline-release/v1"
	permitSchema   = "catchclaw.workbench-offline-permit/v1"
	stateSchema    = "catchclaw.workbench-offline-state/v1"
	demoMode       = "synthetic"
	publisherRole  = "synthetic-package-publisher"
	receiverRole   = "synthetic-package-receiver"
	maxDocument    = 1 << 20
	maxArchive     = 96 << 20
	maxUnpacked    = 160 << 20
	maxMember      = 128 << 20
	maxAssets      = 128
	upgradeAction  = "upgrade"
	rollbackAction = "rollback"
)

type trustFile struct {
	Schema    string `json:"schema"`
	Mode      string `json:"mode"`
	Publisher string `json:"publisher_pem"`
	Receiver  string `json:"receiver_pem"`
}

type authorities struct {
	publisher, receiver attestation.Trust
}

// The independently provisioned receiver key grants a single transition.
// Neither the ZIP nor either signed document can supply its own public key.
type signed[T any] struct {
	Body      T      `json:"body"`
	Signature []byte `json:"signature"`
}

type content struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type component struct {
	content
	Mode uint32 `json:"mode"`
}

type embeddedAsset struct {
	content
	Offset int64 `json:"offset"`
}

type release struct {
	Schema        string          `json:"schema"`
	Mode          string          `json:"mode"`
	Program       string          `json:"program"`
	PublisherID   string          `json:"publisher_id"`
	Target        string          `json:"target"`
	Version       uint64          `json:"version"`
	Archive       content         `json:"archive"`
	Checksums     string          `json:"checksums_sha256"`
	Binary        content         `json:"binary"`
	Toolchain     string          `json:"toolchain"`
	EngineSources string          `json:"engine_sources_sha256"`
	Rules         string          `json:"rule_version"`
	Language      string          `json:"language_version"`
	Assets        []embeddedAsset `json:"embedded_assets"`
	Members       []component     `json:"members"`
}

// Pin the complete signed release, including the exact member list and both
// embedded content versions. Staging creates a candidate state, never an
// update of the receiver's installed-state record.
type installed struct {
	Schema        string  `json:"schema"`
	Mode          string  `json:"mode"`
	Program       string  `json:"program"`
	Target        string  `json:"target"`
	Version       uint64  `json:"version"`
	ReleaseDigest string  `json:"signed_release_sha256"`
	Archive       content `json:"archive"`
	Binary        content `json:"binary"`
	Rules         string  `json:"rule_version"`
	Language      string  `json:"language_version"`
}

type permit struct {
	Schema      string    `json:"schema"`
	Mode        string    `json:"mode"`
	ReceiverID  string    `json:"receiver_id"`
	PublisherID string    `json:"publisher_id"`
	Action      string    `json:"action"`
	NotBefore   time.Time `json:"not_before"`
	ExpiresAt   time.Time `json:"expires_at"`
	From        installed `json:"from"`
	To          installed `json:"to"`
}

func fingerprint(name string, data []byte) content {
	return content{Name: name, Size: int64(len(data)), SHA256: evidence.HashBytes(data)}
}

func (c content) valid(max int64) bool {
	return c.Name != "" && c.Size > 0 && c.Size <= max && evidence.IsHash(c.SHA256)
}

func loadAuthorities(raw []byte) (authorities, error) {
	var pins trustFile
	if decodeStrict(raw, &pins) != nil || pins.Schema != trustSchema || pins.Mode != demoMode {
		return authorities{}, errors.New("invalid synthetic trust file")
	}
	publisher, err := attestation.ParsePublicPEM([]byte(pins.Publisher))
	if err != nil || publisher.Principal != publisherRole {
		return authorities{}, errors.New("independent package publisher required")
	}
	receiver, err := attestation.ParsePublicPEM([]byte(pins.Receiver))
	if err != nil || receiver.Principal != receiverRole || receiver.KeyID == publisher.KeyID || slices.Equal(publisher.Public, receiver.Public) {
		return authorities{}, errors.New("independent receiver authority required")
	}
	return authorities{publisher: *publisher, receiver: *receiver}, nil
}

func decodeStrict(raw []byte, dst any) error {
	if len(raw) > maxDocument || !utf8.Valid(raw) || json.Unmarshal(raw, dst) != nil {
		return errors.New("invalid offline document")
	}
	typed, err := evidence.HashValue(dst)
	wire, wireErr := evidence.HashJSON(raw)
	if err != nil || wireErr != nil || typed != wire {
		return errors.New("unexpected or ambiguous offline fields")
	}
	return nil
}

func signOffline[T any](body T, key *attestation.Key) (signed[T], error) {
	canonical, err := evidence.CanonicalValue(body)
	if err != nil {
		return signed[T]{}, err
	}
	if key == nil || len(key.Private) != ed25519.PrivateKeySize {
		return signed[T]{}, errors.New("missing ephemeral demo signer")
	}
	return signed[T]{Body: body, Signature: ed25519.Sign(key.Private, canonical)}, nil
}

func authenticate[T any](raw []byte, pub attestation.Trust) (signed[T], error) {
	var doc signed[T]
	if decodeStrict(raw, &doc) != nil || len(pub.Public) != ed25519.PublicKeySize || len(doc.Signature) != ed25519.SignatureSize {
		return signed[T]{}, errors.New("invalid signed offline document")
	}
	canonical, err := evidence.CanonicalValue(doc.Body)
	if err != nil || !ed25519.Verify(pub.Public, canonical, doc.Signature) {
		return signed[T]{}, errors.New("offline signature is not from the pinned authority")
	}
	return doc, nil
}

func pin(doc signed[release]) (installed, error) {
	id, err := evidence.HashValue(doc)
	if err != nil {
		return installed{}, err
	}
	b := doc.Body
	return installed{Schema: stateSchema, Mode: demoMode, Program: b.Program, Target: b.Target, Version: b.Version,
		ReleaseDigest: id, Archive: b.Archive, Binary: b.Binary, Rules: b.Rules, Language: b.Language}, nil
}

func (p installed) valid(t target) bool {
	return p.Schema == stateSchema && p.Mode == demoMode && p.Program == program && p.Target == t.label() && p.Version > 0 &&
		p.Archive.Name == t.folder()+".zip" && p.Archive.valid(maxArchive) && p.Binary.Name == t.executable() && p.Binary.valid(maxMember) &&
		evidence.IsHash(p.ReleaseDigest) && evidence.IsHash(p.Rules) && evidence.IsHash(p.Language)
}

func (p permit) allows(t target, action string, current, next installed, a authorities, now time.Time) bool {
	if p.Schema != permitSchema || p.Mode != demoMode || p.ReceiverID != a.receiver.KeyID || p.PublisherID != a.publisher.KeyID ||
		p.Action != action || p.NotBefore.IsZero() || p.ExpiresAt.IsZero() || now.Before(p.NotBefore) || !now.Before(p.ExpiresAt) ||
		!current.valid(t) || !next.valid(t) || p.From != current || p.To != next || current.Archive == next.Archive || current.Binary == next.Binary {
		return false
	}
	return action == upgradeAction && next.Version > current.Version || action == rollbackAction && next.Version < current.Version
}

func readOffline(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > max {
		return nil, errors.New("expected bounded regular offline input")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != info.Size() {
		return nil, errors.New("offline input changed before read")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, errors.New("offline input changed during read")
	}
	return data, nil
}

func privateWrite(root *os.Root, name string, raw []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(raw)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return errors.Join(err, root.Remove(name))
	}
	return nil
}

func privateJSON(root *os.Root, name string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil || len(raw) >= maxDocument {
		return errors.New("invalid or oversized offline metadata")
	}
	return privateWrite(root, name, append(raw, '\n'))
}

func privateRoot(dir string) (*os.Root, error) {
	if dir == "" {
		return nil, errors.New("expected a new output directory")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	return os.OpenRoot(dir)
}
