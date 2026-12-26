package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type demoSigners struct {
	publisher, receiver *attestation.Key
}

func newDemoSigners() (demoSigners, error) {
	publisher, err := attestation.Generate(publisherRole)
	if err != nil {
		return demoSigners{}, err
	}
	receiver, err := attestation.Generate(receiverRole)
	if err != nil {
		return demoSigners{}, err
	}
	return demoSigners{publisher, receiver}, nil
}

func (s demoSigners) trust() trustFile {
	public := func(k *attestation.Key) string { return string(attestation.PublicPEM(k.Public, k.KeyID, k.Principal)) }
	return trustFile{Schema: trustSchema, Mode: demoMode, Publisher: public(s.publisher), Receiver: public(s.receiver)}
}

func (s demoSigners) authorize(from, to installed, action string, now time.Time) (signed[permit], error) {
	p := permit{Schema: permitSchema, Mode: demoMode, ReceiverID: s.receiver.KeyID, PublisherID: s.publisher.KeyID, Action: action,
		NotBefore: now.UTC(), ExpiresAt: now.UTC().Add(24 * time.Hour), From: from, To: to}
	return signOffline(p, s.receiver)
}

// sealBuilds takes only releases constructed by this local build process.
// It does not accept a directory of third-party ZIPs as a signing request.
func (s demoSigners) sealBuilds(dir string, releases []release) ([]installed, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var sums bytes.Buffer
	for _, r := range releases {
		fmt.Fprintf(&sums, "%s  %s\n", strings.TrimPrefix(r.Archive.SHA256, evidence.HashPrefix), r.Archive.Name)
	}
	if err := privateWrite(root, "SHA256SUMS", sums.Bytes()); err != nil {
		return nil, err
	}
	states := make([]installed, 0, len(releases))
	for _, r := range releases {
		r.Checksums = evidence.HashBytes(sums.Bytes())
		t, ok := findTarget(r.Target)
		if !ok {
			return nil, errors.New("unknown offline platform")
		}
		raw, err := readOffline(filepath.Join(dir, t.folder()+".zip"), maxArchive)
		if err != nil {
			return nil, err
		}
		if err := t.verifyRelease(r, raw, sums.Bytes()); err != nil {
			return nil, err
		}
		doc, err := signOffline(r, s.publisher)
		if err != nil {
			return nil, err
		}
		item, err := pin(doc)
		if err != nil {
			return nil, err
		}
		if err := privateJSON(root, t.label()+".json", doc); err != nil {
			return nil, err
		}
		states = append(states, item)
	}
	return states, nil
}

func (s demoSigners) writeReceiver(dir string, prior, current []installed, now time.Time) error {
	if len(prior) == 0 || len(prior) != len(current) {
		return errors.New("missing an offline generation")
	}
	root, err := privateRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := privateJSON(root, "trust.json", s.trust()); err != nil {
		return err
	}
	for i, from := range prior {
		to := current[i]
		if from.Target != to.Target || from.Version >= to.Version || from.Binary == to.Binary {
			return errors.New("expected two different matching workbench generations")
		}
		up, err := s.authorize(from, to, upgradeAction, now)
		if err != nil {
			return err
		}
		back, err := s.authorize(to, from, rollbackAction, now)
		if err != nil {
			return err
		}
		for _, part := range []struct {
			name string
			data any
		}{{"current", from}, {"upgrade", up}, {"rollback", back}} {
			if err := privateJSON(root, from.Target+"-"+part.name+".json", part.data); err != nil {
				return err
			}
		}
	}
	return nil
}

func buildDemo(out string, targets []target, diagnostics io.Writer) error {
	root, err := privateRoot(out)
	if err != nil {
		return err
	}
	defer root.Close()
	signers, err := newDemoSigners()
	if err != nil {
		return err
	}
	var generations [2][]installed
	for i, folder := range []string{"v1", "v2"} {
		if err := root.Mkdir(folder, 0o700); err != nil {
			return err
		}
		dir := filepath.Join(out, folder)
		var built []release
		for _, t := range targets {
			fmt.Fprintf(diagnostics, "Building synthetic %s for %s\n", folder, t.label())
			r, err := t.localRelease(dir, uint64(i+1), signers.publisher.KeyID, i == 0)
			if err != nil {
				return fmt.Errorf("%s %s: %w", folder, t.label(), err)
			}
			built = append(built, r)
		}
		generations[i], err = signers.sealBuilds(dir, built)
		if err != nil {
			return err
		}
	}
	return signers.writeReceiver(filepath.Join(out, "receiver"), generations[0], generations[1], time.Now())
}
