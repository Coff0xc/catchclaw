package ingest

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const maxPacketBytes = 32 << 20

// Publish writes one immutable packet per source batch and page. Publishing a
// retried import returns the existing packet without overwriting its timestamps.
// The configured local directory must support atomic hard links.
func Publish(root *os.Root, batch Batch) (name string, replayed bool, err error) {
	if !evidence.IsHash(batch.Run.RunID) {
		return "", false, failure("invalid_context", "missing normalized run identity")
	}
	name = "run-" + strings.TrimPrefix(batch.Run.RunID, evidence.HashPrefix) + ".json"
	defer func() {
		if err == nil {
			indexPublishedPacket(root, name, batch)
		}
	}()
	if found, err := checkExisting(root, name, batch); found || err != nil {
		return name, found, err
	}
	payload, err := marshalPacket(batch)
	if err != nil {
		return "", false, err
	}
	stage := ".ingest-" + rand.Text()
	f, err := root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", false, err
	}
	defer root.Remove(stage)
	_, writeErr := f.Write(payload)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return "", false, err
	}
	if err := root.Link(stage, name); err != nil {
		if found, checkErr := checkExisting(root, name, batch); found || checkErr != nil {
			return name, found, checkErr
		}
		return "", false, err
	}
	return name, false, nil
}

func marshalPacket(batch Batch) ([]byte, error) {
	data, err := json.MarshalIndent(batch, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(data) >= maxPacketBytes {
		return nil, failure("output_too_large", "normalized packet exceeds the output size limit")
	}
	return append(data, '\n'), nil
}

func checkExisting(root *os.Root, name string, batch Batch) (bool, error) {
	info, err := root.Stat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, failure("batch_conflict", "the packet path is not a regular file")
	}
	f, err := root.Open(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPacketBytes+1))
	if err != nil {
		return false, err
	}
	var stored Batch
	if len(data) > maxPacketBytes || json.Unmarshal(data, &stored) != nil || stored.Run.RunID != batch.Run.RunID ||
		stored.Run.InputDigest != batch.Run.InputDigest || len(stored.Observations) != len(batch.Observations) {
		return false, failure("batch_conflict", "the same batch and page already exists with different data")
	}
	batch.Observations = slices.Clone(batch.Observations)
	for i, item := range stored.Observations {
		if item.IngestedAt.IsZero() {
			return false, failure("batch_conflict", "stored packet has no ingestion time")
		}
		batch.Observations[i].IngestedAt = item.IngestedAt
	}
	expected, err := marshalPacket(batch)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(data, expected) {
		return false, failure("batch_conflict", "the stored packet differs from the normalized batch")
	}
	return true, nil
}
