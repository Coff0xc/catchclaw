package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/workbench"
)

func directory(missing bool) ticket.Directory { return ticket.SyntheticDirectory(missing) }

// Use only the workbench's built-in synthetic material and its normal
// ticket bundle evaluator. Neither a workspace nor a listener is opened.
func localReview(scenario string) ([]byte, ticket.Report, error) {
	var raw, out bytes.Buffer
	if err := workbench.Run([]string{"--analyze", "ticket", "--scenario", scenario}, &raw, io.Discard); err != nil {
		return nil, ticket.Report{}, errors.New("unknown synthetic ticket scenario")
	}
	var bundle struct {
		Exchange json.RawMessage `json:"exchange"`
	}
	if json.Unmarshal(raw.Bytes(), &bundle) != nil || len(bundle.Exchange) == 0 {
		return nil, ticket.Report{}, errors.New("invalid built-in ticket material")
	}
	// The existing analysis entry takes a file, so use a private temporary
	// copy and remove it on both success and failure.
	f, err := os.CreateTemp("", "catchclaw-ticket-*.json")
	if err != nil {
		return nil, ticket.Report{}, errors.New("cannot stage synthetic input")
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, writeErr := f.Write(raw.Bytes())
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		return nil, ticket.Report{}, errors.New("cannot save synthetic input")
	}
	err = workbench.Run([]string{"--analyze", "ticket", "--input", f.Name()}, &out, io.Discard)
	var r ticket.Report
	if err != nil || json.Unmarshal(out.Bytes(), &r) != nil {
		return nil, ticket.Report{}, errors.New("failed to reconcile original synthetic reports")
	}
	return bundle.Exchange, r, nil
}
