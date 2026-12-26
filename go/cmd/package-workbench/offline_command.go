package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const demoWarning = "Synthetic exercise only. No official signature or customer approval. No activation."

type stageRequest struct {
	trust, authorization, current, manifest, packages, action, out string
	platform                                                       target
}

type stageReceipt struct {
	Schema      string    `json:"schema"`
	Mode        string    `json:"mode"`
	Status      string    `json:"status"`
	Warning     string    `json:"warning"`
	Action      string    `json:"action"`
	FromVersion uint64    `json:"from_version"`
	To          installed `json:"candidate"`
	Members     int       `json:"members"`
	Assets      int       `json:"embedded_assets"`
	Toolchain   string    `json:"toolchain"`
}

func findTarget(label string) (target, bool) {
	for _, t := range platforms {
		if label == t.label() {
			return t, true
		}
	}
	return target{}, false
}

func offlineCommand(args []string, output, diagnostics io.Writer) error {
	flags := flag.NewFlagSet("package-workbench "+args[0], flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	var q stageRequest
	flags.StringVar(&q.out, "out", "", "A new directory under a private receiver-owned parent")
	demo := args[0] == "offline-demo"
	label := flags.String("target", runtime.GOOS+"-"+runtime.GOARCH, "Target platform, for example linux-arm64 (all for offline-demo only)")
	if !demo {
		flags.StringVar(&q.trust, "trust", "", "Receiver-pinned public keys")
		flags.StringVar(&q.current, "current", "", "Independent receiver state snapshot")
		flags.StringVar(&q.authorization, "authorization", "", "Receiver-signed transition authorization")
		flags.StringVar(&q.manifest, "manifest", "", "Publisher-signed release descriptor")
		flags.StringVar(&q.packages, "packages", "", "Local ZIP and SHA256SUMS directory")
		flags.StringVar(&q.action, "action", upgradeAction, "Requested action: upgrade or rollback")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || q.out == "" {
		return errors.New("expected flags and a new --out directory")
	}
	var ok bool
	q.platform, ok = findTarget(*label)
	if !ok && (!demo || *label != "all") {
		return errors.New("unsupported offline platform")
	}
	if demo {
		if os.Getenv("GOPROXY") != "off" {
			return errors.New("offline-demo requires GOPROXY=off and locally cached dependencies")
		}
		targets := []target{q.platform}
		if *label == "all" {
			targets = platforms
		}
		if err := buildDemo(q.out, targets, diagnostics); err != nil {
			return err
		}
		_, err := fmt.Fprintln(output, demoWarning)
		return err
	}
	result, err := q.stage(time.Now)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(result)
}

// Time comes from the receiver. Only tests inject another clock. All reads
// and checks finish before the first output is created. No ZIP is extracted.
func (q stageRequest) stage(clock func() time.Time) (stageReceipt, error) {
	var empty stageReceipt
	if q.trust == "" || q.authorization == "" || q.current == "" || q.manifest == "" || q.packages == "" ||
		q.out == "" || (q.action != upgradeAction && q.action != rollbackAction) {
		return empty, errors.New("missing offline inputs or unsupported action")
	}
	keys, err := readOffline(q.trust, maxDocument)
	if err != nil {
		return empty, err
	}
	a, err := loadAuthorities(keys)
	if err != nil {
		return empty, err
	}
	currentRaw, err := readOffline(q.current, maxDocument)
	if err != nil {
		return empty, err
	}
	var current installed
	if err := decodeStrict(currentRaw, &current); err != nil {
		return empty, err
	}
	grantRaw, err := readOffline(q.authorization, maxDocument)
	if err != nil {
		return empty, err
	}
	grant, err := authenticate[permit](grantRaw, a.receiver)
	if err != nil {
		return empty, err
	}
	docRaw, err := readOffline(q.manifest, maxDocument)
	if err != nil {
		return empty, err
	}
	doc, err := authenticate[release](docRaw, a.publisher)
	if err != nil {
		return empty, err
	}
	next, err := pin(doc)
	if err != nil {
		return empty, err
	}
	t := q.platform
	allowed := func() bool { return grant.Body.allows(t, q.action, current, next, a, clock()) }
	if doc.Body.PublisherID != a.publisher.KeyID || !allowed() {
		return empty, errors.New("offline transition not authorized for this state, release, target, action or time")
	}
	raw, err := readOffline(filepath.Join(q.packages, t.folder()+".zip"), maxArchive)
	if err != nil {
		return empty, err
	}
	sums, err := readOffline(filepath.Join(q.packages, "SHA256SUMS"), maxDocument)
	if err != nil {
		return empty, err
	}
	if err := t.verifyRelease(doc.Body, raw, sums); err != nil {
		return empty, err
	}
	if !allowed() {
		return empty, errors.New("authorization expired during verification")
	}
	root, err := privateRoot(q.out)
	if err != nil {
		return empty, err
	}
	defer root.Close()
	if err := privateWrite(root, next.Archive.Name, raw); err != nil {
		return empty, err
	}
	if !allowed() {
		return empty, errors.Join(errors.New("authorization expired during staging"), root.Remove(next.Archive.Name))
	}
	if err := privateJSON(root, "state.json", next); err != nil {
		return empty, errors.Join(err, root.Remove(next.Archive.Name))
	}
	return stageReceipt{Schema: "catchclaw.workbench-offline-stage/v1", Mode: demoMode, Status: "staged", Warning: demoWarning,
		Action: q.action, FromVersion: current.Version, To: next, Members: len(doc.Body.Members),
		Assets: len(doc.Body.Assets), Toolchain: doc.Body.Toolchain}, nil
}
