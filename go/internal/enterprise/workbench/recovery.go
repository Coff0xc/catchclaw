package workbench

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/residency"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	recoveryUsage    = "workbench --recovery backup|inspect|restore|delivery-reference|inspect-delivery|audit-page|support-counts --source DIR --target NEW_DIR --access POLICY --token-file PRIVATE_FILE --tenant T --region R --environment E [--site ID] [--expect sha256:...] [--expect-directory sha256:...] [--expect-preview sha256:...] [--ticket-queue DIR] [--delivery-reference FILE --expect-delivery sha256:...]"
	recoveryGuide    = "Inspect and restore require an independent --expect snapshot digest. Inspect leaves the destination absent. Identity-backed inspect and restore accept an optional --expect-directory digest from an independent current directory record. Only restore accepts the optional --expect-preview comparison. Audit-page requires --expect for the pending batch."
	recoveryInspect  = "inspect"
	recoveryFile     = "snapshot.bin"
	localJournalFile = "workspace.db"
)

var (
	errRecoveryInput   = errors.New("expected one private scoped workspace or snapshot directory and an unused destination")
	errRecoveryAccess  = errors.New("a current, scoped administrator grant from a separate private token file is required")
	errRecoveryInvalid = errors.New("invalid, unsupported, unavailable or unverified offline workspace snapshot")
	errRecoveryWrite   = errors.New("could not publish a verified copy into a new private directory")

	errRecoveryDirectory = errors.New("current identity directory does not match the independently expected digest")
)

// An offline drill does not expose an HTTP route or construct a scheduler.
// Only paths and the required scope go to the reader. Neither credentials nor
// policy contents belong to the snapshot, command line or result.
type recoverySource struct {
	Source    string
	Access    string
	TokenFile string
	Scope     boundary
}

type recoveryRequest struct {
	recoverySource
	Action            string
	Target            string
	Expected          string
	ExpectedDirectory string
	ExpectedPreview   string
	TicketQueue       string
	DeliveryReference string
	ExpectedDelivery  string
	Site              string
}

type recoveryReport struct {
	Delivery            *recoveryDelivery `json:"-"`
	Preview             *recoveryPreview  `json:"-"`
	Schema              string            `json:"schema"`
	Mode                string            `json:"mode"`
	Action              string            `json:"action"`
	Scope               boundary          `json:"scope"`
	Digest              string            `json:"snapshot_digest"`
	Bytes               int               `json:"snapshot_bytes"`
	DirectoryGeneration uint64            `json:"directory_generation,omitempty"`
	RestoredDigest      string            `json:"restored_digest,omitempty"`
	RestoredBytes       int               `json:"restored_bytes,omitempty"`
	Head                string            `json:"journal_head"`
	Sequence            uint64            `json:"journal_entries"`
	Cases               int               `json:"cases"`
	Originals           int               `json:"originals"`
	Analyses            int               `json:"analysis_inputs"`
	DispatchEvents      int               `json:"dispatch_events"`
	Verified            bool              `json:"verified"`
	SchedulerStarted    bool              `json:"scheduler_started"`

	DirectoryAnchorMatched bool `json:"directory_anchor_matched,omitempty"`
	DeliveryAnchorMatched  bool `json:"delivery_anchor_matched,omitempty"`
}

func parseRecovery(args []string) (recoveryRequest, error) {
	var r recoveryRequest
	if len(args) == 0 || len(args)%2 == 0 {
		return r, errors.New(recoveryUsage)
	}
	r.Action = args[0]
	if r.Action != residency.Backup && r.Action != recoveryInspect && r.Action != residency.Restore && !r.projected() && !r.deliveryMode() {
		return r, errors.New(recoveryUsage)
	}
	options := map[string]*string{"--source": &r.Source, "--target": &r.Target, "--access": &r.Access, "--token-file": &r.TokenFile,
		"--tenant": &r.Scope.TenantID, "--region": &r.Scope.Region, "--environment": &r.Scope.Environment}
	options["--site"] = &r.Site
	if r.Action == residency.Restore {
		options["--expect-preview"] = &r.ExpectedPreview
	}
	if r.Action == recoveryInspect || r.Action == residency.Restore {
		options["--expect-directory"] = &r.ExpectedDirectory
	}
	if r.deliveryMode() || r.Action == residency.Restore {
		options["--ticket-queue"] = &r.TicketQueue
		if r.Action == inspectDelivery || r.Action == residency.Restore {
			options["--delivery-reference"] = &r.DeliveryReference
			options["--expect-delivery"] = &r.ExpectedDelivery
		}
	}
	needsDigest := r.Action == residency.Restore || r.Action == recoveryInspect || r.Action == residency.Audit || r.deliveryMode()
	if needsDigest {
		options["--expect"] = &r.Expected
	}
	for n := 1; n < len(args); n += 2 {
		field := options[args[n]]
		if field == nil || args[n+1] == "" || strings.HasPrefix(args[n+1], "--") {
			return r, errors.New(recoveryUsage)
		}
		*field = args[n+1]
		delete(options, args[n])
	}
	if !r.projected() {
		delete(options, "--site")
	}
	delete(options, "--expect-preview")
	delete(options, "--expect-directory")
	if r.Action == residency.Restore && r.TicketQueue == "" && r.DeliveryReference == "" && r.ExpectedDelivery == "" {
		delete(options, "--ticket-queue")
		delete(options, "--delivery-reference")
		delete(options, "--expect-delivery")
	}
	if len(options) != 0 || !r.Scope.valid() || (needsDigest && !evidence.IsHash(r.Expected)) ||
		r.ExpectedDirectory != "" && (!evidence.IsHash(r.ExpectedDirectory) || strings.TrimSpace(r.ExpectedDirectory) != r.ExpectedDirectory) ||
		r.ExpectedPreview != "" && !evidence.IsHash(r.ExpectedPreview) || r.ExpectedDelivery != "" && !evidence.IsHash(r.ExpectedDelivery) {
		return r, errors.New(recoveryUsage)
	}
	for _, field := range []*string{&r.Source, &r.Target, &r.Access, &r.TokenFile, &r.TicketQueue, &r.DeliveryReference} {
		if *field == "" {
			continue
		}
		path, err := filepath.Abs(*field)
		if err != nil || !localRecoveryPath(path) {
			return r, errRecoveryInput
		}
		*field = path
	}
	return r, nil
}

// RunRecovery is deliberately separate from browser setup and policy creation.
func RunRecovery(args []string, output, diagnostics io.Writer) error {
	if len(args) == 1 && args[0] == "--help" {
		_, err := fmt.Fprintln(diagnostics, recoveryUsage+"\n"+recoveryGuide+"\n"+deliveryGuide)
		return err
	}
	if len(args) == 1 && args[0] == recoveryWorker {
		return runRecoveryReader(os.Stdin, output)
	}
	req, err := parseRecovery(args)
	if err != nil {
		return err
	}
	result, err := req.run()
	if err != nil {
		return err
	}
	return req.writeResult(output, result)
}

func (r recoveryRequest) run() (recoveryReport, error) {
	return r.runWithClock(time.Now)
}

func (r recoveryRequest) runWithClock(clock func() time.Time) (recoveryReport, error) {
	var result recoveryReport
	// Inspection is a restore into disposable staging. It never inherits
	// the broader destinations available for a counts-only export.
	inspect := r.Action == recoveryInspect || r.deliveryMode()
	if inspect {
		r.Action = residency.Restore
	}
	guard, err := r.authorize()
	if err != nil {
		return result, err
	}
	if r.ExpectedDirectory != "" && (guard.realm == "" || !validDirectoryVersion(&guard.directory) ||
		guard.directory.Conflict || guard.directory.Digest != r.ExpectedDirectory) {
		return result, errRecoveryDirectory
	}
	guard.designation, err = r.designation()
	if err != nil {
		return result, err
	}
	if r.TicketQueue != "" && !r.separateDeliveryPaths() {
		return result, errDeliveryProof
	}
	input, output := localJournalFile, recoveryFile
	if r.Action == residency.Restore {
		input, output = recoveryFile, localJournalFile
	}
	source, err := r.sourceInfo(input)
	if err != nil || !r.freshTarget() {
		return result, errRecoveryInput
	}
	var raw []byte
	if r.Action != residency.Restore {
		raw, err = isolatedSnapshot(r.recoverySource)
	} else {
		raw, err = readRecoveryFile(filepath.Join(r.Source, input), source, maxRecoveryBytes)
	}
	if err != nil || len(raw) == 0 || guard.containsSecrets(raw) {
		return result, errRecoveryInvalid
	}
	digest := evidence.HashBytes(raw)
	if r.Action == residency.Restore && r.Expected != digest {
		return result, errRecoveryInvalid
	}
	blocks, err := decodeSnapshot(raw, r.Scope)
	if err != nil {
		return result, errRecoveryInvalid
	}
	if !guard.current() {
		return result, errRecoveryAccess
	}
	if inspect || r.ExpectedPreview != "" || r.ExpectedDelivery != "" {
		guard.preview, err = newRecoveryComparison(r, source, clock)
		if err != nil {
			return result, err
		}
	}
	parent := filepath.Dir(r.Target)
	if r.projected() {
		// The target of a counts handoff may be in another region.
		// Keep all intermediate records and the rebuilt DB at the source.
		parent = filepath.Dir(r.Source)
	}
	stage, err := os.MkdirTemp(parent, ".catchclaw-recovery-")
	if err != nil {
		return result, errRecoveryWrite
	}
	// No recursive deletion. Staging contains only our two fixed filenames.
	defer os.Remove(stage)
	defer os.Remove(filepath.Join(stage, localJournalFile))
	defer os.Remove(filepath.Join(stage, recoveryFile))
	result, published, err := verifyRecovery(stage, guard, blocks, raw, r.Action == residency.Restore)
	if err != nil {
		return recoveryReport{}, errRecoveryInvalid
	}
	if r.Action == "backup" {
		raw = published
		digest = evidence.HashBytes(raw)
		if err := writeRecoveryFile(filepath.Join(stage, output), raw); err != nil {
			return recoveryReport{}, errRecoveryWrite
		}
	} else if r.Action == residency.Restore && !bytes.Equal(raw, published) {
		// Preserve the verified source digest separately from a new directory
		// floor or the new owner's workspace epoch in the restored header.
		result.RestoredDigest, result.RestoredBytes = evidence.HashBytes(published), len(published)
	}
	after, err := r.sourceInfo(input)
	if err != nil || !sameRecoveryFile(source, after) || !r.freshTarget() {
		return recoveryReport{}, errRecoveryInput
	}
	if err := guard.ready(); err != nil {
		return recoveryReport{}, err
	}
	if inspect && r.TicketQueue != "" {
		return recoveryReport{Delivery: &guard.preview.delivery.result}, nil
	}
	if inspect {
		return recoveryReport{Preview: &guard.preview.summary}, nil
	}
	if r.projected() {
		if err := guard.publishProjection(result); err != nil {
			return recoveryReport{}, err
		}
		return result, nil
	}
	if err := publishRecovery(stage, r.Target, output, guard); err != nil {
		return recoveryReport{}, err
	}
	result.Schema, result.Mode, result.Action = "catchclaw.workbench-recovery/v1", "synthetic", r.Action
	result.Scope, result.Bytes, result.Digest, result.Verified = r.Scope, len(raw), digest, true
	result.DirectoryAnchorMatched = r.ExpectedDirectory != ""
	result.DeliveryAnchorMatched = guard.preview != nil && guard.preview.delivery != nil && guard.preview.delivery.result.PriorMatched
	return result, nil
}

type recoveryGuard struct {
	preview     *recoveryComparison
	designation *recoveryDesignation
	directory   identity.DirectoryVersion
	realm       string
	binding     string
	source      recoverySource
	caller      principal
	modified    time.Time
	token       []byte
	policy      accessPolicy
}

func (s recoverySource) authorize() (recoveryGuard, error) {
	var guard recoveryGuard
	access := accessControl{path: s.Access, scope: s.Scope}
	if !s.Scope.valid() || !localRecoveryPath(s.Source) || !localRecoveryPath(s.Access) || !localRecoveryPath(s.TokenFile) || !privateRecoveryFile(s.TokenFile) || !privateRecoveryFile(s.Access) {
		return guard, errRecoveryAccess
	}
	policy, modified, err := access.versionedPolicy()
	if err != nil {
		return guard, errRecoveryAccess
	}
	info, err := os.Lstat(s.TokenFile)
	if err != nil {
		return guard, errRecoveryAccess
	}
	raw, err := readRecoveryFile(s.TokenFile, info, 258)
	if err != nil {
		return guard, errRecoveryAccess
	}
	token := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
	if len(token) < 26 || len(token) > 256 || bytes.ContainsAny(token, " \t\n\r\x00") {
		return guard, errRecoveryAccess
	}
	digest := evidence.HashBytes(token)
	for _, u := range policy.Users {
		if u.Digest == digest && u.can(auditAccess) && u.can(evidenceAccess) && !u.Revoked && time.Now().Before(u.Expires) {
			realm, binding := "", ""
			var directory identity.DirectoryVersion
			if policy.Identity != "" {
				a, e := openAccess(s.Access, policy)
				if e != nil || a.directory == nil {
					return guard, errRecoveryAccess
				}
				binding = a.directoryOperators()[u.Name]
				if binding == "" {
					return guard, errRecoveryAccess
				}
				realm = a.directory.Realm()
				directory = a.directory.Version()
			}
			p := u.principal
			p.lease = &accessLease{digest: digest, subject: u.SubjectRef, scope: s.Scope, expires: u.Expires}
			return recoveryGuard{realm: realm, binding: binding, directory: directory, source: s, caller: p, modified: modified, token: token, policy: policy}, nil
		}
	}
	return guard, errRecoveryAccess
}

func (g recoveryGuard) current() bool {
	now, err := g.source.authorize()
	if err != nil || !now.modified.Equal(g.modified) || now.caller.Name != g.caller.Name || now.caller.lease.digest != g.caller.lease.digest {
		return false
	}
	if now.realm != g.realm || now.binding != g.binding || now.directory != g.directory {
		return false
	}
	if g.preview != nil && !reflect.DeepEqual(now.policy, g.policy) {
		return false
	}
	if g.realm != "" {
		return now.policy.Identity == g.policy.Identity && g.designation.current()
	}
	return (accessControl{path: g.source.Access, scope: g.source.Scope, ownerRealm: g.policy.OwnerRealm}).current(g.caller) && g.designation.current()
}

func (g recoveryGuard) containsSecrets(raw []byte) bool {
	if bytes.Contains(raw, g.token) || bytes.Contains(raw, []byte(accessSchema)) {
		return true
	}
	for _, c := range g.policy.Users {
		if bytes.Contains(raw, []byte(c.Digest)) {
			return true
		}
	}
	return false
}

func privateRecoveryFile(name string) bool {
	info, err := os.Lstat(name)
	return err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0)
}

// Reject explicit UNC/device paths and alternate data streams before any
// file lookup. Mounted filesystems still require local operator controls.
func localRecoveryPath(path string) bool {
	vol := filepath.VolumeName(path)
	return filepath.IsAbs(path) && !strings.HasPrefix(vol, "\\\\") && !strings.HasPrefix(vol, "//") && !strings.Contains(path[len(vol):], ":")
}
