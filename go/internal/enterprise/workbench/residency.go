package workbench

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/residency"
)

const (
	designationSuffix = ".residency.json"
	designationPin    = "CATCHCLAW_RESIDENCY_SHA256"
)

// A request cannot choose a policy file. Operators pin a private sibling of
// the existing access policy independently of any source data. Keep file and
// directory identities for the final authorization check before publishing.
type recoveryDesignation struct {
	request    recoveryRequest
	file, root os.FileInfo
	pin        string
	decision   residency.Decision
	page       []byte
}

func (r recoveryRequest) designation() (*recoveryDesignation, error) {
	d := &recoveryDesignation{request: r}
	path := r.Access + designationSuffix
	pin, configured := os.LookupEnv(designationPin)
	info, err := os.Lstat(path)
	if !configured && errors.Is(err, os.ErrNotExist) && r.Site == "" &&
		(r.Action == residency.Backup || r.Action == residency.Restore) {
		return d, nil
	}
	if !configured || err != nil || r.Site == "" || !privateRecoveryFile(path) {
		return nil, residency.ErrDenied
	}
	raw, err := readRecoveryFile(path, info, residency.MaxPolicyBytes)
	if err != nil {
		return nil, residency.ErrDenied
	}
	policy, err := residency.Decode(raw, pin)
	if err != nil {
		return nil, err
	}
	req := residency.Request{Scope: residency.Scope(r.Scope), SiteID: r.Site, Action: r.Action, Parent: filepath.Dir(r.Target)}
	decision, err := policy.Decide(req, time.Now())
	if err != nil {
		return nil, err
	}
	// Check all designated roots, not just the selected label. Never allow
	// the same physical destination to represent different regions.
	var privatePaths []string
	for _, name := range []string{r.Source, r.Access, r.TokenFile, path, r.TicketQueue, r.DeliveryReference} {
		if name == "" {
			continue
		}
		resolved, err := filepath.EvalSymlinks(name)
		if err != nil || !localRecoveryPath(resolved) {
			return nil, residency.ErrDenied
		}
		privatePaths = append(privatePaths, name, resolved)
	}
	var seen []os.FileInfo
	for _, site := range policy.Sites {
		root, ok := designatedDirectory(site.Directory)
		if !ok {
			return nil, residency.ErrDenied
		}
		for _, existing := range seen {
			if os.SameFile(root, existing) {
				return nil, residency.ErrDenied
			}
		}
		if site.Region != r.Scope.Region {
			for _, private := range privatePaths {
				if residency.Overlap(private, site.Directory) {
					return nil, residency.ErrDenied
				}
			}
		}
		seen = append(seen, root)
		if site == decision.Site {
			d.root = root
		}
	}
	if d.root == nil {
		return nil, residency.ErrDenied
	}
	d.pin, d.file, d.decision = pin, info, decision
	return d, nil
}

func designatedDirectory(path string) (os.FileInfo, bool) {
	if !localRecoveryPath(path) {
		return nil, false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return nil, false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path && (runtime.GOOS != "windows" || !strings.EqualFold(path, resolved)) {
		return nil, false
	}
	return info, true
}

func (d *recoveryDesignation) current() bool {
	// The internal source reader has no destination.
	if d == nil {
		return true
	}
	now, err := d.request.designation()
	if err != nil || d.pin != now.pin || d.decision != now.decision {
		return false
	}
	if d.file == nil {
		return now.file == nil
	}
	return now.file != nil && sameRecoveryFile(d.file, now.file) && os.SameFile(d.root, now.root)
}
