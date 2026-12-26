package workbench

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const identityStoreSchema = "catchclaw.identity-workspace/v1"

// Realm is a digest of the issuer, audience, customer tenant and scope.
// A local policy and a federated policy with the same scope must never be
// interchangeable. A distinct schema also prevents old binaries from
// opening this database and treating local recovery grants as logins.
func (a accessControl) workspaceHeader(head string, sequence uint64) workspaceHeader {
	h := workspaceHeader{Schema: storeSchema, Scope: a.scope, Head: head, Sequence: sequence}
	if a.ownerRealm != "" {
		h.Schema, h.Realm, h.ReceiptEpoch = ownerStoreSchema, a.ownerRealm, a.ownerEpoch()
	}
	if a.directory != nil {
		h.Schema, h.Realm = identityStoreSchema, a.directory.Realm()
		v := a.directory.Version()
		h.Directory = &v
	}
	return h
}

func (h workspaceHeader) validSchema() bool {
	if h.Schema == ownerStoreSchema {
		return auditHash(h.Realm) && auditHash(h.ReceiptEpoch) && h.ReceiptEpoch != h.Realm && h.Directory == nil
	}
	if h.ReceiptEpoch != "" {
		return false
	}
	return h.Schema == storeSchema && h.Realm == "" && h.Directory == nil || h.Schema == identityStoreSchema && evidence.IsHash(h.Realm) && validDirectoryVersion(h.Directory)
}

func (h workspaceHeader) matchesIdentity(a accessControl) bool {
	want := a.workspaceHeader("", 0)
	return h.validSchema() && h.Schema == want.Schema && h.Realm == want.Realm && acceptsDirectory(h.Directory, want.Directory)
}

func openAccess(path string, policy accessPolicy) (accessControl, error) {
	a := accessControl{path: path, scope: policy.Scope, identityFile: policy.Identity, ownerRealm: policy.OwnerRealm}
	if a.ownerRealm != "" {
		a.epoch = new(atomic.Pointer[string])
	}
	if a.identityFile == "" {
		return a, nil
	}
	dir, err := identity.Open(filepath.Join(filepath.Dir(path), a.identityFile), identity.Scope(policy.Scope))
	if err != nil {
		return accessControl{}, errors.New("check the configured identity and directory for this scope")
	}
	a.directory = dir
	return a, nil
}

// Accept a sibling file name only, on both Unix and Windows.
func validIdentityFile(name string) bool {
	return name == "" || len(name) <= 120 && filepath.IsLocal(name) && !strings.ContainsAny(name, "/\\:\x00\r\n\t?*\"<>|") &&
		strings.TrimSpace(name) == name && !strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".json")
}

func directoryPolicy(p accessPolicy, modified time.Time) identity.Policy {
	out := identity.Policy{Scope: identity.Scope(p.Scope)}
	for _, u := range p.Users {
		out.Accounts = append(out.Accounts, identity.Account{Name: u.Name, Role: u.Role, Expires: u.Expires, Revoked: u.Revoked, Revision: assignmentRevision(u, modified)})
	}
	return out
}

func (a accessControl) identityPolicy() (identity.Policy, error) {
	p, modified, err := a.versionedPolicy()
	if err != nil || a.directory == nil || a.identityFile == "" || p.Identity != a.identityFile {
		return identity.Policy{}, errAccessChanged
	}
	return directoryPolicy(p, modified), nil
}

func (a accessControl) identityPrincipal(digest string, canceled <-chan struct{}) (principal, bool) {
	policy, err := a.identityPolicy()
	if err != nil {
		return principal{}, false
	}
	g, ok := a.directory.Current(digest, policy)
	if !ok {
		return principal{}, false
	}
	return principal{Name: g.Name, Role: g.Role, lease: &accessLease{scope: a.scope, digest: digest, expires: g.Expires, canceled: canceled, federated: true}}, true
}

func (a accessControl) currentIdentity(p principal, assignee, revision string) bool {
	policy, err := a.identityPolicy()
	if err != nil || !p.lease.federated {
		return false
	}
	g, grants, ok := a.directory.Authorize(p.lease.digest, policy)
	if !ok || g.Name != p.Name || g.Role != p.Role || !time.Now().Before(p.lease.expires) {
		return false
	}
	select {
	case <-p.lease.canceled:
		return false
	default:
	}
	if assignee == "" {
		return revision == ""
	}
	return slices.ContainsFunc(grants, func(to identity.Grant) bool {
		return to.Name == assignee && (principal{Role: to.Role}).can(manage) && (revision == "" || revision == to.Binding)
	})
}

func (a accessControl) directoryOperators() map[string]string {
	p, err := a.identityPolicy()
	if err != nil {
		return nil
	}
	return a.eligibleOperators(p)
}

func (a accessControl) eligibleOperators(p identity.Policy) map[string]string {
	users, err := a.directory.Eligible(p)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, g := range users {
		if (principal{Role: g.Role}).can(manage) {
			out[g.Name] = g.Binding
		}
	}
	return out
}
