package workbench

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	accessSchema   = "catchclaw.workbench-access/v1"
	readCases      = "read"
	manage         = "operate"
	verify         = "verify"
	evidenceAccess = "original"
	auditAccess    = "audit"
)

type boundary struct {
	TenantID    string `json:"tenant_id"`
	Region      string `json:"region"`
	Environment string `json:"environment"`
}

func (b boundary) valid() bool {
	return ingest.EvidenceReference(b.TenantID) && ingest.EvidenceReference(b.Region) && ingest.EvidenceReference(b.Environment)
}

func (b boundary) includes(t, region, env string) bool {
	return b == (boundary{}) || b == (boundary{t, region, env})
}

func (b boundary) allows(scope Scope) bool {
	return b.includes(scope.TenantID, scope.Region, scope.Environment)
}

func (b boundary) filterSamples(all []Artifact) ([]Artifact, error) {
	if b == (boundary{}) {
		return all, nil
	}
	var selected []Artifact
	for _, a := range all {
		entries, err := decodeArtifact(a)
		if err != nil {
			return nil, err
		}
		if len(entries) > 0 && b.allows(entries[0].key.Scope) {
			selected = append(selected, a)
		}
	}
	if len(selected) == 0 {
		return nil, errors.New("no synthetic samples for this scope")
	}
	return selected, nil
}

type principal struct {
	Name  string `json:"name"`
	Role  string `json:"role"`
	lease *accessLease
}

type credential struct {
	principal
	SubjectRef string    `json:"subject_ref,omitempty"`
	Digest     string    `json:"digest"`
	Expires    time.Time `json:"expires"`
	Revoked    bool      `json:"revoked"`
}

type accessPolicy struct {
	OwnerRealm       string           `json:"owner_realm,omitempty"`
	Responsibilities []responsibility `json:"responsibilities,omitempty"`
	Schema           string           `json:"schema"`
	Scope            boundary         `json:"scope"`
	Users            []credential     `json:"users"`
	Identity         string           `json:"identity,omitempty"`
}

type accessControl struct {
	ownerRealm   string
	epoch        *atomic.Pointer[string]
	identityFile string
	directory    *identity.Client
	path         string
	scope        boundary
}

func (p principal) can(permission string) bool {
	switch permission {
	case readCases:
		return p.Role == "viewer" || p.Role == "operator" || p.Role == "reviewer" || p.Role == "admin"
	case manage:
		return p.Role == "operator" || p.Role == "admin"
	case verify:
		return p.Role == "reviewer" || p.Role == "admin"
	case evidenceAccess:
		return p.Role == "operator" || p.Role == "reviewer" || p.Role == "admin"
	case auditAccess:
		return p.Role == "admin"
	}
	return false
}

func (p principal) permissions() []string {
	var permissions []string
	for _, v := range []string{readCases, manage, verify, evidenceAccess, auditAccess} {
		if p.can(v) {
			permissions = append(permissions, v)
		}
	}
	return permissions
}

func readPolicy(path string) (accessPolicy, error) {
	const maxPolicy = 128 << 10
	var policy accessPolicy
	f, err := os.Open(path)
	if err != nil {
		return policy, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return policy, errors.New("expected a regular policy file")
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxPolicy+1))
	if err != nil || len(buf) > maxPolicy || !utf8.Valid(buf) || ingest.DecodeDocument(buf, &policy) != nil ||
		policy.Schema != accessSchema || !validResponsibilities(policy.Responsibilities) || !validIdentityFile(policy.Identity) || !policy.Scope.valid() || len(policy.Users) == 0 || len(policy.Users) > 256 {
		return policy, errors.New("invalid local access policy")
	}
	// Accept only the exact, versioned wire representation, preventing aliases
	// from silently overriding the scope or an explicit revocation.
	actual, err := evidence.HashJSON(buf)
	expected, marshalErr := evidence.HashValue(policy)
	if err != nil || marshalErr != nil || actual != expected {
		return policy, errors.New("noncanonical local access fields")
	}
	names, digests := map[string]bool{}, map[string]bool{}
	for _, u := range policy.Users {
		if !ingest.EvidenceReference(u.Name) || !u.can(readCases) || !evidence.IsHash(u.Digest) || u.Expires.IsZero() ||
			names[u.Name] || digests[u.Digest] {
			return policy, errors.New("invalid or duplicated access entry")
		}
		names[u.Name], digests[u.Digest] = true, true
	}
	if !validOwnerPolicy(policy) {
		return accessPolicy{}, errors.New("invalid local owner registration")
	}
	return policy, nil
}

func initializeAccess(path string, scope boundary, out io.Writer) error {
	return initializePolicy(path, scope, out, false)
}

func initializePolicy(path string, scope boundary, out io.Writer, ownerDemo bool) error {
	if !scope.valid() {
		return errors.New("invalid tenant, region or environment")
	}
	policy := accessPolicy{Schema: accessSchema, Scope: scope}
	expires := time.Now().UTC().Truncate(time.Second).Add(24 * time.Hour)
	tokens := map[string]string{}
	for _, role := range []string{"admin", "operator", "reviewer", "viewer"} {
		token := rand.Text()
		tokens[role] = token
		policy.Users = append(policy.Users, credential{principal: principal{Name: "local-" + role, Role: role}, Digest: evidence.HashBytes([]byte(token)), Expires: expires})
	}
	if ownerDemo {
		if err := registerOwnerDemo(&policy, expires); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_EXCL|os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	err = encoder.Encode(policy)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	// Only the explicit bootstrap command emits the one-time display.
	return json.NewEncoder(out).Encode(struct {
		Expires time.Time         `json:"expires"`
		Tokens  map[string]string `json:"tokens"`
	}{expires, tokens})
}

type actorKey struct{}

func (a accessControl) assignees() []string {
	if a.path == "" {
		return nil
	}
	if a.directory != nil {
		return slices.Sorted(maps.Keys(a.directoryOperators()))
	}
	p, err := readPolicy(a.path)
	if err != nil || p.Identity != "" || a.scope != p.Scope || p.OwnerRealm != a.ownerRealm {
		return nil
	}
	var names []string
	now := time.Now()
	for _, user := range p.Users {
		if user.can(manage) && !user.Revoked && now.Before(user.Expires) {
			names = append(names, user.Name)
		}
	}
	return names
}

func actor(req *http.Request) principal {
	p, _ := req.Context().Value(actorKey{}).(principal)
	return p
}

func (a accessControl) authenticate(req *http.Request) (principal, bool) {
	if a.path == "" {
		return principal{Name: "local", Role: "admin"}, true
	}
	digest, ok := bearerDigest(req)
	if !ok {
		return principal{}, false
	}
	if a.directory != nil {
		return a.identityPrincipal(digest, req.Context().Done())
	}
	policy, err := readPolicy(a.path)
	if err != nil || policy.Identity != "" || policy.Scope != a.scope || policy.OwnerRealm != a.ownerRealm {
		return principal{}, false
	}
	now := time.Now()
	for _, u := range policy.Users {
		if u.Digest == digest && !u.Revoked && now.Before(u.Expires) {
			p := u.principal
			p.lease = &accessLease{digest: digest, subject: u.SubjectRef, scope: policy.Scope, expires: u.Expires, canceled: req.Context().Done()}
			return p, true
		}
	}
	return principal{}, false
}

// Permissions are bound to the actual ServeMux handler. Path spelling,
// percent encoding and HTTP HEAD cannot select a less restricted policy.
func (s *session) guard(permission string, handle http.HandlerFunc) http.HandlerFunc {
	return func(res http.ResponseWriter, req *http.Request) {
		p, ok := s.access.authenticate(req)
		if s.access.ownerRealm != "" {
			ok = s.pinOwnerMandate() && ok
		}
		if s.access.directory != nil {
			defer s.pinIdentity()
			ok = s.pinIdentity() && ok
		}
		if !ok {
			if s.access.directory != nil {
				res.Header().Set("X-CatchClaw-Identity", "oidc")
			}
			requireSignIn(res)
			return
		}
		if !p.can(permission) {
			http.Error(res, fmt.Sprintf("role lacks %s permission", permission), http.StatusForbidden)
			return
		}
		if s.access.path != "" {
			res = &guardedResponse{ResponseWriter: res, access: s.access, caller: p}
		}
		handle(res, req.WithContext(context.WithValue(req.Context(), actorKey{}, p)))
	}
}
