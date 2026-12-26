package workbench

import (
	"errors"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// A lease belongs to one authorized request, or to one scheduler tick.
// Neither the principal nor the journal serializes this unexported field.
// The original bearer token is never retained here.
type accessLease struct {
	subject   string
	federated bool
	digest    string
	expires   time.Time
	canceled  <-chan struct{}
	scope     boundary

	scheduler *session
	grant     uint64
}

var errAccessChanged = errors.New("workspace authorization changed, sign in again")

func (a accessControl) current(p principal) bool {
	return a.currentAssignment(p, "")
}

// The acting principal and any proposed assignee must be active in the
// same policy snapshot at the time of publication.
func (a accessControl) currentAssignment(p principal, assignee string) bool {
	return a.currentBinding(p, assignee, "")
}

// The v1 local policy has no permanent account IDs. Bind explicit exception
// handoffs to non-secret account attributes and the observed policy revision.
// Any normal policy rewrite invalidates affected approvals conservatively.
// No token, credential digest or hash derived from a credential is retained.
func (a accessControl) versionedPolicy() (accessPolicy, time.Time, error) {
	before, err := os.Stat(a.path)
	if err != nil {
		return accessPolicy{}, time.Time{}, errAccessChanged
	}
	p, err := readPolicy(a.path)
	if err != nil || p.Scope != a.scope {
		return accessPolicy{}, time.Time{}, errAccessChanged
	}
	after, err := os.Stat(a.path)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || after.ModTime().IsZero() {
		return accessPolicy{}, time.Time{}, errAccessChanged
	}
	return p, after.ModTime().UTC(), nil
}

func assignmentRevision(u credential, modified time.Time) string {
	ref, err := evidence.HashValue(struct {
		Name, Role        string
		Expires, Modified time.Time
	}{u.Name, u.Role, u.Expires.UTC(), modified})
	if err != nil {
		return ""
	}
	return ref
}

func (a accessControl) operatorRevisions() map[string]string {
	if a.directory != nil {
		return a.directoryOperators()
	}
	if a.path == "" {
		return nil
	}
	p, modified, err := a.versionedPolicy()
	if err != nil || p.Identity != "" || p.OwnerRealm != a.ownerRealm {
		return nil
	}
	return localOperatorRevisions(p, modified, time.Now())
}

func localOperatorRevisions(p accessPolicy, modified, now time.Time) map[string]string {
	revisions := make(map[string]string)
	for _, u := range p.Users {
		if u.can(manage) && !u.Revoked && now.Before(u.Expires) {
			revisions[u.Name] = assignmentRevision(u, modified)
		}
	}
	return revisions
}

func (a accessControl) currentBinding(p principal, assignee, revision string) bool {
	if a.path == "" {
		return p.lease == nil && revision == ""
	}
	l := p.lease
	if l == nil || l.scheduler != nil || l.scope != a.scope || l.digest == "" {
		return false
	}
	if a.directory != nil {
		return a.currentIdentity(p, assignee, revision)
	}
	var policy accessPolicy
	var modified time.Time
	var err error
	if revision != "" {
		policy, modified, err = a.versionedPolicy()
	} else {
		policy, err = readPolicy(a.path)
	}
	if err != nil || policy.Scope != l.scope || policy.Identity != "" || policy.OwnerRealm != a.ownerRealm || l.federated {
		return false
	}
	select {
	case <-l.canceled:
		return false
	default:
	}
	now := time.Now()
	if assignee != "" && !slices.ContainsFunc(policy.Users, func(u credential) bool {
		return u.Name == assignee && u.can(manage) && !u.Revoked && now.Before(u.Expires) &&
			(revision == "" || assignmentRevision(u, modified) == revision)
	}) {
		return false
	}
	return now.Before(l.expires) && slices.ContainsFunc(policy.Users, func(u credential) bool {
		return u.Digest == l.digest && u.SubjectRef == l.subject && u.Name == p.Name && u.Role == p.Role && !u.Revoked && now.Before(u.Expires)
	})
}

// Only the timer holds a capability for this specific session and source
// grant. The service name in the journal is an audit label, never authority.
func (s *session) timerPrincipal() principal {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return principal{Name: "scheduler", Role: "service", lease: &accessLease{
		scheduler: s, scope: s.access.scope, grant: s.checkState.Grant,
	}}
}

// Called with s.mu held. The dispatch engine separately checks the due time,
// currently enabled schedule, source scope and authorization generation.
func (s *session) activeTimer(p principal) bool {
	l, v := p.lease, s.checkState
	if l == nil || l.scheduler != s || l.grant != v.Grant || l.scope != s.access.scope ||
		p.Name != "scheduler" || p.Role != "service" || s.checks == nil || !v.Authorized ||
		!s.access.scope.includes(v.Scope.TenantID, v.Scope.Region, v.Scope.Environment) {
		return false
	}
	return s.access.path == "" || len(s.access.assignees()) > 0
}

func (s *session) canPublish(record change) bool {
	p := principal{Name: record.Actor, Role: record.Role, lease: record.lease}
	if record.Confirmation != nil {
		return s.canPublishConfirmation(record, p)
	}
	if record.Exception != nil || record.Action == "exception" {
		if record.Exception == nil || record.Action != "exception" || !p.can(manage) || record.Assignment != nil ||
			record.CaseID != record.Exception.Record.Input.Subject.CaseID {
			return false
		}
	}
	if p.Role == "service" {
		return record.Action == "dispatch" && record.Target == "periodic" && s.activeTimer(p)
	}
	if record.Assignment != nil {
		if s.access.ownerCase(record.CaseID) {
			return s.canPublishOwnerAssignment(record, p)
		}
		return s.access.currentAssignment(p, record.Assignment.Assignee)
	}
	if e := record.Exception; e != nil {
		subject := e.Record.Input.Subject
		if subject.AssignmentVersion > 0 && subject.Acknowledged {
			return subject.AssigneeRef != "" && (s.access.path == "" || subject.AssigneeRevision != "") &&
				s.access.currentBinding(p, subject.AssigneeRef, subject.AssigneeRevision)
		}
	}
	return s.access.current(p)
}

func requireSignIn(res http.ResponseWriter) {
	res.Header().Set("WWW-Authenticate", `Bearer realm="CatchClaw"`)
	http.Error(res, "a current local access token is required", http.StatusUnauthorized)
}

// Recheck even when a retry has no mutation or audit event. A handler can
// prepare headers before it computes a report, so remove attachment metadata
// if authorization changes before the first response byte.
type guardedResponse struct {
	http.ResponseWriter
	access  accessControl
	caller  principal
	started bool
	denied  bool
}

func (w *guardedResponse) WriteHeader(code int) {
	if w.started {
		return
	}
	w.started = true
	if !w.access.current(w.caller) {
		w.denied = true
		for _, key := range []string{"Content-Disposition", "Content-Length", "Content-Type", ticketRevisionHeader} {
			w.Header().Del(key)
		}
		if w.access.directory != nil {
			w.Header().Set("X-CatchClaw-Identity", "oidc")
		}
		requireSignIn(w.ResponseWriter)
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *guardedResponse) Write(p []byte) (int, error) {
	if !w.started {
		w.WriteHeader(http.StatusOK)
	}
	if w.denied {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}
