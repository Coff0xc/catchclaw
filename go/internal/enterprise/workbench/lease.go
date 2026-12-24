package workbench

import (
	"errors"
	"net/http"
	"slices"
	"time"
)

// A lease belongs to one authorized request, or to one scheduler tick.
// Neither the principal nor the journal serializes this unexported field.
// The original bearer token is never retained here.
type accessLease struct {
	digest   string
	expires  time.Time
	canceled <-chan struct{}
	scope    boundary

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
	if a.path == "" {
		return p.lease == nil
	}
	l := p.lease
	if l == nil || l.scheduler != nil || l.scope != a.scope || l.digest == "" {
		return false
	}
	policy, err := readPolicy(a.path)
	if err != nil || policy.Scope != l.scope {
		return false
	}
	select {
	case <-l.canceled:
		return false
	default:
	}
	now := time.Now()
	if assignee != "" && !slices.ContainsFunc(policy.Users, func(u credential) bool {
		return u.Name == assignee && u.can(manage) && !u.Revoked && now.Before(u.Expires)
	}) {
		return false
	}
	return now.Before(l.expires) && slices.ContainsFunc(policy.Users, func(u credential) bool {
		return u.Digest == l.digest && u.Name == p.Name && u.Role == p.Role && !u.Revoked && now.Before(u.Expires)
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
	if p.Role == "service" {
		return record.Action == "dispatch" && record.Target == "periodic" && s.activeTimer(p)
	}
	if record.Assignment != nil {
		return s.access.currentAssignment(p, record.Assignment.Assignee)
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
		for _, key := range []string{"Content-Disposition", "Content-Length", "Content-Type"} {
			w.Header().Del(key)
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
