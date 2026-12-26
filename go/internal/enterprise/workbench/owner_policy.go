package workbench

import (
	"crypto/rand"
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const (
	ownerDemoSubject = "support-mcp"
	ownerDemoTeam    = "team-support-mcp"
	ownerStoreSchema = "catchclaw.owner-workspace/v1"
)

// An independently registered principal is needed for each leg. Names are
// labels for existing accounts. They cannot authorize a replacement account.
type ownerRecipient struct {
	Assignee   string    `json:"assignee"`
	SubjectRef string    `json:"subject_ref"`
	Approval   string    `json:"approval_ref"`
	From       time.Time `json:"not_before"`
	Until      time.Time `json:"expires_at"`
}

type ownerRoute struct {
	ingest.IngressBinding
	Connector  string         `json:"connector"`
	SubjectRef string         `json:"subject_ref"`
	Backup     ownerRecipient `json:"backup"`
}

func ownerDemoKey() caseKey {
	return caseKey{
		Scope: scoped("example-enterprise", "eu-demo", ingest.Scope{Environment: "prod-sim", Connector: "public-ingress"}),
		Kind:  "ingress", Subject: ownerDemoSubject, Binding: "support-mcp-binding-v1", Route: "support-mcp.entry.example",
	}
}

// These opaque identifiers are generated separately from any credentials.
// They are public references inside the protected store, never authenticators.
func newOwnerRef() string { return auditID(rand.Text()) }

func registerOwnerDemo(p *accessPolicy, until time.Time) error {
	key := ownerDemoKey()
	id, err := key.id()
	if err != nil || !p.Scope.allows(key.Scope) {
		return errors.New("support-mcp requires the built-in synthetic tenant, region and environment")
	}
	p.OwnerRealm = newOwnerRef()
	refs := map[string]string{}
	for i := range p.Users {
		u := &p.Users[i]
		u.SubjectRef = newOwnerRef()
		refs[u.Name] = u.SubjectRef
	}
	from := until.Add(-24 * time.Hour)
	p.Responsibilities = []responsibility{{
		CaseID: id, Owner: ownerDemoTeam, Assignee: "local-operator", Approval: "demo-support-primary", From: from, Until: until,
		Dispatch: &ownerRoute{
			IngressBinding: ingest.IngressBinding{EndpointID: key.Subject, BindingID: key.Binding, RouteRef: key.Route}, Connector: key.Scope.Connector,
			SubjectRef: refs["local-operator"],
			Backup:     ownerRecipient{Assignee: "local-admin", SubjectRef: refs["local-admin"], Approval: "demo-support-on-call", From: from, Until: until},
		},
	}}
	if !validOwnerPolicy(*p) {
		return errors.New("invalid synthetic owner registration")
	}
	return nil
}

func validOwnerPolicy(p accessPolicy) bool {
	if p.OwnerRealm == "" {
		for _, u := range p.Users {
			if u.SubjectRef != "" {
				return false
			}
		}
		for _, r := range p.Responsibilities {
			if r.Dispatch != nil {
				return false
			}
		}
		return true
	}
	key := ownerDemoKey()
	if !auditHash(p.OwnerRealm) || p.Identity != "" || !p.Scope.allows(key.Scope) {
		return false
	}
	seen := map[string]bool{p.OwnerRealm: true}
	for _, u := range p.Users {
		if seen[u.Digest] {
			return false
		}
		seen[u.Digest] = true
	}
	for _, u := range p.Users {
		if !auditHash(u.SubjectRef) || seen[u.SubjectRef] {
			return false
		}
		seen[u.SubjectRef] = true
	}
	// An absent mandate is a withdrawal. Keep the other roles usable for
	// investigation, even when a recipient left or lost their account.
	id, err := key.id()
	if err != nil {
		return false
	}
	for _, r := range p.Responsibilities {
		d := r.Dispatch
		if d == nil {
			if r.CaseID == id {
				return false
			}
			continue
		}
		b := d.Backup
		if r.CaseID != id || r.Owner != ownerDemoTeam || d.Connector != key.Scope.Connector ||
			d.EndpointID != key.Subject || d.BindingID != key.Binding || d.RouteRef != key.Route ||
			!auditHash(d.SubjectRef) || !auditHash(b.SubjectRef) || b.SubjectRef == d.SubjectRef ||
			briefRef(b.Assignee) == "" || b.Assignee == r.Assignee || briefRef(b.Approval) == "" || b.Approval == r.Approval ||
			b.From.IsZero() || !b.From.Before(b.Until) {
			return false
		}
	}
	return true
}

func (r responsibility) recipient(backup bool) ownerRecipient {
	if backup {
		return r.Dispatch.Backup
	}
	return ownerRecipient{r.Assignee, r.Dispatch.SubjectRef, r.Approval, r.From, r.Until}
}

func (a accessControl) ownerEpoch() string {
	if a.epoch != nil {
		if value := a.epoch.Load(); value != nil {
			return *value
		}
	}
	return ""
}

func (a accessControl) setOwnerEpoch(value string) { a.epoch.Store(&value) }

func (a deliveryAuthority) ownerMandate(c *Case, onCall bool) (ownerRecipient, ownerAccount, string) {
	if a.owner == nil || c == nil {
		return ownerRecipient{}, ownerAccount{}, ""
	}
	r := a.grants[c.ID]
	if r.Dispatch == nil || r.Owner != c.Owner || !a.scope.allows(c.Scope) {
		return ownerRecipient{}, ownerAccount{}, ""
	}
	to := r.recipient(onCall)
	user, ok := a.owner.accounts[to.SubjectRef]
	if !ok || user.Name != to.Assignee || a.now.Before(to.From) || !a.now.Before(to.Until) || !a.now.Before(user.Expires) {
		return ownerRecipient{}, ownerAccount{}, ""
	}
	return to, user, auditID(struct {
		Realm, Owner string
		Scope        Scope
		Binding      ingest.IngressBinding
		Recipient    ownerRecipient
		Account      ownerAccount
	}{a.owner.realm, r.Owner, c.Scope, r.Dispatch.IngressBinding, to, user})
}

// A denied request can be the first observation of a withdrawal. Invalidate
// only the protected assignment epoch, never the journal, the check counts or
// the receipt itself. Reinstalling the old policy cannot sign for a new user.
func (s *session) pinOwnerMandate() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, err := ownerDemoKey().id()
	if err != nil || s.db == nil {
		return false
	}
	proof := s.current.inbox.delivery[id].owner
	if proof == nil || proof.Epoch != s.access.ownerEpoch() {
		return true
	}
	auth := s.access.deliveryAuthority()
	if auth.owner == nil {
		return false
	}
	_, _, mandate := auth.ownerMandate(s.current.byID[id], proof.OnCall)
	if mandate == proof.Mandate {
		return true
	}
	next := newOwnerRef()
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(metadata)
		var h workspaceHeader
		if b == nil || !recoveryRecord(b.Get([]byte("format")), &h) || !h.matchesIdentity(s.access) || h.Scope != s.access.scope ||
			h.Head != s.current.head || h.Sequence != s.current.sequence || h.ReceiptEpoch != proof.Epoch {
			return errInvalidState
		}
		h.ReceiptEpoch = next
		return putHeader(tx, h)
	})
	if err != nil {
		return false
	}
	s.access.setOwnerEpoch(next)
	return true
}
