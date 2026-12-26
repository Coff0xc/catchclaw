package residency

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func example(root string, now time.Time) Policy {
	p := Policy{Schema: Schema, Mode: "synthetic", Scope: Scope{"example-enterprise", "eu-demo", "prod-sim"},
		Sites: []Site{{"eu", "eu-demo", filepath.Join(root, "vault")}, {"us", "us-demo", filepath.Join(root, "counts")}}}
	for _, site := range p.Sites {
		for _, a := range []string{Backup, Restore, Audit, Support} {
			if site.Region != p.Scope.Region && a != Support {
				continue
			}
			purpose := operation(a)
			p.Grants = append(p.Grants, Grant{site.ID, site.Region, purpose.purpose, purpose.class, now, now.Add(time.Hour)})
		}
	}
	return p
}

func TestResidencyOperationMatrix(t *testing.T) {
	now := time.Date(2026, 12, 21, 17, 0, 0, 0, time.UTC)
	p := example(t.TempDir(), now)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := Decode(raw, evidence.HashBytes(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range p.Sites {
		cross := site.Region != p.Scope.Region
		for _, action := range []string{Backup, Restore, Audit, Support, "original", "credential", "audit-details", "support-trace", "index", "unknown"} {
			want := action == Support || !cross && (action == Backup || action == Restore || action == Audit)
			q := Request{p.Scope, action, site.ID, site.Directory}
			for _, offset := range []time.Duration{-1, 0, time.Hour - 1, time.Hour} {
				d, err := checked.Decide(q, now.Add(offset))
				ok := want && offset >= 0 && offset < time.Hour
				if (err == nil) != ok || ok && (d.CrossRegion != cross || d.Site != site) ||
					!ok && (d != (Decision{}) || !errors.Is(err, ErrDenied)) {
					t.Fatalf("site=%s operation=%s offset=%s granted=%t want=%t", site.ID, action, offset, err == nil, ok)
				}
			}
		}
	}
}

func TestResidencyAmbiguityAndInvalidDesignations(t *testing.T) {
	now := time.Date(2026, 12, 21, 17, 0, 0, 0, time.UTC)
	root := t.TempDir()
	for _, edit := range []func(*Policy, *Request){
		func(p *Policy, q *Request) { q.Scope.TenantID = "other" },
		func(p *Policy, q *Request) { q.Scope.Region = "other" },
		func(p *Policy, q *Request) { q.Scope.Environment = "other" },
		func(p *Policy, q *Request) { q.SiteID = "unknown" },
		func(p *Policy, q *Request) { q.Parent = p.Sites[1].Directory },
		func(p *Policy, q *Request) { p.Mode = "live" },
		func(p *Policy, q *Request) { p.Schema = "future" },
		func(p *Policy, q *Request) { p.Grants = nil },
		func(p *Policy, q *Request) { p.Grants = p.Grants[1:] },
		func(p *Policy, q *Request) { p.Grants = append(p.Grants, p.Grants[0]) },
		func(p *Policy, q *Request) { p.Sites = append(p.Sites, p.Sites[0]) },
		func(p *Policy, q *Request) { p.Sites[1].ID = p.Sites[0].ID },
		func(p *Policy, q *Request) { p.Sites[1].Directory = p.Sites[0].Directory },
		func(p *Policy, q *Request) { p.Sites[1].Directory = filepath.Join(p.Sites[0].Directory, "child") },
		func(p *Policy, q *Request) { p.Sites[1].Directory = "." },
		func(p *Policy, q *Request) { p.Sites[1].Region = "changed" },
		func(p *Policy, q *Request) { p.Grants[0].SiteID = "missing" },
		func(p *Policy, q *Request) { p.Grants[0].Purpose = "backup-any" },
		func(p *Policy, q *Request) { p.Grants[0].EvidenceClass = "support_trace" },
		func(p *Policy, q *Request) { p.Grants[0].EvidenceClass = "support_counts" },
		func(p *Policy, q *Request) { p.Grants[0].NotBefore = p.Grants[0].ExpiresAt },
		func(p *Policy, q *Request) { p.Grants[0].ExpiresAt = time.Time{} },
		func(p *Policy, q *Request) { p.Grants[0].NotBefore = time.Time{} },
		func(p *Policy, q *Request) { p.Grants[0].NotBefore = now.In(time.FixedZone("remote", 3600)) },
		func(p *Policy, q *Request) { p.Grants[4].Purpose = "audit"; p.Grants[4].EvidenceClass = "audit_page" },
		func(p *Policy, q *Request) {
			p.Grants[4].Purpose = "backup"
			p.Grants[4].EvidenceClass = "workspace_snapshot"
		},
		func(p *Policy, q *Request) {
			p.Grants[4].Purpose = "restore"
			p.Grants[4].EvidenceClass = "workspace_database"
		},
	} {
		p := example(root, now)
		q := Request{p.Scope, Backup, p.Sites[0].ID, p.Sites[0].Directory}
		edit(&p, &q)
		if _, err := p.Decide(q, now); !errors.Is(err, ErrDenied) {
			t.Fatal("invalid designation accepted", p, q)
		}
	}
}

func TestResidencyRawOperatorPinAndDamage(t *testing.T) {
	p := example(t.TempDir(), time.Date(2026, 12, 21, 17, 0, 0, 0, time.UTC))
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	pin := evidence.HashBytes(raw)
	for _, bad := range [][]byte{
		nil, raw[:len(raw)-1], {0xff}, make([]byte, MaxPolicyBytes+1),
		bytes.Replace(raw, []byte(`"mode"`), []byte(`"mode":"synthetic","mode"`), 1),
		bytes.Replace(raw, []byte(`"mode"`), []byte(`"Mode"`), 1),
		bytes.Replace(raw, []byte(`"mode"`), []byte(`"operator":"hidden","mode"`), 1),
	} {
		if _, err := Decode(bad, evidence.HashBytes(bad)); !errors.Is(err, ErrDenied) {
			t.Fatal("bad document accepted")
		}
	}
	if _, err := Decode(append(raw, '\n'), pin); !errors.Is(err, ErrDenied) {
		t.Fatal("operator pin not tied to exact bytes")
	}
	if _, err := Decode(raw, ""); !errors.Is(err, ErrDenied) {
		t.Fatal("missing trust pin")
	}
}
