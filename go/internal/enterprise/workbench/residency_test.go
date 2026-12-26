package workbench

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/residency"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func exampleDesignation(t *testing.T, f recoveryFixture) residency.Policy {
	t.Helper()
	eu, us := filepath.Join(f.root, "vault"), filepath.Join(f.root, "summary")
	for _, path := range []string{eu, us} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p := residency.Policy{Schema: residency.Schema, Mode: "synthetic",
		Scope: residency.Scope{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim"},
		Sites: []residency.Site{{ID: "vault", Region: "eu-demo", Directory: eu}, {ID: "totals", Region: "us-demo", Directory: us}}}
	for _, g := range []struct {
		site           int
		purpose, class string
	}{
		{0, "backup", "workspace_snapshot"}, {0, "restore", "workspace_database"}, {0, "audit", "audit_page"}, {1, "support", "support_counts"},
	} {
		s := p.Sites[g.site]
		p.Grants = append(p.Grants, residency.Grant{
			SiteID: s.ID, DestinationRegion: s.Region, Purpose: g.purpose, EvidenceClass: g.class,
			NotBefore: time.Now().UTC().Add(-time.Hour), ExpiresAt: time.Now().UTC().Add(time.Hour)})
	}
	return p
}

func setDesignation(t *testing.T, f recoveryFixture, p residency.Policy) {
	t.Helper()
	raw := auditBytes(t, p)
	if err := os.WriteFile(f.policy+designationSuffix, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(designationPin, evidence.HashBytes(raw))
}

func residencyArgs(f recoveryFixture, action, source, target, expected, site string) []string {
	return append(f.args(action, source, target, expected), "--site", site)
}

func runProjection(t *testing.T, args []string) []byte {
	t.Helper()
	var out, diag bytes.Buffer
	if err := Run(append([]string{"--recovery"}, args...), &out, &diag); err != nil || diag.Len() != 0 {
		t.Fatalf("projection failed %v", err)
	}
	return out.Bytes()
}

func assertProjectionFile(t *testing.T, dir, name string, want []byte) {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil || len(list) != 1 || list[0].Name() != name || !bytes.Equal(want, loadRecoveryBytes(t, dir, name)) {
		t.Fatalf("unexpected publication in %s: %v", dir, err)
	}
}

func TestResidencyCustodyProjectionAndRestart(t *testing.T) {
	f := recoveryWorkspace(t)
	audit := auditFixture{dir: f.source, policy: f.policy, tokens: f.tokens}
	audit.open(t)
	// Write a distinctive actor-linked detail through the ordinary journal
	// writer. It must be present in the source and absent from support data.
	audit.seed(t, 1)
	page := audit.call(t, "page", audit.status(t).Revision, nil, 200)
	pending := audit.status(t)
	if err := audit.s.close(); err != nil {
		t.Fatal(err)
	}
	audit.s = nil
	before := loadRecoveryBytes(t, f.source, localJournalFile)
	if !bytes.Contains(before, []byte("sensitive-fixture")) {
		t.Fatal("sentinel missing from source")
	}
	legacy := filepath.Join(f.root, "legacy")
	original := mustRecover(t, f.args("backup", f.source, legacy, ""))
	p := exampleDesignation(t, f)
	setDesignation(t, f, p)
	local, remote := p.Sites[0].Directory, p.Sites[1].Directory
	backup := filepath.Join(local, "backup")
	current := mustRecover(t, residencyArgs(f, "backup", f.source, backup, "", "vault"))
	if current != original || !bytes.Equal(loadRecoveryBytes(t, legacy, recoveryFile), loadRecoveryBytes(t, backup, recoveryFile)) {
		t.Fatal("designation changed the ordinary archive format")
	}
	restored := filepath.Join(local, "restored")
	result := mustRecover(t, residencyArgs(f, "restore", backup, restored, current.Digest, "vault"))
	if result.Digest != current.Digest || result.Head != current.Head {
		t.Fatal("rollback changed state")
	}

	expected := append(auditBytes(t, supportCounts{Cases: len(f.original.Cases), Reports: len(f.original.Artifacts), Analyses: len(f.original.analyses)}), '\n')
	for i, source := range []string{f.source, restored} {
		label := []string{"original", "reopened"}[i]
		pageDir := filepath.Join(local, label+"-audit")
		ack := runProjection(t, residencyArgs(f, "audit-page", source, pageDir, pending.BatchID, "vault"))
		if string(ack) != "{\"page_verified\":true}\n" {
			t.Fatal("unexpected audit status")
		}
		assertProjectionFile(t, pageDir, "audit-page.json", page)
		if _, err := AuditReceipt(loadRecoveryBytes(t, pageDir, "audit-page.json")); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(remote, label+"-aggregate")
		output := runProjection(t, residencyArgs(f, "support-counts", source, dir, "", "totals"))
		if !bytes.Equal(expected, output) {
			t.Fatalf("unexpected counts %s", output)
		}
		assertProjectionFile(t, dir, "support-counts.json", expected)
		audit.private(t, output)
		for _, sentinel := range []string{pending.BatchID, current.Head, current.Digest, "sensitive-fixture", "index", "records", "traces", "actor"} {
			if bytes.Contains(output, []byte(sentinel)) {
				t.Fatal("sensitive data in support summary")
			}
		}
	}
	if !bytes.Equal(before, loadRecoveryBytes(t, f.source, localJournalFile)) {
		t.Fatal("export changed source bytes")
	}
	audit.dir = restored
	audit.open(t)
	if audit.status(t) != pending {
		t.Fatal("export advanced the outstanding audit cursor")
	}
	if err := audit.s.close(); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{f.root, remote, local} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".catchclaw-") {
				t.Fatal("left a staging directory")
			}
		}
	}
	t.Logf("same-region snapshot=%d B pending page=%d B aggregate=%s", current.Bytes, len(page), expected)
}

func TestResidencyOnlyTypedCounts(t *testing.T) {
	const sentinel = "individual-id-support-trace-original-credential"
	v := recoveryReport{Schema: sentinel, Mode: sentinel, Action: sentinel, Scope: boundary{sentinel, sentinel, sentinel},
		Head: sentinel, Digest: sentinel, RestoredDigest: sentinel, DirectoryGeneration: 960, Sequence: 902, Bytes: 334,
		DispatchEvents: 789, Cases: 17, Originals: 10, Analyses: 3}
	raw, err := json.Marshal(supportProjection(v))
	if err != nil || string(raw) != `{"case_count":17,"report_count":10,"analysis_count":3}` {
		t.Fatal("unexpected projection shape")
	}
}
