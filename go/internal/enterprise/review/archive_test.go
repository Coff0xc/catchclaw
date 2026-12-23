package review

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestReviewArchiveAuthorizationAndPartialCoverage(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	scope := risk.Scope{TenantID: "tenant", Region: "region", Environment: "synthetic", Connector: "crm"}
	route := ingest.Scope{Environment: scope.Environment, Connector: scope.Connector}
	source := ingest.Source{ID: "crm-ledger", Schema: ingest.BusinessSchema, Scope: route}
	policy := ingest.Policy{Schema: ingest.PolicySchema, TenantID: scope.TenantID, Region: scope.Region, DataClass: "synthetic", Purpose: "risk_assessment",
		Sources: []ingest.Source{source}, VerificationReviewers: []ingest.VerificationReviewer{{Scope: route, ReviewerRef: "reviewer:independent"}}}
	ref := evidence.HashBytes([]byte("source-run"))
	manifest := Manifest{Schema: Schema, DataClass: "synthetic", Scope: scope, At: now, Sources: []ingest.Source{source},
		Build: Build{Version: "1.0", GoVersion: "go1.26", Platform: "linux/amd64", Executable: evidence.HashBytes([]byte("binary"))}, RuleSets: []string{"rule/v1"},
		Summary:    map[string]string{"en": "Example", "zh-Hans": "示例"},
		Disclosure: Disclosure{Schema: DisclosureSchema, Scope: scope, AuthorizationRef: "approval:example", RecipientRef: "reviewer:independent", RetainUntil: now.Add(time.Hour), RunRefs: []string{ref}}}
	members := map[string]Material{CaseFile: {Data: []byte(`{"sample":"case"}`)}, CRMResultFile: {Data: []byte(`{"result":"ready"}`)},
		PacketName(ref): {Data: []byte(`{"sample":"packet"}`), RunRef: ref, SourceID: source.ID}}
	work := t.TempDir()
	path := filepath.Join(work, "review.zip")
	sealed, err := Write(path, manifest, members)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Write(path, manifest, members); err == nil {
		t.Fatal("a second pack overwrote the existing archive")
	}
	archive, err := Open(path, policy, now)
	if err != nil || len(archive.Verified) != 3 || len(archive.Missing) != 0 || !evidence.IsHash(archive.Ref) {
		t.Fatalf("archive=%+v err=%v", archive, err)
	}
	denied := policy
	denied.Sources = nil
	if _, err := Open(path, denied, now); err == nil || !strings.Contains(err.Error(), "independent policy") {
		t.Fatalf("revoked source remained accessible: %v", err)
	}
	if _, err := Open(path, policy, now.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired disclosure was accepted: %v", err)
	}
	copyArchive := func(name, extra string, data []byte) string {
		t.Helper()
		copyPath := filepath.Join(work, name)
		file, err := os.Create(copyPath)
		if err != nil {
			t.Fatal(err)
		}
		writer := zip.NewWriter(file)
		header, err := json.Marshal(sealed)
		if err != nil {
			t.Fatal(err)
		}
		for key, raw := range map[string][]byte{ManifestFile: header, CaseFile: members[CaseFile].Data, extra: data} {
			if err := writeMember(writer, key, raw); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		return copyPath
	}
	partial := copyArchive("partial.zip", CRMResultFile, members[CRMResultFile].Data)
	checked, err := Open(partial, policy, now)
	if err != nil || len(checked.Missing) != 1 || checked.Missing[0] != PacketName(ref) || len(checked.Verified) != 2 {
		t.Fatalf("partial=%+v err=%v", checked, err)
	}
	corrupt := copyArchive("changed.zip", CRMResultFile, []byte(`{"result":"other"}`))
	if _, err := Open(corrupt, policy, now); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("corrupt member was accepted: %v", err)
	}
}
