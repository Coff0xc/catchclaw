package runtimeapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
)

func fieldRegistrationFixture(now time.Time) FieldRegistration {
	scope := ingest.Scope{Environment: "developer", Connector: "owned-agent"}
	return FieldRegistration{Schema: FieldRegistrationSchema, AuthorizationRef: "operator-approval-1", TenantID: "developer-tenant", Region: "local-region",
		Sources: []RegisteredProducer{{Source: ingest.Source{ID: "platform:directory", Schema: ingest.DirectorySchema, Scope: scope, AuthorityRef: "platform-owner"},
			NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}},
		Consumers: []RegisteredConsumer{{ID: "reviewer:local", Scopes: []ingest.Scope{scope}, Capabilities: []string{CapabilityStatus, CapabilityAudit},
			NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}}, MaxSourceAgeSeconds: 300, MaxAuditEntries: 100,
		EnableFieldWorkspace: true}
}

func writeRegistrationFixture(t *testing.T, r FieldRegistration) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "registration.json")
	if err := writeNewJSON(path, r); err != nil {
		t.Fatal(err)
	}
	return path
}

func readProvisionTokens(t *testing.T, directory string, workspace ProvisionedWorkspace) (map[string]string, []byte) {
	t.Helper()
	data, err := os.ReadFile(workspace.CredentialsIndex)
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Schema      string           `json:"schema"`
		Credentials []credentialFile `json:"credentials"`
	}
	if json.Unmarshal(data, &index) != nil || len(index.Credentials) != 2 {
		t.Fatal("unexpected credential index")
	}
	tokens := make(map[string]string, len(index.Credentials))
	for _, entry := range index.Credentials {
		if entry.Generation != 1 || !strings.HasPrefix(entry.Path, "credentials/"+entry.Role+"/") || strings.Contains(entry.Path, entry.ID) {
			t.Fatal("credential path or identity invalid")
		}
		raw, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(entry.Path)))
		if err != nil {
			t.Fatal(err)
		}
		tokens[entry.Role] = strings.TrimSpace(string(raw))
	}
	return tokens, data
}

func TestProvisionFieldWorkspaceAndAuthorizedIntake(t *testing.T) {
	now := time.Now().UTC()
	r := fieldRegistrationFixture(now)
	directory := filepath.Join(t.TempDir(), "field-workspace")
	workspace, err := ProvisionField(directory, writeRegistrationFixture(t, r), now)
	if err != nil || workspace.Mode != "field" {
		t.Fatal("provision failed", err)
	}
	config, err := ReadConfig(workspace.Config)
	if err != nil || config.Feed.Policy.DataClass != "field" || config.Feed.Policy.TenantID != r.TenantID || !config.EnableFieldWorkspace {
		t.Fatal("field configuration mismatch", err)
	}
	tokens, index := readProvisionTokens(t, directory, workspace)
	if tokens["sources"] == tokens["consumers"] || !tokenMatches(config.Feed.Grants[0].TokenSHA256, tokens["sources"]) ||
		!tokenMatches(config.Consumers[0].TokenSHA256, tokens["consumers"]) {
		t.Fatal("source and consumer credentials were not independently bound")
	}
	rawConfig, err := os.ReadFile(workspace.Config)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range tokens {
		if strings.Contains(string(rawConfig), token) || strings.Contains(string(index), token) {
			t.Fatal("credential disclosed outside its separate token file")
		}
	}
	service, err := Open(workspace.State, workspace.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	server := httptest.NewServer(service)
	defer server.Close()
	client := server.Client()
	source := r.Sources[0]
	payload, err := json.Marshal(map[string]any{"schema": source.Schema, "tenant_id": r.TenantID, "region": r.Region,
		"scope": source.Scope, "source_id": source.ID, "source_revision": "new-v1", "data_class": "field", "mode": "full", "batch_id": "local-owned-1",
		"started_at": now.Add(-time.Minute), "ended_at": now.Add(-time.Second), "page": ingest.Page{Number: 1, Total: 1},
		"records": []map[string]any{{"event_id": "fixture-directory-1", "observed_at": now.Add(-time.Minute), "deployment_id": "owned-agent-1", "asset_ref": "developer-agent", "owner_ref": "developer"}}})
	if err != nil {
		t.Fatal(err)
	}
	producer := map[string]string{"Authorization": "Bearer " + tokens["sources"], livefeed.SourceHeader: source.ID, livefeed.GenerationHeader: "1", livefeed.SequenceHeader: "1"}
	if err := exchange(t.Context(), client, server.URL, http.MethodPost, livefeed.PushPath, producer, payload, http.StatusCreated, nil); err != nil {
		t.Fatal("local authorized intake failed")
	}
	reviewer := map[string]string{"Authorization": "Bearer " + tokens["consumers"], ConsumerHeader: r.Consumers[0].ID, ConsumerGenerationHeader: "1"}
	var status statusReport
	if err := exchange(t.Context(), client, server.URL, http.MethodGet, StatusPath, reviewer, nil, http.StatusOK, &status); err != nil {
		t.Fatal("local authorized consumer failed")
	}
	if status.TenantID != r.TenantID || len(status.Sources) != 1 || status.Sources[0].LastSequence != 1 {
		t.Fatal("field evidence was not visible within the registered scope")
	}
	if err := exchange(t.Context(), client, server.URL, http.MethodPost, AdmissionPath, reviewer, []byte("{}"), http.StatusForbidden, nil); err != nil {
		t.Fatal("provisioned read-only consumer was granted admission")
	}
	if _, err := ProvisionField(directory, writeRegistrationFixture(t, r), now); err == nil {
		t.Fatal("existing workspace was overwritten")
	}
}

func TestProvisionRejectsInvalidRegistrationBeforeCreatingDirectory(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name string
		edit func(*FieldRegistration)
	}{
		{"missing authorization", func(r *FieldRegistration) { r.AuthorizationRef = "" }},
		{"expired source", func(r *FieldRegistration) { r.Sources[0].ExpiresAt = now }},
		{"unsupported source", func(r *FieldRegistration) { r.Sources[0].Schema = "unregistered-schema" }},
		{"missing authority", func(r *FieldRegistration) { r.Sources[0].AuthorityRef = "" }},
		{"duplicate consumer", func(r *FieldRegistration) { r.Consumers = append(r.Consumers, r.Consumers[0]) }},
		{"foreign scope", func(r *FieldRegistration) { r.Consumers[0].Scopes[0].Connector = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fieldRegistrationFixture(now)
			tc.edit(&r)
			directory := filepath.Join(t.TempDir(), "new")
			if _, err := ProvisionField(directory, writeRegistrationFixture(t, r), now); err == nil {
				t.Fatal("invalid registration accepted")
			}
			if _, err := os.Stat(directory); !os.IsNotExist(err) {
				t.Fatal("invalid registration left a workspace")
			}
		})
	}
}
