package runtimeconnector_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeapi"
	rc "github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
)

func TestProvisionedFieldWorkspaceConsumesRegisteredSpool(t *testing.T) {
	// Synthetic fixtures exercise the real field-mode setup and intake path.
	// They are not independently collected customer evidence.
	clock := time.Now().UTC()
	var registration rc.Registration
	if err := json.Unmarshal(raw(t, "registration"), &registration); err != nil {
		t.Fatal(err)
	}
	registration.DataClass = "field"
	registration.ExpiresAt = clock.Add(time.Hour)
	scope := registration.Source.Scope
	field := runtimeapi.FieldRegistration{
		Schema: runtimeapi.FieldRegistrationSchema, AuthorizationRef: "synthetic-integration-approval",
		TenantID: registration.TenantID, Region: registration.Region,
		Sources: []runtimeapi.RegisteredProducer{{Source: registration.Source, NotBefore: clock.Add(-time.Minute), ExpiresAt: clock.Add(time.Hour)}},
		Consumers: []runtimeapi.RegisteredConsumer{{ID: "local-reviewer", Scopes: []ingest.Scope{scope},
			Capabilities: []string{runtimeapi.CapabilityStatus, runtimeapi.CapabilityOperations}, NotBefore: clock.Add(-time.Minute), ExpiresAt: clock.Add(time.Hour)}},
		MaxSourceAgeSeconds: 300, MaxAuditEntries: 100, EnableFieldWorkspace: true,
		BackgroundPreflightIntervalMS: 100, BackgroundPreflightBatchLimit: 2,
	}
	parent := t.TempDir()
	registrationPath := filepath.Join(parent, "field.json")
	if err := os.WriteFile(registrationPath, encode(t, field), 0o600); err != nil {
		t.Fatal(err)
	}
	fieldPath := filepath.Join(parent, "field")
	workspace, err := runtimeapi.ProvisionField(fieldPath, registrationPath, clock)
	if err != nil {
		t.Fatal(err)
	}
	producer, consumer := fieldTokens(t, fieldPath, workspace.CredentialsIndex)
	config, err := runtimeapi.ReadConfig(workspace.Config)
	if err != nil {
		t.Fatal(err)
	}
	spool, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	for _, name := range []string{"registrations", "exports", "state", "credentials"} {
		if err := spool.Mkdir(name, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := spool.WriteFile(filepath.FromSlash(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("policy.json", encode(t, config.Feed.Policy))
	write("credentials/source.token", []byte(producer+"\n"))
	write("registrations/"+batchFile(1), encode(t, registration))
	write("exports/"+batchFile(1), raw(t, "traces.otlp"))
	var active atomic.Pointer[runtimeapi.Service]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if service := active.Load(); service != nil {
			service.ServeHTTP(w, req)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	write("delivery.json", encode(t, rc.Delivery{Schema: rc.SpoolSchema, Endpoint: server.URL,
		SourceID: registration.Source.ID, Generation: 1, TokenFile: "credentials/source.token", PollMillis: 100}))
	for attempt := range 2 {
		service, err := runtimeapi.Open(workspace.State, workspace.Config)
		if err != nil {
			t.Fatal(err)
		}
		active.Store(service)
		connector, err := rc.OpenSpool(spool, nil)
		if err != nil {
			service.Close()
			t.Fatal(err)
		}
		if attempt == 0 {
			step(t, connector, "accepted", 2, false)
		} else {
			step(t, connector, "waiting_registration", 2, false)
		}
		if err := connector.Close(); err != nil {
			t.Fatal(err)
		}
		fieldStatus(t, server, consumer, field.Consumers[0].ID)
		active.Store(nil)
		if err := service.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func fieldTokens(t *testing.T, workspace, indexPath string) (string, string) {
	t.Helper()
	data, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Credentials []struct{ Role, Path string }
	}
	if err := json.Unmarshal(data, &index); err != nil {
		t.Fatal(err)
	}
	var producer, consumer string
	for _, credential := range index.Credentials {
		data, err := os.ReadFile(filepath.Join(workspace, filepath.FromSlash(credential.Path)))
		if err != nil {
			t.Fatal(err)
		}
		switch credential.Role {
		case "sources":
			producer = strings.TrimSpace(string(data))
		case "consumers":
			consumer = strings.TrimSpace(string(data))
		}
	}
	if producer == "" || consumer == "" || producer == consumer {
		t.Fatal("provisioned identities lack separate credentials")
	}
	return producer, consumer
}

func fieldStatus(t *testing.T, server *httptest.Server, token, actor string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+runtimeapi.StatusPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set(runtimeapi.ConsumerHeader, actor)
	request.Header.Set(runtimeapi.ConsumerGenerationHeader, "1")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var status struct {
		DataClass string `json:"data_class"`
		Sources   []struct {
			SourceID     string `json:"source_id"`
			LastSequence uint64 `json:"last_sequence"`
		} `json:"sources"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&status) != nil || status.DataClass != "field" ||
		len(status.Sources) != 1 || status.Sources[0].SourceID != "otel-tools" || status.Sources[0].LastSequence != 1 {
		t.Fatal("field consumer did not receive the committed source head")
	}
}
