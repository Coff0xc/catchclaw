package runtimeapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
)

const FieldRegistrationSchema = "catchclaw.runtime-field-registration/v1"

// FieldRegistration is supplied by the tenant's operator. Its opaque
// authorization reference identifies an independently retained approval.
// The registration neither collects customer evidence nor executes actions.
type FieldRegistration struct {
	Schema                          string                       `json:"schema"`
	AuthorizationRef                string                       `json:"authorization_ref"`
	TenantID                        string                       `json:"tenant_id"`
	Region                          string                       `json:"region"`
	Sources                         []RegisteredProducer         `json:"sources"`
	Consumers                       []RegisteredConsumer         `json:"consumers"`
	Mappings                        []crossplatform.MappingSet   `json:"mappings,omitempty"`
	AssetRelations                  []assetgraph.RelationMapping `json:"asset_relations,omitempty"`
	MaxSourceAgeSeconds             int                          `json:"max_source_age_seconds"`
	SnapshotLimit                   int                          `json:"snapshot_limit,omitempty"`
	MaxAuditEntries                 uint64                       `json:"max_audit_entries"`
	EnableFieldWorkspace            bool                         `json:"enable_field_workspace,omitempty"`
	BackgroundPreflightIntervalMS   int                          `json:"background_preflight_interval_ms,omitempty"`
	BackgroundPreflightBatchLimit   int                          `json:"background_preflight_batch_limit,omitempty"`
	BackgroundAssetIntervalMS       int                          `json:"background_asset_interval_ms,omitempty"`
	BackgroundCorrelationIntervalMS int                          `json:"background_correlation_interval_ms,omitempty"`
}

type RegisteredProducer struct {
	ingest.Source
	NotBefore time.Time `json:"not_before"`
	ExpiresAt time.Time `json:"expires_at"`
}

type RegisteredConsumer struct {
	ID           string         `json:"consumer_id"`
	Scopes       []ingest.Scope `json:"scopes"`
	Capabilities []string       `json:"capabilities"`
	NotBefore    time.Time      `json:"not_before"`
	ExpiresAt    time.Time      `json:"expires_at"`
}

// ProvisionedWorkspace contains paths only. Tokens are never returned to the
// caller or written to the service configuration and its receipt stores.
type ProvisionedWorkspace struct {
	Config           string `json:"config"`
	State            string `json:"state"`
	Registration     string `json:"registration"`
	CredentialsIndex string `json:"credentials_index"`
	Mode             string `json:"mode"`
}

type credentialFile struct {
	Role       string    `json:"role"`
	ID         string    `json:"id"`
	Path       string    `json:"path"`
	Generation uint64    `json:"generation"`
	NotBefore  time.Time `json:"not_before"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type provisionCredential struct {
	file  credentialFile
	token string
}

func readFieldRegistration(path string) (FieldRegistration, error) {
	var registration FieldRegistration
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxConfigBytes {
		return registration, errors.New("field registration must be a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return registration, errors.New("field registration unavailable")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil || len(data) > maxConfigBytes || decodeStrict(data, &registration) != nil {
		return FieldRegistration{}, errors.New("invalid field registration JSON")
	}
	return registration, nil
}

func activeWindow(notBefore, expiresAt, now time.Time) bool {
	return !notBefore.IsZero() && !now.Before(notBefore) && now.Before(expiresAt)
}

func issueProvisionCredential(role, id string, start, end time.Time) (provisionCredential, string, error) {
	token, digest, err := demoToken()
	if err != nil {
		return provisionCredential{}, "", err
	}
	// IDs are opaque evidence references and may contain characters which are
	// not portable filenames. A hash eliminates path and Windows name aliases.
	name := sha256.Sum256([]byte(id))
	return provisionCredential{file: credentialFile{Role: role, ID: id,
		Path:       filepath.ToSlash(filepath.Join("credentials", role, hex.EncodeToString(name[:])+".token")),
		Generation: 1, NotBefore: start.UTC(), ExpiresAt: end.UTC()}, token: token}, digest, nil
}

func prepareFieldRegistration(r FieldRegistration, now time.Time) (Config, []provisionCredential, error) {
	if r.Schema != FieldRegistrationSchema || !ingest.EvidenceReference(r.AuthorizationRef) || now.IsZero() ||
		len(r.Sources) == 0 || len(r.Sources) > livefeed.MaxSources || len(r.Consumers) == 0 || len(r.Consumers) > maxConsumers {
		return Config{}, nil, errors.New("field registration requires a named authorization, sources and consumers")
	}
	c := Config{Schema: ConfigSchema, Revision: 1,
		Feed: livefeed.Config{Policy: ingest.Policy{Schema: ingest.PolicySchema, Purpose: ingest.RuntimePurpose, DataClass: "field",
			TenantID: r.TenantID, Region: r.Region, OutputDir: "."}},
		Mappings: r.Mappings, AssetRelations: r.AssetRelations, MaxSourceAgeSeconds: r.MaxSourceAgeSeconds, SnapshotLimit: r.SnapshotLimit, MaxAuditEntries: r.MaxAuditEntries,
		EnableFieldWorkspace: r.EnableFieldWorkspace, BackgroundPreflightIntervalMS: r.BackgroundPreflightIntervalMS,
		BackgroundPreflightBatchLimit: r.BackgroundPreflightBatchLimit, BackgroundAssetIntervalMS: r.BackgroundAssetIntervalMS,
		BackgroundCorrelationIntervalMS: r.BackgroundCorrelationIntervalMS}
	var credentials []provisionCredential
	for _, registration := range r.Sources {
		if !ingest.EvidenceReference(registration.AuthorityRef) || !activeWindow(registration.NotBefore, registration.ExpiresAt, now) {
			return Config{}, nil, errors.New("each source requires a current authorization and authority reference")
		}
		credential, digest, err := issueProvisionCredential("sources", registration.ID, registration.NotBefore, registration.ExpiresAt)
		if err != nil {
			return Config{}, nil, err
		}
		c.Feed.Policy.Sources = append(c.Feed.Policy.Sources, registration.Source)
		c.Feed.Grants = append(c.Feed.Grants, livefeed.Grant{SourceID: registration.ID, Generation: 1, TokenSHA256: digest,
			NotBefore: registration.NotBefore.UTC(), ExpiresAt: registration.ExpiresAt.UTC()})
		credentials = append(credentials, credential)
	}
	for _, registration := range r.Consumers {
		if !activeWindow(registration.NotBefore, registration.ExpiresAt, now) {
			return Config{}, nil, errors.New("each consumer requires a current authorization")
		}
		credential, digest, err := issueProvisionCredential("consumers", registration.ID, registration.NotBefore, registration.ExpiresAt)
		if err != nil {
			return Config{}, nil, err
		}
		c.Consumers = append(c.Consumers, ConsumerGrant{ID: registration.ID, Generation: 1, TokenSHA256: digest,
			NotBefore: registration.NotBefore.UTC(), ExpiresAt: registration.ExpiresAt.UTC(), Scopes: registration.Scopes,
			Capabilities: registration.Capabilities})
		credentials = append(credentials, credential)
	}
	policyRaw, err := json.Marshal(c.Feed.Policy)
	if err != nil {
		return Config{}, nil, err
	}
	policy, err := ingest.ParsePolicy(policyRaw)
	if err != nil {
		return Config{}, nil, errors.New("invalid field source registration")
	}
	for _, source := range policy.Sources {
		if _, err := policy.AuthorizeRuntime(source.ID, policy.Region); err != nil {
			return Config{}, nil, errors.New("source format or scope outside runtime contract")
		}
	}
	if err := c.Validate(); err != nil {
		return Config{}, nil, err
	}
	return c, credentials, nil
}

func writeNewFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

func writeNewJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return writeNewFile(path, append(data, '\n'))
}

// ProvisionField creates a new, explicitly registered field workspace. It
// refuses an existing destination and validates all registrations before
// creating any files. Every source and consumer receives its own token file.
func ProvisionField(directory, registrationPath string, now time.Time) (ProvisionedWorkspace, error) {
	registration, err := readFieldRegistration(registrationPath)
	if err != nil {
		return ProvisionedWorkspace{}, err
	}
	config, credentials, err := prepareFieldRegistration(registration, now.UTC())
	if err != nil {
		return ProvisionedWorkspace{}, err
	}
	if err := os.Mkdir(directory, 0o700); err != nil {
		return ProvisionedWorkspace{}, errors.New("field workspace must be new and writable")
	}
	workspace := ProvisionedWorkspace{Config: filepath.Join(directory, "config.json"), State: filepath.Join(directory, "state"),
		Registration: filepath.Join(directory, "registration.json"), CredentialsIndex: filepath.Join(directory, "credentials", "index.json"), Mode: "field"}
	if err := writeFieldWorkspace(directory, workspace, registration, config, credentials); err != nil {
		return ProvisionedWorkspace{}, errors.New("field initialization incomplete; preserve and inspect the new private directory")
	}
	service, err := Open(workspace.State, workspace.Config)
	if err != nil {
		return ProvisionedWorkspace{}, errors.New("initialized configuration could not open its field state; inspect the new private directory")
	}
	if err := service.Close(); err != nil {
		return ProvisionedWorkspace{}, errors.New("field state could not close cleanly")
	}
	return workspace, nil
}

func writeFieldWorkspace(directory string, workspace ProvisionedWorkspace, registration FieldRegistration, config Config, credentials []provisionCredential) error {
	for _, sub := range []string{"state", "credentials", "credentials/sources", "credentials/consumers"} {
		if err := os.Mkdir(filepath.Join(directory, filepath.FromSlash(sub)), 0o700); err != nil {
			return err
		}
	}
	index := make([]credentialFile, 0, len(credentials))
	for _, credential := range credentials {
		if err := writeNewFile(filepath.Join(directory, filepath.FromSlash(credential.file.Path)), []byte(credential.token+"\n")); err != nil {
			return err
		}
		index = append(index, credential.file)
	}
	if err := writeNewJSON(workspace.CredentialsIndex, struct {
		Schema      string           `json:"schema"`
		Credentials []credentialFile `json:"credentials"`
	}{"catchclaw.runtime-credential-index/v1", index}); err != nil {
		return err
	}
	if err := writeNewJSON(workspace.Registration, registration); err != nil {
		return err
	}
	return writeNewJSON(workspace.Config, config)
}
