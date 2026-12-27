package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeapi"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const assetSmokeFolder = "asset-install-smoke"
const assetSmokeConsumer = "synthetic-package-asset-reviewer"
const firstCatalogFile = "00000000000000000001.json"

type installedCatalog struct {
	profile      string
	native       []byte
	registration runtimeconnector.AssetCatalogRegistration
}

// Read the installed archive members, not repository fixtures. Only the
// separate authorization manifest and policy change for field-mode exercise;
// the native bytes and their recorded digest remain intact.
func installedCatalogs(root string, now time.Time) (ingest.Policy, []installedCatalog, error) {
	dir := filepath.Join(root, "examples", "asset-catalog")
	raw, err := os.ReadFile(filepath.Join(dir, "policy.json"))
	if err != nil {
		return ingest.Policy{}, nil, errors.New("packaged catalog policy missing")
	}
	policy, err := ingest.ParsePolicy(raw)
	if err != nil || policy.DataClass != "synthetic" || len(policy.Sources) != 2 {
		return ingest.Policy{}, nil, errors.New("invalid packaged synthetic catalog policy")
	}
	for _, input := range []struct {
		file  string
		count int
	}{{"ollama-policy.json", 1}, {"mcp-policy.json", 2}} {
		raw, err = os.ReadFile(filepath.Join(dir, input.file))
		if err != nil {
			return ingest.Policy{}, nil, errors.New("packaged AI catalog policy missing")
		}
		additional, err := ingest.ParsePolicy(raw)
		if err != nil || additional.DataClass != policy.DataClass || additional.Purpose != policy.Purpose ||
			additional.TenantID != policy.TenantID || additional.Region != policy.Region || len(additional.Sources) != input.count {
			return ingest.Policy{}, nil, errors.New("invalid packaged AI catalog policy")
		}
		policy.Sources = append(policy.Sources, additional.Sources...)
	}
	var catalogs []installedCatalog
	for _, profile := range []string{"kubernetes", "docker", "ollama", "vscode-mcp", "copilot-mcp"} {
		var registration runtimeconnector.AssetCatalogRegistration
		manifest, err := os.ReadFile(filepath.Join(dir, profile+"-registration.json"))
		if err != nil || json.Unmarshal(manifest, &registration) != nil || registration.DataClass != "synthetic" ||
			registration.Schema != runtimeconnector.AssetCatalogRegistrationSchema || registration.TenantID != policy.TenantID ||
			registration.Region != policy.Region || !slices.Contains(policy.Sources, registration.Source) {
			return ingest.Policy{}, nil, errors.New("invalid packaged synthetic catalog registration")
		}
		native, err := os.ReadFile(filepath.Join(dir, profile+".json"))
		if err != nil || evidence.HashBytes(native) != registration.ExportDigest {
			return ingest.Policy{}, nil, errors.New("packaged native catalog digest mismatch")
		}
		registration.DataClass = "field"
		registration.Source.AuthorityRef = "synthetic-package-" + profile + "-approval"
		// The packaged collection time and original manifest digest are
		// retained. The temporary exercise lease is separately authorized.
		registration.ExpiresAt = now.Add(time.Hour)
		catalogs = append(catalogs, installedCatalog{profile, native, registration})
	}
	policy.DataClass = "field"
	policy.Sources = nil
	ids, scopes := map[string]bool{}, map[ingest.Scope]bool{}
	for _, c := range catalogs {
		source := c.registration.Source
		if ids[source.ID] || scopes[source.Scope] {
			return ingest.Policy{}, nil, errors.New("packaged catalogs lack separate registered sources")
		}
		ids[source.ID], scopes[source.Scope] = true, true
		policy.Sources = append(policy.Sources, source)
	}
	return policy, catalogs, nil
}

type installedAssetCredentials struct {
	consumer  string
	producers map[string]string
}

// Read only index metadata and validate the provisioner's exact path binding.
// Credential contents are not returned by this helper.
func installedAssetCredentialPaths(workspace *os.Root, catalogs []installedCatalog) (installedAssetCredentials, error) {
	data, err := workspace.ReadFile(filepath.FromSlash("credentials/index.json"))
	var index struct {
		Schema      string `json:"schema"`
		Credentials []struct {
			Role       string `json:"role"`
			ID         string `json:"id"`
			Path       string `json:"path"`
			Generation uint64 `json:"generation"`
		} `json:"credentials"`
	}
	if err != nil || json.Unmarshal(data, &index) != nil || index.Schema != "catchclaw.runtime-credential-index/v1" ||
		len(index.Credentials) != len(catalogs)+1 {
		return installedAssetCredentials{}, errors.New("invalid installed credential index")
	}
	result := installedAssetCredentials{producers: map[string]string{}}
	for _, entry := range index.Credentials {
		if entry.Generation != 1 || entry.Role != "sources" && entry.Role != "consumers" ||
			entry.Path != fmt.Sprintf("credentials/%s/%x.token", entry.Role, sha256.Sum256([]byte(entry.ID))) {
			return installedAssetCredentials{}, errors.New("unexpected installed credential binding")
		}
		switch entry.Role {
		case "consumers":
			if entry.ID != assetSmokeConsumer || result.consumer != "" {
				return installedAssetCredentials{}, errors.New("unexpected installed consumer binding")
			}
			result.consumer = entry.Path
		case "sources":
			if !slices.ContainsFunc(catalogs, func(c installedCatalog) bool { return c.registration.Source.ID == entry.ID }) || result.producers[entry.ID] != "" {
				return installedAssetCredentials{}, errors.New("unexpected installed source binding")
			}
			result.producers[entry.ID] = entry.Path
		}
	}
	if result.consumer == "" || len(result.producers) != len(catalogs) {
		return installedAssetCredentials{}, errors.New("missing independent installed credentials")
	}
	return result, nil
}

func openAssetCredential(root *os.Root, name string) (*os.File, error) {
	path, err := filepath.Localize(name)
	if err != nil {
		return nil, errors.New("invalid private credential location")
	}
	info, err := root.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 32 || info.Size() > 257 ||
		runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("invalid private credential file")
	}
	file, err := root.Open(path)
	if err != nil {
		return nil, errors.New("private credential unavailable")
	}
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) || current.Size() != info.Size() {
		_ = file.Close()
		return nil, errors.New("private credential changed")
	}
	return file, nil
}

func installAssetSpool(parent, relative string, policy ingest.Policy, endpoint string, c installedCatalog, workspace *os.Root, credentialPath string) error {
	if err := os.Mkdir(filepath.Join(parent, relative), 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Join(parent, relative))
	if err != nil {
		return err
	}
	defer root.Close()
	for _, dir := range []string{"registrations", "exports", "credentials", "state"} {
		if err := root.Mkdir(dir, 0o700); err != nil {
			return err
		}
	}
	write := func(name string, value any) error {
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		return root.WriteFile(filepath.FromSlash(name), data, 0o600)
	}
	if err := write("policy.json", policy); err != nil {
		return err
	}
	registration := c.registration
	if err := write("registrations/"+firstCatalogFile, registration); err != nil {
		return err
	}
	if err := root.WriteFile(filepath.FromSlash("exports/"+firstCatalogFile), c.native, 0o600); err != nil {
		return err
	}
	delivery := runtimeconnector.Delivery{Schema: runtimeconnector.AssetSpoolSchema, Endpoint: endpoint, SourceID: registration.Source.ID,
		Generation: 1, TokenFile: "credentials/source.token", PollMillis: 100, CatalogFormat: registration.Format, TargetRef: registration.TargetRef,
		Namespace: registration.Namespace}
	if err := write("delivery.json", delivery); err != nil {
		return err
	}
	source, err := openAssetCredential(workspace, credentialPath)
	if err != nil {
		return err
	}
	defer source.Close()
	sink, err := root.OpenFile(filepath.FromSlash(delivery.TokenFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("private spool credential unavailable")
	}
	count, copyErr := io.Copy(sink, io.LimitReader(source, 258))
	if closeErr := sink.Close(); copyErr != nil || closeErr != nil || count < 32 || count > 257 {
		return errors.New("private spool credential copy failed")
	}
	return nil
}

func installedRuntimeEndpoint(line string) (string, error) {
	suffix, ok := strings.CutPrefix(strings.TrimSpace(line), "CatchClaw runtime: http://127.0.0.1:")
	port, health := strings.CutSuffix(suffix, "/healthz")
	number, err := strconv.ParseUint(port, 10, 16)
	if !ok || !health || err != nil || number == 0 || strconv.FormatUint(number, 10) != port {
		return "", errors.New("invalid packaged runtime loopback address")
	}
	return "http://127.0.0.1:" + port, nil
}

type installedRuntime struct {
	endpoint string
	stop     func()
}

func startInstalledRuntime(ctx context.Context, t target, root, workspace, listen string) (installedRuntime, error) {
	return startInstalledRuntimeArgs(ctx, t, root, listen, "--config", filepath.Join(workspace, "config.json"), "--state", filepath.Join(workspace, "state"), "--listen", listen)
}

func startInstalledRuntimeArgs(ctx context.Context, t target, root, listen string, args ...string) (installedRuntime, error) {
	childCtx, cancel := context.WithCancel(ctx)
	child := exec.CommandContext(childCtx, filepath.Join(root, t.suiteExecutable(runtimeProgram)), args...)
	child.Dir = root
	child.Stderr = io.Discard
	stream, err := child.StdoutPipe()
	if err != nil {
		cancel()
		return installedRuntime{}, errors.New("packaged runtime startup unavailable")
	}
	if err := child.Start(); err != nil {
		cancel()
		return installedRuntime{}, errors.New("packaged runtime could not start")
	}
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); _ = child.Wait() }) }
	line, err := bufio.NewReader(io.LimitReader(stream, 4096)).ReadString('\n')
	if err != nil {
		stop()
		return installedRuntime{}, errors.New("packaged runtime did not publish its loopback listener")
	}
	endpoint, err := installedRuntimeEndpoint(line)
	if err != nil || listen != "127.0.0.1:0" && endpoint != "http://"+listen {
		stop()
		return installedRuntime{}, errors.New("packaged runtime published an unexpected listener")
	}
	return installedRuntime{endpoint, stop}, nil
}

func smokeSeededDesk(ctx context.Context, t target, root string) error {
	const path = "seeded-runtime-desk"
	server, err := startInstalledRuntimeArgs(ctx, t, root, "127.0.0.1:0", "--serve-demo", path)
	if err != nil {
		return err
	}
	defer server.stop()
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.endpoint+"/runtime/", nil)
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if err != nil {
		return errors.New("packaged seeded runtime desk unavailable")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") || !bytes.Contains(data, []byte("CatchClaw")) {
		return errors.New("packaged seeded runtime desk returned unexpected page")
	}
	info, err := os.Stat(filepath.Join(root, path, "demo-credentials.json"))
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("packaged seeded runtime credential file unavailable")
	}
	return nil
}

// Credentials are consumed only in memory by the local HTTP client. They are
// never printed, passed to a command, or included in errors.
func installedAssetRequest(ctx context.Context, client *http.Client, endpoint, method, path string, body any, workspace *os.Root, credential string, target any) error {
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint+path, bytes.NewReader(raw))
	if err != nil {
		return errors.New("invalid local asset exercise request")
	}
	if credential != "" {
		file, err := openAssetCredential(workspace, credential)
		if err != nil {
			return err
		}
		secret, readErr := io.ReadAll(io.LimitReader(file, 258))
		closeErr := file.Close()
		defer clear(secret)
		token := bytes.TrimSpace(secret)
		if readErr != nil || closeErr != nil || len(token) < 32 || len(token) > 256 ||
			bytes.ContainsAny(token, " \t\r\n") {
			return errors.New("private consumer credential unavailable")
		}
		req.Header.Set("Authorization", "Bearer "+string(token))
		req.Header.Set(runtimeapi.ConsumerHeader, assetSmokeConsumer)
		req.Header.Set(runtimeapi.ConsumerGenerationHeader, "1")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(req)
	req.Header.Del("Authorization")
	if err != nil {
		return errors.New("packaged local asset request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("packaged local asset request failed (HTTP %d)", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 8<<20+1))
	if err != nil || len(data) > 8<<20 || json.Unmarshal(data, target) != nil {
		return errors.New("packaged local asset response invalid")
	}
	return nil
}

func installedSpoolStep(command func(string, ...string) ([]byte, error), root string, c installedCatalog, workspace string, accepted bool, previous time.Time) (time.Time, error) {
	output, err := command(connectorProgram, "--watch", workspace, "--once")
	var p runtimeconnector.SpoolProgress
	if err != nil || json.Unmarshal(output, &p) != nil || p.NextSequence != 2 || p.Pending ||
		p.CatalogHealth.CatalogFormat != c.registration.Format || p.CatalogHealth.ConfirmedBatches != 1 {
		return time.Time{}, errors.New("packaged asset spool did not reach confirmed cursor")
	}
	if accepted {
		if p.Code != "accepted" || p.Sequence != 1 || p.ReceivedAt.IsZero() || !p.CatalogHealth.LastConfirmedAt.Equal(p.ReceivedAt) {
			return time.Time{}, errors.New("packaged asset spool did not receive first committed receipt")
		}
		info, err := os.Stat(filepath.Join(root, workspace, "state", "cursor.db"))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return time.Time{}, errors.New("packaged asset spool cursor missing")
		}
		return p.ReceivedAt, nil
	}
	if p.Code != "waiting_registration" || !p.CatalogHealth.LastConfirmedAt.Equal(previous) {
		return time.Time{}, errors.New("packaged asset spool repeated or lost confirmed receipt")
	}
	return previous, nil
}

type installedAssetScopeProgress struct {
	Scope ingest.Scope                `json:"scope"`
	Asset livefeed.AssetIndexProgress `json:"asset"`
}

func waitInstalledAssetIndex(ctx context.Context, client *http.Client, endpoint string, workspace *os.Root, consumer string, catalogs []installedCatalog) error {
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		var report struct {
			AssetBackgroundEnabled bool                          `json:"asset_background_enabled"`
			Scopes                 []installedAssetScopeProgress `json:"scopes"`
		}
		if err := installedAssetRequest(ctx, client, endpoint, http.MethodGet, runtimeapi.OperationsPath, nil, workspace, consumer, &report); err != nil {
			return err
		}
		if !report.AssetBackgroundEnabled || len(report.Scopes) != len(catalogs) {
			return errors.New("packaged asset progress scope mismatch")
		}
		allReady := true
		for _, c := range catalogs {
			index := slices.IndexFunc(report.Scopes, func(p installedAssetScopeProgress) bool { return p.Scope == c.registration.Source.Scope })
			if index < 0 {
				return errors.New("packaged asset progress missing registered scope")
			}
			p := report.Scopes[index].Asset
			allReady = allReady && p.IndexReady && p.Complete && p.PendingBatches == 0 && p.ThroughBatches == 1 && p.RelevantSources == 1 && p.BlockedSources == 0
		}
		if allReady {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("packaged asset background index did not catch up")
		case <-tick.C:
		}
	}
}

func installedAssetSnapshot(ctx context.Context, client *http.Client, endpoint string, workspace *os.Root, consumer string, policy ingest.Policy,
	catalogs []installedCatalog, receipts map[string]time.Time) (map[string][]assetgraph.Asset, error) {
	var status struct {
		DataClass string                    `json:"data_class"`
		Sources   []runtimeview.SourceState `json:"sources"`
	}
	if err := installedAssetRequest(ctx, client, endpoint, http.MethodGet, runtimeapi.StatusPath, nil, workspace, consumer, &status); err != nil {
		return nil, err
	}
	if status.DataClass != "field" || len(status.Sources) != len(catalogs) {
		return nil, errors.New("packaged asset source status mismatch")
	}
	result := make(map[string][]assetgraph.Asset)
	identities := map[string]bool{}
	for _, c := range catalogs {
		source := c.registration.Source
		i := slices.IndexFunc(status.Sources, func(s runtimeview.SourceState) bool { return s.SourceID == source.ID })
		if i < 0 || status.Sources[i].Scope != source.Scope || !status.Sources[i].Active || status.Sources[i].Gap ||
			status.Sources[i].LastSequence != 1 || !status.Sources[i].LastReceivedAt.Equal(receipts[source.ID]) {
			return nil, errors.New("packaged asset receiver head changed")
		}
		var response struct {
			livefeed.AssetPage
			TenantID      string `json:"tenant_id"`
			Region        string `json:"region"`
			DataClass     string `json:"data_class"`
			CoverageFresh bool   `json:"coverage_fresh"`
			ResultDigest  string `json:"result_digest"`
		}
		query := map[string]any{"tenant_id": policy.TenantID, "region": policy.Region, "scope": source.Scope, "limit": 10}
		if err := installedAssetRequest(ctx, client, endpoint, http.MethodPost, runtimeapi.AssetsPath, query, workspace, consumer, &response); err != nil {
			return nil, err
		}
		count := 2
		model := c.profile == "ollama"
		mcp := c.profile == "vscode-mcp" || c.profile == "copilot-mcp"
		if model || mcp {
			count = 3
		}
		if response.Schema != livefeed.AssetPageSchema || response.DataClass != "field" || response.TenantID != policy.TenantID ||
			response.Region != policy.Region || response.Scope != source.Scope || !response.Complete || !response.IndexReady ||
			!response.CoverageFresh || response.QueryBudgetExceeded || response.PendingBatches != 0 || response.NextAfter != "" ||
			!evidence.IsHash(response.ResultDigest) || len(response.Assets) != count || len(response.Sources) != 1 {
			return nil, errors.New("packaged asset page lacks authorized complete coverage")
		}
		p := response.Sources[0]
		if p.SourceID != source.ID || p.LastSequence != 1 || p.IndexedThrough != 1 || p.Gap || !p.Active ||
			!p.LastReceivedAt.Equal(receipts[source.ID]) {
			return nil, errors.New("packaged asset page receipt position changed")
		}
		var known, unknown, conflicting int
		knownKind, knownClass := "agent_deployment", "ai"
		if c.profile == "docker" {
			knownKind, knownClass = "agent_runtime", "supporting"
		}
		for _, a := range response.Assets {
			if !evidence.IsHash(a.AssetID) || identities[a.AssetID] || !evidence.IsHash(a.ObservationID) || !evidence.IsHash(a.SourceRunID) ||
				a.SourceID != source.ID || a.Scope != source.Scope || a.Trust != "reported" || !a.ReceivedAt.Equal(receipts[source.ID]) {
				return nil, errors.New("packaged asset evidence identity mismatch")
			}
			identities[a.AssetID] = true
			if model {
				if a.Kind != "model" || a.Classification != "ai" && a.Classification != "conflicting" {
					return nil, errors.New("packaged model catalog classification unexpected")
				}
				if a.Classification == "conflicting" {
					conflicting++
				}
				if a.Version == "" {
					unknown++
				} else if a.Version == "sha256:"+strings.Repeat("a", 64) {
					known++
				}
				continue
			}
			if mcp {
				if a.Kind != "mcp_server" || a.Version != "" || a.Lifecycle != "unknown" ||
					a.Classification != "supporting" && a.Classification != "conflicting" {
					return nil, errors.New("packaged MCP declaration inferred unsupported runtime facts")
				}
				if a.Classification == "conflicting" {
					conflicting++
				}
				unknown++
				continue
			}
			if a.Kind == "unknown" && a.Classification == "unknown" && a.OwnerRef == "" && a.Version == "" {
				unknown++
			} else if a.Kind == knownKind && a.Classification == knownClass && slices.ContainsFunc(c.registration.Bindings, func(b runtimeconnector.CatalogBinding) bool {
				return b.Kind != "" && a.Kind == b.Kind && a.Classification == b.Classification && a.OwnerRef == b.OwnerRef && a.Version == b.Version
			}) {
				known++
			}
		}
		if model && (known != 2 || unknown != 1 || conflicting != 1) ||
			mcp && (unknown != 3 || conflicting != 1) ||
			!model && !mcp && (known != 1 || unknown != 1) {
			return nil, errors.New("packaged catalog classification or unknown boundary changed")
		}
		result[source.ID] = response.Assets
	}
	return result, nil
}

func smokeAssetInstall(ctx context.Context, t target, root string, command func(string, ...string) ([]byte, error)) error {
	now := time.Now().UTC()
	policy, catalogs, err := installedCatalogs(root, now)
	if err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(root, assetSmokeFolder), 0o700); err != nil {
		return err
	}
	registration := runtimeapi.FieldRegistration{Schema: runtimeapi.FieldRegistrationSchema, AuthorizationRef: "synthetic-package-catalog-approval",
		TenantID: policy.TenantID, Region: policy.Region, MaxSourceAgeSeconds: 300, MaxAuditEntries: 100, EnableFieldWorkspace: true, BackgroundAssetIntervalMS: 100}
	consumer := runtimeapi.RegisteredConsumer{ID: assetSmokeConsumer, Capabilities: []string{runtimeapi.CapabilityStatus, runtimeapi.CapabilityOperations, runtimeapi.CapabilityAssets},
		NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	for _, c := range catalogs {
		registration.Sources = append(registration.Sources, runtimeapi.RegisteredProducer{Source: c.registration.Source, NotBefore: consumer.NotBefore, ExpiresAt: consumer.ExpiresAt})
		consumer.Scopes = append(consumer.Scopes, c.registration.Source.Scope)
	}
	registration.Consumers = []runtimeapi.RegisteredConsumer{consumer}
	raw, err := json.Marshal(registration)
	if err != nil {
		return err
	}
	registrationPath := filepath.Join(assetSmokeFolder, "field-registration.json")
	if err := os.WriteFile(filepath.Join(root, registrationPath), raw, 0o600); err != nil {
		return err
	}
	workspacePath := filepath.Join(assetSmokeFolder, "field")
	output, err := command(runtimeProgram, "--init-field", workspacePath, "--registration", registrationPath)
	var provisioned runtimeapi.ProvisionedWorkspace
	if err != nil || json.Unmarshal(output, &provisioned) != nil || provisioned.Mode != "field" ||
		provisioned.Config != filepath.Join(workspacePath, "config.json") || provisioned.State != filepath.Join(workspacePath, "state") ||
		provisioned.CredentialsIndex != filepath.Join(workspacePath, "credentials", "index.json") {
		return errors.New("packaged catalog field initialization failed")
	}
	workspace, err := os.OpenRoot(filepath.Join(root, workspacePath))
	if err != nil {
		return err
	}
	defer workspace.Close()
	credentials, err := installedAssetCredentialPaths(workspace, catalogs)
	if err != nil {
		return err
	}
	server, err := startInstalledRuntime(ctx, t, root, workspacePath, "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer server.stop()
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	probe := func(endpoint string) error {
		var result struct {
			Status string `json:"status"`
		}
		if err := installedAssetRequest(ctx, client, endpoint, http.MethodGet, runtimeapi.ReadyPath, nil, nil, "", &result); err != nil {
			return err
		}
		if result.Status != "ready" {
			return errors.New("packaged runtime not ready")
		}
		return nil
	}
	if err := probe(server.endpoint); err != nil {
		return err
	}
	receipts := map[string]time.Time{}
	for _, c := range catalogs {
		spoolPath := filepath.Join(assetSmokeFolder, c.profile+"-spool")
		if err := installAssetSpool(root, spoolPath, policy, server.endpoint, c, workspace, credentials.producers[c.registration.Source.ID]); err != nil {
			return err
		}
		received, err := installedSpoolStep(command, root, c, spoolPath, true, time.Time{})
		if err != nil {
			return err
		}
		receipts[c.registration.Source.ID] = received
	}
	if err := waitInstalledAssetIndex(ctx, client, server.endpoint, workspace, credentials.consumer, catalogs); err != nil {
		return err
	}
	before, err := installedAssetSnapshot(ctx, client, server.endpoint, workspace, credentials.consumer, policy, catalogs, receipts)
	if err != nil {
		return err
	}
	repeatSpools := func() error {
		for _, c := range catalogs {
			if _, err := installedSpoolStep(command, root, c, filepath.Join(assetSmokeFolder, c.profile+"-spool"), false, receipts[c.registration.Source.ID]); err != nil {
				return err
			}
		}
		return nil
	}
	if err := repeatSpools(); err != nil {
		return err
	}
	repeated, err := installedAssetSnapshot(ctx, client, server.endpoint, workspace, credentials.consumer, policy, catalogs, receipts)
	if err != nil || !reflect.DeepEqual(before, repeated) {
		return errors.New("packaged asset delivery did not preserve repeat result")
	}
	// Terminate the actual child and reopen the matching durable files on the
	// same address. This also exercises recovery from a process stop.
	address := strings.TrimPrefix(server.endpoint, "http://")
	server.stop()
	restarted, err := startInstalledRuntime(ctx, t, root, workspacePath, address)
	if err != nil {
		return err
	}
	defer restarted.stop()
	if err := probe(restarted.endpoint); err != nil {
		return err
	}
	if err := repeatSpools(); err != nil {
		return err
	}
	after, err := installedAssetSnapshot(ctx, client, restarted.endpoint, workspace, credentials.consumer, policy, catalogs, receipts)
	if err != nil || !reflect.DeepEqual(before, after) {
		return errors.New("packaged asset runtime restart lost receipt or asset evidence")
	}
	for _, c := range catalogs {
		native, err := os.ReadFile(filepath.Join(root, assetSmokeFolder, c.profile+"-spool", "exports", firstCatalogFile))
		if err != nil || !bytes.Equal(native, c.native) || evidence.HashBytes(native) != c.registration.ExportDigest {
			return errors.New("packaged original catalog bytes changed during delivery")
		}
	}
	return nil
}
