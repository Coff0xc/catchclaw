package runtimeconnector

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	SpoolSchema      = "catchclaw.otlp-spool/v1"
	AssetSpoolSchema = "catchclaw.asset-catalog-spool/v1"
)

const (
	errSpoolConfig    reason = "invalid_spool_configuration"
	errSpoolDirectory reason = "invalid_spool_directory"
	errSpoolInput     reason = "unavailable_spool_input"
	errSpoolMissing   reason = "missing_spool_input"
	errSpoolState     reason = "spool_cursor_unavailable"
	errSpoolBinding   reason = "spool_binding_changed"
)

// Delivery is an operator-maintained registration for one receiver source.
// Sequence identity comes from the cursor, not from the telemetry document.
type Delivery struct {
	Schema        string `json:"schema"`
	Endpoint      string `json:"endpoint"`
	SourceID      string `json:"source_id"`
	Generation    uint64 `json:"generation"`
	TokenFile     string `json:"token_file"`
	PollMillis    int    `json:"poll_millis"`
	CatalogFormat string `json:"catalog_format,omitempty"`
	TargetRef     string `json:"target_ref,omitempty"`
	Namespace     string `json:"namespace,omitempty"`
}

type deliveryConfig struct {
	Delivery
	policy  []byte
	binding string
}

func readDelivery(root *os.Root) (deliveryConfig, error) {
	var c deliveryConfig
	data, err := spoolRead(root, "delivery.json", MaxDocumentBytes, false)
	if err != nil {
		return c, errSpoolConfig
	}
	fields, ok := localDocument(data, &c.Delivery)
	if !ok || !c.validProfile(fields) ||
		!ingest.EvidenceReference(c.SourceID) || c.Generation == 0 || !validTokenFile(c.TokenFile) ||
		c.PollMillis < 100 || c.PollMillis > 60000 {
		return c, errSpoolConfig
	}
	c.Endpoint, err = loopbackEndpoint(c.Endpoint)
	if err != nil {
		return c, err
	}
	c.policy, err = spoolRead(root, "policy.json", MaxDocumentBytes, false)
	if err != nil {
		return c, errPolicy
	}
	var p ingest.Policy
	if _, ok := localDocument(c.policy, &p); !ok {
		return c, errPolicy
	}
	if p.OutputDir == "" {
		p.OutputDir = "."
	}
	data, err = json.Marshal(p)
	if err != nil {
		return c, errPolicy
	}
	p, err = ingest.ParsePolicy(data)
	if err != nil {
		return c, errPolicy
	}
	if _, err = p.AuthorizeRuntime(c.SourceID, p.Region); err != nil {
		return c, errDenied
	}
	for _, source := range p.Sources {
		if source.ID == c.SourceID && (source.Schema != c.sourceSchema() || !refs(source.AuthorityRef)) {
			return c, errDenied
		}
	}
	// The complete normalized policy, receiver endpoint and source are held
	// fixed for the lifetime of this sequence stream. Credentials may rotate.
	identity := struct {
		Policy   ingest.Policy
		Endpoint string
		Source   string
	}{p, c.Endpoint, c.SourceID}
	if c.Schema == SpoolSchema {
		// Preserve the original OTLP cursor binding byte-for-byte.
		c.binding, err = evidence.HashValue(identity)
	} else {
		c.binding, err = evidence.HashValue(struct {
			Policy                                      ingest.Policy
			Endpoint                                    string
			Source                                      string
			Schema, CatalogFormat, TargetRef, Namespace string
		}{p, c.Endpoint, c.SourceID, c.Schema, c.CatalogFormat, c.TargetRef, c.Namespace})
	}
	if err != nil {
		return c, errSpoolConfig
	}
	return c, nil
}

func (c deliveryConfig) validProfile(fields object) bool {
	switch c.Schema {
	case SpoolSchema:
		for _, name := range []string{"catalog_format", "target_ref", "namespace"} {
			if _, present := fields[name]; present {
				return false
			}
		}
		return true
	case AssetSpoolSchema:
		if !ingest.EvidenceReference(c.TargetRef) {
			return false
		}
		if namespace, present := fields["namespace"]; present && namespace == nil {
			return false
		}
		switch c.CatalogFormat {
		case KubernetesDeploymentList:
			return dnsLabel(c.Namespace)
		case DockerContainerInspect, OllamaModelList, VSCodeMCPConfig, CopilotMCPConfig:
			return c.Namespace == ""
		}
	}
	return false
}

func (c deliveryConfig) sourceSchema() string {
	if c.Schema == AssetSpoolSchema {
		return ingest.AssetInventorySchema
	}
	return ingest.ToolCallsSchema
}

func (c deliveryConfig) interval() time.Duration {
	return time.Duration(c.PollMillis) * time.Millisecond
}

func validTokenFile(value string) bool {
	name, ok := strings.CutPrefix(value, "credentials/")
	return ok && name != "" && name != "." && name != ".." && len(name) <= 128 &&
		filepath.IsLocal(name) && strings.IndexFunc(name, func(r rune) bool {
		return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.", r)
	}) == -1
}

func loopbackEndpoint(value string) (string, error) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" || u.RawPath != "" ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return "", errSpoolConfig
	}
	host, port, err := net.SplitHostPort(u.Host)
	ip := net.ParseIP(host)
	p, e := strconv.ParseUint(port, 10, 16)
	if err != nil || ip == nil || !ip.IsLoopback() || e != nil || p == 0 || strconv.FormatUint(p, 10) != port {
		return "", errSpoolConfig
	}
	return "http://" + net.JoinHostPort(ip.String(), port), nil
}

// spoolDirectory holds the directory handle throughout the worker lifetime.
// The root and the four fixed children must be controlled by the operator.
func spoolDirectory(root *os.Root, name string) (*os.Root, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.IsDir() {
		return nil, errSpoolDirectory
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return nil, errSpoolDirectory
	}
	current, err := child.Stat(".")
	if err != nil || !os.SameFile(info, current) {
		_ = child.Close()
		return nil, errSpoolDirectory
	}
	return child, nil
}

// spoolRead reads only an expected regular basename within a rooted directory.
// Reject links and replaced/truncated inputs instead of treating them as EOF.
func spoolRead(root *os.Root, name string, limit int64, secret bool) ([]byte, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errSpoolMissing
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit ||
		(secret && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, errSpoolInput
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, errSpoolInput
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || !current.Mode().IsRegular() {
		return nil, errSpoolInput
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errSpoolInput
	}
	after, err := f.Stat()
	if err != nil || after.Size() != int64(len(data)) || current.Size() != after.Size() || !current.ModTime().Equal(after.ModTime()) {
		return nil, errSpoolInput
	}
	return data, nil
}

func sourceToken(root *os.Root, file string) (string, error) {
	name, _ := strings.CutPrefix(file, "credentials/")
	data, err := spoolRead(root, name, 258, true)
	if err != nil {
		return "", errSpoolInput
	}
	v := strings.TrimSuffix(string(data), "\n")
	if len(v) != len(data) {
		v = strings.TrimSuffix(v, "\r")
	}
	if len(v) < 32 || len(v) > 256 || strings.IndexFunc(v, func(r rune) bool { return r <= ' ' || r > '~' }) != -1 {
		return "", errSpoolInput
	}
	return v, nil
}
