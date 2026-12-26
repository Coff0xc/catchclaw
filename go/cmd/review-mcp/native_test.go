//go:build reviewintegration

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

// Simulate a historical result different from the current deterministic
// replay. This verifier only projects an existing local synthetic item.
type previousVerifier struct{}

func (previousVerifier) Type() string { return verifier.TypeStatistical }
func (previousVerifier) Verify(_ context.Context, req acceptance.Request) (acceptance.Verdict, error) {
	return acceptance.Verdict{Evidence: acceptance.EvidenceSupported, Security: acceptance.SecurityViolated,
		EvidenceIDs: []string{req.Items()[0].ID}, Detail: "token=placeholder " + sensitive}, nil
}

func signedMaterial(t *testing.T, changed bool) profilereview.Request {
	t.Helper()
	r := fixture(t)
	plan, err := acceptance.LoadPlan(r.Plan)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := evidence.LoadBundle(filepath.Join(r.Dir, "evidence.json"))
	if err != nil {
		t.Fatal(err)
	}
	registry := verifier.NewRegistry()
	if changed {
		registry = acceptance.NewRegistry()
		registry.RegisterVerifier(previousVerifier{})
	}
	now := time.Now().UTC().Truncate(time.Second)
	p, semantics, err := acceptance.BuildProfileWithSemantics(t.Context(), plan, bundle, registry, acceptance.Options{Now: now.Add(-time.Hour)}, acceptance.Tool{Name: "catchclaw", Version: buildinfo.Version})
	if err != nil {
		t.Fatal(err)
	}
	key, err := attestation.Generate(sensitive)
	if err != nil {
		t.Fatal(err)
	}
	if err := attestation.Sign(p, key); err != nil {
		t.Fatal(err)
	}
	writeFile(t, r.Trust, attestation.PublicPEM(key.Public, key.KeyID, sensitive))
	profile, snapshot := filepath.Join(r.Dir, "profile.json"), filepath.Join(r.Dir, "semantics.json")
	writeFile(t, profile, encoded(t, p))
	writeFile(t, snapshot, encoded(t, semantics))
	out := filepath.Join(filepath.Dir(r.Dir), "sealed")
	packed := profilereview.Pack(profilereview.PackRequest{Profile: profile, Bundle: filepath.Join(r.Dir, "evidence.json"), Semantics: snapshot, Out: out})
	if packed.State != profilereview.Packed {
		t.Fatal(packed.Reason)
	}
	grant := policy(t, r)
	grant.Principal, grant.KeyID, grant.ProfileID, grant.ManifestDigest = sensitive, key.KeyID, p.ProfileID, packed.ManifestDigest
	grant.ValidFrom, grant.ValidUntil = now.Add(-24*time.Hour), now.Add(24*time.Hour)
	grant.PublisherVersion, grant.ReviewerVersion = buildinfo.Version, buildinfo.Version
	writeFile(t, r.Policy, encoded(t, grant))
	r.Dir = out
	r.Now = now
	return r
}

func binaries(t *testing.T) (string, string) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	build := func(name string) string {
		t.Helper()
		dst := filepath.Join(dir, name)
		if runtime.GOOS == "windows" {
			dst += ".exe"
		}
		cmd := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-o", dst, "./cmd/"+name)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %s", name, out)
		}
		return dst
	}
	return build("review-mcp"), build("profile-review")
}

type client struct {
	t          *testing.T
	version    string
	cmd        *exec.Cmd
	input      io.WriteCloser
	output     *bufio.Reader
	diagnostic bytes.Buffer
	next       int
	cancel     context.CancelFunc
}

func start(t *testing.T, exe, version string, r profilereview.Request) *client {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	c := &client{t: t, version: version, cmd: exec.CommandContext(ctx, exe, startup(r, version)...), cancel: cancel}
	t.Cleanup(func() {
		cancel()
		if c.cmd.Process != nil && c.cmd.ProcessState == nil {
			_ = c.cmd.Wait()
		}
	})
	c.cmd.Dir = t.TempDir()
	c.cmd.Stderr = &c.diagnostic
	in, err := c.cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	c.input, c.output = in, bufio.NewReader(out)
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *client) stop(want int) {
	c.t.Helper()
	_ = c.input.Close()
	extra, err := io.ReadAll(io.LimitReader(c.output, maxFrame))
	if err != nil || len(extra) != 0 {
		c.t.Fatal("unexpected trailing response")
	}
	status := 0
	if err := c.cmd.Wait(); err != nil {
		var failed *exec.ExitError
		if !errors.As(err, &failed) {
			c.t.Fatal(err)
		}
		status = failed.ExitCode()
	}
	c.cancel()
	files, err := os.ReadDir(c.cmd.Dir)
	if err != nil || len(files) != 0 || status != want || c.diagnostic.Len() != 0 {
		c.t.Fatalf("unexpected writes or status %d", status)
	}
}

func (c *client) send(raw []byte) {
	c.t.Helper()
	if _, err := c.input.Write(append(raw, '\n')); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) receive(id any, want int) object {
	c.t.Helper()
	raw, err := c.output.ReadBytes('\n')
	if err != nil || len(raw) > maxFrame {
		c.t.Fatalf("invalid reply: %v", err)
	}
	for _, bad := range []string{sensitive, "sha256:", "ed25519:", "PRIVATE KEY", "token=", "evidence.json", "policy.json", "profile_id", "receipt_index", "file:///", "internal cause"} {
		if bytes.Contains(raw, []byte(bad)) {
			c.t.Fatal("exposed internal data")
		}
	}
	reply := asObject(raw)
	if asText(reply["jsonrpc"]) != "2.0" || !bytes.Equal(reply["id"], encoded(c.t, id)) {
		c.t.Fatal("invalid correlation")
	}
	if want != 0 {
		var f fault
		if json.Unmarshal(reply["error"], &f) != nil || f.Code != want || reply["result"] != nil {
			c.t.Fatalf("wanted error %d, got %d", want, f.Code)
		}
		return asObject(encoded(c.t, f.Data))
	}
	result := asObject(reply["result"])
	if result == nil || reply["error"] != nil {
		c.t.Fatal("no success response")
	}
	if c.version == modern {
		if asText(result["resultType"]) != "complete" || !implementation(asObject(result["_meta"])[serverKey]) {
			c.t.Fatal("missing modern response metadata")
		}
	} else if result["resultType"] != nil || result["_meta"] != nil {
		c.t.Fatal("mixed protocol response")
	}
	return result
}

func (c *client) call(method string, p fields, want int) object {
	c.t.Helper()
	c.next++
	c.send(message(c.t, c.next, method, p))
	return c.receive(c.next, want)
}

func (c *client) begin() {
	c.t.Helper()
	c.send([]byte("{"))
	c.receive(nil, -32700)
	var helloResult object
	if c.version == legacy {
		c.call("resources/list", nil, -32601)
		c.call("initialize", hello(modern), -32602)
		helloResult = c.call("initialize", hello(legacy), 0)
		if asText(helloResult["protocolVersion"]) != legacy || !implementation(helloResult["serverInfo"]) {
			c.t.Fatal("legacy handshake")
		}
		c.call("resources/read", resourceParams(legacy), -32601)
		c.send(message(c.t, nil, "notifications/initialized", nil))
		c.call("ping", nil, 0)
		c.call("resources/read", resourceParams(modern), -32602)
		c.call("server/discover", nil, -32601)
	} else {
		c.call("resources/list", nil, -32602)
		c.call("initialize", hello(legacy), -32602)
		wrong := parameters(modern)
		wrong["_meta"].(fields)[protocolKey] = "2099-12-31"
		data := c.call("server/discover", wrong, -32022)
		if asText(data["requested"]) != "2099-12-31" || string(data["supported"]) != `["2026-07-28"]` {
			c.t.Fatal("wrong version error")
		}
		helloResult = c.call("server/discover", parameters(modern), 0)
		if string(helloResult["supportedVersions"]) != `["2026-07-28"]` {
			c.t.Fatal("unexpected versions")
		}
		c.call("resources/read", resourceParams(legacy), -32602)
	}
	caps := asObject(helloResult["capabilities"])
	if len(caps) != 1 || string(caps["resources"]) != "{}" {
		c.t.Fatal("unexpected capability")
	}
	for _, method := range []string{"tools/list", "tools/call", "prompts/list", "prompts/get", "resources/write", "resources/subscribe", "subscriptions/listen", "elicitation/create", "sampling/createMessage"} {
		c.call(method, parameters(c.version), -32601)
	}
	if string(c.call("resources/templates/list", parameters(c.version), 0)["resourceTemplates"]) != "[]" {
		c.t.Fatal("dynamic templates")
	}
	bad := resourceParams(c.version)
	bad["path"] = "./internal cause"
	c.call("resources/read", bad, -32602)
	for _, uri := range []string{"file:///private/evidence.json", resourceURI + "?token=" + sensitive, resourceURI + "/../profile.json"} {
		params := resourceParams(c.version)
		params["uri"] = uri
		c.call("resources/read", params, c.missing())
	}
}

func (c *client) missing() int {
	if c.version == legacy {
		return -32002
	}
	return -32602
}

func localCLI(t *testing.T, exe string, r profilereview.Request, want string) {
	t.Helper()
	args := slices.Concat([]string{"check"}, startup(r, modern)[2:])
	cmd := exec.CommandContext(t.Context(), exe, args...)
	cmd.Dir = t.TempDir()
	raw, err := cmd.Output()
	status := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}
		status = exit.ExitCode()
	}
	var state struct {
		Review profilereview.Result `json:"review"`
	}
	if json.Unmarshal(raw, &state) != nil || state.Review.State != want || state.Review.ExitCode() != status {
		t.Fatalf("CLI want %s, got %s, %s", want, state.Review.State, state.Review.Reason)
	}
}

func (c *client) compare(cli string, r profilereview.Request, want string) {
	c.t.Helper()
	localCLI(c.t, cli, r, want)
	listed := c.call("resources/list", parameters(c.version), 0)
	if want == profilereview.Rejected {
		if string(listed["resources"]) != "[]" {
			c.t.Fatal("inaccessible resource listed")
		}
		c.call("resources/read", resourceParams(c.version), c.missing())
		return
	}
	var resources []object
	if json.Unmarshal(listed["resources"], &resources) != nil || len(resources) != 1 || asText(resources[0]["uri"]) != resourceURI {
		c.t.Fatal("expected one fixed resource")
	}
	result := c.call("resources/read", resourceParams(c.version), 0)
	var items []object
	if json.Unmarshal(result["contents"], &items) != nil || len(items) != 1 || asText(items[0]["uri"]) != resourceURI ||
		asText(items[0]["mimeType"]) != "application/json" {
		c.t.Fatal("wrong resource result")
	}
	var got summary
	raw := []byte(asText(items[0]["text"]))
	if json.Unmarshal(raw, &got) != nil || got.State != want || got.Authority != "none" || len(asObject(raw)) != 5 ||
		(got.Ceiling == "signature_only") != (want == profilereview.SignatureOnly) {
		c.t.Fatal("summary does not match local review")
	}
}

func TestNativeReviewMCP(t *testing.T) {
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOSUMDB", "off")
	exe, cli := binaries(t)
	for _, version := range []string{modern, legacy} {
		t.Run(version, func(t *testing.T) {
			r := signedMaterial(t, false)
			c := start(t, exe, version, r)
			c.begin()
			c.compare(cli, r, profilereview.Reproduced)
			path := filepath.Join(r.Dir, "evidence.json")
			original := readFile(t, path)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			c.compare(cli, r, profilereview.SignatureOnly)
			writeFile(t, path, append(bytes.Clone(original), ' '))
			c.compare(cli, r, profilereview.Rejected)
			writeFile(t, path, original)
			c.compare(cli, r, profilereview.Reproduced)
			key := readFile(t, r.Trust)
			writeFile(t, r.Trust, []byte(sensitive))
			c.compare(cli, r, profilereview.Rejected)
			writeFile(t, r.Trust, key)
			c.compare(cli, r, profilereview.Reproduced)
			grant := policy(t, r)
			grant.RevokedAt = r.Now
			writeFile(t, r.Policy, encoded(t, grant))
			c.compare(cli, r, profilereview.Rejected)
			c.stop(0)
			t.Log("same-process replay, missing evidence, substitution, restored bytes, changed trust and revocation matched profile-review")
			other := signedMaterial(t, true)
			c = start(t, exe, version, other)
			if version == legacy {
				c.begin()
			}
			c.compare(cli, other, profilereview.Different)
			c.stop(0)
			localCLI(t, cli, other, profilereview.Different)
			t.Log("signed divergence preserved. Original CLI usable after shutdown")
			valid := policy(t, other)
			for _, reason := range []string{"expired", "wrong_scope", "revoked"} {
				g := valid
				switch reason {
				case "expired":
					g.ValidUntil = other.Now
				case "wrong_scope":
					g.ProductID = "other"
				case "revoked":
					g.RevokedAt = other.Now
				}
				writeFile(t, other.Policy, encoded(t, g))
				if got := profilereview.Check(t.Context(), other); got.Reason != reason {
					t.Fatalf("fixture expected %s, got %s", reason, got.Reason)
				}
				c = start(t, exe, version, other)
				if version == legacy {
					c.begin()
				}
				c.compare(cli, other, profilereview.Rejected)
				c.stop(0)
			}
			c = start(t, exe, version, r)
			c.send(bytes.Repeat([]byte("x"), maxFrame+1))
			c.receive(nil, -32600)
			c.stop(1)
		})
	}
}
