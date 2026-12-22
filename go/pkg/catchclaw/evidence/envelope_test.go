package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealProducesContentAddressedIDs(t *testing.T) {
	first := NewItem(KindHTTPExchange, "collector:replay", OutcomeNoViolation, "admin endpoint requires auth")
	first.Payload = &Payload{Inline: json.RawMessage(`{"status":401,"z":1,"a":2}`)}
	second := NewItem(KindHTTPExchange, "collector:replay", OutcomeNoViolation, "admin endpoint requires auth")
	second.Payload = &Payload{Inline: json.RawMessage(`{"a":2,"status":401,"z":1}`)}
	second.CapturedAt = first.CapturedAt

	if err := first.Seal(""); err != nil {
		t.Fatalf("Seal first: %v", err)
	}
	if err := second.Seal(""); err != nil {
		t.Fatalf("Seal second: %v", err)
	}
	if first.ID == "" || !strings.HasPrefix(first.ID, "ev_") {
		t.Fatalf("unexpected id %q", first.ID)
	}
	if first.ID != second.ID {
		t.Fatalf("key order changed identity: %s vs %s", first.ID, second.ID)
	}
	if !IsHash(first.Payload.Hash) {
		t.Fatalf("payload hash not sealed: %q", first.Payload.Hash)
	}
	if ok, err := first.CheckID(); err != nil || !ok {
		t.Fatalf("CheckID = %v, %v", ok, err)
	}

	second.Observation = "admin endpoint is unauthenticated"
	if err := second.Seal(""); err != nil {
		t.Fatalf("re-Seal: %v", err)
	}
	if first.ID == second.ID {
		t.Fatal("different observations produced the same identifier")
	}
}

func TestIntegrityStatuses(t *testing.T) {
	item := NewItem(KindConfigSnapshot, "collector:config", OutcomeViolation, "debug enabled")
	item.Payload = &Payload{Inline: json.RawMessage(`{"debug":true}`)}
	if err := item.Seal(""); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if got := item.Integrity(""); !got.Verified() {
		t.Fatalf("inline payload not verified: %+v", got)
	}

	item.Payload.Inline = json.RawMessage(`{"debug":false}`)
	if got := item.Integrity(""); got.Status != IntegrityMismatch {
		t.Fatalf("tampered payload status = %s, want %s", got.Status, IntegrityMismatch)
	}

	missing := NewItem(KindText, "note", OutcomeInconclusive, "no payload attached")
	if err := missing.Seal(""); err != nil {
		t.Fatalf("Seal note: %v", err)
	}
	if got := missing.Integrity(""); got.Status != IntegrityAbsent {
		t.Fatalf("absent payload status = %s, want %s", got.Status, IntegrityAbsent)
	}

	recorded := NewItem(KindText, "note", OutcomeInconclusive, "digest recorded, payload withheld")
	recorded.Payload = &Payload{Hash: HashBytes([]byte("hidden"))}
	if err := recorded.Seal(""); err != nil {
		t.Fatalf("Seal withheld: %v", err)
	}
	if got := recorded.Integrity(""); got.Status != IntegrityUnverifiable && got.Status != IntegrityInvalid {
		t.Fatalf("withheld payload status = %s", got.Status)
	}
}

func TestPayloadReferencesStayLocal(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "exchange.json"), []byte("{\"status\":200}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	item := NewItem(KindHTTPExchange, "harbor:local", OutcomeViolation, "unauthenticated model list")
	item.Payload = &Payload{Ref: "exchange.json"}
	digest, _, err := item.Payload.Digest(dir)
	if err != nil {
		t.Fatalf("Digest(ref): %v", err)
	}
	item.Payload.Hash = digest
	if !item.Integrity(dir).Verified() {
		t.Fatalf("file-backed payload not verified: %+v", item.Integrity(dir))
	}

	for _, ref := range []string{"../secret.json", "/etc/passwd", `\rooted\secret.json`, `C:\secret.json`, "https://example.com/x.json", `\\server\share\x`} {
		escaped := Item{Kind: KindText, Source: "s", Payload: &Payload{Ref: ref, Hash: digest}}
		if got := escaped.Integrity(dir); got.Status == IntegrityVerified {
			t.Fatalf("reference %q was accepted", ref)
		}
	}

	if got := (Item{Payload: &Payload{Ref: "exchange.json", Hash: digest}}).Integrity(""); got.Status == IntegrityVerified {
		t.Fatal("reference resolved without a bundle directory")
	}
}

func TestPayloadReferenceCannotEscapeThroughSymlink(t *testing.T) {
	bundleDir := t.TempDir()
	outsideDir := t.TempDir()
	outsidePath := filepath.Join(outsideDir, "secret.json")
	if err := os.WriteFile(outsidePath, []byte(`{"secret":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(bundleDir, "outside.json")
	if err := os.Symlink(outsidePath, link); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	item := Item{Payload: &Payload{Ref: "outside.json"}}
	if _, _, err := item.Payload.Digest(bundleDir); err == nil {
		t.Fatal("payload reference followed a symlink outside the bundle root")
	}
}

func TestMaterializePayloadRetainsVerifiedIntegrity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exchange.json")
	if err := os.WriteFile(path, []byte("{\"status\":200,\"ok\":true}"), 0o600); err != nil {
		t.Fatal(err)
	}
	item := NewItem(KindHTTPExchange, "collector:test", OutcomeNoViolation, "captured response")
	item.Payload = &Payload{Ref: "exchange.json"}
	if err := item.Seal(dir); err != nil {
		t.Fatal(err)
	}
	if err := item.MaterializePayload(dir); err != nil {
		t.Fatal(err)
	}
	if item.Payload.Ref != "" || len(item.Payload.Inline) == 0 {
		t.Fatalf("payload reference was not materialized: %+v", item.Payload)
	}
	if ok, err := item.CheckID(); err != nil || !ok {
		t.Fatalf("materialized payload ID is not sealed: valid=%v err=%v", ok, err)
	}
	if integrity := item.Integrity(""); !integrity.Verified() {
		t.Fatalf("materialized payload lost integrity: %+v", integrity)
	}
}

func TestBundleRejectsMetadataMutationWithStaleItemID(t *testing.T) {
	bundle := NewBundle("demo")
	item := NewItem(KindHTTPExchange, "collector:test", OutcomeNoViolation, "authenticated response")
	item.WithText("status=401")
	item.WithTrust(TrustLocal, "collector")
	if _, err := bundle.Add(item); err != nil {
		t.Fatal(err)
	}
	bundle.Items[0].Outcome = OutcomeViolation
	if err := bundle.Validate(); err == nil {
		t.Fatal("bundle accepted modified outcome with stale item ID")
	}
}

func TestRedactPayloadRecomputesDigest(t *testing.T) {
	item := NewItem(KindHTTPExchange, "collector:replay", OutcomeViolation, "response leaked a credential")
	item.Payload = &Payload{Text: "GET /v1/me\nAuthorization: Bearer abcdefghijklmnop0123456789\n"}
	before := item.Payload
	if err := item.RedactPayload(); err != nil {
		t.Fatalf("RedactPayload: %v", err)
	}
	if before != item.Payload {
		t.Fatal("RedactPayload replaced the payload pointer")
	}
	if strings.Contains(item.Payload.Text, "abcdefghijklmnop0123456789") {
		t.Fatalf("secret survived redaction: %s", item.Payload.Text)
	}
	if len(item.Redactions) == 0 {
		t.Fatal("redaction not recorded")
	}
	if err := item.Seal(""); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if !item.Integrity("").Verified() {
		t.Fatalf("digest not recomputed after redaction: %+v", item.Integrity(""))
	}
	if len(item.Lineage.Transforms) == 0 {
		t.Fatal("lineage does not record the redact transform")
	}
}

func TestRedactJSONWalksStructure(t *testing.T) {
	raw := []byte(`{"headers":{"authorization":"Bearer zzzzzzzzzzzzzzzzzzzzzz"},"nested":{"list":[{"note":"session_token=aaaaaaaaaaaaaaaaaaaaaaaa"}]},"clean":"nothing here"}`)
	out, redactions, err := RedactJSON(raw)
	if err != nil {
		t.Fatalf("RedactJSON: %v", err)
	}
	if len(redactions) == 0 {
		t.Fatal("no redactions recorded")
	}
	if strings.Contains(string(out), "zzzzzzzzzzzzzzzzzzzzzzz") {
		t.Fatalf("token survived: %s", out)
	}
	if strings.Contains(string(out), "aaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Fatalf("inline assignment survived: %s", out)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("redacted output is not JSON: %v", err)
	}
	seen := map[string]bool{}
	for _, entry := range redactions {
		if entry.Location == "" || entry.Class == "" {
			t.Fatalf("incomplete redaction: %+v", entry)
		}
		seen[entry.Class] = true
	}
	if !seen[ClassBearer] || !seen[ClassSecret] {
		t.Fatalf("expected bearer and secret classes, got %+v", redactions)
	}
}

func TestValidateRejectsBadItems(t *testing.T) {
	if err := (Item{ID: "x", Kind: KindText}).Validate(); err == nil {
		t.Error("non-prefixed id accepted")
	}
	if err := (Item{ID: "ev_1", Kind: KindText, Outcome: "maybe"}).Validate(); err == nil {
		t.Error("unknown outcome accepted")
	}
	if err := (Item{ID: "ev_1", Kind: KindText, Lineage: Lineage{Trust: "vibes"}}).Validate(); err == nil {
		t.Error("unknown trust accepted")
	}
	if err := (Item{ID: "ev_1", Kind: KindTrialBatch, Trials: &TrialBatch{}}).Validate(); err == nil {
		t.Error("empty trial batch accepted")
	}
}
