package platform

import (
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/core"
)

func TestOpenWebUIHasDistinctProfile(t *testing.T) {
	openWebUI := Global().Get(core.PlatformOpenWebUI)
	if openWebUI == nil || openWebUI.Name() != "Open WebUI" {
		t.Fatalf("Open WebUI profile missing: %#v", openWebUI)
	}
	if openWebUI.Resolve(EPModelList) == nil {
		t.Fatal("Open WebUI model endpoint missing")
	}
	openClaw := Global().Get(core.PlatformOpenClaw)
	if openClaw == nil {
		t.Fatal("OpenClaw profile missing")
	}
	for _, keyword := range openClaw.Fingerprint().BodyKeywords {
		if strings.Contains(strings.ToLower(keyword), "open-webui") {
			t.Fatalf("OpenClaw fingerprint still claims Open WebUI: %q", keyword)
		}
	}
}
