package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseTargetsSingleAndComma(t *testing.T) {
	got := ParseTargets("10.0.0.5:9000", false)
	if len(got) != 1 || got[0].Host != "10.0.0.5" || got[0].Port != 9000 || got[0].UseTLS {
		t.Fatalf("single = %#v", got)
	}
	got = ParseTargets("a.example:1,b.example:2", true)
	if len(got) != 2 || !got[0].UseTLS || got[1].Port != 2 {
		t.Fatalf("comma = %#v", got)
	}
}

func TestParseTargetsDefaultPort(t *testing.T) {
	http := ParseTargets("127.0.0.1", false)
	if http[0].Port != 8080 {
		t.Fatalf("http default port = %d", http[0].Port)
	}
	https := ParseTargets("127.0.0.1", true)
	if https[0].Port != 443 {
		t.Fatalf("tls default port = %d", https[0].Port)
	}
}

func TestTargetURLs(t *testing.T) {
	t0 := Target{Host: "127.0.0.1", Port: 8080}
	if t0.BaseURL() != "http://127.0.0.1:8080" || t0.WSURL() != "ws://127.0.0.1:8080" {
		t.Fatalf("plain urls %s %s", t0.BaseURL(), t0.WSURL())
	}
	t1 := Target{Host: "127.0.0.1", Port: 443, UseTLS: true}
	if t1.BaseURL() != "https://127.0.0.1:443" || t1.WSURL() != "wss://127.0.0.1:443" {
		t.Fatalf("tls urls %s %s", t1.BaseURL(), t1.WSURL())
	}
	ipv6 := Target{Host: "::1", Port: 8080}
	if ipv6.BaseURL() != "http://[::1]:8080" || ipv6.String() != "[::1]:8080" {
		t.Fatalf("ipv6 urls %s %s", ipv6.BaseURL(), ipv6.String())
	}
}

func TestSeverityScoreAndChainCap(t *testing.T) {
	if Critical.Score() != 25 || Info.Score() != 1 {
		t.Fatalf("scores %d %d", Critical.Score(), Info.Score())
	}
	r := NewScanResult(Target{Host: "h", Port: 1})
	for i := 0; i < 10; i++ {
		r.Add(NewFinding("h:1", "m", "t", Critical, "d"))
	}
	if r.ChainScore() != 100 {
		t.Fatalf("cap = %d", r.ChainScore())
	}
}

func TestRiskScoreWeightsConfidenceAndModules(t *testing.T) {
	result := NewScanResult(Target{Host: "h", Port: 1})
	result.Add(NewFinding("h:1", "m1", "signal", Critical, "d"))
	if got := result.RiskScore(); got != 15 {
		t.Fatalf("critical signal score = %d, want 15", got)
	}
	result.Findings[0] = result.Findings[0].WithConfirmed()
	if got := result.RiskScore(); got != 25 {
		t.Fatalf("critical confirmed score = %d, want 25", got)
	}
	result.Add(NewFinding("h:1", "m1", "duplicate module", High, "d"))
	if got := result.RiskScore(); got != 25 {
		t.Fatalf("same-module findings inflated score: %d", got)
	}
	for index := 0; index < 6; index++ {
		result.Add(NewFinding("h:1", "other-"+string(rune('a'+index)), "signal", Critical, "d"))
	}
	if got := result.RiskScore(); got != 100 {
		t.Fatalf("distinct module score = %d, want cap 100", got)
	}
	if result.CountConfirmed() != 1 || result.CountSignals() != 7 {
		t.Fatalf("confidence counts = %d/%d", result.CountConfirmed(), result.CountSignals())
	}
}

func TestTruncateUTF8(t *testing.T) {
	if TruncateStr("abc", 10) != "abc" {
		t.Fatal("short string changed")
	}
	got := TruncateStr("ééé", 3)
	if len(got) > 3 {
		t.Fatalf("too long %q", got)
	}
}

func TestTargetTokenIsNotSerialized(t *testing.T) {
	data, err := json.Marshal(Target{Host: "example.com", Port: 443, UseTLS: true, Token: "top-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "top-secret") || strings.Contains(string(data), `"token"`) {
		t.Fatalf("token leaked in JSON: %s", data)
	}
}

func TestParseIPv6Targets(t *testing.T) {
	for _, spec := range []string{"::1", "[::1]", "[2001:db8::1]:9443"} {
		targets := ParseTargets(spec, false)
		if len(targets) != 1 {
			t.Fatalf("%q parsed to %#v", spec, targets)
		}
	}
	targets := ParseTargets("[2001:db8::1]:9443", false)
	if targets[0].Host != "2001:db8::1" || targets[0].Port != 9443 {
		t.Fatalf("ipv6 target = %#v", targets[0])
	}
}

func TestFullIPv4RangeIsRejectedWithoutAllocation(t *testing.T) {
	if targets := ParseTargets("0.0.0.0-255.255.255.255", false); len(targets) != 0 {
		t.Fatalf("range generated %d targets", len(targets))
	}
}
