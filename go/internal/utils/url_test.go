package utils

import (
	"errors"
	"testing"
)

func TestResolveTargetURLStaysOnOrigin(t *testing.T) {
	base := "http://127.0.0.1:8080"
	cases := []struct {
		raw  string
		want string
	}{
		{"/api/status", "http://127.0.0.1:8080/api/status"},
		{"api/status", "http://127.0.0.1:8080/api/status"},
		{"/proxy?url=http://attacker.invalid/a", "http://127.0.0.1:8080/proxy?url=http://attacker.invalid/a"},
		{"?page=2", "http://127.0.0.1:8080/?page=2"},
	}
	for _, tc := range cases {
		got, err := ResolveTargetURL(base, tc.raw)
		if err != nil {
			t.Fatalf("ResolveTargetURL(%q): %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ResolveTargetURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestResolveTargetURLRejectsOriginEscape(t *testing.T) {
	base := "https://target.example:8443"
	for _, raw := range []string{
		"http://attacker.invalid/collect",
		"https://attacker.invalid/collect",
		"//attacker.invalid/collect",
		"ws://attacker.invalid/socket",
		"/ok\r\nX-Injected: yes",
		`\attacker.invalid\collect`,
	} {
		if got, err := ResolveTargetURL(base, raw); !errors.Is(err, ErrTargetOriginEscape) && err == nil {
			t.Fatalf("ResolveTargetURL(%q) = %q, want error", raw, got)
		}
	}
}

func TestResolveTargetWSURL(t *testing.T) {
	got, err := ResolveTargetWSURL("https://target.example:8443", "/gateway")
	if err != nil {
		t.Fatal(err)
	}
	if got != "wss://target.example:8443/gateway" {
		t.Fatalf("ws URL = %q", got)
	}
	if _, err := ResolveTargetWSURL("http://target.example", "ws://attacker.invalid/socket"); err == nil {
		t.Fatal("absolute WebSocket URL accepted")
	}
}
