package workbench

import (
	"io"
	"net"
	"testing"
)

func TestLaunchTargetsBoundLoopbackOnly(t *testing.T) {
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 60247}
	for platform, program := range map[string]string{"windows": "explorer.exe", "darwin": "/usr/bin/open", "linux": "xdg-open"} {
		cmd, err := browserCommand(platform, local)
		if err != nil || len(cmd.Args) != 2 || cmd.Args[0] != program || cmd.Args[1] != "http://127.0.0.1:60247/" {
			t.Fatalf("%s: %+v %v", platform, cmd, err)
		}
	}
	for _, addr := range []net.Addr{nil, &net.TCPAddr{IP: net.IPv4zero, Port: 80}, &net.TCPAddr{IP: local.IP}, &net.TCPAddr{IP: local.IP, Port: 65536}} {
		if err := launchBrowser("linux", addr); err == nil {
			t.Fatal("accepted invalid address")
		}
	}
	if err := launchBrowser("other", local); err == nil {
		t.Fatal("unexpected browser launcher")
	}
	for _, args := range [][]string{{"--open", "--init-access", "test.json"}, {"--open", "--reports", ".", "--check"}, {"--analyze", "catalog", "--open"}} {
		if Run(args, io.Discard, io.Discard) == nil {
			t.Fatalf("expected incompatible options %v", args)
		}
	}
}
