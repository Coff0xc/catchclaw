package workbench

import (
	"errors"
	"net"
	"os/exec"
	"strconv"
)

// Only pass the port of the already bound local listener to the system opener.
// No report content, paths, query strings or credentials are included.
func browserCommand(platform string, addr net.Addr) (*exec.Cmd, error) {
	a, ok := addr.(*net.TCPAddr)
	if !ok || a == nil || !a.IP.Equal(net.IPv4(127, 0, 0, 1)) || a.Port < 1 || a.Port > 65535 {
		return nil, errors.New("expected the local workbench listener")
	}
	target := "http://127.0.0.1:" + strconv.Itoa(a.Port) + "/"
	switch platform {
	case "windows":
		return exec.Command("explorer.exe", target), nil
	case "darwin":
		return exec.Command("/usr/bin/open", target), nil
	case "linux":
		return exec.Command("xdg-open", target), nil
	default:
		return nil, errors.New("no browser launcher for this system")
	}
}

func launchBrowser(platform string, addr net.Addr) error {
	cmd, err := browserCommand(platform, addr)
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
